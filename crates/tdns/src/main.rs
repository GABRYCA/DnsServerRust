//! `tdns` command-line entry point.

mod service;

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use tdns_core::{
    auth::AuthService,
    config::{Config, LogFormat, LoggingConfig},
    dhcp::DhcpServer,
    server::DnsServer,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
};
use tracing::{error, info};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Debug, Parser)]
#[command(
    name = "tdns",
    version,
    about = "TechnitiumDNSRust - a fast, memory-safe DNS server",
    long_about = None
)]
struct Cli {
    /// Configuration file (TOML).
    #[arg(short, long, global = true, env = "TDNS_CONFIG")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the DNS server and HTTP API.
    Serve,
    /// Validate the configuration file and exit.
    CheckConfig,
    /// Write a sample configuration file.
    ConfigInit {
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Print the version and build information.
    Version,
    /// Query the HTTP health endpoint (used by Docker).
    Healthcheck {
        #[arg(long, default_value = "http://127.0.0.1:5380/health")]
        url: String,
    },
    /// Manage the Windows service (install, start, stop, status, uninstall).
    Service {
        #[command(subcommand)]
        action: service::ServiceAction,
    },
}

fn main() -> Result<()> {
    // The dependency graph compiles two rustls crypto providers (see
    // `tdns_core::util::install_crypto_provider`); pick ours before any TLS
    // code (LDAP, DoT/DoQ/DoH3, HTTPS clients) can run.
    tdns_core::util::install_crypto_provider();
    let cli = Cli::parse();
    // The SCM dispatcher must own the main thread; the service body runs on
    // its own thread and builds its own Tokio runtime.
    #[cfg(windows)]
    if let Command::Service {
        action: service::ServiceAction::Run { name },
    } = &cli.command
    {
        return service::run_dispatcher(name.clone(), cli.config.clone());
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("cannot start the Tokio runtime")?;
    runtime.block_on(run(cli))
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Serve => serve(cli.config.as_deref(), None).await,
        Command::Service { action } => service::run_action(action, cli.config.as_deref()),
        Command::CheckConfig => {
            let config = Config::load(cli.config.as_deref())?;
            println!("configuration is valid");
            println!("  DNS listeners: {:?}", config.server.listen);
            println!("  recursion mode: {:?}", config.recursion.mode);
            println!("  forwarders: {:?}", config.recursion.forwarders);
            println!("  zones directory: {}", config.zones.dir.display());
            println!(
                "  API: {} ({})",
                config.api.listen,
                if config.api.enabled {
                    "enabled"
                } else {
                    "disabled"
                }
            );
            Ok(())
        }
        Command::ConfigInit { force } => {
            let path = cli.config.unwrap_or_else(|| PathBuf::from("tdns.toml"));
            if path.exists() && !force {
                bail!(
                    "{} already exists; pass --force to overwrite",
                    path.display()
                );
            }
            if let Some(parent) = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
            {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&path, Config::sample_toml())
                .with_context(|| format!("cannot write {}", path.display()))?;
            println!("wrote sample configuration to {}", path.display());
            Ok(())
        }
        Command::Version => {
            println!("tdns {}", env!("CARGO_PKG_VERSION"));
            println!("TechnitiumDNSRust (GPL-3.0-or-later)");
            Ok(())
        }
        Command::Healthcheck { url } => healthcheck(&url).await,
    }
}

async fn serve(
    config_path: Option<&Path>,
    service_shutdown: Option<tokio_util::sync::CancellationToken>,
) -> Result<()> {
    let config = Config::load(config_path)?;
    let _logging_guard = init_logging(&config.logging)?;

    let api_enabled = config.api.enabled;
    let api_listen = config.api.listen;

    let auth_init = AuthService::load(&config.api)?;
    if api_enabled && let Some(password) = &auth_init.generated_password {
        eprintln!("======================================================================");
        eprintln!(" Generated admin password: {password}");
        eprintln!(" Store it safely and change it from the API or with TDNS_ADMIN_PASSWORD.");
        eprintln!("======================================================================");
    }
    let auth = Arc::new(auth_init.service);

    let server = DnsServer::bind(config, auth).await?;
    let control = Arc::clone(server.control());
    // Settings saved through the API are written back to the configuration
    // file so they survive a restart. Without an explicit file there is
    // nowhere to persist them.
    if let Some(path) = config_path {
        control.set_config_path(path);
    }
    info!(
        version = env!("CARGO_PKG_VERSION"),
        "starting TechnitiumDNSRust"
    );

    let mut tasks: JoinSet<Result<()>> = JoinSet::new();
    tasks.spawn(async move { server.run().await.map_err(anyhow::Error::from) });

    // Secondary/stub zone refreshers and the NOTIFY sender.
    {
        let control = Arc::clone(&control);
        tasks.spawn(async move {
            control.run_zone_refreshers().await;
            Ok(())
        });
    }

    // Cluster supervisor: starts and stops the secondary sync/heartbeat when
    // the runtime role changes (promotion, step-down).
    if control.config().cluster.enabled {
        let control = Arc::clone(&control);
        tasks.spawn(async move {
            control.run_cluster_sync().await;
            Ok(())
        });
    }

    if api_enabled {
        let listener = match TcpListener::bind(api_listen).await {
            Ok(listener) => listener,
            Err(error) => {
                control.shutdown().cancel();
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                return Err(anyhow::anyhow!(error)
                    .context(format!("cannot bind API listener {api_listen}")));
            }
        };
        info!(address = %api_listen, "HTTP API listening");
        let control = Arc::clone(&control);
        tasks.spawn(async move {
            tdns_api::serve(control, listener)
                .await
                .map_err(anyhow::Error::from)
        });
    }

    // DNS-over-HTTPS/3: its own QUIC listener sharing the DoT/DoQ TLS
    // certificate and the DoH request path. Bind failures are fatal, like
    // the other listeners; a certificate load failure disables it.
    if control.config().transports.doh3_enabled {
        match tdns_api::Doh3Listener::bind(&control) {
            Ok(listener) => {
                for address in listener.local_addresses() {
                    info!(address = %address, "DoH3 listener bound");
                }
                let control = Arc::clone(&control);
                tasks.spawn(
                    async move { listener.serve(control).await.map_err(anyhow::Error::from) },
                );
            }
            Err(error) => {
                control.shutdown().cancel();
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                return Err(anyhow::Error::from(error).context("cannot bind DoH3 listener"));
            }
        }
    }

    if control.config().zones.auto_reload {
        let control = Arc::clone(&control);
        tasks.spawn(async move {
            let shutdown = control.shutdown().clone();
            let mut last = zone_dir_snapshot(control.zones().dir());
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = ticker.tick() => {}
                }
                let current = zone_dir_snapshot(control.zones().dir());
                if current == last {
                    continue;
                }
                last = current;
                match control.zones().reload_dir() {
                    Ok(report) => info!(
                        loaded = report.loaded,
                        failed = report.failed.len(),
                        "zones reloaded from disk"
                    ),
                    Err(error) => error!(%error, "zone auto-reload failed"),
                }
            }
            Ok(())
        });
    }

    // Block-list refresh loop. The interval and enabled flag are read on
    // every cycle, so changing them in the console takes effect without a
    // restart. A short sleep while disabled keeps the loop cheap.
    {
        let control = Arc::clone(&control);
        tasks.spawn(async move {
            let shutdown = control.shutdown().clone();
            let mut first = true;
            loop {
                if !first {
                    let secs = control.effective_config().blocklist.refresh_interval_secs;
                    let wait = if secs == 0 {
                        Duration::from_secs(60)
                    } else {
                        Duration::from_secs(secs)
                    };
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        _ = tokio::time::sleep(wait) => {}
                    }
                }
                first = false;
                let secs = control.effective_config().blocklist.refresh_interval_secs;
                if secs == 0 || !control.blocklist().enabled() {
                    continue;
                }
                match control.reload_blocklist().await {
                    Ok(stats) => info!(
                        rules = stats.blocked_rules,
                        errors = stats.errors.len(),
                        "block list refreshed"
                    ),
                    Err(error) => error!(%error, "block list refresh failed"),
                }
            }
            Ok(())
        });
    }

    // Delete old rotated log files (daily rotation is done by the writer).
    if let Some(dir) = log_directory(&control.config().logging) {
        let max_days = control.config().logging.max_file_days;
        let shutdown = control.shutdown().clone();
        tasks.spawn(async move {
            if max_days == 0 {
                shutdown.cancelled().await;
                return Ok(());
            }
            let mut ticker = tokio::time::interval(Duration::from_secs(6 * 60 * 60));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                cleanup_old_logs(&dir, max_days);
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = ticker.tick() => {}
                }
            }
            Ok(())
        });
    }

    // Background release check: the console shows a banner with an update
    // button when a newer GitHub release exists.
    if control.config().server.update_check {
        let control = Arc::clone(&control);
        tasks.spawn(async move {
            let shutdown = control.shutdown().clone();
            let interval =
                Duration::from_secs(control.config().server.update_check_interval_secs.max(60));
            loop {
                match tdns_core::release::check_latest(env!("CARGO_PKG_VERSION")).await {
                    Ok(info) => {
                        if info.update_available {
                            info!(
                                current = %info.current_version,
                                latest = %info.latest_version,
                                "a newer release is available"
                            );
                        } else {
                            tracing::debug!(latest = %info.latest_version, "server is up to date");
                        }
                        control.set_update_info(info);
                    }
                    Err(error) => {
                        tracing::debug!(%error, "update check failed");
                    }
                }
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = tokio::time::sleep(interval) => {}
                }
            }
            Ok(())
        });
    }

    if control.config().dhcp.enabled {
        let dhcp = DhcpServer::new(control.config().dhcp.clone(), Some(Arc::clone(&control)))?;
        control.set_dhcp_server(Arc::clone(&dhcp));
        let shutdown = control.shutdown().clone();
        tasks.spawn(async move { dhcp.run(shutdown).await.map_err(anyhow::Error::from) });
    }

    // Periodically snapshot stats and the cache (when configured). A final
    // snapshot is written after the service tasks stop, so a clean shutdown
    // never loses the counters.
    if control.config().server.stats_file.is_some()
        || control.config().cache.persist_path().is_some()
    {
        let control = Arc::clone(&control);
        tasks.spawn(async move {
            let shutdown = control.shutdown().clone();
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // The first tick completes immediately; there is nothing to save
            // before the server has answered a query.
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = ticker.tick() => {}
                }
                if let Err(error) = control.save_persisted_state().await {
                    error!(%error, "cannot persist stats/cache state");
                }
            }
            Ok(())
        });
    }

    tokio::select! {
        _ = shutdown_signal() => {
            info!("shutdown requested");
        }
        _ = async {
            match &service_shutdown {
                Some(token) => token.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        } => {
            info!("shutdown requested by the Windows service control");
        }
        joined = tasks.join_next() => {
            match joined {
                Some(Ok(Ok(()))) => info!("service stopped"),
                Some(Ok(Err(error))) => error!(%error, "service stopped with an error"),
                Some(Err(error)) => error!(%error, "service task failed"),
                None => {}
            }
        }
    }

    control.shutdown().cancel();
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok(Ok(())) => {}
            Ok(Err(error)) => error!(%error, "service stopped with an error"),
            Err(error) => error!(%error, "service task failed"),
        }
    }
    if let Err(error) = control.save_persisted_state().await {
        error!(%error, "cannot persist stats/cache state");
    }
    info!("stopped");
    Ok(())
}

fn init_logging(config: &LoggingConfig) -> Result<Option<WorkerGuard>> {
    let filter = EnvFilter::try_new(&config.level).unwrap_or_else(|_| EnvFilter::new("info"));
    let registry = tracing_subscriber::registry().with(filter);

    let (file_writer, guard) = match &config.file {
        Some(path) => {
            let (writer, guard) = file_writer(path);
            (Some(writer), Some(guard))
        }
        None => (None, None),
    };

    match (config.console, file_writer) {
        (true, Some(writer)) => {
            if config.format == LogFormat::Json {
                registry
                    .with(tracing_subscriber::fmt::layer().json())
                    .with(tracing_subscriber::fmt::layer().json().with_writer(writer))
                    .try_init()
                    .ok();
            } else {
                registry
                    .with(tracing_subscriber::fmt::layer())
                    .with(tracing_subscriber::fmt::layer().with_writer(writer))
                    .try_init()
                    .ok();
            }
        }
        (true, None) => {
            if config.format == LogFormat::Json {
                registry
                    .with(tracing_subscriber::fmt::layer().json())
                    .try_init()
                    .ok();
            } else {
                registry
                    .with(tracing_subscriber::fmt::layer())
                    .try_init()
                    .ok();
            }
        }
        (false, Some(writer)) => {
            if config.format == LogFormat::Json {
                registry
                    .with(tracing_subscriber::fmt::layer().json().with_writer(writer))
                    .try_init()
                    .ok();
            } else {
                registry
                    .with(tracing_subscriber::fmt::layer().with_writer(writer))
                    .try_init()
                    .ok();
            }
        }
        (false, None) => {}
    }
    Ok(guard)
}

/// Directory used for rotated daily log files, when logging goes to a
/// directory (a path without an extension).
fn log_directory(config: &LoggingConfig) -> Option<PathBuf> {
    config
        .file
        .as_ref()
        .filter(|path| path.extension().is_none())
        .cloned()
}

/// Remove rotated `tdns.log*` files whose modification time is older than
/// `max_days`. The active log is never removed.
fn cleanup_old_logs(dir: &Path, max_days: u32) {
    if max_days == 0 {
        return;
    }
    let Some(cutoff) =
        std::time::SystemTime::now().checked_sub(Duration::from_secs(u64::from(max_days) * 86_400))
    else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with("tdns.log") {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if !metadata.is_file() {
            continue;
        }
        let Ok(modified) = metadata.modified() else {
            continue;
        };
        if modified < cutoff {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Snapshot of zone files (path, size, mtime) used to detect on-disk changes.
fn zone_dir_snapshot(dir: &Path) -> Vec<(PathBuf, u64, u64)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut snapshot: Vec<(PathBuf, u64, u64)> = entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().extension().and_then(|ext| ext.to_str()) == Some("zone"))
        .filter_map(|entry| {
            let path = entry.path();
            let metadata = entry.metadata().ok()?;
            let modified = metadata
                .modified()
                .ok()?
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64;
            Some((path, metadata.len(), modified))
        })
        .collect();
    snapshot.sort();
    snapshot
}

fn file_writer(path: &Path) -> (tracing_appender::non_blocking::NonBlocking, WorkerGuard) {
    let appender = if path.extension().is_some() {
        let directory = path.parent().unwrap_or_else(|| Path::new("."));
        let _ = std::fs::create_dir_all(directory);
        let filename = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "tdns.log".into());
        tracing_appender::rolling::never(directory, filename)
    } else {
        let _ = std::fs::create_dir_all(path);
        tracing_appender::rolling::daily(path, "tdns.log")
    };
    tracing_appender::non_blocking(appender)
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = terminate.recv() => {}
                }
            }
            Err(error) => {
                error!(%error, "cannot install SIGTERM handler; waiting for Ctrl+C");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Minimal HTTP/1.1 health check so the container image needs no curl.
async fn healthcheck(url: &str) -> Result<()> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| anyhow::anyhow!("only http:// health URLs are supported, got {url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        bail!("health URL has no host: {url}");
    }

    let exchange = async {
        let mut stream = TcpStream::connect(authority)
            .await
            .with_context(|| format!("cannot connect to {authority}"))?;
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: tdns-healthcheck\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;
        let mut response = String::new();
        stream.read_to_string(&mut response).await?;
        Ok::<String, anyhow::Error>(response)
    };

    let response = tokio::time::timeout(Duration::from_secs(5), exchange)
        .await
        .map_err(|_| anyhow::anyhow!("health check timed out"))??;
    let status = response.lines().next().unwrap_or_default();
    if status.contains(" 200 ") {
        Ok(())
    } else {
        bail!("health check failed: {status}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zone_snapshot_detects_changes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("example.com.zone");
        std::fs::write(&file, "$ORIGIN example.com.\n").unwrap();
        let first = zone_dir_snapshot(dir.path());
        assert_eq!(first.len(), 1);

        std::fs::write(&file, "$ORIGIN example.com.\nwww IN A 192.0.2.1\n").unwrap();
        let second = zone_dir_snapshot(dir.path());
        assert_ne!(first, second);
        assert_eq!(second[0].0, file);
    }
}
