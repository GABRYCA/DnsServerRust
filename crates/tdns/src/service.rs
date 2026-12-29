//! Windows service management (`tdns service ...`).
//!
//! On Windows the binary can register itself with the Service Control
//! Manager, run under it (`service run`, invoked by the SCM), and be
//! started, stopped and queried from the command line. On other platforms
//! the subcommand exists for CLI consistency but only reports that service
//! management is Windows-only (systemd/Docker are the supported
//! supervisors there).

use std::path::Path;
#[cfg(any(windows, test))]
use std::path::PathBuf;

#[cfg(any(windows, test))]
use anyhow::Context;
use anyhow::{Result, bail};
use clap::{Subcommand, ValueEnum};
#[cfg(any(windows, test))]
use std::ffi::OsString;
#[cfg(any(windows, test))]
use tdns_core::config::Config;

/// Default service name registered with the Service Control Manager.
pub const DEFAULT_SERVICE_NAME: &str = "tdns";
/// Default display name shown in the Windows services list.
pub const DEFAULT_DISPLAY_NAME: &str = "TechnitiumDNSRust";
/// Default service description.
const DEFAULT_DESCRIPTION: &str = "TechnitiumDNSRust DNS server";

/// When the installed service starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ServiceStartMode {
    /// Start automatically when Windows starts.
    Auto,
    /// Start only when requested.
    Manual,
    /// Installed but disabled.
    Disabled,
}

/// `tdns service ...` actions.
#[derive(Debug, Clone, Subcommand)]
pub enum ServiceAction {
    /// Install the service (requires an elevated Administrator prompt).
    Install {
        /// Service name registered with the Service Control Manager.
        #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
        name: String,
        /// Display name shown in the services list.
        #[arg(long, default_value = DEFAULT_DISPLAY_NAME)]
        display_name: String,
        /// Description shown in the services list.
        #[arg(long, default_value = DEFAULT_DESCRIPTION)]
        description: String,
        /// When the service starts.
        #[arg(long, value_enum, default_value_t = ServiceStartMode::Auto)]
        start: ServiceStartMode,
    },
    /// Stop and remove the service (requires an elevated Administrator prompt).
    Uninstall {
        /// Service name registered with the Service Control Manager.
        #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
        name: String,
    },
    /// Start the installed service.
    Start {
        /// Service name registered with the Service Control Manager.
        #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
        name: String,
    },
    /// Stop the installed service gracefully.
    Stop {
        /// Service name registered with the Service Control Manager.
        #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
        name: String,
    },
    /// Restart the installed service.
    Restart {
        /// Service name registered with the Service Control Manager.
        #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
        name: String,
    },
    /// Print the service state and process id.
    Status {
        /// Service name registered with the Service Control Manager.
        #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
        name: String,
    },
    /// Run as a Windows service; invoked by the Service Control Manager.
    #[command(hide = true)]
    Run {
        /// Service name registered with the Service Control Manager.
        #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
        name: String,
    },
}

/// Command-line arguments the SCM passes when it starts the service.
///
/// The configuration path comes first so the global `--config` option is
/// parsed before the subcommand; `run` then runs the server with the SCM
/// shutdown token wired into the control handler.
#[cfg(any(windows, test))]
fn launch_arguments(name: &str, config: &Path) -> Vec<OsString> {
    vec![
        OsString::from("--config"),
        config.as_os_str().to_os_string(),
        OsString::from("service"),
        OsString::from("run"),
        OsString::from("--name"),
        OsString::from(name),
    ]
}

/// Validate a service name for the SCM (non-empty, <= 256 chars, no slashes).
#[cfg(any(windows, test))]
fn validate_name(name: &str) -> Result<()> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        bail!("service name must not be empty");
    }
    if trimmed.len() > 256 {
        bail!("service name must not exceed 256 characters");
    }
    if trimmed.contains(['/', '\\']) {
        bail!("service name must not contain slashes");
    }
    Ok(())
}

/// Resolve the configuration path embedded into the service image path.
///
/// The SCM starts services with `C:\Windows\System32` as the working
/// directory, so relative data paths in the configuration (zones, auth file,
/// stats, cache snapshot) must be anchored at an absolute configuration
/// location. The configuration is validated here so a typo is reported at
/// install time, not when the service fails to start.
#[cfg(any(windows, test))]
fn resolve_config(config: Option<&Path>) -> Result<PathBuf> {
    let Some(path) = config else {
        bail!(
            "service install requires --config <path> so the service knows which configuration to load"
        );
    };
    let absolute = std::fs::canonicalize(path)
        .with_context(|| format!("cannot resolve configuration file {}", path.display()))?;
    let config = Config::load(Some(&absolute))?;
    if config.server.listen.is_empty() {
        bail!("configuration has no DNS listeners configured");
    }
    Ok(absolute)
}

/// Dispatch a `tdns service ...` action from the normal CLI path.
#[cfg(windows)]
pub fn run_action(action: ServiceAction, config: Option<&Path>) -> Result<()> {
    match action {
        ServiceAction::Install {
            name,
            display_name,
            description,
            start,
        } => platform::install(&name, &display_name, &description, start, config),
        ServiceAction::Uninstall { name } => platform::uninstall(&name),
        ServiceAction::Start { name } => platform::start(&name),
        ServiceAction::Stop { name } => platform::stop(&name),
        ServiceAction::Restart { name } => {
            platform::stop(&name)?;
            platform::start(&name)
        }
        ServiceAction::Status { name } => platform::status(&name),
        ServiceAction::Run { .. } => bail!(
            "`service run` must be launched by the Windows Service Control Manager; \
             use `tdns serve` for a foreground server"
        ),
    }
}

/// Dispatch a `tdns service ...` action from the normal CLI path.
#[cfg(not(windows))]
pub fn run_action(_action: ServiceAction, _config: Option<&Path>) -> Result<()> {
    bail!(
        "Windows service management is only available on Windows; \
         on this platform use systemd, Docker or another supervisor with `tdns serve`"
    )
}

/// Entry point for `tdns service run`: hand the process to the SCM
/// dispatcher, which calls back into [`service_main`] on its own thread.
#[cfg(windows)]
pub fn run_dispatcher(name: String, config: Option<PathBuf>) -> Result<()> {
    platform::run_dispatcher(name, config)
}

#[cfg(windows)]
mod platform {
    use std::{
        sync::{Arc, OnceLock},
        time::{Duration, Instant},
    };

    use windows_service::{
        define_windows_service,
        service::{
            ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
            ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
            ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
        service_dispatcher,
        service_manager::{ServiceManager, ServiceManagerAccess},
    };

    use super::*;

    /// How long `start`/`stop`/`uninstall` wait for the SCM state change.
    const WAIT_TIMEOUT: Duration = Duration::from_secs(45);
    const POLL_INTERVAL: Duration = Duration::from_millis(200);

    /// The service name and configuration passed through the dispatcher to
    /// the SCM-created service thread.
    static RUN_NAME: OnceLock<String> = OnceLock::new();
    static RUN_CONFIG: OnceLock<Option<PathBuf>> = OnceLock::new();

    define_windows_service!(ffi_service_main, service_main);

    fn service_main(_arguments: Vec<OsString>) {
        if let Err(error) = run_service() {
            tracing::error!(%error, "Windows service stopped with an error");
            // The service may have failed before logging was initialised.
            eprintln!("tdns service error: {error:#}");
        }
    }

    fn error_code(error: &windows_service::Error) -> Option<i32> {
        match error {
            windows_service::Error::Winapi(io) => io.raw_os_error(),
            _ => None,
        }
    }

    fn with_elevation_hint(
        action: &str,
        name: &str,
        error: windows_service::Error,
    ) -> anyhow::Error {
        let detail = anyhow::Error::new(error);
        let hint = match detail
            .chain()
            .find_map(|cause| cause.downcast_ref::<std::io::Error>())
        {
            // ERROR_ACCESS_DENIED
            Some(io) if io.raw_os_error() == Some(5) => {
                " (run from an elevated Administrator prompt)"
            }
            _ => "",
        };
        anyhow::anyhow!("cannot {action} service {name:?}{hint}: {detail:#}")
    }

    fn open_manager(access: ServiceManagerAccess, action: &str) -> Result<ServiceManager> {
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | access)
            .map_err(|error| {
                let detail = anyhow::Error::new(error);
                let hint = match detail
                    .chain()
                    .find_map(|cause| cause.downcast_ref::<std::io::Error>())
                {
                    Some(io) if io.raw_os_error() == Some(5) => {
                        " (run from an elevated Administrator prompt)"
                    }
                    _ => "",
                };
                anyhow::anyhow!(
                    "cannot open the Service Control Manager to {action}{hint}: {detail:#}"
                )
            })
    }

    fn start_type(mode: ServiceStartMode) -> ServiceStartType {
        match mode {
            ServiceStartMode::Auto => ServiceStartType::AutoStart,
            ServiceStartMode::Manual => ServiceStartType::OnDemand,
            ServiceStartMode::Disabled => ServiceStartType::Disabled,
        }
    }

    fn state_label(state: ServiceState) -> &'static str {
        match state {
            ServiceState::Stopped => "stopped",
            ServiceState::StartPending => "start-pending",
            ServiceState::StopPending => "stop-pending",
            ServiceState::Running => "running",
            ServiceState::ContinuePending => "continue-pending",
            ServiceState::PausePending => "pause-pending",
            ServiceState::Paused => "paused",
        }
    }

    fn wait_for_state(
        service: &windows_service::service::Service,
        name: &str,
        wanted: ServiceState,
    ) -> Result<()> {
        let deadline = Instant::now() + WAIT_TIMEOUT;
        loop {
            let status = service
                .query_status()
                .map_err(|error| with_elevation_hint("query", name, error))?;
            if status.current_state == wanted {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!(
                    "timed out after {}s waiting for service {name:?} to become {} (still {})",
                    WAIT_TIMEOUT.as_secs(),
                    state_label(wanted),
                    state_label(status.current_state)
                );
            }
            std::thread::sleep(POLL_INTERVAL);
        }
    }

    pub fn install(
        name: &str,
        display_name: &str,
        description: &str,
        start: ServiceStartMode,
        config: Option<&Path>,
    ) -> Result<()> {
        validate_name(name)?;
        if display_name.trim().is_empty() {
            bail!("service display name must not be empty");
        }
        if description.trim().is_empty() {
            bail!("service description must not be empty");
        }
        let config_path = resolve_config(config)?;
        let executable = std::env::current_exe()
            .context("cannot determine the tdns executable path")?
            .canonicalize()
            .unwrap_or_else(|_| std::env::current_exe().unwrap_or_default());

        let manager = open_manager(ServiceManagerAccess::CREATE_SERVICE, "install")?;
        if manager
            .open_service(name, ServiceAccess::QUERY_STATUS)
            .is_ok()
        {
            bail!(
                "service {name:?} already exists; run `tdns service uninstall --name {name}` first"
            );
        }

        let info = ServiceInfo {
            name: OsString::from(name),
            display_name: OsString::from(display_name),
            service_type: ServiceType::OWN_PROCESS,
            start_type: start_type(start),
            error_control: ServiceErrorControl::Normal,
            executable_path: executable.clone(),
            launch_arguments: launch_arguments(name, &config_path),
            dependencies: vec![],
            account_name: None,
            account_password: None,
        };
        let service = manager
            .create_service(
                &info,
                ServiceAccess::CHANGE_CONFIG | ServiceAccess::QUERY_STATUS,
            )
            .map_err(|error| with_elevation_hint("create", name, error))?;
        service
            .set_description(description)
            .map_err(|error| with_elevation_hint("configure", name, error))?;
        // Restart on failure, including a clean non-zero exit after a console
        // restart or self-update, so `POST /api/restart` comes back up.
        service
            .set_failure_actions_on_non_crash_failures(true)
            .map_err(|error| with_elevation_hint("configure", name, error))?;
        service
            .update_failure_actions(ServiceFailureActions {
                reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
                reboot_msg: None,
                command: None,
                actions: Some(vec![
                    ServiceAction {
                        action_type: ServiceActionType::Restart,
                        delay: Duration::from_secs(5),
                    },
                    ServiceAction {
                        action_type: ServiceActionType::Restart,
                        delay: Duration::from_secs(5),
                    },
                    ServiceAction {
                        action_type: ServiceActionType::Restart,
                        delay: Duration::from_secs(10),
                    },
                ]),
            })
            .map_err(|error| with_elevation_hint("configure", name, error))?;

        println!("installed service {name:?} ({display_name})");
        println!("  executable: {}", executable.display());
        println!("  configuration: {}", config_path.display());
        println!(
            "  start type: {}",
            match start {
                ServiceStartMode::Auto => "auto",
                ServiceStartMode::Manual => "manual",
                ServiceStartMode::Disabled => "disabled",
            }
        );
        println!("start it with: tdns service start --name {name}");
        Ok(())
    }

    pub fn uninstall(name: &str) -> Result<()> {
        let manager = open_manager(ServiceManagerAccess::empty(), "uninstall")?;
        let service = manager
            .open_service(
                name,
                ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
            )
            .map_err(|error| with_elevation_hint("open", name, error))?;
        let status = service
            .query_status()
            .map_err(|error| with_elevation_hint("query", name, error))?;
        if status.current_state != ServiceState::Stopped {
            let _ = service.stop();
            wait_for_state(&service, name, ServiceState::Stopped)?;
        }
        service
            .delete()
            .map_err(|error| with_elevation_hint("delete", name, error))?;
        println!("uninstalled service {name:?}");
        Ok(())
    }

    pub fn start(name: &str) -> Result<()> {
        let manager = open_manager(ServiceManagerAccess::empty(), "start")?;
        let service = manager
            .open_service(name, ServiceAccess::START | ServiceAccess::QUERY_STATUS)
            .map_err(|error| with_elevation_hint("open", name, error))?;
        let status = service
            .query_status()
            .map_err(|error| with_elevation_hint("query", name, error))?;
        match status.current_state {
            ServiceState::Running => {
                println!("service {name:?} is already running");
                return Ok(());
            }
            ServiceState::StartPending => {
                wait_for_state(&service, name, ServiceState::Running)?;
                println!("started service {name:?}");
                return Ok(());
            }
            ServiceState::StopPending => {
                wait_for_state(&service, name, ServiceState::Stopped)?;
            }
            _ => {}
        }
        let no_arguments: [OsString; 0] = [];
        if let Err(error) = service.start(&no_arguments) {
            match error_code(&error) {
                // ERROR_SERVICE_ALREADY_RUNNING
                Some(1056) => {
                    println!("service {name:?} is already running");
                    return Ok(());
                }
                // ERROR_SERVICE_DISABLED
                Some(1058) => bail!(
                    "service {name:?} is disabled; reinstall it with --start manual or --start auto"
                ),
                _ => return Err(with_elevation_hint("start", name, error)),
            }
        }
        wait_for_state(&service, name, ServiceState::Running)?;
        println!("started service {name:?}");
        Ok(())
    }

    pub fn stop(name: &str) -> Result<()> {
        let manager = open_manager(ServiceManagerAccess::empty(), "stop")?;
        let service = manager
            .open_service(name, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)
            .map_err(|error| with_elevation_hint("open", name, error))?;
        let status = service
            .query_status()
            .map_err(|error| with_elevation_hint("query", name, error))?;
        if status.current_state == ServiceState::Stopped {
            println!("service {name:?} is already stopped");
            return Ok(());
        }
        if status.current_state != ServiceState::StopPending
            && let Err(error) = service.stop()
        {
            match error_code(&error) {
                // ERROR_SERVICE_NOT_ACTIVE: raced with a stop/exit.
                Some(1062) => {}
                _ => return Err(with_elevation_hint("stop", name, error)),
            }
        }
        wait_for_state(&service, name, ServiceState::Stopped)?;
        println!("stopped service {name:?}");
        Ok(())
    }

    pub fn status(name: &str) -> Result<()> {
        let manager = open_manager(ServiceManagerAccess::empty(), "query")?;
        let service = manager
            .open_service(name, ServiceAccess::QUERY_STATUS)
            .map_err(|error| with_elevation_hint("open", name, error))?;
        let status = service
            .query_status()
            .map_err(|error| with_elevation_hint("query", name, error))?;
        match status.process_id {
            Some(pid) => println!(
                "service {name:?}: {} (pid {pid})",
                state_label(status.current_state)
            ),
            None => println!("service {name:?}: {}", state_label(status.current_state)),
        }
        Ok(())
    }

    pub fn run_dispatcher(name: String, config: Option<PathBuf>) -> Result<()> {
        let _ = RUN_NAME.set(name.clone());
        let _ = RUN_CONFIG.set(config);
        service_dispatcher::start(&name, ffi_service_main).map_err(|error| {
            let detail = anyhow::Error::new(error);
            anyhow::anyhow!(
                "cannot run as a Windows service ({detail:#}). \
                 `service run` is launched by the Service Control Manager; \
                 use `tdns serve` for a foreground server"
            )
        })
    }

    fn run_service() -> Result<()> {
        let name = RUN_NAME
            .get()
            .cloned()
            .unwrap_or_else(|| DEFAULT_SERVICE_NAME.to_owned());
        let config = RUN_CONFIG.get().cloned().flatten();
        if let Some(path) = &config
            && let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            // The SCM starts services in C:\Windows\System32; anchor relative
            // data paths (zones, auth file, stats, cache) at the configuration
            // directory so they do not land in System32.
            std::env::set_current_dir(parent).with_context(|| {
                format!("cannot enter configuration directory {}", parent.display())
            })?;
        }

        let shutdown = tokio_util::sync::CancellationToken::new();
        let status_slot: Arc<OnceLock<ServiceStatusHandle>> = Arc::new(OnceLock::new());
        let handler_token = shutdown.clone();
        let handler_slot = Arc::clone(&status_slot);
        let event_handler = move |control_event| match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                if let Some(handle) = handler_slot.get() {
                    let _ = handle.set_service_status(ServiceStatus {
                        service_type: ServiceType::OWN_PROCESS,
                        current_state: ServiceState::StopPending,
                        controls_accepted: ServiceControlAccept::empty(),
                        exit_code: ServiceExitCode::NO_ERROR,
                        checkpoint: 1,
                        wait_hint: Duration::from_secs(15),
                        process_id: None,
                    });
                }
                handler_token.cancel();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let status_handle =
            service_control_handler::register(&name, event_handler).map_err(|error| {
                anyhow::anyhow!("cannot register the service control handler: {error}")
            })?;
        let _ = status_slot.set(status_handle);
        status_handle
            .set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: ServiceState::Running,
                controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                exit_code: ServiceExitCode::NO_ERROR,
                checkpoint: 0,
                wait_hint: Duration::default(),
                process_id: None,
            })
            .map_err(|error| {
                anyhow::anyhow!("cannot report the running service status: {error}")
            })?;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .context("cannot start the Tokio runtime")?;
        let result = runtime.block_on(crate::serve(config.as_deref(), Some(shutdown.clone())));
        let exit_code = match &result {
            Ok(()) => ServiceExitCode::NO_ERROR,
            Err(_) => ServiceExitCode::Win32(1),
        };
        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code,
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_arguments_carry_name_and_config() {
        let args = launch_arguments("my-service", Path::new(r"C:\Program Files\tdns\tdns.toml"));
        let rendered: Vec<String> = args
            .iter()
            .map(|value| value.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            rendered,
            vec![
                "--config",
                r"C:\Program Files\tdns\tdns.toml",
                "service",
                "run",
                "--name",
                "my-service",
            ]
        );
    }

    #[test]
    fn service_names_are_validated() {
        assert!(validate_name("tdns").is_ok());
        assert!(validate_name("tdns-test_1").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name("   ").is_err());
        assert!(validate_name("bad/name").is_err());
        assert!(validate_name("bad\\name").is_err());
        assert!(validate_name(&"x".repeat(257)).is_err());
    }

    #[test]
    fn install_requires_a_configuration_file() {
        let error = resolve_config(None).expect_err("no config must be refused");
        assert!(error.to_string().contains("--config"));
    }
}
