//! HTTP API and web console for TechnitiumDNSRust.
//!
//! The API is built on [`axum`] and exposes:
//!
//! - a JSON management API under `/api` (bearer-token authenticated),
//! - a DNS-over-HTTPS endpoint at `/dns-query` (RFC 8484),
//! - Prometheus metrics at `/metrics`,
//! - an embedded single-page web console at `/`.
//!
//! The only state shared with the DNS engine is
//! [`tdns_core::control::ServerControl`], which is cheap to clone behind an
//! [`Arc`].

// The compatibility settings document is one large `json!` literal.
#![recursion_limit = "256"]

mod admin;
mod apps;
mod cluster;
mod compat;
mod dhcp;
mod doh;
mod doh3;
mod error;
mod listener;
mod public;
mod request;
mod sso;
mod status;
mod stress;
mod util;
mod zones;

use std::{net::SocketAddr, sync::Arc};

use axum::{
    Router,
    extract::DefaultBodyLimit,
    middleware,
    routing::{delete, get, patch, post, put},
    serve::ListenerExt,
};
use tdns_core::control::ServerControl;
use tokio::sync::Semaphore;
use tower::{ServiceBuilder, limit::ConcurrencyLimitLayer};
use tower_http::trace::TraceLayer;

pub use doh3::Doh3Listener;
pub use error::ApiError;

/// Largest body accepted by the JSON API (zone imports can be large).
const API_BODY_LIMIT: usize = 8 * 1024 * 1024;

/// Shared state for every HTTP handler.
#[derive(Debug, Clone)]
pub struct ApiState {
    control: Arc<ServerControl>,
    /// Bounds concurrent Argon2 verifications so a login flood cannot burn
    /// every CPU and all the password-hashing memory at once.
    login_limit: Arc<Semaphore>,
    /// Tickets and connection bounds for the browser stress test.
    stress: Arc<stress::StressState>,
}

impl ApiState {
    pub fn new(control: Arc<ServerControl>) -> Self {
        Self {
            control,
            login_limit: Arc::new(Semaphore::new(2)),
            stress: Arc::new(stress::StressState::new()),
        }
    }

    fn control(&self) -> &ServerControl {
        &self.control
    }

    fn control_arc(&self) -> Arc<ServerControl> {
        Arc::clone(&self.control)
    }

    fn login_limit(&self) -> Arc<Semaphore> {
        Arc::clone(&self.login_limit)
    }
}

/// Build the complete HTTP application.
///
/// The returned router expects `ConnectInfo<SocketAddr>` to be provided by the
/// server so that client addresses are available to handlers.
pub fn router(state: ApiState) -> Router {
    let mut protected = Router::new()
        .route("/api/logout", post(admin::logout))
        .route("/api/dashboard/stats", get(status::dashboard_stats))
        .route(
            "/api/settings",
            get(status::settings).post(status::update_settings),
        )
        .route("/api/settings/backup", get(status::settings_backup))
        .route("/api/settings/restore", post(status::settings_restore))
        .route("/api/zones", get(zones::list).post(zones::create))
        .route(
            "/api/zones/{zone}",
            get(zones::detail).delete(zones::delete),
        )
        .route(
            "/api/zones/{zone}/records",
            get(zones::records)
                .post(zones::add_record)
                .delete(zones::remove_record),
        )
        .route("/api/zones/{zone}/export", get(zones::export))
        .route("/api/zones/{zone}/import", post(zones::import))
        .route("/api/zones/{zone}/dnssec", get(zones::dnssec_status))
        .route("/api/zones/{zone}/dnssec/sign", post(zones::dnssec_sign))
        .route(
            "/api/zones/{zone}/dnssec/nsec3",
            post(zones::dnssec_convert_nsec3),
        )
        .route(
            "/api/zones/{zone}/dnssec/nsec",
            post(zones::dnssec_convert_nsec),
        )
        .route(
            "/api/zones/{zone}/dnssec/unsigned",
            post(zones::dnssec_unsigned),
        )
        .route(
            "/api/zones/{zone}/dnssec/rollover",
            get(zones::dnssec_rollover_status)
                .post(zones::dnssec_rollover_start)
                .delete(zones::dnssec_rollover_abort),
        )
        .route(
            "/api/zones/{zone}/dnssec/rollover/switch",
            post(zones::dnssec_rollover_switch),
        )
        .route(
            "/api/zones/{zone}/dnssec/rollover/retire",
            post(zones::dnssec_rollover_retire),
        )
        .route("/api/zones/{zone}/enable", post(zones::enable))
        .route("/api/zones/{zone}/disable", post(zones::disable))
        .route("/api/zones/{zone}/resync", post(zones::resync))
        .route("/api/zones/{zone}/clone", post(zones::clone))
        .route("/api/zones/{zone}/convert", post(zones::convert))
        .route("/api/blocklist", get(admin::blocklist))
        .route("/api/blocklist/reload", post(admin::reload_blocklist))
        .route("/api/update", get(status::update_info))
        .route("/api/update/apply", post(status::update_apply))
        .route("/api/restart", post(status::restart))
        .route("/api/apps", get(apps::list))
        .route("/api/apps/reload", post(apps::reload))
        .route("/api/apps/install", post(apps::install))
        .route("/api/apps/{name}", delete(apps::delete))
        .route(
            "/api/apps/{name}/config",
            get(apps::get_config).put(apps::put_config),
        )
        .route(
            "/api/dhcp/scopes",
            get(dhcp::list_scopes).post(dhcp::upsert_scope),
        )
        .route(
            "/api/dhcp/scopes/{name}",
            put(dhcp::update_scope).delete(dhcp::delete_scope),
        )
        .route("/api/dhcp/leases", get(dhcp::list_leases))
        .route("/api/dhcp/leases/release", post(dhcp::release_lease))
        .route(
            "/api/auth/token",
            post(admin::create_token).delete(admin::revoke_token),
        )
        .route("/api/auth/password", post(admin::change_password))
        .route("/api/auth/2fa", get(admin::two_factor_status))
        .route(
            "/api/auth/2fa/initialize",
            post(admin::initialize_two_factor),
        )
        .route("/api/auth/2fa/enable", post(admin::enable_two_factor))
        .route("/api/auth/2fa/disable", post(admin::disable_two_factor))
        .route(
            "/api/users/{username}/2fa/disable",
            post(admin::reset_user_two_factor),
        )
        .route(
            "/api/users",
            get(admin::list_users).post(admin::create_user),
        )
        .route(
            "/api/users/{username}",
            patch(admin::update_user).delete(admin::delete_user),
        )
        .route("/api/sessions", get(admin::list_sessions))
        .route("/api/sessions/{id}", delete(admin::delete_session))
        .route(
            "/api/users/{username}/password",
            post(admin::set_user_password),
        )
        .route("/api/users/{username}/groups", post(admin::set_user_groups))
        .route(
            "/api/groups",
            get(admin::list_groups).post(admin::create_group),
        )
        .route(
            "/api/groups/{name}",
            get(admin::get_group)
                .patch(admin::patch_group)
                .delete(admin::delete_group),
        )
        .route("/api/dnsClient/resolve", get(admin::resolve))
        .route("/api/stress/ticket", post(stress::ticket))
        .route("/metrics", get(status::metrics));

    // Cluster endpoints exist only when clustering is enabled; disabled
    // deployments keep the old route set (and its 404s). The notify receiver
    // authenticates itself: the shared cluster token is not in the local auth
    // file, so it cannot go through `require_auth`.
    let mut cluster_notify = Router::new();
    if state.control().config().cluster.enabled {
        protected = protected.merge(cluster::routes());
        cluster_notify = cluster_notify.merge(cluster::notify_routes());
    }
    let protected = protected
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            request::require_auth,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            request::enforce_secondary_read_only,
        ));
    // Compatibility routes authenticate themselves (Bearer or `token`
    // parameter) but still obey the read-only secondary guard.
    let compat = compat::routes().route_layer(middleware::from_fn_with_state(
        state.clone(),
        request::enforce_secondary_read_only,
    ));

    Router::new()
        .route("/", get(public::index))
        .route("/health", get(public::health))
        // Authenticated by a single-use ticket in the query string: browsers
        // cannot attach an Authorization header to a WebSocket upgrade.
        .route("/api/stress/stream", get(stress::stream))
        .route("/api/status", get(status::status).post(status::status))
        .route(
            "/api/login",
            post(public::login).layer(DefaultBodyLimit::max(4 * 1024)),
        )
        .merge(sso::routes())
        .route(
            "/dns-query",
            get(doh::query_get)
                .post(doh::query_post)
                .layer(DefaultBodyLimit::max(65_535)),
        )
        .merge(compat)
        .merge(cluster_notify)
        .merge(protected)
        .fallback(not_found)
        .layer(middleware::from_fn(request::security_headers))
        // Log only the path: query strings can carry credentials or tokens.
        .layer(TraceLayer::new_for_http().make_span_with(
            |request: &axum::http::Request<axum::body::Body>| {
                tracing::debug_span!(
                    "request",
                    method = %request.method(),
                    path = %request.uri().path(),
                )
            },
        ))
        .layer(ServiceBuilder::new().layer(ConcurrencyLimitLayer::new(1024)))
        .layer(DefaultBodyLimit::max(API_BODY_LIMIT))
        .with_state(state)
}

async fn not_found() -> ApiError {
    ApiError::not_found("not found")
}

/// Serve the API on `listener` until the server's shutdown token is cancelled.
pub async fn serve(
    control: Arc<ServerControl>,
    listener: tokio::net::TcpListener,
) -> std::io::Result<()> {
    let state = ApiState::new(control);
    let shutdown = state.control().shutdown().clone();
    let listener = listener::LimitedListener::new(listener).tap_io(|_| {});
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move { shutdown.cancelled().await })
    .await
}
