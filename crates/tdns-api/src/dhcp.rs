//! DHCPv4 scope and lease management routes.

use axum::{
    Json,
    extract::{Extension, State},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tdns_core::{
    auth::{Permissions, Principal, Section},
    config::DhcpScopeConfig,
    dhcp::Lease,
};

use crate::{
    ApiState,
    error::ApiError,
    request::{ApiJson, require},
};

/// `GET /api/dhcp/scopes` - configured scopes, even while DHCP is disabled.
pub async fn list_scopes(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::DhcpServer, Permissions::VIEW)?;
    let dhcp = &state.control().config().dhcp;
    Ok(Json(json!({
        "enabled": dhcp.enabled,
        "scopes": dhcp.scopes.iter().map(scope_json).collect::<Vec<_>>(),
    })))
}

fn scope_json(scope: &DhcpScopeConfig) -> Value {
    json!({
        "name": scope.name,
        "enabled": scope.enabled,
        "bind": scope.bind,
        "starting_address": scope.starting_address,
        "ending_address": scope.ending_address,
        "subnet_mask": scope.subnet_mask,
        "lease_time_secs": scope.lease_time_secs,
        "domain_name": scope.domain_name,
        "dns_servers": scope.dns_servers,
        "router": scope.router,
        "static_routes": scope.static_routes,
        "domain_search_list": scope.domain_search_list,
        "exclusions": scope.exclusions,
        "reservations": scope.reservations,
        "allow_only_reserved_leases": scope.allow_only_reserved_leases,
        "dns_updates": scope.dns_updates,
        "dns_ttl": scope.dns_ttl,
        "dns_zone": scope.dns_zone,
    })
}

/// `GET /api/dhcp/leases` - current leases; empty when no DHCP server runs.
pub async fn list_leases(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::DhcpServer, Permissions::VIEW)?;
    let leases = state
        .control()
        .dhcp_server()
        .map(|server| server.leases())
        .unwrap_or_default();
    Ok(Json(json!({
        "leases": leases.iter().map(lease_json).collect::<Vec<_>>(),
    })))
}

fn lease_json(lease: &Lease) -> Value {
    json!({
        "client_key": lease.client_key,
        "mac": mac_string(lease.mac),
        "ip": lease.ip,
        "hostname": lease.hostname,
        "expires_unix": lease.expires_unix,
    })
}

fn mac_string(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|octet| format!("{octet:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[derive(Debug, Deserialize)]
pub struct ReleaseLease {
    client_key: String,
}

/// `POST /api/dhcp/leases/release` - drop a lease and its DNS records.
pub async fn release_lease(
    State(state): State<ApiState>,
    Extension(principal): Extension<Principal>,
    ApiJson(body): ApiJson<ReleaseLease>,
) -> Result<Json<Value>, ApiError> {
    require(&principal, Section::DhcpServer, Permissions::MODIFY)?;
    let server = state
        .control()
        .dhcp_server()
        .ok_or_else(|| ApiError::service_unavailable("DHCP server not running"))?;
    if server.release_by_client_key(&body.client_key).await {
        Ok(Json(json!({ "released": true })))
    } else {
        Err(ApiError::not_found(format!(
            "no lease for client key {:?}",
            body.client_key
        )))
    }
}
