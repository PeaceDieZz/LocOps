use std::sync::Arc;

use locops_core::domain::app_error::AppError;
use locops_core::domain::helper::FirewallProfile;

use super::handlers::*;

#[tauri::command]
pub async fn firewall_get_gateway_ports_status(
    service: tauri::State<'_, Arc<NativeFirewallService>>,
    provider: tauri::State<'_, Arc<locops_gateway::caddy::CaddyGatewayProvider>>,
) -> Result<GatewayPortsStatus, AppError> {
    let svc = service.inner().clone();
    let prov = provider.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let caddy_bin = prov.discover_caddy().binary_path;
        handle_get_gateway_ports_status_with_caddy(&svc, caddy_bin.as_deref())
    })
    .await
    .map_err(|e| AppError::internal(format!("task join error: {e}")))?
}

#[tauri::command]
pub async fn firewall_open_gateway_ports(
    profile: Option<String>,
    profiles: Option<Vec<String>>,
    service: tauri::State<'_, Arc<NativeFirewallService>>,
    provider: tauri::State<'_, Arc<locops_gateway::caddy::CaddyGatewayProvider>>,
) -> Result<GatewayPortsStatus, AppError> {
    let svc = service.inner().clone();
    let prov = provider.inner().clone();
    let target_profiles = match profiles {
        Some(list) if !list.is_empty() => Some(parse_firewall_profiles(&list, profile.as_deref())),
        _ => profile.as_deref().map(|raw| {
            FirewallProfile::normalize_list(&[], Some(parse_firewall_profile(Some(raw))))
        }),
    };
    let res = tauri::async_runtime::spawn_blocking(move || {
        let caddy_bin = prov.discover_caddy().binary_path;
        handle_open_gateway_ports_with_profiles(&svc, target_profiles, caddy_bin.as_deref())
    })
    .await
    .map_err(|e| AppError::internal(format!("task join error: {e}")))?;
    if let Err(ref err) = res {
        tracing::warn!(error = %err.message, "firewall_open_gateway_ports failed");
    }
    res
}

#[tauri::command]
pub async fn firewall_close_gateway_ports(
    service: tauri::State<'_, Arc<NativeFirewallService>>,
    provider: tauri::State<'_, Arc<locops_gateway::caddy::CaddyGatewayProvider>>,
) -> Result<GatewayPortsStatus, AppError> {
    let svc = service.inner().clone();
    let prov = provider.inner().clone();
    let res = tauri::async_runtime::spawn_blocking(move || {
        let caddy_bin = prov.discover_caddy().binary_path;
        handle_close_gateway_ports_with_caddy(&svc, caddy_bin.as_deref())
    })
    .await
    .map_err(|e| AppError::internal(format!("task join error: {e}")))?;
    if let Err(ref err) = res {
        tracing::warn!(error = %err.message, "firewall_close_gateway_ports failed");
    }
    res
}

#[tauri::command]
pub async fn firewall_list_rules(
    service: tauri::State<'_, Arc<NativeFirewallService>>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
) -> Result<FirewallRulesResponse, AppError> {
    let svc = service.inner().clone();
    let st = storage.require_ready()?;
    tauri::async_runtime::spawn_blocking(move || handle_list_firewall_rules(&svc, &st))
        .await
        .map_err(|e| AppError::internal(format!("task join error: {e}")))?
}

#[tauri::command]
pub async fn firewall_apply_rule(
    payload: CreateFirewallRulePayload,
    service: tauri::State<'_, Arc<NativeFirewallService>>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
) -> Result<ManagedFirewallRuleDto, AppError> {
    let svc = service.inner().clone();
    let rule_id = payload.rule_id.clone();
    let port = payload.port;
    let is_route_bound = payload.route_id.is_some() || rule_id.starts_with("route-");
    let db_opt = if is_route_bound {
        storage.require_ready().ok()
    } else {
        None
    };
    let res = tauri::async_runtime::spawn_blocking(move || {
        let dto = handle_apply_firewall_rule(&svc, payload)?;
        if let Some(ref db) = db_opt {
            sync_active_snapshot_firewall_rules(&svc, db);
        }
        Ok::<_, AppError>(dto)
    })
    .await
    .map_err(|e| AppError::internal(format!("task join error: {e}")))?;
    if let Err(ref err) = res {
        tracing::warn!(rule_id = %rule_id, port, error = %err.message, "firewall_apply_rule failed");
    }
    res
}

#[tauri::command]
pub async fn firewall_toggle_action(
    rule_id: String,
    action: String,
    service: tauri::State<'_, Arc<NativeFirewallService>>,
) -> Result<FirewallActionDto, AppError> {
    let svc = service.inner().clone();
    let id_for_log = rule_id.clone();
    let res = tauri::async_runtime::spawn_blocking(move || {
        handle_toggle_firewall_rule_action(&svc, &rule_id, &action)
    })
    .await
    .map_err(|e| AppError::internal(format!("task join error: {e}")))?;
    if let Err(ref err) = res {
        tracing::warn!(rule_id = %id_for_log, error = %err.message, "firewall_toggle_action failed");
    }
    res
}

#[tauri::command]
pub async fn firewall_remove_rule(
    rule_id: String,
    service: tauri::State<'_, Arc<NativeFirewallService>>,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
) -> Result<bool, AppError> {
    let svc = service.inner().clone();
    let id_for_log = rule_id.clone();
    let db_opt = if rule_id.starts_with("route-") {
        storage.require_ready().ok()
    } else {
        None
    };
    let res = tauri::async_runtime::spawn_blocking(move || {
        let removed = handle_remove_firewall_rule(&svc, &rule_id)?;
        if removed {
            if let Some(ref db) = db_opt {
                sync_active_snapshot_firewall_rules(&svc, db);
            }
        }
        Ok::<_, AppError>(removed)
    })
    .await
    .map_err(|e| AppError::internal(format!("task join error: {e}")))?;
    if let Err(ref err) = res {
        tracing::warn!(rule_id = %id_for_log, error = %err.message, "firewall_remove_rule failed");
    }
    res
}

#[tauri::command]
pub async fn firewall_check_port_status(
    port: u16,
    service: tauri::State<'_, Arc<NativeFirewallService>>,
) -> Result<bool, AppError> {
    let svc = service.inner().clone();
    tauri::async_runtime::spawn_blocking(move || handle_check_port_status(&svc, port))
        .await
        .map_err(|e| AppError::internal(format!("task join error: {e}")))?
}

#[tauri::command]
pub async fn firewall_open_os_console() -> Result<(), AppError> {
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("mmc.exe")
            .arg("wf.msc")
            .spawn()
            .map(|_| ())
            .map_err(|e| {
                AppError::platform(format!("Failed launching Windows Firewall console: {e}"))
            })
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err(AppError::platform(
            "Windows Defender Firewall console is only available on Windows",
        ))
    }
}
