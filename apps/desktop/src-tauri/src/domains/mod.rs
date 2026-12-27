//! Domain registry and DNS diagnostics Tauri IPC commands (LOC-0040).

use std::net::IpAddr;
use std::sync::Arc;

use locops_core::application::dns_service::{DnsDiagnosticService, DomainRegistryService};
use locops_core::domain::app_error::AppError;
use locops_core::domain::dns::{
    DnsDiagnosticResult, DomainRegistryEntry, EndpointProbeReport, HostsFileInspection,
    HostsMutationOutcome,
};
use locops_core::domain::models::DomainName;
use locops_core::ports::{DomainRepositoryPort, HostsFilePort, RouteRepositoryPort};
use locops_platform::dns::{ManagedHostsManager, NativeDnsResolver, NativeHostsFileReader};
use locops_platform::probe_upstream_target;
use locops_storage::SqliteStorage;

const DOMAIN_TCP_PROBE_TIMEOUT_MS: u64 = 1200;

fn probe_tcp_socket(host: &str, port: u16) -> (bool, Option<u64>, Option<String>) {
    let result = probe_upstream_target(host, port, DOMAIN_TCP_PROBE_TIMEOUT_MS);
    if result.is_reachable {
        (true, result.latency_ms, None)
    } else {
        (false, result.latency_ms, Some(result.message))
    }
}

/// Pure handler for listing all registered domains.
pub fn handle_domain_registry_list(
    storage: &SqliteStorage,
) -> Result<Vec<DomainRegistryEntry>, AppError> {
    let repo = storage.domain_repository();
    repo.list_all()
}

/// Pure handler for registering a new domain into the registry.
pub fn handle_domain_registry_register(
    storage: &SqliteStorage,
    domain_str: &str,
    expected_ip_str: Option<&str>,
    notes: Option<String>,
) -> Result<DomainRegistryEntry, AppError> {
    let domain = DomainName::parse(domain_str)?;
    let expected_ip: Option<IpAddr> = match expected_ip_str {
        Some(s) if !s.trim().is_empty() => Some(
            s.parse::<IpAddr>()
                .map_err(|e| AppError::validation(format!("invalid expected IP '{s}': {e}")))?,
        ),
        _ => None,
    };

    let repo = Arc::new(storage.domain_repository());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let entry = DomainRegistryEntry::new(domain, expected_ip, None, None, notes, now);
    repo.save(&entry)?;
    Ok(entry)
}

/// Pure handler for deleting a domain from the registry.
pub fn handle_domain_registry_delete(
    storage: &SqliteStorage,
    domain_str: &str,
) -> Result<bool, AppError> {
    let domain = DomainName::parse(domain_str)?;
    let repo = storage.domain_repository();
    repo.delete(&domain)
}

/// Pure handler for synchronizing the domain registry with all routes currently stored.
pub fn handle_domain_registry_sync_routes(storage: &SqliteStorage) -> Result<usize, AppError> {
    let route_repo = storage.route_repository();
    let routes = route_repo
        .list_all_routes()
        .map_err(|e| AppError::database(format!("failed to query routes: {e}")))?;

    let domain_repo = Arc::new(storage.domain_repository());
    let dummy_resolver = Arc::new(NativeDnsResolver::new());
    let dummy_hosts = Arc::new(NativeHostsFileReader::new());
    let diag_service = Arc::new(DnsDiagnosticService::new(dummy_resolver, dummy_hosts));
    let registry_service = DomainRegistryService::new(domain_repo, diag_service);

    registry_service.sync_with_routes(&routes)
}

/// Pure handler for running a complete DNS diagnostic evaluation for a domain,
/// combined with live TCP port reachability probes for the route target and Caddy listeners.
pub fn handle_domain_diagnose(
    resolver: &NativeDnsResolver,
    hosts_file: &NativeHostsFileReader,
    storage: &SqliteStorage,
    domain_str: &str,
    custom_expected_ip: Option<&str>,
    target_host: Option<&str>,
    target_port: Option<u16>,
) -> Result<DnsDiagnosticResult, AppError> {
    let domain = DomainName::parse(domain_str)?;
    let expected_ip: Option<IpAddr> = match custom_expected_ip {
        Some(s) if !s.trim().is_empty() => Some(
            s.parse::<IpAddr>()
                .map_err(|e| AppError::validation(format!("invalid custom IP '{s}': {e}")))?,
        ),
        _ => None,
    };

    // Resolve route target from caller or SQLite route registry so TCP probes work automatically
    let (resolved_host, resolved_port): (Option<String>, Option<u16>) = match (
        target_host.map(str::trim).filter(|s| !s.is_empty()),
        target_port,
    ) {
        (Some(h), Some(p)) if p > 0 => (Some(h.to_string()), Some(p)),
        _ => storage
            .route_repository()
            .find_by_domain(&domain)
            .ok()
            .flatten()
            .map(|r| (Some(r.target.host().to_string()), Some(r.target.port())))
            .unwrap_or((None, None)),
    };

    let diag_service =
        DnsDiagnosticService::new(Arc::new(resolver.clone()), Arc::new(hosts_file.clone()));

    let (mut result, endpoint_probe) = std::thread::scope(|s| {
        let diag_handle = s.spawn(|| diag_service.diagnose_domain(&domain, expected_ip));
        let gw_http_handle = s.spawn(|| probe_tcp_socket("127.0.0.1", 80).0);
        let gw_https_handle = s.spawn(|| probe_tcp_socket("127.0.0.1", 443).0);
        let target_handle = resolved_host
            .zip(resolved_port)
            .map(|(h, p)| s.spawn(move || (h.clone(), p, probe_tcp_socket(&h, p))));

        let diag_res = diag_handle
            .join()
            .unwrap_or_else(|_| Err(AppError::internal("DNS diagnostic thread panicked")));
        let gw_http = gw_http_handle.join().unwrap_or(false);
        let gw_https = gw_https_handle.join().unwrap_or(false);
        let probe = target_handle.and_then(|handle| {
            handle
                .join()
                .ok()
                .map(|(h, p, (reachable, latency_ms, err))| EndpointProbeReport {
                    target_address: format!("{h}:{p}"),
                    target_reachable: reachable,
                    target_latency_ms: latency_ms,
                    target_error: err,
                    gateway_http_reachable: gw_http,
                    gateway_https_reachable: gw_https,
                })
        });

        (diag_res, probe)
    });

    if let Ok(ref mut ok_result) = result {
        ok_result.endpoint_probe = endpoint_probe;
        // Cache in domain repository if registered
        let domain_repo = storage.domain_repository();
        if let Ok(Some(_)) = domain_repo.get_by_domain(&domain) {
            let _ = domain_repo.update_diagnostic(&domain, ok_result);
        }
    }

    result
}

/// Pure handler for inspecting the local system `hosts` file.
pub fn handle_domain_inspect_hosts_file(
    hosts_file: &NativeHostsFileReader,
    domain_str: Option<&str>,
) -> Result<HostsFileInspection, AppError> {
    if let Some(target) = domain_str {
        let domain = DomainName::parse(target)?;
        hosts_file.inspect_domain(&domain)
    } else {
        let all = hosts_file.read_all_entries()?;
        let exists = hosts_file.hosts_file_path().exists();
        Ok(HostsFileInspection {
            path: hosts_file.hosts_file_path().to_string_lossy().to_string(),
            exists,
            total_entries: all.len(),
            matching_entries: all,
        })
    }
}

/// Pure handler for inserting `127.0.0.1 <domain>` into the isolated LocOps `hosts` block.
pub fn handle_domain_hosts_upsert(
    hosts_manager: &ManagedHostsManager,
    domain: &str,
) -> Result<HostsMutationOutcome, AppError> {
    hosts_manager.upsert_entry(domain)
}

/// Pure handler for removing `<domain>` strictly from the isolated LocOps `hosts` block.
pub fn handle_domain_hosts_remove(
    hosts_manager: &ManagedHostsManager,
    domain: &str,
) -> Result<HostsMutationOutcome, AppError> {
    hosts_manager.remove_entry(domain)
}

// ---------------------------------------------------------------------------
// Tauri IPC Commands
// ---------------------------------------------------------------------------

#[cfg(not(test))]
use crate::storage_state::ManagedStorage;

#[cfg(not(test))]
#[tauri::command]
pub fn domain_registry_list(
    storage: tauri::State<ManagedStorage>,
) -> Result<Vec<DomainRegistryEntry>, AppError> {
    let db = storage.require_ready()?;
    handle_domain_registry_list(&db)
}

#[cfg(not(test))]
#[tauri::command]
pub fn domain_registry_register(
    domain: String,
    expected_ip: Option<String>,
    notes: Option<String>,
    storage: tauri::State<ManagedStorage>,
) -> Result<DomainRegistryEntry, AppError> {
    let db = storage.require_ready()?;
    handle_domain_registry_register(&db, &domain, expected_ip.as_deref(), notes)
}

#[cfg(not(test))]
#[tauri::command]
pub fn domain_registry_delete(
    domain: String,
    storage: tauri::State<ManagedStorage>,
) -> Result<bool, AppError> {
    let db = storage.require_ready()?;
    handle_domain_registry_delete(&db, &domain)
}

#[cfg(not(test))]
#[tauri::command]
pub fn domain_registry_sync_routes(
    storage: tauri::State<ManagedStorage>,
) -> Result<usize, AppError> {
    let db = storage.require_ready()?;
    handle_domain_registry_sync_routes(&db)
}

#[cfg(not(test))]
#[tauri::command]
pub async fn domain_diagnose(
    domain: String,
    custom_expected_ip: Option<String>,
    target_host: Option<String>,
    target_port: Option<u16>,
    resolver: tauri::State<'_, NativeDnsResolver>,
    hosts_file: tauri::State<'_, NativeHostsFileReader>,
    storage: tauri::State<'_, ManagedStorage>,
) -> Result<DnsDiagnosticResult, AppError> {
    let resolver_clone = resolver.inner().clone();
    let hosts_clone = hosts_file.inner().clone();
    let storage_clone = storage.require_ready()?;

    tauri::async_runtime::spawn_blocking(move || {
        handle_domain_diagnose(
            &resolver_clone,
            &hosts_clone,
            &storage_clone,
            &domain,
            custom_expected_ip.as_deref(),
            target_host.as_deref(),
            target_port,
        )
    })
    .await
    .map_err(|e| AppError::internal(format!("Diagnostic task error: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn domain_inspect_hosts_file(
    domain: Option<String>,
    hosts_file: tauri::State<'_, NativeHostsFileReader>,
) -> Result<HostsFileInspection, AppError> {
    let hosts_clone = hosts_file.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_domain_inspect_hosts_file(&hosts_clone, domain.as_deref())
    })
    .await
    .map_err(|e| AppError::internal(format!("Failed joining hosts inspection task: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn domain_hosts_upsert_entry(
    domain: String,
    hosts_manager: tauri::State<'_, ManagedHostsManager>,
) -> Result<HostsMutationOutcome, AppError> {
    let manager = hosts_manager.inner().clone();
    tauri::async_runtime::spawn_blocking(move || handle_domain_hosts_upsert(&manager, &domain))
        .await
        .map_err(|e| AppError::internal(format!("Failed joining hosts upsert task: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn domain_hosts_remove_entry(
    domain: String,
    hosts_manager: tauri::State<'_, ManagedHostsManager>,
) -> Result<HostsMutationOutcome, AppError> {
    let manager = hosts_manager.inner().clone();
    tauri::async_runtime::spawn_blocking(move || handle_domain_hosts_remove(&manager, &domain))
        .await
        .map_err(|e| AppError::internal(format!("Failed joining hosts removal task: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use locops_core::domain::dns::DomainKind;
    use tempfile::tempdir;

    #[test]
    fn test_domain_registry_handlers() {
        let storage = SqliteStorage::open_in_memory().expect("open storage");

        // 1. Register domain
        let entry = handle_domain_registry_register(
            &storage,
            "test-app.localhost",
            Some("127.0.0.1"),
            Some("Integration test entry".to_string()),
        )
        .expect("register domain");

        assert_eq!(entry.domain.as_str(), "test-app.localhost");
        assert_eq!(entry.kind, DomainKind::Localhost);

        // 2. List
        let list = handle_domain_registry_list(&storage).expect("list");
        assert_eq!(list.len(), 1);

        // 3. Inspect hosts
        let dir = tempdir().unwrap();
        let hosts_path = dir.path().join("hosts");
        std::fs::write(&hosts_path, "127.0.0.1 test-app.localhost\n").unwrap();
        let hosts_reader = NativeHostsFileReader::with_path(hosts_path);

        let inspection =
            handle_domain_inspect_hosts_file(&hosts_reader, Some("test-app.localhost"))
                .expect("inspect hosts");
        assert_eq!(inspection.matching_entries.len(), 1);

        // 4. Delete
        let deleted =
            handle_domain_registry_delete(&storage, "test-app.localhost").expect("delete");
        assert!(deleted);

        let list_empty = handle_domain_registry_list(&storage).expect("list");
        assert!(list_empty.is_empty());
    }

    #[test]
    fn test_domain_diagnose_blocks_ssrf_targets() {
        let storage = SqliteStorage::open_in_memory().expect("open storage");
        let dir = tempdir().unwrap();
        let hosts_path = dir.path().join("hosts");
        std::fs::write(&hosts_path, "127.0.0.1 app.localhost\n").unwrap();
        let hosts_reader = NativeHostsFileReader::with_path(hosts_path);
        let resolver = NativeDnsResolver::new();

        for blocked in ["169.254.169.254", "8.8.8.8", "metadata.example.com"] {
            let report = handle_domain_diagnose(
                &resolver,
                &hosts_reader,
                &storage,
                "app.localhost",
                None,
                Some(blocked),
                Some(80),
            )
            .expect("diagnose returns report without probing blocked target");
            let ep = report.endpoint_probe.expect("endpoint probe present");
            assert!(
                !ep.target_reachable,
                "blocked target {blocked} must not be reachable"
            );
            assert!(
                ep.target_error
                    .as_deref()
                    .is_some_and(|e| e.contains("Refusing to")),
                "expected SSRF refusal for {blocked}, got {:?}",
                ep.target_error
            );
        }
    }

    #[test]
    fn test_domain_hosts_upsert_and_remove_handlers() {
        use locops_core::domain::dns::HostsMutationStatus;

        let dir = tempdir().unwrap();
        let hosts_path = dir.path().join("hosts");
        std::fs::write(&hosts_path, "127.0.0.1 localhost\n").unwrap();
        let manager = ManagedHostsManager::with_path(hosts_path.clone());

        let upsert = handle_domain_hosts_upsert(&manager, "portal.local").expect("upsert");
        assert_eq!(upsert.status, HostsMutationStatus::Added);
        assert_eq!(upsert.managed_count, 1);

        let remove = handle_domain_hosts_remove(&manager, "portal.local").expect("remove");
        assert_eq!(remove.status, HostsMutationStatus::Removed);
        assert_eq!(remove.managed_count, 0);

        assert_eq!(
            std::fs::read_to_string(&hosts_path).unwrap(),
            "127.0.0.1 localhost\n"
        );
    }
}
