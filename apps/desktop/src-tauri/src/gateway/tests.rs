use super::*;
use locops_core::application::in_memory::InMemoryPrivilegedHelperAdapter;
use locops_core::domain::{
    CaddyConfigSourceFormat, DomainName, ProjectId, Route, ServiceAction, TlsMode, UpstreamTarget,
};
use locops_core::ports::RouteRepositoryPort;
use locops_gateway::{CaddyGatewayProvider, InMemoryGatewayProvider};
use locops_storage::SqliteStorage;

#[test]
fn test_caddy_config_handlers() {
    let provider = CaddyGatewayProvider::simulated();

    // 1. Inspect initial config
    let inspection = handle_caddy_inspect_config(&provider, None).expect("inspect");
    assert!(inspection.discovered_routes.is_empty());

    // 2. Preview import
    let raw_caddyfile = "app.local.test {\n    reverse_proxy 127.0.0.1:8080\n    encode gzip\n}\n";
    let preview =
        handle_caddy_import_preview(&provider, raw_caddyfile, CaddyConfigSourceFormat::Caddyfile)
            .expect("preview");
    assert_eq!(preview.imported_routes.len(), 1);
    assert_eq!(preview.preserved_directives.len(), 1);

    // 3. Apply import
    let apply_result = handle_caddy_apply_import(&provider, &preview).expect("apply import");
    assert!(apply_result.applied);
    assert_eq!(apply_result.active_routes_count, 1);

    // 4. Inspect again
    let inspection2 = handle_caddy_inspect_config(&provider, None).expect("inspect active");
    assert_eq!(inspection2.discovered_routes.len(), 1);
    let raw = inspection2.raw_content.as_deref().unwrap_or_default();
    assert!(raw.contains("app.local.test"));
    assert!(raw.contains("encode gzip"));

    // 5. Rollback
    let rb = handle_caddy_rollback(&provider, None).expect("rollback");
    assert!(rb.restored);
    assert_eq!(rb.restored_routes_count, 0);
}

#[test]
fn test_handle_caddy_lifecycle() {
    let helper = InMemoryPrivilegedHelperAdapter::new();
    let outcome =
        handle_caddy_control(&helper, ServiceAction::Start, Some("caddy"), None).expect("start");
    assert_eq!(outcome.action, ServiceAction::Start);

    let assess = handle_caddy_assess(Some(&helper));
    assert!(!assess.recommended_action.is_empty());
}

#[test]
fn test_handle_caddy_discover() {
    let res = handle_caddy_discover(None, None).expect("caddy discover");
    assert_eq!(res.provider_info.name, "Caddy");
    assert!(!res.candidate_paths.is_empty());

    // Reject arbitrary non-caddy or temp executables
    assert!(handle_caddy_discover(Some("/usr/bin/bash"), None).is_err());
    assert!(handle_caddy_discover(Some("/tmp/caddy"), None).is_err());
    assert!(handle_caddy_discover(Some("relative/caddy.exe"), None).is_err());
}

#[test]
fn test_handlers_with_in_memory_provider() {
    let provider = InMemoryGatewayProvider::new();

    let info = handle_get_info(&provider);
    assert_eq!(info.name, "In-Memory Test Gateway");

    let caps = handle_get_capabilities(&provider);
    assert!(caps.zero_downtime_reload);
    assert!(caps.dry_run_validation);

    let status = handle_get_status(&provider).expect("status");
    assert!(status.is_installed);
    assert_eq!(status.active_routes_count, 0);

    let config = handle_inspect_config(&provider).expect("config");
    assert!(config.routes.is_empty());

    let project_id = ProjectId::new();
    let r1 = Route::new(
        project_id,
        DomainName::parse("web.local.test").unwrap(),
        UpstreamTarget::new("127.0.0.1", 3000).unwrap(),
        TlsMode::InternalCa,
        1700000000,
    );

    let validation =
        handle_validate_candidate(&provider, std::slice::from_ref(&r1)).expect("validate");
    assert!(validation.is_valid);

    let apply = handle_apply_candidate(&provider, &[r1]).expect("apply");
    assert!(apply.applied);
    assert_eq!(apply.active_routes_count, 1);

    let rb = handle_rollback(&provider, None).expect("rollback");
    assert!(rb.restored);
    assert_eq!(rb.restored_routes_count, 0);

    let diag = handle_get_diagnostics(&provider).expect("diagnostics");
    assert!(diag.diagnostics_summary.contains("In-Memory Test Gateway"));
}

#[test]
fn test_persisted_config_snapshot_and_rollback_with_undo() {
    use crate::routes::{handle_create_route, CreateRoutePayload};
    use locops_core::domain::Project;
    use locops_core::ports::ProjectRepositoryPort;
    use locops_secrets::InMemorySecretStore;
    use tempfile::tempdir;

    let storage = SqliteStorage::open_in_memory().expect("in-memory db");
    let provider = CaddyGatewayProvider::simulated();
    let secret_store = InMemorySecretStore::new();
    let tls_dir = tempdir().expect("tempdir");

    let proj = Project::new("Snapshot Proj", None, 1_700_000_000).expect("project");
    storage
        .project_repository()
        .save_project(&proj)
        .expect("save project");

    // 1. Create v1 route -> records snapshot v1
    let _r1 = handle_create_route(
        &storage,
        &provider,
        &secret_store,
        tls_dir.path(),
        CreateRoutePayload {
            project_id: proj.id.to_string(),
            domain: "v1.locops.test".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: 3001,
            tls_mode: Some("disabled".to_string()),
            websocket_support: true,
            custom_headers: Vec::new(),
            auto_apply: true,
        },
    )
    .expect("create r1");

    // 2. Create v2 route -> records snapshot v2
    let _r2 = handle_create_route(
        &storage,
        &provider,
        &secret_store,
        tls_dir.path(),
        CreateRoutePayload {
            project_id: proj.id.to_string(),
            domain: "v2.locops.test".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: 3002,
            tls_mode: Some("disabled".to_string()),
            websocket_support: true,
            custom_headers: Vec::new(),
            auto_apply: true,
        },
    )
    .expect("create r2");

    let snaps =
        handle_list_config_snapshots(&storage, &provider, &secret_store, tls_dir.path(), Some(20))
            .expect("list snapshots");
    assert_eq!(snaps.len(), 2);
    assert!(snaps[0].is_active);
    assert_ne!(snaps[0].id, snaps[1].id);

    // 3. Roll back to earlier snapshot -> SQLite routes revert to 1 route, returns previous id for undo without minting duplicate
    let rb = handle_rollback_to_snapshot(
        &storage,
        &provider,
        &secret_store,
        tls_dir.path(),
        &snaps[1].id,
        true,
    )
    .expect("rollback to earlier snapshot");
    assert!(rb.restored);
    assert_eq!(rb.restored_snapshot_id, snaps[1].id);
    assert_eq!(rb.restored_routes_count, 1);
    let prev_id = rb.previous_snapshot_id.expect("previous_snapshot_id");
    assert_eq!(prev_id, snaps[0].id);

    let routes_after_rb = storage.route_repository().list_all_routes().unwrap();
    assert_eq!(routes_after_rb.len(), 1);
    assert_eq!(routes_after_rb[0].domain.as_str(), "v1.locops.test");

    // 4. Undo rollback back to previous -> restores both routes cleanly
    let undo = handle_rollback_to_snapshot(
        &storage,
        &provider,
        &secret_store,
        tls_dir.path(),
        &prev_id,
        false,
    )
    .expect("undo rollback");
    assert!(undo.restored);
    assert_eq!(undo.restored_snapshot_id, prev_id);
    assert_eq!(undo.restored_routes_count, 2);

    let routes_after_undo = storage.route_repository().list_all_routes().unwrap();
    assert_eq!(routes_after_undo.len(), 2);
}

#[test]
fn test_route_toggles_and_inactive_edits_do_not_spam_snapshot_history() {
    use crate::routes::{handle_create_route, handle_toggle_route_status, CreateRoutePayload};
    use locops_core::domain::Project;
    use locops_core::ports::ProjectRepositoryPort;
    use locops_secrets::InMemorySecretStore;
    use tempfile::tempdir;

    let storage = SqliteStorage::open_in_memory().expect("in-memory db");
    let provider = CaddyGatewayProvider::simulated();
    let secret_store = InMemorySecretStore::new();
    let tls_dir = tempdir().expect("tempdir");

    let proj = Project::new("History Dedup Proj", None, 1_700_000_000).expect("project");
    storage
        .project_repository()
        .save_project(&proj)
        .expect("save project");

    let r1 = handle_create_route(
        &storage,
        &provider,
        &secret_store,
        tls_dir.path(),
        CreateRoutePayload {
            project_id: proj.id.to_string(),
            domain: "one.locops.test".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: 4001,
            tls_mode: Some("disabled".to_string()),
            websocket_support: true,
            custom_headers: Vec::new(),
            auto_apply: true,
        },
    )
    .expect("create r1");

    let _r2_inactive = handle_create_route(
        &storage,
        &provider,
        &secret_store,
        tls_dir.path(),
        CreateRoutePayload {
            project_id: proj.id.to_string(),
            domain: "two.locops.test".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: 4002,
            tls_mode: Some("disabled".to_string()),
            websocket_support: true,
            custom_headers: Vec::new(),
            auto_apply: false,
        },
    )
    .expect("create inactive r2");

    // Rapid Off -> On -> Off -> On toggles on r1 must NOT mint new versions
    for enabled in [false, true, false, true, false] {
        handle_toggle_route_status(
            &storage,
            &provider,
            &secret_store,
            tls_dir.path(),
            &r1.id.to_string(),
            enabled,
            Some(false),
        )
        .expect("toggle route");
    }

    let snaps =
        handle_list_config_snapshots(&storage, &provider, &secret_store, tls_dir.path(), Some(20))
            .expect("list snapshots");
    assert_eq!(
        snaps.len(),
        1,
        "Inactive route creation + repeated toggles must not spam snapshot history"
    );
}

#[test]
fn test_saved_config_summary_dto_serializes_snake_case() {
    let dto = SavedConfigSummaryDto {
        id: "cfg-1".to_string(),
        name: "Dev".to_string(),
        description: Some("Local dev".to_string()),
        source_format: "json".to_string(),
        config_hash: "abc".to_string(),
        routes_count: 5,
        active_routes_count: 3,
        has_preserved_directives: true,
        is_matching_active: false,
        created_at_epoch_s: 1_700_000_000,
        updated_at_epoch_s: 1_700_000_100,
    };
    let json = serde_json::to_value(&dto).expect("serialize SavedConfigSummaryDto");
    assert_eq!(json["source_format"], "json");
    assert_eq!(json["routes_count"], 5);
    assert_eq!(json["active_routes_count"], 3);
    assert_eq!(json["has_preserved_directives"], true);
    assert_eq!(json["is_matching_active"], false);
    assert_eq!(json["created_at_epoch_s"], 1_700_000_000);
    assert_eq!(json["updated_at_epoch_s"], 1_700_000_100);
    assert!(json.get("activeRoutesCount").is_none());
}

#[test]
fn test_config_checkpoint_diff_and_metadata_update() {
    use crate::routes::{
        handle_create_route, handle_update_route, CreateRoutePayload, UpdateRoutePayload,
    };
    use locops_core::domain::{HeaderDirection, HeaderRule, Project};
    use locops_core::ports::ProjectRepositoryPort;
    use locops_secrets::InMemorySecretStore;
    use tempfile::tempdir;

    let storage = SqliteStorage::open_in_memory().expect("in-memory db");
    let provider = CaddyGatewayProvider::simulated();
    let secret_store = InMemorySecretStore::new();
    let tls_dir = tempdir().expect("tempdir");

    let proj = Project::new("Diff Project", None, 1_700_000_000).expect("project");
    storage
        .project_repository()
        .save_project(&proj)
        .expect("save project");

    let route = handle_create_route(
        &storage,
        &provider,
        &secret_store,
        tls_dir.path(),
        CreateRoutePayload {
            project_id: proj.id.to_string(),
            domain: "diff.locops.test".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: 3100,
            tls_mode: Some("disabled".to_string()),
            websocket_support: true,
            custom_headers: vec![HeaderRule::new(
                "Authorization",
                "Bearer TOP_SECRET_JWT",
                HeaderDirection::Request,
            )],
            auto_apply: true,
        },
    )
    .expect("create route");

    let checkpoint = handle_create_config_checkpoint(
        &storage,
        &provider,
        &secret_store,
        tls_dir.path(),
        Some("  Before API switch  "),
        Some("  Baseline note  "),
    )
    .expect("create checkpoint");
    assert_eq!(checkpoint.trigger_kind, "manual");
    assert_eq!(checkpoint.label.as_deref(), Some("Before API switch"));
    assert_eq!(checkpoint.note.as_deref(), Some("Baseline note"));
    assert!(checkpoint.state_snapshot.is_some());

    let snap_serialized = serde_json::to_string(&checkpoint.state_snapshot).unwrap();
    assert!(!snap_serialized.contains("TOP_SECRET_JWT"));

    // Edit route after checkpoint
    handle_update_route(
        &storage,
        &provider,
        &secret_store,
        tls_dir.path(),
        UpdateRoutePayload {
            id: route.id.to_string(),
            project_id: None,
            domain: "diff.locops.test".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: 3200,
            tls_mode: Some("disabled".to_string()),
            websocket_support: false,
            custom_headers: vec![HeaderRule::new(
                "X-API-Key",
                "SECRET_KEY_2",
                HeaderDirection::Request,
            )],
            auto_apply: true,
        },
    )
    .expect("update route");

    // 1. Diff checkpoint vs live current state
    let live_diff = handle_diff_config_snapshots(
        &storage,
        &provider,
        &secret_store,
        tls_dir.path(),
        Some(&checkpoint.id),
        None,
    )
    .expect("diff checkpoint vs live");
    assert!(live_diff.has_changes);
    assert!(live_diff.includes_projects_and_domains);
    assert_eq!(live_diff.routes_modified, 1);
    assert!(live_diff.redacted_headers_count >= 2);
    assert!(live_diff.unified_caddyfile_diff.contains("127.0.0.1:3100"));
    assert!(live_diff.unified_caddyfile_diff.contains("127.0.0.1:3200"));
    let diff_json = serde_json::to_string(&live_diff).unwrap();
    assert!(!diff_json.contains("TOP_SECRET_JWT"));
    assert!(!diff_json.contains("SECRET_KEY_2"));

    // 2. Manual checkpoint metadata editing + input validation
    let too_long_label = "a".repeat(81);
    let too_long_note = "n".repeat(281);
    assert!(handle_create_config_checkpoint(
        &storage,
        &provider,
        &secret_store,
        tls_dir.path(),
        Some("bad\nlabel"),
        None,
    )
    .is_err());
    assert!(handle_create_config_checkpoint(
        &storage,
        &provider,
        &secret_store,
        tls_dir.path(),
        None,
        Some(&too_long_note),
    )
    .is_err());
    assert!(
        handle_update_snapshot_metadata(&storage, &checkpoint.id, Some(&too_long_label), None)
            .is_err()
    );
    assert!(
        handle_update_snapshot_metadata(&storage, &checkpoint.id, Some("bad\r\nlabel"), None)
            .is_err()
    );
    assert!(
        handle_update_snapshot_metadata(&storage, &checkpoint.id, None, Some(&too_long_note),)
            .is_err()
    );
    assert!(
        handle_update_snapshot_metadata(&storage, "missing-snap-id", Some("Label"), None,).is_err()
    );

    let updated = handle_update_snapshot_metadata(
        &storage,
        &checkpoint.id,
        Some("Updated Label"),
        Some("Updated Note"),
    )
    .expect("update metadata");
    assert_eq!(updated.label.as_deref(), Some("Updated Label"));
    assert_eq!(updated.note.as_deref(), Some("Updated Note"));
}

#[test]
fn test_rollback_creates_manual_checkpoint_only_when_unsaved_and_respects_flag() {
    use crate::routes::{handle_create_route, CreateRoutePayload};
    use locops_core::domain::{DomainName, Project, Route, TlsMode, UpstreamTarget};
    use locops_core::ports::{ProjectRepositoryPort, RouteRepositoryPort};
    use locops_secrets::InMemorySecretStore;
    use tempfile::tempdir;

    let storage = SqliteStorage::open_in_memory().expect("in-memory db");
    let provider = CaddyGatewayProvider::simulated();
    let secret_store = InMemorySecretStore::new();
    let tls_dir = tempdir().expect("tempdir");

    let proj = Project::new("Checkpoint Behavior", None, 1_700_000_000).expect("project");
    storage
        .project_repository()
        .save_project(&proj)
        .expect("save project");

    // 1. Seed a single snapshot via handle_create_route
    handle_create_route(
        &storage,
        &provider,
        &secret_store,
        tls_dir.path(),
        CreateRoutePayload {
            project_id: proj.id.to_string(),
            domain: "base.locops.test".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: 3001,
            tls_mode: Some("disabled".to_string()),
            websocket_support: true,
            custom_headers: Vec::new(),
            auto_apply: true,
        },
    )
    .expect("create base route");

    let baseline =
        handle_list_config_snapshots(&storage, &provider, &secret_store, tls_dir.path(), Some(20))
            .expect("list baseline")
            .into_iter()
            .next()
            .expect("baseline snapshot");

    // 2. Introduce unsaved live state directly in SQLite (simulating external/unsaved state)
    let unsaved_route = Route::new(
        proj.id,
        DomainName::parse("unsaved.locops.test").unwrap(),
        UpstreamTarget::parse("127.0.0.1:3999").unwrap(),
        TlsMode::Disabled,
        1_700_000_100,
    );
    storage
        .route_repository()
        .save_route(&unsaved_route)
        .expect("save unsaved route");

    // Rollback with create_checkpoint = false -> no new snapshot, no previous_snapshot_id
    let rb_no_cp = handle_rollback_to_snapshot(
        &storage,
        &provider,
        &secret_store,
        tls_dir.path(),
        &baseline.id,
        false,
    )
    .expect("rollback without checkpoint");
    assert!(rb_no_cp.previous_snapshot_id.is_none());
    let snaps_after_no_cp = storage
        .gateway_snapshot_repository()
        .list_snapshots(20)
        .unwrap();
    assert_eq!(snaps_after_no_cp.len(), 1);

    // 3. Re-add unsaved state and roll back with create_checkpoint = true -> creates manual checkpoint
    storage
        .route_repository()
        .save_route(&unsaved_route)
        .expect("save unsaved route again");
    let rb_with_cp = handle_rollback_to_snapshot(
        &storage,
        &provider,
        &secret_store,
        tls_dir.path(),
        &baseline.id,
        true,
    )
    .expect("rollback with manual checkpoint");
    let created_cp_id = rb_with_cp
        .previous_snapshot_id
        .expect("manual checkpoint id");
    let created_cp = storage
        .gateway_snapshot_repository()
        .get_snapshot(&created_cp_id)
        .unwrap()
        .expect("load created checkpoint");
    assert_eq!(created_cp.trigger_kind, "manual");
    assert!(created_cp
        .note
        .as_deref()
        .unwrap_or("")
        .starts_with("Checkpoint before restoring #"));

    // 4. Rolling back while live state matches baseline does not mint a duplicate snapshot
    let rb_already_saved = handle_rollback_to_snapshot(
        &storage,
        &provider,
        &secret_store,
        tls_dir.path(),
        &created_cp_id,
        true,
    )
    .expect("rollback when state already in history");
    assert_eq!(
        rb_already_saved.previous_snapshot_id.as_deref(),
        Some(baseline.id.as_str())
    );
    let snaps_final = storage
        .gateway_snapshot_repository()
        .list_snapshots(20)
        .unwrap();
    assert_eq!(snaps_final.len(), 2);
}

#[test]
fn test_rollback_restores_deleted_project_and_missing_firewall_rules() {
    use crate::firewall::{
        collect_all_route_firewall_snapshots_for_storage, handle_apply_firewall_rule,
        remove_route_bound_firewall_rules, CreateFirewallRulePayload,
    };
    use crate::routes::{handle_create_route, CreateRoutePayload};
    use locops_core::application::firewall_service::FirewallService;
    use locops_core::application::in_memory::{InMemoryFirewallDiscovery, InMemoryFirewallManager};
    use locops_core::domain::Project;
    use locops_core::ports::{ProjectRepositoryPort, RouteRepositoryPort};
    use locops_secrets::InMemorySecretStore;
    use tempfile::tempdir;

    let storage = SqliteStorage::open_in_memory().expect("in-memory db");
    let provider = CaddyGatewayProvider::simulated();
    let secret_store = InMemorySecretStore::new();
    let tls_dir = tempdir().expect("tempdir");
    let fw_manager = std::sync::Arc::new(InMemoryFirewallManager::new());
    let fw_discovery = std::sync::Arc::new(InMemoryFirewallDiscovery::new());
    let fw_service = FirewallService::new(fw_manager, fw_discovery);

    let mut project = Project::new("Restorable Workspace", None, 1_700_000_000).expect("proj");
    project.icon = "rocket".to_string();
    storage
        .project_repository()
        .save_project(&project)
        .expect("save project");

    let route = handle_create_route(
        &storage,
        &provider,
        &secret_store,
        tls_dir.path(),
        CreateRoutePayload {
            project_id: project.id.to_string(),
            domain: "fw.locops.test".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: 9095,
            tls_mode: Some("disabled".to_string()),
            websocket_support: true,
            custom_headers: Vec::new(),
            auto_apply: true,
        },
    )
    .expect("create route");

    let rule_id = format!("route-{}-9095", route.id);
    handle_apply_firewall_rule(
        &fw_service,
        CreateFirewallRulePayload {
            rule_id: rule_id.clone(),
            display_name: "Route fw.locops.test:9095".to_string(),
            direction: Some("Inbound".to_string()),
            action: Some("Allow".to_string()),
            protocol: Some("TCP".to_string()),
            port: 9095,
            profile: Some("Private".to_string()),
            profiles: Vec::new(),
            remote_ips: Vec::new(),
            route_id: Some(route.id.to_string()),
        },
    )
    .expect("apply bound firewall rule");

    let fw_snaps = collect_all_route_firewall_snapshots_for_storage(&fw_service, &storage);
    let cp = handle_create_config_checkpoint_with_firewall(
        &storage,
        &provider,
        &secret_store,
        tls_dir.path(),
        Some("With Firewall Port"),
        None,
        &fw_snaps,
    )
    .expect("checkpoint with fw");
    assert_eq!(
        cp.state_snapshot
            .as_ref()
            .unwrap()
            .route_firewall_rules
            .len(),
        1
    );

    // Delete project & its firewall rule (simulating storage_delete_project cascade)
    assert!(storage
        .project_repository()
        .delete_project(&project.id)
        .unwrap());
    let rem_fw = remove_route_bound_firewall_rules(&fw_service, &[route.id.to_string()]);
    assert_eq!(rem_fw.synced_ports, vec![9095]);
    assert!(fw_service.query_scoped_rule(&rule_id).unwrap().is_none());

    // Roll back to checkpoint with restore_firewall_rules = true
    let (outcome, fw_restore_opt) = handle_rollback_to_snapshot_with_firewall(
        &storage,
        &provider,
        &secret_store,
        tls_dir.path(),
        &cp.id,
        false,
        Some(&fw_service),
        true,
    )
    .expect("rollback restoring project and fw");
    assert_eq!(outcome.restored_routes_count, 1);
    assert_eq!(outcome.restored_projects_count, 1);
    assert_eq!(outcome.firewall_restored_ports, vec![9095]);
    assert!(outcome.firewall_warning.is_none());
    assert!(fw_restore_opt.is_some());

    let projects = storage.project_repository().list_projects().unwrap();
    assert_eq!(projects.len(), 1);
    assert_eq!(projects[0].id, project.id);
    assert_eq!(projects[0].name, "Restorable Workspace");
    assert_eq!(
        storage.route_repository().list_all_routes().unwrap()[0].project_id,
        project.id
    );
    assert_eq!(
        fw_service
            .query_scoped_rule(&rule_id)
            .unwrap()
            .unwrap()
            .port,
        9095
    );
}

#[test]
fn test_inspect_history_saved_json_custom_cert_and_secret_redaction_hydration() {
    use crate::certificates::{handle_import_certificate, ImportCertificatePayload};
    use crate::routes::{handle_create_route, CreateRoutePayload};
    use locops_core::domain::{HeaderDirection, HeaderRule, Project, TlsMode};
    use locops_core::ports::ProjectRepositoryPort;
    use locops_secrets::InMemorySecretStore;
    use tempfile::tempdir;

    const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIDKzCCAhOgAwIBAgIQS0Vi5GnxTYFBj1cMYKy0jzANBgkqhkiG9w0BAQsFADAVMRMwEQYDVQQD\nDAp0ZXN0LmxvY2FsMB4XDTI2MTExNTAzMDMzOVoXDTI3MTExNTAzMjMzOVowFTETMBEGA1UEAwwK\ndGVzdC5sb2NhbDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKk8DtCpbCfpARiVCWf5\nVx5xYyHS7TIgd7m36ARHuwve4P951hNzaoZPcIVGUPhsxpdCyiHAv8m2AXD+XNRQzXXMnJdk+Fkm\nYSWBNtjzFu6WvxVA5SDPC5Lu8xhV9XH97fhHKFDvy0LGWv/vF6EnYWOlF1TA/sVnVj2AKAzBcWXO\nYl5MUCCLOPxNc3xKmOAJEfyfBWB0atE9DFCZw8q4Jpny3eQM35iCgp3+I1VD28aNgVJwLrem8QSw\nIGimqtzAH1iTRn9tacUgXaELmSxOijyapwqeBWX3+iOroFgDjjZM4ByOLPb5FO45QPJevaqESPuJ\nBQBMzHG4vaav2mlJjSUCAwEAAaN3MHUwDgYDVR0PAQH/BAQDAgWgMB0GA1UdJQQWMBQGCCsGAQUF\nBwMCBggrBgEFBQcDATAlBgNVHREEHjAcggp0ZXN0LmxvY2Fsgg5hcGkudGVzdC5sb2NhbDAdBgNV\nHQ4EFgQUarxATnRAfHS0ozK4wGrem5rdE7wwDQYJKoZIhvcNAQELBQADggEBAIaZLdmAfm09HMfr\nUWd1ZWwYrPHI6urmVAkNSkhVxHO6k0DzQjOtAy6Dh2VqbfAd6YWpRVTBLn318LqQF4FnZc6Rf7E4\niSKImNYgX4c6DFsMf6Nbj1yMWyUhvRLA6LSjPfZKdn9ti+RMyldUUkUBzGfAbS63RG/hdl28jF2N\nwY/TYRKrDe9hyqh5FqGtG9VRhSl010gtHQ5hnNQhxfkVhOO122znSwmun7cJLXadsUZTN2TjtbO0\nrhpjRtkLttHCztnU3t1dOLWSfLf32ZTretksSP+XGnKTD/pmdNm2TAmv341fjQF5zn8sWGN+6UHA\ntvY2zD5GD2/JeLmx87azdx4=\n-----END CERTIFICATE-----";
    const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgExampleKeyDataNotReal\n-----END PRIVATE KEY-----";

    let dir = tempdir().expect("tempdir");
    let paths = crate::paths::AppPaths {
        data_dir: dir.path().join("data"),
        config_dir: dir.path().join("config"),
        log_dir: dir.path().join("logs"),
        cache_dir: dir.path().join("cache"),
        resource_dir: dir.path().join("resources"),
    };
    let storage = SqliteStorage::open_in_memory().expect("in-memory db");
    let provider = CaddyGatewayProvider::simulated();
    let secret_store = InMemorySecretStore::new();

    let proj = Project::new("Custom TLS App", None, 1_700_000_000).expect("proj");
    storage
        .project_repository()
        .save_project(&proj)
        .expect("save proj");

    let cert = handle_import_certificate(
        &storage,
        &paths,
        &secret_store,
        ImportCertificatePayload {
            certificate_pem: CERT_PEM.to_string(),
            private_key_pem: KEY_PEM.to_string(),
            description: None,
        },
    )
    .expect("import custom cert");

    let _route = handle_create_route(
        &storage,
        &provider,
        &secret_store,
        &paths.runtime_tls_dir(),
        CreateRoutePayload {
            project_id: proj.id.to_string(),
            domain: "test.local".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: 4100,
            tls_mode: Some("custom_cert".to_string()),
            websocket_support: true,
            custom_headers: vec![
                HeaderRule::new(
                    "Authorization",
                    "Bearer TOP_SECRET_999",
                    HeaderDirection::Request,
                ),
                HeaderRule::new("X-Public-Id", "app-42", HeaderDirection::Response),
            ],
            auto_apply: true,
        },
    )
    .expect("create custom cert route");

    // 1. Inspect active config shows custom cert tls path, redacts secret header, no bogus directives
    let inspection = handle_caddy_inspect_config_with_storage(
        Some(&storage),
        &provider,
        &secret_store,
        &paths.runtime_tls_dir(),
        None,
    )
    .expect("inspect with storage");
    let inspected_raw = inspection.raw_content.expect("raw_content");
    assert!(inspected_raw.contains(&format!("{}.crt", cert.id)));
    assert!(!inspected_raw.contains("tls internal"));
    assert!(!inspected_raw.contains("TOP_SECRET_999"));
    assert!(inspected_raw.contains("header_up Authorization \"[REDACTED]\""));
    assert!(inspected_raw.contains("header_down X-Public-Id \"app-42\""));
    assert!(inspection.unmanaged_directives.is_empty());

    // 2. History snapshot entry also redacts caddyfile_preview
    let snaps = handle_list_config_snapshots(
        &storage,
        &provider,
        &secret_store,
        &paths.runtime_tls_dir(),
        Some(10),
    )
    .unwrap();
    let entry = handle_get_config_snapshot(&storage, &snaps[0].id).unwrap();
    assert!(!entry.caddyfile_preview.contains("TOP_SECRET_999"));
    assert!(entry.caddyfile_preview.contains("\"[REDACTED]\""));

    // 3. Save custom profile copied from redacted Caddyfile -> preserves secret header for existing route
    let saved_from_redacted = handle_save_gateway_config(
        &storage,
        &provider,
        &secret_store,
        &paths.runtime_tls_dir(),
        "From Active",
        None,
        "custom",
        "caddyfile",
        Some(&inspected_raw),
    )
    .expect("save custom profile from redacted");
    assert!(
        !saved_from_redacted.raw_content.contains("TOP_SECRET_999"),
        "saved raw_content must remain redacted for UI"
    );
    assert_eq!(saved_from_redacted.routes[0].tls_mode, TlsMode::CustomCert);
    assert_eq!(
        saved_from_redacted.routes[0]
            .custom_headers
            .iter()
            .find(|h| h.name == "Authorization")
            .unwrap()
            .value,
        "[REDACTED]",
        "persisted saved profile routes must redact sensitive header values"
    );
    let apply_redacted_res = handle_apply_saved_config(
        &storage,
        &provider,
        &secret_store,
        &paths.runtime_tls_dir(),
        &saved_from_redacted.id,
    )
    .expect("apply saved redacted profile hydrates secret from SecretStore");
    assert!(apply_redacted_res.restored);
    let live_routes_after_redacted_apply = storage.route_repository().list_all_routes().unwrap();
    assert_eq!(
        live_routes_after_redacted_apply[0]
            .custom_headers
            .iter()
            .find(|h| h.name == "Authorization")
            .unwrap()
            .value,
        "Bearer TOP_SECRET_999",
        "applying saved redacted profile must hydrate live route secret via SecretStore"
    );

    // 4. Save current as JSON (has load_files referencing runtime/tls/<id>.key, NOT on disk) and apply it
    let saved_json = handle_save_gateway_config(
        &storage,
        &provider,
        &secret_store,
        &paths.runtime_tls_dir(),
        "Current JSON",
        None,
        "current",
        "json",
        None,
    )
    .expect("save current json");
    assert!(!saved_json.raw_content.contains("TOP_SECRET_999"));
    assert!(saved_json.raw_content.contains("load_files"));

    let apply_res = handle_apply_saved_config(
        &storage,
        &provider,
        &secret_store,
        &paths.runtime_tls_dir(),
        &saved_json.id,
    )
    .expect("apply saved json custom cert profile");
    assert!(apply_res.restored);
    assert!(
        !paths
            .runtime_tls_dir()
            .join(format!("{}.key", cert.id))
            .exists(),
        "applying JSON profile must NOT materialize .key files onto disk"
    );

    // 5. Converting JSON with UUID-named certs back to Caddyfile via storage hints preserves custom tls
    let conv = handle_convert_config_format_with_storage(
        Some(&storage),
        &provider,
        &paths.runtime_tls_dir(),
        &saved_json.raw_content,
        CaddyConfigSourceFormat::Json,
        CaddyConfigSourceFormat::Caddyfile,
    )
    .expect("convert json -> caddyfile with storage hints");
    assert!(!conv.has_lossy_blocks, "warnings: {:?}", conv.warnings);
    assert!(conv.converted_content.contains(&format!("{}.crt", cert.id)));
    assert!(!conv.converted_content.contains("TOP_SECRET_999"));
}
