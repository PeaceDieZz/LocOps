use locops_core::domain::models::{
    DomainName, Project, ProjectId, Route, RouteStatus, TlsMode, UpstreamTarget,
};
use locops_core::ports::{ProjectRepositoryPort, RouteRepositoryPort};
use locops_storage::SqliteStorage;

#[test]
fn test_sqlite_project_crud() {
    let storage = SqliteStorage::open_in_memory().expect("open storage");
    let repo = storage.project_repository();

    let project = Project::new_with_icon(
        "My Web App",
        Some("/var/www/app".to_string()),
        Some("globe"),
        1700000000,
    )
    .expect("create project");

    // 1. Save
    repo.save_project(&project).expect("save project");

    // 2. Get
    let fetched = repo.get_project(&project.id).expect("get project");
    assert!(fetched.is_some());
    let mut fetched_proj = fetched.unwrap();
    assert_eq!(fetched_proj.name, "My Web App");
    assert_eq!(fetched_proj.root_path, Some("/var/www/app".to_string()));
    assert_eq!(fetched_proj.icon, "globe");
    assert_eq!(fetched_proj.created_at_epoch_s, 1700000000);

    // 2b. Update name & icon
    fetched_proj.name = "Renamed Web App".to_string();
    fetched_proj.icon = "server".to_string();
    repo.save_project(&fetched_proj).expect("update project");
    let updated_proj = repo.get_project(&project.id).expect("get updated").unwrap();
    assert_eq!(updated_proj.name, "Renamed Web App");
    assert_eq!(updated_proj.icon, "server");

    // 3. List
    let list = repo.list_projects().expect("list projects");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, project.id);

    // 4. Delete
    let deleted = repo.delete_project(&project.id).expect("delete project");
    assert!(deleted);
    let after_delete = repo.get_project(&project.id).expect("get after delete");
    assert!(after_delete.is_none());
}

#[test]
fn test_sqlite_route_crud_and_cascade() {
    let storage = SqliteStorage::open_in_memory().expect("open storage");
    let project_repo = storage.project_repository();
    let route_repo = storage.route_repository();

    // Create and save project
    let project = Project::new("Backend Service", None, 1700000000).expect("project");
    project_repo.save_project(&project).expect("save project");

    // Create route
    let domain = DomainName::parse("api.locops.local").expect("domain");
    let target = UpstreamTarget::new("127.0.0.1", 8080).expect("upstream");
    let mut route = Route::new(
        project.id,
        domain.clone(),
        target.clone(),
        TlsMode::InternalCa,
        1700000050,
    );
    route.status = RouteStatus::Active;

    // 1. Save route
    route_repo.save_route(&route).expect("save route");

    // 2. Get by ID
    let fetched = route_repo.get_route(&route.id).expect("get route");
    assert!(fetched.is_some());
    let r = fetched.unwrap();
    assert_eq!(r.domain, domain);
    assert_eq!(r.target.port(), 8080);
    assert_eq!(r.status, RouteStatus::Active);
    assert!(r.websocket_support);
    assert!(r.custom_headers.is_empty());

    // Test updating with custom headers and websocket_support = false
    use locops_core::domain::{HeaderDirection, HeaderRule};
    let updated_route = r.with_options(
        false,
        vec![HeaderRule::new(
            "X-Forwarded-Host",
            "custom.domain",
            HeaderDirection::Request,
        )],
    );
    route_repo.save_route(&updated_route).expect("update route");
    let re_fetched = route_repo
        .get_route(&route.id)
        .expect("get updated route")
        .unwrap();
    assert!(!re_fetched.websocket_support);
    assert_eq!(re_fetched.custom_headers.len(), 1);
    assert_eq!(re_fetched.custom_headers[0].name, "X-Forwarded-Host");

    // 3. Find by domain
    let by_domain = route_repo.find_by_domain(&domain).expect("find by domain");
    assert!(by_domain.is_some());
    assert_eq!(by_domain.unwrap().id, route.id);

    // 4. List for project
    let proj_routes = route_repo
        .list_routes_for_project(&project.id)
        .expect("list for project");
    assert_eq!(proj_routes.len(), 1);

    // 5. Foreign key cascade delete: deleting project must cascade delete routes
    let deleted_proj = project_repo
        .delete_project(&project.id)
        .expect("delete project");
    assert!(deleted_proj);

    let route_after_cascade = route_repo
        .get_route(&route.id)
        .expect("get route after cascade");
    assert!(route_after_cascade.is_none());
}

#[test]
fn test_foreign_key_violation_on_orphan_route() {
    let storage = SqliteStorage::open_in_memory().expect("open storage");
    let route_repo = storage.route_repository();

    let orphan_proj_id = ProjectId::new();
    let domain = DomainName::parse("orphan.locops.local").expect("domain");
    let target = UpstreamTarget::new("127.0.0.1", 3000).expect("upstream");
    let route = Route::new(
        orphan_proj_id,
        domain,
        target,
        TlsMode::Disabled,
        1700000100,
    );

    // Saving route without project should fail with foreign key violation
    let res = route_repo.save_route(&route);
    assert!(res.is_err());
    let err_msg = res.unwrap_err().to_string();
    assert!(err_msg.contains("Foreign key violation"));
}

#[test]
fn test_domain_unique_constraint() {
    let storage = SqliteStorage::open_in_memory().expect("open storage");
    let project_repo = storage.project_repository();
    let route_repo = storage.route_repository();

    let project = Project::new("Proj A", None, 1700000000).expect("project");
    project_repo.save_project(&project).expect("save project");

    let domain = DomainName::parse("shared.locops.local").expect("domain");
    let target1 = UpstreamTarget::new("127.0.0.1", 3000).expect("target1");
    let target2 = UpstreamTarget::new("127.0.0.1", 4000).expect("target2");

    let route1 = Route::new(
        project.id,
        domain.clone(),
        target1,
        TlsMode::InternalCa,
        1700000100,
    );
    let route2 = Route::new(
        project.id,
        domain.clone(),
        target2,
        TlsMode::InternalCa,
        1700000200,
    );

    route_repo.save_route(&route1).expect("save route 1");

    // Saving route 2 with the exact same domain must fail with domain collision
    let res = route_repo.save_route(&route2);
    assert!(res.is_err());
    let err = res.unwrap_err();
    match err {
        locops_core::domain::errors::DomainError::RouteConflict(msg) => {
            assert!(msg.contains("shared.locops.local"));
        }
        other => panic!("Expected RouteConflict, got: {other:?}"),
    }
}

#[test]
fn test_sqlite_domain_repository_crud() {
    use locops_core::domain::dns::{
        DnsDiagnosticResult, DnsIssue, DnsIssueKind, DnsQueryStatus, DomainKind,
        HostsFileInspection, IssueSeverity,
    };
    use locops_core::ports::DomainRepositoryPort;
    use std::net::IpAddr;

    let storage = SqliteStorage::open_in_memory().expect("open storage");
    let domain_repo = storage.domain_repository();

    let domain = DomainName::parse("portal.localhost").unwrap();
    let expected_ip: IpAddr = "127.0.0.1".parse().unwrap();

    let entry = locops_core::domain::dns::DomainRegistryEntry {
        domain: domain.clone(),
        kind: DomainKind::Localhost,
        expected_ip: Some(expected_ip),
        assigned_route_id: None,
        assigned_project_id: None,
        notes: Some("Development portal".to_string()),
        created_at_epoch_s: 1700000000,
        last_diagnostic: None,
    };

    // 1. Save
    domain_repo.save(&entry).expect("save domain");

    // 2. Get by domain
    let fetched = domain_repo.get_by_domain(&domain).expect("get domain");
    assert!(fetched.is_some());
    let d = fetched.unwrap();
    assert_eq!(d.domain, domain);
    assert_eq!(d.kind, DomainKind::Localhost);
    assert_eq!(d.expected_ip, Some(expected_ip));
    assert_eq!(d.notes.as_deref(), Some("Development portal"));
    assert!(d.last_diagnostic.is_none());

    // 3. Update diagnostic
    let diag = DnsDiagnosticResult {
        domain: domain.clone(),
        kind: DomainKind::Localhost,
        query_status: DnsQueryStatus::Resolved,
        system_ips: vec!["127.0.0.1".parse().unwrap()],
        a_records: vec!["127.0.0.1".parse().unwrap()],
        aaaa_records: vec![],
        cname_records: vec![],
        public_dns_via_doh: false,
        is_loopback: true,
        matches_expected_ip: true,
        expected_ips: vec![expected_ip],
        hosts_file: HostsFileInspection::default(),
        issues: vec![DnsIssue {
            kind: DnsIssueKind::Rfc6761LoopbackReady,
            severity: IssueSeverity::Info,
            message: "RFC 6761 loopback domain".to_string(),
            remediation_hint: "None required".to_string(),
        }],
        latency_ms: 12,
        checked_at_epoch_s: 1700000100,
        endpoint_probe: None,
    };

    domain_repo
        .update_diagnostic(&domain, &diag)
        .expect("update diagnostic");

    let fetched_with_diag = domain_repo
        .get_by_domain(&domain)
        .expect("get after diag")
        .unwrap();
    assert!(fetched_with_diag.last_diagnostic.is_some());
    let loaded_diag = fetched_with_diag.last_diagnostic.unwrap();
    assert_eq!(loaded_diag.query_status, DnsQueryStatus::Resolved);
    assert_eq!(loaded_diag.latency_ms, 12);
    assert_eq!(loaded_diag.issues.len(), 1);

    // 4. List all
    let list = domain_repo.list_all().expect("list all");
    assert_eq!(list.len(), 1);

    // 5. Check stats
    let stats = storage.stats().expect("storage stats");
    assert_eq!(stats.domains_count, 1);
    assert_eq!(stats.schema_version, locops_storage::CURRENT_SCHEMA_VERSION);

    // 6. Delete
    let deleted = domain_repo.delete(&domain).expect("delete domain");
    assert!(deleted);

    let after_delete = domain_repo
        .get_by_domain(&domain)
        .expect("get after delete");
    assert!(after_delete.is_none());
}

#[test]
fn test_sqlite_certificate_repository_crud() {
    let storage = SqliteStorage::open_in_memory().expect("in-memory db");
    let cert_repo = storage.certificate_repository();

    let cert = locops_core::domain::CertificateMetadata {
        id: "cert-test-1".to_string(),
        source: locops_core::domain::CertificateSource::CustomImported,
        subject_cn: "api.internal".to_string(),
        sans: vec!["api.internal".to_string(), "auth.internal".to_string()],
        issuer: "LocOps Test Authority".to_string(),
        not_before_epoch_s: 1_700_000_000,
        not_after_epoch_s: 1_730_000_000,
        serial_number: "aa:bb:cc".to_string(),
        fingerprint_sha256: "01:02:03:04:05:06".to_string(),
        key_algorithm: "ECDSA P-256".to_string(),
        is_root_ca: false,
        status: locops_core::domain::CertificateStatus::Valid,
        days_until_expiry: 347,
        in_use_by_routes: Vec::new(),
        cert_path: Some("/certs/api.crt".to_string()),
        key_ref: Some("locops-secret://tls/api_key".to_string()),
        created_at_epoch_s: 1_700_000_000,
    };

    // 1. Save
    locops_core::CertificateRepositoryPort::save(&cert_repo, &cert).expect("save cert");

    // 2. Get by ID
    let fetched = locops_core::CertificateRepositoryPort::get_by_id(&cert_repo, "cert-test-1")
        .expect("get cert")
        .expect("cert found");
    assert_eq!(fetched.subject_cn, "api.internal");
    assert_eq!(fetched.sans, vec!["api.internal", "auth.internal"]);
    assert_eq!(fetched.issuer, "LocOps Test Authority");

    // 3. Get by fingerprint
    let by_fp =
        locops_core::CertificateRepositoryPort::get_by_fingerprint(&cert_repo, "01:02:03:04:05:06")
            .expect("get by fp")
            .expect("found by fp");
    assert_eq!(by_fp.id, "cert-test-1");

    // 4. List all
    let list = locops_core::CertificateRepositoryPort::list_all(&cert_repo).expect("list certs");
    assert_eq!(list.len(), 1);

    // 5. Check stats
    let stats = storage.stats().expect("storage stats");
    assert_eq!(stats.certificates_count, 1);
    assert_eq!(stats.schema_version, locops_storage::CURRENT_SCHEMA_VERSION);

    // 6. Delete
    let deleted = locops_core::CertificateRepositoryPort::delete(&cert_repo, "cert-test-1")
        .expect("delete cert");
    assert!(deleted);

    let after_delete = locops_core::CertificateRepositoryPort::get_by_id(&cert_repo, "cert-test-1")
        .expect("get after delete");
    assert!(after_delete.is_none());
}

#[test]
fn test_gateway_saved_configs_crud_and_snapshot_delete() {
    let storage = SqliteStorage::open_in_memory().expect("in-memory db");
    let project_repo = storage.project_repository();
    let project = Project::new("Web", None, 1_700_000_000).expect("project");
    project_repo.save_project(&project).expect("save project");

    let route = Route::new(
        project.id,
        DomainName::parse("app.localhost").expect("domain"),
        UpstreamTarget::parse("127.0.0.1:3000").expect("target"),
        TlsMode::Auto,
        1_700_000_000,
    );

    let saved_repo = storage.gateway_saved_config_repository();
    let created = saved_repo
        .save_config(
            None,
            "Dev Profile",
            Some("Main dev routes"),
            "caddyfile",
            "app.localhost {\n    reverse_proxy 127.0.0.1:3000\n}\n",
            std::slice::from_ref(&route),
            &[],
            "hash-abc",
        )
        .expect("save config");
    assert_eq!(created.name, "Dev Profile");
    assert_eq!(created.source_format, "caddyfile");

    // Duplicate name rejected case-insensitively
    let dup_err = saved_repo.save_config(
        None,
        "dev profile",
        None,
        "json",
        "{}",
        &[],
        &[],
        "hash-def",
    );
    assert!(dup_err.is_err());

    let listed = saved_repo.list_configs().expect("list saved configs");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].routes_count, 1);

    let fetched = saved_repo
        .get_config(&created.id)
        .expect("get config")
        .expect("present");
    assert_eq!(fetched.raw_content, created.raw_content);

    assert!(saved_repo
        .delete_config(&created.id)
        .expect("delete config"));
    assert!(saved_repo
        .list_configs()
        .expect("list after delete")
        .is_empty());

    // Snapshot delete rejects active snapshot, deletes inactive snapshot
    let snap_repo = storage.gateway_snapshot_repository();
    let (state_snap, _) =
        locops_core::domain::config_history::ManagedStateSnapshot::from_live_state(
            std::slice::from_ref(&project),
            std::slice::from_ref(&route),
            &[],
            "app.localhost {\n  reverse_proxy 127.0.0.1:3000\n}\n",
        );
    let s1 = snap_repo
        .save_snapshot_with_state(
            "h1",
            std::slice::from_ref(&route),
            &state_snap.caddyfile,
            Some(&state_snap),
            "apply",
            None,
            None,
            true,
        )
        .expect("save s1");
    let s2 = snap_repo
        .save_snapshot_with_state(
            "h2",
            std::slice::from_ref(&route),
            &state_snap.caddyfile,
            Some(&state_snap),
            "apply",
            None,
            None,
            true,
        )
        .expect("save s2");

    assert!(snap_repo.delete_snapshot(&s2.id).is_err());
    assert!(snap_repo
        .delete_snapshot(&s1.id)
        .expect("delete inactive s1"));
    assert!(snap_repo.get_snapshot(&s1.id).expect("get s1").is_none());

    // Save labeled snapshot with ManagedStateSnapshot and update metadata
    let s3 = snap_repo
        .save_snapshot_with_state(
            "h3",
            std::slice::from_ref(&route),
            &state_snap.caddyfile,
            Some(&state_snap),
            "manual",
            Some("Before TLS switch"),
            Some("Working state"),
            true,
        )
        .expect("save labeled snapshot");
    assert_eq!(s3.label.as_deref(), Some("Before TLS switch"));
    assert_eq!(s3.note.as_deref(), Some("Working state"));
    assert_eq!(s3.state_snapshot.as_ref(), Some(&state_snap));

    let summaries = snap_repo.list_snapshots(10).expect("list snapshots");
    let s3_sum = summaries.iter().find(|s| s.id == s3.id).unwrap();
    assert!(s3_sum.has_full_state);
    assert_eq!(s3_sum.label.as_deref(), Some("Before TLS switch"));

    let updated = snap_repo
        .update_snapshot_metadata(&s3.id, Some("Checkpoint v3"), Some("Verified"))
        .expect("update metadata")
        .expect("updated row");
    assert_eq!(updated.label.as_deref(), Some("Checkpoint v3"));
    assert_eq!(updated.note.as_deref(), Some("Verified"));

    // Clearing label/note and missing snapshot returns Ok(None)
    let cleared = snap_repo
        .update_snapshot_metadata(&s3.id, None, None)
        .expect("clear metadata")
        .expect("cleared row");
    assert!(cleared.label.is_none());
    assert!(cleared.note.is_none());
    assert!(snap_repo
        .update_snapshot_metadata("non-existent-snap", Some("x"), None)
        .expect("missing metadata")
        .is_none());

    // record_if_changed_with_state deduplicates identical ManagedStateSnapshot,
    // and mints a new version when only project/domain metadata in state_snapshot changes
    let dedup = snap_repo
        .record_if_changed_with_state(
            "h3",
            std::slice::from_ref(&route),
            &state_snap.caddyfile,
            Some(&state_snap),
            "apply",
            None,
            None,
        )
        .expect("dedup snapshot");
    assert_eq!(dedup.id, s3.id);

    let mut changed_state = state_snap.clone();
    changed_state.projects[0].name = "Web Renamed".to_string();
    let s4 = snap_repo
        .record_if_changed_with_state(
            "h3",
            std::slice::from_ref(&route),
            &changed_state.caddyfile,
            Some(&changed_state),
            "apply",
            None,
            None,
        )
        .expect("mint new snapshot when state changes");
    assert_ne!(s4.id, s3.id);
}

#[test]
fn test_sqlite_project_reorder_and_sort_order_preservation() {
    let storage = SqliteStorage::open_in_memory().expect("open storage");
    let repo = storage.project_repository();

    let p1 = Project::new("One", None, 100).expect("p1");
    let p2 = Project::new("Two", None, 200).expect("p2");
    let p3 = Project::new("Three", None, 300).expect("p3");

    repo.save_project(&p1).expect("save p1");
    repo.save_project(&p2).expect("save p2");
    repo.save_project(&p3).expect("save p3");

    let initial = repo.list_projects().expect("initial list");
    assert_eq!(
        initial.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
        vec!["One", "Two", "Three"]
    );

    // Reorder explicitly
    repo.reorder_projects(&[p3.id, p1.id, p2.id])
        .expect("reorder");
    let reordered = repo.list_projects().expect("reordered list");
    assert_eq!(
        reordered
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>(),
        vec!["Three", "One", "Two"]
    );

    // Updating a project via save_project must preserve its persisted sort_order
    let mut edited_p3 = reordered[0].clone();
    edited_p3.name = "Three Renamed".to_string();
    edited_p3.sort_order = 0;
    repo.save_project(&edited_p3).expect("update p3");

    let after_edit = repo.list_projects().expect("list after edit");
    assert_eq!(after_edit[0].name, "Three Renamed");
    assert_eq!(after_edit[1].name, "One");
    assert_eq!(after_edit[2].name, "Two");
}

#[test]
fn test_rollback_restores_deleted_project_from_snapshot() {
    let storage = SqliteStorage::open_in_memory().expect("open storage");
    let proj_repo = storage.project_repository();
    let route_repo = storage.route_repository();
    let snap_repo = storage.gateway_snapshot_repository();

    let mut project = Project::new(
        "Custom Deleted App",
        Some("/var/www/app".into()),
        1_700_000_000,
    )
    .expect("project");
    project.icon = "rocket".to_string();
    project.icon_color = "#ff5500".to_string();
    project.sort_order = 7;
    proj_repo.save_project(&project).expect("save project");

    let route = Route::new(
        project.id,
        DomainName::parse("app.localhost").expect("domain"),
        UpstreamTarget::parse("127.0.0.1:4100").expect("upstream"),
        TlsMode::InternalCa,
        1_700_000_010,
    );
    route_repo.save_route(&route).expect("save route");

    let (state_snap, _) = locops_core::domain::ManagedStateSnapshot::from_live_state(
        std::slice::from_ref(&project),
        std::slice::from_ref(&route),
        &[],
        "app.localhost {\n  reverse_proxy 127.0.0.1:4100\n}\n",
    );
    let saved = snap_repo
        .save_snapshot_with_state(
            "hash-app",
            std::slice::from_ref(&route),
            &state_snap.caddyfile,
            Some(&state_snap),
            "route_change",
            None,
            Some("Created route app.localhost"),
            true,
        )
        .expect("save snapshot");

    // Delete project -> cascades route out of SQLite
    assert!(proj_repo
        .delete_project(&project.id)
        .expect("delete project"));
    assert!(proj_repo.list_projects().unwrap().is_empty());
    assert!(route_repo.list_all_routes().unwrap().is_empty());

    // Roll back using snapshot's projects list -> original project + route restored cleanly
    let snap_projects = saved
        .state_snapshot
        .as_ref()
        .map(|s| s.projects.as_slice())
        .unwrap_or(&[]);
    let (routes_count, projects_count) = snap_repo
        .replace_state_for_rollback(&saved.routes, snap_projects)
        .expect("replace_state_for_rollback");
    assert_eq!(routes_count, 1);
    assert_eq!(projects_count, 1);

    let restored_projects = proj_repo.list_projects().expect("projects after rollback");
    assert_eq!(restored_projects.len(), 1);
    assert_eq!(restored_projects[0].id, project.id);
    assert_eq!(restored_projects[0].name, "Custom Deleted App");
    assert_eq!(restored_projects[0].icon, "rocket");
    assert_eq!(restored_projects[0].icon_color, "#ff5500");

    let restored_routes = route_repo.list_all_routes().expect("routes after rollback");
    assert_eq!(restored_routes.len(), 1);
    assert_eq!(restored_routes[0].project_id, project.id);
}
