use locops_storage::connection;
use locops_storage::migrations::{
    get_user_version, run_migrations, set_user_version, CURRENT_SCHEMA_VERSION,
};
use tempfile::tempdir;

#[test]
fn test_fresh_in_memory_migration() {
    let mut conn = connection::open_in_memory().expect("open in-memory db");
    let version = run_migrations(&mut conn, None, None).expect("run migrations");

    assert_eq!(version, CURRENT_SCHEMA_VERSION);
    assert_eq!(
        get_user_version(&conn).expect("get user_version"),
        CURRENT_SCHEMA_VERSION
    );

    // Verify tables exist
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;")
        .expect("prepare");
    let table_names: Vec<String> = stmt
        .query_map([], |row| row.get(0))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect();

    assert!(table_names.contains(&"projects".to_string()));
    assert!(table_names.contains(&"routes".to_string()));
    assert!(table_names.contains(&"change_records".to_string()));
    assert!(table_names.contains(&"domains".to_string()));
    assert!(table_names.contains(&"gateway_config_snapshots".to_string()));
    assert!(table_names.contains(&"gateway_saved_configs".to_string()));
}

#[test]
fn test_migration_idempotent() {
    let mut conn = connection::open_in_memory().expect("open in-memory db");

    let v1 = run_migrations(&mut conn, None, None).expect("run migrations pass 1");
    assert_eq!(v1, CURRENT_SCHEMA_VERSION);

    // Running again without new migrations returns current version
    let v2 = run_migrations(&mut conn, None, None).expect("run migrations pass 2");
    assert_eq!(v2, CURRENT_SCHEMA_VERSION);
}

#[test]
fn test_file_database_pre_migration_backup() {
    let dir = tempdir().expect("create tempdir");
    let db_path = dir.path().join("locops.db");
    let backup_dir = dir.path().join("backups");

    // Open file db, set initial user_version = 0, add sample data
    {
        let conn = connection::open_database(&db_path).expect("open db");
        set_user_version(&conn, 0).expect("set version");
        conn.execute("CREATE TABLE test_data (val TEXT);", [])
            .expect("create table");
        conn.execute("INSERT INTO test_data (val) VALUES ('persisted');", [])
            .expect("insert");
    }

    // Now run migrations with backup_dir provided
    {
        let mut conn = connection::open_database(&db_path).expect("reopen db");
        let v =
            run_migrations(&mut conn, Some(&db_path), Some(&backup_dir)).expect("run migrations");
        assert_eq!(v, CURRENT_SCHEMA_VERSION);
    }

    // Verify backup file exists in backups/
    let backups: Vec<_> = std::fs::read_dir(&backup_dir)
        .expect("read backup dir")
        .map(|entry| entry.expect("entry").path())
        .collect();

    assert_eq!(backups.len(), 1);
    let backup_file = &backups[0];
    let file_name = backup_file.file_name().unwrap().to_string_lossy();
    assert!(file_name.starts_with("pre-migration-"));
    assert!(!file_name.starts_with("pre-migration-v"));
    assert!(file_name.ends_with(".db"));
}

#[test]
fn test_downgrade_guard_rejects_future_schema_version() {
    use locops_storage::StorageError;

    let mut conn = connection::open_in_memory().expect("open in-memory db");
    set_user_version(&conn, 999).expect("set future version");

    let err = run_migrations(&mut conn, None, None).expect_err("must reject downgrade");
    match err {
        StorageError::IncompatibleSchemaVersion { found, supported } => {
            assert_eq!(found, 999);
            assert_eq!(supported, CURRENT_SCHEMA_VERSION);
        }
        other => panic!("Expected IncompatibleSchemaVersion, got {other:?}"),
    }
}

#[test]
fn test_wal_checkpoint_backup_and_restore_cleans_sidecars() {
    use locops_storage::migrations::restore_from_backup;

    let dir = tempdir().expect("create tempdir");
    let db_path = dir.path().join("wal_test.db");
    let backup_path = dir.path().join("wal_backup.db");

    {
        let conn = connection::open_database(&db_path).expect("open wal db");
        set_user_version(&conn, CURRENT_SCHEMA_VERSION).expect("set version");
        conn.execute("CREATE TABLE wal_items (val TEXT);", [])
            .expect("create table");
        conn.execute("INSERT INTO wal_items (val) VALUES ('clean');", [])
            .expect("insert clean");
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .expect("checkpoint");
    }

    std::fs::copy(&db_path, &backup_path).expect("copy clean backup");

    // Simulate stale WAL/SHM sidecar files remaining after a crash
    let wal_path = dir.path().join("wal_test.db-wal");
    let shm_path = dir.path().join("wal_test.db-shm");
    std::fs::write(&wal_path, b"stale-wal-frames").expect("write stale wal");
    std::fs::write(&shm_path, b"stale-shm-bytes").expect("write stale shm");

    restore_from_backup(&db_path, &backup_path).expect("restore backup");
    assert!(!wal_path.exists(), "Stale -wal sidecar must be removed");
    assert!(!shm_path.exists(), "Stale -shm sidecar must be removed");

    let conn = connection::open_database(&db_path).expect("reopen restored db");
    let val: String = conn
        .query_row("SELECT val FROM wal_items;", [], |r| r.get(0))
        .expect("query restored row");
    assert_eq!(val, "clean");
}

#[test]
fn test_sqlite_storage_open_rejects_future_schema_without_wal_mutation_and_drops_handle_on_rollback(
) {
    use locops_storage::{SqliteStorage, StorageError};

    let dir = tempdir().expect("create tempdir");

    // 1. Future schema database must be rejected by open_database BEFORE journal_mode=WAL is written
    let future_db = dir.path().join("future.db");
    {
        let raw_conn = rusqlite::Connection::open(&future_db).expect("raw open");
        set_user_version(&raw_conn, CURRENT_SCHEMA_VERSION + 10).expect("set future version");
    }
    let future_wal = dir.path().join("future.db-wal");
    let err = match SqliteStorage::open(&future_db, dir.path().join("backups")) {
        Ok(_) => panic!("future schema DB must fail"),
        Err(e) => e,
    };
    assert!(matches!(
        err,
        StorageError::IncompatibleSchemaVersion { .. }
    ));
    assert!(
        !future_wal.exists(),
        "Downgrade guard must not create/mutate -wal sidecar on a newer-schema DB"
    );

    // 2. Conflicting pre-existing `routes` column causes v003 ALTER TABLE failure AFTER v001/v002 commit
    // -> SqliteStorage::open drops handle and restores intact snapshot cleanly on Windows & Linux
    let failing_db = dir.path().join("conflict.db");
    let backup_dir = dir.path().join("conflict_backups");
    {
        let conn = connection::open_database(&failing_db).expect("open failing db");
        conn.execute("CREATE TABLE routes (websocket_support INTEGER);", [])
            .expect("create conflicting routes table");
        conn.execute("INSERT INTO routes (websocket_support) VALUES (42);", [])
            .expect("insert sentinel");
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }

    let err_mig = match SqliteStorage::open(&failing_db, &backup_dir) {
        Ok(_) => panic!("migration conflict must fail"),
        Err(e) => e,
    };
    assert!(matches!(err_mig, StorageError::MigrationError { .. }));
    assert!(!dir.path().join("conflict.db-wal").exists());

    // Original row must remain intact after rollback
    let verify_conn = connection::open_database(&failing_db).expect("reopen rolled-back db");
    let val: i64 = verify_conn
        .query_row("SELECT websocket_support FROM routes;", [], |r| r.get(0))
        .expect("query original row");
    assert_eq!(val, 42);
}

#[test]
fn test_v009_project_sort_order_backfills_existing_rows() {
    use locops_core::ports::ProjectRepositoryPort;
    use locops_storage::SqliteStorage;

    let dir = tempdir().expect("create tempdir");
    let db_path = dir.path().join("upgrade_v8_to_v9.db");
    let backup_dir = dir.path().join("backups");

    {
        let conn = connection::open_database(&db_path).expect("open db");
        set_user_version(&conn, 8).expect("set v8");
        conn.execute_batch(
            "CREATE TABLE projects (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                root_path TEXT,
                icon TEXT NOT NULL DEFAULT 'folder',
                icon_color TEXT NOT NULL DEFAULT 'accent',
                created_at_epoch_s INTEGER NOT NULL
            );
            CREATE TABLE gateway_config_snapshots (
                id TEXT PRIMARY KEY,
                version INTEGER NOT NULL UNIQUE,
                timestamp_epoch_s INTEGER NOT NULL,
                config_hash TEXT NOT NULL,
                routes_json TEXT NOT NULL,
                caddyfile_preview TEXT NOT NULL,
                trigger_kind TEXT NOT NULL,
                note TEXT,
                is_active INTEGER NOT NULL DEFAULT 0
            );
            INSERT INTO projects (id, name, created_at_epoch_s) VALUES
                ('00000000-0000-0000-0000-000000000001', 'Alpha', 100),
                ('00000000-0000-0000-0000-000000000002', 'Beta', 200),
                ('00000000-0000-0000-0000-000000000003', 'Gamma', 300);",
        )
        .expect("seed v8 rows");
    }

    let storage = SqliteStorage::open(&db_path, &backup_dir).expect("upgrade to v9");
    let projects = storage
        .project_repository()
        .list_projects()
        .expect("list projects");
    assert_eq!(projects.len(), 3);
    assert_eq!(projects[0].name, "Alpha");
    assert_eq!(projects[0].sort_order, 0);
    assert_eq!(projects[1].name, "Beta");
    assert_eq!(projects[1].sort_order, 1);
    assert_eq!(projects[2].name, "Gamma");
    assert_eq!(projects[2].sort_order, 2);
}

#[test]
fn test_v011_config_history_drops_version_and_pre_v010_rows() {
    use locops_core::domain::config_history::ManagedStateSnapshot;
    use locops_storage::SqliteStorage;

    let dir = tempdir().expect("create tempdir");
    let db_path = dir.path().join("upgrade_v10_to_v11.db");
    let backup_dir = dir.path().join("backups");

    let (full_snap, _) = ManagedStateSnapshot::from_live_state(&[], &[], &[], "# v10 full");
    let full_snap_json = serde_json::to_string(&full_snap).unwrap();

    {
        let conn = connection::open_database(&db_path).expect("open db");
        set_user_version(&conn, 10).expect("set v10");
        conn.execute_batch(
            "CREATE TABLE gateway_config_snapshots (
                id TEXT PRIMARY KEY,
                version INTEGER NOT NULL UNIQUE,
                timestamp_epoch_s INTEGER NOT NULL,
                config_hash TEXT NOT NULL,
                routes_json TEXT NOT NULL,
                caddyfile_preview TEXT NOT NULL,
                trigger_kind TEXT NOT NULL,
                label TEXT,
                note TEXT,
                is_active INTEGER NOT NULL DEFAULT 0,
                state_json TEXT
            );
            INSERT INTO gateway_config_snapshots (
                id, version, timestamp_epoch_s, config_hash, routes_json,
                caddyfile_preview, trigger_kind, label, note, is_active, state_json
            ) VALUES (
                'legacy-snap-1', 1, 1700000000, 'legacyhash', '[]',
                '# legacy', 'initial', NULL, 'Legacy baseline', 0, NULL
            );",
        )
        .expect("seed v10 legacy row");
        conn.execute(
            "INSERT INTO gateway_config_snapshots (
                id, version, timestamp_epoch_s, config_hash, routes_json,
                caddyfile_preview, trigger_kind, label, note, is_active, state_json
            ) VALUES (?1, 2, 1700000100, 'fullhash', '[]', '# v10 full', 'manual', 'Baseline', 'Saved', 1, ?2);",
            rusqlite::params!["full-snap-2", full_snap_json],
        )
        .expect("seed v10 full row");
    }

    let storage = SqliteStorage::open(&db_path, &backup_dir).expect("upgrade to v11");
    let snap_repo = storage.gateway_snapshot_repository();
    let summaries = snap_repo.list_snapshots(10).expect("list snapshots");
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].id, "full-snap-2");
    assert!(summaries[0].has_full_state);
    assert_eq!(summaries[0].label.as_deref(), Some("Baseline"));
    assert!(snap_repo
        .get_snapshot("legacy-snap-1")
        .expect("query legacy")
        .is_none());

    let full = snap_repo
        .get_snapshot("full-snap-2")
        .expect("get snapshot")
        .expect("full snapshot exists");
    assert!(full.state_snapshot.is_some());
    assert_eq!(full.note.as_deref(), Some("Saved"));
    drop(storage);

    let check_conn = connection::open_database(&db_path).expect("reopen upgraded v11 db");
    let has_version_col: i64 = check_conn
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('gateway_config_snapshots') WHERE name = 'version';",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(has_version_col, 0, "version column must be removed in v011");
}

#[test]
fn test_full_v1_to_current_upgrade_preserves_all_user_data_and_integrity() {
    use locops_core::ports::{ProjectRepositoryPort, RouteRepositoryPort};
    use locops_storage::migrations::{verify_sqlite_file_integrity, MIGRATIONS};
    use locops_storage::SqliteStorage;

    let dir = tempdir().expect("create tempdir");
    let db_path = dir.path().join("upgrade_v1_to_current.db");
    let backup_dir = dir.path().join("backups");

    let proj_id = "11111111-1111-4111-8111-111111111111";
    let route_id = "22222222-2222-4222-8222-222222222222";
    {
        let conn = connection::open_database(&db_path).expect("open v1 db");
        conn.execute_batch(MIGRATIONS[0].sql).expect("apply v001");
        set_user_version(&conn, 1).expect("set user_version = 1");
        conn.execute(
            "INSERT INTO projects (id, name, root_path, created_at_epoch_s) VALUES (?1, ?2, ?3, ?4);",
            rusqlite::params![proj_id, "Legacy App", "/srv/legacy", 1_690_000_000i64],
        )
        .expect("insert v1 project");
        conn.execute(
            "INSERT INTO routes (id, project_id, domain, target_host, target_port, tls_mode, status, created_at_epoch_s)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);",
            rusqlite::params![
                route_id,
                proj_id,
                "legacy.localhost",
                "127.0.0.1",
                8080i64,
                "internal_ca",
                "active",
                1_690_000_100i64
            ],
        )
        .expect("insert v1 route");
        conn.execute(
            "INSERT INTO change_records (id, timestamp_epoch_s, actor, target_id, operation, payload)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6);",
            rusqlite::params!["chg-1", 1_690_000_200i64, "user", route_id, "Create", "{}"],
        )
        .expect("insert v1 change record");
    }

    let storage = SqliteStorage::open(&db_path, &backup_dir).expect("upgrade v1 -> current");
    assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);

    let projects = storage.project_repository().list_projects().unwrap();
    assert_eq!(projects.len(), 1);
    assert_eq!(projects[0].name, "Legacy App");
    assert_eq!(projects[0].root_path.as_deref(), Some("/srv/legacy"));
    assert_eq!(projects[0].icon, "folder");
    assert_eq!(projects[0].icon_color, "accent");
    assert_eq!(projects[0].sort_order, 0);

    let routes = storage.route_repository().list_all_routes().unwrap();
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].domain.as_str(), "legacy.localhost");
    assert_eq!(
        routes[0].target,
        locops_core::domain::UpstreamTarget::new("127.0.0.1", 8080).unwrap()
    );
    assert_eq!(routes[0].tls_mode, locops_core::domain::TlsMode::InternalCa);
    assert_eq!(routes[0].status, locops_core::domain::RouteStatus::Active);
    assert!(routes[0].websocket_support);
    assert!(routes[0].custom_headers.is_empty());

    drop(storage);

    // Verify full integrity_check, zero FK violations, change_records intact, and backup verified
    let check_conn = connection::open_database(&db_path).expect("reopen upgraded db");
    let integrity: String = check_conn
        .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
    let fk_count: usize = check_conn
        .prepare("PRAGMA foreign_key_check;")
        .unwrap()
        .query_map([], |_| Ok(()))
        .unwrap()
        .count();
    assert_eq!(fk_count, 0);
    let chg_cnt: i64 = check_conn
        .query_row(
            "SELECT COUNT(*) FROM change_records WHERE id = 'chg-1';",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(chg_cnt, 1);

    let backups: Vec<_> = std::fs::read_dir(&backup_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    assert_eq!(backups.len(), 1);
    let b_name = backups[0]
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();
    assert!(b_name.starts_with("pre-migration-"));
    assert!(!b_name.starts_with("pre-migration-v"));
    let backup_ver = verify_sqlite_file_integrity(&backups[0]).expect("backup snapshot valid");
    assert_eq!(backup_ver, 1);
    assert!(!backup_dir.join(format!("{b_name}-wal")).exists());
    assert!(!backup_dir.join(format!("{b_name}-shm")).exists());
    // Repeated verification stays idempotent and creates zero sidecars
    assert_eq!(
        verify_sqlite_file_integrity(&backups[0]).expect("second verification pass succeeds"),
        1
    );
    assert!(!backup_dir.join(format!("{b_name}-wal")).exists());
    assert!(!backup_dir.join(format!("{b_name}-shm")).exists());
}

#[test]
fn test_mid_chain_v5_migration_failure_rolls_back_cleanly() {
    use locops_storage::migrations::{verify_sqlite_file_integrity, MIGRATIONS};
    use locops_storage::{SqliteStorage, StorageError};

    let dir = tempdir().expect("create tempdir");
    let db_path = dir.path().join("mid_chain_fail.db");
    let backup_dir = dir.path().join("backups");

    let proj_id = "11111111-1111-4111-8111-111111111111";
    {
        let mut conn = connection::open_database(&db_path).expect("open db");
        for m in MIGRATIONS.iter().filter(|m| m.version <= 5) {
            conn.execute_batch(m.sql).expect("apply v1..v5");
        }
        set_user_version(&conn, 5).expect("set v5");
        conn.execute(
            "INSERT INTO projects (id, name, root_path, icon, created_at_epoch_s)
             VALUES (?1, ?2, ?3, ?4, ?5);",
            rusqlite::params![
                proj_id,
                "PreservedV5",
                "/srv/v5",
                "server",
                1_700_000_000i64
            ],
        )
        .expect("insert v5 project");
        // Inject schema conflict affecting v007 AFTER v006 succeeds
        conn.execute("ALTER TABLE projects ADD COLUMN icon_color TEXT;", [])
            .expect("inject conflicting column");
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        let _ = &mut conn;
    }

    let err = match SqliteStorage::open(&db_path, &backup_dir) {
        Ok(_) => panic!("mid-chain v7 migration conflict must fail"),
        Err(e) => e,
    };
    assert!(matches!(
        err,
        StorageError::MigrationError { version: 7, .. }
    ));
    assert!(!dir.path().join("mid_chain_fail.db-wal").exists());

    // Restored DB must still sit cleanly at v5 with 100% intact user data
    let restored_ver = verify_sqlite_file_integrity(&db_path).expect("restored db healthy");
    assert_eq!(restored_ver, 5);
    let verify_conn = connection::open_database(&db_path).expect("reopen rolled-back v5 db");
    let name: String = verify_conn
        .query_row(
            "SELECT name FROM projects WHERE id = ?1;",
            rusqlite::params![proj_id],
            |r| r.get(0),
        )
        .expect("original v5 project must survive");
    assert_eq!(name, "PreservedV5");
    let v6_table_exists: i64 = verify_conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='gateway_config_snapshots';",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        v6_table_exists, 0,
        "v006 gateway_config_snapshots table must not survive rollback to v5"
    );
}

#[test]
fn test_verify_sqlite_file_integrity_rejects_corrupt_and_future_schema() {
    use locops_storage::migrations::verify_sqlite_file_integrity;
    use locops_storage::StorageError;

    let dir = tempdir().expect("create tempdir");

    // 1. Corrupt header rejected
    let corrupt_path = dir.path().join("corrupt.db");
    std::fs::write(&corrupt_path, b"not-a-sqlite-file").unwrap();
    assert!(verify_sqlite_file_integrity(&corrupt_path).is_err());

    // 2. Future schema rejected read-only without spawning -wal sidecar
    let future_path = dir.path().join("future.db");
    {
        let conn = rusqlite::Connection::open(&future_path).unwrap();
        set_user_version(&conn, CURRENT_SCHEMA_VERSION + 5).unwrap();
    }
    let res = verify_sqlite_file_integrity(&future_path);
    assert!(matches!(
        res,
        Err(StorageError::IncompatibleSchemaVersion { .. })
    ));
    assert!(!dir.path().join("future.db-wal").exists());

    // 3. Cyrillic, spaces, '#' and '%20' paths open cleanly via immutable URI with zero sidecars,
    //    and stray un-checkpointed -wal sidecars are explicitly rejected
    let special_dir = dir.path().join("Проекты Тест #1%20");
    std::fs::create_dir_all(&special_dir).unwrap();
    let special_db = special_dir.join("backup copy #1.db");
    {
        let conn = connection::open_database(&special_db).expect("create WAL test db");
        conn.execute_batch(
            "CREATE TABLE items (id INTEGER PRIMARY KEY); INSERT INTO items VALUES (42); PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .unwrap();
    }
    let _ = std::fs::remove_file(special_dir.join("backup copy #1.db-wal"));
    let _ = std::fs::remove_file(special_dir.join("backup copy #1.db-shm"));

    for _ in 0..2 {
        verify_sqlite_file_integrity(&special_db).expect("immutable URI must handle Cyrillic/#/%");
        assert!(!special_dir.join("backup copy #1.db-wal").exists());
        assert!(!special_dir.join("backup copy #1.db-shm").exists());
    }

    std::fs::write(special_dir.join("backup copy #1.db-wal"), b"stray-wal").unwrap();
    assert!(verify_sqlite_file_integrity(&special_db).is_err());
}

#[test]
fn test_prune_automatic_backups_preserves_minimum_and_never_deletes_corrupt_archives() {
    use locops_storage::migrations::prune_automatic_backups;

    let dir = tempdir().expect("create tempdir");
    let backup_dir = dir.path();

    // Write older files first, pause briefly so mtime strictly separates newest 3, then write newest 3
    for i in 1..=6 {
        let p = backup_dir.join(format!("pre-migration-v9-2026112700000{i}-abcd.db"));
        std::fs::write(p, b"db").unwrap();
    }
    let p_restore_old = backup_dir.join("pre_restore-20261127000101-ef01.db");
    std::fs::write(&p_restore_old, b"db").unwrap();
    for i in 1..=2 {
        let p = backup_dir.join(format!(
            "pre-migration-settings-v1-2026112700000{i}-1234.json"
        ));
        std::fs::write(p, b"{}").unwrap();
    }

    std::thread::sleep(std::time::Duration::from_millis(30));

    let newest_dbs = [
        "pre_restore-20261127000102-ef01.db",
        "pre_restore-20261127000103-ef01.db",
        "pre_restore-20261127000104-ef01.db",
    ];
    for name in &newest_dbs {
        std::fs::write(backup_dir.join(name), b"db").unwrap();
    }
    let newest_cfgs = [
        "pre-migration-settings-v1-20261127000003-1234.json",
        "pre-migration-settings-v1-20261127000004-1234.json",
        "pre-migration-settings-v1-20261127000005-1234.json",
    ];
    for name in &newest_cfgs {
        std::fs::write(backup_dir.join(name), b"{}").unwrap();
    }

    std::fs::write(backup_dir.join("corrupt-20261127000000.db"), b"bad").unwrap();
    std::fs::write(
        backup_dir.join("corrupt-settings-20261127000000.json"),
        b"bad",
    )
    .unwrap();
    std::fs::write(backup_dir.join("manual-export.locops-backup.json"), b"{}").unwrap();
    #[cfg(unix)]
    {
        let target = dir.path().join("manual-export.locops-backup.json");
        std::os::unix::fs::symlink(
            &target,
            backup_dir.join("pre-migration-v9-20261127000000-symlink.db"),
        )
        .unwrap();
    }

    // Even requesting keep_count = 1 must retain the safety floor of 3 NEWEST per bucket
    let removed = prune_automatic_backups(backup_dir, 1);
    assert_eq!(removed, (10 - 3) + (5 - 3));

    let names: Vec<String> = std::fs::read_dir(backup_dir)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    assert!(names.contains(&"corrupt-20261127000000.db".to_string()));
    assert!(names.contains(&"corrupt-settings-20261127000000.json".to_string()));
    assert!(names.contains(&"manual-export.locops-backup.json".to_string()));

    for expected in newest_dbs {
        assert!(
            names.contains(&expected.to_string()),
            "newest DB backup {expected} must survive pruning"
        );
    }
    for expected in newest_cfgs {
        assert!(
            names.contains(&expected.to_string()),
            "newest settings backup {expected} must survive pruning"
        );
    }
    assert!(!names.contains(&"pre-migration-v9-20261127000001-abcd.db".to_string()));
    assert!(!names.contains(&"pre_restore-20261127000101-ef01.db".to_string()));
    assert!(!names.contains(&"pre-migration-settings-v1-20261127000001-1234.json".to_string()));
    #[cfg(unix)]
    assert!(
        std::fs::symlink_metadata(backup_dir.join("pre-migration-v9-20261127000000-symlink.db"))
            .is_ok(),
        "symlinks inside backups/ must never be deleted"
    );

    let remaining_db = names
        .iter()
        .filter(|n| {
            (n.starts_with("pre-migration-v") || n.starts_with("pre_restore-"))
                && n.ends_with(".db")
                && !n.contains("symlink")
        })
        .count();
    let remaining_cfg = names
        .iter()
        .filter(|n| n.starts_with("pre-migration-settings-"))
        .count();
    assert_eq!(remaining_db, 3);
    assert_eq!(remaining_cfg, 3);
}

#[cfg(unix)]
#[test]
fn test_sqlite_backups_and_restores_enforce_owner_only_permissions() {
    use locops_storage::migrations::{create_pre_migration_backup, restore_from_backup};
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().expect("create tempdir");
    let db_path = dir.path().join("perm_test.db");
    let backup_dir = dir.path().join("backups");
    {
        let conn = connection::open_database(&db_path).unwrap();
        conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY);")
            .unwrap();
    }

    let snap = create_pre_migration_backup(&db_path, &backup_dir, 1).expect("create backup");
    let dir_mode = std::fs::metadata(&backup_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    let snap_mode = std::fs::metadata(&snap).unwrap().permissions().mode() & 0o777;
    assert_eq!(snap_mode, 0o600);

    restore_from_backup(&db_path, &snap).expect("restore backup");
    let restored_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(restored_mode, 0o600);
}

#[test]
fn test_prune_automatic_backups_includes_pre_update_snapshots() {
    use locops_storage::migrations::prune_automatic_backups;

    let dir = tempdir().expect("create tempdir");
    let backup_dir = dir.path();

    for i in 1..=5 {
        let p = backup_dir.join(format!("pre-update-2026121400000{i}-abcd.db"));
        std::fs::write(p, b"db").unwrap();
    }

    let removed = prune_automatic_backups(backup_dir, 3);
    assert_eq!(removed, 2);

    let remaining = std::fs::read_dir(backup_dir)
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("pre-update-") && n.ends_with(".db"))
        })
        .count();
    assert_eq!(remaining, 3);
}
