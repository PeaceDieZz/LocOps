//! Migrations module.

pub mod runner;

pub use runner::{
    create_pre_migration_backup, get_user_version, prune_automatic_backups, restore_from_backup,
    run_migrations, run_migrations_capturing_backup, set_user_version,
    verify_sqlite_file_integrity, Migration, CURRENT_SCHEMA_VERSION, MIGRATIONS,
};
