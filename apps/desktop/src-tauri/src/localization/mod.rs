//! LocOps dynamic localization subsystem.
//!
//! Provides validation, secure file parsing, on-demand catalog discovery,
//! and template generation for user-provided JSON locale packs (ADR-0007).

pub mod commands;
pub mod pack;
pub mod scanner;
pub mod template;
pub mod validator;

#[cfg(not(test))]
pub use commands::*;

pub use pack::{LocaleCatalog, LocaleDiagnostic, LocaleMetadata, LocalePack, LocaleSummary};
pub use scanner::{read_locale_pack, scan_locale_catalog, BUILTIN_LOCALES};
pub use template::generate_locale_template;
pub use validator::{is_valid_bcp47_tag, validate_locale_file, MAX_LOCALE_FILE_SIZE_BYTES};

#[cfg(test)]
mod tests {
    use super::*;
    use locops_core::domain::app_error::ErrorCode;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn test_bcp47_tag_validation() {
        assert!(is_valid_bcp47_tag("en"));
        assert!(is_valid_bcp47_tag("en-US"));
        assert!(is_valid_bcp47_tag("ru-RU"));
        assert!(is_valid_bcp47_tag("pt-BR"));
        assert!(is_valid_bcp47_tag("zh-Hans"));
        assert!(is_valid_bcp47_tag("de-DE"));

        assert!(!is_valid_bcp47_tag(""));
        assert!(!is_valid_bcp47_tag("en_US"));
        assert!(!is_valid_bcp47_tag("bad..tag"));
        assert!(!is_valid_bcp47_tag("../evil"));
        assert!(!is_valid_bcp47_tag("123"));
    }

    #[test]
    fn test_validate_valid_pack() {
        let dir = tempdir().expect("tempdir failed");
        let file_path = dir.path().join("de-DE.json");

        let json = r#"{
            "schemaVersion": 1,
            "tag": "de-DE",
            "nativeName": "Deutsch",
            "englishName": "German",
            "direction": "ltr",
            "messages": {
                "app.title": "LocOps",
                "nav.projects": "Projekte"
            }
        }"#;
        fs::write(&file_path, json).expect("write failed");

        let pack = validate_locale_file(dir.path(), &file_path).expect("validation should succeed");
        assert_eq!(pack.metadata.tag, "de-DE");
        assert_eq!(pack.metadata.native_name, "Deutsch");
        assert_eq!(pack.metadata.direction, "ltr");
        assert_eq!(
            pack.messages.get("app.title").map(String::as_str),
            Some("LocOps")
        );
        assert_eq!(
            pack.messages.get("nav.projects").map(String::as_str),
            Some("Projekte")
        );
    }

    #[test]
    fn test_validate_oversized_file() {
        let dir = tempdir().expect("tempdir failed");
        let file_path = dir.path().join("de-DE.json");

        // Write file larger than 512 KB
        let large_content = "x".repeat((MAX_LOCALE_FILE_SIZE_BYTES + 10) as usize);
        fs::write(&file_path, large_content).expect("write failed");

        let err = validate_locale_file(dir.path(), &file_path).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidLocalePack);
        assert!(err.message.contains("exceeds maximum limit"));
    }

    #[test]
    fn test_validate_tag_stem_mismatch() {
        let dir = tempdir().expect("tempdir failed");
        let file_path = dir.path().join("fr-FR.json");

        let json = r#"{
            "schemaVersion": 1,
            "tag": "es-ES",
            "nativeName": "Español",
            "englishName": "Spanish",
            "direction": "ltr",
            "messages": { "app.title": "LocOps" }
        }"#;
        fs::write(&file_path, json).expect("write failed");

        let err = validate_locale_file(dir.path(), &file_path).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidLocalePack);
        assert!(err.message.contains("does not match internal locale tag"));
    }

    #[test]
    fn test_validate_malformed_json() {
        let dir = tempdir().expect("tempdir failed");
        let file_path = dir.path().join("es-ES.json");

        fs::write(&file_path, "not valid json at all { }").expect("write failed");

        let err = validate_locale_file(dir.path(), &file_path).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidLocalePack);
        assert!(err.message.contains("Failed to parse locale JSON"));
    }

    #[test]
    fn test_scan_catalog_with_mixed_files() {
        let dir = tempdir().expect("tempdir failed");

        // Valid external pack
        let valid_de = dir.path().join("de-DE.json");
        let valid_json = r#"{
            "schemaVersion": 1,
            "tag": "de-DE",
            "nativeName": "Deutsch",
            "englishName": "German",
            "direction": "ltr",
            "messages": {
                "app.title": "LocOps",
                "nav.projects": "Projekte"
            }
        }"#;
        fs::write(valid_de, valid_json).expect("write failed");

        // Invalid JSON pack
        let broken_es = dir.path().join("es-ES.json");
        fs::write(broken_es, "{ broken json").expect("write failed");

        // Non-JSON file
        let notes = dir.path().join("notes.txt");
        fs::write(notes, "ignore me").expect("write failed");

        let catalog = scan_locale_catalog(dir.path());

        // Always includes built-in ru-RU and en-US
        assert!(catalog
            .locales
            .iter()
            .any(|l| l.tag == "ru-RU" && l.is_builtin));
        assert!(catalog
            .locales
            .iter()
            .any(|l| l.tag == "en-US" && l.is_builtin));

        // Includes valid de-DE
        let de = catalog
            .locales
            .iter()
            .find(|l| l.tag == "de-DE")
            .expect("de-DE should be found");
        assert!(!de.is_builtin);
        assert_eq!(de.native_name, "Deutsch");
        assert!(de.completeness_pct > 0.0 && de.completeness_pct < 100.0);

        // Diagnostics contains error for es-ES.json
        assert!(catalog
            .diagnostics
            .iter()
            .any(|d| d.file_name == "es-ES.json"));

        // notes.txt is completely ignored
        assert!(!catalog
            .diagnostics
            .iter()
            .any(|d| d.file_name == "notes.txt"));
    }

    #[test]
    fn test_template_generation_valid() {
        let template_json = generate_locale_template();
        let parsed: serde_json::Value =
            serde_json::from_str(&template_json).expect("template must be valid JSON");

        assert_eq!(parsed["schemaVersion"], 1);
        assert_eq!(parsed["tag"], "xx-XX");
        assert_eq!(parsed["flag"], "DE");
        assert_eq!(parsed["direction"], "ltr");
        assert!(
            parsed["messages"]
                .as_object()
                .expect("messages object")
                .len()
                > 30
        );
    }

    #[test]
    fn test_flag_validation_and_region_derivation() {
        let dir = tempdir().expect("tempdir failed");

        // Explicit flag normalized to uppercase
        let explicit_fr = dir.path().join("fr-CA.json");
        fs::write(
            &explicit_fr,
            r#"{
                "schemaVersion": 1,
                "tag": "fr-CA",
                "flag": "fr",
                "nativeName": "Français",
                "englishName": "French",
                "direction": "ltr",
                "messages": { "app.title": "LocOps" }
            }"#,
        )
        .expect("write");
        let fr_pack = validate_locale_file(dir.path(), &explicit_fr).expect("valid explicit flag");
        assert_eq!(fr_pack.metadata.flag.as_deref(), Some("FR"));

        // Omitted flag auto-derived from BCP 47 region subtag
        let derived_cn = dir.path().join("zh-CN.json");
        fs::write(
            &derived_cn,
            r#"{
                "schemaVersion": 1,
                "tag": "zh-CN",
                "nativeName": "简体中文",
                "englishName": "Chinese (Simplified)",
                "direction": "ltr",
                "messages": { "app.title": "LocOps" }
            }"#,
        )
        .expect("write");
        let cn_pack = validate_locale_file(dir.path(), &derived_cn).expect("valid derived flag");
        assert_eq!(cn_pack.metadata.flag.as_deref(), Some("CN"));

        // Invalid non-ISO flag rejected cleanly
        let bad_flag = dir.path().join("es-ES.json");
        fs::write(
            &bad_flag,
            r#"{
                "schemaVersion": 1,
                "tag": "es-ES",
                "flag": "<svg>",
                "nativeName": "Español",
                "englishName": "Spanish",
                "direction": "ltr",
                "messages": { "app.title": "LocOps" }
            }"#,
        )
        .expect("write");
        let err = validate_locale_file(dir.path(), &bad_flag).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidLocalePack);
        assert!(err.message.contains("2-letter ISO country code"));
    }
}
