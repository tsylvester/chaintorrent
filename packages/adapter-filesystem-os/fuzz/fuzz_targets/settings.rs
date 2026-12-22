//! Coverage-guided fuzz target over `adapter_filesystem_os::settings` untrusted JSON configuration admission and closed field-key intake, bounded by `MAX_SETTINGS_FUZZ_INPUT_BYTES` and seeded from `malformed_os_filesystem_settings_seed_corpus` (`SI-05`, `PR-04`).

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_filesystem_os::settings::{
    AdmitOsFilesystemSettingsDepsOverrides, AdmitOsFilesystemSettingsParamsOverrides,
    MAX_SETTINGS_FUZZ_INPUT_BYTES, OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION,
    OsFilesystemSettingsError, OsFilesystemSettingsField, SAME_VOLUME_STAGING_DIR_NAME,
    admit_os_filesystem_settings, build_admit_os_filesystem_settings_deps,
    build_admit_os_filesystem_settings_params, malformed_os_filesystem_settings_seed_corpus,
};
use filesystem_port::declaration::{
    FilesystemDeclarationError, FilesystemHolderScope, MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
    MAX_FILESYSTEM_CALL_DEADLINE_MILLIS, MIN_ATOMIC_WRITE_MAX_BYTES,
    MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
};
use libfuzzer_sys::fuzz_target;

static SEED_REPLAY_ONCE: Once = Once::new();

fn exercise_field_boundary(raw: &[u8]) {
    if let Ok(text) = std::str::from_utf8(raw) {
        let by_method = OsFilesystemSettingsField::try_from_name(text);
        let by_trait = OsFilesystemSettingsField::try_from(text);
        assert_eq!(by_method, by_trait);
        if let Ok(field) = by_method {
            assert_eq!(field.name(), text);
        }
    }
}

fn exercise_settings_admission(data: &[u8]) {
    if data.len() > MAX_SETTINGS_FUZZ_INPUT_BYTES {
        return;
    }

    exercise_field_boundary(data);

    let Ok(document) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };

    let deps = build_admit_os_filesystem_settings_deps(
        AdmitOsFilesystemSettingsDepsOverrides::default(),
    );
    let params = build_admit_os_filesystem_settings_params(
        AdmitOsFilesystemSettingsParamsOverrides::default(),
    );

    match admit_os_filesystem_settings(&deps, params, document) {
        Ok(settings) => {
            assert_eq!(
                settings.schema_version(),
                OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION
            );
            assert!(FilesystemHolderScope::ALL.contains(&settings.holder_scope()));
            assert!(settings.root_directory().is_absolute());
            assert_eq!(
                settings.staging_temp_directory(),
                settings
                    .root_directory()
                    .join(SAME_VOLUME_STAGING_DIR_NAME)
                    .as_path()
            );
            assert!(
                (MIN_FILESYSTEM_CALL_DEADLINE_MILLIS..=MAX_FILESYSTEM_CALL_DEADLINE_MILLIS)
                    .contains(&settings.call_deadline_millis())
            );
            assert!(
                (MIN_ATOMIC_WRITE_MAX_BYTES..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES)
                    .contains(&settings.max_io_bytes())
            );
        }
        Err(refusal) => {
            let rendered = refusal.to_string();
            assert!(!rendered.is_empty());
            match &refusal {
                OsFilesystemSettingsError::FilesystemDeclaration(inner) => {
                    let recovered = refusal
                        .source()
                        .and_then(|src| src.downcast_ref::<FilesystemDeclarationError>());
                    assert_eq!(recovered, Some(inner));
                }
                OsFilesystemSettingsError::DocumentNotObject { .. }
                | OsFilesystemSettingsError::OversizedFieldName { .. }
                | OsFilesystemSettingsError::UnknownField { .. }
                | OsFilesystemSettingsError::MissingRequiredField { .. }
                | OsFilesystemSettingsError::UnexpectedValueKind { .. }
                | OsFilesystemSettingsError::InvalidIntegerRepresentation { .. }
                | OsFilesystemSettingsError::UnsupportedSchemaVersion { .. }
                | OsFilesystemSettingsError::OversizedHolderScopeName { .. }
                | OsFilesystemSettingsError::EmptyRootDirectory
                | OsFilesystemSettingsError::RootDirectoryTooLong { .. }
                | OsFilesystemSettingsError::RootDirectoryControlCharacter
                | OsFilesystemSettingsError::RootDirectoryNotAbsolute
                | OsFilesystemSettingsError::RootDirectoryNonCanonicalSegment
                | OsFilesystemSettingsError::RootDirectoryMissingDirectorySegment
                | OsFilesystemSettingsError::RootDirectorySegmentTooLong { .. }
                | OsFilesystemSettingsError::CallDeadlineOutOfBounds { .. }
                | OsFilesystemSettingsError::MaxIoBytesOutOfBounds { .. } => {
                    assert!(refusal.source().is_none());
                }
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    SEED_REPLAY_ONCE.call_once(|| {
        for seed in malformed_os_filesystem_settings_seed_corpus() {
            exercise_settings_admission(&seed);
        }
    });
    exercise_settings_admission(data);
});
