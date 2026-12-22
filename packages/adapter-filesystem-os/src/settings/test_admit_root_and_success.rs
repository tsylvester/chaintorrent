//! Unit tests proving `root_directory` admission refusals, inclusive boundary admission, operational defaults, explicit configuration admission, and read-only accessors for [`super::admit_os_filesystem_settings`] and [`super::OsFilesystemSettings`].

use std::collections::BTreeSet;
use std::path::PathBuf;

use filesystem_port::declaration::{
    FilesystemHolderScope, MAX_ATOMIC_WRITE_PAYLOAD_BYTES, MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
    MAX_PATH_SEGMENT_BYTE_LENGTH, MIN_ATOMIC_WRITE_MAX_BYTES, MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
};

use super::admit_os_filesystem_settings;
use super::interface::{
    DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS, DEFAULT_FILESYSTEM_MAX_IO_BYTES,
    MAX_ROOT_DIRECTORY_BYTE_LENGTH, OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION,
    OsFilesystemSettingsError, OsFilesystemSettingsField, SAME_VOLUME_STAGING_DIR_NAME,
    SettingsJsonValueKind,
};
use super::mock::{
    AdmitOsFilesystemSettingsDepsOverrides, AdmitOsFilesystemSettingsParamsOverrides,
    HOST_BARE_ROOT_DIRECTORY, OsFilesystemSettingsCorruptions,
    build_admit_os_filesystem_settings_deps, build_admit_os_filesystem_settings_params,
    host_absolute_path_from_segments, invalidate_os_filesystem_settings,
};

fn build_max_length_valid_root_directory() -> String {
    let seg_255 = "a".repeat(MAX_PATH_SEGMENT_BYTE_LENGTH);
    let mut path = host_absolute_path_from_segments(&[&seg_255, &seg_255, &seg_255]);
    let remaining = MAX_ROOT_DIRECTORY_BYTE_LENGTH
        .saturating_sub(path.len())
        .saturating_sub(1);
    #[cfg(windows)]
    path.push('\\');
    #[cfg(not(windows))]
    path.push('/');
    path.push_str(&"b".repeat(remaining));
    path
}

/// Covers: SI-05, BRANCH-ADMIT-ROOT-DIRECTORY-MISSING-OR-WRONG-KIND
/// Contract: admit_os_filesystem_settings requires an explicit string root_directory without synthesizing defaults from process environment state.
/// Arrange: corrupted documents omitting root_directory or supplying Null, Bool, Number, Array, and Object values.
/// Act: invoke admit_os_filesystem_settings on each document.
/// Assert: missing returns MissingRequiredField { field: RootDirectory } and wrong kinds return UnexpectedValueKind { field: RootDirectory, expected_kind: String, actual_kind }.
#[test]
fn admit_refuses_missing_or_wrong_kind_root_directory() {
    // Arrange
    let deps =
        build_admit_os_filesystem_settings_deps(AdmitOsFilesystemSettingsDepsOverrides::default());
    let params = build_admit_os_filesystem_settings_params(
        AdmitOsFilesystemSettingsParamsOverrides::default(),
    );
    let missing = invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
        omit_fields: BTreeSet::from([OsFilesystemSettingsField::RootDirectory]),
        ..Default::default()
    });
    let wrong_kind_cases = [
        (serde_json::Value::Null, SettingsJsonValueKind::Null),
        (serde_json::Value::Bool(true), SettingsJsonValueKind::Bool),
        (serde_json::json!(7), SettingsJsonValueKind::Number),
        (
            serde_json::Value::Array(Vec::new()),
            SettingsJsonValueKind::Array,
        ),
        (serde_json::json!({}), SettingsJsonValueKind::Object),
    ];

    // Act
    let missing_res = admit_os_filesystem_settings(&deps, params, missing);

    // Assert
    assert_eq!(
        missing_res,
        Err(OsFilesystemSettingsError::MissingRequiredField {
            field: OsFilesystemSettingsField::RootDirectory,
        })
    );
    for (value, expected_kind) in wrong_kind_cases {
        let doc = invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
            root_directory: Some(value),
            ..Default::default()
        });

        // Act
        let outcome = admit_os_filesystem_settings(&deps, params, doc);

        // Assert
        assert_eq!(
            outcome,
            Err(OsFilesystemSettingsError::UnexpectedValueKind {
                field: OsFilesystemSettingsField::RootDirectory,
                expected_kind: SettingsJsonValueKind::String,
                actual_kind: expected_kind,
            }),
            "{}",
            expected_kind.name()
        );
    }
} // admit_refuses_missing_or_wrong_kind_root_directory

/// Covers: SI-05, PR-04, BRANCH-ADMIT-ROOT-DIRECTORY-PATH-INVALID
/// Contract: admit_os_filesystem_settings refuses empty, >1024-byte, control-character, non-absolute/no-RootDir, non-canonical ("."/".."), bare-root, and >255-byte-segment root_directory strings while admitting a valid 1024-byte boundary root path.
/// Arrange: corrupted root_directory documents for every invalid path variant plus a valid 1024-byte path counterfactual with 255-byte segments.
/// Act: invoke admit_os_filesystem_settings on each invalid document and on the 1024-byte boundary valid document.
/// Assert: every invalid path returns its exact OsFilesystemSettingsError variant and the 1024-byte boundary path admits Ok.
#[test]
fn admit_refuses_all_invalid_root_directory_path_forms_and_admits_max_boundary() {
    // Arrange
    let deps =
        build_admit_os_filesystem_settings_deps(AdmitOsFilesystemSettingsDepsOverrides::default());
    let params = build_admit_os_filesystem_settings_params(
        AdmitOsFilesystemSettingsParamsOverrides::default(),
    );
    let max_valid_root = build_max_length_valid_root_directory();
    assert_eq!(max_valid_root.len(), MAX_ROOT_DIRECTORY_BYTE_LENGTH);
    let over_max_root = format!("{max_valid_root}x");
    let seg_256 = "s".repeat(MAX_PATH_SEGMENT_BYTE_LENGTH.saturating_add(1));

    let mut invalid_cases = vec![
        (
            "empty",
            String::new(),
            OsFilesystemSettingsError::EmptyRootDirectory,
        ),
        (
            "too-long-1025",
            over_max_root,
            OsFilesystemSettingsError::RootDirectoryTooLong {
                actual_bytes: MAX_ROOT_DIRECTORY_BYTE_LENGTH.saturating_add(1),
                max_bytes: MAX_ROOT_DIRECTORY_BYTE_LENGTH,
            },
        ),
        (
            "nul-char",
            format!("{}\0tail", host_absolute_path_from_segments(&["store"])),
            OsFilesystemSettingsError::RootDirectoryControlCharacter,
        ),
        (
            "newline-control",
            format!("{}\ntail", host_absolute_path_from_segments(&["store"])),
            OsFilesystemSettingsError::RootDirectoryControlCharacter,
        ),
        (
            "relative-path",
            String::from("relative/store"),
            OsFilesystemSettingsError::RootDirectoryNotAbsolute,
        ),
        (
            "dot-segment-slash",
            format!("{}/./nested", host_absolute_path_from_segments(&["store"])),
            OsFilesystemSettingsError::RootDirectoryNonCanonicalSegment,
        ),
        (
            "dotdot-segment-backslash",
            format!(
                r"{}\..\escape",
                host_absolute_path_from_segments(&["store"])
            ),
            OsFilesystemSettingsError::RootDirectoryNonCanonicalSegment,
        ),
        (
            "bare-os-root",
            String::from(HOST_BARE_ROOT_DIRECTORY),
            OsFilesystemSettingsError::RootDirectoryMissingDirectorySegment,
        ),
        (
            "segment-256",
            host_absolute_path_from_segments(&[&seg_256]),
            OsFilesystemSettingsError::RootDirectorySegmentTooLong {
                actual_bytes: MAX_PATH_SEGMENT_BYTE_LENGTH.saturating_add(1),
                max_bytes: MAX_PATH_SEGMENT_BYTE_LENGTH,
            },
        ),
    ];
    #[cfg(windows)]
    {
        invalid_cases.push((
            "windows-drive-relative",
            String::from(r"C:relative\store"),
            OsFilesystemSettingsError::RootDirectoryNotAbsolute,
        ));
        invalid_cases.push((
            "windows-verbatim-no-rootdir",
            String::from(r"\\?\COM1"),
            OsFilesystemSettingsError::RootDirectoryNotAbsolute,
        ));
        invalid_cases.push((
            "windows-device-ns-dot-segment",
            String::from(r"\\.\COM1"),
            OsFilesystemSettingsError::RootDirectoryNonCanonicalSegment,
        ));
    }

    for (label, raw_path, expected_err) in invalid_cases {
        let doc = invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions {
            root_directory: Some(serde_json::Value::String(raw_path)),
            ..Default::default()
        });

        // Act
        let outcome = admit_os_filesystem_settings(&deps, params, doc);

        // Assert
        assert_eq!(outcome, Err(expected_err), "{label}");
    }

    let valid_boundary_doc = serde_json::json!({
        "schema_version": OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION,
        "holder_scope": FilesystemHolderScope::PlaintextCasStore.name(),
        "root_directory": max_valid_root,
    });
    let valid_outcome = admit_os_filesystem_settings(&deps, params, valid_boundary_doc);
    assert!(valid_outcome.is_ok(), "{valid_outcome:?}");
} // admit_refuses_all_invalid_root_directory_path_forms_and_admits_max_boundary

/// Covers: SI-05, PR-04, BRANCH-ADMIT-SUCCESS-WITH-DEFAULTS, BRANCH-SETTINGS-ACCESSORS
/// Contract: admit_os_filesystem_settings applies DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS and DEFAULT_FILESYSTEM_MAX_IO_BYTES when omitted and derives staging_temp_directory as root_directory.join("tmp").
/// Arrange: three valid JSON documents omitting both optional fields, omitting only call_deadline_millis, and omitting only max_io_bytes.
/// Act: invoke admit_os_filesystem_settings on all three documents and inspect every read-only accessor.
/// Assert: omitted optional fields receive declared defaults, explicit optional fields are preserved, and staging_temp_directory equals root_directory.join("tmp").
#[test]
fn admit_applies_declared_defaults_and_exposes_accessors() {
    // Arrange
    let deps =
        build_admit_os_filesystem_settings_deps(AdmitOsFilesystemSettingsDepsOverrides::default());
    let params = build_admit_os_filesystem_settings_params(
        AdmitOsFilesystemSettingsParamsOverrides::default(),
    );
    let root_text = host_absolute_path_from_segments(&["chaintorrent", "cas"]);
    let expected_root = PathBuf::from(&root_text);
    let expected_staging = expected_root.join(SAME_VOLUME_STAGING_DIR_NAME);

    let both_omitted = serde_json::json!({
        "schema_version": OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION,
        "holder_scope": FilesystemHolderScope::PlaintextCasStore.name(),
        "root_directory": root_text,
    });
    let only_deadline = serde_json::json!({
        "schema_version": OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION,
        "holder_scope": FilesystemHolderScope::CiphertextStore.name(),
        "root_directory": root_text,
        "call_deadline_millis": 12_345_u64,
    });
    let only_max_io = serde_json::json!({
        "schema_version": OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION,
        "holder_scope": FilesystemHolderScope::JobAndIdempotencyStore.name(),
        "root_directory": root_text,
        "max_io_bytes": 1_048_576_u64,
    });

    // Act
    let res_both = admit_os_filesystem_settings(&deps, params, both_omitted);
    let res_deadline = admit_os_filesystem_settings(&deps, params, only_deadline);
    let res_max_io = admit_os_filesystem_settings(&deps, params, only_max_io);

    // Assert
    let both = match res_both {
        Ok(value) => value,
        Err(err) => unreachable!("valid defaults document must admit: {err}"),
    };
    assert_eq!(both.schema_version(), OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION);
    assert_eq!(
        both.holder_scope(),
        FilesystemHolderScope::PlaintextCasStore
    );
    assert_eq!(both.root_directory(), expected_root.as_path());
    assert_eq!(both.staging_temp_directory(), expected_staging.as_path());
    assert_eq!(
        both.call_deadline_millis(),
        DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS
    );
    assert_eq!(both.max_io_bytes(), DEFAULT_FILESYSTEM_MAX_IO_BYTES);

    let with_deadline = match res_deadline {
        Ok(value) => value,
        Err(err) => unreachable!("valid single-optional document must admit: {err}"),
    };
    assert_eq!(with_deadline.call_deadline_millis(), 12_345_u64);
    assert_eq!(
        with_deadline.max_io_bytes(),
        DEFAULT_FILESYSTEM_MAX_IO_BYTES
    );

    let with_max_io = match res_max_io {
        Ok(value) => value,
        Err(err) => unreachable!("valid single-optional document must admit: {err}"),
    };
    assert_eq!(
        with_max_io.call_deadline_millis(),
        DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS
    );
    assert_eq!(with_max_io.max_io_bytes(), 1_048_576_u64);
} // admit_applies_declared_defaults_and_exposes_accessors

/// Covers: SI-05, PR-04, BRANCH-ADMIT-SUCCESS-EXPLICIT, BRANCH-SETTINGS-ACCESSORS
/// Contract: admit_os_filesystem_settings admits explicit configurations across every FilesystemHolderScope::ALL variant and inclusive min/max deadline and max_io_bytes bounds.
/// Arrange: all ten FilesystemHolderScope::ALL variants paired with inclusive min and max operational bounds and explicit host-absolute root directories.
/// Act: invoke admit_os_filesystem_settings for each scope and boundary combination.
/// Assert: every call returns Ok(OsFilesystemSettings) whose six accessors equal the supplied explicit values and derived {holder_root}/tmp staging path.
#[test]
fn admit_accepts_explicit_settings_across_all_holder_scopes_and_bounds() {
    // Arrange
    let deps =
        build_admit_os_filesystem_settings_deps(AdmitOsFilesystemSettingsDepsOverrides::default());
    let params = build_admit_os_filesystem_settings_params(
        AdmitOsFilesystemSettingsParamsOverrides::default(),
    );
    let bound_pairs = [
        (
            MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
            MIN_ATOMIC_WRITE_MAX_BYTES,
        ),
        (
            MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
            MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
        ),
    ];

    for scope in FilesystemHolderScope::ALL {
        let root_text = host_absolute_path_from_segments(&["chaintorrent", scope.name()]);
        let expected_root = PathBuf::from(&root_text);
        let expected_staging = expected_root.join(SAME_VOLUME_STAGING_DIR_NAME);

        for (deadline, max_io) in bound_pairs {
            let doc = serde_json::json!({
                "schema_version": OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION,
                "holder_scope": scope.name(),
                "root_directory": root_text,
                "call_deadline_millis": deadline,
                "max_io_bytes": max_io,
            });

            // Act
            let outcome = admit_os_filesystem_settings(&deps, params, doc);

            // Assert
            let case_label = format!("{}:{deadline}:{max_io}", scope.name());
            let admitted = match outcome {
                Ok(value) => value,
                Err(err) => {
                    unreachable!("valid explicit settings must admit ({case_label}): {err}")
                }
            };
            assert_eq!(
                admitted.schema_version(),
                OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION,
                "{case_label}"
            );
            assert_eq!(admitted.holder_scope(), scope, "{case_label}");
            assert_eq!(
                admitted.root_directory(),
                expected_root.as_path(),
                "{case_label}"
            );
            assert_eq!(
                admitted.staging_temp_directory(),
                expected_staging.as_path(),
                "{case_label}"
            );
            assert_eq!(admitted.call_deadline_millis(), deadline, "{case_label}");
            assert_eq!(admitted.max_io_bytes(), max_io, "{case_label}");
        }
    }
} // admit_accepts_explicit_settings_across_all_holder_scopes_and_bounds
