//! Unit tests, persisted regression replay, and `proptest` property tests for JSON bytes and `serde_json::Value` settings admission.

use std::error::Error;

use cas_port::declaration::{
    CasDeclarationDomain, CasDeclarationError, CasEvictionFormDescriptor, CasTarballByteLimit,
    CasTarballLimitPresetParams, MAX_CAS_TARBALL_BYTE_LENGTH,
};
use serde_json::json;

use super::{
    DEFAULT_CAS_CALL_DEADLINE_MILLIS, DEFAULT_CAS_EVICTION_FORM,
    DEFAULT_CAS_MAX_CONCURRENT_COMMITS, DEFAULT_CAS_MAX_PINNED_PROJECTS_PER_ROOT,
    DEFAULT_CAS_QUOTA_FORM, DEFAULT_CAS_STAGING_SUBDIR_NAME, DEFAULT_CAS_TARBALL_LIMIT_PRESET,
    FILESYSTEM_CAS_SETTINGS_SCHEMA_VERSION_V1, FilesystemCasJsonBytesAdmissionParamsOverrides,
    FilesystemCasJsonExpectedType, FilesystemCasJsonValueAdmissionParamsOverrides,
    FilesystemCasPathRejectionReason, FilesystemCasSettingsError, FilesystemCasSettingsField,
    MAX_CAS_MAX_CONCURRENT_COMMITS, MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT,
    MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES, MAX_FILESYSTEM_CAS_SETTINGS_JSON_DEPTH,
    MIN_CAS_MAX_CONCURRENT_COMMITS, MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT,
    admit_filesystem_cas_settings_json_bytes, admit_filesystem_cas_settings_value,
    build_filesystem_cas_json_bytes_admission_params,
    build_filesystem_cas_json_value_admission_params,
};

/// Covers: XA-01, BRANCH-ADMIT-BYTES-REJECT-OVERSIZED, BRANCH-ADMIT-BYTES-REJECT-MALFORMED-SYNTAX, BRANCH-ADMIT-BYTES-DELEGATE-VALUE
/// Contract: `admit_filesystem_cas_settings_json_bytes` refuses oversized buffers ahead of parsing, refuses malformed JSON/UTF-8 syntax, and delegates valid JSON to `admit_filesystem_cas_settings_value`.
/// Arrange: an oversized byte slice (`MAX + 1`), malformed JSON and invalid UTF-8 slices, and a valid minimal JSON byte slice.
/// Act: invoke `admit_filesystem_cas_settings_json_bytes` on each buffer and compare the valid result with `admit_filesystem_cas_settings_value`.
/// Assert: oversized returns `RawJsonExceedsCeiling`, invalid syntax/UTF-8 returns `MalformedJsonSyntax`, and valid bytes produce the identical `Ok(FilesystemCasSettings)` as value admission.
#[test]
fn admit_bytes_enforces_size_syntax_and_delegation() {
    // Arrange
    let oversized = vec![b' '; MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES.saturating_add(1)];
    let malformed_json = b"{\"schema_version\": 1";
    let invalid_utf8: &[u8] = &[0xff, 0xfe, 0xfd];
    let valid_bytes = br#"{"schema_version":1,"cas_root_path":"/var/lib/chaintorrent/cas"}"#;
    let valid_value = json!({
        "schema_version": 1,
        "cas_root_path": "/var/lib/chaintorrent/cas"
    });

    // Act
    let oversized_res =
        admit_filesystem_cas_settings_json_bytes(build_filesystem_cas_json_bytes_admission_params(
            &oversized,
            FilesystemCasJsonBytesAdmissionParamsOverrides::default(),
        ));
    let malformed_res =
        admit_filesystem_cas_settings_json_bytes(build_filesystem_cas_json_bytes_admission_params(
            malformed_json,
            FilesystemCasJsonBytesAdmissionParamsOverrides::default(),
        ));
    let invalid_utf8_res =
        admit_filesystem_cas_settings_json_bytes(build_filesystem_cas_json_bytes_admission_params(
            invalid_utf8,
            FilesystemCasJsonBytesAdmissionParamsOverrides::default(),
        ));
    let bytes_ok =
        admit_filesystem_cas_settings_json_bytes(build_filesystem_cas_json_bytes_admission_params(
            valid_bytes,
            FilesystemCasJsonBytesAdmissionParamsOverrides::default(),
        ));
    let value_ok =
        admit_filesystem_cas_settings_value(build_filesystem_cas_json_value_admission_params(
            &valid_value,
            FilesystemCasJsonValueAdmissionParamsOverrides::default(),
        ));

    // Assert
    assert_eq!(
        oversized_res,
        Err(FilesystemCasSettingsError::RawJsonExceedsCeiling {
            actual_bytes: MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES.saturating_add(1),
            max_bytes: MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES,
        })
    );
    assert_eq!(
        malformed_res,
        Err(FilesystemCasSettingsError::MalformedJsonSyntax)
    );
    assert_eq!(
        invalid_utf8_res,
        Err(FilesystemCasSettingsError::MalformedJsonSyntax)
    );
    assert!(bytes_ok.is_ok());
    assert_eq!(bytes_ok, value_ok);
}

/// Covers: XA-01, BRANCH-ADMIT-VALUE-REJECT-DEPTH-EXCEEDED, BRANCH-ADMIT-VALUE-REJECT-NON-OBJECT-ROOT, BRANCH-ADMIT-VALUE-REJECT-UNKNOWN-KEY
/// Contract: `admit_filesystem_cas_settings_value` refuses documents nested deeper than `MAX_FILESYSTEM_CAS_SETTINGS_JSON_DEPTH`, non-object roots, and objects carrying unknown keys.
/// Arrange: a depth-5 nested JSON object, a depth-5 nested array, non-object roots (`[]`, `"str"`, `42`, `null`, `true`), and an object with an unrecognized key.
/// Act: invoke `admit_filesystem_cas_settings_value` on each document.
/// Assert: deep documents return `JsonDepthExceedsCeiling`, non-object roots return `UnexpectedJsonType { field: None, expected: Object }`, and unknown key returns `UnknownSettingsKey`.
#[test]
fn admit_value_rejects_deep_nesting_non_object_and_unknown_key() {
    // Arrange
    let deep_object = json!({"a": {"b": {"c": {"d": 1}}}});
    let deep_array = json!([[[[1]]]]);
    let non_objects = [
        json!([]),
        json!("text"),
        json!(42),
        json!(null),
        json!(true),
    ];
    let unknown_key = json!({
        "schema_version": 1,
        "cas_root_path": "/var/cas",
        "unexpected_flag": true
    });

    // Act
    let deep_obj_res =
        admit_filesystem_cas_settings_value(build_filesystem_cas_json_value_admission_params(
            &deep_object,
            FilesystemCasJsonValueAdmissionParamsOverrides::default(),
        ));
    let deep_arr_res =
        admit_filesystem_cas_settings_value(build_filesystem_cas_json_value_admission_params(
            &deep_array,
            FilesystemCasJsonValueAdmissionParamsOverrides::default(),
        ));
    let unknown_res =
        admit_filesystem_cas_settings_value(build_filesystem_cas_json_value_admission_params(
            &unknown_key,
            FilesystemCasJsonValueAdmissionParamsOverrides::default(),
        ));

    // Assert
    assert_eq!(
        deep_obj_res,
        Err(FilesystemCasSettingsError::JsonDepthExceedsCeiling {
            max_depth: MAX_FILESYSTEM_CAS_SETTINGS_JSON_DEPTH,
        })
    );
    assert_eq!(
        deep_arr_res,
        Err(FilesystemCasSettingsError::JsonDepthExceedsCeiling {
            max_depth: MAX_FILESYSTEM_CAS_SETTINGS_JSON_DEPTH,
        })
    );
    for doc in &non_objects {
        let res =
            admit_filesystem_cas_settings_value(build_filesystem_cas_json_value_admission_params(
                doc,
                FilesystemCasJsonValueAdmissionParamsOverrides::default(),
            ));
        assert_eq!(
            res,
            Err(FilesystemCasSettingsError::UnexpectedJsonType {
                field: None,
                expected: FilesystemCasJsonExpectedType::Object,
            })
        );
    }
    assert_eq!(
        unknown_res,
        Err(FilesystemCasSettingsError::UnknownSettingsKey)
    );
}

/// Covers: XA-01, BRANCH-ADMIT-VALUE-REJECT-SCHEMA-VERSION, BRANCH-ADMIT-VALUE-REJECT-REQUIRED-OR-TYPED-FIELD
/// Contract: `admit_filesystem_cas_settings_value` refuses missing/mistyped/unsupported `schema_version`, missing `cas_root_path`, and mistyped optional fields.
/// Arrange: documents with missing/wrong-type/v0/v2 `schema_version`, missing `cas_root_path`, and wrong-type string and unsigned-integer fields.
/// Act: invoke `admit_filesystem_cas_settings_value` on each document.
/// Assert: each document returns the exact expected `MissingRequiredField`, `UnexpectedJsonType`, or `UnsupportedSchemaVersion` error.
#[test]
fn admit_value_rejects_schema_version_missing_required_and_wrong_types() {
    // Arrange
    let cases = [
        (
            json!({"cas_root_path": "/var/cas"}),
            FilesystemCasSettingsError::MissingRequiredField {
                field: FilesystemCasSettingsField::SchemaVersion,
            },
        ),
        (
            json!({"schema_version": "1", "cas_root_path": "/var/cas"}),
            FilesystemCasSettingsError::UnexpectedJsonType {
                field: Some(FilesystemCasSettingsField::SchemaVersion),
                expected: FilesystemCasJsonExpectedType::UnsignedInteger,
            },
        ),
        (
            json!({"schema_version": -1, "cas_root_path": "/var/cas"}),
            FilesystemCasSettingsError::UnexpectedJsonType {
                field: Some(FilesystemCasSettingsField::SchemaVersion),
                expected: FilesystemCasJsonExpectedType::UnsignedInteger,
            },
        ),
        (
            json!({"schema_version": 0, "cas_root_path": "/var/cas"}),
            FilesystemCasSettingsError::UnsupportedSchemaVersion {
                declared_version: 0,
                supported_version: FILESYSTEM_CAS_SETTINGS_SCHEMA_VERSION_V1,
            },
        ),
        (
            json!({"schema_version": 2, "cas_root_path": "/var/cas"}),
            FilesystemCasSettingsError::UnsupportedSchemaVersion {
                declared_version: 2,
                supported_version: FILESYSTEM_CAS_SETTINGS_SCHEMA_VERSION_V1,
            },
        ),
        (
            json!({"schema_version": 1}),
            FilesystemCasSettingsError::MissingRequiredField {
                field: FilesystemCasSettingsField::CasRootPath,
            },
        ),
        (
            json!({"schema_version": 1, "cas_root_path": 123}),
            FilesystemCasSettingsError::UnexpectedJsonType {
                field: Some(FilesystemCasSettingsField::CasRootPath),
                expected: FilesystemCasJsonExpectedType::String,
            },
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "staging_subdir_name": 7}),
            FilesystemCasSettingsError::UnexpectedJsonType {
                field: Some(FilesystemCasSettingsField::StagingSubdirName),
                expected: FilesystemCasJsonExpectedType::String,
            },
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "quota_mode": 1}),
            FilesystemCasSettingsError::UnexpectedJsonType {
                field: Some(FilesystemCasSettingsField::QuotaMode),
                expected: FilesystemCasJsonExpectedType::String,
            },
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "max_retained_bytes": "1024"}),
            FilesystemCasSettingsError::UnexpectedJsonType {
                field: Some(FilesystemCasSettingsField::MaxRetainedBytes),
                expected: FilesystemCasJsonExpectedType::UnsignedInteger,
            },
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "eviction_policy": false}),
            FilesystemCasSettingsError::UnexpectedJsonType {
                field: Some(FilesystemCasSettingsField::EvictionPolicy),
                expected: FilesystemCasJsonExpectedType::String,
            },
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "max_tarball_bytes": -5}),
            FilesystemCasSettingsError::UnexpectedJsonType {
                field: Some(FilesystemCasSettingsField::MaxTarballBytes),
                expected: FilesystemCasJsonExpectedType::UnsignedInteger,
            },
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "call_deadline_millis": "1000"}),
            FilesystemCasSettingsError::UnexpectedJsonType {
                field: Some(FilesystemCasSettingsField::CallDeadlineMillis),
                expected: FilesystemCasJsonExpectedType::UnsignedInteger,
            },
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "max_concurrent_commits": "8"}),
            FilesystemCasSettingsError::UnexpectedJsonType {
                field: Some(FilesystemCasSettingsField::MaxConcurrentCommits),
                expected: FilesystemCasJsonExpectedType::UnsignedInteger,
            },
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "max_pinned_projects_per_root": "4"}),
            FilesystemCasSettingsError::UnexpectedJsonType {
                field: Some(FilesystemCasSettingsField::MaxPinnedProjectsPerRoot),
                expected: FilesystemCasJsonExpectedType::UnsignedInteger,
            },
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "symlink_policy": 0}),
            FilesystemCasSettingsError::UnexpectedJsonType {
                field: Some(FilesystemCasSettingsField::SymlinkPolicy),
                expected: FilesystemCasJsonExpectedType::String,
            },
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "ciphertext_isolation": 0}),
            FilesystemCasSettingsError::UnexpectedJsonType {
                field: Some(FilesystemCasSettingsField::CiphertextIsolation),
                expected: FilesystemCasJsonExpectedType::String,
            },
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "hit_access_boundary": 0}),
            FilesystemCasSettingsError::UnexpectedJsonType {
                field: Some(FilesystemCasSettingsField::HitAccessBoundary),
                expected: FilesystemCasJsonExpectedType::String,
            },
        ),
    ];

    for (doc, expected_err) in cases {
        // Act
        let result =
            admit_filesystem_cas_settings_value(build_filesystem_cas_json_value_admission_params(
                &doc,
                FilesystemCasJsonValueAdmissionParamsOverrides::default(),
            ));

        // Assert
        assert_eq!(result, Err(expected_err));
    }
}

/// Covers: PR-04, PR-05, PR-06, BRANCH-ADMIT-VALUE-REJECT-NON-COMPLIANT-POLICY-OVERRIDE
/// Contract: `admit_filesystem_cas_settings_value` refuses unknown policy spellings via `Declaration` and refuses non-compliant overrides of `symlink_policy`, `ciphertext_isolation`, and `hit_access_boundary` with `NonCompliantPolicyOverride`.
/// Arrange: documents carrying unknown spellings and non-compliant variants for each of the three policy fields.
/// Act: invoke `admit_filesystem_cas_settings_value` on each document.
/// Assert: unknown spellings return `Declaration(UnknownBoundarySpelling)` with downcastable `source()`, and non-compliant variants return `NonCompliantPolicyOverride { field }`.
#[test]
fn admit_value_rejects_non_compliant_and_unknown_policy_overrides() {
    // Arrange
    let cases = [
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "symlink_policy": "bogus"}),
            FilesystemCasSettingsError::Declaration(CasDeclarationError::UnknownBoundarySpelling {
                domain: CasDeclarationDomain::SymlinkPolicy,
            }),
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "symlink_policy": "symlinks_permitted"}),
            FilesystemCasSettingsError::NonCompliantPolicyOverride {
                field: FilesystemCasSettingsField::SymlinkPolicy,
            },
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "ciphertext_isolation": "bogus"}),
            FilesystemCasSettingsError::Declaration(CasDeclarationError::UnknownBoundarySpelling {
                domain: CasDeclarationDomain::CiphertextIsolation,
            }),
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "ciphertext_isolation": "shared_with_ciphertext_store"}),
            FilesystemCasSettingsError::NonCompliantPolicyOverride {
                field: FilesystemCasSettingsField::CiphertextIsolation,
            },
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "hit_access_boundary": "bogus"}),
            FilesystemCasSettingsError::Declaration(CasDeclarationError::UnknownBoundarySpelling {
                domain: CasDeclarationDomain::HitAccessBoundary,
            }),
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "hit_access_boundary": "requires_remote_or_authorization"}),
            FilesystemCasSettingsError::NonCompliantPolicyOverride {
                field: FilesystemCasSettingsField::HitAccessBoundary,
            },
        ),
    ];

    for (doc, expected_err) in cases {
        // Act
        let result =
            admit_filesystem_cas_settings_value(build_filesystem_cas_json_value_admission_params(
                &doc,
                FilesystemCasJsonValueAdmissionParamsOverrides::default(),
            ));

        // Assert
        assert_eq!(result, Err(expected_err));
        if let Err(err @ FilesystemCasSettingsError::Declaration(inner)) = result {
            let recovered = err
                .source()
                .and_then(|src| src.downcast_ref::<CasDeclarationError>())
                .copied();
            assert_eq!(recovered, Some(inner));
        }
    }
}

/// Covers: XA-01, PR-04, PR-05, PR-06, BRANCH-ADMIT-VALUE-REJECT-QUOTA-MODE-MISMATCH, BRANCH-ADMIT-VALUE-REJECT-DOMAIN-OR-BOUNDS
/// Contract: `admit_filesystem_cas_settings_value` refuses contradictory quota-mode combinations, invalid paths, invalid declaration spellings/bounds, integer narrowing overflows into `u16`/`u32`, and bounded quotas smaller than `max_tarball_bytes`.
/// Arrange: documents exercising each quota-mode mismatch, path failure, declaration failure, narrowing overflow, and cross-field quota check.
/// Act: invoke `admit_filesystem_cas_settings_value` on each document.
/// Assert: each document returns its exact expected `FilesystemCasSettingsError` variant.
#[test]
fn admit_value_rejects_quota_mismatch_and_domain_or_bound_violations() {
    // Arrange
    let cases = [
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "max_retained_bytes": 1024}),
            FilesystemCasSettingsError::UnexpectedMaxRetainedBytesForUnboundedQuota,
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "quota_mode": "bounded_bytes"}),
            FilesystemCasSettingsError::MissingMaxRetainedBytesForBoundedQuota,
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "relative/path"}),
            FilesystemCasSettingsError::InvalidPath {
                field: FilesystemCasSettingsField::CasRootPath,
                reason: FilesystemCasPathRejectionReason::NotAbsolute,
            },
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "staging_subdir_name": ".."}),
            FilesystemCasSettingsError::InvalidPath {
                field: FilesystemCasSettingsField::StagingSubdirName,
                reason: FilesystemCasPathRejectionReason::ReservedDotSegment,
            },
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "quota_mode": "invalid_mode"}),
            FilesystemCasSettingsError::Declaration(CasDeclarationError::UnknownBoundarySpelling {
                domain: CasDeclarationDomain::QuotaMode,
            }),
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "quota_mode": "bounded_bytes", "max_retained_bytes": 0}),
            FilesystemCasSettingsError::Declaration(CasDeclarationError::ZeroQuotaByteCeiling),
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "eviction_policy": "invalid_eviction"}),
            FilesystemCasSettingsError::Declaration(CasDeclarationError::UnknownBoundarySpelling {
                domain: CasDeclarationDomain::EvictionForm,
            }),
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "max_tarball_bytes": 0}),
            FilesystemCasSettingsError::Declaration(CasDeclarationError::ZeroMaxTarballByteLength),
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "max_tarball_bytes": MAX_CAS_TARBALL_BYTE_LENGTH.saturating_add(1)}),
            FilesystemCasSettingsError::Declaration(
                CasDeclarationError::MaxTarballByteLengthExceedsCeiling {
                    declared_bytes: MAX_CAS_TARBALL_BYTE_LENGTH.saturating_add(1),
                    max_bytes: MAX_CAS_TARBALL_BYTE_LENGTH,
                },
            ),
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "max_concurrent_commits": 70_000_u64}),
            FilesystemCasSettingsError::ConcurrencyLimitOutOfBounds {
                declared_limit: 70_000,
                min_limit: MIN_CAS_MAX_CONCURRENT_COMMITS,
                max_limit: MAX_CAS_MAX_CONCURRENT_COMMITS,
            },
        ),
        (
            json!({"schema_version": 1, "cas_root_path": "/var/cas", "max_pinned_projects_per_root": 5_000_000_000_u64}),
            FilesystemCasSettingsError::PinCardinalityLimitOutOfBounds {
                declared_limit: 5_000_000_000,
                min_limit: MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT,
                max_limit: MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT,
            },
        ),
        (
            json!({
                "schema_version": 1,
                "cas_root_path": "/var/cas",
                "quota_mode": "bounded_bytes",
                "max_retained_bytes": 1024,
                "max_tarball_bytes": 4096
            }),
            FilesystemCasSettingsError::BoundedQuotaBelowTarballCeiling {
                quota_bytes: 1024,
                max_tarball_bytes: 4096,
            },
        ),
    ];

    for (doc, expected_err) in cases {
        // Act
        let result =
            admit_filesystem_cas_settings_value(build_filesystem_cas_json_value_admission_params(
                &doc,
                FilesystemCasJsonValueAdmissionParamsOverrides::default(),
            ));

        // Assert
        assert_eq!(result, Err(expected_err));
    }
}

/// Covers: XA-01, PR-04, PR-05, PR-06, BRANCH-ADMIT-VALUE-SUCCESS
/// Contract: `admit_filesystem_cas_settings_value` applies all declared defaults when optional fields are omitted and honors every valid explicit field including compliant policy overrides.
/// Arrange: a minimal required-only JSON document and a fully populated valid JSON document.
/// Act: invoke `admit_filesystem_cas_settings_value` on both documents.
/// Assert: minimal document matches all declared defaults, and fully populated document exposes every explicit field value.
#[test]
fn admit_value_succeeds_with_defaults_and_with_explicit_fields() {
    // Arrange
    let minimal = json!({
        "schema_version": 1,
        "cas_root_path": "/var/lib/chaintorrent/cas"
    });
    let explicit = json!({
        "schema_version": 1,
        "cas_root_path": "C:\\ProgramData\\ChainTorrent\\cas",
        "staging_subdir_name": "stage-tmp",
        "quota_mode": "bounded_bytes",
        "max_retained_bytes": 134_217_728_u64,
        "eviction_policy": "evict_reauthorizable_unpinned_only",
        "max_tarball_bytes": 33_554_432_u64,
        "call_deadline_millis": 5_000_u64,
        "max_concurrent_commits": 16_u64,
        "max_pinned_projects_per_root": 2_048_u64,
        "symlink_policy": "zero_symlinks",
        "ciphertext_isolation": "independent_from_seed_host_obligations",
        "hit_access_boundary": "local_retained_zero_remote_zero_auth"
    });
    let default_tarball = CasTarballByteLimit::from_preset(CasTarballLimitPresetParams {
        preset: DEFAULT_CAS_TARBALL_LIMIT_PRESET,
    });

    // Act
    let min_res =
        admit_filesystem_cas_settings_value(build_filesystem_cas_json_value_admission_params(
            &minimal,
            FilesystemCasJsonValueAdmissionParamsOverrides::default(),
        ));
    let exp_res =
        admit_filesystem_cas_settings_value(build_filesystem_cas_json_value_admission_params(
            &explicit,
            FilesystemCasJsonValueAdmissionParamsOverrides::default(),
        ));

    // Assert
    assert!(min_res.is_ok());
    if let Ok(settings) = min_res {
        assert_eq!(
            settings.cas_root_path().as_str(),
            "/var/lib/chaintorrent/cas"
        );
        assert_eq!(
            settings.staging_subdir().as_str(),
            DEFAULT_CAS_STAGING_SUBDIR_NAME
        );
        assert_eq!(settings.quota_form(), DEFAULT_CAS_QUOTA_FORM);
        assert_eq!(settings.eviction_form(), DEFAULT_CAS_EVICTION_FORM);
        assert_eq!(settings.max_tarball_byte_limit(), default_tarball);
        assert_eq!(
            settings.call_deadline().as_millis(),
            DEFAULT_CAS_CALL_DEADLINE_MILLIS
        );
        assert_eq!(
            settings.concurrency_limit().get(),
            DEFAULT_CAS_MAX_CONCURRENT_COMMITS
        );
        assert_eq!(
            settings.pin_cardinality_limit().get(),
            DEFAULT_CAS_MAX_PINNED_PROJECTS_PER_ROOT
        );
    }
    assert!(exp_res.is_ok());
    if let Ok(settings) = exp_res {
        assert_eq!(
            settings.cas_root_path().as_str(),
            "C:\\ProgramData\\ChainTorrent\\cas"
        );
        assert_eq!(settings.staging_subdir().as_str(), "stage-tmp");
        assert_eq!(
            settings.quota_form().max_retained_bytes().map(|q| q.get()),
            Some(134_217_728_u64)
        );
        assert_eq!(
            settings.eviction_form(),
            CasEvictionFormDescriptor::EvictReauthorizableUnpinnedOnly
        );
        assert_eq!(settings.max_tarball_byte_limit().get(), 33_554_432_u64);
        assert_eq!(settings.call_deadline().as_millis(), 5_000_u64);
        assert_eq!(settings.concurrency_limit().get(), 16_u16);
        assert_eq!(settings.pin_cardinality_limit().get(), 2_048_u32);
    }
}
