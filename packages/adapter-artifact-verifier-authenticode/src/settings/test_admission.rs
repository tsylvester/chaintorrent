//! Unit tests for `admit_authenticode_verifier_settings`, `admit_authenticode_verifier_settings_bytes`, persisted regression replay, and seeded `proptest` malformed-settings coverage.

use std::collections::BTreeSet;
use std::error::Error;

use artifact_verifier_port::declaration::{
    ArtifactTargetArchitecture, ArtifactUpdateChannel, ArtifactVerifierDeclarationError,
    ArtifactVerifierDomain, NativeArtifactRole,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use serde_json::{Value, json};

use super::{
    AdmitAuthenticodeVerifierSettingsBytesDeps, AdmitAuthenticodeVerifierSettingsBytesParams,
    AdmitAuthenticodeVerifierSettingsDeps, AdmitAuthenticodeVerifierSettingsParams,
    AuthenticodeRevocationCheckMode, AuthenticodeSettingsField, AuthenticodeSettingsValueKind,
    AuthenticodeVerifierSettingsError, AuthenticodeVerifierSettingsOverrides,
    DEFAULT_AUTHENTICODE_RETRY_BASE_BACKOFF_MILLIS, DEFAULT_AUTHENTICODE_RETRY_MAX_BACKOFF_MILLIS,
    MAX_AUTHENTICODE_SETTINGS_JSON_BYTES, admit_authenticode_verifier_settings,
    admit_authenticode_verifier_settings_bytes, arb_malformed_authenticode_settings_bytes,
    arb_malformed_authenticode_settings_json, build_authenticode_settings_bytes,
    build_authenticode_settings_json, build_authenticode_verifier_settings,
    persisted_authenticode_settings_regression_cases,
};

/// Covers: XA-01, BRANCH-ADMIT-NON-OBJECT-ROOT
/// Contract: admit_authenticode_verifier_settings refuses non-object JSON roots (null, bool, number, string, array) with RootMustBeJsonObject.
/// Arrange: five non-object JSON values and empty deps/params.
/// Act: call admit_authenticode_verifier_settings on each root value.
/// Assert: every call returns Err(RootMustBeJsonObject).
#[test]
fn admit_refuses_non_object_json_roots() {
    // Arrange
    let deps = AdmitAuthenticodeVerifierSettingsDeps {};
    let params = AdmitAuthenticodeVerifierSettingsParams {};
    let roots = [
        Value::Null,
        json!(true),
        json!(123),
        json!("v1"),
        json!(["v1"]),
    ];

    // Act
    let outcomes: Vec<_> = roots
        .iter()
        .map(|root| admit_authenticode_verifier_settings(&deps, params, root))
        .collect();

    // Assert
    for outcome in outcomes {
        assert_eq!(
            outcome,
            Err(AuthenticodeVerifierSettingsError::RootMustBeJsonObject)
        );
    }
} // admit_refuses_non_object_json_roots

/// Covers: XA-01, BRANCH-ADMIT-UNKNOWN-FIELD
/// Contract: admit_authenticode_verifier_settings refuses any extra or unrecognized JSON key with UnknownSettingsField before field decoding.
/// Arrange: JSON objects carrying unknown keys alongside valid or missing schema_version.
/// Act: call admit_authenticode_verifier_settings on each payload.
/// Assert: every call returns Err(UnknownSettingsField).
#[test]
fn admit_refuses_unknown_fields_fail_closed() {
    // Arrange
    let deps = AdmitAuthenticodeVerifierSettingsDeps {};
    let params = AdmitAuthenticodeVerifierSettingsParams {};
    let payloads = [
        json!({ "schema_version": "v1", "allow_revoked_signers": true }),
        json!({ "unexpected_only_key": 42 }),
    ];

    // Act
    let outcomes: Vec<_> = payloads
        .iter()
        .map(|payload| admit_authenticode_verifier_settings(&deps, params, payload))
        .collect();

    // Assert
    for outcome in outcomes {
        assert_eq!(
            outcome,
            Err(AuthenticodeVerifierSettingsError::UnknownSettingsField)
        );
    }
} // admit_refuses_unknown_fields_fail_closed

/// Covers: XA-01, BRANCH-ADMIT-SCHEMA-VERSION-MISSING-OR-INVALID
/// Contract: admit_authenticode_verifier_settings requires an explicit string "v1" schema_version ahead of operational fields.
/// Arrange: payloads with missing schema_version, non-string schema_version, and unsupported string schema_version.
/// Act: call admit_authenticode_verifier_settings on each payload.
/// Assert: returns MissingRequiredField, InvalidFieldType(String), and UnsupportedSchemaVersion respectively.
#[test]
fn admit_refuses_missing_or_invalid_schema_version() {
    // Arrange
    let deps = AdmitAuthenticodeVerifierSettingsDeps {};
    let params = AdmitAuthenticodeVerifierSettingsParams {};
    let missing = json!({});
    let wrong_type = json!({ "schema_version": 1 });
    let unsupported = json!({ "schema_version": "v2" });

    // Act
    let missing_res = admit_authenticode_verifier_settings(&deps, params, &missing);
    let wrong_type_res = admit_authenticode_verifier_settings(&deps, params, &wrong_type);
    let unsupported_res = admit_authenticode_verifier_settings(&deps, params, &unsupported);

    // Assert
    assert_eq!(
        missing_res,
        Err(AuthenticodeVerifierSettingsError::MissingRequiredField {
            field: AuthenticodeSettingsField::SchemaVersion,
        })
    );
    assert_eq!(
        wrong_type_res,
        Err(AuthenticodeVerifierSettingsError::InvalidFieldType {
            field: AuthenticodeSettingsField::SchemaVersion,
            expected: AuthenticodeSettingsValueKind::String,
        })
    );
    assert_eq!(
        unsupported_res,
        Err(AuthenticodeVerifierSettingsError::UnsupportedSchemaVersion)
    );
} // admit_refuses_missing_or_invalid_schema_version

/// Covers: XA-01, BRANCH-ADMIT-FIELD-TYPE-OR-INTEGER-RANGE-REFUSAL
/// Contract: admit_authenticode_verifier_settings refuses wrong JSON value kinds, non-string array elements, negative/fractional numbers, and u8 overflows without lossy casts.
/// Arrange: payloads violating String, UnsignedInteger, StringArray, negative, float, and u8-overflow constraints.
/// Act: call admit_authenticode_verifier_settings on each payload.
/// Assert: each returns its exact InvalidFieldType or IntegerOutOfTypeRange error.
#[test]
fn admit_refuses_wrong_field_types_and_integer_range_overflows() {
    // Arrange
    let deps = AdmitAuthenticodeVerifierSettingsDeps {};
    let params = AdmitAuthenticodeVerifierSettingsParams {};
    let cases = [
        (
            json!({ "schema_version": "v1", "revocation_check_mode": 1 }),
            AuthenticodeVerifierSettingsError::InvalidFieldType {
                field: AuthenticodeSettingsField::RevocationCheckMode,
                expected: AuthenticodeSettingsValueKind::String,
            },
        ),
        (
            json!({ "schema_version": "v1", "max_artifact_bytes": "128" }),
            AuthenticodeVerifierSettingsError::InvalidFieldType {
                field: AuthenticodeSettingsField::MaxArtifactBytes,
                expected: AuthenticodeSettingsValueKind::UnsignedInteger,
            },
        ),
        (
            json!({ "schema_version": "v1", "allowed_target_architectures": "x86_64" }),
            AuthenticodeVerifierSettingsError::InvalidFieldType {
                field: AuthenticodeSettingsField::AllowedTargetArchitectures,
                expected: AuthenticodeSettingsValueKind::StringArray,
            },
        ),
        (
            json!({ "schema_version": "v1", "allowed_artifact_roles": [true] }),
            AuthenticodeVerifierSettingsError::InvalidFieldType {
                field: AuthenticodeSettingsField::AllowedArtifactRoles,
                expected: AuthenticodeSettingsValueKind::StringArray,
            },
        ),
        (
            json!({ "schema_version": "v1", "max_artifact_bytes": -1 }),
            AuthenticodeVerifierSettingsError::IntegerOutOfTypeRange {
                field: AuthenticodeSettingsField::MaxArtifactBytes,
            },
        ),
        (
            json!({ "schema_version": "v1", "call_deadline_millis": 5000.5 }),
            AuthenticodeVerifierSettingsError::IntegerOutOfTypeRange {
                field: AuthenticodeSettingsField::CallDeadlineMillis,
            },
        ),
        (
            json!({ "schema_version": "v1", "max_certificate_chain_depth": 256 }),
            AuthenticodeVerifierSettingsError::IntegerOutOfTypeRange {
                field: AuthenticodeSettingsField::MaxCertificateChainDepth,
            },
        ),
        (
            json!({ "schema_version": "v1", "max_retry_attempts": 300 }),
            AuthenticodeVerifierSettingsError::IntegerOutOfTypeRange {
                field: AuthenticodeSettingsField::MaxRetryAttempts,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(payload, expected)| {
            (
                admit_authenticode_verifier_settings(&deps, params, &payload),
                expected,
            )
        })
        .collect();

    // Assert
    for (actual, expected) in outcomes {
        assert_eq!(actual, Err(expected));
    }
} // admit_refuses_wrong_field_types_and_integer_range_overflows

/// Covers: XA-01, IC-02, XA-08@v2, BRANCH-ADMIT-CLOSED-IDENTIFIER-OR-DUPLICATE-LIST-ENTRY
/// Contract: admit_authenticode_verifier_settings refuses unknown revocation modes, unknown upstream identifiers via Declaration(inner), and duplicate list entries.
/// Arrange: payloads with unknown revocation mode, unknown arch/role/channel names, and duplicate arch/role/channel entries.
/// Act: call admit_authenticode_verifier_settings on each payload.
/// Assert: each returns the exact UnsupportedRevocationCheckMode, Declaration(UnknownIdentifierName), or DuplicateListEntry error.
#[test]
fn admit_refuses_unknown_identifiers_and_duplicate_list_entries() {
    // Arrange
    let deps = AdmitAuthenticodeVerifierSettingsDeps {};
    let params = AdmitAuthenticodeVerifierSettingsParams {};
    let cases = [
        (
            json!({ "schema_version": "v1", "revocation_check_mode": "skip" }),
            AuthenticodeVerifierSettingsError::UnsupportedRevocationCheckMode,
        ),
        (
            json!({ "schema_version": "v1", "allowed_target_architectures": ["mips64"] }),
            AuthenticodeVerifierSettingsError::Declaration(
                ArtifactVerifierDeclarationError::UnknownIdentifierName {
                    domain: ArtifactVerifierDomain::TargetArchitecture,
                    unrecognized_name: "mips64".to_owned(),
                },
            ),
        ),
        (
            json!({ "schema_version": "v1", "allowed_artifact_roles": ["kernel_driver"] }),
            AuthenticodeVerifierSettingsError::Declaration(
                ArtifactVerifierDeclarationError::UnknownIdentifierName {
                    domain: ArtifactVerifierDomain::ArtifactRole,
                    unrecognized_name: "kernel_driver".to_owned(),
                },
            ),
        ),
        (
            json!({ "schema_version": "v1", "allowed_update_channels": ["nightly"] }),
            AuthenticodeVerifierSettingsError::Declaration(
                ArtifactVerifierDeclarationError::UnknownIdentifierName {
                    domain: ArtifactVerifierDomain::UpdateChannel,
                    unrecognized_name: "nightly".to_owned(),
                },
            ),
        ),
        (
            json!({ "schema_version": "v1", "allowed_target_architectures": ["x86_64", "x86_64"] }),
            AuthenticodeVerifierSettingsError::DuplicateListEntry {
                field: AuthenticodeSettingsField::AllowedTargetArchitectures,
            },
        ),
        (
            json!({ "schema_version": "v1", "allowed_artifact_roles": ["system_installer", "system_installer"] }),
            AuthenticodeVerifierSettingsError::DuplicateListEntry {
                field: AuthenticodeSettingsField::AllowedArtifactRoles,
            },
        ),
        (
            json!({ "schema_version": "v1", "allowed_update_channels": ["stable", "stable"] }),
            AuthenticodeVerifierSettingsError::DuplicateListEntry {
                field: AuthenticodeSettingsField::AllowedUpdateChannels,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(payload, expected)| {
            (
                admit_authenticode_verifier_settings(&deps, params, &payload),
                expected,
            )
        })
        .collect();

    // Assert
    for (actual, expected) in outcomes {
        assert_eq!(actual, Err(expected));
    }
} // admit_refuses_unknown_identifiers_and_duplicate_list_entries

/// Covers: XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-ADMIT-DEFAULTS-AND-DELEGATE
/// Contract: admit_authenticode_verifier_settings fills omitted fields with fail-closed defaults, fills retry backoffs only when max_retry_attempts > 0, and delegates validation to try_new.
/// Arrange: minimal {"schema_version":"v1"}, retry-only {"schema_version":"v1","max_retry_attempts":2}, full online-retry JSON, and zero-retry-with-backoff JSON.
/// Act: admit all four documents through admit_authenticode_verifier_settings.
/// Assert: minimal matches zero-retry defaults, retry-only populates default backoffs, full online-retry admits exact fields, and zero-retry-with-backoff propagates UnexpectedRetryBackoffWithoutRetries.
#[test]
fn admit_applies_fail_closed_defaults_and_delegates_to_try_new() {
    // Arrange
    let deps = AdmitAuthenticodeVerifierSettingsDeps {};
    let params = AdmitAuthenticodeVerifierSettingsParams {};
    let minimal = json!({ "schema_version": "v1" });
    let retry_defaults = json!({ "schema_version": "v1", "max_retry_attempts": 2 });
    let full_online = build_authenticode_settings_json(
        AuthenticodeRevocationCheckMode::OnlineOcspOrCrlFailClosed,
        true,
    );
    let invalid_backoff = json!({
        "schema_version": "v1",
        "max_retry_attempts": 0,
        "retry_base_backoff_millis": 100
    });
    let expected_minimal =
        build_authenticode_verifier_settings(AuthenticodeVerifierSettingsOverrides::default());
    let expected_retry_defaults =
        build_authenticode_verifier_settings(AuthenticodeVerifierSettingsOverrides {
            max_retry_attempts: Some(2),
            retry_base_backoff_millis: Some(Some(DEFAULT_AUTHENTICODE_RETRY_BASE_BACKOFF_MILLIS)),
            retry_max_backoff_millis: Some(Some(DEFAULT_AUTHENTICODE_RETRY_MAX_BACKOFF_MILLIS)),
            ..Default::default()
        });
    let expected_online =
        build_authenticode_verifier_settings(AuthenticodeVerifierSettingsOverrides {
            revocation_check_mode: Some(AuthenticodeRevocationCheckMode::OnlineOcspOrCrlFailClosed),
            max_retry_attempts: Some(2),
            ..Default::default()
        });

    // Act
    let minimal_res = admit_authenticode_verifier_settings(&deps, params, &minimal);
    let retry_res = admit_authenticode_verifier_settings(&deps, params, &retry_defaults);
    let online_res = admit_authenticode_verifier_settings(&deps, params, &full_online);
    let invalid_res = admit_authenticode_verifier_settings(&deps, params, &invalid_backoff);

    // Assert
    assert_eq!(minimal_res, Ok(expected_minimal));
    assert_eq!(retry_res, Ok(expected_retry_defaults));
    assert_eq!(online_res, Ok(expected_online));
    assert_eq!(
        invalid_res,
        Err(AuthenticodeVerifierSettingsError::UnexpectedRetryBackoffWithoutRetries)
    );
} // admit_applies_fail_closed_defaults_and_delegates_to_try_new

/// Covers: XA-01, BRANCH-ADMIT-BYTES-EMPTY, BRANCH-ADMIT-BYTES-EXCEEDS-MAXIMUM, BRANCH-ADMIT-BYTES-MALFORMED-JSON, BRANCH-ADMIT-BYTES-DELEGATED
/// Contract: admit_authenticode_verifier_settings_bytes enforces empty refusal, 16 KiB pre-parse ceiling, malformed-JSON confinement, and delegation to value admission.
/// Arrange: empty slice, 16_385-byte slice, invalid UTF-8 and truncated JSON slices, and valid serialized JSON bytes.
/// Act: invoke admit_authenticode_verifier_settings_bytes on each slice.
/// Assert: empty returns EmptySettingsDocument, oversized returns SettingsDocumentExceedsMaximum, malformed returns MalformedJsonDocument, and valid bytes admit expected settings.
#[test]
fn admit_bytes_enforces_pre_parse_bounds_and_delegates_valid_json() {
    // Arrange
    let deps = AdmitAuthenticodeVerifierSettingsBytesDeps {};
    let params = AdmitAuthenticodeVerifierSettingsBytesParams {};
    let oversized = vec![b' '; MAX_AUTHENTICODE_SETTINGS_JSON_BYTES + 1];
    let invalid_utf8 = [0xFF_u8, 0xFE_u8];
    let malformed = b"{\"schema_version\":\"v1\"";
    let valid_bytes = build_authenticode_settings_bytes(
        AuthenticodeRevocationCheckMode::OfflineCrlBundleOnly,
        false,
    );
    let custom_bytes = br#"{
        "schema_version": "v1",
        "allowed_target_architectures": ["x86_64"],
        "allowed_artifact_roles": ["standalone_executable"],
        "allowed_update_channels": ["stable", "rehearsal"]
    }"#;
    let expected_default =
        build_authenticode_verifier_settings(AuthenticodeVerifierSettingsOverrides::default());
    let expected_custom =
        build_authenticode_verifier_settings(AuthenticodeVerifierSettingsOverrides {
            allowed_target_architectures: Some(BTreeSet::from([
                ArtifactTargetArchitecture::X86_64,
            ])),
            allowed_artifact_roles: Some(BTreeSet::from([
                NativeArtifactRole::StandaloneExecutable,
            ])),
            allowed_update_channels: Some(BTreeSet::from([
                ArtifactUpdateChannel::Stable,
                ArtifactUpdateChannel::Rehearsal,
            ])),
            ..Default::default()
        });

    // Act
    let empty_res = admit_authenticode_verifier_settings_bytes(&deps, params, b"");
    let oversized_res = admit_authenticode_verifier_settings_bytes(&deps, params, &oversized);
    let utf8_res = admit_authenticode_verifier_settings_bytes(&deps, params, &invalid_utf8);
    let malformed_res = admit_authenticode_verifier_settings_bytes(&deps, params, malformed);
    let valid_res = admit_authenticode_verifier_settings_bytes(&deps, params, &valid_bytes);
    let custom_res = admit_authenticode_verifier_settings_bytes(&deps, params, custom_bytes);

    // Assert
    assert_eq!(
        empty_res,
        Err(AuthenticodeVerifierSettingsError::EmptySettingsDocument)
    );
    assert_eq!(
        oversized_res,
        Err(
            AuthenticodeVerifierSettingsError::SettingsDocumentExceedsMaximum {
                actual_bytes: MAX_AUTHENTICODE_SETTINGS_JSON_BYTES + 1,
                max_bytes: MAX_AUTHENTICODE_SETTINGS_JSON_BYTES,
            }
        )
    );
    assert_eq!(
        utf8_res,
        Err(AuthenticodeVerifierSettingsError::MalformedJsonDocument)
    );
    assert_eq!(
        malformed_res,
        Err(AuthenticodeVerifierSettingsError::MalformedJsonDocument)
    );
    assert_eq!(valid_res, Ok(expected_default));
    assert_eq!(custom_res, Ok(expected_custom));
} // admit_bytes_enforces_pre_parse_bounds_and_delegates_valid_json

/// Covers: XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-ADMIT-BYTES-DELEGATED, BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE
/// Contract: every persisted regression fixture reproduces its exact expected error and seeded proptest malformed-settings generators always refuse with non-empty secret-free errors.
/// Arrange: persisted regression cases and deterministic proptest runners over malformed bytes and JSON strategies.
/// Act: replay all persisted cases and 64 deterministic proptest samples across both malformed strategies.
/// Assert: every persisted case equals Err(expected_error) and every generated malformed sample yields Err with valid Display and Error::source invariants.
#[test]
fn persisted_regressions_and_seeded_malformed_generators_refuse_fail_closed() {
    // Arrange
    let bytes_deps = AdmitAuthenticodeVerifierSettingsBytesDeps {};
    let bytes_params = AdmitAuthenticodeVerifierSettingsBytesParams {};
    let val_deps = AdmitAuthenticodeVerifierSettingsDeps {};
    let val_params = AdmitAuthenticodeVerifierSettingsParams {};
    let cases = persisted_authenticode_settings_regression_cases();
    let bytes_strategy = arb_malformed_authenticode_settings_bytes();
    let json_strategy = arb_malformed_authenticode_settings_json();
    let mut runner = TestRunner::deterministic();

    // Act
    let regression_outcomes: Vec<_> = cases
        .into_iter()
        .map(|case| {
            let outcome = admit_authenticode_verifier_settings_bytes(
                &bytes_deps,
                bytes_params,
                &case.raw_bytes,
            );
            (case.label, outcome, case.expected_error)
        })
        .collect();
    let mut malformed_byte_errors = Vec::new();
    for _ in 0..32 {
        if let Ok(tree) = bytes_strategy.new_tree(&mut runner) {
            let sample = tree.current();
            malformed_byte_errors.push(admit_authenticode_verifier_settings_bytes(
                &bytes_deps,
                bytes_params,
                &sample,
            ));
        }
    }
    let mut malformed_json_errors = Vec::new();
    for _ in 0..32 {
        if let Ok(tree) = json_strategy.new_tree(&mut runner) {
            let sample = tree.current();
            malformed_json_errors.push(admit_authenticode_verifier_settings(
                &val_deps, val_params, &sample,
            ));
        }
    }

    // Assert
    assert!(!regression_outcomes.is_empty());
    for (label, actual, expected) in regression_outcomes {
        assert_eq!(actual, Err(expected), "regression case: {label}");
    }
    assert_eq!(malformed_byte_errors.len(), 32);
    assert_eq!(malformed_json_errors.len(), 32);
    for outcome in malformed_byte_errors
        .into_iter()
        .chain(malformed_json_errors)
    {
        let Err(refusal) = outcome else {
            panic!("malformed sample unexpectedly admitted");
        };
        assert!(!refusal.to_string().is_empty());
        if let AuthenticodeVerifierSettingsError::Declaration(expected_inner) = &refusal {
            let recovered = refusal
                .source()
                .and_then(|s| s.downcast_ref::<ArtifactVerifierDeclarationError>());
            assert_eq!(recovered, Some(expected_inner));
        } else {
            assert!(refusal.source().is_none());
        }
    }
} // persisted_regressions_and_seeded_malformed_generators_refuse_fail_closed
