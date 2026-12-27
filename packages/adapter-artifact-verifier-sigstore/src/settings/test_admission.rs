//! Unit tests for `admit_sigstore_verifier_settings`, `admit_sigstore_verifier_settings_bytes`, error `Display`/`Error::source`, proptest strategies, and persisted regression replay.

use std::error::Error;

use artifact_verifier_port::declaration::{
    ArtifactTargetOs, ArtifactVerifierDeclarationError, ArtifactVerifierDomain,
};
use proptest::prelude::ProptestConfig;
use proptest::proptest;
use serde_json::{Map, Value, json};

use super::{
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_TOP_LEVEL_KEYS,
    MIN_SETTINGS_DOCUMENT_BYTES, RekorInclusionPolicy, SigstoreSettingsDomain,
    SigstoreSettingsField, SigstoreVerifierSettings, SigstoreVerifierSettingsAdmissionDeps,
    SigstoreVerifierSettingsAdmissionFn, SigstoreVerifierSettingsAdmissionParams,
    SigstoreVerifierSettingsBytesAdmissionFn, SigstoreVerifierSettingsConstructorParamsOverrides,
    SigstoreVerifierSettingsError, admit_sigstore_verifier_settings,
    admit_sigstore_verifier_settings_bytes, arb_malformed_sigstore_verifier_settings_bytes,
    arb_malformed_sigstore_verifier_settings_json, arb_sigstore_verifier_settings_bytes,
    arb_sigstore_verifier_settings_json, build_sigstore_verifier_settings,
    build_sigstore_verifier_settings_bytes, build_sigstore_verifier_settings_json,
    mock_admit_sigstore_verifier_settings, mock_admit_sigstore_verifier_settings_bytes,
    persisted_sigstore_verifier_settings_regression_cases,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-ADMIT-VALUE-SUCCESS, BRANCH-ADMIT-BYTES-DELEGATE-VALUE-ADMISSION
/// Contract: admit_sigstore_verifier_settings and admit_sigstore_verifier_settings_bytes admit {} as shipped_defaults and admit full explicit JSON documents.
/// Arrange: empty JSON object {}, explicit overridden settings JSON and UTF-8 bytes, and function pointer aliases including mocks.
/// Act: invoke value admission, bytes admission, and both standalone function mocks.
/// Assert: {} yields shipped_defaults, explicit JSON and bytes yield matching validated SigstoreVerifierSettings, and fn-pointer types align.
#[test]
fn admit_value_and_bytes_succeed_on_empty_and_explicit_documents() {
    // Arrange
    let deps = SigstoreVerifierSettingsAdmissionDeps::default();
    let params = SigstoreVerifierSettingsAdmissionParams::default();
    let overrides = SigstoreVerifierSettingsConstructorParamsOverrides {
        trusted_root_id: Some("sigstore-stage-2.v1".to_owned()),
        rekor_inclusion_policy: Some(RekorInclusionPolicy::VerifiedProof),
        min_rekor_checkpoint_quorum: Some(3),
        ..Default::default()
    };
    let expected = build_sigstore_verifier_settings(overrides.clone());
    let explicit_json = build_sigstore_verifier_settings_json(overrides.clone());
    let explicit_bytes = build_sigstore_verifier_settings_bytes(overrides);
    let value_fn: SigstoreVerifierSettingsAdmissionFn = admit_sigstore_verifier_settings;
    let bytes_fn: SigstoreVerifierSettingsBytesAdmissionFn = admit_sigstore_verifier_settings_bytes;
    let mock_value_fn: SigstoreVerifierSettingsAdmissionFn = mock_admit_sigstore_verifier_settings;
    let mock_bytes_fn: SigstoreVerifierSettingsBytesAdmissionFn =
        mock_admit_sigstore_verifier_settings_bytes;

    // Act
    let from_empty_val = value_fn(&deps, params, &json!({}));
    let from_empty_bytes = bytes_fn(&deps, params, b"{}");
    let from_explicit_val = value_fn(&deps, params, &explicit_json);
    let from_explicit_bytes = bytes_fn(&deps, params, &explicit_bytes);
    let from_mock_val = mock_value_fn(&deps, params, &json!({}));
    let from_mock_bytes = mock_bytes_fn(&deps, params, b"{}");

    // Assert
    assert_eq!(
        from_empty_val,
        Ok(SigstoreVerifierSettings::shipped_defaults())
    );
    assert_eq!(
        from_empty_bytes,
        Ok(SigstoreVerifierSettings::shipped_defaults())
    );
    assert_eq!(from_explicit_val, Ok(expected.clone()));
    assert_eq!(from_explicit_bytes, Ok(expected));
    assert_eq!(
        from_mock_val,
        Ok(SigstoreVerifierSettings::shipped_defaults())
    );
    assert_eq!(
        from_mock_bytes,
        Ok(SigstoreVerifierSettings::shipped_defaults())
    );
}

/// Covers: XA-01, BRANCH-ADMIT-VALUE-REFUSE-JSON-DEPTH, BRANCH-ADMIT-VALUE-REFUSE-NON-OBJECT-ROOT, BRANCH-ADMIT-VALUE-REFUSE-EXCESS-KEYS, BRANCH-ADMIT-VALUE-REFUSE-UNKNOWN-KEY, BRANCH-ADMIT-VALUE-REFUSE-INVALID-FIELD-TYPE
/// Contract: admit_sigstore_verifier_settings refuses excessive depth, non-object roots, excess keys, unknown keys, and mismatched field types fail-closed.
/// Arrange: JSON payloads violating depth, root shape, top-level key count, unknown key, and wrong value types.
/// Act: invoke admit_sigstore_verifier_settings on each payload.
/// Assert: each payload returns its exact expected SigstoreVerifierSettingsError variant.
#[test]
fn admit_value_refuses_structural_and_type_violations() {
    // Arrange
    let deps = SigstoreVerifierSettingsAdmissionDeps::default();
    let params = SigstoreVerifierSettingsAdmissionParams::default();
    let mut excess_map = Map::new();
    for idx in 0..=MAX_SETTINGS_TOP_LEVEL_KEYS {
        excess_map.insert(format!("key_{idx}"), Value::from(idx));
    }
    let cases = [
        (
            json!({"a": {"b": {"c": {"d": 1}}}}),
            SigstoreVerifierSettingsError::JsonDepthExceedsMaximum {
                max_depth: MAX_SETTINGS_JSON_DEPTH,
                actual_depth: 5,
            },
        ),
        (
            json!(["linux"]),
            SigstoreVerifierSettingsError::RootNotJsonObject,
        ),
        (
            Value::Object(excess_map),
            SigstoreVerifierSettingsError::TopLevelKeyCountExceedsMaximum {
                max_keys: MAX_SETTINGS_TOP_LEVEL_KEYS,
                actual_keys: MAX_SETTINGS_TOP_LEVEL_KEYS + 1,
            },
        ),
        (
            json!({"unknown_knob": true}),
            SigstoreVerifierSettingsError::UnknownSettingKey {
                key: "unknown_knob".to_owned(),
            },
        ),
        (
            json!({"trusted_root_id": 42}),
            SigstoreVerifierSettingsError::InvalidFieldType {
                field: SigstoreSettingsField::TrustedRootId,
            },
        ),
        (
            json!({"max_retry_attempts": -1}),
            SigstoreVerifierSettingsError::InvalidFieldType {
                field: SigstoreSettingsField::RetryAttempts,
            },
        ),
        (
            json!({"call_deadline_millis": 100.5}),
            SigstoreVerifierSettingsError::InvalidFieldType {
                field: SigstoreSettingsField::CallDeadlineMillis,
            },
        ),
        (
            json!({"allowed_target_oses": "linux"}),
            SigstoreVerifierSettingsError::InvalidFieldType {
                field: SigstoreSettingsField::AllowedTargetOses,
            },
        ),
        (
            json!({"allowed_target_oses": [1]}),
            SigstoreVerifierSettingsError::InvalidFieldType {
                field: SigstoreSettingsField::AllowedTargetOses,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .iter()
        .map(|(payload, _)| admit_sigstore_verifier_settings(&deps, params, payload))
        .collect();

    // Assert
    for (outcome, (_, expected)) in outcomes.into_iter().zip(cases) {
        assert_eq!(outcome, Err(expected));
    }
}

/// Covers: XA-01, IC-02, XA-08@v2, S30@v2, BRANCH-ADMIT-VALUE-REFUSE-UNKNOWN-CLOSED-IDENTIFIER, BRANCH-ADMIT-VALUE-REFUSE-DUPLICATE-TARGET-OS, BRANCH-ADMIT-VALUE-PROPAGATE-CONSTRUCTOR-REFUSAL
/// Contract: admit_sigstore_verifier_settings refuses unknown closed identifiers, duplicate target OS entries, and propagates try_new constructor refusals.
/// Arrange: JSON payloads with unknown schema/rekor/signer/target-OS spellings, duplicate target OS, and out-of-range integer / inverted backoff.
/// Act: invoke admit_sigstore_verifier_settings on each payload.
/// Assert: each payload returns exact whole-error equality and ArtifactVerifierDeclaration preserves Error::source downcast.
#[test]
fn admit_value_refuses_unknown_identifiers_duplicate_os_and_propagates_try_new_refusals() {
    // Arrange
    let deps = SigstoreVerifierSettingsAdmissionDeps::default();
    let params = SigstoreVerifierSettingsAdmissionParams::default();
    let unknown_os_err = ArtifactVerifierDeclarationError::UnknownIdentifierName {
        domain: ArtifactVerifierDomain::TargetOs,
        unrecognized_name: "solaris".to_owned(),
    };
    let cases = [
        (
            json!({"schema_version": "v9"}),
            SigstoreVerifierSettingsError::UnknownIdentifierName {
                domain: SigstoreSettingsDomain::SchemaVersion,
                unrecognized_name: "v9".to_owned(),
            },
        ),
        (
            json!({"rekor_inclusion_policy": "skip"}),
            SigstoreVerifierSettingsError::UnknownIdentifierName {
                domain: SigstoreSettingsDomain::RekorPolicy,
                unrecognized_name: "skip".to_owned(),
            },
        ),
        (
            json!({"historical_signer_policy": "revoked_ok"}),
            SigstoreVerifierSettingsError::UnknownIdentifierName {
                domain: SigstoreSettingsDomain::SignerLifecycle,
                unrecognized_name: "revoked_ok".to_owned(),
            },
        ),
        (
            json!({"allowed_target_oses": ["solaris"]}),
            SigstoreVerifierSettingsError::ArtifactVerifierDeclaration(unknown_os_err.clone()),
        ),
        (
            json!({"allowed_target_oses": ["windows", "windows"]}),
            SigstoreVerifierSettingsError::DuplicateAllowedTargetOs {
                target_os: ArtifactTargetOs::Windows,
            },
        ),
        (
            json!({"min_rekor_checkpoint_quorum": 300}),
            SigstoreVerifierSettingsError::IntegerSettingOutOfBounds {
                field: SigstoreSettingsField::CheckpointQuorum,
                min_value: 1,
                max_value: 8,
                actual_value: 300,
            },
        ),
        (
            json!({"retry_initial_backoff_millis": 4_000, "retry_max_backoff_millis": 500}),
            SigstoreVerifierSettingsError::InitialBackoffExceedsMaxBackoff {
                initial_backoff_millis: 4_000,
                max_backoff_millis: 500,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .iter()
        .map(|(payload, _)| admit_sigstore_verifier_settings(&deps, params, payload))
        .collect();

    // Assert
    for (outcome, (_, expected)) in outcomes.into_iter().zip(cases) {
        assert_eq!(outcome, Err(expected));
    }
    let wrapped = admit_sigstore_verifier_settings(
        &deps,
        params,
        &json!({"allowed_target_oses": ["solaris"]}),
    );
    let err = wrapped.expect_err("unknown target OS must fail closed");
    let source = err
        .source()
        .and_then(|s| s.downcast_ref::<ArtifactVerifierDeclarationError>());
    assert_eq!(source, Some(&unknown_os_err));
}

/// Covers: XA-01, BRANCH-ADMIT-BYTES-REFUSE-TOO-SMALL, BRANCH-ADMIT-BYTES-REFUSE-EXCEEDS-MAX, BRANCH-ADMIT-BYTES-REFUSE-INVALID-UTF8, BRANCH-ADMIT-BYTES-REFUSE-MALFORMED-JSON, BRANCH-ADMIT-BYTES-REFUSE-DUPLICATE-KEY
/// Contract: admit_sigstore_verifier_settings_bytes refuses undersized, oversized, non-UTF-8, malformed JSON, and duplicate-key byte slices fail-closed.
/// Arrange: byte slices for empty/1-byte, 16 KiB + 1, invalid UTF-8, broken JSON syntax, and top-level/nested duplicate JSON keys.
/// Act: invoke admit_sigstore_verifier_settings_bytes on each slice.
/// Assert: each returns its exact expected SigstoreVerifierSettingsError variant.
#[test]
fn admit_bytes_refuses_size_utf8_syntax_and_duplicate_key_violations() {
    // Arrange
    let deps = SigstoreVerifierSettingsAdmissionDeps::default();
    let params = SigstoreVerifierSettingsAdmissionParams::default();
    let oversized = vec![b' '; MAX_SETTINGS_DOCUMENT_BYTES + 1];
    let cases: [(&[u8], SigstoreVerifierSettingsError); 6] = [
        (
            b"{",
            SigstoreVerifierSettingsError::DocumentTooSmall {
                min_bytes: MIN_SETTINGS_DOCUMENT_BYTES,
                actual_bytes: 1,
            },
        ),
        (
            &oversized,
            SigstoreVerifierSettingsError::DocumentExceedsMaximumBytes {
                max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
                actual_bytes: MAX_SETTINGS_DOCUMENT_BYTES + 1,
            },
        ),
        (
            &[0xFF_u8, 0xFE_u8],
            SigstoreVerifierSettingsError::InvalidUtf8Document,
        ),
        (
            b"{\"schema_version\":}",
            SigstoreVerifierSettingsError::MalformedJsonDocument,
        ),
        (
            b"{\"schema_version\":\"v1\",\"schema_version\":\"v1\"}",
            SigstoreVerifierSettingsError::DuplicateJsonKey {
                key: "schema_version".to_owned(),
            },
        ),
        (
            b"{\"nested\":{\"x\":1,\"\\u0078\":2}}",
            SigstoreVerifierSettingsError::DuplicateJsonKey {
                key: "x".to_owned(),
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .iter()
        .map(|(bytes, _)| admit_sigstore_verifier_settings_bytes(&deps, params, bytes))
        .collect();

    // Assert
    for (outcome, (_, expected)) in outcomes.into_iter().zip(cases) {
        assert_eq!(outcome, Err(expected));
    }
}

/// Covers: XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2
/// Contract: persisted malformed-settings regression cases replay identically and SigstoreVerifierSettingsError is Send + Sync + 'static with secret-free Display and exact Error::source behavior.
/// Arrange: all persisted regression fixtures plus representative error variants.
/// Act: replay each fixture into admit_sigstore_verifier_settings_bytes and inspect Display and Error::source.
/// Assert: every fixture matches its expected whole-error refusal, Display is non-empty and never echoes raw unknown keys/names, and source is Some iff ArtifactVerifierDeclaration.
#[test]
fn persisted_regression_cases_replay_and_error_display_source_are_secret_free() {
    // Arrange
    assert_send_sync_static::<SigstoreVerifierSettingsError>();
    let deps = SigstoreVerifierSettingsAdmissionDeps::default();
    let params = SigstoreVerifierSettingsAdmissionParams::default();
    let cases = persisted_sigstore_verifier_settings_regression_cases();

    // Act
    let outcomes: Vec<_> = cases
        .iter()
        .map(|case| admit_sigstore_verifier_settings_bytes(&deps, params, &case.raw_bytes))
        .collect();

    // Assert
    assert!(!cases.is_empty());
    for (outcome, case) in outcomes.into_iter().zip(cases) {
        assert_eq!(
            outcome,
            Err(case.expected_error.clone()),
            "case {}",
            case.label
        );
        let rendered = case.expected_error.to_string();
        assert!(!rendered.is_empty(), "empty Display for {}", case.label);
        match &case.expected_error {
            SigstoreVerifierSettingsError::ArtifactVerifierDeclaration(inner) => {
                let recovered = case
                    .expected_error
                    .source()
                    .and_then(|s| s.downcast_ref::<ArtifactVerifierDeclarationError>());
                assert_eq!(recovered, Some(inner));
            }
            SigstoreVerifierSettingsError::UnknownSettingKey { key } => {
                assert!(!rendered.contains(key));
                assert!(case.expected_error.source().is_none());
            }
            SigstoreVerifierSettingsError::DuplicateJsonKey { key } => {
                assert!(!rendered.contains(key));
                assert!(case.expected_error.source().is_none());
            }
            SigstoreVerifierSettingsError::UnknownIdentifierName {
                unrecognized_name, ..
            } => {
                assert!(!rendered.contains(unrecognized_name));
                assert!(case.expected_error.source().is_none());
            }
            SigstoreVerifierSettingsError::DocumentTooSmall { .. }
            | SigstoreVerifierSettingsError::DocumentExceedsMaximumBytes { .. }
            | SigstoreVerifierSettingsError::InvalidUtf8Document
            | SigstoreVerifierSettingsError::MalformedJsonDocument
            | SigstoreVerifierSettingsError::JsonDepthExceedsMaximum { .. }
            | SigstoreVerifierSettingsError::RootNotJsonObject
            | SigstoreVerifierSettingsError::TopLevelKeyCountExceedsMaximum { .. }
            | SigstoreVerifierSettingsError::InvalidFieldType { .. }
            | SigstoreVerifierSettingsError::UnknownWireCode { .. }
            | SigstoreVerifierSettingsError::InvalidTrustedRootIdLength { .. }
            | SigstoreVerifierSettingsError::InvalidTrustedRootIdCharacter { .. }
            | SigstoreVerifierSettingsError::IntegerSettingOutOfBounds { .. }
            | SigstoreVerifierSettingsError::EmptyAllowedTargetOsSet
            | SigstoreVerifierSettingsError::DuplicateAllowedTargetOs { .. }
            | SigstoreVerifierSettingsError::InitialBackoffExceedsMaxBackoff { .. }
            | SigstoreVerifierSettingsError::MaxBackoffExceedsCallDeadline { .. } => {
                assert!(case.expected_error.source().is_none());
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Covers: XA-01, SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-ADMIT-VALUE-SUCCESS, BRANCH-ADMIT-BYTES-DELEGATE-VALUE-ADMISSION
    /// Contract: every generated valid JSON value and byte vector from arb_sigstore_verifier_settings_* is admitted cleanly.
    /// Arrange: valid JSON value and byte vector sampled from arb_sigstore_verifier_settings_json and arb_sigstore_verifier_settings_bytes.
    /// Act: invoke admit_sigstore_verifier_settings and admit_sigstore_verifier_settings_bytes.
    /// Assert: both admissions return Ok with retry_initial_backoff_millis <= retry_max_backoff_millis <= call_deadline_millis.
    #[test]
    fn proptest_valid_settings_json_and_bytes_admit(
        value in arb_sigstore_verifier_settings_json(),
        bytes in arb_sigstore_verifier_settings_bytes(),
    ) {
        // Arrange
        let deps = SigstoreVerifierSettingsAdmissionDeps::default();
        let params = SigstoreVerifierSettingsAdmissionParams::default();

        // Act
        let admitted_val = admit_sigstore_verifier_settings(&deps, params, &value);
        let admitted_bytes = admit_sigstore_verifier_settings_bytes(&deps, params, &bytes);

        // Assert
        let settings_val = admitted_val.expect("valid generated JSON must admit");
        let settings_bytes = admitted_bytes.expect("valid generated bytes must admit");
        assert!(settings_val.retry_initial_backoff_millis() <= settings_val.retry_max_backoff_millis());
        assert!(settings_val.retry_max_backoff_millis() <= settings_val.call_deadline_millis());
        assert!(settings_bytes.retry_initial_backoff_millis() <= settings_bytes.retry_max_backoff_millis());
        assert!(settings_bytes.retry_max_backoff_millis() <= settings_bytes.call_deadline_millis());
    }

    /// Covers: XA-01, BRANCH-ADMIT-VALUE-REFUSE-JSON-DEPTH, BRANCH-ADMIT-BYTES-REFUSE-MALFORMED-JSON
    /// Contract: every generated malformed JSON value and byte vector from arb_malformed_sigstore_verifier_settings_* is refused fail-closed.
    /// Arrange: malformed JSON value and byte vector sampled from shrinking malformed generators.
    /// Act: invoke admit_sigstore_verifier_settings and admit_sigstore_verifier_settings_bytes.
    /// Assert: both admissions return Err with non-empty Display.
    #[test]
    fn proptest_malformed_settings_json_and_bytes_refuse(
        value in arb_malformed_sigstore_verifier_settings_json(),
        bytes in arb_malformed_sigstore_verifier_settings_bytes(),
    ) {
        // Arrange
        let deps = SigstoreVerifierSettingsAdmissionDeps::default();
        let params = SigstoreVerifierSettingsAdmissionParams::default();

        // Act
        let refused_val = admit_sigstore_verifier_settings(&deps, params, &value);
        let refused_bytes = admit_sigstore_verifier_settings_bytes(&deps, params, &bytes);

        // Assert
        let err_val = refused_val.expect_err("malformed JSON must be refused");
        let err_bytes = refused_bytes.expect_err("malformed bytes must be refused");
        assert!(!err_val.to_string().is_empty());
        assert!(!err_bytes.to_string().is_empty());
    }
}
