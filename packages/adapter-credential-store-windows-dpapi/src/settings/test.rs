//! Unit tests for constants, closed-set identifiers, fail-closed defaults, and raw-bytes admission in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use credential_store_port::declaration::CredentialStoreIdentifier;

use super::{
    ADAPTER_IDENTIFIER, AdmitWindowsDpapiSettingsBytesFn, AdmitWindowsDpapiSettingsFn,
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_ENTROPY_LABEL, DEFAULT_ENTROPY_SCOPE,
    DEFAULT_KEYSTORE_NAMESPACE, DEFAULT_MAX_AUTHORIZED_PRINCIPALS, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_RETRY_BASE_BACKOFF_MILLIS, DEFAULT_RETRY_MAX_BACKOFF_MILLIS, DpapiEntropyScope,
    MAX_FUZZ_DURATION_SECS, MAX_FUZZ_INPUT_BYTES, MAX_FUZZ_RUNS, MAX_SETTINGS_JSON_BYTES,
    MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_JSON_NODES, WINDOWS_DPAPI_ALLOW_MEMORY_ONLY_PERSISTENCE,
    WINDOWS_DPAPI_CURRENT_USER_ONLY, WINDOWS_DPAPI_PROMPT_SUPPRESSED,
    WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION, WINDOWS_DPAPI_ZEROIZE_PLAINTEXT_ON_DROP,
    WindowsDpapiSettings, WindowsDpapiSettingsError, WindowsDpapiSettingsField,
    WindowsDpapiSettingsOverrides, admit_windows_dpapi_settings,
    admit_windows_dpapi_settings_bytes, build_admit_windows_dpapi_settings_deps,
    build_admit_windows_dpapi_settings_params, build_valid_windows_dpapi_settings_bytes,
    build_windows_dpapi_settings,
};

fn assert_error_is_send_sync_static<E: Error + Send + Sync + 'static>() {}

/// Covers: XA-01, IW-04, CR-07, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL across DpapiEntropyScope and WindowsDpapiSettingsField matches derived Ord, BTreeSet iteration order, and strictly ascending nonzero wire codes.
/// Arrange: DpapiEntropyScope::ALL and WindowsDpapiSettingsField::ALL.
/// Act: insert each ALL slice into a BTreeSet and inspect adjacent wire codes and Ord comparisons.
/// Assert: BTreeSet iteration equals ALL and wire codes are strictly ascending 1..=N.
#[test]
fn closed_set_order_matches_all_and_ascending_wire_codes() {
    // Arrange
    let scope_all = DpapiEntropyScope::ALL;
    let field_all = WindowsDpapiSettingsField::ALL;

    // Act
    let scope_set: Vec<DpapiEntropyScope> = scope_all
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let field_set: Vec<WindowsDpapiSettingsField> = field_all
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(scope_set.as_slice(), scope_all.as_slice());
    assert_eq!(field_set.as_slice(), field_all.as_slice());
    for pair in scope_all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() > 0);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in field_all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() > 0);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
}

/// Covers: XA-01, IW-04, CR-07, BRANCH-ENTROPY-SCOPE-SPELLING-AND-CODE, BRANCH-ENTROPY-SCOPE-TRY-FROM-NAME-VALID, BRANCH-ENTROPY-SCOPE-TRY-FROM-NAME-UNKNOWN, BRANCH-ENTROPY-SCOPE-TRY-FROM-WIRE-CODE-VALID, BRANCH-ENTROPY-SCOPE-TRY-FROM-WIRE-CODE-UNKNOWN
/// Contract: DpapiEntropyScope maps canonical spellings and wire codes 1..=2 and refuses unknown names and codes without echoing untrusted text.
/// Arrange: canonical pairs for DpapiEntropyScope plus unknown name sentinel and unknown wire codes 0 and 9.
/// Act: query name/wire_code and invoke try_from_name and try_from_wire_code on valid and invalid inputs.
/// Assert: valid inputs round-trip to their variant; invalid inputs return exact whole-error refusals with zero sentinel echo.
#[test]
fn entropy_scope_spelling_wire_code_and_admissions() {
    // Arrange
    let expected = [
        (
            DpapiEntropyScope::HolderNamespaceAndSlot,
            "holder_namespace_and_slot",
            1_u8,
        ),
        (
            DpapiEntropyScope::HolderNamespaceSlotAndPrincipalProfile,
            "holder_namespace_slot_and_principal_profile",
            2_u8,
        ),
    ];
    let secret_sentinel = "SECRET_SCOPE_SENTINEL_99";

    // Act
    let unknown_name = DpapiEntropyScope::try_from_name(secret_sentinel);
    let zero_code = DpapiEntropyScope::try_from_wire_code(0_u8);
    let high_code = DpapiEntropyScope::try_from_wire_code(9_u8);

    // Assert
    for (variant, spelling, code) in expected {
        assert_eq!(variant.name(), spelling);
        assert_eq!(variant.wire_code(), code);
        assert_eq!(DpapiEntropyScope::try_from_name(spelling), Ok(variant));
        assert_eq!(DpapiEntropyScope::try_from_wire_code(code), Ok(variant));
    }
    assert_eq!(
        unknown_name,
        Err(WindowsDpapiSettingsError::UnknownEntropyScopeName)
    );
    if let Err(err) = unknown_name {
        assert!(!err.to_string().contains(secret_sentinel));
        assert!(!format!("{err:?}").contains(secret_sentinel));
    }
    assert_eq!(
        zero_code,
        Err(WindowsDpapiSettingsError::UnknownEntropyScopeWireCode { wire_code: 0_u8 })
    );
    assert_eq!(
        high_code,
        Err(WindowsDpapiSettingsError::UnknownEntropyScopeWireCode { wire_code: 9_u8 })
    );
}

/// Covers: XA-01, CR-07, BRANCH-SETTINGS-FIELD-SPELLING-AND-CODE, BRANCH-SETTINGS-FIELD-TRY-FROM-NAME-VALID, BRANCH-SETTINGS-FIELD-TRY-FROM-NAME-UNKNOWN, BRANCH-SETTINGS-FIELD-TRY-FROM-WIRE-CODE-VALID, BRANCH-SETTINGS-FIELD-TRY-FROM-WIRE-CODE-UNKNOWN
/// Contract: WindowsDpapiSettingsField maps all nine canonical spellings and wire codes 1..=9 and refuses unknown names and codes without echoing untrusted text.
/// Arrange: all nine canonical field tuples plus unknown field sentinel and unknown wire codes 0 and 10.
/// Act: query name/wire_code and invoke try_from_name and try_from_wire_code on valid and invalid inputs.
/// Assert: all nine fields round-trip; unknown inputs return exact whole-error refusals with zero sentinel echo.
#[test]
fn settings_field_spelling_wire_code_and_admissions() {
    // Arrange
    let expected = [
        (
            WindowsDpapiSettingsField::SchemaVersion,
            "schema_version",
            1_u8,
        ),
        (
            WindowsDpapiSettingsField::KeystoreNamespace,
            "keystore_namespace",
            2_u8,
        ),
        (
            WindowsDpapiSettingsField::EntropyScope,
            "entropy_scope",
            3_u8,
        ),
        (
            WindowsDpapiSettingsField::EntropyLabel,
            "entropy_label",
            4_u8,
        ),
        (
            WindowsDpapiSettingsField::MaxAuthorizedPrincipals,
            "max_authorized_principals",
            5_u8,
        ),
        (
            WindowsDpapiSettingsField::CallDeadlineMillis,
            "call_deadline_millis",
            6_u8,
        ),
        (
            WindowsDpapiSettingsField::MaxRetryAttempts,
            "max_retry_attempts",
            7_u8,
        ),
        (
            WindowsDpapiSettingsField::RetryBaseBackoffMillis,
            "retry_base_backoff_millis",
            8_u8,
        ),
        (
            WindowsDpapiSettingsField::RetryMaxBackoffMillis,
            "retry_max_backoff_millis",
            9_u8,
        ),
    ];
    let secret_sentinel = "SECRET_FIELD_SENTINEL_42";

    // Act
    let unknown_name = WindowsDpapiSettingsField::try_from_name(secret_sentinel);
    let zero_code = WindowsDpapiSettingsField::try_from_wire_code(0_u8);
    let high_code = WindowsDpapiSettingsField::try_from_wire_code(10_u8);

    // Assert
    for (variant, spelling, code) in expected {
        assert_eq!(variant.name(), spelling);
        assert_eq!(variant.wire_code(), code);
        assert_eq!(
            WindowsDpapiSettingsField::try_from_name(spelling),
            Ok(variant)
        );
        assert_eq!(
            WindowsDpapiSettingsField::try_from_wire_code(code),
            Ok(variant)
        );
    }
    assert_eq!(
        unknown_name,
        Err(WindowsDpapiSettingsError::UnknownSettingsFieldName)
    );
    if let Err(err) = unknown_name {
        assert!(!err.to_string().contains(secret_sentinel));
        assert!(!format!("{err:?}").contains(secret_sentinel));
    }
    assert_eq!(
        zero_code,
        Err(WindowsDpapiSettingsError::UnknownSettingsFieldWireCode { wire_code: 0_u8 })
    );
    assert_eq!(
        high_code,
        Err(WindowsDpapiSettingsError::UnknownSettingsFieldWireCode { wire_code: 10_u8 })
    );
}

/// Covers: XA-01, IW-04, CR-07, BRANCH-SETTINGS-FAIL-CLOSED-DEFAULTS
/// Contract: fail_closed_defaults and non-configurable Windows DPAPI constants enforce single-holder, current-user, prompt-suppressed, zeroized, non-memory-persisting defaults and strict four-slot function-pointer signatures.
/// Arrange: fixed adapter constants and four-slot function pointers.
/// Act: construct WindowsDpapiSettings::fail_closed_defaults().
/// Assert: every constant, accessor, and function-pointer alias matches the declared contract.
#[test]
fn fail_closed_defaults_and_fixed_constants_match_contract() {
    // Arrange
    let value_fn: AdmitWindowsDpapiSettingsFn = admit_windows_dpapi_settings;
    let bytes_fn: AdmitWindowsDpapiSettingsBytesFn = admit_windows_dpapi_settings_bytes;
    assert_error_is_send_sync_static::<WindowsDpapiSettingsError>();

    // Act
    let settings = WindowsDpapiSettings::fail_closed_defaults();
    let built = build_windows_dpapi_settings(WindowsDpapiSettingsOverrides::default());

    // Assert
    assert_eq!(ADAPTER_IDENTIFIER, CredentialStoreIdentifier::WindowsDpapi);
    const {
        assert!(WINDOWS_DPAPI_PROMPT_SUPPRESSED);
        assert!(WINDOWS_DPAPI_CURRENT_USER_ONLY);
        assert!(WINDOWS_DPAPI_ZEROIZE_PLAINTEXT_ON_DROP);
        assert!(!WINDOWS_DPAPI_ALLOW_MEMORY_ONLY_PERSISTENCE);
        assert!(MAX_FUZZ_INPUT_BYTES > MAX_SETTINGS_JSON_BYTES);
    }
    assert_eq!(MAX_FUZZ_RUNS, 100_000);
    assert_eq!(MAX_FUZZ_DURATION_SECS, 60);
    assert_eq!(settings, built);
    assert_eq!(
        settings.adapter_identifier(),
        CredentialStoreIdentifier::WindowsDpapi
    );
    assert_eq!(
        settings.schema_version(),
        WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION
    );
    assert_eq!(settings.keystore_namespace(), DEFAULT_KEYSTORE_NAMESPACE);
    assert_eq!(settings.entropy_scope(), DEFAULT_ENTROPY_SCOPE);
    assert_eq!(settings.entropy_label(), DEFAULT_ENTROPY_LABEL);
    assert_eq!(
        settings.max_authorized_principals(),
        DEFAULT_MAX_AUTHORIZED_PRINCIPALS
    );
    assert_eq!(
        settings.call_deadline_millis(),
        DEFAULT_CALL_DEADLINE_MILLIS
    );
    assert_eq!(settings.max_retry_attempts(), DEFAULT_MAX_RETRY_ATTEMPTS);
    assert_eq!(
        settings.retry_base_backoff_millis(),
        DEFAULT_RETRY_BASE_BACKOFF_MILLIS
    );
    assert_eq!(
        settings.retry_max_backoff_millis(),
        DEFAULT_RETRY_MAX_BACKOFF_MILLIS
    );
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();
    assert_eq!(
        value_fn(&deps, params, serde_json::json!({})),
        Ok(settings.clone())
    );
    assert_eq!(bytes_fn(&deps, params, b"{}"), Ok(settings));
}

/// Covers: XA-01, BRANCH-ADMIT-BYTES-OVERSIZED-REFUSED
/// Contract: admit_windows_dpapi_settings_bytes refuses payloads exceeding MAX_SETTINGS_JSON_BYTES before UTF-8 or JSON parsing.
/// Arrange: raw byte slice of length MAX_SETTINGS_JSON_BYTES + 1.
/// Act: call admit_windows_dpapi_settings_bytes.
/// Assert: returns Err(InputBytesExceedMaximum { actual_byte_length: 4_097, max_byte_length: 4_096 }).
#[test]
fn admit_bytes_refuses_oversized_payload() {
    // Arrange
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();
    let oversized = vec![0xFF_u8; MAX_SETTINGS_JSON_BYTES.saturating_add(1)];

    // Act
    let result = admit_windows_dpapi_settings_bytes(&deps, params, &oversized);

    // Assert
    assert_eq!(
        result,
        Err(WindowsDpapiSettingsError::InputBytesExceedMaximum {
            actual_byte_length: MAX_SETTINGS_JSON_BYTES.saturating_add(1),
            max_byte_length: MAX_SETTINGS_JSON_BYTES,
        })
    );
}

/// Covers: XA-01, BRANCH-ADMIT-BYTES-MALFORMED-JSON
/// Contract: admit_windows_dpapi_settings_bytes rejects invalid UTF-8, invalid JSON syntax, and trailing non-whitespace bytes with MalformedJsonDocument.
/// Arrange: invalid UTF-8 bytes, truncated JSON object, and JSON object with trailing non-whitespace token.
/// Act: call admit_windows_dpapi_settings_bytes on each malformed input.
/// Assert: every call returns Err(WindowsDpapiSettingsError::MalformedJsonDocument).
#[test]
fn admit_bytes_refuses_malformed_json_and_invalid_utf8() {
    // Arrange
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();
    let cases: [&[u8]; 4] = [
        &[0xFF_u8, 0xFE_u8],
        b"{",
        b"{\"schema_version\":1} trailing",
        b"",
    ];

    // Act
    let outcomes: Vec<_> = cases
        .iter()
        .map(|payload| admit_windows_dpapi_settings_bytes(&deps, params, payload))
        .collect();

    // Assert
    for outcome in outcomes {
        assert_eq!(
            outcome,
            Err(WindowsDpapiSettingsError::MalformedJsonDocument)
        );
    }
}

/// Covers: XA-01, BRANCH-ADMIT-BYTES-DEPTH-EXCEEDED
/// Contract: admit_windows_dpapi_settings_bytes aborts streaming JSON parsing when container nesting exceeds MAX_SETTINGS_JSON_DEPTH.
/// Arrange: JSON array nested five levels deep (exceeding MAX_SETTINGS_JSON_DEPTH = 4).
/// Act: call admit_windows_dpapi_settings_bytes.
/// Assert: returns Err(JsonDepthExceedsMaximum { max_depth: MAX_SETTINGS_JSON_DEPTH }).
#[test]
fn admit_bytes_refuses_depth_exceeded() {
    // Arrange
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();
    let deep_bytes = b"[[[[[]]]]]";

    // Act
    let result = admit_windows_dpapi_settings_bytes(&deps, params, deep_bytes);

    // Assert
    assert_eq!(
        result,
        Err(WindowsDpapiSettingsError::JsonDepthExceedsMaximum {
            max_depth: MAX_SETTINGS_JSON_DEPTH,
        })
    );
}

/// Covers: XA-01, BRANCH-ADMIT-BYTES-NODE-COUNT-EXCEEDED
/// Contract: admit_windows_dpapi_settings_bytes aborts streaming JSON parsing when parsed JSON value nodes exceed MAX_SETTINGS_JSON_NODES.
/// Arrange: JSON array containing 65 null elements (66 total nodes > MAX_SETTINGS_JSON_NODES = 64).
/// Act: call admit_windows_dpapi_settings_bytes.
/// Assert: returns Err(JsonNodeCountExceedsMaximum { max_nodes: MAX_SETTINGS_JSON_NODES }).
#[test]
fn admit_bytes_refuses_node_count_exceeded() {
    // Arrange
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();
    let mut wide = String::from("[");
    for idx in 0..=MAX_SETTINGS_JSON_NODES {
        if idx > 0 {
            wide.push(',');
        }
        wide.push('0');
    }
    wide.push(']');

    // Act
    let result = admit_windows_dpapi_settings_bytes(&deps, params, wide.as_bytes());

    // Assert
    assert_eq!(
        result,
        Err(WindowsDpapiSettingsError::JsonNodeCountExceedsMaximum {
            max_nodes: MAX_SETTINGS_JSON_NODES,
        })
    );
}

/// Covers: XA-01, CR-07, BRANCH-ADMIT-BYTES-UNKNOWN-FIELD
/// Contract: admit_windows_dpapi_settings_bytes refuses unrecognized top-level keys without echoing untrusted key text.
/// Arrange: JSON object containing an unrecognized key carrying a secret sentinel.
/// Act: call admit_windows_dpapi_settings_bytes.
/// Assert: returns Err(UnknownSettingsField) and neither Display nor Debug contains the sentinel.
#[test]
fn admit_bytes_refuses_unknown_field_without_echoing_key() {
    // Arrange
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();
    let sentinel = "SECRET_UNTRUSTED_KEY_77";
    let payload = format!("{{\"{sentinel}\":1}}");

    // Act
    let result = admit_windows_dpapi_settings_bytes(&deps, params, payload.as_bytes());

    // Assert
    assert_eq!(result, Err(WindowsDpapiSettingsError::UnknownSettingsField));
    if let Err(err) = result {
        assert!(!err.to_string().contains(sentinel));
        assert!(!format!("{err:?}").contains(sentinel));
    }
}

/// Covers: XA-01, BRANCH-ADMIT-BYTES-DUPLICATE-FIELD
/// Contract: admit_windows_dpapi_settings_bytes refuses repeated recognized top-level fields before overwrite.
/// Arrange: JSON object specifying call_deadline_millis twice with conflicting values.
/// Act: call admit_windows_dpapi_settings_bytes.
/// Assert: returns Err(DuplicateSettingsField { field: CallDeadlineMillis }).
#[test]
fn admit_bytes_refuses_duplicate_field() {
    // Arrange
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();
    let payload = br#"{"call_deadline_millis":1000,"call_deadline_millis":2000}"#;

    // Act
    let result = admit_windows_dpapi_settings_bytes(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(WindowsDpapiSettingsError::DuplicateSettingsField {
            field: WindowsDpapiSettingsField::CallDeadlineMillis,
        })
    );
}

/// Covers: XA-01, IW-04, CR-07, BRANCH-ADMIT-BYTES-DELEGATE-VALUE
/// Contract: admit_windows_dpapi_settings_bytes delegates bounded unique-key JSON documents to admit_windows_dpapi_settings and returns its result unchanged.
/// Arrange: valid UTF-8 JSON bytes built from WindowsDpapiSettingsOverrides with non-default fields.
/// Act: call admit_windows_dpapi_settings_bytes.
/// Assert: returns Ok(expected WindowsDpapiSettings) matching the overrides.
#[test]
fn admit_bytes_delegates_valid_document_to_value_admission() {
    // Arrange
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();
    let overrides = WindowsDpapiSettingsOverrides {
        schema_version: Some(WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION),
        keystore_namespace: Some("chaintorrent.custom.dpapi".to_owned()),
        entropy_scope: Some(DpapiEntropyScope::HolderNamespaceSlotAndPrincipalProfile),
        entropy_label: Some("chaintorrent.entropy.custom".to_owned()),
        max_authorized_principals: Some(4),
        call_deadline_millis: Some(4_000),
        max_retry_attempts: Some(3),
        retry_base_backoff_millis: Some(100),
        retry_max_backoff_millis: Some(1_000),
    };
    let expected = build_windows_dpapi_settings(overrides.clone());
    let payload = build_valid_windows_dpapi_settings_bytes(overrides);

    // Act
    let result = admit_windows_dpapi_settings_bytes(&deps, params, &payload);

    // Assert
    assert_eq!(result, Ok(expected));
}
