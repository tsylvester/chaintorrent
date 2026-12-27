//! Unit tests for `admit_windows_dpapi_settings` value structural ceilings, field types, labels, enum scopes, numeric bounds, cross-field invariants, and valid admissions.

use credential_store_port::declaration::{
    MAX_HOLDER_SCOPE_PRINCIPALS, MAX_KEYSTORE_NAMESPACE_LABEL_BYTES, MIN_HOLDER_SCOPE_PRINCIPALS,
};
use serde_json::{Map, Number, Value, json};

use super::{
    DpapiEntropyScope, MAX_CALL_DEADLINE_MILLIS, MAX_DPAPI_ENTROPY_LABEL_BYTES, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BASE_BACKOFF_MILLIS, MAX_RETRY_MAX_BACKOFF_MILLIS, MAX_SETTINGS_JSON_BYTES,
    MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_JSON_NODES, MIN_CALL_DEADLINE_MILLIS, MIN_RETRY_ATTEMPTS,
    MIN_RETRY_BASE_BACKOFF_MILLIS, MIN_RETRY_MAX_BACKOFF_MILLIS,
    WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION, WindowsDpapiSettings, WindowsDpapiSettingsError,
    WindowsDpapiSettingsField, WindowsDpapiSettingsOverrides, admit_windows_dpapi_settings,
    build_admit_windows_dpapi_settings_deps, build_admit_windows_dpapi_settings_params,
    build_valid_windows_dpapi_settings_json, build_windows_dpapi_settings,
};

/// Covers: XA-01, BRANCH-ADMIT-VALUE-DEPTH-EXCEEDED
/// Contract: admit_windows_dpapi_settings rejects serde_json::Value nested deeper than MAX_SETTINGS_JSON_DEPTH.
/// Arrange: five-level nested JSON array Value.
/// Act: call admit_windows_dpapi_settings.
/// Assert: returns Err(JsonDepthExceedsMaximum { max_depth: MAX_SETTINGS_JSON_DEPTH }).
#[test]
fn admit_value_refuses_depth_exceeded() {
    // Arrange
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();
    let payload = json!([[[[[]]]]]);

    // Act
    let result = admit_windows_dpapi_settings(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(WindowsDpapiSettingsError::JsonDepthExceedsMaximum {
            max_depth: MAX_SETTINGS_JSON_DEPTH,
        })
    );
}

/// Covers: XA-01, BRANCH-ADMIT-VALUE-NODE-COUNT-EXCEEDED
/// Contract: admit_windows_dpapi_settings rejects serde_json::Value trees exceeding MAX_SETTINGS_JSON_NODES.
/// Arrange: flat JSON array holding 64 nulls (65 total nodes > MAX_SETTINGS_JSON_NODES = 64).
/// Act: call admit_windows_dpapi_settings.
/// Assert: returns Err(JsonNodeCountExceedsMaximum { max_nodes: MAX_SETTINGS_JSON_NODES }).
#[test]
fn admit_value_refuses_node_count_exceeded() {
    // Arrange
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();
    let payload = Value::Array(vec![Value::Null; MAX_SETTINGS_JSON_NODES]);

    // Act
    let result = admit_windows_dpapi_settings(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(WindowsDpapiSettingsError::JsonNodeCountExceedsMaximum {
            max_nodes: MAX_SETTINGS_JSON_NODES,
        })
    );
}

/// Covers: XA-01, BRANCH-ADMIT-VALUE-SERIALIZED-BYTES-EXCEEDED
/// Contract: admit_windows_dpapi_settings rejects in-memory serde_json::Value whose serialized UTF-8 JSON length exceeds MAX_SETTINGS_JSON_BYTES.
/// Arrange: JSON object containing one string field whose serialized JSON exceeds 4_096 bytes.
/// Act: call admit_windows_dpapi_settings.
/// Assert: returns Err(InputBytesExceedMaximum) with exact serialized byte length and MAX_SETTINGS_JSON_BYTES.
#[test]
fn admit_value_refuses_serialized_bytes_exceeded() {
    // Arrange
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();
    let payload = json!({ "keystore_namespace": "a".repeat(MAX_SETTINGS_JSON_BYTES) });
    let expected_len = serde_json::to_vec(&payload).map_or(0, |buf| buf.len());

    // Act
    let result = admit_windows_dpapi_settings(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(WindowsDpapiSettingsError::InputBytesExceedMaximum {
            actual_byte_length: expected_len,
            max_byte_length: MAX_SETTINGS_JSON_BYTES,
        })
    );
}

/// Covers: XA-01, BRANCH-ADMIT-VALUE-NON-OBJECT
/// Contract: admit_windows_dpapi_settings rejects non-object JSON roots (null, bool, number, string, array).
/// Arrange: five non-object serde_json::Value variants.
/// Act: call admit_windows_dpapi_settings on each value.
/// Assert: every call returns Err(NonObjectSettingsDocument).
#[test]
fn admit_value_refuses_non_object_documents() {
    // Arrange
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();
    let cases = [
        Value::Null,
        Value::Bool(false),
        Value::Number(Number::from(1_u64)),
        Value::String("dpapi".to_owned()),
        Value::Array(vec![Value::Number(Number::from(1_u64))]),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|payload| admit_windows_dpapi_settings(&deps, params, payload))
        .collect();

    // Assert
    for result in results {
        assert_eq!(
            result,
            Err(WindowsDpapiSettingsError::NonObjectSettingsDocument)
        );
    }
}

/// Covers: XA-01, CR-07, BRANCH-ADMIT-VALUE-UNKNOWN-FIELD
/// Contract: admit_windows_dpapi_settings rejects objects containing any unrecognized field without echoing key text.
/// Arrange: JSON object carrying an unrecognized key with a secret sentinel.
/// Act: call admit_windows_dpapi_settings.
/// Assert: returns Err(UnknownSettingsField) with zero sentinel leakage.
#[test]
fn admit_value_refuses_unknown_field() {
    // Arrange
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();
    let sentinel = "SECRET_VALUE_UNKNOWN_FIELD_88";
    let mut map = Map::new();
    map.insert(sentinel.to_owned(), Value::Bool(true));

    // Act
    let result = admit_windows_dpapi_settings(&deps, params, Value::Object(map));

    // Assert
    assert_eq!(result, Err(WindowsDpapiSettingsError::UnknownSettingsField));
    if let Err(err) = result {
        assert!(!err.to_string().contains(sentinel));
    }
}

/// Covers: XA-01, BRANCH-ADMIT-VALUE-INVALID-FIELD-TYPE
/// Contract: admit_windows_dpapi_settings rejects type mismatches, nulls, floats, negative integers, and overflowing integers on every recognized field.
/// Arrange: one type-mismatched JSON object per WindowsDpapiSettingsField plus negative and overflowing integers.
/// Act: call admit_windows_dpapi_settings on each case.
/// Assert: each call returns Err(InvalidFieldType { field }) for that exact field.
#[test]
fn admit_value_refuses_invalid_field_types() {
    // Arrange
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();
    let cases = [
        (
            WindowsDpapiSettingsField::SchemaVersion,
            json!({"schema_version": "1"}),
        ),
        (
            WindowsDpapiSettingsField::SchemaVersion,
            json!({"schema_version": 4_294_967_296_u64}),
        ),
        (
            WindowsDpapiSettingsField::KeystoreNamespace,
            json!({"keystore_namespace": 123}),
        ),
        (
            WindowsDpapiSettingsField::EntropyScope,
            json!({"entropy_scope": false}),
        ),
        (
            WindowsDpapiSettingsField::EntropyLabel,
            json!({"entropy_label": null}),
        ),
        (
            WindowsDpapiSettingsField::MaxAuthorizedPrincipals,
            json!({"max_authorized_principals": -1}),
        ),
        (
            WindowsDpapiSettingsField::CallDeadlineMillis,
            json!({"call_deadline_millis": 1.5}),
        ),
        (
            WindowsDpapiSettingsField::MaxRetryAttempts,
            json!({"max_retry_attempts": 256}),
        ),
        (
            WindowsDpapiSettingsField::RetryBaseBackoffMillis,
            json!({"retry_base_backoff_millis": []}),
        ),
        (
            WindowsDpapiSettingsField::RetryMaxBackoffMillis,
            json!({"retry_max_backoff_millis": {}}),
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(field, payload)| (field, admit_windows_dpapi_settings(&deps, params, payload)))
        .collect();

    // Assert
    for (field, outcome) in outcomes {
        assert_eq!(
            outcome,
            Err(WindowsDpapiSettingsError::InvalidFieldType { field })
        );
    }
}

/// Covers: XA-01, BRANCH-ADMIT-VALUE-UNSUPPORTED-SCHEMA-VERSION
/// Contract: admit_windows_dpapi_settings rejects valid u32 schema_version values unequal to WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION.
/// Arrange: JSON objects with schema_version 0 and 2.
/// Act: call admit_windows_dpapi_settings on both.
/// Assert: both return Err(UnsupportedSchemaVersion { actual, expected: 1 }).
#[test]
fn admit_value_refuses_unsupported_schema_version() {
    // Arrange
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();

    // Act
    let v0 = admit_windows_dpapi_settings(&deps, params, json!({"schema_version": 0}));
    let v2 = admit_windows_dpapi_settings(&deps, params, json!({"schema_version": 2}));

    // Assert
    assert_eq!(
        v0,
        Err(WindowsDpapiSettingsError::UnsupportedSchemaVersion {
            actual: 0,
            expected: WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION,
        })
    );
    assert_eq!(
        v2,
        Err(WindowsDpapiSettingsError::UnsupportedSchemaVersion {
            actual: 2,
            expected: WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION,
        })
    );
}

/// Covers: XA-01, IW-04, BRANCH-ADMIT-VALUE-EMPTY-LABEL, BRANCH-ADMIT-VALUE-LABEL-EXCEEDS-MAX, BRANCH-ADMIT-VALUE-INVALID-LABEL-BYTE
/// Contract: admit_windows_dpapi_settings enforces non-empty, <= 128 byte, visible ASCII (0x21..=0x7E) labels for both keystore_namespace and entropy_label.
/// Arrange: empty, 129-byte, and invalid-byte payloads for both keystore_namespace and entropy_label.
/// Act: call admit_windows_dpapi_settings on each payload.
/// Assert: returns EmptyLabel, LabelExceedsMaximum, and InvalidLabelByte with exact field, lengths, byte_offset, and offending_byte.
#[test]
fn admit_value_validates_namespace_and_entropy_labels() {
    // Arrange
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();
    let long_ns = "n".repeat(MAX_KEYSTORE_NAMESPACE_LABEL_BYTES.saturating_add(1));
    let long_el = "e".repeat(MAX_DPAPI_ENTROPY_LABEL_BYTES.saturating_add(1));

    // Act
    let empty_ns = admit_windows_dpapi_settings(&deps, params, json!({"keystore_namespace": ""}));
    let empty_el = admit_windows_dpapi_settings(&deps, params, json!({"entropy_label": ""}));
    let over_ns =
        admit_windows_dpapi_settings(&deps, params, json!({"keystore_namespace": long_ns}));
    let over_el = admit_windows_dpapi_settings(&deps, params, json!({"entropy_label": long_el}));
    let bad_ns =
        admit_windows_dpapi_settings(&deps, params, json!({"keystore_namespace": "ab cd"}));
    let bad_el = admit_windows_dpapi_settings(&deps, params, json!({"entropy_label": "xy\x7Fz"}));

    // Assert
    assert_eq!(
        empty_ns,
        Err(WindowsDpapiSettingsError::EmptyLabel {
            field: WindowsDpapiSettingsField::KeystoreNamespace,
        })
    );
    assert_eq!(
        empty_el,
        Err(WindowsDpapiSettingsError::EmptyLabel {
            field: WindowsDpapiSettingsField::EntropyLabel,
        })
    );
    assert_eq!(
        over_ns,
        Err(WindowsDpapiSettingsError::LabelExceedsMaximum {
            field: WindowsDpapiSettingsField::KeystoreNamespace,
            actual_byte_length: MAX_KEYSTORE_NAMESPACE_LABEL_BYTES.saturating_add(1),
            max_byte_length: MAX_KEYSTORE_NAMESPACE_LABEL_BYTES,
        })
    );
    assert_eq!(
        over_el,
        Err(WindowsDpapiSettingsError::LabelExceedsMaximum {
            field: WindowsDpapiSettingsField::EntropyLabel,
            actual_byte_length: MAX_DPAPI_ENTROPY_LABEL_BYTES.saturating_add(1),
            max_byte_length: MAX_DPAPI_ENTROPY_LABEL_BYTES,
        })
    );
    assert_eq!(
        bad_ns,
        Err(WindowsDpapiSettingsError::InvalidLabelByte {
            field: WindowsDpapiSettingsField::KeystoreNamespace,
            byte_offset: 2,
            offending_byte: b' ',
        })
    );
    assert_eq!(
        bad_el,
        Err(WindowsDpapiSettingsError::InvalidLabelByte {
            field: WindowsDpapiSettingsField::EntropyLabel,
            byte_offset: 2,
            offending_byte: 0x7F_u8,
        })
    );
}

/// Covers: XA-01, IW-04, CR-07, BRANCH-ADMIT-VALUE-UNKNOWN-ENTROPY-SCOPE
/// Contract: admit_windows_dpapi_settings refuses unrecognized entropy_scope strings without echoing untrusted input.
/// Arrange: JSON object with an unrecognized entropy_scope sentinel.
/// Act: call admit_windows_dpapi_settings.
/// Assert: returns Err(UnknownEntropyScopeName) without echoing sentinel.
#[test]
fn admit_value_refuses_unknown_entropy_scope() {
    // Arrange
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();
    let sentinel = "SECRET_ENTROPY_SCOPE_55";

    // Act
    let result = admit_windows_dpapi_settings(&deps, params, json!({"entropy_scope": sentinel}));

    // Assert
    assert_eq!(
        result,
        Err(WindowsDpapiSettingsError::UnknownEntropyScopeName)
    );
    if let Err(err) = result {
        assert!(!err.to_string().contains(sentinel));
    }
}

/// Covers: XA-01, IW-04, BRANCH-ADMIT-VALUE-PRINCIPAL-LIMIT-OUT-OF-BOUNDS, BRANCH-ADMIT-VALUE-CALL-DEADLINE-OUT-OF-BOUNDS, BRANCH-ADMIT-VALUE-RETRY-ATTEMPTS-OUT-OF-BOUNDS, BRANCH-ADMIT-VALUE-RETRY-BASE-BACKOFF-OUT-OF-BOUNDS, BRANCH-ADMIT-VALUE-RETRY-MAX-BACKOFF-OUT-OF-BOUNDS
/// Contract: admit_windows_dpapi_settings rejects out-of-range values below min and above max for every numeric field.
/// Arrange: below-min and above-max JSON objects for principals, call deadline, retry attempts, retry base backoff, and retry max backoff.
/// Act: call admit_windows_dpapi_settings on each out-of-bounds payload.
/// Assert: each returns its exact typed out-of-bounds error with declared min and max bounds.
#[test]
fn admit_value_refuses_numeric_bounds_violations() {
    // Arrange
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();

    // Act
    let p_low =
        admit_windows_dpapi_settings(&deps, params, json!({"max_authorized_principals": 0}));
    let p_high = admit_windows_dpapi_settings(
        &deps,
        params,
        json!({"max_authorized_principals": MAX_HOLDER_SCOPE_PRINCIPALS.saturating_add(1)}),
    );
    let d_low = admit_windows_dpapi_settings(
        &deps,
        params,
        json!({"call_deadline_millis": MIN_CALL_DEADLINE_MILLIS.saturating_sub(1)}),
    );
    let d_high = admit_windows_dpapi_settings(
        &deps,
        params,
        json!({"call_deadline_millis": MAX_CALL_DEADLINE_MILLIS.saturating_add(1)}),
    );
    let r_high = admit_windows_dpapi_settings(
        &deps,
        params,
        json!({"max_retry_attempts": MAX_RETRY_ATTEMPTS.saturating_add(1)}),
    );
    let b_low = admit_windows_dpapi_settings(
        &deps,
        params,
        json!({"retry_base_backoff_millis": MIN_RETRY_BASE_BACKOFF_MILLIS.saturating_sub(1)}),
    );
    let b_high = admit_windows_dpapi_settings(
        &deps,
        params,
        json!({"retry_base_backoff_millis": MAX_RETRY_BASE_BACKOFF_MILLIS.saturating_add(1)}),
    );
    let m_low = admit_windows_dpapi_settings(
        &deps,
        params,
        json!({"retry_max_backoff_millis": MIN_RETRY_MAX_BACKOFF_MILLIS.saturating_sub(1)}),
    );
    let m_high = admit_windows_dpapi_settings(
        &deps,
        params,
        json!({"retry_max_backoff_millis": MAX_RETRY_MAX_BACKOFF_MILLIS.saturating_add(1)}),
    );

    // Assert
    assert_eq!(
        p_low,
        Err(WindowsDpapiSettingsError::PrincipalLimitOutOfBounds {
            actual: 0,
            min: MIN_HOLDER_SCOPE_PRINCIPALS,
            max: MAX_HOLDER_SCOPE_PRINCIPALS,
        })
    );
    assert_eq!(
        p_high,
        Err(WindowsDpapiSettingsError::PrincipalLimitOutOfBounds {
            actual: MAX_HOLDER_SCOPE_PRINCIPALS.saturating_add(1),
            min: MIN_HOLDER_SCOPE_PRINCIPALS,
            max: MAX_HOLDER_SCOPE_PRINCIPALS,
        })
    );
    assert_eq!(
        d_low,
        Err(WindowsDpapiSettingsError::CallDeadlineOutOfBounds {
            actual_millis: MIN_CALL_DEADLINE_MILLIS.saturating_sub(1),
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        d_high,
        Err(WindowsDpapiSettingsError::CallDeadlineOutOfBounds {
            actual_millis: MAX_CALL_DEADLINE_MILLIS.saturating_add(1),
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: MAX_CALL_DEADLINE_MILLIS,
        })
    );
    assert_eq!(
        r_high,
        Err(WindowsDpapiSettingsError::RetryAttemptsOutOfBounds {
            actual: MAX_RETRY_ATTEMPTS.saturating_add(1),
            min: MIN_RETRY_ATTEMPTS,
            max: MAX_RETRY_ATTEMPTS,
        })
    );
    assert_eq!(
        b_low,
        Err(WindowsDpapiSettingsError::RetryBaseBackoffOutOfBounds {
            actual_millis: MIN_RETRY_BASE_BACKOFF_MILLIS.saturating_sub(1),
            min_millis: MIN_RETRY_BASE_BACKOFF_MILLIS,
            max_millis: MAX_RETRY_BASE_BACKOFF_MILLIS,
        })
    );
    assert_eq!(
        b_high,
        Err(WindowsDpapiSettingsError::RetryBaseBackoffOutOfBounds {
            actual_millis: MAX_RETRY_BASE_BACKOFF_MILLIS.saturating_add(1),
            min_millis: MIN_RETRY_BASE_BACKOFF_MILLIS,
            max_millis: MAX_RETRY_BASE_BACKOFF_MILLIS,
        })
    );
    assert_eq!(
        m_low,
        Err(WindowsDpapiSettingsError::RetryMaxBackoffOutOfBounds {
            actual_millis: MIN_RETRY_MAX_BACKOFF_MILLIS.saturating_sub(1),
            min_millis: MIN_RETRY_MAX_BACKOFF_MILLIS,
            max_millis: MAX_RETRY_MAX_BACKOFF_MILLIS,
        })
    );
    assert_eq!(
        m_high,
        Err(WindowsDpapiSettingsError::RetryMaxBackoffOutOfBounds {
            actual_millis: MAX_RETRY_MAX_BACKOFF_MILLIS.saturating_add(1),
            min_millis: MIN_RETRY_MAX_BACKOFF_MILLIS,
            max_millis: MAX_RETRY_MAX_BACKOFF_MILLIS,
        })
    );
}

/// Covers: XA-01, BRANCH-ADMIT-VALUE-RETRY-BASE-EXCEEDS-MAX, BRANCH-ADMIT-VALUE-RETRY-MAX-EXCEEDS-DEADLINE
/// Contract: admit_windows_dpapi_settings enforces retry_base_backoff_millis <= retry_max_backoff_millis <= call_deadline_millis after default resolution.
/// Arrange: one payload where base > max backoff and one where base <= max backoff but max backoff > call deadline.
/// Act: call admit_windows_dpapi_settings on both payloads.
/// Assert: returns RetryBaseExceedsMaxBackoff and RetryMaxBackoffExceedsCallDeadline with exact millis fields.
#[test]
fn admit_value_refuses_cross_field_timing_invariants() {
    // Arrange
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();
    let inverted_backoff = json!({
        "retry_base_backoff_millis": 600,
        "retry_max_backoff_millis": 500
    });
    let backoff_exceeds_deadline = json!({
        "retry_base_backoff_millis": 100,
        "retry_max_backoff_millis": 500,
        "call_deadline_millis": 400
    });

    // Act
    let first = admit_windows_dpapi_settings(&deps, params, inverted_backoff);
    let second = admit_windows_dpapi_settings(&deps, params, backoff_exceeds_deadline);

    // Assert
    assert_eq!(
        first,
        Err(WindowsDpapiSettingsError::RetryBaseExceedsMaxBackoff {
            base_millis: 600,
            max_millis: 500,
        })
    );
    assert_eq!(
        second,
        Err(
            WindowsDpapiSettingsError::RetryMaxBackoffExceedsCallDeadline {
                max_backoff_millis: 500,
                call_deadline_millis: 400,
            }
        )
    );
}

/// Covers: XA-01, IW-04, CR-07, BRANCH-ADMIT-VALUE-VALID
/// Contract: admit_windows_dpapi_settings admits empty objects via fail-closed defaults and full boundary-valued objects with explicit overrides.
/// Arrange: empty JSON object and full valid JSON object at boundary values.
/// Act: call admit_windows_dpapi_settings on both objects.
/// Assert: empty object equals fail_closed_defaults() and full object matches expected boundary settings.
#[test]
fn admit_value_admits_defaults_and_boundary_overrides() {
    // Arrange
    let deps = build_admit_windows_dpapi_settings_deps();
    let params = build_admit_windows_dpapi_settings_params();
    let boundary_overrides = WindowsDpapiSettingsOverrides {
        schema_version: Some(WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION),
        keystore_namespace: Some("!".repeat(MAX_KEYSTORE_NAMESPACE_LABEL_BYTES)),
        entropy_scope: Some(DpapiEntropyScope::HolderNamespaceSlotAndPrincipalProfile),
        entropy_label: Some("~".repeat(MAX_DPAPI_ENTROPY_LABEL_BYTES)),
        max_authorized_principals: Some(MAX_HOLDER_SCOPE_PRINCIPALS),
        call_deadline_millis: Some(MIN_CALL_DEADLINE_MILLIS),
        max_retry_attempts: Some(MIN_RETRY_ATTEMPTS),
        retry_base_backoff_millis: Some(MIN_RETRY_BASE_BACKOFF_MILLIS),
        retry_max_backoff_millis: Some(MIN_RETRY_MAX_BACKOFF_MILLIS),
    };
    let expected = build_windows_dpapi_settings(boundary_overrides.clone());
    let boundary_json = build_valid_windows_dpapi_settings_json(boundary_overrides);

    // Act
    let defaults_result = admit_windows_dpapi_settings(&deps, params, json!({}));
    let boundary_result = admit_windows_dpapi_settings(&deps, params, boundary_json);

    // Assert
    assert_eq!(
        defaults_result,
        Ok(WindowsDpapiSettings::fail_closed_defaults())
    );
    assert_eq!(boundary_result, Ok(expected));
}
