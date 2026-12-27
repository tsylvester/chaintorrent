//! Test-support builders, shrinking malformed-settings `proptest` strategies, and persisted regression fixtures for [`super`].

use credential_store_port::declaration::{
    MAX_HOLDER_SCOPE_PRINCIPALS, MAX_KEYSTORE_NAMESPACE_LABEL_BYTES,
};
use proptest::prelude::{BoxedStrategy, Just, Strategy, prop_oneof};
use serde_json::{Map, Number, Value};

use super::interface::{
    AdmitWindowsDpapiSettingsDeps, AdmitWindowsDpapiSettingsParams, DEFAULT_CALL_DEADLINE_MILLIS,
    DEFAULT_ENTROPY_LABEL, DEFAULT_ENTROPY_SCOPE, DEFAULT_KEYSTORE_NAMESPACE,
    DEFAULT_MAX_AUTHORIZED_PRINCIPALS, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_RETRY_BASE_BACKOFF_MILLIS, DEFAULT_RETRY_MAX_BACKOFF_MILLIS, DpapiEntropyScope,
    MAX_CALL_DEADLINE_MILLIS, MAX_DPAPI_ENTROPY_LABEL_BYTES, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BASE_BACKOFF_MILLIS, MAX_RETRY_MAX_BACKOFF_MILLIS, MAX_SETTINGS_JSON_BYTES,
    MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_JSON_NODES, MIN_CALL_DEADLINE_MILLIS,
    MIN_RETRY_BASE_BACKOFF_MILLIS, MIN_RETRY_MAX_BACKOFF_MILLIS,
    WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION, WindowsDpapiSettings, WindowsDpapiSettingsField,
};

/// Field-by-field overrides for [`build_windows_dpapi_settings`], [`build_valid_windows_dpapi_settings_json`], and [`build_valid_windows_dpapi_settings_bytes`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsDpapiSettingsOverrides {
    /// Optional override for `schema_version`.
    pub schema_version: Option<u32>,
    /// Optional override for `keystore_namespace`.
    pub keystore_namespace: Option<String>,
    /// Optional override for `entropy_scope`.
    pub entropy_scope: Option<DpapiEntropyScope>,
    /// Optional override for `entropy_label`.
    pub entropy_label: Option<String>,
    /// Optional override for `max_authorized_principals`.
    pub max_authorized_principals: Option<usize>,
    /// Optional override for `call_deadline_millis`.
    pub call_deadline_millis: Option<u64>,
    /// Optional override for `max_retry_attempts`.
    pub max_retry_attempts: Option<u8>,
    /// Optional override for `retry_base_backoff_millis`.
    pub retry_base_backoff_millis: Option<u64>,
    /// Optional override for `retry_max_backoff_millis`.
    pub retry_max_backoff_millis: Option<u64>,
}

/// Builds a valid [`WindowsDpapiSettings`] starting from fail-closed defaults with explicit field overrides.
#[must_use]
pub fn build_windows_dpapi_settings(
    overrides: WindowsDpapiSettingsOverrides,
) -> WindowsDpapiSettings {
    WindowsDpapiSettings {
        schema_version: overrides
            .schema_version
            .unwrap_or(WINDOWS_DPAPI_SETTINGS_SCHEMA_VERSION),
        keystore_namespace: overrides
            .keystore_namespace
            .unwrap_or_else(|| DEFAULT_KEYSTORE_NAMESPACE.to_owned()),
        entropy_scope: overrides.entropy_scope.unwrap_or(DEFAULT_ENTROPY_SCOPE),
        entropy_label: overrides
            .entropy_label
            .unwrap_or_else(|| DEFAULT_ENTROPY_LABEL.to_owned()),
        max_authorized_principals: overrides
            .max_authorized_principals
            .unwrap_or(DEFAULT_MAX_AUTHORIZED_PRINCIPALS),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS),
        max_retry_attempts: overrides
            .max_retry_attempts
            .unwrap_or(DEFAULT_MAX_RETRY_ATTEMPTS),
        retry_base_backoff_millis: overrides
            .retry_base_backoff_millis
            .unwrap_or(DEFAULT_RETRY_BASE_BACKOFF_MILLIS),
        retry_max_backoff_millis: overrides
            .retry_max_backoff_millis
            .unwrap_or(DEFAULT_RETRY_MAX_BACKOFF_MILLIS),
    }
}

/// Builds the fieldless [`AdmitWindowsDpapiSettingsDeps`] collaborator handle.
#[must_use]
pub const fn build_admit_windows_dpapi_settings_deps() -> AdmitWindowsDpapiSettingsDeps {
    AdmitWindowsDpapiSettingsDeps {}
}

/// Builds the fieldless [`AdmitWindowsDpapiSettingsParams`] admission parameter handle.
#[must_use]
pub const fn build_admit_windows_dpapi_settings_params() -> AdmitWindowsDpapiSettingsParams {
    AdmitWindowsDpapiSettingsParams {}
}

/// Builds a valid `serde_json::Value` settings document carrying all nine canonical fields.
#[must_use]
pub fn build_valid_windows_dpapi_settings_json(overrides: WindowsDpapiSettingsOverrides) -> Value {
    let settings = build_windows_dpapi_settings(overrides);
    let mut map = Map::new();
    map.insert(
        WindowsDpapiSettingsField::SchemaVersion.name().to_owned(),
        Value::Number(Number::from(settings.schema_version)),
    );
    map.insert(
        WindowsDpapiSettingsField::KeystoreNamespace
            .name()
            .to_owned(),
        Value::String(settings.keystore_namespace),
    );
    map.insert(
        WindowsDpapiSettingsField::EntropyScope.name().to_owned(),
        Value::String(settings.entropy_scope.name().to_owned()),
    );
    map.insert(
        WindowsDpapiSettingsField::EntropyLabel.name().to_owned(),
        Value::String(settings.entropy_label),
    );
    map.insert(
        WindowsDpapiSettingsField::MaxAuthorizedPrincipals
            .name()
            .to_owned(),
        Value::Number(Number::from(settings.max_authorized_principals)),
    );
    map.insert(
        WindowsDpapiSettingsField::CallDeadlineMillis
            .name()
            .to_owned(),
        Value::Number(Number::from(settings.call_deadline_millis)),
    );
    map.insert(
        WindowsDpapiSettingsField::MaxRetryAttempts
            .name()
            .to_owned(),
        Value::Number(Number::from(settings.max_retry_attempts)),
    );
    map.insert(
        WindowsDpapiSettingsField::RetryBaseBackoffMillis
            .name()
            .to_owned(),
        Value::Number(Number::from(settings.retry_base_backoff_millis)),
    );
    map.insert(
        WindowsDpapiSettingsField::RetryMaxBackoffMillis
            .name()
            .to_owned(),
        Value::Number(Number::from(settings.retry_max_backoff_millis)),
    );
    Value::Object(map)
}

/// Builds valid UTF-8 JSON bytes for [`super::admit_windows_dpapi_settings_bytes`].
#[must_use]
pub fn build_valid_windows_dpapi_settings_bytes(
    overrides: WindowsDpapiSettingsOverrides,
) -> Vec<u8> {
    let value = build_valid_windows_dpapi_settings_json(overrides);
    serde_json::to_vec(&value).unwrap_or_default()
}

fn build_deep_nested_value(depth: usize) -> Value {
    let mut current = Value::Null;
    for _ in 0..depth {
        current = Value::Array(vec![current]);
    }
    current
}

fn build_wide_array_value(element_count: usize) -> Value {
    let mut items = Vec::with_capacity(element_count);
    for _ in 0..element_count {
        items.push(Value::Null);
    }
    Value::Array(items)
}

fn build_single_field_object(key: &str, value: Value) -> Value {
    let mut map = Map::new();
    map.insert(key.to_owned(), value);
    Value::Object(map)
}

fn build_two_field_object(
    first_key: &str,
    first_val: Value,
    second_key: &str,
    second_val: Value,
) -> Value {
    let mut map = Map::new();
    map.insert(first_key.to_owned(), first_val);
    map.insert(second_key.to_owned(), second_val);
    Value::Object(map)
}

/// Seeded shrinking `proptest` generator producing malformed `serde_json::Value` documents covering every structural, unknown-field, type, label, enum, bound, and cross-field refusal class.
pub fn malformed_windows_dpapi_settings_value_strategy() -> BoxedStrategy<Value> {
    let deep = (MAX_SETTINGS_JSON_DEPTH.saturating_add(1)
        ..=MAX_SETTINGS_JSON_DEPTH.saturating_add(4))
        .prop_map(build_deep_nested_value);
    let wide = (MAX_SETTINGS_JSON_NODES..=MAX_SETTINGS_JSON_NODES.saturating_add(16))
        .prop_map(build_wide_array_value);
    let oversized_string = (MAX_SETTINGS_JSON_BYTES.saturating_add(1)
        ..=MAX_SETTINGS_JSON_BYTES.saturating_add(128))
        .prop_map(|len| {
            build_single_field_object(
                WindowsDpapiSettingsField::KeystoreNamespace.name(),
                Value::String("a".repeat(len)),
            )
        });
    let non_object = prop_oneof![
        Just(Value::Null),
        Just(Value::Bool(true)),
        Just(Value::Number(Number::from(7_u64))),
        Just(Value::String("not-an-object".to_owned())),
        Just(Value::Array(vec![Value::Number(Number::from(1_u64))])),
    ];
    let unknown_field = "[a-z_]{1,12}".prop_map(|suffix| {
        build_single_field_object(&format!("unknown_dpapi_{suffix}"), Value::Bool(false))
    });
    let wrong_type = prop_oneof![
        Just(build_single_field_object(
            "schema_version",
            Value::String("1".to_owned())
        )),
        Just(build_single_field_object(
            "keystore_namespace",
            Value::Bool(true)
        )),
        Just(build_single_field_object(
            "entropy_scope",
            Value::Number(Number::from(1_u64))
        )),
        Just(build_single_field_object("entropy_label", Value::Null)),
        Just(build_single_field_object(
            "max_authorized_principals",
            Value::String("1".to_owned())
        )),
        Just(build_single_field_object(
            "call_deadline_millis",
            Value::Bool(false)
        )),
        Just(build_single_field_object(
            "max_retry_attempts",
            Value::Number(Number::from(300_u64))
        )),
        Just(build_single_field_object(
            "retry_base_backoff_millis",
            Value::Array(Vec::new())
        )),
        Just(build_single_field_object(
            "retry_max_backoff_millis",
            Value::Object(Map::new())
        )),
    ];
    let bad_schema = (2_u32..=100_u32).prop_map(|version| {
        build_single_field_object("schema_version", Value::Number(Number::from(version)))
    });
    let bad_labels = prop_oneof![
        Just(build_single_field_object(
            "keystore_namespace",
            Value::String(String::new())
        )),
        Just(build_single_field_object(
            "entropy_label",
            Value::String(String::new())
        )),
        Just(build_single_field_object(
            "keystore_namespace",
            Value::String("x".repeat(MAX_KEYSTORE_NAMESPACE_LABEL_BYTES.saturating_add(1))),
        )),
        Just(build_single_field_object(
            "entropy_label",
            Value::String("y".repeat(MAX_DPAPI_ENTROPY_LABEL_BYTES.saturating_add(1))),
        )),
        Just(build_single_field_object(
            "keystore_namespace",
            Value::String("bad namespace".to_owned()),
        )),
        Just(build_single_field_object(
            "entropy_label",
            Value::String("bad\tlabel".to_owned()),
        )),
    ];
    let bad_scope = "[a-z_]{1,12}".prop_map(|suffix| {
        build_single_field_object(
            "entropy_scope",
            Value::String(format!("invalid_scope_{suffix}")),
        )
    });
    let out_of_bounds = prop_oneof![
        Just(build_single_field_object(
            "max_authorized_principals",
            Value::Number(Number::from(0_u64))
        )),
        Just(build_single_field_object(
            "max_authorized_principals",
            Value::Number(Number::from(MAX_HOLDER_SCOPE_PRINCIPALS.saturating_add(1))),
        )),
        Just(build_single_field_object(
            "call_deadline_millis",
            Value::Number(Number::from(MIN_CALL_DEADLINE_MILLIS.saturating_sub(1))),
        )),
        Just(build_single_field_object(
            "call_deadline_millis",
            Value::Number(Number::from(MAX_CALL_DEADLINE_MILLIS.saturating_add(1))),
        )),
        Just(build_single_field_object(
            "max_retry_attempts",
            Value::Number(Number::from(MAX_RETRY_ATTEMPTS.saturating_add(1))),
        )),
        Just(build_single_field_object(
            "retry_base_backoff_millis",
            Value::Number(Number::from(
                MIN_RETRY_BASE_BACKOFF_MILLIS.saturating_sub(1)
            )),
        )),
        Just(build_single_field_object(
            "retry_base_backoff_millis",
            Value::Number(Number::from(
                MAX_RETRY_BASE_BACKOFF_MILLIS.saturating_add(1)
            )),
        )),
        Just(build_single_field_object(
            "retry_max_backoff_millis",
            Value::Number(Number::from(MIN_RETRY_MAX_BACKOFF_MILLIS.saturating_sub(1))),
        )),
        Just(build_single_field_object(
            "retry_max_backoff_millis",
            Value::Number(Number::from(MAX_RETRY_MAX_BACKOFF_MILLIS.saturating_add(1))),
        )),
    ];
    let cross_field = prop_oneof![
        Just(build_two_field_object(
            "retry_base_backoff_millis",
            Value::Number(Number::from(600_u64)),
            "retry_max_backoff_millis",
            Value::Number(Number::from(500_u64)),
        )),
        Just(build_two_field_object(
            "retry_max_backoff_millis",
            Value::Number(Number::from(500_u64)),
            "call_deadline_millis",
            Value::Number(Number::from(250_u64)),
        )),
    ];

    prop_oneof![
        deep,
        wide,
        oversized_string,
        non_object,
        unknown_field,
        wrong_type,
        bad_schema,
        bad_labels,
        bad_scope,
        out_of_bounds,
        cross_field,
    ]
    .boxed()
}

/// Seeded shrinking `proptest` generator producing malformed raw byte documents covering every pre-parse, structural, duplicate-field, unknown-field, type, label, enum, bound, and cross-field refusal class.
pub fn malformed_windows_dpapi_settings_bytes_strategy() -> BoxedStrategy<Vec<u8>> {
    let oversized_bytes = (MAX_SETTINGS_JSON_BYTES.saturating_add(1)
        ..=MAX_SETTINGS_JSON_BYTES.saturating_add(256))
        .prop_map(|len| vec![b' '; len]);
    let invalid_utf8 = Just(vec![0xFF_u8, 0xFE_u8, 0xFD_u8]);
    let malformed_syntax = prop_oneof![
        Just(b"".to_vec()),
        Just(b"{".to_vec()),
        Just(b"{\"schema_version\": 1} trailing".to_vec()),
        Just(b"{\"schema_version\": 01}".to_vec()),
    ];
    let duplicate_field = prop_oneof![
        Just(b"{\"schema_version\":1,\"schema_version\":1}".to_vec()),
        Just(b"{\"call_deadline_millis\":500,\"call_deadline_millis\":600}".to_vec()),
    ];
    let serialized_malformed_values = malformed_windows_dpapi_settings_value_strategy()
        .prop_map(|value| serde_json::to_vec(&value).unwrap_or_default());

    prop_oneof![
        oversized_bytes,
        invalid_utf8,
        malformed_syntax,
        duplicate_field,
        serialized_malformed_values,
    ]
    .boxed()
}

/// Deterministic persisted minimized regression fixtures replayed by unit tests and fuzz startup.
#[must_use]
pub fn persisted_windows_dpapi_settings_regression_fixtures() -> Vec<Vec<u8>> {
    vec![
        vec![b' '; MAX_SETTINGS_JSON_BYTES.saturating_add(1)],
        vec![0xFF_u8, 0x80_u8],
        b"{\"schema_version\":1,\"schema_version\":1}".to_vec(),
        b"[[[[[]]]]]".to_vec(),
        b"{\"secret_key_leaked_token\":1}".to_vec(),
        b"{\"retry_base_backoff_millis\":800,\"retry_max_backoff_millis\":500}".to_vec(),
        b"{\"call_deadline_millis\":200,\"retry_max_backoff_millis\":500}".to_vec(),
    ]
}
