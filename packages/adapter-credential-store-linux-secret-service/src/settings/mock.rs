//! Reusable `test-support` builders and deterministic shrinking `proptest` valid and malformed settings-document generators for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use credential_store_port::declaration::{
    MAX_HOLDER_SCOPE_PRINCIPALS, MAX_KEYSTORE_NAMESPACE_LABEL_BYTES, MIN_HOLDER_SCOPE_PRINCIPALS,
    WrappingKeyWidthClass,
};
use proptest::prelude::{BoxedStrategy, Strategy, any, prop_oneof};
use serde_json::{Map, Value, json};

use super::interface::{
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_COLLECTION_LABEL, DEFAULT_KEYSTORE_NAMESPACE,
    DEFAULT_MAX_AUTHORIZED_PRINCIPALS, DEFAULT_MAX_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF_MILLIS,
    LinuxSecretServiceBackendMode, LinuxSecretServiceSettings,
    LinuxSecretServiceSettingsConstructorParams, LinuxSecretServiceSettingsSchemaVersion,
    MAX_CALL_DEADLINE_MILLIS, MAX_COLLECTION_LABEL_BYTES, MAX_MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BACKOFF_MILLIS, MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_JSON_NODES, MIN_CALL_DEADLINE_MILLIS, MIN_MAX_RETRY_ATTEMPTS,
    MIN_RETRY_BACKOFF_MILLIS, SETTINGS_SCHEMA_VERSION_V1,
};

/// Optional field overrides for [`build_linux_secret_service_settings_constructor_params`] and [`build_linux_secret_service_settings`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxSecretServiceSettingsConstructorParamsOverrides {
    /// Optional replacement schema version.
    pub schema_version: Option<LinuxSecretServiceSettingsSchemaVersion>,
    /// Optional replacement keystore namespace label.
    pub keystore_namespace: Option<String>,
    /// Optional replacement D-Bus collection label.
    pub collection_label: Option<String>,
    /// Optional replacement Linux Secret Service backend mode.
    pub backend_mode: Option<LinuxSecretServiceBackendMode>,
    /// Optional replacement holder-scope principal allowlist ceiling.
    pub max_authorized_principals: Option<usize>,
    /// Optional replacement per-call deadline in milliseconds.
    pub call_deadline_millis: Option<u64>,
    /// Optional replacement maximum retry attempts.
    pub max_retry_attempts: Option<u8>,
    /// Optional replacement per-retry backoff delay in milliseconds.
    pub retry_backoff_millis: Option<u64>,
    /// Optional replacement accepted wrapping-key widths.
    pub accepted_wrapping_key_widths: Option<BTreeSet<WrappingKeyWidthClass>>,
}

/// Builds valid [`LinuxSecretServiceSettingsConstructorParams`] using fail-closed defaults.
#[must_use]
pub fn build_linux_secret_service_settings_constructor_params(
    overrides: LinuxSecretServiceSettingsConstructorParamsOverrides,
) -> LinuxSecretServiceSettingsConstructorParams {
    LinuxSecretServiceSettingsConstructorParams {
        schema_version: overrides
            .schema_version
            .unwrap_or(LinuxSecretServiceSettingsSchemaVersion::V1),
        keystore_namespace: overrides
            .keystore_namespace
            .unwrap_or_else(|| DEFAULT_KEYSTORE_NAMESPACE.to_owned()),
        collection_label: overrides
            .collection_label
            .unwrap_or_else(|| DEFAULT_COLLECTION_LABEL.to_owned()),
        backend_mode: overrides
            .backend_mode
            .unwrap_or(LinuxSecretServiceBackendMode::DbusSecretService),
        max_authorized_principals: overrides
            .max_authorized_principals
            .unwrap_or(DEFAULT_MAX_AUTHORIZED_PRINCIPALS),
        call_deadline_millis: overrides
            .call_deadline_millis
            .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS),
        max_retry_attempts: overrides
            .max_retry_attempts
            .unwrap_or(DEFAULT_MAX_RETRY_ATTEMPTS),
        retry_backoff_millis: overrides
            .retry_backoff_millis
            .unwrap_or(DEFAULT_RETRY_BACKOFF_MILLIS),
        accepted_wrapping_key_widths: overrides
            .accepted_wrapping_key_widths
            .unwrap_or_else(|| WrappingKeyWidthClass::ALL.into_iter().collect()),
    }
}

/// Builds a validated [`LinuxSecretServiceSettings`] via [`LinuxSecretServiceSettings::try_new`].
#[must_use]
pub fn build_linux_secret_service_settings(
    overrides: LinuxSecretServiceSettingsConstructorParamsOverrides,
) -> LinuxSecretServiceSettings {
    LinuxSecretServiceSettings::try_new(build_linux_secret_service_settings_constructor_params(
        overrides,
    ))
    .expect(
        "built LinuxSecretServiceSettingsConstructorParams satisfy LinuxSecretServiceSettings invariants",
    )
}

fn visible_ascii_label_strategy(
    max_len: usize,
    forbid_path_separators: bool,
) -> BoxedStrategy<String> {
    let char_strategy = (0x21_u8..=0x7E_u8)
        .prop_filter("collection label forbids path separators", move |byte| {
            !forbid_path_separators || (*byte != b'/' && *byte != b'\\')
        })
        .prop_map(char::from);
    proptest::collection::vec(char_strategy, 1..=max_len)
        .prop_map(|chars| chars.into_iter().collect::<String>())
        .boxed()
}

/// Deterministic shrinking `proptest` strategy producing valid Linux Secret Service settings JSON objects.
pub fn valid_settings_json_strategy() -> BoxedStrategy<Value> {
    let schema_version = prop_oneof![
        proptest::strategy::Just(json!(SETTINGS_SCHEMA_VERSION_V1)),
        proptest::strategy::Just(json!(LinuxSecretServiceSettingsSchemaVersion::V1.name())),
    ];
    let namespace = proptest::option::of(visible_ascii_label_strategy(
        MAX_KEYSTORE_NAMESPACE_LABEL_BYTES,
        false,
    ));
    let collection_label = proptest::option::of(visible_ascii_label_strategy(
        MAX_COLLECTION_LABEL_BYTES,
        true,
    ));
    let backend_mode = prop_oneof![
        proptest::strategy::Just(None),
        proptest::strategy::Just(Some(json!(
            LinuxSecretServiceBackendMode::DbusSecretService.name()
        ))),
        proptest::strategy::Just(Some(json!(
            LinuxSecretServiceBackendMode::DbusSecretService.wire_code()
        ))),
        proptest::strategy::Just(Some(json!(
            LinuxSecretServiceBackendMode::KernelKeyringFallback.name()
        ))),
        proptest::strategy::Just(Some(json!(
            LinuxSecretServiceBackendMode::KernelKeyringFallback.wire_code()
        ))),
    ];
    let max_principals =
        proptest::option::of(MIN_HOLDER_SCOPE_PRINCIPALS..=MAX_HOLDER_SCOPE_PRINCIPALS);
    let timing = (
        MIN_MAX_RETRY_ATTEMPTS..=MAX_MAX_RETRY_ATTEMPTS,
        MIN_RETRY_BACKOFF_MILLIS..=MAX_RETRY_BACKOFF_MILLIS,
    )
        .prop_flat_map(|(attempts, backoff)| {
            let total = u64::from(attempts) * backoff;
            let min_deadline = MIN_CALL_DEADLINE_MILLIS.max(total);
            (
                proptest::strategy::Just(attempts),
                proptest::strategy::Just(backoff),
                min_deadline..=MAX_CALL_DEADLINE_MILLIS,
                any::<bool>(),
            )
        });
    let widths = prop_oneof![
        proptest::strategy::Just(None),
        proptest::strategy::Just(Some(json!([WrappingKeyWidthClass::Bits256.name()]))),
        proptest::strategy::Just(Some(json!([WrappingKeyWidthClass::Bits512.name()]))),
        proptest::strategy::Just(Some(json!([
            WrappingKeyWidthClass::Bits256.name(),
            WrappingKeyWidthClass::Bits512.name(),
        ]))),
        proptest::strategy::Just(Some(json!([
            WrappingKeyWidthClass::Bits512.name(),
            WrappingKeyWidthClass::Bits256.name(),
        ]))),
    ];

    (
        schema_version,
        namespace,
        collection_label,
        backend_mode,
        max_principals,
        timing,
        widths,
    )
        .prop_map(
            |(
                schema_value,
                namespace_opt,
                collection_opt,
                backend_opt,
                principals_opt,
                (attempts, backoff, deadline, include_timing),
                widths_opt,
            )| {
                let mut map = Map::new();
                map.insert("schema_version".to_owned(), schema_value);
                if let Some(ns) = namespace_opt {
                    map.insert("keystore_namespace".to_owned(), Value::String(ns));
                }
                if let Some(label) = collection_opt {
                    map.insert("collection_label".to_owned(), Value::String(label));
                }
                if let Some(mode) = backend_opt {
                    map.insert("backend_mode".to_owned(), mode);
                }
                if let Some(principals) = principals_opt {
                    map.insert("max_authorized_principals".to_owned(), json!(principals));
                }
                if include_timing {
                    map.insert("call_deadline_millis".to_owned(), json!(deadline));
                    map.insert("max_retry_attempts".to_owned(), json!(attempts));
                    map.insert("retry_backoff_millis".to_owned(), json!(backoff));
                }
                if let Some(widths_value) = widths_opt {
                    map.insert("accepted_wrapping_key_widths".to_owned(), widths_value);
                }
                Value::Object(map)
            },
        )
        .boxed()
}

fn deeply_nested_json(depth: usize) -> Value {
    let mut current = json!(1);
    for _ in 0..depth {
        let mut map = Map::new();
        map.insert("a".to_owned(), current);
        current = Value::Object(map);
    }
    current
}

fn high_node_count_json(entries: usize) -> Value {
    let mut map = Map::new();
    for idx in 0..entries {
        map.insert(format!("k{idx}"), json!(idx));
    }
    Value::Object(map)
}

/// Deterministic shrinking `proptest` strategy producing malformed Linux Secret Service settings `serde_json::Value` documents.
pub fn malformed_settings_value_strategy() -> BoxedStrategy<Value> {
    prop_oneof![
        proptest::strategy::Just(Value::Null),
        proptest::strategy::Just(json!(true)),
        proptest::strategy::Just(json!(42)),
        proptest::strategy::Just(json!("not_an_object")),
        proptest::strategy::Just(json!([1, 2, 3])),
        proptest::strategy::Just(deeply_nested_json(MAX_SETTINGS_JSON_DEPTH + 2)),
        proptest::strategy::Just(high_node_count_json(MAX_SETTINGS_JSON_NODES + 2)),
        proptest::strategy::Just(json!({
            "schema_version": 1,
            "keystore_namespace": "a".repeat(MAX_SETTINGS_JSON_BYTES + 1),
        })),
        proptest::strategy::Just(json!({})),
        proptest::strategy::Just(json!({"schema_version": 1, "unknown_key": true})),
        proptest::strategy::Just(json!({"schema_version": 2})),
        proptest::strategy::Just(json!({"schema_version": "v99"})),
        proptest::strategy::Just(json!({"schema_version": -1})),
        proptest::strategy::Just(json!({"schema_version": 1, "backend_mode": "unknown_backend"})),
        proptest::strategy::Just(json!({"schema_version": 1, "backend_mode": 99})),
        proptest::strategy::Just(json!({"schema_version": 1, "keystore_namespace": ""})),
        proptest::strategy::Just(json!({"schema_version": 1, "keystore_namespace": "bad space"})),
        proptest::strategy::Just(json!({"schema_version": 1, "collection_label": ""})),
        proptest::strategy::Just(json!({"schema_version": 1, "collection_label": "bad/path"})),
        proptest::strategy::Just(json!({"schema_version": 1, "collection_label": "bad\\path"})),
        proptest::strategy::Just(json!({"schema_version": 1, "max_authorized_principals": 0})),
        proptest::strategy::Just(json!({"schema_version": 1, "max_authorized_principals": 65})),
        proptest::strategy::Just(json!({"schema_version": 1, "call_deadline_millis": 99})),
        proptest::strategy::Just(json!({"schema_version": 1, "max_retry_attempts": 6})),
        proptest::strategy::Just(json!({"schema_version": 1, "retry_backoff_millis": 24})),
        proptest::strategy::Just(json!({
            "schema_version": 1,
            "call_deadline_millis": 200,
            "max_retry_attempts": 3,
            "retry_backoff_millis": 100,
        })),
        proptest::strategy::Just(json!({"schema_version": 1, "accepted_wrapping_key_widths": []})),
        proptest::strategy::Just(json!({
            "schema_version": 1,
            "accepted_wrapping_key_widths": ["wrapping_key_128_bit"],
        })),
        proptest::strategy::Just(json!({
            "schema_version": 1,
            "accepted_wrapping_key_widths": [
                WrappingKeyWidthClass::Bits256.name(),
                WrappingKeyWidthClass::Bits256.name(),
            ],
        })),
    ]
    .boxed()
}

/// Deterministic shrinking `proptest` strategy producing malformed raw JSON byte payloads for Linux Secret Service settings admission.
pub fn malformed_settings_bytes_strategy() -> BoxedStrategy<Vec<u8>> {
    prop_oneof![
        proptest::strategy::Just(vec![b' '; MAX_SETTINGS_JSON_BYTES + 1]),
        proptest::strategy::Just(b"{invalid json".to_vec()),
        proptest::strategy::Just(vec![0xFF_u8, 0xFE_u8, 0xFD_u8]),
        malformed_settings_value_strategy()
            .prop_map(|value| serde_json::to_vec(&value).unwrap_or_default()),
    ]
    .boxed()
}
