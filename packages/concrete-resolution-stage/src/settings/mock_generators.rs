//! Multi-sample valid and shrinking malformed `proptest` generators for [`super`].

use std::collections::BTreeSet;

use proptest::prelude::{Just, Strategy, any, prop_oneof};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use resolution_stage_port::declaration::{
    HealthProbeComponent, MAX_GRANT_REQUEST_BATCH_SIZE, MAX_GRANT_WAIT_BUDGET_MILLIS,
    MAX_HEALTH_PROBE_DEADLINE_MILLIS, MAX_HEDGE_DELAY_MILLIS, MAX_OUTAGE_PACKUMENT_VERSIONS,
    MAX_PREFETCH_CONCURRENCY, MIN_GRANT_REQUEST_BATCH_SIZE, MIN_GRANT_WAIT_BUDGET_MILLIS,
    MIN_HEALTH_PROBE_DEADLINE_MILLIS, MIN_HEDGE_DELAY_MILLIS, MIN_PREFETCH_CONCURRENCY,
    ResolutionOperatingMode,
};
use serde_json::{Map, Value, json};

use super::interface::{
    GrantBatchSettingsInput, MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_FIELDS,
    MAX_SETTINGS_STRING_BYTES, MIN_OUTAGE_PACKUMENT_VERSIONS, PrefetchSettingsInput,
    SETTINGS_SCHEMA_VERSION_V1, SettingsJsonBytesStrategy, SettingsJsonValueStrategy,
    ValidSettingsStrategy,
};
use super::mock::{SettingsConstructorParamsOverrides, build_settings};

fn arb_u64_with_bounds(min: u64, max: u64) -> impl Strategy<Value = u64> {
    prop_oneof![Just(min), Just(max), min..=max]
}

fn arb_u16_with_bounds(min: u16, max: u16) -> impl Strategy<Value = u16> {
    prop_oneof![Just(min), Just(max), min..=max]
}

fn arb_caip2_namespace() -> impl Strategy<Value = Caip2ChainNamespace> {
    prop_oneof![
        Just(Caip2ChainNamespace::Eip155),
        Just(Caip2ChainNamespace::ChainPq),
    ]
}

fn arb_hedged_components() -> impl Strategy<Value = BTreeSet<HealthProbeComponent>> {
    proptest::sample::subsequence(
        HealthProbeComponent::ALL.to_vec(),
        1_usize..=HealthProbeComponent::ALL.len(),
    )
    .prop_map(|items| items.into_iter().collect::<BTreeSet<_>>())
}

fn arb_cache_only_components() -> impl Strategy<Value = BTreeSet<HealthProbeComponent>> {
    prop_oneof![
        Just(BTreeSet::from([HealthProbeComponent::PlaintextCas])),
        Just(BTreeSet::from([HealthProbeComponent::IngestEndpoint])),
        Just(BTreeSet::from([
            HealthProbeComponent::PlaintextCas,
            HealthProbeComponent::IngestEndpoint,
        ])),
    ]
}

fn arb_hedged_consent() -> impl Strategy<Value = (bool, bool, bool)> {
    prop_oneof![
        Just((false, false, false)),
        Just((false, false, true)),
        Just((true, false, true)),
        Just((false, true, true)),
        Just((true, true, true)),
    ]
}

/// Generates valid [`super::Settings`] in `DefaultHedged` mode covering boundary extremes and interior ranges.
pub fn arb_valid_settings_default_hedged() -> ValidSettingsStrategy {
    (
        arb_hedged_consent(),
        arb_u64_with_bounds(MIN_HEDGE_DELAY_MILLIS, MAX_HEDGE_DELAY_MILLIS),
        arb_u64_with_bounds(MIN_GRANT_WAIT_BUDGET_MILLIS, MAX_GRANT_WAIT_BUDGET_MILLIS),
        arb_u64_with_bounds(
            MIN_HEALTH_PROBE_DEADLINE_MILLIS,
            MAX_HEALTH_PROBE_DEADLINE_MILLIS,
        ),
        arb_hedged_components(),
        arb_u16_with_bounds(MIN_GRANT_REQUEST_BATCH_SIZE, MAX_GRANT_REQUEST_BATCH_SIZE),
        arb_caip2_namespace(),
        arb_u16_with_bounds(MIN_PREFETCH_CONCURRENCY, MAX_PREFETCH_CONCURRENCY),
        any::<bool>(),
        any::<bool>(),
        arb_u16_with_bounds(MIN_OUTAGE_PACKUMENT_VERSIONS, MAX_OUTAGE_PACKUMENT_VERSIONS),
    )
        .prop_map(
            |(
                (grant_consent, prefetch_consent, disclosed),
                hedge_delay_millis,
                bounded_grant_wait_millis,
                health_probe_deadline_millis,
                required_health_probe_components,
                max_batch_size,
                caip2_namespace,
                max_concurrency,
                defer_on_metered_network,
                defer_on_battery_power,
                outage_packument_max_versions,
            )| {
                build_settings(SettingsConstructorParamsOverrides {
                    schema_version: Some(SETTINGS_SCHEMA_VERSION_V1),
                    operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
                    automatic_grant_requests_consented: Some(grant_consent),
                    ciphertext_prefetch_consented: Some(prefetch_consent),
                    first_run_doubling_disclosed: Some(disclosed),
                    hedge_delay_millis: Some(hedge_delay_millis),
                    bounded_grant_wait_millis: Some(bounded_grant_wait_millis),
                    health_probe_deadline_millis: Some(health_probe_deadline_millis),
                    required_health_probe_components: Some(required_health_probe_components),
                    grant_batch: Some(Some(GrantBatchSettingsInput {
                        max_batch_size,
                        caip2_namespace,
                    })),
                    prefetch: Some(Some(PrefetchSettingsInput {
                        max_concurrency,
                        defer_on_metered_network,
                        defer_on_battery_power,
                    })),
                    outage_packument_max_versions: Some(outage_packument_max_versions),
                })
            },
        )
        .boxed()
}

/// Generates valid [`super::Settings`] in `CacheOnly` mode covering boundary extremes and interior ranges.
pub fn arb_valid_settings_cache_only() -> ValidSettingsStrategy {
    (
        any::<bool>(),
        arb_u64_with_bounds(MIN_HEDGE_DELAY_MILLIS, MAX_HEDGE_DELAY_MILLIS),
        arb_u64_with_bounds(MIN_GRANT_WAIT_BUDGET_MILLIS, MAX_GRANT_WAIT_BUDGET_MILLIS),
        arb_u64_with_bounds(
            MIN_HEALTH_PROBE_DEADLINE_MILLIS,
            MAX_HEALTH_PROBE_DEADLINE_MILLIS,
        ),
        arb_cache_only_components(),
        arb_u16_with_bounds(MIN_OUTAGE_PACKUMENT_VERSIONS, MAX_OUTAGE_PACKUMENT_VERSIONS),
    )
        .prop_map(
            |(
                first_run_doubling_disclosed,
                hedge_delay_millis,
                bounded_grant_wait_millis,
                health_probe_deadline_millis,
                required_health_probe_components,
                outage_packument_max_versions,
            )| {
                build_settings(SettingsConstructorParamsOverrides {
                    schema_version: Some(SETTINGS_SCHEMA_VERSION_V1),
                    operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                    automatic_grant_requests_consented: Some(false),
                    ciphertext_prefetch_consented: Some(false),
                    first_run_doubling_disclosed: Some(first_run_doubling_disclosed),
                    hedge_delay_millis: Some(hedge_delay_millis),
                    bounded_grant_wait_millis: Some(bounded_grant_wait_millis),
                    health_probe_deadline_millis: Some(health_probe_deadline_millis),
                    required_health_probe_components: Some(required_health_probe_components),
                    grant_batch: Some(None),
                    prefetch: Some(None),
                    outage_packument_max_versions: Some(outage_packument_max_versions),
                })
            },
        )
        .boxed()
}

/// Generates valid [`super::Settings`] across both `DefaultHedged` and `CacheOnly` modes.
pub fn arb_valid_settings() -> ValidSettingsStrategy {
    prop_oneof![
        arb_valid_settings_default_hedged(),
        arb_valid_settings_cache_only(),
    ]
    .boxed()
}

fn settings_to_full_json(settings: &super::Settings) -> Value {
    let mut map = Map::new();
    let _ = map.insert(
        "schema_version".to_owned(),
        Value::from(settings.schema_version()),
    );
    let _ = map.insert(
        "operating_mode".to_owned(),
        Value::from(settings.operating_mode().name()),
    );
    let consent = settings.consent_state();
    let _ = map.insert(
        "automatic_grant_requests_consented".to_owned(),
        Value::from(consent.automatic_grant_requests_consented()),
    );
    let _ = map.insert(
        "ciphertext_prefetch_consented".to_owned(),
        Value::from(consent.ciphertext_prefetch_consented()),
    );
    let _ = map.insert(
        "first_run_doubling_disclosed".to_owned(),
        Value::from(consent.first_run_doubling_disclosed()),
    );
    let _ = map.insert(
        "hedge_delay_millis".to_owned(),
        Value::from(settings.hedge_delay_millis()),
    );
    let _ = map.insert(
        "bounded_grant_wait_millis".to_owned(),
        Value::from(settings.bounded_grant_wait_millis()),
    );
    let _ = map.insert(
        "health_probe_deadline_millis".to_owned(),
        Value::from(settings.health_probe_deadline_millis()),
    );
    let components: Vec<Value> = settings
        .health_probe_policy()
        .required_components()
        .iter()
        .map(|component| Value::from(component.name()))
        .collect();
    let _ = map.insert(
        "required_health_probe_components".to_owned(),
        Value::Array(components),
    );
    if let Some(grant_batch) = settings.grant_batch_policy() {
        let _ = map.insert(
            "grant_request_batch_size".to_owned(),
            Value::from(grant_batch.max_batch_size()),
        );
        let _ = map.insert(
            "caip2_namespace".to_owned(),
            Value::from(grant_batch.caip2_namespace().name()),
        );
    }
    if let Some(prefetch) = settings.prefetch_policy() {
        let _ = map.insert(
            "prefetch_concurrency".to_owned(),
            Value::from(prefetch.max_concurrency()),
        );
        let _ = map.insert(
            "defer_prefetch_on_metered_network".to_owned(),
            Value::from(prefetch.defer_on_metered_network()),
        );
        let _ = map.insert(
            "defer_prefetch_on_battery_power".to_owned(),
            Value::from(prefetch.defer_on_battery_power()),
        );
    }
    let _ = map.insert(
        "outage_packument_max_versions".to_owned(),
        Value::from(settings.outage_packument_max_versions()),
    );
    Value::Object(map)
}

/// Generates valid JSON [`Value`] settings documents covering omitted defaults, full overrides, and both modes.
pub fn arb_valid_settings_json_value() -> SettingsJsonValueStrategy {
    prop_oneof![
        Just(json!({})),
        Just(json!({ "operating_mode": "cache_only" })),
        Just(json!({ "operating_mode": "default_hedged" })),
        arb_valid_settings().prop_map(|settings| settings_to_full_json(&settings)),
    ]
    .boxed()
}

/// Generates valid UTF-8 JSON byte payloads for [`super::Settings::admit_json_bytes`].
pub fn arb_valid_settings_json_bytes() -> SettingsJsonBytesStrategy {
    arb_valid_settings_json_value()
        .prop_map(|value| serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec()))
        .boxed()
}

fn oversized_field_count_json() -> Value {
    let mut map = Map::new();
    let extra_fields = MAX_SETTINGS_JSON_FIELDS.saturating_add(1_usize);
    for index in 0_usize..extra_fields {
        let _ = map.insert(format!("field_{index}"), Value::from(1_u64));
    }
    Value::Object(map)
}

fn oversized_string_value() -> String {
    "a".repeat(MAX_SETTINGS_STRING_BYTES.saturating_add(1_usize))
}

/// Generates shrinking malformed JSON [`Value`] settings documents exercising every pre-decode and policy refusal.
pub fn arb_malformed_settings_json_value() -> SettingsJsonValueStrategy {
    let too_deep = json!({ "a": { "b": { "c": { "d": 1_u64 } } } });
    let oversized_fields = oversized_field_count_json();
    let long_string = oversized_string_value();

    prop_oneof![
        Just(too_deep),
        Just(Value::Null),
        Just(Value::Bool(true)),
        Just(json!(42_u64)),
        Just(json!("default_hedged")),
        Just(json!([])),
        Just(oversized_fields),
        Just(json!({ "unrecognized_key": 1_u64 })),
        prop_oneof![Just(0_u16), 2_u16..=u16::MAX]
            .prop_map(|version| json!({ "schema_version": version })),
        Just(json!({ "schema_version": "1" })),
        Just(json!({ "hedge_delay_millis": -1_i64 })),
        Just(json!({ "grant_request_batch_size": 70_000_u64 })),
        Just(json!({ "operating_mode": long_string.clone() })),
        Just(json!({ "caip2_namespace": long_string.clone() })),
        Just(json!({ "required_health_probe_components": [long_string] })),
        Just(json!({ "operating_mode": "unknown_mode" })),
        Just(json!({ "caip2_namespace": "solana" })),
        Just(json!({ "required_health_probe_components": ["unknown_component"] })),
        Just(json!({ "required_health_probe_components": [123_u64] })),
        Just(json!({ "required_health_probe_components": "plaintext_cas" })),
        Just(json!({
            "required_health_probe_components": ["plaintext_cas", "plaintext_cas"]
        })),
        Just(json!({
            "operating_mode": "cache_only",
            "grant_request_batch_size": 10_u16
        })),
        Just(json!({
            "operating_mode": "cache_only",
            "caip2_namespace": "eip155"
        })),
        Just(json!({
            "operating_mode": "cache_only",
            "prefetch_concurrency": 2_u16
        })),
        Just(json!({
            "operating_mode": "cache_only",
            "defer_prefetch_on_metered_network": true
        })),
        Just(json!({
            "operating_mode": "cache_only",
            "defer_prefetch_on_battery_power": false
        })),
        Just(json!({
            "operating_mode": "cache_only",
            "automatic_grant_requests_consented": true
        })),
        Just(json!({
            "operating_mode": "cache_only",
            "required_health_probe_components": ["ledger_quorum"]
        })),
        Just(json!({
            "operating_mode": "default_hedged",
            "automatic_grant_requests_consented": true,
            "first_run_doubling_disclosed": false
        })),
        Just(json!({ "hedge_delay_millis": 0_u64 })),
        Just(json!({
            "hedge_delay_millis": MAX_HEDGE_DELAY_MILLIS.saturating_add(1_u64)
        })),
        Just(json!({ "bounded_grant_wait_millis": 0_u64 })),
        Just(json!({
            "bounded_grant_wait_millis": MAX_GRANT_WAIT_BUDGET_MILLIS.saturating_add(1_u64)
        })),
        Just(json!({ "health_probe_deadline_millis": 0_u64 })),
        Just(json!({
            "health_probe_deadline_millis": MAX_HEALTH_PROBE_DEADLINE_MILLIS.saturating_add(1_u64)
        })),
        Just(json!({ "required_health_probe_components": [] })),
        Just(json!({ "grant_request_batch_size": 0_u16 })),
        Just(json!({
            "grant_request_batch_size": MAX_GRANT_REQUEST_BATCH_SIZE.saturating_add(1_u16)
        })),
        Just(json!({ "prefetch_concurrency": 0_u16 })),
        Just(json!({
            "prefetch_concurrency": MAX_PREFETCH_CONCURRENCY.saturating_add(1_u16)
        })),
        Just(json!({ "outage_packument_max_versions": 0_u16 })),
        Just(json!({
            "outage_packument_max_versions": MAX_OUTAGE_PACKUMENT_VERSIONS.saturating_add(1_u16)
        })),
    ]
    .boxed()
}

/// Generates shrinking malformed JSON byte payloads covering empty, oversized, syntax-invalid, and invalid-document inputs.
pub fn arb_malformed_settings_json_bytes() -> SettingsJsonBytesStrategy {
    let oversized_bytes = vec![b' '; MAX_SETTINGS_JSON_BYTES.saturating_add(1_usize)];
    prop_oneof![
        Just(Vec::new()),
        Just(oversized_bytes),
        Just(b"{invalid_json".to_vec()),
        Just(vec![0xFF_u8, 0xFE_u8, 0xFD_u8]),
        arb_malformed_settings_json_value().prop_map(|value| {
            serde_json::to_vec(&value).unwrap_or_else(|_| b"{invalid_json".to_vec())
        }),
    ]
    .boxed()
}
