//! Multi-sample seeded `proptest` valid and malformed settings generators for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use proptest::prelude::{BoxedStrategy, Strategy, any, prop_oneof};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, SettlementTierIdentifier};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, MAX_INTENT_CALL_PAYLOAD_BYTES,
    MIN_INTENT_CALL_PAYLOAD_BYTES,
};
use protocol_products::key_commitment::{
    PinnedTlsProfileViewOverrides, TlsKeyExchangeGroupIdentifier,
    TlsProfileDescriptorConstructorParamsOverrides, TlsProfileDescriptorFormDescriptor,
    TlsProfileDescriptorView, build_pinned_tls_profile_view, build_tls_profile_descriptor,
};
use serde_json::{Map, Value, json};
use submission_port::declaration::{
    MAX_QUOTA_ALLOWANCE_UNITS, MAX_QUOTA_PERIOD_DURATION_SECONDS, MAX_SPONSOR_UNITS,
    MAX_SUBMISSION_DEADLINE_MILLIS, MIN_QUOTA_PERIOD_DURATION_SECONDS, MIN_SPONSOR_UNITS,
    MIN_SUBMISSION_DEADLINE_MILLIS, QuotaAllowanceFormDescriptor,
    SponsorshipEnvelopeFormDescriptor, is_action_sponsorable_on_free_path,
};

use super::interface::{
    MAX_INTENTS_PER_IDENTITY_WINDOW, MAX_RELAYER_BACKOFF_MILLIS, MAX_RELAYER_BACKOFF_MULTIPLIER,
    MAX_RELAYER_RESPONSE_BODY_BYTES, MAX_RELAYER_RETRY_ATTEMPTS, MAX_RELAYER_SETTINGS_JSON_BYTES,
    MIN_INTENTS_PER_IDENTITY_WINDOW, MIN_RELAYER_BACKOFF_MILLIS, MIN_RELAYER_BACKOFF_MULTIPLIER,
    MIN_RELAYER_RESPONSE_BODY_BYTES, RelayerSubmissionSettings,
};
use super::mock::{
    DEFAULT_PINNED_COMMITMENT_HEX, DEFAULT_RELAYER_ENDPOINT_URL,
    RelayerEndpointUrlConstructorParamsOverrides,
    RelayerLiabilityCeilingsConstructorParamsOverrides,
    RelayerRetryBackoffPolicyConstructorParamsOverrides,
    RelayerSubmissionSettingsConstructorParamsOverrides, build_relayer_endpoint_url,
    build_relayer_liability_ceilings, build_relayer_retry_backoff_policy,
    build_relayer_submission_settings,
};

/// Named `proptest` strategy return alias for valid [`RelayerSubmissionSettings`] samples.
pub type RelayerSubmissionSettingsStrategy = BoxedStrategy<RelayerSubmissionSettings>;

/// Named `proptest` strategy return alias for raw JSON settings byte slices.
pub type RelayerSettingsJsonBytesStrategy = BoxedStrategy<Vec<u8>>;

/// Named `proptest` strategy return alias for parsed JSON settings values.
pub type RelayerSettingsJsonValueStrategy = BoxedStrategy<Value>;

fn bytes64_to_lower_hex(bytes: &[u8; BYTES64_IDENTIFIER_BYTES]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(128);
    for &byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0F);
        out.push(char::from(HEX[hi]));
        out.push(char::from(HEX[lo]));
    }
    out
}

fn arb_nonzero_commitment() -> BoxedStrategy<[u8; BYTES64_IDENTIFIER_BYTES]> {
    (1_u8..=u8::MAX, 0_u8..=u8::MAX)
        .prop_map(|(lead, fill)| {
            let mut bytes = [fill; BYTES64_IDENTIFIER_BYTES];
            bytes[0] = lead;
            bytes
        })
        .boxed()
}

fn arb_valid_namespace_set() -> BoxedStrategy<BTreeSet<Caip2ChainNamespace>> {
    prop_oneof![
        proptest::strategy::Just(BTreeSet::from([Caip2ChainNamespace::Eip155])),
        proptest::strategy::Just(BTreeSet::from([Caip2ChainNamespace::ChainPq])),
        proptest::strategy::Just(BTreeSet::from([
            Caip2ChainNamespace::Eip155,
            Caip2ChainNamespace::ChainPq,
        ])),
    ]
    .boxed()
}

/// Multi-sample seeded `proptest` strategy generating valid [`RelayerSubmissionSettings`] values across namespace subsets, TLS fallback floors, liability ceilings, and backoff policies.
pub fn arb_relayer_submission_settings() -> RelayerSubmissionSettingsStrategy {
    (
        arb_nonzero_commitment(),
        prop_oneof![
            proptest::strategy::Just(TlsKeyExchangeGroupIdentifier::X25519MlKem768),
            proptest::strategy::Just(TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024),
        ],
        arb_valid_namespace_set(),
        MIN_SPONSOR_UNITS..=10_000_000_u64,
        MIN_INTENTS_PER_IDENTITY_WINDOW..=500_u32,
        MIN_QUOTA_PERIOD_DURATION_SECONDS..=MAX_QUOTA_PERIOD_DURATION_SECONDS,
        MIN_SUBMISSION_DEADLINE_MILLIS..=MAX_SUBMISSION_DEADLINE_MILLIS,
        0_u8..=MAX_RELAYER_RETRY_ATTEMPTS,
        MIN_RELAYER_BACKOFF_MULTIPLIER..=MAX_RELAYER_BACKOFF_MULTIPLIER,
        MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES,
        MIN_RELAYER_RESPONSE_BODY_BYTES..=MAX_RELAYER_RESPONSE_BODY_BYTES,
    )
        .prop_map(
            |(
                commitment,
                fallback_floor_group,
                accepted_chain_namespaces,
                per_intent_units,
                max_intents,
                quota_window_duration_seconds,
                request_deadline_millis,
                max_retry_attempts,
                backoff_multiplier,
                max_call_payload_bytes,
                max_response_body_bytes,
            )| {
                let per_identity_units = per_intent_units
                    .saturating_mul(u64::from(max_intents))
                    .clamp(per_intent_units, MAX_QUOTA_ALLOWANCE_UNITS);
                let global_units = per_identity_units
                    .saturating_mul(2)
                    .clamp(per_identity_units, MAX_QUOTA_ALLOWANCE_UNITS);
                let max_backoff = request_deadline_millis
                    .clamp(MIN_RELAYER_BACKOFF_MILLIS, MAX_RELAYER_BACKOFF_MILLIS);
                let initial_backoff = MIN_RELAYER_BACKOFF_MILLIS.min(max_backoff);
                let tls_view = build_pinned_tls_profile_view(PinnedTlsProfileViewOverrides {
                    fallback_floor_group: Some(fallback_floor_group),
                    pinned_mldsa87_key_commitment: Some(commitment),
                    ..Default::default()
                });
                let tls_profile =
                    build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides {
                        form_descriptor: Some(
                            TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                        ),
                        view: Some(TlsProfileDescriptorView::PinnedMlDsa87Channel(tls_view)),
                    });
                let liability_ceilings = build_relayer_liability_ceilings(
                    RelayerLiabilityCeilingsConstructorParamsOverrides {
                        max_per_intent_sponsor_units: Some(per_intent_units),
                        max_per_identity_window_units: Some(per_identity_units),
                        max_global_window_units: Some(global_units),
                        quota_window_duration_seconds: Some(quota_window_duration_seconds),
                        max_intents_per_identity_per_window: Some(max_intents),
                    },
                );
                let retry_backoff = build_relayer_retry_backoff_policy(
                    RelayerRetryBackoffPolicyConstructorParamsOverrides {
                        request_deadline_millis: Some(request_deadline_millis),
                        max_retry_attempts: Some(max_retry_attempts),
                        initial_backoff_millis: Some(initial_backoff),
                        max_backoff_millis: Some(max_backoff),
                        backoff_multiplier: Some(backoff_multiplier),
                    },
                );
                build_relayer_submission_settings(
                    RelayerSubmissionSettingsConstructorParamsOverrides {
                        endpoint_url: Some(build_relayer_endpoint_url(
                            RelayerEndpointUrlConstructorParamsOverrides {
                                raw_url: Some(DEFAULT_RELAYER_ENDPOINT_URL.to_owned()),
                            },
                        )),
                        tls_profile: Some(tls_profile),
                        accepted_chain_namespaces: Some(accepted_chain_namespaces),
                        liability_ceilings: Some(liability_ceilings),
                        retry_backoff: Some(retry_backoff),
                        max_call_payload_bytes: Some(max_call_payload_bytes),
                        max_response_body_bytes: Some(max_response_body_bytes),
                        ..Default::default()
                    },
                )
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` strategy generating valid JSON byte documents admitted by `admit_relayer_submission_settings_bytes`.
pub fn arb_relayer_submission_settings_json_bytes() -> RelayerSettingsJsonBytesStrategy {
    (
        arb_nonzero_commitment(),
        prop_oneof![
            proptest::strategy::Just("x25519_mlkem768"),
            proptest::strategy::Just("secp384r1_mlkem1024"),
        ],
        arb_valid_namespace_set(),
        0_u8..=MAX_RELAYER_RETRY_ATTEMPTS,
        MIN_RELAYER_BACKOFF_MULTIPLIER..=MAX_RELAYER_BACKOFF_MULTIPLIER,
        MIN_RELAYER_RESPONSE_BODY_BYTES..=MAX_RELAYER_RESPONSE_BODY_BYTES,
    )
        .prop_map(
            |(
                commitment,
                fallback_group,
                namespaces,
                max_retry_attempts,
                backoff_multiplier,
                max_response_body_bytes,
            )| {
                let mut map = Map::new();
                map.insert("schema_version".to_owned(), json!("v1"));
                map.insert(
                    "endpoint_url".to_owned(),
                    json!(DEFAULT_RELAYER_ENDPOINT_URL),
                );
                map.insert(
                    "pinned_mldsa87_key_commitment_hex".to_owned(),
                    json!(bytes64_to_lower_hex(&commitment)),
                );
                map.insert("tls_fallback_floor_group".to_owned(), json!(fallback_group));
                let ns_names: Vec<&str> = namespaces.iter().map(|n| n.name()).collect();
                map.insert("accepted_chain_namespaces".to_owned(), json!(ns_names));
                let sponsor_names: Vec<&str> = SponsorshipEnvelopeFormDescriptor::ALL
                    .into_iter()
                    .filter(|form| namespaces.contains(&form.caip2_namespace()))
                    .map(SponsorshipEnvelopeFormDescriptor::name)
                    .collect();
                map.insert(
                    "accepted_sponsorship_envelope_forms".to_owned(),
                    json!(sponsor_names),
                );
                let quota_names: Vec<&str> = if namespaces.contains(&Caip2ChainNamespace::ChainPq) {
                    QuotaAllowanceFormDescriptor::ALL
                        .into_iter()
                        .map(QuotaAllowanceFormDescriptor::name)
                        .collect()
                } else {
                    Vec::new()
                };
                map.insert(
                    "accepted_quota_allowance_forms".to_owned(),
                    json!(quota_names),
                );
                let action_names: Vec<&str> = IntentActionKind::ALL
                    .into_iter()
                    .filter(|&a| is_action_sponsorable_on_free_path(a))
                    .map(IntentActionKind::name)
                    .collect();
                map.insert("accepted_actions".to_owned(), json!(action_names));
                let tier_names: Vec<&str> = SettlementTierIdentifier::ALL
                    .into_iter()
                    .map(SettlementTierIdentifier::name)
                    .collect();
                map.insert("supported_confirmation_tiers".to_owned(), json!(tier_names));
                map.insert("max_retry_attempts".to_owned(), json!(max_retry_attempts));
                map.insert("backoff_multiplier".to_owned(), json!(backoff_multiplier));
                map.insert(
                    "max_response_body_bytes".to_owned(),
                    json!(max_response_body_bytes),
                );
                serde_json::to_vec(&Value::Object(map))
                    .expect("valid JSON object serializes cleanly")
            },
        )
        .boxed()
}

fn minimal_valid_json_map() -> Map<String, Value> {
    let mut map = Map::new();
    map.insert("schema_version".to_owned(), json!("v1"));
    map.insert(
        "endpoint_url".to_owned(),
        json!(DEFAULT_RELAYER_ENDPOINT_URL),
    );
    map.insert(
        "pinned_mldsa87_key_commitment_hex".to_owned(),
        json!(DEFAULT_PINNED_COMMITMENT_HEX),
    );
    map
}

/// Multi-sample shrinking `proptest` strategy generating malformed parsed JSON values refused by `admit_relayer_submission_settings`.
pub fn arb_malformed_relayer_settings_json_value() -> RelayerSettingsJsonValueStrategy {
    prop_oneof![
        proptest::strategy::Just(json!(null)),
        proptest::strategy::Just(json!([])),
        proptest::strategy::Just(json!("not-an-object")),
        proptest::strategy::Just(json!(42)),
        proptest::strategy::Just(json!({})),
        proptest::strategy::Just({
            let mut m = minimal_valid_json_map();
            m.insert("zero_rtt_early_data_enabled".to_owned(), json!(true));
            Value::Object(m)
        }),
        proptest::strategy::Just({
            let mut m = minimal_valid_json_map();
            m.insert("funding_mode".to_owned(), json!("self_funded"));
            Value::Object(m)
        }),
        proptest::strategy::Just({
            let mut m = minimal_valid_json_map();
            m.insert(
                "bundler_url".to_owned(),
                json!("https://bundler.example/v1"),
            );
            Value::Object(m)
        }),
        proptest::strategy::Just({
            let mut m = minimal_valid_json_map();
            m.insert(
                "endpoint_url".to_owned(),
                json!("http://relayer.chaintorrent.example/v1"),
            );
            Value::Object(m)
        }),
        proptest::strategy::Just({
            let mut m = minimal_valid_json_map();
            m.insert(
                "endpoint_url".to_owned(),
                json!("https://user:secret@relayer.chaintorrent.example/v1"),
            );
            Value::Object(m)
        }),
        proptest::strategy::Just({
            let mut m = minimal_valid_json_map();
            m.insert(
                "endpoint_url".to_owned(),
                json!("https://relayer.chaintorrent.example/v1?token=1"),
            );
            Value::Object(m)
        }),
        proptest::strategy::Just({
            let mut m = minimal_valid_json_map();
            m.insert(
                "pinned_mldsa87_key_commitment_hex".to_owned(),
                json!("0".repeat(128)),
            );
            Value::Object(m)
        }),
        proptest::strategy::Just({
            let mut m = minimal_valid_json_map();
            m.insert(
                "pinned_mldsa87_key_commitment_hex".to_owned(),
                json!("A".repeat(128)),
            );
            Value::Object(m)
        }),
        proptest::strategy::Just({
            let mut m = minimal_valid_json_map();
            m.insert("accepted_actions".to_owned(), json!(["grant", "lock"]));
            Value::Object(m)
        }),
        proptest::strategy::Just({
            let mut m = minimal_valid_json_map();
            m.insert(
                "max_per_intent_sponsor_units".to_owned(),
                json!(MAX_SPONSOR_UNITS),
            );
            m.insert(
                "max_per_identity_window_units".to_owned(),
                json!(MAX_QUOTA_ALLOWANCE_UNITS),
            );
            m.insert(
                "max_global_window_units".to_owned(),
                json!(MAX_QUOTA_ALLOWANCE_UNITS),
            );
            m.insert(
                "max_intents_per_identity_per_window".to_owned(),
                json!(MAX_INTENTS_PER_IDENTITY_WINDOW),
            );
            Value::Object(m)
        }),
        proptest::strategy::Just({
            let mut m = minimal_valid_json_map();
            m.insert("initial_backoff_millis".to_owned(), json!(5_000));
            m.insert("max_backoff_millis".to_owned(), json!(1_000));
            Value::Object(m)
        }),
        proptest::strategy::Just({
            let mut m = minimal_valid_json_map();
            m.insert("request_deadline_millis".to_owned(), json!(500));
            m.insert("max_backoff_millis".to_owned(), json!(1_000));
            Value::Object(m)
        }),
        proptest::strategy::Just({
            let mut m = minimal_valid_json_map();
            m.insert(
                "accepted_chain_namespaces".to_owned(),
                json!(["eip155", "eip155"]),
            );
            Value::Object(m)
        }),
    ]
    .boxed()
}

/// Multi-sample shrinking `proptest` strategy generating malformed raw JSON byte frames refused by `admit_relayer_submission_settings_bytes`.
pub fn arb_malformed_relayer_settings_json_bytes() -> RelayerSettingsJsonBytesStrategy {
    prop_oneof![
        proptest::strategy::Just(Vec::new()),
        proptest::strategy::Just(vec![
            b' ';
            MAX_RELAYER_SETTINGS_JSON_BYTES.saturating_add(1)
        ]),
        proptest::strategy::Just(b"{not-valid-json".to_vec()),
        any::<Vec<u8>>().prop_filter("invalid json bytes", |bytes| {
            bytes.is_empty()
                || bytes.len() > MAX_RELAYER_SETTINGS_JSON_BYTES
                || serde_json::from_slice::<Value>(bytes).is_err()
        }),
        arb_malformed_relayer_settings_json_value().prop_map(|value| {
            serde_json::to_vec(&value).expect("malformed JSON value serializes cleanly")
        }),
    ]
    .boxed()
}
