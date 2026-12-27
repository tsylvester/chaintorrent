//! Seeded valid-settings and shrinking malformed-settings `proptest` generators for [`super`].

use proptest::prelude::{Just, Strategy, any, prop_oneof};
use protocol_products::intent_and_voucher_forms::IntentActionKind;
use protocol_products::key_commitment::TlsKeyExchangeGroupIdentifier;
use serde_json::{Map, Value, json};
use submission_port::declaration::{
    MAX_QUOTA_ALLOWANCE_UNITS, MAX_QUOTA_PERIOD_DURATION_SECONDS, MAX_SPONSOR_UNITS,
    MAX_SUBMISSION_DEADLINE_MILLIS, MIN_QUOTA_PERIOD_DURATION_SECONDS, MIN_SPONSOR_UNITS,
    MIN_SUBMISSION_DEADLINE_MILLIS, QuotaAllowanceFormDescriptor,
};

use super::admit_paymaster_settings_from_bytes;
use super::interface::{
    MAX_BACKOFF_MILLIS, MAX_INITIAL_BACKOFF_MILLIS, MAX_RETRY_ATTEMPTS,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW,
    MAX_WIRE_RESPONSE_BYTES, MIN_INITIAL_BACKOFF_MILLIS, MIN_WIRE_RESPONSE_BYTES,
    PaymasterSettingsBytesStrategy, PaymasterSubmissionSettingsStrategy,
};
use super::mock::{PaymasterSubmissionSettingsOverrides, build_paymaster_submission_settings};

fn hex_commitment_from_byte(seed_byte: u8) -> String {
    let non_zero = if seed_byte == 0 { 1_u8 } else { seed_byte };
    let pair = format!("{non_zero:02x}");
    pair.repeat(64)
}

fn valid_chain_ids_strategy() -> proptest::prelude::BoxedStrategy<Vec<String>> {
    prop_oneof![
        (1_u64..=100_000_u64).prop_map(|id| vec![format!("eip155:{id}")]),
        (1_u64..=1_000_000_u64).prop_map(|id| vec![format!("chainpq:{id}")]),
        (1_u64..=100_000_u64, 1_u64..=1_000_000_u64).prop_map(|(evm_id, pq_id)| vec![
            format!("eip155:{evm_id}"),
            format!("chainpq:{pq_id}")
        ]),
    ]
    .boxed()
}

fn valid_endpoint_url_strategy() -> proptest::prelude::BoxedStrategy<String> {
    prop_oneof![
        Just("https://paymaster.example.invalid".to_owned()),
        (1_u16..=65_535_u16)
            .prop_map(|port| format!("https://paymaster.example.invalid:{port}/v1/rpc")),
        Just("https://[::1]:8443/paymaster".to_owned()),
    ]
    .boxed()
}

/// Seeded valid-settings JSON byte generator covering `Eip155`-only, `ChainPq`-only, and dual-chain configurations with both `WebPkiBrowserEndpoint` and `PinnedMlDsa87Channel` profiles.
pub fn arb_paymaster_submission_settings_json() -> PaymasterSettingsBytesStrategy {
    let fallback_group = prop_oneof![
        Just(TlsKeyExchangeGroupIdentifier::X25519MlKem768.name()),
        Just(TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024.name()),
    ];
    let pinned_hex = prop_oneof![
        Just(None),
        any::<u8>().prop_map(|b| Some(hex_commitment_from_byte(b))),
    ];
    let sponsorable_action = prop_oneof![
        Just(IntentActionKind::Grant.name()),
        Just(IntentActionKind::Deliver.name()),
        Just(IntentActionKind::RegisterAsset.name()),
        Just(IntentActionKind::BindHandshakeKey.name()),
    ];

    (
        valid_endpoint_url_strategy(),
        valid_chain_ids_strategy(),
        fallback_group,
        pinned_hex,
        sponsorable_action,
        MIN_WIRE_RESPONSE_BYTES..=MAX_WIRE_RESPONSE_BYTES,
        MIN_SPONSOR_UNITS..=1_000_000_u64,
        MIN_QUOTA_PERIOD_DURATION_SECONDS..=MAX_QUOTA_PERIOD_DURATION_SECONDS,
        1_u32..=MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW,
        (
            MIN_SUBMISSION_DEADLINE_MILLIS..=MAX_SUBMISSION_DEADLINE_MILLIS,
            0_u8..=MAX_RETRY_ATTEMPTS,
            MIN_INITIAL_BACKOFF_MILLIS..=MAX_INITIAL_BACKOFF_MILLIS,
        ),
    )
        .prop_map(
            |(
                endpoint_url,
                chain_ids,
                fallback_name,
                pinned_hex_opt,
                action_name,
                wire_resp,
                intent_units,
                window_secs,
                max_intents,
                (deadline_ms, retries, raw_init_backoff),
            )| {
                let mut obj = Map::new();
                obj.insert("schema_version".to_owned(), Value::String("v1".to_owned()));
                obj.insert("endpoint_url".to_owned(), Value::String(endpoint_url));
                let has_pq = chain_ids.iter().any(|c| c.starts_with("chainpq:"));
                obj.insert("admitted_chain_ids".to_owned(), json!(chain_ids));
                if has_pq {
                    obj.insert(
                        "accepted_quota_allowance_forms".to_owned(),
                        json!([QuotaAllowanceFormDescriptor::PeriodicAllowedActions.name()]),
                    );
                }
                obj.insert("accepted_actions".to_owned(), json!([action_name]));
                obj.insert(
                    "tls_fallback_floor_group".to_owned(),
                    Value::String(fallback_name.to_owned()),
                );
                if let Some(hex) = pinned_hex_opt {
                    obj.insert(
                        "pinned_mldsa87_key_commitment_hex".to_owned(),
                        Value::String(hex),
                    );
                }
                obj.insert("zero_rtt_early_data_enabled".to_owned(), Value::Bool(false));
                obj.insert("allow_nonzero_paid".to_owned(), Value::Bool(false));
                obj.insert(
                    "replay_keying_mode".to_owned(),
                    Value::String("intent_counter".to_owned()),
                );
                obj.insert("max_wire_response_bytes".to_owned(), json!(wire_resp));
                obj.insert(
                    "max_sponsor_units_per_intent".to_owned(),
                    json!(intent_units),
                );
                obj.insert(
                    "max_sponsor_units_per_identity_window".to_owned(),
                    json!(
                        intent_units
                            .saturating_mul(2)
                            .min(MAX_QUOTA_ALLOWANCE_UNITS)
                    ),
                );
                obj.insert(
                    "max_global_sponsor_units_per_window".to_owned(),
                    json!(
                        intent_units
                            .saturating_mul(4)
                            .min(MAX_QUOTA_ALLOWANCE_UNITS)
                    ),
                );
                obj.insert("liability_window_seconds".to_owned(), json!(window_secs));
                obj.insert(
                    "max_sponsored_intents_per_identity_window".to_owned(),
                    json!(max_intents),
                );
                let init_backoff = raw_init_backoff
                    .min(deadline_ms)
                    .max(MIN_INITIAL_BACKOFF_MILLIS);
                let max_backoff = init_backoff.min(MAX_BACKOFF_MILLIS).min(deadline_ms);
                obj.insert("call_deadline_millis".to_owned(), json!(deadline_ms));
                obj.insert("max_retry_attempts".to_owned(), json!(retries));
                obj.insert("initial_backoff_millis".to_owned(), json!(init_backoff));
                obj.insert("max_backoff_millis".to_owned(), json!(max_backoff));
                serde_json::to_vec(&Value::Object(obj)).unwrap_or_default()
            },
        )
        .boxed()
}

/// Seeded valid [`super::PaymasterSubmissionSettings`] generator covering `Eip155`-only, `ChainPq`-only, and dual-chain profiles.
pub fn arb_paymaster_submission_settings() -> PaymasterSubmissionSettingsStrategy {
    arb_paymaster_submission_settings_json()
        .prop_map(|bytes| {
            admit_paymaster_settings_from_bytes(&bytes).unwrap_or_else(|_| {
                build_paymaster_submission_settings(PaymasterSubmissionSettingsOverrides::default())
            })
        })
        .boxed()
}

/// Shrinking malformed-settings JSON byte generator exercising every pre-parse and policy refusal class (`XA-01`, `XA-11`, `RO-02`, `X33`, `LC-10`).
pub fn arb_malformed_paymaster_settings_bytes() -> PaymasterSettingsBytesStrategy {
    let base_valid = |extra_key: &str, extra_val: Value| -> Vec<u8> {
        let mut obj = Map::new();
        obj.insert("schema_version".to_owned(), Value::String("v1".to_owned()));
        obj.insert(
            "endpoint_url".to_owned(),
            Value::String("https://paymaster.example.invalid".to_owned()),
        );
        obj.insert("admitted_chain_ids".to_owned(), json!(["eip155:8453"]));
        obj.insert(extra_key.to_owned(), extra_val);
        serde_json::to_vec(&Value::Object(obj)).unwrap_or_default()
    };

    prop_oneof![
        // Empty and over-size documents
        Just(Vec::new()),
        (1_usize..=128_usize).prop_map(|extra| vec![
            b' ';
            MAX_SETTINGS_DOCUMENT_BYTES
                .saturating_add(extra)
        ]),
        // Invalid JSON syntax & non-object roots
        Just(b"{not_valid_json".to_vec()),
        Just(b"[]".to_vec()),
        Just(b"\"string_root\"".to_vec()),
        Just(b"42".to_vec()),
        // Unknown key & unsupported schema version
        Just(base_valid("undeclared_extra_key", Value::Bool(true))),
        Just(base_valid(
            "schema_version",
            Value::String("v99".to_owned())
        )),
        // Non-HTTPS and malformed URLs
        Just(base_valid(
            "endpoint_url",
            Value::String("http://paymaster.example.invalid".to_owned()),
        )),
        Just(base_valid(
            "endpoint_url",
            Value::String("https://user@paymaster.example.invalid".to_owned()),
        )),
        Just(base_valid(
            "endpoint_url",
            Value::String("https://paymaster.example.invalid/../escape".to_owned()),
        )),
        // 0-RTT enabled, Lock action, nonzero paid, non-IntentCounter replay mode
        Just(base_valid("zero_rtt_early_data_enabled", Value::Bool(true))),
        Just(base_valid("accepted_actions", json!(["lock"]))),
        Just(base_valid("allow_nonzero_paid", Value::Bool(true))),
        Just(base_valid(
            "replay_keying_mode",
            Value::String("voucher_identifier".to_owned()),
        )),
        // Bad pinned key commitment hex
        Just(base_valid(
            "pinned_mldsa87_key_commitment_hex",
            Value::String("zz".repeat(64)),
        )),
        Just(base_valid(
            "pinned_mldsa87_key_commitment_hex",
            Value::String("00".repeat(64)),
        )),
        // Out-of-bounds LC-10 liability ceilings
        Just(base_valid("max_sponsor_units_per_intent", json!(0_u64))),
        Just(base_valid(
            "max_sponsor_units_per_intent",
            json!(MAX_SPONSOR_UNITS.saturating_add(1)),
        )),
        Just(base_valid("liability_window_seconds", json!(0_u64))),
        Just(base_valid(
            "max_sponsored_intents_per_identity_window",
            json!(0_u32)
        )),
        // Out-of-bounds deadlines and backoffs
        Just(base_valid("call_deadline_millis", json!(50_u64))),
        Just(base_valid(
            "max_retry_attempts",
            json!(MAX_RETRY_ATTEMPTS.saturating_add(1)),
        )),
        Just(base_valid("initial_backoff_millis", json!(10_u64))),
        Just(base_valid(
            "max_backoff_millis",
            json!(MAX_BACKOFF_MILLIS.saturating_add(1)),
        )),
    ]
    .boxed()
}
