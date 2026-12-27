//! Seeded valid and shrinking malformed `proptest` JSON generators for [`super`].

use std::iter::repeat_n;

use identity_stage_port::declaration::{
    IdentitySubmissionMode, MAX_REVOCATION_VIEW_AGE_SECONDS, MIN_CUSTODY_ADAPTER_VERSION,
};
use proptest::prelude::{Just, Strategy, any};
use proptest::prop_oneof;
use protocol_products::deployment_identity::SettlementTierIdentifier;

use super::interface::{
    Argon2idOverrideField, Argon2idPresetIdentifier, CustodyUpgradeVersionPolicy,
    IdentityStageSettingsField, IdentityStageSettingsSchemaVersion, MAX_ARGON2ID_LANES,
    MAX_ARGON2ID_MEMORY_KIB, MAX_ARGON2ID_MEMORY_TIME_PRODUCT_KIB, MAX_ARGON2ID_TIME_COST,
    MAX_CHECKPOINT_LEASE_TTL_SECONDS, MAX_CUSTODY_ADAPTER_VERSION,
    MAX_OVERFLOW_ENVELOPE_CHUNK_SIZE, MAX_OVERFLOW_ENVELOPE_CHUNKS, MAX_QUORUM_ENDPOINT_COUNT,
    MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH, MAX_TAU_SOFT_FRESHNESS_SECONDS,
    MIN_ARGON2ID_LANES, MIN_ARGON2ID_MEMORY_KIB, MIN_ARGON2ID_TIME_COST,
    MIN_CHECKPOINT_LEASE_TTL_SECONDS, MIN_OVERFLOW_ENVELOPE_CHUNK_SIZE,
    MIN_OVERFLOW_ENVELOPE_CHUNKS, MIN_QUORUM_ENDPOINT_COUNT, MIN_REVOCATION_VIEW_AGE_SECONDS,
    MIN_TAU_SOFT_FRESHNESS_SECONDS, MalformedIdentityStageSettingsJsonStrategy,
    ValidIdentityStageSettingsJsonStrategy,
};

const OVERSIZED_JSON_MIN_LEN: usize = MAX_SETTINGS_JSON_BYTES.saturating_add(1);
const OVERSIZED_JSON_MAX_LEN: usize = MAX_SETTINGS_JSON_BYTES.saturating_add(256);

fn arb_argon2id_preset() -> impl Strategy<Value = Argon2idPresetIdentifier> {
    prop_oneof![
        Just(Argon2idPresetIdentifier::Standard64MiB),
        Just(Argon2idPresetIdentifier::LowRam19MiB),
        Just(Argon2idPresetIdentifier::HighAssurance256MiB),
    ]
}

fn arb_valid_argon2id_override() -> impl Strategy<Value = Option<(u32, u32, u32)>> {
    let time_cost_strat = prop_oneof![
        Just(MIN_ARGON2ID_TIME_COST),
        Just(MAX_ARGON2ID_TIME_COST),
        MIN_ARGON2ID_TIME_COST..=MAX_ARGON2ID_TIME_COST,
    ];
    let lanes_strat = prop_oneof![
        Just(MIN_ARGON2ID_LANES),
        Just(MAX_ARGON2ID_LANES),
        MIN_ARGON2ID_LANES..=MAX_ARGON2ID_LANES,
    ];
    let override_triple = (time_cost_strat, lanes_strat).prop_flat_map(|(t, p)| {
        let max_for_t = MAX_ARGON2ID_MEMORY_TIME_PRODUCT_KIB
            .checked_div(u64::from(t))
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(MAX_ARGON2ID_MEMORY_KIB)
            .min(MAX_ARGON2ID_MEMORY_KIB);
        let mem_strat = prop_oneof![
            Just(MIN_ARGON2ID_MEMORY_KIB),
            Just(max_for_t),
            MIN_ARGON2ID_MEMORY_KIB..=max_for_t,
        ];
        (mem_strat, Just(t), Just(p))
    });
    prop_oneof![Just(None), override_triple.prop_map(Some)]
}

fn arb_valid_quorum() -> impl Strategy<Value = (u16, u16)> {
    let endpoints = prop_oneof![
        Just(MIN_QUORUM_ENDPOINT_COUNT),
        Just(MAX_QUORUM_ENDPOINT_COUNT),
        MIN_QUORUM_ENDPOINT_COUNT..=MAX_QUORUM_ENDPOINT_COUNT,
    ];
    endpoints.prop_flat_map(|count| {
        let strict_majority = count.checked_div(2).unwrap_or(1).saturating_add(1);
        let threshold = prop_oneof![Just(strict_majority), Just(count), strict_majority..=count,];
        (Just(count), threshold)
    })
}

fn arb_valid_custody_versions() -> impl Strategy<Value = (u32, u32)> {
    let max_min_v = MAX_CUSTODY_ADAPTER_VERSION.saturating_sub(1);
    let min_v = prop_oneof![
        Just(MIN_CUSTODY_ADAPTER_VERSION),
        Just(max_min_v),
        MIN_CUSTODY_ADAPTER_VERSION..=max_min_v,
    ];
    min_v.prop_flat_map(|min_ver| {
        let low_target = min_ver.saturating_add(1);
        let max_ver = prop_oneof![
            Just(low_target),
            Just(MAX_CUSTODY_ADAPTER_VERSION),
            low_target..=MAX_CUSTODY_ADAPTER_VERSION,
        ];
        (Just(min_ver), max_ver)
    })
}

fn arb_settlement_tier() -> impl Strategy<Value = SettlementTierIdentifier> {
    prop_oneof![
        Just(SettlementTierIdentifier::Included),
        Just(SettlementTierIdentifier::Soft),
        Just(SettlementTierIdentifier::Hard),
        Just(SettlementTierIdentifier::Settled),
    ]
}

fn arb_custody_policy() -> impl Strategy<Value = CustodyUpgradeVersionPolicy> {
    prop_oneof![
        Just(CustodyUpgradeVersionPolicy::StrictNextVersion),
        Just(CustodyUpgradeVersionPolicy::AnyStrictlyAdvancing),
    ]
}

fn arb_submission_mode() -> impl Strategy<Value = IdentitySubmissionMode> {
    prop_oneof![
        Just(IdentitySubmissionMode::PaymasterSponsored),
        Just(IdentitySubmissionMode::RelayerSubmitted),
        Just(IdentitySubmissionMode::SelfFunded),
    ]
}

/// Multi-sample seeded `proptest` generator producing valid [`super::IdentityStageSettings`] JSON byte documents covering all presets, policies, submission modes, tiers, and boundary extremes (`XA-01`).
pub fn arb_valid_identity_stage_settings_json() -> ValidIdentityStageSettingsJsonStrategy {
    let tau_strat = prop_oneof![
        Just(MIN_TAU_SOFT_FRESHNESS_SECONDS),
        Just(MAX_TAU_SOFT_FRESHNESS_SECONDS),
        MIN_TAU_SOFT_FRESHNESS_SECONDS..=MAX_TAU_SOFT_FRESHNESS_SECONDS,
    ];
    let chunk_size_strat = prop_oneof![
        Just(MIN_OVERFLOW_ENVELOPE_CHUNK_SIZE),
        Just(MAX_OVERFLOW_ENVELOPE_CHUNK_SIZE),
        MIN_OVERFLOW_ENVELOPE_CHUNK_SIZE..=MAX_OVERFLOW_ENVELOPE_CHUNK_SIZE,
    ];
    let max_chunks_strat = prop_oneof![
        Just(MIN_OVERFLOW_ENVELOPE_CHUNKS),
        Just(MAX_OVERFLOW_ENVELOPE_CHUNKS),
        MIN_OVERFLOW_ENVELOPE_CHUNKS..=MAX_OVERFLOW_ENVELOPE_CHUNKS,
    ];
    let rev_age_strat = prop_oneof![
        Just(MIN_REVOCATION_VIEW_AGE_SECONDS),
        Just(MAX_REVOCATION_VIEW_AGE_SECONDS),
        MIN_REVOCATION_VIEW_AGE_SECONDS..=MAX_REVOCATION_VIEW_AGE_SECONDS,
    ];
    let lease_strat = prop_oneof![
        Just(MIN_CHECKPOINT_LEASE_TTL_SECONDS),
        Just(MAX_CHECKPOINT_LEASE_TTL_SECONDS),
        MIN_CHECKPOINT_LEASE_TTL_SECONDS..=MAX_CHECKPOINT_LEASE_TTL_SECONDS,
    ];

    (
        (
            arb_argon2id_preset(),
            arb_valid_argon2id_override(),
            tau_strat,
            arb_valid_quorum(),
            chunk_size_strat,
            max_chunks_strat,
        ),
        (
            rev_age_strat,
            arb_settlement_tier(),
            arb_custody_policy(),
            arb_valid_custody_versions(),
            lease_strat,
            arb_submission_mode(),
        ),
    )
        .prop_map(
            |(
                (preset, override_opt, tau, (endpoints, threshold), chunk_size, max_chunks),
                (rev_age, tier, policy, (min_v, max_v), lease_ttl, sub_mode),
            )| {
                let mut map = serde_json::Map::new();
                map.insert(
                    IdentityStageSettingsField::SchemaVersion.name().to_owned(),
                    serde_json::Value::String(
                        IdentityStageSettingsSchemaVersion::V1.name().to_owned(),
                    ),
                );
                map.insert(
                    IdentityStageSettingsField::Argon2idPreset.name().to_owned(),
                    serde_json::Value::String(preset.name().to_owned()),
                );
                if let Some((m, t, p)) = override_opt {
                    let mut ov = serde_json::Map::new();
                    ov.insert(
                        Argon2idOverrideField::MemoryKib.name().to_owned(),
                        serde_json::Value::Number(serde_json::Number::from(m)),
                    );
                    ov.insert(
                        Argon2idOverrideField::TimeCost.name().to_owned(),
                        serde_json::Value::Number(serde_json::Number::from(t)),
                    );
                    ov.insert(
                        Argon2idOverrideField::Lanes.name().to_owned(),
                        serde_json::Value::Number(serde_json::Number::from(p)),
                    );
                    map.insert(
                        IdentityStageSettingsField::Argon2idOverride
                            .name()
                            .to_owned(),
                        serde_json::Value::Object(ov),
                    );
                }
                map.insert(
                    IdentityStageSettingsField::TauSoftFreshnessSeconds
                        .name()
                        .to_owned(),
                    serde_json::Value::Number(serde_json::Number::from(tau)),
                );
                map.insert(
                    IdentityStageSettingsField::QuorumEndpointCount
                        .name()
                        .to_owned(),
                    serde_json::Value::Number(serde_json::Number::from(endpoints)),
                );
                map.insert(
                    IdentityStageSettingsField::QuorumAgreementThreshold
                        .name()
                        .to_owned(),
                    serde_json::Value::Number(serde_json::Number::from(threshold)),
                );
                map.insert(
                    IdentityStageSettingsField::OverflowEnvelopeChunkSize
                        .name()
                        .to_owned(),
                    serde_json::Value::Number(serde_json::Number::from(chunk_size)),
                );
                map.insert(
                    IdentityStageSettingsField::MaxOverflowEnvelopeChunks
                        .name()
                        .to_owned(),
                    serde_json::Value::Number(serde_json::Number::from(max_chunks)),
                );
                map.insert(
                    IdentityStageSettingsField::MaxRevocationViewAgeSeconds
                        .name()
                        .to_owned(),
                    serde_json::Value::Number(serde_json::Number::from(rev_age)),
                );
                map.insert(
                    IdentityStageSettingsField::MinimumRevocationTier
                        .name()
                        .to_owned(),
                    serde_json::Value::String(tier.name().to_owned()),
                );
                map.insert(
                    IdentityStageSettingsField::CustodyUpgradePolicy
                        .name()
                        .to_owned(),
                    serde_json::Value::String(policy.name().to_owned()),
                );
                map.insert(
                    IdentityStageSettingsField::MinCustodyAdapterVersion
                        .name()
                        .to_owned(),
                    serde_json::Value::Number(serde_json::Number::from(min_v)),
                );
                map.insert(
                    IdentityStageSettingsField::MaxTargetCustodyAdapterVersion
                        .name()
                        .to_owned(),
                    serde_json::Value::Number(serde_json::Number::from(max_v)),
                );
                map.insert(
                    IdentityStageSettingsField::DefaultCheckpointLeaseTtlSeconds
                        .name()
                        .to_owned(),
                    serde_json::Value::Number(serde_json::Number::from(lease_ttl)),
                );
                map.insert(
                    IdentityStageSettingsField::DefaultSubmissionMode
                        .name()
                        .to_owned(),
                    serde_json::Value::String(sub_mode.name().to_owned()),
                );
                serde_json::to_vec(&serde_json::Value::Object(map))
                    .unwrap_or_else(|_| br#"{"schema_version":"v1"}"#.to_vec())
            },
        )
        .boxed()
}

/// Shrinking `proptest` generator producing malformed or out-of-bounds untrusted JSON byte inputs that must be refused by [`super::IdentityStageSettings::admit_json_bytes`] (`XA-01`).
pub fn arb_malformed_identity_stage_settings_json() -> MalformedIdentityStageSettingsJsonStrategy {
    let oversized = (OVERSIZED_JSON_MIN_LEN..=OVERSIZED_JSON_MAX_LEN)
        .prop_map(|len| repeat_n(b' ', len).collect::<Vec<u8>>());
    let invalid_utf8 = any::<u8>().prop_map(|b| vec![0xFF_u8, 0xFE_u8, b]);
    let deep_nesting = (MAX_SETTINGS_JSON_DEPTH.saturating_add(1)..=8_usize).prop_map(|depth| {
        repeat_n(b'[', depth)
            .chain(repeat_n(b']', depth))
            .collect::<Vec<u8>>()
    });
    let duplicate_keys = prop_oneof![
        Just(br#"{"schema_version":"v1","schema_version":"v1"}"#.to_vec()),
        Just(
            br#"{"schema_version":"v1","argon2id_override":{"memory_kib":65536,"time_cost":3,"lanes":4,"lanes":4}}"#
                .to_vec(),
        ),
    ];
    let unknown_fields = prop_oneof![
        Just(br#"{"schema_version":"v1","unexpected_top_key":1}"#.to_vec()),
        Just(
            br#"{"schema_version":"v1","argon2id_override":{"memory_kib":65536,"time_cost":3,"lanes":4,"extra":true}}"#
                .to_vec(),
        ),
    ];
    let bad_schema_or_root = prop_oneof![
        Just(br#"{}"#.to_vec()),
        Just(br#"{"schema_version":"v2"}"#.to_vec()),
        Just(br#"{"schema_version":1}"#.to_vec()),
        Just(br#"[]"#.to_vec()),
        Just(br#"{"unterminated":"#.to_vec()),
    ];
    let bad_argon2id = prop_oneof![
        Just(
            br#"{"schema_version":"v1","argon2id_override":{"memory_kib":65536,"time_cost":3,"lanes":0}}"#
                .to_vec(),
        ),
        Just(
            br#"{"schema_version":"v1","argon2id_override":{"memory_kib":31,"time_cost":3,"lanes":4}}"#
                .to_vec(),
        ),
        Just(
            br#"{"schema_version":"v1","argon2id_override":{"memory_kib":1024,"time_cost":3,"lanes":4}}"#
                .to_vec(),
        ),
        Just(
            br#"{"schema_version":"v1","argon2id_override":{"memory_kib":262144,"time_cost":5,"lanes":4}}"#
                .to_vec(),
        ),
        Just(
            br#"{"schema_version":"v1","argon2id_override":{"memory_kib":65536,"time_cost":1,"lanes":4}}"#
                .to_vec(),
        ),
    ];
    let bad_quorum_and_custody = prop_oneof![
        Just(
            br#"{"schema_version":"v1","quorum_endpoint_count":4,"quorum_agreement_threshold":2}"#
                .to_vec(),
        ),
        Just(
            br#"{"schema_version":"v1","quorum_endpoint_count":2,"quorum_agreement_threshold":2}"#
                .to_vec(),
        ),
        Just(
            br#"{"schema_version":"v1","min_custody_adapter_version":0,"max_target_custody_adapter_version":4}"#
                .to_vec(),
        ),
        Just(
            br#"{"schema_version":"v1","min_custody_adapter_version":5,"max_target_custody_adapter_version":5}"#
                .to_vec(),
        ),
        Just(
            br#"{"schema_version":"v1","default_submission_mode":"unknown_mode"}"#.to_vec(),
        ),
        Just(
            br#"{"schema_version":"v1","minimum_revocation_tier":"unknown_tier"}"#.to_vec(),
        ),
    ];

    prop_oneof![
        oversized,
        invalid_utf8,
        deep_nesting,
        duplicate_keys,
        unknown_fields,
        bad_schema_or_root,
        bad_argon2id,
        bad_quorum_and_custody,
    ]
    .boxed()
}
