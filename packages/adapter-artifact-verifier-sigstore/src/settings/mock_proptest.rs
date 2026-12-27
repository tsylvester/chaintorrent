//! Seeded `proptest` valid settings document generators and shrinking malformed-settings generators for [`super`].

use std::collections::BTreeSet;

use artifact_verifier_port::declaration::{
    ArtifactTargetOs, MAX_PROVENANCE_PAYLOAD_BYTES, MAX_SIGNATURE_BUNDLE_BYTES,
    MAX_VERIFIED_ARTIFACT_BYTES, MIN_PROVENANCE_PAYLOAD_BYTES, MIN_SIGNATURE_BUNDLE_BYTES,
    MIN_VERIFIED_ARTIFACT_BYTES,
};
use proptest::prelude::{Just, Strategy, any, prop_oneof};
use serde_json::{Map, Value, json};

use super::interface::{
    HistoricalSignerPolicy, MAX_CALL_DEADLINE_MILLIS, MAX_CERTIFICATE_CHAIN_DEPTH,
    MAX_CLOCK_SKEW_MILLIS, MAX_REKOR_CHECKPOINT_QUORUM, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_INITIAL_BACKOFF_MILLIS, MAX_RETRY_JITTER_RATIO_BPS, MAX_RETRY_MAX_BACKOFF_MILLIS,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_TOP_LEVEL_KEYS, MAX_TRUSTED_ROOT_ID_BYTES,
    MAX_TRUSTED_SIGNER_KEYS_LIMIT, MIN_CALL_DEADLINE_MILLIS, MIN_CERTIFICATE_CHAIN_DEPTH,
    MIN_CLOCK_SKEW_MILLIS, MIN_REKOR_CHECKPOINT_QUORUM, MIN_RETRY_ATTEMPTS,
    MIN_RETRY_INITIAL_BACKOFF_MILLIS, MIN_RETRY_JITTER_RATIO_BPS, MIN_RETRY_MAX_BACKOFF_MILLIS,
    MIN_TRUSTED_SIGNER_KEYS, RekorInclusionPolicy, SigstoreSettingsBytesStrategy,
    SigstoreSettingsJsonStrategy, SigstoreSettingsSchemaVersion,
};
use super::mock::{
    SigstoreVerifierSettingsConstructorParamsOverrides, build_sigstore_verifier_settings_json,
};

fn arb_valid_trusted_root_id() -> impl Strategy<Value = String> {
    proptest::collection::vec(
        prop_oneof![b'a'..=b'z', b'0'..=b'9', Just(b'.'), Just(b'_'), Just(b'-'),],
        1..=32,
    )
    .prop_map(|bytes| String::from_utf8(bytes).unwrap_or_else(|_| "sigstore-v1".to_owned()))
}

fn arb_non_empty_target_os_set() -> impl Strategy<Value = BTreeSet<ArtifactTargetOs>> {
    (1_u8..=7_u8).prop_map(|mask| {
        let mut set = BTreeSet::new();
        if (mask & 1) != 0 {
            set.insert(ArtifactTargetOs::Linux);
        }
        if (mask & 2) != 0 {
            set.insert(ArtifactTargetOs::Macos);
        }
        if (mask & 4) != 0 {
            set.insert(ArtifactTargetOs::Windows);
        }
        set
    })
}

fn arb_valid_retry_schedule() -> impl Strategy<Value = (u64, u8, u64, u64, u16)> {
    (
        MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS,
        MIN_RETRY_ATTEMPTS..=MAX_RETRY_ATTEMPTS,
        MIN_RETRY_JITTER_RATIO_BPS..=MAX_RETRY_JITTER_RATIO_BPS,
    )
        .prop_flat_map(|(deadline, attempts, jitter)| {
            let max_backoff_cap = deadline.min(MAX_RETRY_MAX_BACKOFF_MILLIS);
            (MIN_RETRY_MAX_BACKOFF_MILLIS..=max_backoff_cap).prop_flat_map(move |max_backoff| {
                let init_cap = max_backoff.min(MAX_RETRY_INITIAL_BACKOFF_MILLIS);
                (MIN_RETRY_INITIAL_BACKOFF_MILLIS..=init_cap).prop_map(move |init_backoff| {
                    (deadline, attempts, init_backoff, max_backoff, jitter)
                })
            })
        })
}

/// Multi-sample seeded `proptest` strategy generating valid `serde_json::Value` settings documents (`XA-01`).
pub fn arb_sigstore_verifier_settings_json() -> SigstoreSettingsJsonStrategy {
    let trust_part = (
        arb_valid_trusted_root_id(),
        prop_oneof![
            Just(RekorInclusionPolicy::VerifiedProof),
            Just(RekorInclusionPolicy::CheckpointQuorum),
        ],
        MIN_REKOR_CHECKPOINT_QUORUM..=MAX_REKOR_CHECKPOINT_QUORUM,
        prop_oneof![
            Just(HistoricalSignerPolicy::ValidityWindow),
            Just(HistoricalSignerPolicy::ActiveOnly),
        ],
        MIN_TRUSTED_SIGNER_KEYS..=MAX_TRUSTED_SIGNER_KEYS_LIMIT,
        MIN_CERTIFICATE_CHAIN_DEPTH..=MAX_CERTIFICATE_CHAIN_DEPTH,
    );
    let ceiling_part = (
        MIN_VERIFIED_ARTIFACT_BYTES..=MAX_VERIFIED_ARTIFACT_BYTES,
        MIN_SIGNATURE_BUNDLE_BYTES..=MAX_SIGNATURE_BUNDLE_BYTES,
        MIN_PROVENANCE_PAYLOAD_BYTES..=MAX_PROVENANCE_PAYLOAD_BYTES,
        MIN_CLOCK_SKEW_MILLIS..=MAX_CLOCK_SKEW_MILLIS,
        arb_non_empty_target_os_set(),
    );
    (trust_part, ceiling_part, arb_valid_retry_schedule())
        .prop_map(
            |(
                (
                    trusted_root_id,
                    rekor_inclusion_policy,
                    min_rekor_checkpoint_quorum,
                    historical_signer_policy,
                    max_trusted_signer_keys,
                    max_certificate_chain_depth,
                ),
                (
                    max_artifact_bytes,
                    max_signature_bundle_bytes,
                    max_provenance_payload_bytes,
                    max_clock_skew_millis,
                    allowed_target_oses,
                ),
                (
                    call_deadline_millis,
                    max_retry_attempts,
                    retry_initial_backoff_millis,
                    retry_max_backoff_millis,
                    retry_jitter_ratio_bps,
                ),
            )| {
                build_sigstore_verifier_settings_json(
                    SigstoreVerifierSettingsConstructorParamsOverrides {
                        schema_version: Some(SigstoreSettingsSchemaVersion::V1),
                        trusted_root_id: Some(trusted_root_id),
                        rekor_inclusion_policy: Some(rekor_inclusion_policy),
                        min_rekor_checkpoint_quorum: Some(min_rekor_checkpoint_quorum),
                        historical_signer_policy: Some(historical_signer_policy),
                        max_trusted_signer_keys: Some(max_trusted_signer_keys),
                        max_certificate_chain_depth: Some(max_certificate_chain_depth),
                        max_artifact_bytes: Some(max_artifact_bytes),
                        max_signature_bundle_bytes: Some(max_signature_bundle_bytes),
                        max_provenance_payload_bytes: Some(max_provenance_payload_bytes),
                        max_clock_skew_millis: Some(max_clock_skew_millis),
                        allowed_target_oses: Some(allowed_target_oses),
                        call_deadline_millis: Some(call_deadline_millis),
                        max_retry_attempts: Some(max_retry_attempts),
                        retry_initial_backoff_millis: Some(retry_initial_backoff_millis),
                        retry_max_backoff_millis: Some(retry_max_backoff_millis),
                        retry_jitter_ratio_bps: Some(retry_jitter_ratio_bps),
                    },
                )
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` strategy generating valid UTF-8 JSON settings byte vectors (`XA-01`).
pub fn arb_sigstore_verifier_settings_bytes() -> SigstoreSettingsBytesStrategy {
    arb_sigstore_verifier_settings_json()
        .prop_map(|value| serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec()))
        .boxed()
}

/// Shrinking `proptest` strategy generating malformed `serde_json::Value` settings documents covering every value-level refusal (`XA-01`).
pub fn arb_malformed_sigstore_verifier_settings_json() -> SigstoreSettingsJsonStrategy {
    let structural = prop_oneof![
        Just(Value::Null),
        Just(Value::Bool(true)),
        Just(json!(42)),
        Just(json!("not_an_object")),
        Just(json!(["linux"])),
        Just(json!({"a": {"b": {"c": {"d": 1}}}})),
        Just({
            let mut map = Map::new();
            for index in 0..=MAX_SETTINGS_TOP_LEVEL_KEYS {
                map.insert(format!("extra_{index}"), Value::from(index));
            }
            Value::Object(map)
        }),
        Just(json!({"unknown_key": 1})),
        Just(json!({"schema_version": 1})),
        Just(json!({"max_retry_attempts": -1})),
        Just(json!({"max_retry_attempts": 1.5})),
        Just(json!({"allowed_target_oses": "linux"})),
        Just(json!({"allowed_target_oses": [123]})),
    ];

    let identifiers_and_root = prop_oneof![
        Just(json!({"schema_version": "v99"})),
        Just(json!({"rekor_inclusion_policy": "disabled"})),
        Just(json!({"historical_signer_policy": "allow_revoked"})),
        Just(json!({"allowed_target_oses": ["plan9"]})),
        Just(json!({"trusted_root_id": ""})),
        Just(json!({"trusted_root_id": "a".repeat(MAX_TRUSTED_ROOT_ID_BYTES + 1)})),
        Just(json!({"trusted_root_id": "UPPERCASE"})),
        Just(json!({"trusted_root_id": "bad/slash"})),
        Just(json!({"allowed_target_oses": []})),
        Just(json!({"allowed_target_oses": ["macos", "macos"]})),
    ];

    let bounds_and_schedule = prop_oneof![
        Just(json!({"min_rekor_checkpoint_quorum": 0})),
        Just(json!({"min_rekor_checkpoint_quorum": 9})),
        Just(json!({"max_trusted_signer_keys": 0})),
        Just(json!({"max_trusted_signer_keys": MAX_TRUSTED_SIGNER_KEYS_LIMIT + 1})),
        Just(json!({"max_certificate_chain_depth": 0})),
        Just(json!({"max_certificate_chain_depth": 9})),
        Just(json!({"max_artifact_bytes": 0})),
        Just(json!({"max_artifact_bytes": MAX_VERIFIED_ARTIFACT_BYTES + 1})),
        Just(json!({"max_signature_bundle_bytes": 0})),
        Just(json!({"max_signature_bundle_bytes": MAX_SIGNATURE_BUNDLE_BYTES + 1})),
        Just(json!({"max_provenance_payload_bytes": 0})),
        Just(json!({"max_provenance_payload_bytes": MAX_PROVENANCE_PAYLOAD_BYTES + 1})),
        Just(json!({"max_clock_skew_millis": MAX_CLOCK_SKEW_MILLIS + 1})),
        Just(json!({"call_deadline_millis": MIN_CALL_DEADLINE_MILLIS - 1})),
        Just(json!({"call_deadline_millis": MAX_CALL_DEADLINE_MILLIS + 1})),
        Just(json!({"max_retry_attempts": MAX_RETRY_ATTEMPTS + 1})),
        Just(json!({"retry_initial_backoff_millis": MIN_RETRY_INITIAL_BACKOFF_MILLIS - 1})),
        Just(json!({"retry_initial_backoff_millis": MAX_RETRY_INITIAL_BACKOFF_MILLIS + 1})),
        Just(json!({"retry_max_backoff_millis": MIN_RETRY_MAX_BACKOFF_MILLIS - 1})),
        Just(json!({"retry_max_backoff_millis": MAX_RETRY_MAX_BACKOFF_MILLIS + 1})),
        Just(json!({"retry_jitter_ratio_bps": MAX_RETRY_JITTER_RATIO_BPS + 1})),
        Just(json!({"retry_initial_backoff_millis": 4_000, "retry_max_backoff_millis": 1_000})),
        Just(json!({"call_deadline_millis": 500, "retry_max_backoff_millis": 1_000})),
    ];

    prop_oneof![structural, identifiers_and_root, bounds_and_schedule].boxed()
}

/// Shrinking `proptest` strategy generating malformed raw settings byte vectors covering intake, syntax, duplicate-key, and value refusals (`XA-01`).
pub fn arb_malformed_sigstore_verifier_settings_bytes() -> SigstoreSettingsBytesStrategy {
    let raw_intake = prop_oneof![
        Just(Vec::new()),
        Just(vec![b'{']),
        (1_usize..=64_usize).prop_map(|extra| vec![
            b' ';
            MAX_SETTINGS_DOCUMENT_BYTES
                .saturating_add(extra)
        ]),
        Just(vec![0xFF_u8, 0xFE_u8]),
        Just(b"{invalid".to_vec()),
        Just(b"{\"schema_version\":\"v1\" trailing}".to_vec()),
        Just(b"{\"trusted_root_id\":\"a\",\"trusted_root_id\":\"b\"}".to_vec()),
        Just(b"{\"a\":{\"x\":1,\"x\":2}}".to_vec()),
        any::<u8>().prop_map(|byte| vec![0x80_u8, byte]),
    ];
    let serialized_malformed = arb_malformed_sigstore_verifier_settings_json()
        .prop_map(|value| serde_json::to_vec(&value).unwrap_or_else(|_| b"{".to_vec()));

    prop_oneof![raw_intake, serialized_malformed].boxed()
}
