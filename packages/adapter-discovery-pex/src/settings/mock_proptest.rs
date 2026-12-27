//! Seeded `proptest` valid and shrinking malformed PEX-discovery settings JSON generators plus persisted regression fixtures for [`super`].

use discovery_port::declaration::{
    DiscoveryPerSourceCandidateLimit, DiscoveryPerSourceCandidateLimitOverrides,
    MAX_CANDIDATES_PER_SOURCE_LIMIT, MIN_CANDIDATES_PER_SOURCE_LIMIT,
    build_discovery_per_source_candidate_limit,
};
use proptest::prelude::*;
use serde_json::{Map, Number, Value};

use super::interface::{
    MAX_CALL_DEADLINE_MILLIS, MAX_MAX_OBSERVATION_ROUNDS, MAX_MAX_PEER_FAN_OUT,
    MAX_MAX_PEX_MESSAGE_BYTES, MAX_MAX_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_CEILING_MILLIS,
    MAX_RETRY_INITIAL_BACKOFF_MILLIS, MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_DOCUMENT_KEYS,
    MAX_SETTINGS_STRING_BYTES, MIN_CALL_DEADLINE_MILLIS, MIN_MAX_OBSERVATION_ROUNDS,
    MIN_MAX_PEER_FAN_OUT, MIN_MAX_PEX_MESSAGE_BYTES, MIN_MAX_RETRY_ATTEMPTS,
    MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS, PexDiscoverySettingField,
    PexDiscoverySettingsJsonStrategy, PexDiscoverySettingsRegressionCase,
    PexDiscoverySettingsSchemaVersion,
};
use super::mock::{
    PexDiscoverySettingsJsonOverrides, PexDiscoverySettingsRegressionCaseOverrides,
    build_pex_discovery_settings_regression_case, build_valid_pex_discovery_settings_json,
};

fn arb_candidate_limit() -> BoxedStrategy<DiscoveryPerSourceCandidateLimit> {
    (MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT)
        .prop_map(|limit| {
            build_discovery_per_source_candidate_limit(DiscoveryPerSourceCandidateLimitOverrides {
                limit: Some(limit),
            })
        })
        .boxed()
}

/// Deterministic `proptest` strategy emitting valid PEX-discovery settings JSON objects across all observation bounds, candidate limits, deadlines, retry backoffs, and optional-field omission masks.
pub fn arb_valid_pex_discovery_settings_json() -> PexDiscoverySettingsJsonStrategy {
    (
        MIN_MAX_PEER_FAN_OUT..=MAX_MAX_PEER_FAN_OUT,
        MIN_MAX_OBSERVATION_ROUNDS..=MAX_MAX_OBSERVATION_ROUNDS,
        MIN_MAX_PEX_MESSAGE_BYTES..=MAX_MAX_PEX_MESSAGE_BYTES,
        arb_candidate_limit(),
        MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS,
        (MIN_RETRY_INITIAL_BACKOFF_MILLIS..=MAX_RETRY_INITIAL_BACKOFF_MILLIS).prop_flat_map(
            |initial| {
                let floor = initial.max(MIN_RETRY_BACKOFF_CEILING_MILLIS);
                (Just(initial), floor..=MAX_RETRY_BACKOFF_CEILING_MILLIS)
            },
        ),
        MIN_MAX_RETRY_ATTEMPTS..=MAX_MAX_RETRY_ATTEMPTS,
        any::<[bool; 9]>(),
    )
        .prop_map(
            |(
                fan_out,
                rounds,
                message_bytes,
                candidates,
                deadline,
                (initial_backoff, ceiling_backoff),
                retries,
                keep,
            )| {
                let full =
                    build_valid_pex_discovery_settings_json(PexDiscoverySettingsJsonOverrides {
                        schema_version: Some(PexDiscoverySettingsSchemaVersion::V1),
                        max_peer_fan_out: Some(fan_out),
                        max_observation_rounds: Some(rounds),
                        max_pex_message_bytes: Some(message_bytes),
                        max_candidates_per_query: Some(candidates),
                        call_deadline_millis: Some(deadline),
                        retry_initial_backoff_millis: Some(initial_backoff),
                        retry_backoff_ceiling_millis: Some(ceiling_backoff),
                        max_retry_attempts: Some(retries),
                    });
                let Value::Object(mut map) = full else {
                    return full;
                };
                for (index, &field) in PexDiscoverySettingField::ALL.iter().enumerate() {
                    let include = keep.get(index).copied().unwrap_or(true);
                    if !include {
                        map.remove(field.name());
                    }
                }
                // If omitting one of the backoff fields created an inversion against the default, keep both fields explicit.
                let has_initial =
                    map.contains_key(PexDiscoverySettingField::RetryInitialBackoffMillis.name());
                let has_ceiling =
                    map.contains_key(PexDiscoverySettingField::RetryBackoffCeilingMillis.name());
                if has_initial != has_ceiling {
                    map.insert(
                        PexDiscoverySettingField::RetryInitialBackoffMillis
                            .name()
                            .to_owned(),
                        Value::from(initial_backoff),
                    );
                    map.insert(
                        PexDiscoverySettingField::RetryBackoffCeilingMillis
                            .name()
                            .to_owned(),
                        Value::from(ceiling_backoff),
                    );
                }
                Value::Object(map)
            },
        )
        .boxed()
}

fn arb_non_object_root() -> PexDiscoverySettingsJsonStrategy {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::from),
        "[a-z0-9_]{0,16}".prop_map(Value::String),
        prop::collection::vec(Just(Value::Null), 0..=4).prop_map(Value::Array),
    ]
    .boxed()
}

fn arb_oversized_document() -> PexDiscoverySettingsJsonStrategy {
    (1_usize..=128_usize)
        .prop_map(|extra| {
            let len = MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(extra);
            let mut map = Map::new();
            map.insert(
                PexDiscoverySettingField::SchemaVersion.name().to_owned(),
                Value::String("a".repeat(len)),
            );
            Value::Object(map)
        })
        .boxed()
}

fn arb_excess_keys_document() -> PexDiscoverySettingsJsonStrategy {
    let min_excess = MAX_SETTINGS_DOCUMENT_KEYS.saturating_add(1);
    let max_excess = MAX_SETTINGS_DOCUMENT_KEYS.saturating_add(8);
    (min_excess..=max_excess)
        .prop_map(|count| {
            let mut map = Map::new();
            for idx in 0..count {
                map.insert(format!("k{idx}"), Value::from(1_u64));
            }
            Value::Object(map)
        })
        .boxed()
}

fn arb_unknown_key_document() -> PexDiscoverySettingsJsonStrategy {
    "[a-z]{1,12}_extra"
        .prop_map(|unknown_key| {
            let mut map = Map::new();
            map.insert(unknown_key, Value::from(1_u64));
            Value::Object(map)
        })
        .boxed()
}

fn arb_wrong_field_type_document() -> PexDiscoverySettingsJsonStrategy {
    let wrong_for_string = prop_oneof![
        Just(Value::Null),
        Just(Value::Bool(true)),
        Just(Value::from(1_u64)),
        Just(Value::Array(Vec::new())),
        Just(Value::Object(Map::new())),
        (1_usize..=16_usize).prop_map(|extra| {
            Value::String("x".repeat(MAX_SETTINGS_STRING_BYTES.saturating_add(extra)))
        }),
    ];
    let float_val = Number::from_f64(1.5).map_or(Value::Null, Value::Number);
    let wrong_for_u64 = prop_oneof![
        Just(Value::Null),
        Just(Value::Bool(false)),
        Just(Value::from(-1_i64)),
        Just(float_val),
        Just(Value::String("100".to_owned())),
        Just(Value::Array(Vec::new())),
        Just(Value::Object(Map::new())),
    ];
    let numeric_fields = prop::sample::select(vec![
        PexDiscoverySettingField::MaxPeerFanOut,
        PexDiscoverySettingField::MaxObservationRounds,
        PexDiscoverySettingField::MaxPexMessageBytes,
        PexDiscoverySettingField::MaxCandidatesPerQuery,
        PexDiscoverySettingField::CallDeadlineMillis,
        PexDiscoverySettingField::RetryInitialBackoffMillis,
        PexDiscoverySettingField::RetryBackoffCeilingMillis,
        PexDiscoverySettingField::MaxRetryAttempts,
    ]);
    prop_oneof![
        wrong_for_string.prop_map(|bad_value| {
            let mut map = Map::new();
            map.insert(
                PexDiscoverySettingField::SchemaVersion.name().to_owned(),
                bad_value,
            );
            Value::Object(map)
        }),
        (numeric_fields, wrong_for_u64).prop_map(|(field, bad_value)| {
            let mut map = Map::new();
            map.insert(field.name().to_owned(), bad_value);
            Value::Object(map)
        }),
    ]
    .boxed()
}

fn arb_unsupported_schema_version_document() -> PexDiscoverySettingsJsonStrategy {
    "v[2-9]|legacy|v0|"
        .prop_map(|version| {
            let mut map = Map::new();
            map.insert(
                PexDiscoverySettingField::SchemaVersion.name().to_owned(),
                Value::String(version),
            );
            Value::Object(map)
        })
        .boxed()
}

fn arb_out_of_bounds_document() -> PexDiscoverySettingsJsonStrategy {
    let fan_out_hi_lo = u64::from(MAX_MAX_PEER_FAN_OUT).saturating_add(1);
    let fan_out_hi_hi = u64::from(u8::MAX);
    let rounds_hi_lo = u64::from(MAX_MAX_OBSERVATION_ROUNDS).saturating_add(1);
    let rounds_hi_hi = u64::from(u8::MAX);
    let msg_low_hi = u64::from(MIN_MAX_PEX_MESSAGE_BYTES).saturating_sub(1);
    let msg_hi_lo = u64::from(MAX_MAX_PEX_MESSAGE_BYTES).saturating_add(1);
    let msg_hi_hi = u64::from(MAX_MAX_PEX_MESSAGE_BYTES).saturating_add(8_192);
    let max_cand_plus_one = u64::try_from(MAX_CANDIDATES_PER_SOURCE_LIMIT)
        .unwrap_or(256)
        .saturating_add(1);
    let max_cand_hi = max_cand_plus_one.saturating_add(512);
    let deadline_low_hi = MIN_CALL_DEADLINE_MILLIS.saturating_sub(1);
    let deadline_hi_lo = MAX_CALL_DEADLINE_MILLIS.saturating_add(1);
    let deadline_hi_hi = MAX_CALL_DEADLINE_MILLIS.saturating_add(10_000);
    let initial_low_hi = MIN_RETRY_INITIAL_BACKOFF_MILLIS.saturating_sub(1);
    let initial_hi_lo = MAX_RETRY_INITIAL_BACKOFF_MILLIS.saturating_add(1);
    let initial_hi_hi = MAX_RETRY_INITIAL_BACKOFF_MILLIS.saturating_add(10_000);
    let ceiling_low_hi = MIN_RETRY_BACKOFF_CEILING_MILLIS.saturating_sub(1);
    let ceiling_hi_lo = MAX_RETRY_BACKOFF_CEILING_MILLIS.saturating_add(1);
    let ceiling_hi_hi = MAX_RETRY_BACKOFF_CEILING_MILLIS.saturating_add(10_000);
    let retry_hi_lo = u64::from(MAX_MAX_RETRY_ATTEMPTS).saturating_add(1);
    let retry_hi_hi = u64::from(u8::MAX);

    prop_oneof![
        prop_oneof![Just(0_u64), fan_out_hi_lo..=fan_out_hi_hi].prop_map(|value| {
            let mut map = Map::new();
            map.insert(
                PexDiscoverySettingField::MaxPeerFanOut.name().to_owned(),
                Value::from(value),
            );
            Value::Object(map)
        }),
        prop_oneof![Just(0_u64), rounds_hi_lo..=rounds_hi_hi].prop_map(|value| {
            let mut map = Map::new();
            map.insert(
                PexDiscoverySettingField::MaxObservationRounds
                    .name()
                    .to_owned(),
                Value::from(value),
            );
            Value::Object(map)
        }),
        prop_oneof![0_u64..=msg_low_hi, msg_hi_lo..=msg_hi_hi].prop_map(|value| {
            let mut map = Map::new();
            map.insert(
                PexDiscoverySettingField::MaxPexMessageBytes
                    .name()
                    .to_owned(),
                Value::from(value),
            );
            Value::Object(map)
        }),
        prop_oneof![Just(0_u64), max_cand_plus_one..=max_cand_hi].prop_map(|value| {
            let mut map = Map::new();
            map.insert(
                PexDiscoverySettingField::MaxCandidatesPerQuery
                    .name()
                    .to_owned(),
                Value::from(value),
            );
            Value::Object(map)
        }),
        prop_oneof![0_u64..=deadline_low_hi, deadline_hi_lo..=deadline_hi_hi].prop_map(|value| {
            let mut map = Map::new();
            map.insert(
                PexDiscoverySettingField::CallDeadlineMillis
                    .name()
                    .to_owned(),
                Value::from(value),
            );
            Value::Object(map)
        }),
        prop_oneof![0_u64..=initial_low_hi, initial_hi_lo..=initial_hi_hi].prop_map(|value| {
            let mut map = Map::new();
            map.insert(
                PexDiscoverySettingField::RetryInitialBackoffMillis
                    .name()
                    .to_owned(),
                Value::from(value),
            );
            Value::Object(map)
        }),
        prop_oneof![0_u64..=ceiling_low_hi, ceiling_hi_lo..=ceiling_hi_hi].prop_map(|value| {
            let mut map = Map::new();
            map.insert(
                PexDiscoverySettingField::RetryBackoffCeilingMillis
                    .name()
                    .to_owned(),
                Value::from(value),
            );
            Value::Object(map)
        }),
        (retry_hi_lo..=retry_hi_hi).prop_map(|value| {
            let mut map = Map::new();
            map.insert(
                PexDiscoverySettingField::MaxRetryAttempts.name().to_owned(),
                Value::from(value),
            );
            Value::Object(map)
        }),
    ]
    .boxed()
}

fn arb_inverted_backoff_document() -> PexDiscoverySettingsJsonStrategy {
    let min_inverted_initial = MIN_RETRY_BACKOFF_CEILING_MILLIS.saturating_add(1);
    (min_inverted_initial..=MAX_RETRY_INITIAL_BACKOFF_MILLIS)
        .prop_flat_map(|initial| {
            let max_ceiling = initial.saturating_sub(1);
            (
                Just(initial),
                MIN_RETRY_BACKOFF_CEILING_MILLIS..=max_ceiling,
            )
        })
        .prop_map(|(initial, ceiling)| {
            let mut map = Map::new();
            map.insert(
                PexDiscoverySettingField::RetryInitialBackoffMillis
                    .name()
                    .to_owned(),
                Value::from(initial),
            );
            map.insert(
                PexDiscoverySettingField::RetryBackoffCeilingMillis
                    .name()
                    .to_owned(),
                Value::from(ceiling),
            );
            Value::Object(map)
        })
        .boxed()
}

/// Shrinking `proptest` generator emitting malformed untrusted PEX-discovery settings JSON documents across every declared refusal class.
pub fn arb_malformed_pex_discovery_settings_json() -> PexDiscoverySettingsJsonStrategy {
    prop_oneof![
        arb_non_object_root(),
        arb_oversized_document(),
        arb_excess_keys_document(),
        arb_unknown_key_document(),
        arb_wrong_field_type_document(),
        arb_unsupported_schema_version_document(),
        arb_out_of_bounds_document(),
        arb_inverted_backoff_document(),
    ]
    .boxed()
}

/// Returns the persisted regression fixtures replayed by unit tests and `fuzz/fuzz_targets/settings.rs`.
#[must_use]
pub fn pex_discovery_settings_regression_cases() -> Vec<PexDiscoverySettingsRegressionCase> {
    let oversized_string = format!(r#"{{"schema_version":"{}"}}"#, "v".repeat(65));
    let oversized_document = format!(r#"{{"schema_version":"{}"}}"#, "v".repeat(4_097));
    let excess_keys_document = r#"{"k0":1,"k1":1,"k2":1,"k3":1,"k4":1,"k5":1,"k6":1,"k7":1,"k8":1,"k9":1,"k10":1,"k11":1,"k12":1,"k13":1,"k14":1,"k15":1,"k16":1}"#;

    vec![
        build_pex_discovery_settings_regression_case(PexDiscoverySettingsRegressionCaseOverrides {
            name: Some("non_object_array_root"),
            raw_json_bytes: Some(b"[]".to_vec()),
        }),
        build_pex_discovery_settings_regression_case(PexDiscoverySettingsRegressionCaseOverrides {
            name: Some("oversized_document_exceeds_4096_bytes"),
            raw_json_bytes: Some(oversized_document.into_bytes()),
        }),
        build_pex_discovery_settings_regression_case(PexDiscoverySettingsRegressionCaseOverrides {
            name: Some("seventeen_top_level_keys_exceeds_limit"),
            raw_json_bytes: Some(excess_keys_document.as_bytes().to_vec()),
        }),
        build_pex_discovery_settings_regression_case(PexDiscoverySettingsRegressionCaseOverrides {
            name: Some("unknown_key_refused"),
            raw_json_bytes: Some(br#"{"undeclared_flag":true}"#.to_vec()),
        }),
        build_pex_discovery_settings_regression_case(PexDiscoverySettingsRegressionCaseOverrides {
            name: Some("oversized_schema_version_string_65_bytes"),
            raw_json_bytes: Some(oversized_string.into_bytes()),
        }),
        build_pex_discovery_settings_regression_case(PexDiscoverySettingsRegressionCaseOverrides {
            name: Some("negative_call_deadline_wrong_type"),
            raw_json_bytes: Some(br#"{"call_deadline_millis":-10}"#.to_vec()),
        }),
        build_pex_discovery_settings_regression_case(PexDiscoverySettingsRegressionCaseOverrides {
            name: Some("unsupported_schema_version_v2"),
            raw_json_bytes: Some(br#"{"schema_version":"v2"}"#.to_vec()),
        }),
        build_pex_discovery_settings_regression_case(PexDiscoverySettingsRegressionCaseOverrides {
            name: Some("peer_fan_out_zero_out_of_bounds"),
            raw_json_bytes: Some(br#"{"max_peer_fan_out":0}"#.to_vec()),
        }),
        build_pex_discovery_settings_regression_case(PexDiscoverySettingsRegressionCaseOverrides {
            name: Some("peer_fan_out_33_out_of_bounds"),
            raw_json_bytes: Some(br#"{"max_peer_fan_out":33}"#.to_vec()),
        }),
        build_pex_discovery_settings_regression_case(PexDiscoverySettingsRegressionCaseOverrides {
            name: Some("observation_rounds_17_out_of_bounds"),
            raw_json_bytes: Some(br#"{"max_observation_rounds":17}"#.to_vec()),
        }),
        build_pex_discovery_settings_regression_case(PexDiscoverySettingsRegressionCaseOverrides {
            name: Some("pex_message_bytes_511_out_of_bounds"),
            raw_json_bytes: Some(br#"{"max_pex_message_bytes":511}"#.to_vec()),
        }),
        build_pex_discovery_settings_regression_case(PexDiscoverySettingsRegressionCaseOverrides {
            name: Some("pex_message_bytes_16385_out_of_bounds"),
            raw_json_bytes: Some(br#"{"max_pex_message_bytes":16385}"#.to_vec()),
        }),
        build_pex_discovery_settings_regression_case(PexDiscoverySettingsRegressionCaseOverrides {
            name: Some("candidate_limit_zero_out_of_bounds"),
            raw_json_bytes: Some(br#"{"max_candidates_per_query":0}"#.to_vec()),
        }),
        build_pex_discovery_settings_regression_case(PexDiscoverySettingsRegressionCaseOverrides {
            name: Some("candidate_limit_257_out_of_bounds"),
            raw_json_bytes: Some(br#"{"max_candidates_per_query":257}"#.to_vec()),
        }),
        build_pex_discovery_settings_regression_case(PexDiscoverySettingsRegressionCaseOverrides {
            name: Some("call_deadline_99_below_min"),
            raw_json_bytes: Some(br#"{"call_deadline_millis":99}"#.to_vec()),
        }),
        build_pex_discovery_settings_regression_case(PexDiscoverySettingsRegressionCaseOverrides {
            name: Some("call_deadline_60001_above_max"),
            raw_json_bytes: Some(br#"{"call_deadline_millis":60001}"#.to_vec()),
        }),
        build_pex_discovery_settings_regression_case(PexDiscoverySettingsRegressionCaseOverrides {
            name: Some("retry_attempts_9_above_max"),
            raw_json_bytes: Some(br#"{"max_retry_attempts":9}"#.to_vec()),
        }),
        build_pex_discovery_settings_regression_case(
            PexDiscoverySettingsRegressionCaseOverrides::default(),
        ),
    ]
}
