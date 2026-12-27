//! Seeded `proptest` valid and shrinking malformed Layer-2 `seeder_map` discovery settings JSON generators plus persisted regression fixtures for [`super`].

use std::num::NonZeroU8;

use discovery_port::declaration::{
    DiscoveryPerSourceCandidateLimit, MAX_CANDIDATES_PER_SOURCE_LIMIT,
    MIN_CANDIDATES_PER_SOURCE_LIMIT, NonZeroU8PerSourceCandidateLimitParams,
};
use proptest::prelude::*;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use serde_json::{Map, Number, Value};

use super::interface::{
    MAX_CALL_DEADLINE_MILLIS, MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY, MAX_MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_RETRY_INITIAL_BACKOFF_MILLIS,
    MAX_SETTINGS_DOCUMENT_BYTES, MAX_SETTINGS_DOCUMENT_KEYS, MAX_SETTINGS_STRING_BYTES,
    MIN_CALL_DEADLINE_MILLIS, MIN_MAX_DEPLOYMENT_LOCATORS_PER_QUERY, MIN_MAX_RETRY_ATTEMPTS,
    MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
    SeederMapDiscoverySettingField, SeederMapDiscoverySettingsJsonStrategy,
    SeederMapDiscoverySettingsRegressionCase, SeederMapDiscoverySettingsSchemaVersion,
};
use super::mock::{
    SeederMapDiscoverySettingsJsonOverrides, SeederMapDiscoverySettingsRegressionCaseOverrides,
    build_seeder_map_discovery_settings_regression_case,
    build_valid_seeder_map_discovery_settings_json,
};

fn arb_settlement_tier() -> BoxedStrategy<SettlementTierIdentifier> {
    prop::sample::select(SettlementTierIdentifier::ALL.to_vec()).boxed()
}

fn arb_candidate_limit() -> BoxedStrategy<DiscoveryPerSourceCandidateLimit> {
    let min_u16 = u16::try_from(MIN_CANDIDATES_PER_SOURCE_LIMIT).unwrap_or(1);
    let max_u16 = u16::try_from(MAX_CANDIDATES_PER_SOURCE_LIMIT).unwrap_or(256);
    (min_u16..=max_u16)
        .prop_map(move |value| {
            if value == max_u16 {
                DiscoveryPerSourceCandidateLimit::MAX
            } else {
                let byte = u8::try_from(value).unwrap_or(1);
                let limit = NonZeroU8::new(byte).unwrap_or(NonZeroU8::MIN);
                DiscoveryPerSourceCandidateLimit::from_non_zero_u8(
                    NonZeroU8PerSourceCandidateLimitParams { limit },
                )
            }
        })
        .boxed()
}

/// Deterministic `proptest` strategy emitting valid Layer-2 `seeder_map` discovery settings JSON objects across all settlement tiers, locator limits, candidate limits, deadlines, retry backoffs, and optional-field omission masks.
pub fn arb_valid_seeder_map_discovery_settings_json() -> SeederMapDiscoverySettingsJsonStrategy {
    (
        MIN_MAX_DEPLOYMENT_LOCATORS_PER_QUERY..=MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY,
        arb_settlement_tier(),
        arb_candidate_limit(),
        MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS,
        (MIN_RETRY_INITIAL_BACKOFF_MILLIS..=MAX_RETRY_INITIAL_BACKOFF_MILLIS).prop_flat_map(
            |initial| {
                let floor = initial.max(MIN_RETRY_BACKOFF_CEILING_MILLIS);
                (Just(initial), floor..=MAX_RETRY_BACKOFF_CEILING_MILLIS)
            },
        ),
        MIN_MAX_RETRY_ATTEMPTS..=MAX_MAX_RETRY_ATTEMPTS,
        any::<[bool; 8]>(),
    )
        .prop_map(
            |(
                locators,
                tier,
                candidates,
                deadline,
                (initial_backoff, ceiling_backoff),
                retries,
                keep,
            )| {
                let full = build_valid_seeder_map_discovery_settings_json(
                    SeederMapDiscoverySettingsJsonOverrides {
                        schema_version: Some(SeederMapDiscoverySettingsSchemaVersion::V1),
                        max_deployment_locators_per_query: Some(locators),
                        minimum_settlement_tier: Some(tier),
                        max_candidates_per_query: Some(candidates),
                        call_deadline_millis: Some(deadline),
                        retry_initial_backoff_millis: Some(initial_backoff),
                        retry_backoff_ceiling_millis: Some(ceiling_backoff),
                        max_retry_attempts: Some(retries),
                    },
                );
                let Value::Object(mut map) = full else {
                    return full;
                };
                for (index, &field) in SeederMapDiscoverySettingField::ALL.iter().enumerate() {
                    let include = keep.get(index).copied().unwrap_or(true);
                    if !include {
                        map.remove(field.name());
                    }
                }
                // If omitting one of the backoff fields created an inversion against the default, keep both fields explicit.
                let has_initial = map
                    .contains_key(SeederMapDiscoverySettingField::RetryInitialBackoffMillis.name());
                let has_ceiling = map
                    .contains_key(SeederMapDiscoverySettingField::RetryBackoffCeilingMillis.name());
                if has_initial != has_ceiling {
                    map.insert(
                        SeederMapDiscoverySettingField::RetryInitialBackoffMillis
                            .name()
                            .to_owned(),
                        Value::from(initial_backoff),
                    );
                    map.insert(
                        SeederMapDiscoverySettingField::RetryBackoffCeilingMillis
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

fn arb_non_object_root() -> SeederMapDiscoverySettingsJsonStrategy {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::from),
        "[a-z0-9_]{0,16}".prop_map(Value::String),
        prop::collection::vec(Just(Value::Null), 0..=4).prop_map(Value::Array),
    ]
    .boxed()
}

fn arb_oversized_document() -> SeederMapDiscoverySettingsJsonStrategy {
    (1_usize..=128_usize)
        .prop_map(|extra| {
            let len = MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(extra);
            let mut map = Map::new();
            map.insert(
                SeederMapDiscoverySettingField::SchemaVersion
                    .name()
                    .to_owned(),
                Value::String("a".repeat(len)),
            );
            Value::Object(map)
        })
        .boxed()
}

fn arb_excess_keys_document() -> SeederMapDiscoverySettingsJsonStrategy {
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

fn arb_unknown_key_document() -> SeederMapDiscoverySettingsJsonStrategy {
    "[a-z]{1,12}_extra"
        .prop_map(|unknown_key| {
            let mut map = Map::new();
            map.insert(unknown_key, Value::from(1_u64));
            Value::Object(map)
        })
        .boxed()
}

fn arb_wrong_field_type_document() -> SeederMapDiscoverySettingsJsonStrategy {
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
    let string_fields = prop::sample::select(vec![
        SeederMapDiscoverySettingField::SchemaVersion,
        SeederMapDiscoverySettingField::MinimumSettlementTier,
    ]);
    let numeric_fields = prop::sample::select(vec![
        SeederMapDiscoverySettingField::MaxDeploymentLocatorsPerQuery,
        SeederMapDiscoverySettingField::MaxCandidatesPerQuery,
        SeederMapDiscoverySettingField::CallDeadlineMillis,
        SeederMapDiscoverySettingField::RetryInitialBackoffMillis,
        SeederMapDiscoverySettingField::RetryBackoffCeilingMillis,
        SeederMapDiscoverySettingField::MaxRetryAttempts,
    ]);
    prop_oneof![
        (string_fields, wrong_for_string).prop_map(|(field, bad_value)| {
            let mut map = Map::new();
            map.insert(field.name().to_owned(), bad_value);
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

fn arb_unknown_enum_value_document() -> SeederMapDiscoverySettingsJsonStrategy {
    prop_oneof![
        "v[2-9]|legacy|v0|".prop_map(|version| {
            let mut map = Map::new();
            map.insert(
                SeederMapDiscoverySettingField::SchemaVersion
                    .name()
                    .to_owned(),
                Value::String(version),
            );
            Value::Object(map)
        }),
        "pending|finalized|optimistic|unconfirmed|".prop_map(|tier| {
            let mut map = Map::new();
            map.insert(
                SeederMapDiscoverySettingField::MinimumSettlementTier
                    .name()
                    .to_owned(),
                Value::String(tier),
            );
            Value::Object(map)
        }),
    ]
    .boxed()
}

fn arb_out_of_bounds_document() -> SeederMapDiscoverySettingsJsonStrategy {
    let locator_hi_lo = u64::from(MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY).saturating_add(1);
    let locator_hi_hi = u64::from(u8::MAX);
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
        prop_oneof![Just(0_u64), locator_hi_lo..=locator_hi_hi].prop_map(|value| {
            let mut map = Map::new();
            map.insert(
                SeederMapDiscoverySettingField::MaxDeploymentLocatorsPerQuery
                    .name()
                    .to_owned(),
                Value::from(value),
            );
            Value::Object(map)
        }),
        prop_oneof![Just(0_u64), max_cand_plus_one..=max_cand_hi].prop_map(|value| {
            let mut map = Map::new();
            map.insert(
                SeederMapDiscoverySettingField::MaxCandidatesPerQuery
                    .name()
                    .to_owned(),
                Value::from(value),
            );
            Value::Object(map)
        }),
        prop_oneof![0_u64..=deadline_low_hi, deadline_hi_lo..=deadline_hi_hi].prop_map(|value| {
            let mut map = Map::new();
            map.insert(
                SeederMapDiscoverySettingField::CallDeadlineMillis
                    .name()
                    .to_owned(),
                Value::from(value),
            );
            Value::Object(map)
        }),
        prop_oneof![0_u64..=initial_low_hi, initial_hi_lo..=initial_hi_hi].prop_map(|value| {
            let mut map = Map::new();
            map.insert(
                SeederMapDiscoverySettingField::RetryInitialBackoffMillis
                    .name()
                    .to_owned(),
                Value::from(value),
            );
            Value::Object(map)
        }),
        prop_oneof![0_u64..=ceiling_low_hi, ceiling_hi_lo..=ceiling_hi_hi].prop_map(|value| {
            let mut map = Map::new();
            map.insert(
                SeederMapDiscoverySettingField::RetryBackoffCeilingMillis
                    .name()
                    .to_owned(),
                Value::from(value),
            );
            Value::Object(map)
        }),
        (retry_hi_lo..=retry_hi_hi).prop_map(|value| {
            let mut map = Map::new();
            map.insert(
                SeederMapDiscoverySettingField::MaxRetryAttempts
                    .name()
                    .to_owned(),
                Value::from(value),
            );
            Value::Object(map)
        }),
    ]
    .boxed()
}

fn arb_inverted_backoff_document() -> SeederMapDiscoverySettingsJsonStrategy {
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
                SeederMapDiscoverySettingField::RetryInitialBackoffMillis
                    .name()
                    .to_owned(),
                Value::from(initial),
            );
            map.insert(
                SeederMapDiscoverySettingField::RetryBackoffCeilingMillis
                    .name()
                    .to_owned(),
                Value::from(ceiling),
            );
            Value::Object(map)
        })
        .boxed()
}

/// Shrinking `proptest` generator emitting malformed untrusted Layer-2 `seeder_map` discovery settings JSON documents across every declared refusal class.
pub fn arb_malformed_seeder_map_discovery_settings_json() -> SeederMapDiscoverySettingsJsonStrategy
{
    prop_oneof![
        arb_non_object_root(),
        arb_oversized_document(),
        arb_excess_keys_document(),
        arb_unknown_key_document(),
        arb_wrong_field_type_document(),
        arb_unknown_enum_value_document(),
        arb_out_of_bounds_document(),
        arb_inverted_backoff_document(),
    ]
    .boxed()
}

/// Returns the persisted regression fixtures replayed by unit tests and `fuzz/fuzz_targets/settings.rs`.
#[must_use]
pub fn seeder_map_discovery_settings_regression_cases()
-> Vec<SeederMapDiscoverySettingsRegressionCase> {
    let oversized_string = format!(r#"{{"schema_version":"{}"}}"#, "v".repeat(65));
    let oversized_document = format!(r#"{{"schema_version":"{}"}}"#, "v".repeat(4_097));
    let excess_keys_document = r#"{"k0":1,"k1":1,"k2":1,"k3":1,"k4":1,"k5":1,"k6":1,"k7":1,"k8":1,"k9":1,"k10":1,"k11":1,"k12":1,"k13":1,"k14":1,"k15":1,"k16":1}"#;

    vec![
        build_seeder_map_discovery_settings_regression_case(
            SeederMapDiscoverySettingsRegressionCaseOverrides {
                name: Some("non_object_array_root"),
                raw_json_bytes: Some(b"[]".to_vec()),
            },
        ),
        build_seeder_map_discovery_settings_regression_case(
            SeederMapDiscoverySettingsRegressionCaseOverrides {
                name: Some("oversized_document_exceeds_4096_bytes"),
                raw_json_bytes: Some(oversized_document.into_bytes()),
            },
        ),
        build_seeder_map_discovery_settings_regression_case(
            SeederMapDiscoverySettingsRegressionCaseOverrides {
                name: Some("seventeen_top_level_keys_exceeds_limit"),
                raw_json_bytes: Some(excess_keys_document.as_bytes().to_vec()),
            },
        ),
        build_seeder_map_discovery_settings_regression_case(
            SeederMapDiscoverySettingsRegressionCaseOverrides {
                name: Some("unknown_key_refused"),
                raw_json_bytes: Some(br#"{"undeclared_flag":true}"#.to_vec()),
            },
        ),
        build_seeder_map_discovery_settings_regression_case(
            SeederMapDiscoverySettingsRegressionCaseOverrides {
                name: Some("oversized_schema_version_string_65_bytes"),
                raw_json_bytes: Some(oversized_string.into_bytes()),
            },
        ),
        build_seeder_map_discovery_settings_regression_case(
            SeederMapDiscoverySettingsRegressionCaseOverrides {
                name: Some("negative_call_deadline_wrong_type"),
                raw_json_bytes: Some(br#"{"call_deadline_millis":-10}"#.to_vec()),
            },
        ),
        build_seeder_map_discovery_settings_regression_case(
            SeederMapDiscoverySettingsRegressionCaseOverrides {
                name: Some("unsupported_schema_version_v2"),
                raw_json_bytes: Some(br#"{"schema_version":"v2"}"#.to_vec()),
            },
        ),
        build_seeder_map_discovery_settings_regression_case(
            SeederMapDiscoverySettingsRegressionCaseOverrides {
                name: Some("unknown_minimum_settlement_tier_finalized"),
                raw_json_bytes: Some(br#"{"minimum_settlement_tier":"finalized"}"#.to_vec()),
            },
        ),
        build_seeder_map_discovery_settings_regression_case(
            SeederMapDiscoverySettingsRegressionCaseOverrides {
                name: Some("deployment_locator_limit_zero_out_of_bounds"),
                raw_json_bytes: Some(br#"{"max_deployment_locators_per_query":0}"#.to_vec()),
            },
        ),
        build_seeder_map_discovery_settings_regression_case(
            SeederMapDiscoverySettingsRegressionCaseOverrides {
                name: Some("deployment_locator_limit_17_out_of_bounds"),
                raw_json_bytes: Some(br#"{"max_deployment_locators_per_query":17}"#.to_vec()),
            },
        ),
        build_seeder_map_discovery_settings_regression_case(
            SeederMapDiscoverySettingsRegressionCaseOverrides {
                name: Some("candidate_limit_zero_out_of_bounds"),
                raw_json_bytes: Some(br#"{"max_candidates_per_query":0}"#.to_vec()),
            },
        ),
        build_seeder_map_discovery_settings_regression_case(
            SeederMapDiscoverySettingsRegressionCaseOverrides {
                name: Some("candidate_limit_257_out_of_bounds"),
                raw_json_bytes: Some(br#"{"max_candidates_per_query":257}"#.to_vec()),
            },
        ),
        build_seeder_map_discovery_settings_regression_case(
            SeederMapDiscoverySettingsRegressionCaseOverrides {
                name: Some("call_deadline_99_below_min"),
                raw_json_bytes: Some(br#"{"call_deadline_millis":99}"#.to_vec()),
            },
        ),
        build_seeder_map_discovery_settings_regression_case(
            SeederMapDiscoverySettingsRegressionCaseOverrides {
                name: Some("retry_attempts_9_above_max"),
                raw_json_bytes: Some(br#"{"max_retry_attempts":9}"#.to_vec()),
            },
        ),
        build_seeder_map_discovery_settings_regression_case(
            SeederMapDiscoverySettingsRegressionCaseOverrides::default(),
        ),
    ]
}
