//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_discovery_seeder_map::settings` public and `test-support` untrusted JSON, closed-set, and operational-bound admissions (`XA-01`, `SW-02@v3`, `BS16@v2`, `BS20@v2`, `XA-10@v3`).
//!
//! Configuration: `-max_len=4096 -max_total_time=60 -runs=100000` (bounded per-input length and run/duration budget; seeded from `arb_malformed_seeder_map_discovery_settings_json`, with reduced failing inputs persisted as `SeederMapDiscoverySettingsRegressionCase` fixtures replayed by unit tests).

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_discovery_seeder_map::settings::{
    AdmitSeederMapDiscoverySettingsDepsOverrides, AdmitSeederMapDiscoverySettingsParamsOverrides,
    MAX_CALL_DEADLINE_MILLIS, MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY, MAX_MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_RETRY_INITIAL_BACKOFF_MILLIS,
    MAX_SETTINGS_DOCUMENT_BYTES, MIN_CALL_DEADLINE_MILLIS, MIN_MAX_DEPLOYMENT_LOCATORS_PER_QUERY,
    MIN_MAX_RETRY_ATTEMPTS, MIN_RETRY_BACKOFF_CEILING_MILLIS, MIN_RETRY_INITIAL_BACKOFF_MILLIS,
    SeederMapDiscoverySettingField, SeederMapDiscoverySettingsSchemaVersion,
    admit_seeder_map_discovery_settings, arb_malformed_seeder_map_discovery_settings_json,
    arb_valid_seeder_map_discovery_settings_json, build_admit_seeder_map_discovery_settings_deps,
    build_admit_seeder_map_discovery_settings_params,
    seeder_map_discovery_settings_regression_cases,
};
use discovery_port::declaration::{
    DiscoveryIdentifier, MAX_CANDIDATES_PER_SOURCE_LIMIT, MIN_CANDIDATES_PER_SOURCE_LIMIT,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::SettlementTierIdentifier;

static REGRESSION_REPLAY_ONCE: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xA7_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn replay_persisted_regressions_once() {
    REGRESSION_REPLAY_ONCE.call_once(|| {
        let deps = build_admit_seeder_map_discovery_settings_deps(
            AdmitSeederMapDiscoverySettingsDepsOverrides::default(),
        );
        let params = build_admit_seeder_map_discovery_settings_params(
            AdmitSeederMapDiscoverySettingsParamsOverrides::default(),
        );
        for case in seeder_map_discovery_settings_regression_cases() {
            if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&case.raw_json_bytes) {
                assert!(admit_seeder_map_discovery_settings(&deps, params, parsed).is_err());
            }
        }
    });
}

fn exercise_closed_identifiers(raw: &[u8]) {
    if let Ok(text) = std::str::from_utf8(raw) {
        assert_eq!(
            SeederMapDiscoverySettingsSchemaVersion::try_from_name(text),
            SeederMapDiscoverySettingsSchemaVersion::try_from(text),
        );
        assert_eq!(
            SeederMapDiscoverySettingField::try_from_name(text),
            SeederMapDiscoverySettingField::try_from(text),
        );
        assert_eq!(
            SettlementTierIdentifier::try_from_name(text),
            SettlementTierIdentifier::try_from(text),
        );
    }
}

fn exercise_json_admission(document: serde_json::Value) {
    let deps = build_admit_seeder_map_discovery_settings_deps(
        AdmitSeederMapDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_seeder_map_discovery_settings_params(
        AdmitSeederMapDiscoverySettingsParamsOverrides::default(),
    );
    match admit_seeder_map_discovery_settings(&deps, params, document) {
        Ok(settings) => {
            assert_eq!(settings.member_identifier(), DiscoveryIdentifier::SeederMap);
            assert_eq!(
                settings.schema_version(),
                SeederMapDiscoverySettingsSchemaVersion::V1
            );
            assert!(
                (MIN_MAX_DEPLOYMENT_LOCATORS_PER_QUERY..=MAX_MAX_DEPLOYMENT_LOCATORS_PER_QUERY)
                    .contains(&settings.max_deployment_locators_per_query())
            );
            assert!(
                (MIN_CANDIDATES_PER_SOURCE_LIMIT..=MAX_CANDIDATES_PER_SOURCE_LIMIT)
                    .contains(&settings.max_candidates_per_query().get())
            );
            assert!(
                (MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS)
                    .contains(&settings.call_deadline_millis())
            );
            assert!(
                (MIN_RETRY_INITIAL_BACKOFF_MILLIS..=MAX_RETRY_INITIAL_BACKOFF_MILLIS)
                    .contains(&settings.retry_initial_backoff_millis())
            );
            assert!(
                (MIN_RETRY_BACKOFF_CEILING_MILLIS..=MAX_RETRY_BACKOFF_CEILING_MILLIS)
                    .contains(&settings.retry_backoff_ceiling_millis())
            );
            assert!(
                settings.retry_backoff_ceiling_millis() >= settings.retry_initial_backoff_millis()
            );
            assert!(
                (MIN_MAX_RETRY_ATTEMPTS..=MAX_MAX_RETRY_ATTEMPTS)
                    .contains(&settings.max_retry_attempts())
            );
        }
        Err(refusal) => {
            assert!(!refusal.to_string().is_empty());
            assert!(refusal.source().is_none());
        }
    }
}

fn exercise_seeded_generators(seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let deps = build_admit_seeder_map_discovery_settings_deps(
        AdmitSeederMapDiscoverySettingsDepsOverrides::default(),
    );
    let params = build_admit_seeder_map_discovery_settings_params(
        AdmitSeederMapDiscoverySettingsParamsOverrides::default(),
    );
    if let Ok(tree) = arb_malformed_seeder_map_discovery_settings_json().new_tree(&mut runner) {
        assert!(admit_seeder_map_discovery_settings(&deps, params, tree.current()).is_err());
    }
    if let Ok(tree) = arb_valid_seeder_map_discovery_settings_json().new_tree(&mut runner) {
        assert!(admit_seeder_map_discovery_settings(&deps, params, tree.current()).is_ok());
    }
}

fuzz_target!(|data: &[u8]| {
    replay_persisted_regressions_once();
    let bounded = data.get(..MAX_SETTINGS_DOCUMENT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_generators(&seed);
    exercise_closed_identifiers(bounded);
    if let Ok(document) = serde_json::from_slice::<serde_json::Value>(bounded) {
        exercise_json_admission(document);
    }
});
