//! Coverage-guided `libfuzzer-sys` fuzz target for `concrete_install_stage::settings` (`XA-01`), exercising strictly the public surface (`Settings::admit_json_bytes`, `Settings::admit_json_value`, `ServiceElevationPolicy::try_from_name`), seeded from `arb_valid_settings_json_bytes`, `arb_malformed_settings_json_bytes`, and `SETTINGS_REGRESSION_CASES`.
//!
//! Configuration: `-max_len=16448 -max_total_time=60 -runs=100000` (bounded per-input length covering `MAX_SETTINGS_JSON_BYTES` plus ceiling-overflow headroom and explicit run/time ceiling).

#![no_main]

use std::sync::Once;

use concrete_install_stage::settings::{
    MAX_SETTINGS_JSON_BYTES, MIN_INSTALL_ARTIFACT_BYTES, SETTINGS_REGRESSION_CASES,
    SETTINGS_SCHEMA_VERSION, ServiceElevationPolicy, Settings, arb_malformed_settings_json_bytes,
    arb_valid_settings_json_bytes,
};
use install_stage_port::declaration::{
    IdentityOnboardingMode, InstallOperatingMode, InstallStoreRootKind,
    MAX_ACTIVE_PROBE_TIMEOUT_MILLIS, MAX_CHECKPOINT_LEASE_TTL_MILLIS,
    MIN_ACTIVE_PROBE_TIMEOUT_MILLIS, MIN_CHECKPOINT_LEASE_TTL_MILLIS, StorePermissionScope,
};
use install_stage_port::port::MAX_INSTALL_ARTIFACT_BYTES;
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_FUZZ_INPUT_BYTES: usize = MAX_SETTINGS_JSON_BYTES.saturating_add(64);
static REGRESSION_REPLAY_ONCE: Once = Once::new();

fn assert_settings_invariants(settings: &Settings) {
    assert_eq!(settings.schema_version(), SETTINGS_SCHEMA_VERSION);
    assert!(
        (MIN_ACTIVE_PROBE_TIMEOUT_MILLIS..=MAX_ACTIVE_PROBE_TIMEOUT_MILLIS)
            .contains(&settings.active_probe_timeout_millis())
    );
    assert!(
        (MIN_CHECKPOINT_LEASE_TTL_MILLIS..=MAX_CHECKPOINT_LEASE_TTL_MILLIS)
            .contains(&settings.checkpoint_lease_ttl_millis())
    );
    assert!(
        (MIN_INSTALL_ARTIFACT_BYTES..=MAX_INSTALL_ARTIFACT_BYTES)
            .contains(&settings.max_install_artifact_bytes())
    );
    assert_eq!(
        settings.default_operating_mode() == InstallOperatingMode::CacheOnly,
        settings.default_identity_onboarding() == IdentityOnboardingMode::DisabledCacheOnly
    );
    assert_eq!(
        settings.default_store_root_layout().root_scopes().len(),
        InstallStoreRootKind::ALL.len()
    );
    for root in InstallStoreRootKind::ALL {
        assert!(
            settings
                .default_store_root_layout()
                .root_scopes()
                .contains_key(&root)
        );
    }
    if settings.service_elevation_policy() == ServiceElevationPolicy::RequireUserServiceOnly {
        for root in InstallStoreRootKind::ALL {
            assert_eq!(
                settings.default_store_root_layout().root_scopes().get(&root),
                Some(&StorePermissionScope::CurrentPrincipalOnly)
            );
        }
        assert_eq!(
            settings.default_store_root_layout().ipc_endpoint_scope(),
            StorePermissionScope::CurrentPrincipalOnly
        );
    }
}

fn replay_persisted_regressions_once() {
    REGRESSION_REPLAY_ONCE.call_once(|| {
        let baseline = Settings::admit_json_bytes(b"{}");
        assert_eq!(baseline, Ok(Settings::defaults()));
        for raw_json in SETTINGS_REGRESSION_CASES {
            let outcome = Settings::admit_json_bytes(raw_json);
            assert!(outcome.is_err());
        }
    });
}

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x5A_u8; 32];
    for (index, &byte) in data.iter().enumerate() {
        let slot = index.checked_rem(32).unwrap_or(0);
        if let Some(target) = seed.get_mut(slot) {
            *target ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

fn exercise_seeded_strategies(seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    if let Ok(tree) = arb_valid_settings_json_bytes().new_tree(&mut runner) {
        let valid_bytes = tree.current();
        let first = Settings::admit_json_bytes(&valid_bytes);
        let second = Settings::admit_json_bytes(&valid_bytes);
        assert_eq!(first, second);
        if let Ok(settings) = first {
            assert_settings_invariants(&settings);
        }
    }
    if let Ok(tree) = arb_malformed_settings_json_bytes().new_tree(&mut runner) {
        let malformed_bytes = tree.current();
        let outcome = Settings::admit_json_bytes(&malformed_bytes);
        assert!(outcome.is_err());
        if let Err(refusal) = outcome {
            assert!(!refusal.to_string().is_empty());
        }
    }
}

fuzz_target!(|data: &[u8]| {
    replay_persisted_regressions_once();
    let bounded = match data.get(..MAX_FUZZ_INPUT_BYTES) {
        Some(prefix) => prefix,
        None => data,
    };

    let seed = derive_seed_32(bounded);
    exercise_seeded_strategies(&seed);

    let first = Settings::admit_json_bytes(bounded);
    let second = Settings::admit_json_bytes(bounded);
    assert_eq!(first, second);
    match first {
        Ok(settings) => {
            assert!(bounded.len() <= MAX_SETTINGS_JSON_BYTES);
            assert_settings_invariants(&settings);
        }
        Err(refusal) => {
            assert!(!refusal.to_string().is_empty());
        }
    }

    if let Ok(text) = std::str::from_utf8(bounded) {
        let policy_first = ServiceElevationPolicy::try_from_name(text);
        let policy_second = ServiceElevationPolicy::try_from_name(text);
        assert_eq!(policy_first, policy_second);
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
            let val_first = Settings::admit_json_value(&value);
            let val_second = Settings::admit_json_value(&value);
            assert_eq!(val_first, val_second);
            if let Ok(settings) = val_first {
                assert_settings_invariants(&settings);
            }
        }
    }
});
