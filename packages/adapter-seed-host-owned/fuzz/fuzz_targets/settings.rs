//! Coverage-guided `libfuzzer-sys` fuzz target for `adapter_seed_host_owned::settings` untrusted JSON configuration admission (`XA-01`, `SW-05@v2`, `ST-06`, `RO-07`).
//!
//! Configuration: `-max_len=65536 -runs=100000 -max_total_time=60` (bounded raw JSON intake with explicit run count and duration; run by the orchestrate role at configured cadence).

#![no_main]

use std::sync::Once;

use adapter_seed_host_owned::settings::{
    AdmitOwnedSeedHostSettingsDepsOverrides, AdmitOwnedSeedHostSettingsParamsOverrides,
    BandwidthLimitMode, CiphertextStoreRoot, CiphertextStoreRootConstructorParams,
    IdleCpuLimitMode, OwnedSeedHostSettingsDomain, OwnedSeedHostSettingsField,
    OwnedSeedHostSettingsSchemaVersion, ScheduleDayOfWeek, admit_owned_seed_host_settings,
    build_admit_owned_seed_host_settings_deps, build_admit_owned_seed_host_settings_params,
    malformed_owned_seed_host_settings_document_strategy,
    owned_seed_host_settings_document_strategy, owned_seed_host_settings_regression_fixtures,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_FUZZ_INPUT_BYTES: usize = 65_536;
const FUZZ_PROPTEST_CASES: u32 = 1;

static CORPUS_WARMUP: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x5A_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn exercise_direct_boundary_intakes(data: &[u8]) {
    let deps = build_admit_owned_seed_host_settings_deps(AdmitOwnedSeedHostSettingsDepsOverrides {});
    let params = build_admit_owned_seed_host_settings_params(
        AdmitOwnedSeedHostSettingsParamsOverrides::default(),
    );

    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        let _ = admit_owned_seed_host_settings(&deps, params, value);
    }

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = OwnedSeedHostSettingsDomain::try_from_name(text);
        let _ = OwnedSeedHostSettingsSchemaVersion::try_from_name(text);
        let _ = OwnedSeedHostSettingsField::try_from_name(text);
        let _ = ScheduleDayOfWeek::try_from_name(text);
        let _ = BandwidthLimitMode::try_from_name(text);
        let _ = IdleCpuLimitMode::try_from_name(text);
        let _ = CiphertextStoreRoot::try_new(CiphertextStoreRootConstructorParams {
            path: text.to_owned(),
        });
    }

    if let Some(&first_byte) = data.first() {
        let _ = OwnedSeedHostSettingsDomain::try_from_wire_code(first_byte);
        let _ = OwnedSeedHostSettingsSchemaVersion::try_from_wire_code(first_byte);
        let _ = OwnedSeedHostSettingsField::try_from_wire_code(first_byte);
        let _ = ScheduleDayOfWeek::try_from_wire_code(first_byte);
        let _ = BandwidthLimitMode::try_from_wire_code(first_byte);
        let _ = IdleCpuLimitMode::try_from_wire_code(first_byte);
    }
}

fn exercise_seeded_generators(seed: &[u8; 32]) {
    let deps = build_admit_owned_seed_host_settings_deps(AdmitOwnedSeedHostSettingsDepsOverrides {});
    let params = build_admit_owned_seed_host_settings_params(
        AdmitOwnedSeedHostSettingsParamsOverrides::default(),
    );
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: FUZZ_PROPTEST_CASES,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );

    if let Ok(tree) = owned_seed_host_settings_document_strategy().new_tree(&mut runner) {
        assert!(admit_owned_seed_host_settings(&deps, params.clone(), tree.current()).is_ok());
    }
    if let Ok(tree) = malformed_owned_seed_host_settings_document_strategy().new_tree(&mut runner) {
        assert!(admit_owned_seed_host_settings(&deps, params, tree.current()).is_err());
    }
}

fuzz_target!(|data: &[u8]| {
    CORPUS_WARMUP.call_once(|| {
        let deps =
            build_admit_owned_seed_host_settings_deps(AdmitOwnedSeedHostSettingsDepsOverrides {});
        let params = build_admit_owned_seed_host_settings_params(
            AdmitOwnedSeedHostSettingsParamsOverrides::default(),
        );
        for fixture in owned_seed_host_settings_regression_fixtures() {
            assert!(admit_owned_seed_host_settings(&deps, params.clone(), fixture).is_err());
        }
    });

    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    exercise_direct_boundary_intakes(bounded);
    let seed = derive_seed_32(bounded);
    exercise_seeded_generators(&seed);
});
