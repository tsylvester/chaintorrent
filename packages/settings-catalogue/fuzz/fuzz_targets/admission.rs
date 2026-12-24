//! Coverage-guided `libfuzzer-sys` fuzz target for `settings_catalogue::admission` untrusted boundary intakes (`ST-01`, `ST-02`, `ST-03`, `ST-08`, `XA-01`, `XA-02`).
//!
//! Configuration: `-max_len=65536 -runs=100000 -max_total_time=60` (bounded to `MAX_RAW_ADMISSION_INPUT_BYTES` with explicit run count and duration; run by the orchestrate role at configured cadence).

#![no_main]

use std::sync::Once;

use libfuzzer_sys::fuzz_target;
use platform_paths_port::declaration::{PathSyntaxKind, StoreRootKind};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use settings_catalogue::admission::{
    MAX_RAW_ADMISSION_INPUT_BYTES, SettingsAdmissionDepsOverrides,
    SettingsAdmissionKeyClassification, SettingsAdmissionParamsOverrides, SettingsAdmissionPayload,
    SettingsAdmissionTargetKind, ValidatedHttpsEndpointUrl,
    ValidatedHttpsEndpointUrlConstructorParams, ValidatedLoopbackHttpUrl,
    ValidatedLoopbackHttpUrlConstructorParams, ValidatedServiceEndpointUrl,
    ValidatedServiceEndpointUrlConstructorParams, ValidatedStoreRootPath,
    ValidatedStoreRootPathConstructorParams, ValidatedStoreRootSet, admit_settings_mutation,
    admission_fuzz_seed_corpus, arb_coinciding_store_root_set_inputs,
    arb_forbidden_or_protocol_fixed_json_bytes, arb_malformed_admission_boundary_bytes,
    arb_malformed_setting_key, arb_malformed_store_root_path, arb_valid_settings_admission_bytes,
    build_settings_admission_deps, build_settings_admission_params,
};
use settings_catalogue::declaration::SettingIdentifier;

const MAX_FUZZ_INPUT_BYTES: usize = MAX_RAW_ADMISSION_INPUT_BYTES;
const FUZZ_PROPTEST_CASES: u32 = 1;

static CORPUS_WARMUP: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x3C_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn exercise_direct_boundary_intakes(data: &[u8]) {
    let deps = build_settings_admission_deps(SettingsAdmissionDepsOverrides::default());
    let _ = admit_settings_mutation(
        &deps,
        build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
        SettingsAdmissionPayload::UntrustedBoundaryBytes(data.to_vec()),
    );

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = SettingsAdmissionKeyClassification::classify(text);
        for syntax in PathSyntaxKind::ALL {
            let _ = ValidatedStoreRootPath::try_new(ValidatedStoreRootPathConstructorParams {
                store_root: StoreRootKind::PlaintextCas,
                path_syntax: syntax,
                raw_path: text.to_owned(),
            });
        }
        let _ = ValidatedHttpsEndpointUrl::try_new(ValidatedHttpsEndpointUrlConstructorParams {
            setting: SettingIdentifier::ChainArchiveEndpoint,
            raw_url: text.to_owned(),
        });
        let _ = ValidatedLoopbackHttpUrl::try_new(ValidatedLoopbackHttpUrlConstructorParams {
            setting: SettingIdentifier::SeedHostRqbitHttpEndpoint,
            raw_url: text.to_owned(),
        });
        let _ = ValidatedServiceEndpointUrl::try_new(ValidatedServiceEndpointUrlConstructorParams {
            setting: SettingIdentifier::SeedHostRqbitHttpEndpoint,
            raw_url: text.to_owned(),
        });
    }
}

fn exercise_seeded_generators(seed: &[u8; 32]) {
    let deps = build_settings_admission_deps(SettingsAdmissionDepsOverrides::default());
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: FUZZ_PROPTEST_CASES,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );

    if let Ok(tree) = arb_valid_settings_admission_bytes().new_tree(&mut runner) {
        assert!(
            admit_settings_mutation(
                &deps,
                build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
                SettingsAdmissionPayload::UntrustedBoundaryBytes(tree.current()),
            )
            .is_ok()
        );
    }
    if let Ok(tree) = arb_malformed_setting_key().new_tree(&mut runner) {
        let key = tree.current();
        assert_ne!(
            SettingsAdmissionKeyClassification::classify(&key).target_kind(),
            SettingsAdmissionTargetKind::DeclaredSetting
        );
    }
    if let Ok(tree) = arb_malformed_store_root_path().new_tree(&mut runner) {
        assert!(ValidatedStoreRootPath::try_new(tree.current()).is_err());
    }
    if let Ok(tree) = arb_coinciding_store_root_set_inputs().new_tree(&mut runner) {
        assert!(ValidatedStoreRootSet::try_new(tree.current()).is_err());
    }
    if let Ok(tree) = arb_forbidden_or_protocol_fixed_json_bytes().new_tree(&mut runner) {
        assert!(
            admit_settings_mutation(
                &deps,
                build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
                SettingsAdmissionPayload::UntrustedBoundaryBytes(tree.current()),
            )
            .is_err()
        );
    }
    if let Ok(tree) = arb_malformed_admission_boundary_bytes().new_tree(&mut runner) {
        assert!(
            admit_settings_mutation(
                &deps,
                build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
                SettingsAdmissionPayload::UntrustedBoundaryBytes(tree.current()),
            )
            .is_err()
        );
    }
}

fuzz_target!(|data: &[u8]| {
    CORPUS_WARMUP.call_once(|| {
        let deps = build_settings_admission_deps(SettingsAdmissionDepsOverrides::default());
        for raw in admission_fuzz_seed_corpus() {
            let _ = admit_settings_mutation(
                &deps,
                build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
                SettingsAdmissionPayload::UntrustedBoundaryBytes(raw),
            );
        }
    });

    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    exercise_direct_boundary_intakes(bounded);
    let seed = derive_seed_32(bounded);
    exercise_seeded_generators(&seed);
});
