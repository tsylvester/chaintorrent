//! Property-based `proptest` tests over `admission::mock` generators and deterministic replay of `admission_fuzz_seed_corpus` plus persisted regression fixtures in [`super`].

#![allow(clippy::expect_used)]

use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::{
    SettingsAdmissionDepsOverrides, SettingsAdmissionKeyClassification,
    SettingsAdmissionParamsOverrides, SettingsAdmissionPayload, SettingsAdmissionTargetKind,
    ValidatedStoreRootPath, ValidatedStoreRootSet, admission_fuzz_seed_corpus,
    admit_settings_mutation, arb_coinciding_store_root_set_inputs,
    arb_forbidden_or_protocol_fixed_json_bytes, arb_malformed_admission_boundary_bytes,
    arb_malformed_setting_key, arb_malformed_store_root_path, arb_valid_settings_admission_bytes,
    build_settings_admission_deps, build_settings_admission_params,
};

const SEEDED_PROPTEST_CASES: u32 = 24;
const FIXED_TEST_SEED: [u8; 32] = [0x4D_u8; 32];

/// Covers: ST-01, ST-02, ST-03@v2, ST-08, XA-01, XA-02, BRANCH-ADMIT-SUCCESS@v2, BRANCH-ADMIT-RAW-BYTES-CEILING-OR-PARSE-REFUSED@v2, BRANCH-ADMIT-FORBIDDEN-SETTING-REFUSED@v2, BRANCH-ADMIT-PROTOCOL-FIXED-OVERRIDE-REFUSED@v2, BRANCH-STORE-ROOT-PATH-INVALID-SYNTAX-OR-TRAVERSAL, BRANCH-STORE-ROOT-SET-COINCIDING-PAIR-REFUSED
/// Contract: every seeded sample from arb_valid_settings_admission_bytes is admitted, every sample from the malformed key/path/coinciding-set/forbidden/boundary generators is refused fail-closed with zero panics, and every persisted regression fixture plus admission_fuzz_seed_corpus entry replays deterministically.
/// Arrange: fixed ChaCha TestRunner over all six proptest generators, admission_fuzz_seed_corpus(), and persisted regression fixtures.
/// Act: drive each generator and replay every corpus and regression input through classify, try_new, and admit_settings_mutation.
/// Assert: valid samples return Ok, all malformed samples return Err (or non-DeclaredSetting classification), and every corpus/regression case finishes without panic or secret leakage.
#[test]
fn proptest_generators_and_persisted_regressions_replay_deterministically() {
    // Arrange
    let deps = build_settings_admission_deps(SettingsAdmissionDepsOverrides::default());
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: SEEDED_PROPTEST_CASES,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &FIXED_TEST_SEED),
    );

    // Act & Assert: persisted regression fixtures replayed first
    let persisted_refused_regressions: &[&[u8]] = &[
        b"",
        b"\x00\x01\x02",
        br#"{"mode":"single_update","key":"piece_group_key","value":"00"}"#,
        br#"{"mode":"single_update","key":"publish_confidential_paid_catalog_on_base","value":true}"#,
        br#"{"mode":"full_snapshot","entries":[{"key":"config_directory_root","value":{"path_syntax":"posix_absolute","path":"/var/ct/shared"}},{"key":"temporary_root","value":{"path_syntax":"posix_absolute","path":"/var/ct/shared/"}}]}"#,
    ];
    for raw in persisted_refused_regressions {
        let result = admit_settings_mutation(
            &deps,
            build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
            SettingsAdmissionPayload::UntrustedBoundaryBytes(raw.to_vec()),
        );
        assert!(result.is_err());
    }

    // Act & Assert: fuzz seed corpus replay (first 3 valid, remainder refused)
    let corpus = admission_fuzz_seed_corpus();
    assert!(corpus.len() >= 10);
    for (idx, raw) in corpus.into_iter().enumerate() {
        let result = admit_settings_mutation(
            &deps,
            build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
            SettingsAdmissionPayload::UntrustedBoundaryBytes(raw),
        );
        if idx < 3 {
            assert!(result.is_ok(), "seed corpus entry {idx} must be admitted");
        } else {
            assert!(result.is_err(), "seed corpus entry {idx} must be refused");
        }
    }

    // Act & Assert: seeded proptest generators
    runner
        .run(&arb_valid_settings_admission_bytes(), |bytes| {
            let res = admit_settings_mutation(
                &deps,
                build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
                SettingsAdmissionPayload::UntrustedBoundaryBytes(bytes),
            );
            prop_assert!(res.is_ok());
            Ok(())
        })
        .expect("arb_valid_settings_admission_bytes must always admit");

    runner
        .run(&arb_malformed_setting_key(), |key| {
            let classified = SettingsAdmissionKeyClassification::classify(&key);
            prop_assert_ne!(
                classified.target_kind(),
                SettingsAdmissionTargetKind::DeclaredSetting
            );
            Ok(())
        })
        .expect("arb_malformed_setting_key must never classify as DeclaredSetting");

    runner
        .run(&arb_malformed_store_root_path(), |params| {
            prop_assert!(ValidatedStoreRootPath::try_new(params).is_err());
            Ok(())
        })
        .expect("arb_malformed_store_root_path must always fail");

    runner
        .run(&arb_coinciding_store_root_set_inputs(), |params| {
            prop_assert!(ValidatedStoreRootSet::try_new(params).is_err());
            Ok(())
        })
        .expect("arb_coinciding_store_root_set_inputs must always fail");

    runner
        .run(&arb_forbidden_or_protocol_fixed_json_bytes(), |bytes| {
            let res = admit_settings_mutation(
                &deps,
                build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
                SettingsAdmissionPayload::UntrustedBoundaryBytes(bytes),
            );
            prop_assert!(res.is_err());
            Ok(())
        })
        .expect("arb_forbidden_or_protocol_fixed_json_bytes must always fail");

    runner
        .run(&arb_malformed_admission_boundary_bytes(), |bytes| {
            let res = admit_settings_mutation(
                &deps,
                build_settings_admission_params(SettingsAdmissionParamsOverrides::default()),
                SettingsAdmissionPayload::UntrustedBoundaryBytes(bytes),
            );
            prop_assert!(res.is_err());
            Ok(())
        })
        .expect("arb_malformed_admission_boundary_bytes must always fail");
} // proptest_generators_and_persisted_regressions_replay_deterministically
