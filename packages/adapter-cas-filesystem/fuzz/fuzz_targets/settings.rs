//! Coverage-guided `libfuzzer-sys` fuzz target exercising `adapter_cas_filesystem::settings` public and `test-support` boundary intakes (`admit_filesystem_cas_settings_json_bytes` and `admit_filesystem_cas_settings_value`), bounded to `MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES` (`16_384`) and seeded from `malformed_filesystem_cas_settings_json_bytes_strategy` and `malformed_filesystem_cas_settings_value_strategy` (`XA-01`, `PR-04`, `PR-05`, `PR-06`).
//!
//! Configuration: `-max_len=16448 -max_total_time=60 -runs=100000` (bounded per-input length covering `MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES` plus ceiling-overflow headroom and bounded run/duration budget; reduced failing inputs are persisted into `FILESYSTEM_CAS_SETTINGS_REGRESSION_CASES`).

#![no_main]

use std::error::Error;
use std::sync::Once;

use adapter_cas_filesystem::settings::{
    FILESYSTEM_CAS_SETTINGS_REGRESSION_CASES, FilesystemCasJsonBytesAdmissionParamsOverrides,
    FilesystemCasJsonValueAdmissionParamsOverrides, FilesystemCasSettingsError,
    MAX_CAS_CALL_DEADLINE_MILLIS, MAX_CAS_MAX_CONCURRENT_COMMITS,
    MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT, MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES,
    MIN_CAS_CALL_DEADLINE_MILLIS, MIN_CAS_MAX_CONCURRENT_COMMITS,
    MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT, admit_filesystem_cas_settings_json_bytes,
    admit_filesystem_cas_settings_value, build_filesystem_cas_json_bytes_admission_params,
    build_filesystem_cas_json_value_admission_params,
    malformed_filesystem_cas_settings_json_bytes_strategy,
    malformed_filesystem_cas_settings_value_strategy,
};
use cas_port::declaration::{
    CasCiphertextIsolationForm, CasDeclarationError, CasHitAccessBoundaryForm, CasIdentifier,
    CasQuotaFormDescriptor, CasSymlinkPolicyForm,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_FUZZ_INPUT_BYTES: usize = MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES.saturating_add(64);
static REGRESSION_REPLAY_ONCE: Once = Once::new();

fn replay_persisted_regressions_once() {
    REGRESSION_REPLAY_ONCE.call_once(|| {
        let valid = br#"{"schema_version":1,"cas_root_path":"/var/lib/chaintorrent/cas"}"#;
        let baseline = admit_filesystem_cas_settings_json_bytes(
            build_filesystem_cas_json_bytes_admission_params(
                valid,
                FilesystemCasJsonBytesAdmissionParamsOverrides::default(),
            ),
        );
        assert!(baseline.is_ok());

        for raw_json in FILESYSTEM_CAS_SETTINGS_REGRESSION_CASES {
            let outcome = admit_filesystem_cas_settings_json_bytes(
                build_filesystem_cas_json_bytes_admission_params(
                    raw_json,
                    FilesystemCasJsonBytesAdmissionParamsOverrides::default(),
                ),
            );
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

fn exercise_seeded_malformed_strategies(seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    if let Ok(tree) = malformed_filesystem_cas_settings_value_strategy().new_tree(&mut runner) {
        let malformed_val = tree.current();
        let outcome = admit_filesystem_cas_settings_value(
            build_filesystem_cas_json_value_admission_params(
                &malformed_val,
                FilesystemCasJsonValueAdmissionParamsOverrides::default(),
            ),
        );
        assert!(outcome.is_err());
        if let Err(refusal) = outcome {
            assert!(!refusal.to_string().is_empty());
        }
    }
    if let Ok(tree) = malformed_filesystem_cas_settings_json_bytes_strategy().new_tree(&mut runner)
    {
        let malformed_bytes = tree.current();
        let outcome = admit_filesystem_cas_settings_json_bytes(
            build_filesystem_cas_json_bytes_admission_params(
                &malformed_bytes,
                FilesystemCasJsonBytesAdmissionParamsOverrides::default(),
            ),
        );
        assert!(outcome.is_err());
        if let Err(refusal) = outcome {
            assert!(!refusal.to_string().is_empty());
        }
    }
}

fn exercise_raw_bytes_admission(data: &[u8]) {
    match admit_filesystem_cas_settings_json_bytes(build_filesystem_cas_json_bytes_admission_params(
        data,
        FilesystemCasJsonBytesAdmissionParamsOverrides::default(),
    )) {
        Ok(settings) => {
            assert!(data.len() <= MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES);
            assert_eq!(settings.member_identifier(), CasIdentifier::Filesystem);
            assert_eq!(
                settings.symlink_policy(),
                CasSymlinkPolicyForm::ZeroSymlinks
            );
            assert_eq!(
                settings.ciphertext_isolation(),
                CasCiphertextIsolationForm::IndependentFromSeedHostObligations
            );
            assert_eq!(
                settings.hit_access_boundary(),
                CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth
            );
            assert!(
                (MIN_CAS_CALL_DEADLINE_MILLIS..=MAX_CAS_CALL_DEADLINE_MILLIS)
                    .contains(&settings.call_deadline().as_millis())
            );
            assert!(
                (MIN_CAS_MAX_CONCURRENT_COMMITS..=MAX_CAS_MAX_CONCURRENT_COMMITS)
                    .contains(&settings.concurrency_limit().get())
            );
            assert!(
                (MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT..=MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT)
                    .contains(&settings.pin_cardinality_limit().get())
            );
            if let CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes } =
                settings.quota_form()
            {
                assert!(max_retained_bytes.get() >= settings.max_tarball_byte_limit().get());
            }
        }
        Err(refusal) => {
            assert!(!refusal.to_string().is_empty());
            if let FilesystemCasSettingsError::Declaration(expected) = refusal {
                let recovered = refusal
                    .source()
                    .and_then(|err| err.downcast_ref::<CasDeclarationError>())
                    .copied();
                assert_eq!(recovered, Some(expected));
            } else {
                assert!(refusal.source().is_none());
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    replay_persisted_regressions_once();
    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    let seed = derive_seed_32(bounded);
    exercise_seeded_malformed_strategies(&seed);
    exercise_raw_bytes_admission(bounded);
});
