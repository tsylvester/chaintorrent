//! Coverage-guided `libfuzzer-sys` fuzz target for `concrete_identity_stage::recovery_bundle` exercising `encode_canonical_bundle_aad`, `decrypt_recovery_bundle_framing` (bypassing slow `Argon2id` hashing for high exec/s over `CMT-4` constant-time key-commitment verification, single-use `AES-256-GCM` authentication, plaintext version-byte/length framing, and all-zero seed refusal), and `persisted_recovery_bundle_decrypt_framing_regression_cases` over untrusted bytes (`XA-01`, `IW-05`, `CR-07`).
//!
//! Configuration: `-max_len=65536 -max_total_time=60 -runs=100000` (bounded per-input length of `65_536` bytes with explicit run and duration ceilings; reduced failing inputs are persisted as `RecoveryBundleDecryptFramingRegressionCase` fixtures replayed by `src/recovery_bundle/test_proptest_and_regressions.rs`).

#![no_main]

use std::sync::Once;

use concrete_identity_stage::recovery_bundle::{
    AdmittedRecoveryBundleOverrides, RECOVERY_BUNDLE_AEAD_KEY_BYTES,
    RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES, RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES,
    arb_malformed_recovery_bundle_decrypt_framing, build_admitted_recovery_bundle,
    decrypt_recovery_bundle_framing_with_key_bytes_for_fuzz, encode_canonical_bundle_aad,
    parse_and_admit_recovery_bundle_json,
    persisted_recovery_bundle_decrypt_framing_regression_cases,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MAX_DECRYPT_FUZZ_INPUT_BYTES: usize = 65_536;

static REGRESSION_CHECK: Once = Once::new();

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

fn verify_persisted_regressions_once() {
    REGRESSION_CHECK.call_once(|| {
        let cases = persisted_recovery_bundle_decrypt_framing_regression_cases();
        assert!(!cases.is_empty());
        for case in cases {
            let outcome = decrypt_recovery_bundle_framing_with_key_bytes_for_fuzz(
                &case.bundle,
                &case.aead_key_bytes,
                &case.expected_key_commitment,
            );
            assert_eq!(outcome, Err(case.expected_refusal));
        }
    });
}

fn exercise_seeded_malformed_framing(seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let strategy = arb_malformed_recovery_bundle_decrypt_framing();
    if let Ok(tree) = strategy.new_tree(&mut runner) {
        let case = tree.current();
        assert!(encode_canonical_bundle_aad(case.bundle.header()).is_ok());
        let outcome = decrypt_recovery_bundle_framing_with_key_bytes_for_fuzz(
            &case.bundle,
            &case.aead_key_bytes,
            &case.expected_key_commitment,
        );
        assert_eq!(outcome, Err(case.expected_refusal));
    }
}

fuzz_target!(|data: &[u8]| {
    verify_persisted_regressions_once();
    let bounded = data.get(..MAX_DECRYPT_FUZZ_INPUT_BYTES).unwrap_or(data);

    let seed = derive_seed_32(bounded);
    exercise_seeded_malformed_framing(&seed);

    let key_slice = bounded
        .get(..RECOVERY_BUNDLE_AEAD_KEY_BYTES)
        .unwrap_or(bounded);
    let mut expected_commitment = [0x71_u8; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES];
    if let Some(commit_src) = bounded.get(
        RECOVERY_BUNDLE_AEAD_KEY_BYTES
            ..RECOVERY_BUNDLE_AEAD_KEY_BYTES.saturating_add(RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES),
    ) && let Ok(arr) = <[u8; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES]>::try_from(commit_src)
    {
        expected_commitment = arr;
    }

    let ct_offset =
        RECOVERY_BUNDLE_AEAD_KEY_BYTES.saturating_add(RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES);
    let mut ct_bytes = vec![0x61_u8; RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES];
    if let Some(ct_src) = bounded
        .get(ct_offset..ct_offset.saturating_add(RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES))
    {
        ct_bytes = ct_src.to_vec();
    }
    let bundle = build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
        ciphertext: Some(ct_bytes),
        ..AdmittedRecoveryBundleOverrides::default()
    });
    let _ = encode_canonical_bundle_aad(bundle.header());
    let _ = decrypt_recovery_bundle_framing_with_key_bytes_for_fuzz(
        &bundle,
        key_slice,
        &expected_commitment,
    );

    if let Ok(parsed) = parse_and_admit_recovery_bundle_json(bounded) {
        let _ = encode_canonical_bundle_aad(parsed.header());
        let _ = decrypt_recovery_bundle_framing_with_key_bytes_for_fuzz(
            &parsed,
            key_slice,
            &expected_commitment,
        );
    }
});
