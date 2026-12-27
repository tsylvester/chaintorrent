//! Persisted regression replay and `proptest` suites for [`super`] (`XA-01`, `IW-05`, `CR-07`).

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use proptest::prelude::{ProptestConfig, proptest};
use proptest::test_runner::FileFailurePersistence;

use super::{
    arb_malformed_recovery_bundle_decrypt_framing, arb_malformed_recovery_bundle_json,
    arb_valid_recovery_bundle_json, decrypt_recovery_bundle_framing, encode_canonical_bundle_aad,
    parse_and_admit_recovery_bundle_json,
    persisted_recovery_bundle_decrypt_framing_regression_cases,
    persisted_recovery_bundle_parse_regression_cases,
};

/// Covers: XA-01, IW-05, CR-07, BRANCH-PARSE-BYTES-EXCEED-MAXIMUM, BRANCH-PARSE-INVALID-UTF8, BRANCH-PARSE-DEPTH-EXCEEDED, BRANCH-PARSE-DUPLICATE-KEY, BRANCH-PARSE-UNSUPPORTED-VERSION-OR-KDF-PROFILE
/// Contract: Every persisted parse-and-admit regression fixture replays deterministically to its exact expected RecoveryBundleRefusal.
/// Arrange: persisted_recovery_bundle_parse_regression_cases().
/// Act: replay each case's raw_json_bytes through parse_and_admit_recovery_bundle_json and collect (outcome, expected_refusal) pairs.
/// Assert: results is non-empty and every case returns Err(expected_refusal).
#[test]
fn persisted_parse_regression_cases_replay_deterministically() {
    // Arrange
    let cases = persisted_recovery_bundle_parse_regression_cases();

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|case| {
            let outcome = parse_and_admit_recovery_bundle_json(&case.raw_json_bytes);
            (outcome, case.expected_refusal)
        })
        .collect();

    // Assert
    assert!(!results.is_empty());
    for (outcome, expected) in results {
        assert_eq!(outcome, Err(expected));
    }
} // persisted_parse_regression_cases_replay_deterministically

/// Covers: XA-01, IW-05, CR-07, BRANCH-DECRYPT-FRAMING-INVALID-KEY-LENGTH, BRANCH-DECRYPT-FRAMING-CMT4-MISMATCH, BRANCH-DECRYPT-FRAMING-AEAD-AUTH-FAILED, BRANCH-DECRYPT-FRAMING-INVALID-PLAINTEXT-OR-ZERO-SEED
/// Contract: Every persisted decrypt-framing regression fixture replays deterministically to its exact expected RecoveryBundleRefusal.
/// Arrange: persisted_recovery_bundle_decrypt_framing_regression_cases().
/// Act: replay each case through decrypt_recovery_bundle_framing and collect (outcome, expected_refusal) pairs.
/// Assert: results is non-empty and every case returns Err(expected_refusal).
#[test]
fn persisted_decrypt_framing_regression_cases_replay_deterministically() {
    // Arrange
    let cases = persisted_recovery_bundle_decrypt_framing_regression_cases();

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|case| {
            let key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: case.aead_key_bytes.len(),
                }),
                secret_bytes: Some(case.aead_key_bytes),
            });
            let outcome =
                decrypt_recovery_bundle_framing(&case.bundle, &key, &case.expected_key_commitment);
            (outcome, case.expected_refusal)
        })
        .collect();

    // Assert
    assert!(!results.is_empty());
    for (outcome, expected) in results {
        assert_eq!(outcome, Err(expected));
    }
} // persisted_decrypt_framing_regression_cases_replay_deterministically

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel("proptest-regressions"))),
        ..ProptestConfig::default()
    })]

    /// Covers: XA-01, IW-05, CR-07, BRANCH-PARSE-ADMITTED, BRANCH-ENCODE-AAD-CANONICAL, BRANCH-SERIALIZE-BUNDLE-CANONICAL-JSON
    /// Contract: Every generated valid .ctrecovery.json v1 document parses cleanly, encodes canonical AAD, and round-trips canonical JSON identically.
    /// Arrange: valid JSON bytes sampled from arb_valid_recovery_bundle_json.
    /// Act: parse via parse_and_admit_recovery_bundle_json, encode AAD, re-serialize to canonical JSON, and re-parse.
    /// Assert: parsing and AAD encoding succeed and re-parsed bundle equals the admitted bundle.
    #[test]
    fn proptest_valid_recovery_bundle_json_round_trips(raw_json in arb_valid_recovery_bundle_json()) {
        // Arrange
        let input = raw_json;

        // Act
        let admitted = parse_and_admit_recovery_bundle_json(&input);

        // Assert
        assert!(admitted.is_ok());
        if let Ok(bundle) = admitted {
            assert!(encode_canonical_bundle_aad(bundle.header()).is_ok());
            let reencoded = bundle.to_canonical_json_bytes();
            assert!(reencoded.is_ok());
            if let Ok(re_bytes) = reencoded {
                assert_eq!(parse_and_admit_recovery_bundle_json(&re_bytes), Ok(bundle));
            }
        }
    } // proptest_valid_recovery_bundle_json_round_trips

    /// Covers: XA-01, IW-05, BRANCH-PARSE-BYTES-EXCEED-MAXIMUM, BRANCH-PARSE-INVALID-UTF8, BRANCH-PARSE-DEPTH-EXCEEDED, BRANCH-PARSE-DUPLICATE-KEY, BRANCH-PARSE-UNKNOWN-FIELD, BRANCH-PARSE-UNSUPPORTED-VERSION-OR-KDF-PROFILE, BRANCH-PARSE-ARGON2ID-BOUNDS-REFUSED, BRANCH-PARSE-INVALID-AAD-OR-CIPHERTEXT-FRAMING
    /// Contract: Every malformed JSON sample from arb_malformed_recovery_bundle_json is refused fail-closed with a secret-free RecoveryBundleRefusal.
    /// Arrange: malformed JSON bytes sampled from arb_malformed_recovery_bundle_json.
    /// Act: invoke parse_and_admit_recovery_bundle_json.
    /// Assert: returns Err with non-empty secret-free Display text.
    #[test]
    fn proptest_malformed_recovery_bundle_json_is_refused(raw_json in arb_malformed_recovery_bundle_json()) {
        // Arrange
        let input = raw_json;

        // Act
        let outcome = parse_and_admit_recovery_bundle_json(&input);

        // Assert
        assert!(outcome.is_err());
        if let Err(refusal) = outcome {
            assert!(!refusal.to_string().is_empty());
        }
    } // proptest_malformed_recovery_bundle_json_is_refused

    /// Covers: XA-01, IW-05, CR-07, BRANCH-DECRYPT-FRAMING-CMT4-MISMATCH, BRANCH-DECRYPT-FRAMING-AEAD-AUTH-FAILED, BRANCH-DECRYPT-FRAMING-INVALID-PLAINTEXT-OR-ZERO-SEED
    /// Contract: Every malformed decrypt-framing sample from arb_malformed_recovery_bundle_decrypt_framing fails closed with its exact expected RecoveryBundleRefusal.
    /// Arrange: malformed decrypt-framing case sampled from arb_malformed_recovery_bundle_decrypt_framing.
    /// Act: invoke decrypt_recovery_bundle_framing.
    /// Assert: returns Err(case.expected_refusal).
    #[test]
    fn proptest_malformed_decrypt_framing_is_refused(case in arb_malformed_recovery_bundle_decrypt_framing()) {
        // Arrange
        let key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: case.aead_key_bytes.len(),
            }),
            secret_bytes: Some(case.aead_key_bytes),
        });

        // Act
        let outcome =
            decrypt_recovery_bundle_framing(&case.bundle, &key, &case.expected_key_commitment);

        // Assert
        assert_eq!(outcome, Err(case.expected_refusal));
    } // proptest_malformed_decrypt_framing_is_refused
}
