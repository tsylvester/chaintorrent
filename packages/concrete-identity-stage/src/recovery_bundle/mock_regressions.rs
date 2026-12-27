//! Persisted regression corpora and `test-support` fuzz-harness helpers for [`super`] (`XA-01`, `CR-07`).

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::error::RecoveryBundleRefusal;

use super::decrypt_framing::decrypt_recovery_bundle_framing;
use super::interface::{
    AdmittedRecoveryBundle, HOLDER_SEED_BYTES, MAX_RECOVERY_BUNDLE_JSON_BYTES,
    MAX_RECOVERY_BUNDLE_JSON_DEPTH, RECOVERY_BUNDLE_AEAD_KEY_BYTES,
    RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES, RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES,
    RECOVERY_BUNDLE_PLAINTEXT_VERSION_V1, RecoveryBundleAadHeader,
    RecoveryBundleDecryptFramingRegressionCase, RecoveryBundleDecryptFramingReturn,
    RecoveryBundleParseRegressionCase, RecoveryPassphraseEvaluationReturn,
};
use super::mock::{
    AdmittedRecoveryBundleOverrides, RecoveryBundleAadHeaderOverrides,
    RecoveryBundleDecryptFramingRegressionCaseOverrides, build_admitted_recovery_bundle,
    build_recovery_bundle_aad_header, build_recovery_bundle_decrypt_framing_regression_case,
};
use super::passphrase::evaluate_custom_passphrase_policy;
use super::records_codec::encode_canonical_bundle_aad;

/// Encrypts `plaintext` under `aead_key` and `header`'s canonical AAD for test/fuzz framing fixtures.
pub(super) fn encrypt_fixture_ciphertext(
    header: &RecoveryBundleAadHeader,
    aead_key: &[u8; RECOVERY_BUNDLE_AEAD_KEY_BYTES],
    plaintext: &[u8],
) -> Vec<u8> {
    let aad = encode_canonical_bundle_aad(header).unwrap_or_default();
    let Ok(cipher) = Aes256Gcm::new_from_slice(aead_key) else {
        return vec![0x61_u8; RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES];
    };
    let nonce = Nonce::from(*header.nonce());
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .unwrap_or_else(|_| vec![0x61_u8; RECOVERY_BUNDLE_CIPHERTEXT_HOLDER_ONLY_BYTES])
}

/// Persisted parse-and-admit regression corpus replayed deterministically by unit tests and fuzz startup (`XA-01`).
#[must_use]
pub fn persisted_recovery_bundle_parse_regression_cases() -> Vec<RecoveryBundleParseRegressionCase>
{
    vec![
        RecoveryBundleParseRegressionCase {
            case_name: String::from("oversized_32769_bytes"),
            raw_json_bytes: vec![b' '; MAX_RECOVERY_BUNDLE_JSON_BYTES.saturating_add(1)],
            expected_refusal: RecoveryBundleRefusal::BytesExceedMaximum {
                actual_bytes: MAX_RECOVERY_BUNDLE_JSON_BYTES.saturating_add(1),
                max_bytes: MAX_RECOVERY_BUNDLE_JSON_BYTES,
            },
        },
        RecoveryBundleParseRegressionCase {
            case_name: String::from("invalid_utf8_bytes"),
            raw_json_bytes: vec![0xFF_u8, 0xFE_u8, 0xFD_u8],
            expected_refusal: RecoveryBundleRefusal::InvalidUtf8,
        },
        RecoveryBundleParseRegressionCase {
            case_name: String::from("depth_five_object_nesting"),
            raw_json_bytes: br#"{"a":{"b":{"c":{"d":{"e":1}}}}}"#.to_vec(),
            expected_refusal: RecoveryBundleRefusal::JsonDepthExceedsMaximum {
                max_depth: MAX_RECOVERY_BUNDLE_JSON_DEPTH,
            },
        },
        RecoveryBundleParseRegressionCase {
            case_name: String::from("duplicate_top_level_key"),
            raw_json_bytes: br#"{"bundle_version":"v1","bundle_version":"v1"}"#.to_vec(),
            expected_refusal: RecoveryBundleRefusal::DuplicateJsonKey {
                key: String::from("bundle_version"),
            },
        },
        RecoveryBundleParseRegressionCase {
            case_name: String::from("unsupported_v2_bundle_version"),
            raw_json_bytes: br#"{"bundle_version":"v2"}"#.to_vec(),
            expected_refusal: RecoveryBundleRefusal::UnsupportedBundleVersion {
                version_text: String::from("v2"),
            },
        },
    ]
}

/// Persisted decrypt-framing regression corpus replayed deterministically by unit tests and fuzz startup (`XA-01`, `CR-07`).
#[must_use]
pub fn persisted_recovery_bundle_decrypt_framing_regression_cases()
-> Vec<RecoveryBundleDecryptFramingRegressionCase> {
    let key_bytes = [0x91_u8; RECOVERY_BUNDLE_AEAD_KEY_BYTES];
    let commitment = [0x71_u8; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES];
    let header = build_recovery_bundle_aad_header(RecoveryBundleAadHeaderOverrides::default());

    let mut bad_version_plain = vec![0x02_u8];
    bad_version_plain.extend_from_slice(&[0x44_u8; HOLDER_SEED_BYTES]);
    let bad_version_ct = encrypt_fixture_ciphertext(&header, &key_bytes, &bad_version_plain);

    let mut zero_seed_plain = vec![RECOVERY_BUNDLE_PLAINTEXT_VERSION_V1];
    zero_seed_plain.extend_from_slice(&[0x00_u8; HOLDER_SEED_BYTES]);
    let zero_seed_ct = encrypt_fixture_ciphertext(&header, &key_bytes, &zero_seed_plain);

    let mut valid_plain = vec![RECOVERY_BUNDLE_PLAINTEXT_VERSION_V1];
    valid_plain.extend_from_slice(&[0x55_u8; HOLDER_SEED_BYTES]);
    let mut tampered_ct = encrypt_fixture_ciphertext(&header, &key_bytes, &valid_plain);
    if let Some(last) = tampered_ct.last_mut() {
        *last ^= 0x01_u8;
    }

    vec![
        build_recovery_bundle_decrypt_framing_regression_case(
            RecoveryBundleDecryptFramingRegressionCaseOverrides::default(),
        ),
        RecoveryBundleDecryptFramingRegressionCase {
            case_name: String::from("wrong_aead_key_width_16b"),
            bundle: build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
                header: Some(header.clone()),
                key_commitment: Some(commitment),
                ciphertext: Some(tampered_ct.clone()),
                pq_provenance: None,
            }),
            aead_key_bytes: vec![0x91_u8; 16],
            expected_key_commitment: commitment,
            expected_refusal: RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
        },
        RecoveryBundleDecryptFramingRegressionCase {
            case_name: String::from("bit_flipped_gcm_tag"),
            bundle: build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
                header: Some(header.clone()),
                key_commitment: Some(commitment),
                ciphertext: Some(tampered_ct),
                pq_provenance: None,
            }),
            aead_key_bytes: key_bytes.to_vec(),
            expected_key_commitment: commitment,
            expected_refusal: RecoveryBundleRefusal::AeadAuthenticationFailed,
        },
        RecoveryBundleDecryptFramingRegressionCase {
            case_name: String::from("invalid_plaintext_version_byte"),
            bundle: build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
                header: Some(header.clone()),
                key_commitment: Some(commitment),
                ciphertext: Some(bad_version_ct),
                pq_provenance: None,
            }),
            aead_key_bytes: key_bytes.to_vec(),
            expected_key_commitment: commitment,
            expected_refusal: RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
        },
        RecoveryBundleDecryptFramingRegressionCase {
            case_name: String::from("all_zero_decrypted_holder_seed"),
            bundle: build_admitted_recovery_bundle(AdmittedRecoveryBundleOverrides {
                header: Some(header),
                key_commitment: Some(commitment),
                ciphertext: Some(zero_seed_ct),
                pq_provenance: None,
            }),
            aead_key_bytes: key_bytes.to_vec(),
            expected_key_commitment: commitment,
            expected_refusal: RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
        },
    ]
}

/// Evaluates arbitrary raw passphrase bytes through [`evaluate_custom_passphrase_policy`] for `test-support` fuzz harnesses without requiring a direct `boundary-wrappers` dependency.
pub fn evaluate_custom_passphrase_bytes_for_fuzz(
    raw_bytes: &[u8],
) -> RecoveryPassphraseEvaluationReturn {
    if raw_bytes.is_empty() {
        return Err(RecoveryBundleRefusal::PassphrasePolicyRefused);
    }
    let wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: raw_bytes.len(),
        }),
        secret_bytes: Some(raw_bytes.to_vec()),
    });
    evaluate_custom_passphrase_policy(&wrapper)
}

/// Invokes [`decrypt_recovery_bundle_framing`] from raw key bytes for `test-support` fuzz harnesses without requiring a direct `boundary-wrappers` dependency.
pub fn decrypt_recovery_bundle_framing_with_key_bytes_for_fuzz(
    bundle: &AdmittedRecoveryBundle,
    aead_key_bytes: &[u8],
    expected_key_commitment: &[u8; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES],
) -> RecoveryBundleDecryptFramingReturn {
    if aead_key_bytes.is_empty() {
        return Err(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming);
    }
    let wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: aead_key_bytes.len(),
        }),
        secret_bytes: Some(aead_key_bytes.to_vec()),
    });
    decrypt_recovery_bundle_framing(bundle, &wrapper, expected_key_commitment)
}
