//! Unit tests proving `CT-KEY-COMMIT-V1` `NIST SP 800-185` `cSHAKE256-512` key-commitment mismatch refusal on both `ISignaturePort::sign` and `ISignaturePort::verify` with `SingleUseSigningMaterial` move recovery for [`super`] (`CR-03@v2`).

#![allow(clippy::expect_used)]

use std::pin::pin;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use signature_port::declaration::{
    DigitalSignatureConstructorParamsOverrides, DigitalSignatureFormDescriptor,
    SignatureOperationKind, SigningKeyFormDescriptor, SigningKeyProduct, SigningMaterialSlot,
    SingleUseSigningMaterial, VerifyingKeyConstructorParamsOverrides, VerifyingKeyFormDescriptor,
    VerifyingKeyViewOverrides, build_digital_signature_product,
    build_digital_signature_receipt_params, build_signature_message_product,
    build_verifying_key_product, build_verifying_key_receipt_params, build_verifying_key_view,
};
use signature_port::error::{
    SignatureDisposition, SignatureErrorCause, SignatureErrorConstructorParamsOverrides,
    build_signature_error,
};
use signature_port::port::{
    ISignaturePort, SignatureSignInputOverrides, SignatureSignParamsOverrides,
    SignatureSignPayloadOverrides, SignatureVerifyInputOverrides, SignatureVerifyPayloadOverrides,
    build_signature_sign_input, build_signature_sign_params, build_signature_sign_payload,
    build_signature_verify_input, build_signature_verify_params, build_signature_verify_payload,
};

use crate::error::{
    MlDsa87Error, MlDsa87ErrorParamsOverrides, MlDsa87ErrorReason, build_ml_dsa_87_error,
};

use super::build_ml_dsa_87_contract_keypair_fixtures;
use super::test::{build_observed_concrete, encode_hex_pair, poll_immediate};

/// Covers: CR-03@v2, BRANCH-SIGN-KEY-COMMITMENT-MISMATCH-REFUSED@v2
/// Contract: sign rejects both Seed and Expanded signing keys whose declared public_key_commitment disagrees with NIST SP 800-185 cSHAKE256(frame_verifying_key_commitment_preimage(&derived_pk), L=512, N=b"", S=b"CT-KEY-COMMIT-V1") ahead of entropy-port invocation as ValueRefusal carrying KeyCommitmentMismatch { operation: Sign } and recovers SingleUseSigningMaterial by move.
/// Arrange: concrete with observed EntropyPortSubstitute and Seed + Expanded SingleUseSigningMaterial fixtures with bit-flipped public_key_commitment bytes.
/// Act: invoke ISignaturePort::sign on both mismatched Seed and Expanded keys.
/// Assert: both refusals equal the whole expected outer SignatureError (ValueRefusal, stage_idempotency_key), downcast to the whole expected MlDsa87Error carrying KeyCommitmentMismatch { operation: Sign }, recover the exact SingleUseSigningMaterial by constant-time equality, make zero entropy-port calls, and omit vendor names and raw commitment hex from Display.
#[test]
fn sign_refuses_key_commitment_mismatch_for_seed_and_expanded_keys_without_calling_entropy() {
    // Arrange
    let (substitute, concrete) = build_observed_concrete(None);
    let fixtures = build_ml_dsa_87_contract_keypair_fixtures();
    let seed_fixture = fixtures
        .get(&SigningKeyFormDescriptor::MlDsa87IdentitySeed)
        .expect("seed fixture");
    let expanded_fixture = fixtures
        .get(&SigningKeyFormDescriptor::MlDsa87IdentityExpanded)
        .expect("expanded fixture");
    let cases = [
        (
            "BRANCH-SIGN-KEY-COMMITMENT-MISMATCH-REFUSED@v2:seed",
            15_u8,
            seed_fixture,
        ),
        (
            "BRANCH-SIGN-KEY-COMMITMENT-MISMATCH-REFUSED@v2:expanded",
            16_u8,
            expanded_fixture,
        ),
    ];
    let mut prepared = Vec::new();
    for (case_name, tag, fixture) in cases {
        let mut wrong_params = fixture.signing_key_params.clone();
        wrong_params.view.public_key_commitment[0] ^= 0xFF;
        let bad_commitment = wrong_params.view.public_key_commitment;
        let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([tag; CORRELATION_ID_BYTE_LENGTH]),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        });
        prepared.push((case_name, key, wrong_params, bad_commitment));
    }

    // Act
    let outcomes: Vec<_> = prepared
        .into_iter()
        .map(|(case_name, key, wrong_params, bad_commitment)| {
            let err = poll_immediate(pin!(
                concrete.sign(
                    build_signature_sign_params(SignatureSignParamsOverrides::default()),
                    build_signature_sign_payload(SignatureSignPayloadOverrides {
                        idempotency_key: Some(key),
                        input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                            signing_material: Some(SigningMaterialSlot::SingleUse(
                                SingleUseSigningMaterial::try_new(wrong_params.clone())
                                    .expect("mismatched single-use key"),
                            )),
                            message: None,
                        })),
                    }),
                )
            ))
            .expect_err(case_name);
            (case_name, key, wrong_params, bad_commitment, err)
        })
        .collect();

    // Assert
    assert_eq!(substitute.snapshot().expect("snapshot").total_call_count, 0);
    for (case_name, key, wrong_params, bad_commitment, mut err) in outcomes {
        let expected_member = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::KeyCommitmentMismatch {
                operation: SignatureOperationKind::Sign,
            }),
        });
        let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
            disposition: Some(SignatureDisposition::ValueRefusal),
            stage_idempotency_key: Some(Some(key)),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                    reason: Some(MlDsa87ErrorReason::KeyCommitmentMismatch {
                        operation: SignatureOperationKind::Sign,
                    }),
                }),
            ))),
            unconsumed_signing_material: Some(Some(
                SingleUseSigningMaterial::try_new(wrong_params.clone())
                    .expect("expected unconsumed key"),
            )),
            ..SignatureErrorConstructorParamsOverrides::default()
        });
        let expected_unconsumed =
            SingleUseSigningMaterial::try_new(wrong_params).expect("expected unconsumed key");
        assert_eq!(err, expected_outer, "{case_name}");
        assert_eq!(
            err.downcast_member_source::<MlDsa87Error>(),
            Some(&expected_member),
            "{case_name}"
        );
        assert_eq!(
            err.take_unconsumed_signing_material().as_ref(),
            Some(&expected_unconsumed),
            "{case_name}"
        );
        let rendered = err.to_string();
        let (bad_lo, bad_hi) = encode_hex_pair(&bad_commitment);
        assert!(!rendered.contains("fips204"), "{case_name}");
        assert!(!rendered.contains("tiny-keccak"), "{case_name}");
        assert!(!rendered.contains("tiny_keccak"), "{case_name}");
        assert!(!rendered.contains(&bad_lo), "{case_name}");
        assert!(!rendered.contains(&bad_hi), "{case_name}");
    }
} // sign_refuses_key_commitment_mismatch_for_seed_and_expanded_keys_without_calling_entropy

/// Covers: CR-03@v2, BRANCH-VERIFY-KEY-COMMITMENT-MISMATCH-REFUSED@v2
/// Contract: verify fails closed ahead of fips204 verification with zero inner entropy-port calls whenever key_commitment disagrees with NIST SP 800-185 cSHAKE256(frame_verifying_key_commitment_preimage(&pk_array), L=512, N=b"", S=b"CT-KEY-COMMIT-V1") even when verifying_key.key_commitment == signature.signer_key_commitment, returning KeyCommitmentMismatch { operation: Verify }.
/// Arrange: concrete with observed EntropyPortSubstitute, valid ML-DSA-87 signature and verifying key, plus two commitment-mismatch pairs (Case 1: bit-flipped commitment set on both verifying key and signature; Case 2: mutated public_key_bytes paired with original matching commitments).
/// Act: invoke ISignaturePort::verify on both commitment-mismatch pairs.
/// Assert: both refusals equal the whole expected outer SignatureError (Verify, ValueRefusal, stage_idempotency_key, has_unconsumed_signing_material() == false), downcast to the whole expected MlDsa87Error carrying KeyCommitmentMismatch { operation: Verify }, make zero entropy calls during verify, and omit vendor names and raw commitment hex from Display.
#[test]
fn verify_refuses_key_commitment_mismatch_ahead_of_fips204_verification() {
    // Arrange
    let (substitute, concrete) = build_observed_concrete(None);
    let fixtures = build_ml_dsa_87_contract_keypair_fixtures();
    let seed_fixture = fixtures
        .get(&SigningKeyFormDescriptor::MlDsa87IdentitySeed)
        .expect("seed fixture");
    let msg = build_signature_message_product(Default::default());
    let vk = seed_fixture.verifying_key.clone();
    let sig = poll_immediate(pin!(
        concrete.sign(
            build_signature_sign_params(SignatureSignParamsOverrides::default()),
            build_signature_sign_payload(SignatureSignPayloadOverrides {
                idempotency_key: None,
                input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                    signing_material: Some(SigningMaterialSlot::Persistent(
                        SigningKeyProduct::try_new(seed_fixture.signing_key_params.clone())
                            .expect("sk"),
                    )),
                    message: Some(msg.clone()),
                })),
            }),
        )
    ))
    .expect("fixture sign must succeed");
    let calls_before_verify = substitute.snapshot().expect("snapshot").total_call_count;

    let vk_view = vk
        .decode_receipt(build_verifying_key_receipt_params(Default::default()))
        .expect("decode vk");
    let sig_view = sig
        .decode_receipt(build_digital_signature_receipt_params(Default::default()))
        .expect("decode sig");

    let mut flipped_commitment = vk_view.key_commitment;
    flipped_commitment[0] ^= 0xFF;
    let flipped_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(VerifyingKeyFormDescriptor::MlDsa87),
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            key_commitment: Some(flipped_commitment),
            public_key_bytes: Some(vk_view.public_key_bytes.clone()),
            ..Default::default()
        })),
    });
    let mut flipped_sig_view = sig_view;
    flipped_sig_view.signer_key_commitment = flipped_commitment;
    let flipped_sig = build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
        form_descriptor: Some(DigitalSignatureFormDescriptor::MlDsa87),
        view: Some(flipped_sig_view),
    });

    let mut mutated_pk = vk_view.public_key_bytes;
    mutated_pk[0] ^= 0x01;
    let mutated_pk_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(VerifyingKeyFormDescriptor::MlDsa87),
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            key_commitment: Some(vk_view.key_commitment),
            public_key_bytes: Some(mutated_pk),
            ..Default::default()
        })),
    });

    let cases = [
        (
            "BRANCH-VERIFY-KEY-COMMITMENT-MISMATCH-REFUSED@v2:flipped-commitment",
            46_u8,
            flipped_vk,
            flipped_sig,
            flipped_commitment,
        ),
        (
            "BRANCH-VERIFY-KEY-COMMITMENT-MISMATCH-REFUSED@v2:mutated-public-key",
            47_u8,
            mutated_pk_vk,
            sig,
            vk_view.key_commitment,
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(case_name, tag, verifying_key, signature, commitment)| {
            let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                correlation_id: Some([tag; CORRELATION_ID_BYTE_LENGTH]),
                ..Default::default()
            });
            let err = poll_immediate(pin!(concrete.verify(
                build_signature_verify_params(Default::default()),
                build_signature_verify_payload(SignatureVerifyPayloadOverrides {
                    idempotency_key: Some(key),
                    input: Some(build_signature_verify_input(
                        SignatureVerifyInputOverrides {
                            verifying_key: Some(verifying_key),
                            message: Some(msg.clone()),
                            signature: Some(signature),
                        },
                    )),
                }),
            )))
            .expect_err(case_name);
            (case_name, key, commitment, err)
        })
        .collect();

    // Assert
    assert_eq!(
        substitute.snapshot().expect("snapshot").total_call_count,
        calls_before_verify
    );
    for (case_name, key, commitment, err) in outcomes {
        let expected_member = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::KeyCommitmentMismatch {
                operation: SignatureOperationKind::Verify,
            }),
        });
        let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
            operation: Some(SignatureOperationKind::Verify),
            stage_idempotency_key: Some(Some(key)),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                    reason: Some(MlDsa87ErrorReason::KeyCommitmentMismatch {
                        operation: SignatureOperationKind::Verify,
                    }),
                }),
            ))),
            ..Default::default()
        });
        assert_eq!(err, expected_outer, "{case_name}");
        assert_eq!(
            err.downcast_member_source::<MlDsa87Error>(),
            Some(&expected_member),
            "{case_name}"
        );
        assert!(!err.has_unconsumed_signing_material(), "{case_name}");
        let rendered = err.to_string();
        let (hex_lo, hex_hi) = encode_hex_pair(&commitment);
        assert!(!rendered.contains("fips204"), "{case_name}");
        assert!(!rendered.contains("tiny-keccak"), "{case_name}");
        assert!(!rendered.contains("tiny_keccak"), "{case_name}");
        assert!(!rendered.contains(&hex_lo), "{case_name}");
        assert!(!rendered.contains(&hex_hi), "{case_name}");
    }
} // verify_refuses_key_commitment_mismatch_ahead_of_fips204_verification
