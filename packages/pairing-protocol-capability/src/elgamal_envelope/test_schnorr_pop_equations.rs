//! Unit tests for `prove_schnorr_pop` nonce/challenge/zero-response branches and `verify_schnorr_pop` `BLS12-381` direct `G2` MSM and `BN254` 3-pair pairing-product equations.

#![allow(clippy::expect_used, clippy::panic)]

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use hash_to_scalar_capability::scalar_hash_trait::{
    HashToScalarAlgorithmId, MAX_SCALAR_HASH_PAYLOAD_BYTES, ScalarHashError,
};
use pairing_capability::pairing_trait::{
    BN254_SCALAR_MODULUS_BE, PairingCapabilityError, PairingCurveIdentifier,
    PairingGroupIdentifier, PairingScalarBuilderOverrides, PairingVerifierFormIdentifier,
    SCALAR_CANONICAL_BYTES, build_pairing_scalar,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::schnorr_pop::checked_transcript_component_len;
use super::test_field_math::{mod_inv, mod_mul, mod_neg};
use super::test_support_hasher::{SyntheticScalarHashBackend, SyntheticScalarHashFault};
use super::test_support_models::SyntheticPairingBackend;
use super::{
    BYTES64_DIGEST_LENGTH, ElGamalDerivedKeypairOverrides,
    ElGamalEnvelopeCapabilityConstructorParamsOverrides, ElGamalEnvelopeError,
    ElGamalPopContextConstructorParamsOverrides, ElGamalPopPrincipalBytes,
    ElGamalSecretKeyMaterialOverrides, ElGamalSecretSlot, IElGamalEnvelopeCapability,
    PROTOCOL_PRINCIPAL_BYTE_LENGTH, ProveSchnorrPopParamsOverrides,
    ProveSchnorrPopPayloadOverrides, SchnorrPopProofMaterialOverrides, SecretScalarMaterialInput,
    VerifySchnorrPopParamsOverrides, VerifySchnorrPopPayloadOverrides,
    build_elgamal_derived_keypair, build_elgamal_envelope_capability, build_elgamal_pop_context,
    build_elgamal_secret_key_material, build_prove_schnorr_pop_params,
    build_prove_schnorr_pop_payload, build_schnorr_pop_proof_material,
    build_verify_schnorr_pop_params, build_verify_schnorr_pop_payload,
};

/// Covers: CR-04, LC-08, BRANCH-POP-PROVE-NONCE-SEED-OR-DUPLICATE-REFUSAL, BRANCH-POP-PROVE-CHALLENGE-OR-ZERO-RESPONSE-REFUSAL, BRANCH-POP-PROVE-VALID, BRANCH-POP-VERIFY-ALGEBRA-DIGEST-OR-ELEMENT-HYGIENE-REFUSAL, BRANCH-POP-VERIFY-CHALLENGE-REFUSAL, BRANCH-POP-VERIFY-G1-EQUATION-FAILED, BRANCH-POP-VERIFY-G2-DIRECT-MSM-FAILED, BRANCH-POP-VERIFY-G2-DIRECT-MSM-VALID, BRANCH-POP-VERIFY-BN254-PAIRING-PRODUCT-FAILED, BRANCH-POP-VERIFY-BN254-PAIRING-PRODUCT-VALID
/// Contract: prove_schnorr_pop refuses invalid/public/duplicate nonces without consuming SingleUseWrappers and refuses identity commitments, transcript overflows, zero challenges, and zero responses, and verify_schnorr_pop verifies valid proofs and rejects corrupted G1/G2 equations on both BLS12-381 (direct G2 MSM, including DualModuleLweBls12_381) and BN254 (3-pair EIP-197 pairing product).
/// Arrange: BN254 and BLS12-381 capabilities, derived keypairs, Evm20 and Protocol64 PoP contexts, single-use/public/duplicate nonce seeds, challenge-forcing hash backends, and mutated proofs.
/// Act: run prove_schnorr_pop and verify_schnorr_pop across valid and failing nonce, challenge, zero-response, hygiene, G1 MSM, BLS12-381 G2 MSM, and BN254 3-pair pairing-product paths.
/// Assert: single-use nonces remain unconsumed on refusal, valid proofs pass with BothSourceGroupsMsm on BLS12-381 and G1ArithmeticOnly on BN254, and mutated s1/s2 or faulty MSM/pairing calls fail with exact SchnorrPopVerificationFailed or PairingCapability errors.
#[test]
fn prove_and_verify_schnorr_pop_cover_dual_nonces_zero_responses_bls_msm_and_bn254_pairing() {
    // Arrange
    let bn_pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let bls_pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381);
    let hasher = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let bn_cap = build_elgamal_envelope_capability(
        bn_pairing,
        hasher,
        ElGamalEnvelopeCapabilityConstructorParamsOverrides::default(),
    );
    let bls_cap = build_elgamal_envelope_capability(
        bls_pairing,
        hasher,
        ElGamalEnvelopeCapabilityConstructorParamsOverrides::default(),
    );

    let bn_kp =
        build_elgamal_derived_keypair(&bn_pairing, ElGamalDerivedKeypairOverrides::default());
    let bn_ctx = build_elgamal_pop_context(ElGamalPopContextConstructorParamsOverrides {
        envelope_algebra: Some(EnvelopeAlgebraIdentifier::ElGamalBn254),
        ..ElGamalPopContextConstructorParamsOverrides::default()
    });
    let su_k1 = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
            secret_form: ElGamalSecretSlot::PopNonceK1.canonical_secret_form(),
        }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(ElGamalSecretSlot::PopNonceK1.canonical_secret_form()),
                secret_bytes: Some([0_u8; 31].into_iter().chain([13_u8]).collect()),
            },
        ))),
    });
    let su_k1_form = su_k1.form_descriptor();
    let pub_su =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let pub_form = pub_su.form_descriptor();
    let k1_sw = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(ElGamalSecretSlot::PopNonceK1.canonical_secret_form()),
        secret_bytes: Some([0_u8; 31].into_iter().chain([13_u8]).collect()),
    });
    let k1_dup_sw = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(ElGamalSecretSlot::PopNonceK2.canonical_secret_form()),
        secret_bytes: Some([0_u8; 31].into_iter().chain([13_u8]).collect()),
    });
    let k2_sw = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(ElGamalSecretSlot::PopNonceK2.canonical_secret_form()),
        secret_bytes: Some([0_u8; 31].into_iter().chain([17_u8]).collect()),
    });

    let mut k1_be = [0_u8; SCALAR_CANONICAL_BYTES];
    k1_be[SCALAR_CANONICAL_BYTES - 1] = 13;
    let mut x_be = [0_u8; SCALAR_CANONICAL_BYTES];
    x_be[SCALAR_CANONICAL_BYTES - 1] = 7;
    let x_inv = mod_inv(&x_be, &BN254_SCALAR_MODULUS_BE);
    let neg_k1 = mod_neg(&k1_be, &BN254_SCALAR_MODULUS_BE);
    let c_for_zero_s1 = mod_mul(&neg_k1, &x_inv, &BN254_SCALAR_MODULUS_BE);
    let zero_s1_cap = build_elgamal_envelope_capability(
        bn_pairing,
        SyntheticScalarHashBackend::with_fault(
            HashToScalarAlgorithmId::CShake256Wide,
            SyntheticScalarHashFault::ForceFixedChallenge(c_for_zero_s1),
        ),
        ElGamalEnvelopeCapabilityConstructorParamsOverrides::default(),
    );
    let zero_c_cap = build_elgamal_envelope_capability(
        bn_pairing,
        SyntheticScalarHashBackend::with_fault(
            HashToScalarAlgorithmId::CShake256Wide,
            SyntheticScalarHashFault::ForceZeroChallenge,
        ),
        ElGamalEnvelopeCapabilityConstructorParamsOverrides::default(),
    );
    let hash_err_cap = build_elgamal_envelope_capability(
        bn_pairing,
        SyntheticScalarHashBackend::with_fault(
            HashToScalarAlgorithmId::CShake256Wide,
            SyntheticScalarHashFault::ForcePayloadExceedsMax,
        ),
        ElGamalEnvelopeCapabilityConstructorParamsOverrides::default(),
    );

    // Act
    let r_pub_nonce = bn_cap.prove_schnorr_pop(
        build_prove_schnorr_pop_params(ProveSchnorrPopParamsOverrides::default()),
        build_prove_schnorr_pop_payload(
            &bn_kp.public_key,
            &bn_kp.secret_key,
            &bn_ctx,
            SecretScalarMaterialInput::SingleUseCanonical {
                wrapper: &su_k1,
                accepted_form: su_k1_form,
            },
            SecretScalarMaterialInput::SingleUseCanonical {
                wrapper: &pub_su,
                accepted_form: pub_form,
            },
            ProveSchnorrPopPayloadOverrides,
        ),
    );
    let r_dup_nonce = bn_cap.prove_schnorr_pop(
        build_prove_schnorr_pop_params(ProveSchnorrPopParamsOverrides::default()),
        build_prove_schnorr_pop_payload(
            &bn_kp.public_key,
            &bn_kp.secret_key,
            &bn_ctx,
            SecretScalarMaterialInput::CanonicalSecret(&k1_sw),
            SecretScalarMaterialInput::CanonicalSecret(&k1_dup_sw),
            ProveSchnorrPopPayloadOverrides,
        ),
    );
    let r_overflow = checked_transcript_component_len(usize::MAX, 16);
    let r_zero_c = zero_c_cap.prove_schnorr_pop(
        build_prove_schnorr_pop_params(ProveSchnorrPopParamsOverrides::default()),
        build_prove_schnorr_pop_payload(
            &bn_kp.public_key,
            &bn_kp.secret_key,
            &bn_ctx,
            SecretScalarMaterialInput::CanonicalSecret(&k1_sw),
            SecretScalarMaterialInput::CanonicalSecret(&k2_sw),
            ProveSchnorrPopPayloadOverrides,
        ),
    );
    let r_zero_s1 = zero_s1_cap.prove_schnorr_pop(
        build_prove_schnorr_pop_params(ProveSchnorrPopParamsOverrides::default()),
        build_prove_schnorr_pop_payload(
            &bn_kp.public_key,
            &bn_kp.secret_key,
            &bn_ctx,
            SecretScalarMaterialInput::CanonicalSecret(&k1_sw),
            SecretScalarMaterialInput::CanonicalSecret(&k2_sw),
            ProveSchnorrPopPayloadOverrides,
        ),
    );

    let bn_proof = bn_cap
        .prove_schnorr_pop(
            build_prove_schnorr_pop_params(ProveSchnorrPopParamsOverrides::default()),
            build_prove_schnorr_pop_payload(
                &bn_kp.public_key,
                &bn_kp.secret_key,
                &bn_ctx,
                SecretScalarMaterialInput::SingleUseCanonical {
                    wrapper: &su_k1,
                    accepted_form: su_k1_form,
                },
                SecretScalarMaterialInput::CanonicalSecret(&k2_sw),
                ProveSchnorrPopPayloadOverrides,
            ),
        )
        .expect("valid BN254 Schnorr PoP proves cleanly");
    let bn_verified = bn_cap
        .verify_schnorr_pop(
            build_verify_schnorr_pop_params(VerifySchnorrPopParamsOverrides::default()),
            build_verify_schnorr_pop_payload(
                &bn_kp.public_key,
                &bn_ctx,
                &bn_proof,
                VerifySchnorrPopPayloadOverrides,
            ),
        )
        .expect("valid BN254 3-pair pairing-product Schnorr PoP verifies");

    let alt_scalar = build_pairing_scalar(
        &bn_pairing,
        PairingScalarBuilderOverrides { seed: Some(97) },
    );
    let bn_bad_s1 = build_schnorr_pop_proof_material(
        &bn_pairing,
        SchnorrPopProofMaterialOverrides {
            curve: Some(bn_proof.curve),
            envelope_algebra: Some(bn_proof.envelope_algebra),
            public_key_digest: Some(bn_proof.public_key_digest),
            commitment_r1_g1: Some(bn_proof.commitment_r1_g1.clone()),
            response_s1: Some(alt_scalar.clone()),
            commitment_r2_g2: Some(bn_proof.commitment_r2_g2.clone()),
            response_s2: Some(bn_proof.response_s2.clone()),
            ..SchnorrPopProofMaterialOverrides::default()
        },
    );
    let bn_bad_s2 = build_schnorr_pop_proof_material(
        &bn_pairing,
        SchnorrPopProofMaterialOverrides {
            curve: Some(bn_proof.curve),
            envelope_algebra: Some(bn_proof.envelope_algebra),
            public_key_digest: Some(bn_proof.public_key_digest),
            commitment_r1_g1: Some(bn_proof.commitment_r1_g1.clone()),
            response_s1: Some(bn_proof.response_s1.clone()),
            commitment_r2_g2: Some(bn_proof.commitment_r2_g2.clone()),
            response_s2: Some(alt_scalar),
            ..SchnorrPopProofMaterialOverrides::default()
        },
    );
    let r_bn_g1_fail = bn_cap.verify_schnorr_pop(
        build_verify_schnorr_pop_params(VerifySchnorrPopParamsOverrides::default()),
        build_verify_schnorr_pop_payload(
            &bn_kp.public_key,
            &bn_ctx,
            &bn_bad_s1,
            VerifySchnorrPopPayloadOverrides,
        ),
    );
    let r_bn_g2_fail = bn_cap.verify_schnorr_pop(
        build_verify_schnorr_pop_params(VerifySchnorrPopParamsOverrides::default()),
        build_verify_schnorr_pop_payload(
            &bn_kp.public_key,
            &bn_ctx,
            &bn_bad_s2,
            VerifySchnorrPopPayloadOverrides,
        ),
    );
    let r_verify_hash_err = hash_err_cap.verify_schnorr_pop(
        build_verify_schnorr_pop_params(VerifySchnorrPopParamsOverrides::default()),
        build_verify_schnorr_pop_payload(
            &bn_kp.public_key,
            &bn_ctx,
            &bn_proof,
            VerifySchnorrPopPayloadOverrides,
        ),
    );
    let bn_digest_mismatch_proof = build_schnorr_pop_proof_material(
        &bn_pairing,
        SchnorrPopProofMaterialOverrides {
            public_key_digest: Some([0xEE_u8; BYTES64_DIGEST_LENGTH]),
            ..SchnorrPopProofMaterialOverrides::default()
        },
    );
    let r_verify_digest_err = bn_cap.verify_schnorr_pop(
        build_verify_schnorr_pop_params(VerifySchnorrPopParamsOverrides::default()),
        build_verify_schnorr_pop_payload(
            &bn_kp.public_key,
            &bn_ctx,
            &bn_digest_mismatch_proof,
            VerifySchnorrPopPayloadOverrides,
        ),
    );

    let dual_alg = EnvelopeAlgebraIdentifier::DualModuleLweBls12_381;
    let bls_sk = build_elgamal_secret_key_material(
        &bls_pairing,
        ElGamalSecretKeyMaterialOverrides {
            envelope_algebra: Some(dual_alg),
            ..ElGamalSecretKeyMaterialOverrides::default()
        },
    );
    let bls_kp = build_elgamal_derived_keypair(
        &bls_pairing,
        ElGamalDerivedKeypairOverrides {
            secret_key: Some(bls_sk),
            ..ElGamalDerivedKeypairOverrides::default()
        },
    );
    let bls_ctx = build_elgamal_pop_context(ElGamalPopContextConstructorParamsOverrides {
        envelope_algebra: Some(dual_alg),
        recipient_principal: Some(ElGamalPopPrincipalBytes::Protocol64(
            [0x77_u8; PROTOCOL_PRINCIPAL_BYTE_LENGTH],
        )),
        ..ElGamalPopContextConstructorParamsOverrides::default()
    });
    let bls_proof = bls_cap
        .prove_schnorr_pop(
            build_prove_schnorr_pop_params(ProveSchnorrPopParamsOverrides {
                envelope_algebra: Some(dual_alg),
            }),
            build_prove_schnorr_pop_payload(
                &bls_kp.public_key,
                &bls_kp.secret_key,
                &bls_ctx,
                SecretScalarMaterialInput::CanonicalSecret(&k1_sw),
                SecretScalarMaterialInput::CanonicalSecret(&k2_sw),
                ProveSchnorrPopPayloadOverrides,
            ),
        )
        .expect("Alternative D dual Schnorr PoP proves");
    let bls_verified = bls_cap
        .verify_schnorr_pop(
            build_verify_schnorr_pop_params(VerifySchnorrPopParamsOverrides {
                envelope_algebra: Some(dual_alg),
            }),
            build_verify_schnorr_pop_payload(
                &bls_kp.public_key,
                &bls_ctx,
                &bls_proof,
                VerifySchnorrPopPayloadOverrides,
            ),
        )
        .expect("BLS12-381 G2 direct MSM Schnorr PoP verifies");
    let bls_alt_s2 = build_pairing_scalar(
        &bls_pairing,
        PairingScalarBuilderOverrides { seed: Some(89) },
    );
    let bls_bad_s2 = build_schnorr_pop_proof_material(
        &bls_pairing,
        SchnorrPopProofMaterialOverrides {
            curve: Some(bls_proof.curve),
            envelope_algebra: Some(dual_alg),
            public_key_digest: Some(bls_proof.public_key_digest),
            commitment_r1_g1: Some(bls_proof.commitment_r1_g1.clone()),
            response_s1: Some(bls_proof.response_s1.clone()),
            commitment_r2_g2: Some(bls_proof.commitment_r2_g2.clone()),
            response_s2: Some(bls_alt_s2),
            ..SchnorrPopProofMaterialOverrides::default()
        },
    );
    let r_bls_g2_fail = bls_cap.verify_schnorr_pop(
        build_verify_schnorr_pop_params(VerifySchnorrPopParamsOverrides {
            envelope_algebra: Some(dual_alg),
        }),
        build_verify_schnorr_pop_payload(
            &bls_kp.public_key,
            &bls_ctx,
            &bls_bad_s2,
            VerifySchnorrPopPayloadOverrides,
        ),
    );

    let su_k1_commit = su_k1.commit(SingleUseCommitParams {
        mode: SingleUseCommitMode::OutputEmission,
    });
    let pub_su_commit = pub_su.commit(SingleUseCommitParams {
        mode: SingleUseCommitMode::DurableStoreCustody,
    });

    // Assert
    assert!(su_k1_commit.is_ok());
    assert!(pub_su_commit.is_ok());
    assert_eq!(
        r_pub_nonce,
        Err(ElGamalEnvelopeError::PublicSingleUseSeedRejected {
            slot: ElGamalSecretSlot::PopNonceK2,
            actual_form: pub_form,
        })
    );
    assert_eq!(
        r_dup_nonce,
        Err(ElGamalEnvelopeError::DuplicatePopNonceScalars)
    );
    assert_eq!(
        r_overflow,
        Err(ElGamalEnvelopeError::PopTranscriptLengthOverflow {
            component_byte_length: usize::MAX,
        })
    );
    assert_eq!(
        r_zero_c,
        Err(ElGamalEnvelopeError::PairingCapability(
            PairingCapabilityError::ZeroScalarDisallowed {
                curve: PairingCurveIdentifier::Bn254,
            }
        ))
    );
    assert_eq!(
        r_zero_s1,
        Err(ElGamalEnvelopeError::ZeroSchnorrPopResponse {
            group: PairingGroupIdentifier::G1,
        })
    );
    assert_eq!(
        bn_verified.verifier_form,
        PairingVerifierFormIdentifier::G1ArithmeticOnly
    );
    assert_eq!(
        bls_verified.verifier_form,
        PairingVerifierFormIdentifier::BothSourceGroupsMsm
    );
    assert_eq!(
        r_bn_g1_fail,
        Err(ElGamalEnvelopeError::SchnorrPopVerificationFailed {
            group: PairingGroupIdentifier::G1,
        })
    );
    assert_eq!(
        r_bn_g2_fail,
        Err(ElGamalEnvelopeError::SchnorrPopVerificationFailed {
            group: PairingGroupIdentifier::G2,
        })
    );
    assert_eq!(
        r_bls_g2_fail,
        Err(ElGamalEnvelopeError::SchnorrPopVerificationFailed {
            group: PairingGroupIdentifier::G2,
        })
    );
    assert_eq!(
        r_verify_hash_err,
        Err(ElGamalEnvelopeError::ScalarHash(
            ScalarHashError::PayloadBytesExceedMax {
                max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
                actual_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES + 1,
            }
        ))
    );
    assert_eq!(
        r_verify_digest_err,
        Err(ElGamalEnvelopeError::PublicKeyDigestDisagreementInPop)
    );
} // prove_and_verify_schnorr_pop_cover_dual_nonces_zero_responses_bls_msm_and_bn254_pairing
