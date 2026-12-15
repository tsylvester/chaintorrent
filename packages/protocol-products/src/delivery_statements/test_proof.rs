//! Unit tests for [`DeliveryProofProduct::try_new`] and [`DeliveryProofProduct::form_descriptor`] across all proof encode validation and success branches.

#![allow(clippy::expect_used, clippy::panic)]

use canonical_codec::field_frame::CanonicalCodecError;

use crate::credential_forms::{
    BN254_EIP197_G2_BYTES, CredentialForm, IdentityScope, PAIRING_SCALAR_BYTES,
};
use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::mock_proofs::{
    default_bn254_g2_messages, default_lnp22_round_digests, default_mint_scalars,
};
use super::{
    AlternativeDConjunctiveMintProofViewOverrides, BLS12_381_SCALAR_MODULUS_BE,
    BN254_BASE_FIELD_MODULUS_BE, BN254_SCALAR_MODULUS_BE, DeliveryProofConstructorParamsOverrides,
    DeliveryProofFormDescriptor, DeliveryProofProduct, DeliveryProofView, DeliveryPurpose,
    DeliveryStatementsError, Lnp22VeProofViewOverrides, MAX_LNP22_REGIME_B_PROOF_BYTES,
    MIN_LNP22_REGIME_A_PROOF_BYTES, MIN_LNP22_REGIME_B_PROOF_BYTES,
    SchnorrBn254G2FirstMessageMintProofViewOverrides, SchnorrG2DirectMintProofViewOverrides,
    VerifierForm, build_alternative_d_conjunctive_mint_proof_view,
    build_delivery_proof_constructor_params, build_lnp22_ve_proof_view,
    build_schnorr_bn254_g2_first_message_mint_proof_view, build_schnorr_g2_direct_mint_proof_view,
};

/// Covers: CD-01@v2, CD-02@v2, CR-09@v2, S32@v2, XA-01@v2, BRANCH-PROOF-ENCODE-FORM-OR-PURPOSE-MISMATCH@v2, BRANCH-PROOF-ENCODE-ZERO-SHARED-CONTEXT-DIGEST, BRANCH-PROOF-ENCODE-SCHNORR-SCALAR-OR-G2-REFUSAL, BRANCH-PROOF-ENCODE-LNP22-ROUND-OR-COMMITMENT-REFUSAL@v2, BRANCH-PROOF-ENCODE-CODEC-REFUSAL@v2, BRANCH-PROOF-ENCODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR@v2
/// Contract: DeliveryProofProduct::try_new refuses form/verifier/purpose mismatches (including Cat5 vs Cat3 and Grant on AlternativeDConjunctive*), zero shared_t3_context_digest, zero or unreduced BLS12-381/BN254 Schnorr scalars, zero or unreduced BN254 G2 coordinates, zero or duplicate E84 round digests, all-zero ABDLOP bytes, and out-of-bounds ABDLOP byte lengths, while V1+ABI-encoding valid proofs and exposing form_descriptor().
/// Arrange: fourteen negative DeliveryProofConstructorParams fixtures covering every proof encode refusal branch plus valid AlternativeDConjunctiveRegimeAMint and Lnp22VeCat3RegimeB proof constructor parameters.
/// Act: invoke DeliveryProofProduct::try_new on all fourteen negative fixtures and on both valid fixtures, and inspect form_descriptor() and leading V1 version byte on the encoded proofs.
/// Assert: each negative fixture returns its exact whole DeliveryStatementsError variant and both valid proofs encode cleanly with DeliveryStatementsEncodingVersion::V1 wire prefix and exact form_descriptor().
#[test]
fn proof_try_new_enforces_form_purpose_t3_schnorr_g2_lnp22_and_codec_bounds_and_encodes_valid_proofs()
 {
    // Arrange
    let outer_mismatch =
        build_delivery_proof_constructor_params(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(DeliveryProofFormDescriptor::SchnorrG2DirectTransfer),
            view: Some(DeliveryProofView::SchnorrG2DirectMint(
                build_schnorr_g2_direct_mint_proof_view(
                    SchnorrG2DirectMintProofViewOverrides::default(),
                ),
            )),
        });
    let inner_verifier_mismatch =
        build_delivery_proof_constructor_params(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
            view: Some(DeliveryProofView::Lnp22VeCat5RegimeB(
                build_lnp22_ve_proof_view(Lnp22VeProofViewOverrides {
                    verifier_form: Some(VerifierForm::Lnp22VeCat3RegimeB),
                    ..Lnp22VeProofViewOverrides::default()
                }),
            )),
        });
    let conjunctive_grant =
        build_delivery_proof_constructor_params(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint),
            view: Some(DeliveryProofView::AlternativeDConjunctiveRegimeBMint(
                build_alternative_d_conjunctive_mint_proof_view(
                    AlternativeDConjunctiveMintProofViewOverrides {
                        purpose: Some(DeliveryPurpose::Grant),
                        ..AlternativeDConjunctiveMintProofViewOverrides::default()
                    },
                ),
            )),
        });
    let disallowed_resale =
        build_delivery_proof_constructor_params(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(DeliveryProofFormDescriptor::SchnorrG2DirectMint),
            view: Some(DeliveryProofView::SchnorrG2DirectMint(
                build_schnorr_g2_direct_mint_proof_view(SchnorrG2DirectMintProofViewOverrides {
                    purpose: Some(DeliveryPurpose::Resale),
                    ..SchnorrG2DirectMintProofViewOverrides::default()
                }),
            )),
        });
    let zero_t3 =
        build_delivery_proof_constructor_params(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint),
            view: Some(DeliveryProofView::AlternativeDConjunctiveRegimeBMint(
                build_alternative_d_conjunctive_mint_proof_view(
                    AlternativeDConjunctiveMintProofViewOverrides {
                        shared_t3_context_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                        ..AlternativeDConjunctiveMintProofViewOverrides::default()
                    },
                ),
            )),
        });

    let mut zero_scalars = default_mint_scalars(0x11);
    zero_scalars[2] = [0_u8; PAIRING_SCALAR_BYTES];
    let zero_scalar_params =
        build_delivery_proof_constructor_params(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(DeliveryProofFormDescriptor::SchnorrG2DirectMint),
            view: Some(DeliveryProofView::SchnorrG2DirectMint(
                build_schnorr_g2_direct_mint_proof_view(SchnorrG2DirectMintProofViewOverrides {
                    schnorr_scalars: Some(zero_scalars),
                    ..SchnorrG2DirectMintProofViewOverrides::default()
                }),
            )),
        });

    let mut bls_unreduced = default_mint_scalars(0x11);
    bls_unreduced[0] = BLS12_381_SCALAR_MODULUS_BE;
    let bls_mod_params =
        build_delivery_proof_constructor_params(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(DeliveryProofFormDescriptor::SchnorrG2DirectMint),
            view: Some(DeliveryProofView::SchnorrG2DirectMint(
                build_schnorr_g2_direct_mint_proof_view(SchnorrG2DirectMintProofViewOverrides {
                    schnorr_scalars: Some(bls_unreduced),
                    ..SchnorrG2DirectMintProofViewOverrides::default()
                }),
            )),
        });

    let mut bn_unreduced = default_mint_scalars(0x13);
    bn_unreduced[4] = BN254_SCALAR_MODULUS_BE;
    let bn_mod_params =
        build_delivery_proof_constructor_params(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint),
            view: Some(DeliveryProofView::SchnorrBn254G2FirstMessageMint(
                build_schnorr_bn254_g2_first_message_mint_proof_view(
                    SchnorrBn254G2FirstMessageMintProofViewOverrides {
                        schnorr_scalars: Some(bn_unreduced),
                        ..SchnorrBn254G2FirstMessageMintProofViewOverrides::default()
                    },
                ),
            )),
        });

    let mut zero_g2 = default_bn254_g2_messages(0x21);
    zero_g2[1] = [0_u8; BN254_EIP197_G2_BYTES];
    let zero_g2_params =
        build_delivery_proof_constructor_params(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint),
            view: Some(DeliveryProofView::SchnorrBn254G2FirstMessageMint(
                build_schnorr_bn254_g2_first_message_mint_proof_view(
                    SchnorrBn254G2FirstMessageMintProofViewOverrides {
                        g2_first_messages: Some(zero_g2),
                        ..SchnorrBn254G2FirstMessageMintProofViewOverrides::default()
                    },
                ),
            )),
        });

    let mut bad_g2_coord = default_bn254_g2_messages(0x21);
    bad_g2_coord[2][64..96].copy_from_slice(&BN254_BASE_FIELD_MODULUS_BE);
    let bad_g2_params =
        build_delivery_proof_constructor_params(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint),
            view: Some(DeliveryProofView::SchnorrBn254G2FirstMessageMint(
                build_schnorr_bn254_g2_first_message_mint_proof_view(
                    SchnorrBn254G2FirstMessageMintProofViewOverrides {
                        g2_first_messages: Some(bad_g2_coord),
                        ..SchnorrBn254G2FirstMessageMintProofViewOverrides::default()
                    },
                ),
            )),
        });

    let mut zero_round = default_lnp22_round_digests(0x31);
    zero_round[3] = [0_u8; BYTES64_IDENTIFIER_BYTES];
    let zero_round_params =
        build_delivery_proof_constructor_params(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
            view: Some(DeliveryProofView::Lnp22VeCat5RegimeB(
                build_lnp22_ve_proof_view(Lnp22VeProofViewOverrides {
                    round_challenge_digests: Some(zero_round),
                    ..Lnp22VeProofViewOverrides::default()
                }),
            )),
        });

    let mut dup_round = default_lnp22_round_digests(0x31);
    dup_round[3] = dup_round[1];
    let dup_round_params =
        build_delivery_proof_constructor_params(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
            view: Some(DeliveryProofView::Lnp22VeCat5RegimeB(
                build_lnp22_ve_proof_view(Lnp22VeProofViewOverrides {
                    round_challenge_digests: Some(dup_round),
                    ..Lnp22VeProofViewOverrides::default()
                }),
            )),
        });

    let zero_abdlop_params =
        build_delivery_proof_constructor_params(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
            view: Some(DeliveryProofView::Lnp22VeCat5RegimeB(
                build_lnp22_ve_proof_view(Lnp22VeProofViewOverrides {
                    abdlop_commitment_and_opening_bytes: Some(vec![
                        0_u8;
                        MIN_LNP22_REGIME_B_PROOF_BYTES
                    ]),
                    ..Lnp22VeProofViewOverrides::default()
                }),
            )),
        });

    let short_abdlop_params =
        build_delivery_proof_constructor_params(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
            view: Some(DeliveryProofView::Lnp22VeCat5RegimeB(
                build_lnp22_ve_proof_view(Lnp22VeProofViewOverrides {
                    abdlop_commitment_and_opening_bytes: Some(vec![0x55_u8; 1_024]),
                    ..Lnp22VeProofViewOverrides::default()
                }),
            )),
        });

    let valid_alt_d_view = DeliveryProofView::AlternativeDConjunctiveRegimeAMint(
        build_alternative_d_conjunctive_mint_proof_view(
            AlternativeDConjunctiveMintProofViewOverrides {
                verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeA),
                purpose: Some(DeliveryPurpose::Replacement),
                abdlop_commitment_and_opening_bytes: Some(vec![
                    0x77_u8;
                    MIN_LNP22_REGIME_A_PROOF_BYTES
                ]),
                ..AlternativeDConjunctiveMintProofViewOverrides::default()
            },
        ),
    );
    let valid_alt_d_params =
        build_delivery_proof_constructor_params(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint),
            view: Some(valid_alt_d_view),
        });
    let valid_cat3_params =
        build_delivery_proof_constructor_params(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB),
            view: None,
        });

    // Act
    let r_outer = DeliveryProofProduct::try_new(outer_mismatch);
    let r_vf = DeliveryProofProduct::try_new(inner_verifier_mismatch);
    let r_grant = DeliveryProofProduct::try_new(conjunctive_grant);
    let r_purpose = DeliveryProofProduct::try_new(disallowed_resale);
    let r_t3 = DeliveryProofProduct::try_new(zero_t3);
    let r_zero_scalar = DeliveryProofProduct::try_new(zero_scalar_params);
    let r_bls_mod = DeliveryProofProduct::try_new(bls_mod_params);
    let r_bn_mod = DeliveryProofProduct::try_new(bn_mod_params);
    let r_zero_g2 = DeliveryProofProduct::try_new(zero_g2_params);
    let r_bad_g2 = DeliveryProofProduct::try_new(bad_g2_params);
    let r_zero_round = DeliveryProofProduct::try_new(zero_round_params);
    let r_dup_round = DeliveryProofProduct::try_new(dup_round_params);
    let r_zero_abdlop = DeliveryProofProduct::try_new(zero_abdlop_params);
    let r_short_abdlop = DeliveryProofProduct::try_new(short_abdlop_params);
    let valid_proof =
        DeliveryProofProduct::try_new(valid_alt_d_params).expect("valid Alt-D Regime A proof");
    let valid_cat3_proof =
        DeliveryProofProduct::try_new(valid_cat3_params).expect("valid Lnp22VeCat3RegimeB proof");

    // Assert
    assert_eq!(
        r_outer,
        Err(DeliveryStatementsError::DeliveryProofFormMismatch {
            expected_form: DeliveryProofFormDescriptor::SchnorrG2DirectTransfer,
            actual_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
        })
    );
    assert_eq!(
        r_vf,
        Err(DeliveryStatementsError::VerifierFormMismatch {
            expected_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
            actual_verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
        })
    );
    assert_eq!(
        r_grant,
        Err(
            DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope {
                credential_form: CredentialForm::AlternativeDDualEntitlement,
                identity_scope: IdentityScope::Entitlement,
            }
        )
    );
    assert_eq!(
        r_purpose,
        Err(DeliveryStatementsError::PurposeDisallowedForForm {
            purpose: DeliveryPurpose::Resale,
        })
    );
    assert_eq!(
        r_t3,
        Err(DeliveryStatementsError::ZeroSharedT3ContextDigest)
    );
    assert_eq!(
        r_zero_scalar,
        Err(DeliveryStatementsError::ZeroSchnorrScalar)
    );
    assert_eq!(
        r_bls_mod,
        Err(DeliveryStatementsError::NonCanonicalSchnorrScalarModulus {
            verifier_form: VerifierForm::SchnorrG2Direct,
        })
    );
    assert_eq!(
        r_bn_mod,
        Err(DeliveryStatementsError::NonCanonicalSchnorrScalarModulus {
            verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
        })
    );
    assert_eq!(
        r_zero_g2,
        Err(DeliveryStatementsError::ZeroBn254G2FirstMessage)
    );
    assert_eq!(
        r_bad_g2,
        Err(DeliveryStatementsError::NonCanonicalBn254G2Coordinate)
    );
    assert_eq!(
        r_zero_round,
        Err(DeliveryStatementsError::ZeroLnp22RoundChallengeDigest { round_index: 3 })
    );
    assert_eq!(
        r_dup_round,
        Err(
            DeliveryStatementsError::DuplicateLnp22RoundChallengeDigest {
                first_round: 1,
                second_round: 3,
            }
        )
    );
    assert_eq!(
        r_zero_abdlop,
        Err(DeliveryStatementsError::ZeroLnp22CommitmentAndOpeningBytes)
    );
    assert_eq!(
        r_short_abdlop,
        Err(DeliveryStatementsError::CanonicalCodec(
            CanonicalCodecError::FieldLengthOutOfBounds {
                index: 7,
                min_bytes: MIN_LNP22_REGIME_B_PROOF_BYTES,
                max_bytes: MAX_LNP22_REGIME_B_PROOF_BYTES,
                actual_bytes: 1_024,
            }
        ))
    );
    assert_eq!(
        valid_proof.encoding.first().copied(),
        Some(super::DeliveryStatementsEncodingVersion::V1.wire_code())
    );
    assert_eq!(
        valid_cat3_proof.encoding.first().copied(),
        Some(super::DeliveryStatementsEncodingVersion::V1.wire_code())
    );
    assert_eq!(
        valid_proof.form_descriptor(),
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint
    );
    assert_eq!(
        valid_cat3_proof.form_descriptor(),
        DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB
    );
} // proof_try_new_enforces_form_purpose_t3_schnorr_g2_lnp22_and_codec_bounds_and_encodes_valid_proofs
