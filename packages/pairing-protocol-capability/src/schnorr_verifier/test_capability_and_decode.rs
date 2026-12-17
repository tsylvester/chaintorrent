//! Unit tests for [`SchnorrVerifierCapability::try_new`], [`SchnorrVerifierCapability::from_prover`], [`ISchnorrVerifierCapability::decode_verification_anchor`], and [`ISchnorrVerifierCapability::decode_proof_product`].

#![allow(clippy::expect_used)]

use std::error::Error;

use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::pairing_trait::{
    BN254_G2_EVM_BYTES, PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier,
};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor, DeliveryProofView,
    DeliveryStatementsError, SchnorrBn254G2FirstMessageMintProofViewOverrides, VerifierForm,
    build_delivery_proof_product, build_schnorr_bn254_g2_first_message_mint_proof_view,
};

use crate::schnorr_prover::{
    SchnorrContextField, SchnorrIdentityScope, SchnorrProverError,
    SchnorrValidMintFixtureOverrides, SchnorrValidTransferFixtureOverrides,
    build_valid_schnorr_mint_fixture, build_valid_schnorr_transfer_fixture,
};

use super::test_support_fault_proxy::ProofDecodeFaultPairing;
use super::test_support_field_math::cofactor_coset_bn254_g2_evm_bytes;
use super::test_support_hash_model::SyntheticScalarHashBackend;
use super::test_support_models::SyntheticPairingBackend;
use super::{
    DecodeSchnorrProofProductParamsOverrides, DecodeSchnorrProofProductPayloadOverrides,
    ISchnorrVerifierCapability, SHARED_T3_CONTEXT_DIGEST_BYTES, SchnorrDecodedProof,
    SchnorrFirstMessageSlot, SchnorrVerificationForm, SchnorrVerifierCapability,
    SchnorrVerifierCapabilityConstructorParamsOverrides,
    SchnorrVerifierCapabilityFromProverParamsOverrides, SchnorrVerifierError,
    VerifierDecodeAnchorParamsOverrides, VerifierDecodeAnchorPayloadOverrides,
    VerifierSuiteDeclarationParamsOverrides, VerifierSuiteDeclarationPayloadOverrides,
    build_decode_schnorr_proof_product_params, build_decode_schnorr_proof_product_payload,
    build_schnorr_verifier_capability, build_schnorr_verifier_capability_constructor_params,
    build_schnorr_verifier_capability_from_prover_params, build_verifier_decode_anchor_params,
    build_verifier_decode_anchor_payload, build_verifier_suite_declaration_params,
    build_verifier_suite_declaration_payload,
};

/// Covers: CR-09, CD-03, BRANCH-CAPABILITY-TRY-NEW-COLLABORATOR-REFUSAL, BRANCH-CAPABILITY-CONSTRUCT-AND-INSPECT, BRANCH-DECODE-ANCHOR-REFUSAL, BRANCH-DECODE-ANCHOR-VALID
/// Contract: SchnorrVerifierCapability::try_new refuses mismatched curve/hash collaborators, constructs and equals SchnorrVerifierCapability::from_prover(params), and decode_verification_anchor delegates anchor validation.
/// Arrange: healthy BN254 and BLS12-381 SyntheticPairingBackend and SyntheticScalarHashBackend instances plus valid BN254 mint fixture anchor bytes.
/// Act: test try_new on mismatched curve and mismatched hash, construct via try_new and from_prover(SchnorrVerifierCapabilityFromProverParams), inspect accessors, and decode valid and invalid anchors.
/// Assert: collaborator refusals surface SchnorrProverError intact via Error::source (downcasting the nested curve refusal to CollaboratorCurveMismatch), try_new and from_prover match, valid anchor decodes cleanly, and zero-digest/Lnp22 anchors return SchnorrProver errors.
#[test]
fn capability_construction_from_prover_and_anchor_decoding_enforce_suite_hygiene() {
    // Arrange
    let bn_pair = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let bls_pair = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381);
    let cshake = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);

    // Act
    let curve_refused =
        SchnorrVerifierCapability::try_new(build_schnorr_verifier_capability_constructor_params(
            bn_pair,
            cshake,
            SchnorrVerifierCapabilityConstructorParamsOverrides {
                expected_curve: Some(PairingCurveIdentifier::Bls12_381),
                expected_scalar_hash_algorithm: None,
            },
        ));
    let hash_refused =
        SchnorrVerifierCapability::try_new(build_schnorr_verifier_capability_constructor_params(
            bn_pair,
            cshake,
            SchnorrVerifierCapabilityConstructorParamsOverrides {
                expected_curve: None,
                expected_scalar_hash_algorithm: Some(HashToScalarAlgorithmId::Keccak256),
            },
        ));
    let via_try_new =
        SchnorrVerifierCapability::try_new(build_schnorr_verifier_capability_constructor_params(
            bn_pair,
            cshake,
            SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
        ))
        .expect("valid BN254 collaborators admit");
    let bn_via_from_prover = SchnorrVerifierCapability::from_prover(
        build_schnorr_verifier_capability_from_prover_params(
            bn_pair,
            cshake,
            SchnorrVerifierCapabilityFromProverParamsOverrides::default(),
        ),
    );
    let bls_via_from_prover = SchnorrVerifierCapability::from_prover(
        build_schnorr_verifier_capability_from_prover_params(
            bls_pair,
            cshake,
            SchnorrVerifierCapabilityFromProverParamsOverrides::default(),
        ),
    );

    let mint_fx = build_valid_schnorr_mint_fixture(
        via_try_new.prover(),
        SchnorrValidMintFixtureOverrides::default(),
    );
    let decoded_anchor = via_try_new
        .decode_verification_anchor(
            build_verifier_decode_anchor_params(VerifierDecodeAnchorParamsOverrides::default()),
            build_verifier_decode_anchor_payload(
                &mint_fx.anchor.hpub_g2_evm_bytes,
                &mint_fx.anchor.target_point_f_i_g1_evm_bytes,
                VerifierDecodeAnchorPayloadOverrides {
                    parameter_set_digest_bytes: Some(mint_fx.anchor.parameter_set_digest_bytes),
                },
            ),
        )
        .expect("valid anchor decodes");
    let zero_digest_anchor = via_try_new.decode_verification_anchor(
        build_verifier_decode_anchor_params(VerifierDecodeAnchorParamsOverrides::default()),
        build_verifier_decode_anchor_payload(
            &mint_fx.anchor.hpub_g2_evm_bytes,
            &mint_fx.anchor.target_point_f_i_g1_evm_bytes,
            VerifierDecodeAnchorPayloadOverrides {
                parameter_set_digest_bytes: Some([0_u8; SHARED_T3_CONTEXT_DIGEST_BYTES]),
            },
        ),
    );
    let lnp_anchor = via_try_new.decode_verification_anchor(
        build_verifier_decode_anchor_params(VerifierDecodeAnchorParamsOverrides {
            verifier_form: Some(VerifierForm::Lnp22VeCat5RegimeB),
            identity_scope: Some(SchnorrIdentityScope::Asset),
        }),
        build_verifier_decode_anchor_payload(
            &mint_fx.anchor.hpub_g2_evm_bytes,
            &mint_fx.anchor.target_point_f_i_g1_evm_bytes,
            VerifierDecodeAnchorPayloadOverrides {
                parameter_set_digest_bytes: Some(mint_fx.anchor.parameter_set_digest_bytes),
            },
        ),
    );

    // Assert
    let curve_err = curve_refused.expect_err("curve mismatch must fail");
    let hash_err = hash_refused.expect_err("hash algorithm mismatch must fail");
    let curve_src = curve_err
        .source()
        .and_then(|s| s.downcast_ref::<SchnorrProverError>())
        .expect("curve refusal downcasts to SchnorrProverError");
    let hash_src = hash_err
        .source()
        .and_then(|s| s.downcast_ref::<SchnorrProverError>())
        .expect("hash refusal downcasts to SchnorrProverError");
    assert_ne!(curve_src, hash_src);
    assert_eq!(
        curve_src
            .source()
            .and_then(Error::source)
            .and_then(|s| s.downcast_ref::<PairingCapabilityError>()),
        Some(&PairingCapabilityError::CollaboratorCurveMismatch {
            expected: PairingCurveIdentifier::Bls12_381,
            actual: PairingCurveIdentifier::Bn254,
        })
    );
    assert!(hash_src.source().is_some());
    assert!(hash_src.source().and_then(Error::source).is_none());
    assert_eq!(
        curve_err,
        SchnorrVerifierError::SchnorrProver(curve_src.clone())
    );
    assert_eq!(
        hash_err,
        SchnorrVerifierError::SchnorrProver(hash_src.clone())
    );
    assert_eq!(via_try_new, bn_via_from_prover);
    assert_eq!(via_try_new.pairing(), &bn_pair);
    assert_eq!(via_try_new.scalar_hash(), &cshake);
    assert_eq!(
        bls_via_from_prover
            .suite_declaration(
                build_verifier_suite_declaration_params(VerifierSuiteDeclarationParamsOverrides),
                build_verifier_suite_declaration_payload(VerifierSuiteDeclarationPayloadOverrides),
            )
            .verification_form(),
        SchnorrVerificationForm::G2DirectMsm
    );
    assert_eq!(decoded_anchor, mint_fx.anchor);
    assert_eq!(
        zero_digest_anchor,
        Err(SchnorrVerifierError::SchnorrProver(
            SchnorrProverError::ZeroContextComponent {
                field: SchnorrContextField::ParameterSetDigest,
            }
        ))
    );
    assert_eq!(
        lnp_anchor,
        Err(SchnorrVerifierError::SchnorrProver(
            SchnorrProverError::NonPairingVerifierForm {
                verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
            }
        ))
    );
} // capability_construction_from_prover_and_anchor_decoding_enforce_suite_hygiene

/// Covers: CR-09, CD-03, BRANCH-DECODE-PROOF-SUITE-OR-FORM-REFUSAL, BRANCH-DECODE-PROOF-RECEIPT-OR-SCALAR-REFUSAL, BRANCH-DECODE-PROOF-BN254-G2-FIRST-MESSAGE-REFUSAL, BRANCH-DECODE-PROOF-VALID
/// Contract: decode_proof_product enforces suite and accepted_form agreement, surfaces DeliveryStatements and PairingCapability refusals, maps identity BN254 G2 first messages to IdentityProofFirstMessage, and decodes valid classical and Alternative D proofs.
/// Arrange: BN254 and BLS12-381 verifiers, Lnp22VeCat5RegimeB proof, valid mint/transfer/Alternative D proofs, cofactor-coset BN254 G2 proof, and ProofDecodeFaultPairing proxies.
/// Act: invoke decode_proof_product across valid and invalid inputs.
/// Assert: each refusal matches its exact SchnorrVerifierError variant (with Error::source downcast on callee errors) and valid proofs decode into MintRelation and ChainedTransfer.
#[test]
fn decode_proof_product_enforces_suite_receipt_scalar_and_bn254_g2_first_message_hygiene() {
    // Arrange
    let bn_pair = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let bls_pair = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381);
    let cshake = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let bn_ver = build_schnorr_verifier_capability(
        bn_pair,
        cshake,
        SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
    );
    let bls_ver = build_schnorr_verifier_capability(
        bls_pair,
        cshake,
        SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
    );

    let bn_mint_fx = build_valid_schnorr_mint_fixture(
        bn_ver.prover(),
        SchnorrValidMintFixtureOverrides::default(),
    );
    let bn_transfer_fx = build_valid_schnorr_transfer_fixture(
        bn_ver.prover(),
        SchnorrValidTransferFixtureOverrides::default(),
    );
    let alt_d_fx = build_valid_schnorr_mint_fixture(
        bls_ver.prover(),
        SchnorrValidMintFixtureOverrides {
            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
            identity_scope: Some(SchnorrIdentityScope::Entitlement),
            ..SchnorrValidMintFixtureOverrides::default()
        },
    );
    let lnp_proof = build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
        form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
        ..DeliveryProofConstructorParamsOverrides::default()
    });

    // Act
    let no_expected_form = build_decode_schnorr_proof_product_params(
        DecodeSchnorrProofProductParamsOverrides::default(),
    );
    let form_disagree = bn_ver.decode_proof_product(
        build_decode_schnorr_proof_product_params(DecodeSchnorrProofProductParamsOverrides {
            accepted_form: Some(DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer),
        }),
        build_decode_schnorr_proof_product_payload(
            &bn_mint_fx.proof_product,
            DecodeSchnorrProofProductPayloadOverrides::default(),
        ),
    );
    let non_pairing = bn_ver.decode_proof_product(
        no_expected_form,
        build_decode_schnorr_proof_product_payload(
            &lnp_proof,
            DecodeSchnorrProofProductPayloadOverrides::default(),
        ),
    );
    let cross_curve = bn_ver.decode_proof_product(
        no_expected_form,
        build_decode_schnorr_proof_product_payload(
            &alt_d_fx.proof_product,
            DecodeSchnorrProofProductPayloadOverrides::default(),
        ),
    );
    let relational_ds_err = bn_ver.decode_proof_product(
        no_expected_form,
        build_decode_schnorr_proof_product_payload(
            &bn_mint_fx.proof_product,
            DecodeSchnorrProofProductPayloadOverrides {
                expected_statement: Some(&bn_transfer_fx.statement_product),
            },
        ),
    );

    let mut marker_scalars = bn_mint_fx.proof_material.scalars_be_bytes;
    marker_scalars[4][31] = 0xAA;
    let marker_g2 = bn_mint_fx
        .proof_material
        .bn254_g2_first_messages
        .expect("BN254 mint carries G2 first messages");
    let marker_proof = build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
        form_descriptor: Some(DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint),
        view: Some(DeliveryProofView::SchnorrBn254G2FirstMessageMint(
            build_schnorr_bn254_g2_first_message_mint_proof_view(
                SchnorrBn254G2FirstMessageMintProofViewOverrides {
                    purpose: None,
                    schnorr_scalars: Some(marker_scalars),
                    g2_first_messages: Some(marker_g2),
                },
            ),
        )),
    });
    let scalar_fault_ver = build_schnorr_verifier_capability(
        ProofDecodeFaultPairing {
            inner: bn_pair,
            reject_sixth_scalar: true,
            force_identity_g2: false,
        },
        cshake,
        SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
    );
    let scalar_err = scalar_fault_ver.decode_proof_product(
        no_expected_form,
        build_decode_schnorr_proof_product_payload(
            &marker_proof,
            DecodeSchnorrProofProductPayloadOverrides::default(),
        ),
    );

    let mut coset_g2: [[u8; BN254_G2_EVM_BYTES]; 3] = marker_g2;
    coset_g2[1] = cofactor_coset_bn254_g2_evm_bytes();
    let coset_proof = build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
        form_descriptor: Some(DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint),
        view: Some(DeliveryProofView::SchnorrBn254G2FirstMessageMint(
            build_schnorr_bn254_g2_first_message_mint_proof_view(
                SchnorrBn254G2FirstMessageMintProofViewOverrides {
                    purpose: None,
                    schnorr_scalars: Some(bn_mint_fx.proof_material.scalars_be_bytes),
                    g2_first_messages: Some(coset_g2),
                },
            ),
        )),
    });
    let coset_err = bn_ver.decode_proof_product(
        no_expected_form,
        build_decode_schnorr_proof_product_payload(
            &coset_proof,
            DecodeSchnorrProofProductPayloadOverrides::default(),
        ),
    );

    let id_fault_ver = build_schnorr_verifier_capability(
        ProofDecodeFaultPairing {
            inner: bn_pair,
            reject_sixth_scalar: false,
            force_identity_g2: true,
        },
        cshake,
        SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
    );
    let id_mint_err = id_fault_ver.decode_proof_product(
        no_expected_form,
        build_decode_schnorr_proof_product_payload(
            &bn_mint_fx.proof_product,
            DecodeSchnorrProofProductPayloadOverrides::default(),
        ),
    );
    let id_transfer_err = id_fault_ver.decode_proof_product(
        no_expected_form,
        build_decode_schnorr_proof_product_payload(
            &bn_transfer_fx.proof_product,
            DecodeSchnorrProofProductPayloadOverrides::default(),
        ),
    );

    let valid_bn_mint = bn_ver
        .decode_proof_product(
            build_decode_schnorr_proof_product_params(DecodeSchnorrProofProductParamsOverrides {
                accepted_form: Some(DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint),
            }),
            build_decode_schnorr_proof_product_payload(
                &bn_mint_fx.proof_product,
                DecodeSchnorrProofProductPayloadOverrides {
                    expected_statement: Some(&bn_mint_fx.statement_product),
                },
            ),
        )
        .expect("BN254 mint decodes");
    let valid_bn_transfer = bn_ver
        .decode_proof_product(
            no_expected_form,
            build_decode_schnorr_proof_product_payload(
                &bn_transfer_fx.proof_product,
                DecodeSchnorrProofProductPayloadOverrides {
                    expected_statement: Some(&bn_transfer_fx.statement_product),
                },
            ),
        )
        .expect("BN254 transfer decodes");
    let valid_alt_d = bls_ver
        .decode_proof_product(
            no_expected_form,
            build_decode_schnorr_proof_product_payload(
                &alt_d_fx.proof_product,
                DecodeSchnorrProofProductPayloadOverrides {
                    expected_statement: Some(&alt_d_fx.statement_product),
                },
            ),
        )
        .expect("Alternative D mint decodes");

    // Assert
    assert_eq!(
        form_disagree,
        Err(SchnorrVerifierError::ProofFormDisagreesWithExpected {
            expected_form: DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer,
            actual_form: DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint,
        })
    );
    assert_eq!(
        non_pairing,
        Err(SchnorrVerifierError::NonPairingVerifierForm {
            verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
        })
    );
    assert_eq!(
        cross_curve,
        Err(SchnorrVerifierError::VerifierFormIncompatibleWithCurve {
            curve: PairingCurveIdentifier::Bn254,
            verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
        })
    );
    let ds_err = relational_ds_err.expect_err("mismatched expected_statement must fail");
    assert_eq!(
        ds_err,
        SchnorrVerifierError::DeliveryStatements(
            DeliveryStatementsError::StatementProofRelationMismatch
        )
    );
    assert_eq!(
        ds_err
            .source()
            .and_then(|s| s.downcast_ref::<DeliveryStatementsError>()),
        Some(&DeliveryStatementsError::StatementProofRelationMismatch)
    );
    assert_eq!(
        scalar_err,
        Err(SchnorrVerifierError::PairingCapability(
            PairingCapabilityError::ZeroScalarDisallowed {
                curve: PairingCurveIdentifier::Bn254,
            }
        ))
    );
    assert_eq!(
        coset_err,
        Err(SchnorrVerifierError::PairingCapability(
            PairingCapabilityError::PointOutsidePrimeSubgroup {
                curve: PairingCurveIdentifier::Bn254,
                group: PairingGroupIdentifier::G2,
            }
        ))
    );
    assert_eq!(
        id_mint_err,
        Err(SchnorrVerifierError::IdentityProofFirstMessage {
            slot: SchnorrFirstMessageSlot::MintMasterHpubG2,
        })
    );
    assert_eq!(
        id_transfer_err,
        Err(SchnorrVerifierError::IdentityProofFirstMessage {
            slot: SchnorrFirstMessageSlot::TransferAuthorPk2G2,
        })
    );
    match valid_bn_mint {
        SchnorrDecodedProof::MintRelation(m) => {
            assert_eq!(
                m.scalars_be_bytes,
                bn_mint_fx.proof_material.scalars_be_bytes
            );
            assert!(m.bn254_g2_first_messages.is_some());
        }
        SchnorrDecodedProof::ChainedTransfer(_) => panic!("expected MintRelation"),
    }
    match valid_bn_transfer {
        SchnorrDecodedProof::ChainedTransfer(t) => {
            assert_eq!(
                t.scalars_be_bytes,
                bn_transfer_fx.proof_material.scalars_be_bytes
            );
            assert!(t.bn254_g2_first_messages.is_some());
        }
        SchnorrDecodedProof::MintRelation(_) => panic!("expected ChainedTransfer"),
    }
    match valid_alt_d {
        SchnorrDecodedProof::MintRelation(m) => {
            assert_eq!(
                m.shared_t3_context_digest,
                alt_d_fx.statement_context.shared_t3_context_digest()
            );
            assert!(m.bn254_g2_first_messages.is_none());
        }
        SchnorrDecodedProof::ChainedTransfer(_) => panic!("expected MintRelation"),
    }
} // decode_proof_product_enforces_suite_receipt_scalar_and_bn254_g2_first_message_hygiene
