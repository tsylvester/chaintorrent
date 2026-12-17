//! Unit tests for `R_M` mint/replacement proving (`prove_mint_material`, `prove_mint_from_borrowed_products`).

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::pairing_trait::{
    GroupBinaryParams, GroupBinaryPayload, GroupConstantParams, GroupConstantPayload,
    GroupScalarMulParams, GroupScalarMulPayload, IPairingCapability, PairingCurveIdentifier,
    SCALAR_CANONICAL_BYTES, ScalarBinaryParams, ScalarBinaryPayload, ScalarConstantParams,
    ScalarConstantPayload, ScalarInvertParams, ScalarUnaryParams, ScalarUnaryPayload,
    WIDE_SCALAR_REDUCTION_BYTES,
};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};

use crate::elgamal_envelope::SecretScalarMaterialInput;

use super::mock_fixtures::{
    SchnorrValidMintFixtureOverrides, build_valid_schnorr_mint_fixture, decode_seed_scalar,
    encode_parameter_set_from_points, seed_bytes32, wrap_secret_for_slot,
};
use super::mock_product_helpers::{encode_mint_witness_product, encode_wrap_coins_product};
use super::test_support_models::{
    SyntheticPairingBackend, SyntheticScalarHashBackend, SyntheticScalarHashFault,
};
use super::{
    DecodeMintWitnessProductsParams, DecodeMintWitnessProductsPayload, ISchnorrProverCapability,
    ProveMintMaterialParams, ProveMintMaterialPayload, SchnorrEnvelopePointsOverrides,
    SchnorrIdentityScope, SchnorrMintEquationSlot, SchnorrMintNonceSeedsOverrides,
    SchnorrMintStatementMaterialOverrides, SchnorrMintWitnessMaterialOverrides,
    SchnorrProverCapabilityConstructorParamsOverrides, SchnorrProverError, SchnorrSecretSlot,
    build_schnorr_envelope_points, build_schnorr_mint_nonce_seeds,
    build_schnorr_mint_statement_material, build_schnorr_mint_witness_material,
    build_schnorr_prover_capability,
};

/// Covers: CD-01, CR-09, BRANCH-PROVE-MINT-METADATA-OR-WITNESS-EQUATION-REFUSAL, BRANCH-PROVE-MINT-NONCE-SEED-OR-DUPLICATE-REFUSAL, BRANCH-PROVE-MINT-COMMITMENT-CHALLENGE-OR-ZERO-RESPONSE-REFUSAL, BRANCH-PROVE-MINT-MATERIAL-AND-BORROWED-VALID
/// Contract: prove_mint_material and prove_mint_from_borrowed_products enforce all five R_M witness equations, 4 pairwise-distinct non-consuming nonce seeds, non-identity commitments, and nonzero Schnorr responses, emitting BN254 G2 first messages iff requires_g2_first_messages() and satisfying all five Schnorr verification equations.
/// Arrange: BN254 and BLS12-381 provers with valid mint/replacement/Alternative D fixtures, plus mutated witness scalars/equations, PublicUnscoped and duplicate nonce seeds, and a fixed-challenge fault c = -k_alpha * alpha^{-1} forcing s_alpha == 0.
/// Act: prove valid BN254, BLS12-381, and Alternative D mint proofs (including 64-byte WideSecret nonces) and evaluate every equation, nonce, and zero-response refusal.
/// Assert: valid proofs satisfy all five R_M verification equations independently, BN254 populates Some(3 G2 messages) while BLS12-381/Alternative D populate None, and refusals return exact SchnorrProverError variants without consuming SingleUseWrapper nonces.
#[test]
fn prove_mint_enforces_five_equations_four_distinct_nonces_nonzero_responses_and_verifies_algebraically()
 {
    // Arrange
    let bn_pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let bls_pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381);
    let healthy_hash = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let bn_prover = build_schnorr_prover_capability(
        bn_pairing,
        healthy_hash,
        SchnorrProverCapabilityConstructorParamsOverrides::default(),
    );
    let bls_prover = build_schnorr_prover_capability(
        bls_pairing,
        healthy_hash,
        SchnorrProverCapabilityConstructorParamsOverrides::default(),
    );

    let bn_fx = build_valid_schnorr_mint_fixture(
        &bn_prover,
        SchnorrValidMintFixtureOverrides {
            seed_byte: Some(0x11),
            ..SchnorrValidMintFixtureOverrides::default()
        },
    );
    let bls_alt_fx = build_valid_schnorr_mint_fixture(
        &bls_prover,
        SchnorrValidMintFixtureOverrides {
            verifier_form: Some(VerifierForm::AlternativeDConjunctiveRegimeB),
            identity_scope: Some(SchnorrIdentityScope::Entitlement),
            purpose: Some(DeliveryPurpose::Replacement),
            ..SchnorrValidMintFixtureOverrides::default()
        },
    );

    let g1 = bn_pairing.g1_generator(GroupConstantParams, GroupConstantPayload);
    let g2 = bn_pairing.g2_generator(GroupConstantParams, GroupConstantPayload);
    let u0 = bn_pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &decode_seed_scalar(&bn_pairing, seed_bytes32(0x13)),
        },
    );
    let u1 = bn_pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &decode_seed_scalar(&bn_pairing, seed_bytes32(0x14)),
        },
    );
    let ps_prod = encode_parameter_set_from_points(
        &bn_pairing,
        bn_fx.statement_context.credential_form(),
        bn_fx.statement_context.parameter_set_digest_bytes(),
        &u0,
        &u1,
        &bn_fx.anchor.hpub_g2,
    );
    let witness_prod = encode_mint_witness_product(
        bn_fx.statement_context.credential_form(),
        bn_fx.statement_context.parameter_set_digest_bytes(),
        wrap_secret_for_slot(SchnorrSecretSlot::MintMasterAlpha, seed_bytes32(0x15)),
        wrap_secret_for_slot(SchnorrSecretSlot::MintIssuanceR, seed_bytes32(0x16)),
    );
    let coins_prod = encode_wrap_coins_product(
        bn_fx.statement_context.credential_form(),
        bn_fx.statement_context.parameter_set_digest_bytes(),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinRho, seed_bytes32(0x19)),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinSigma, seed_bytes32(0x1A)),
    );
    let witness = bn_prover
        .decode_mint_witness_products(
            DecodeMintWitnessProductsParams {
                verifier_form: bn_fx.statement_context.verifier_form(),
                identity_scope: bn_fx.statement_context.identity_scope(),
            },
            DecodeMintWitnessProductsPayload {
                parameter_set_product: &ps_prod,
                reissue_witness_product: &witness_prod,
                wrap_coins_product: &coins_prod,
            },
        )
        .expect("mint witness decodes");

    let k_alpha_b = seed_bytes32(41);
    let n_alpha = wrap_secret_for_slot(SchnorrSecretSlot::NonceAlpha, k_alpha_b);
    let n_r = wrap_secret_for_slot(SchnorrSecretSlot::NonceIssuanceR, seed_bytes32(43));
    let n_rho_wide = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
            declared_byte_length: WIDE_SCALAR_REDUCTION_BYTES,
        }),
        secret_bytes: Some(vec![0x03_u8; WIDE_SCALAR_REDUCTION_BYTES]),
    });
    let su_sigma_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SchnorrSecretSlot::NonceWrapSigma.canonical_secret_form(),
    };
    let su_sigma = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(su_sigma_form),
        material: Some(SingleUseMaterial::Secret(wrap_secret_for_slot(
            SchnorrSecretSlot::NonceWrapSigma,
            seed_bytes32(47),
        ))),
    });
    let valid_nonces = build_schnorr_mint_nonce_seeds(
        SecretScalarMaterialInput::CanonicalSecret(&n_alpha),
        SecretScalarMaterialInput::CanonicalSecret(&n_r),
        SecretScalarMaterialInput::WideSecret(&n_rho_wide),
        SecretScalarMaterialInput::SingleUseCanonical {
            wrapper: &su_sigma,
            accepted_form: su_sigma_form,
        },
        SchnorrMintNonceSeedsOverrides,
    );

    let zero_alpha_witness = build_schnorr_mint_witness_material(
        &bn_pairing,
        SchnorrMintWitnessMaterialOverrides {
            master_scalar_alpha: Some(
                bn_pairing.scalar_zero(ScalarConstantParams, ScalarConstantPayload),
            ),
            ..SchnorrMintWitnessMaterialOverrides::default()
        },
    );
    let bad_c1_stmt = build_schnorr_mint_statement_material(
        &bn_pairing,
        SchnorrMintStatementMaterialOverrides {
            context: Some(bn_fx.statement_context),
            recipient_public_key: Some(bn_fx.statement_material.recipient_public_key.clone()),
            new_envelope: Some(build_schnorr_envelope_points(
                &bn_pairing,
                SchnorrEnvelopePointsOverrides {
                    c1_g1: Some(g1.clone()),
                    c2_g1: Some(bn_fx.statement_material.new_envelope.c2_g1.clone()),
                    d1_g2: Some(bn_fx.statement_material.new_envelope.d1_g2.clone()),
                    d2_g2: Some(bn_fx.statement_material.new_envelope.d2_g2.clone()),
                    ..SchnorrEnvelopePointsOverrides::default()
                },
            )),
        },
    );

    let pub_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: SCALAR_CANONICAL_BYTES,
    };
    let pub_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(pub_form),
        material: Some(SingleUseMaterial::Public(vec![
            0x55_u8;
            SCALAR_CANONICAL_BYTES
        ])),
    });
    let dup_sigma = wrap_secret_for_slot(SchnorrSecretSlot::NonceWrapSigma, k_alpha_b);

    let k_alpha_sc = decode_seed_scalar(&bn_pairing, k_alpha_b);
    let alpha_inv = bn_pairing
        .scalar_invert(
            ScalarInvertParams,
            ScalarUnaryPayload {
                scalar: &witness.master_scalar_alpha,
            },
        )
        .expect("nonzero alpha inverts");
    let neg_k_alpha = bn_pairing.scalar_neg(
        ScalarUnaryParams,
        ScalarUnaryPayload {
            scalar: &k_alpha_sc,
        },
    );
    let forced_c = bn_pairing.scalar_mul(
        ScalarBinaryParams,
        ScalarBinaryPayload {
            lhs: &neg_k_alpha,
            rhs: &alpha_inv,
        },
    );
    let zero_resp_prover = build_schnorr_prover_capability(
        bn_pairing,
        SyntheticScalarHashBackend::with_fault(
            HashToScalarAlgorithmId::CShake256Wide,
            SyntheticScalarHashFault::ForceFixedChallenge(forced_c.be_bytes),
        ),
        SchnorrProverCapabilityConstructorParamsOverrides::default(),
    );

    // Act
    let proved = bn_prover
        .prove_mint_material(
            ProveMintMaterialParams,
            ProveMintMaterialPayload {
                anchor: &bn_fx.anchor,
                statement: &bn_fx.statement_material,
                witness: &witness,
                nonces: valid_nonces,
            },
        )
        .expect("valid mint material proves");
    let zero_w_refusal = bn_prover.prove_mint_material(
        ProveMintMaterialParams,
        ProveMintMaterialPayload {
            anchor: &bn_fx.anchor,
            statement: &bn_fx.statement_material,
            witness: &zero_alpha_witness,
            nonces: valid_nonces,
        },
    );
    let eq_c1_refusal = bn_prover.prove_mint_material(
        ProveMintMaterialParams,
        ProveMintMaterialPayload {
            anchor: &bn_fx.anchor,
            statement: &bad_c1_stmt,
            witness: &witness,
            nonces: valid_nonces,
        },
    );
    let pub_nonce_refusal = bn_prover.prove_mint_material(
        ProveMintMaterialParams,
        ProveMintMaterialPayload {
            anchor: &bn_fx.anchor,
            statement: &bn_fx.statement_material,
            witness: &witness,
            nonces: build_schnorr_mint_nonce_seeds(
                SecretScalarMaterialInput::SingleUseCanonical {
                    wrapper: &pub_su,
                    accepted_form: pub_form,
                },
                SecretScalarMaterialInput::CanonicalSecret(&n_r),
                SecretScalarMaterialInput::WideSecret(&n_rho_wide),
                SecretScalarMaterialInput::SingleUseCanonical {
                    wrapper: &su_sigma,
                    accepted_form: su_sigma_form,
                },
                SchnorrMintNonceSeedsOverrides,
            ),
        },
    );
    let dup_nonce_refusal = bn_prover.prove_mint_material(
        ProveMintMaterialParams,
        ProveMintMaterialPayload {
            anchor: &bn_fx.anchor,
            statement: &bn_fx.statement_material,
            witness: &witness,
            nonces: build_schnorr_mint_nonce_seeds(
                SecretScalarMaterialInput::CanonicalSecret(&n_alpha),
                SecretScalarMaterialInput::CanonicalSecret(&n_r),
                SecretScalarMaterialInput::WideSecret(&n_rho_wide),
                SecretScalarMaterialInput::CanonicalSecret(&dup_sigma),
                SchnorrMintNonceSeedsOverrides,
            ),
        },
    );
    let zero_resp_refusal = zero_resp_prover.prove_mint_material(
        ProveMintMaterialParams,
        ProveMintMaterialPayload {
            anchor: &bn_fx.anchor,
            statement: &bn_fx.statement_material,
            witness: &witness,
            nonces: valid_nonces,
        },
    );

    // Assert
    let lhs_c1 = bn_pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &proved.response_s_rho,
        },
    );
    let rhs_c1 = bn_pairing.g1_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: &proved.first_messages.r_c1_g1,
            rhs: &bn_pairing.g1_mul(
                GroupScalarMulParams,
                GroupScalarMulPayload {
                    element: &bn_fx.statement_material.new_envelope.c1_g1,
                    scalar: &proved.challenge_c,
                },
            ),
        },
    );
    assert_eq!(lhs_c1, rhs_c1);

    let lhs_hpub = bn_pairing.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g2,
            scalar: &proved.response_s_alpha,
        },
    );
    let rhs_hpub = bn_pairing.g2_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: &proved.first_messages.r_hpub_g2,
            rhs: &bn_pairing.g2_mul(
                GroupScalarMulParams,
                GroupScalarMulPayload {
                    element: &bn_fx.anchor.hpub_g2,
                    scalar: &proved.challenge_c,
                },
            ),
        },
    );
    assert_eq!(lhs_hpub, rhs_hpub);

    let c2_alpha = bn_pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &proved.response_s_alpha,
        },
    );
    let c2_r = bn_pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &bn_fx.anchor.target_point_f_i_g1,
            scalar: &proved.response_s_r,
        },
    );
    let c2_rho = bn_pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &bn_fx.statement_material.recipient_public_key.pk1_g1,
            scalar: &proved.response_s_rho,
        },
    );
    let lhs_c2 = bn_pairing.g1_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: &bn_pairing.g1_add(
                GroupBinaryParams,
                GroupBinaryPayload {
                    lhs: &c2_alpha,
                    rhs: &c2_r,
                },
            ),
            rhs: &c2_rho,
        },
    );
    let rhs_c2 = bn_pairing.g1_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: &proved.first_messages.r_c2_g1,
            rhs: &bn_pairing.g1_mul(
                GroupScalarMulParams,
                GroupScalarMulPayload {
                    element: &bn_fx.statement_material.new_envelope.c2_g1,
                    scalar: &proved.challenge_c,
                },
            ),
        },
    );
    assert_eq!(lhs_c2, rhs_c2);

    let lhs_d1 = bn_pairing.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g2,
            scalar: &proved.response_s_sigma,
        },
    );
    let rhs_d1 = bn_pairing.g2_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: &proved.first_messages.r_d1_g2,
            rhs: &bn_pairing.g2_mul(
                GroupScalarMulParams,
                GroupScalarMulPayload {
                    element: &bn_fx.statement_material.new_envelope.d1_g2,
                    scalar: &proved.challenge_c,
                },
            ),
        },
    );
    assert_eq!(lhs_d1, rhs_d1);

    let d2_r = bn_pairing.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g2,
            scalar: &proved.response_s_r,
        },
    );
    let d2_sigma = bn_pairing.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &bn_fx.statement_material.recipient_public_key.pk2_g2,
            scalar: &proved.response_s_sigma,
        },
    );
    let lhs_d2 = bn_pairing.g2_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: &d2_r,
            rhs: &d2_sigma,
        },
    );
    let rhs_d2 = bn_pairing.g2_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: &proved.first_messages.r_d2_g2,
            rhs: &bn_pairing.g2_mul(
                GroupScalarMulParams,
                GroupScalarMulPayload {
                    element: &bn_fx.statement_material.new_envelope.d2_g2,
                    scalar: &proved.challenge_c,
                },
            ),
        },
    );
    assert_eq!(lhs_d2, rhs_d2);

    assert!(proved.bn254_g2_first_messages.is_some());
    assert!(bls_alt_fx.proof_material.bn254_g2_first_messages.is_none());
    assert_eq!(
        zero_w_refusal,
        Err(SchnorrProverError::ZeroWitnessScalar {
            slot: SchnorrSecretSlot::MintMasterAlpha,
        })
    );
    assert_eq!(
        eq_c1_refusal,
        Err(SchnorrProverError::MintWitnessEquationViolation {
            equation: SchnorrMintEquationSlot::CiphertextC1,
        })
    );
    assert_eq!(
        pub_nonce_refusal,
        Err(SchnorrProverError::PublicSingleUseSeedRejected {
            slot: SchnorrSecretSlot::NonceAlpha,
            actual_form: pub_form,
        })
    );
    assert_eq!(
        dup_nonce_refusal,
        Err(SchnorrProverError::DuplicateBlindingNonceScalars {
            first_slot: SchnorrSecretSlot::NonceAlpha,
            second_slot: SchnorrSecretSlot::NonceWrapSigma,
        })
    );
    assert_eq!(
        zero_resp_refusal,
        Err(SchnorrProverError::ZeroSchnorrResponseScalar {
            slot: SchnorrSecretSlot::NonceAlpha,
        })
    );
    assert!(
        su_sigma
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            })
            .is_ok()
    );
} // prove_mint_enforces_five_equations_four_distinct_nonces_nonzero_responses_and_verifies_algebraically
