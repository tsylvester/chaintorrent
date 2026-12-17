//! Unit tests for `E_o`-chained `R_T` transfer/grant proving (`prove_transfer_material`, `prove_transfer_from_borrowed_products`).

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::pairing_trait::{
    GroupBinaryParams, GroupBinaryPayload, GroupConstantParams, GroupConstantPayload,
    GroupScalarMulParams, GroupScalarMulPayload, GroupUnaryParams, GroupUnaryPayload,
    IPairingCapability, PairingCurveIdentifier, SCALAR_CANONICAL_BYTES, ScalarBinaryParams,
    ScalarBinaryPayload, ScalarInvertParams, ScalarUnaryParams, ScalarUnaryPayload,
};
use protocol_products::delivery_statements::DeliveryPurpose;

use crate::elgamal_envelope::{
    DeriveRecipientKeypairParams, DeriveRecipientKeypairPayload, ElGamalSecretSlot,
    IElGamalEnvelopeCapability, SecretScalarMaterialInput,
};

use super::mock_fixtures::{
    decode_seed_scalar, encode_parameter_set_from_points, seed_bytes32, wrap_secret_for_slot,
};
use super::mock_product_helpers::{
    encode_secret_key_product_for_suite, encode_transfer_witness_product, encode_wrap_coins_product,
};
use super::mock_transfer_fixture::{
    SchnorrValidTransferFixtureOverrides, build_valid_schnorr_transfer_fixture,
};
use super::test_support_models::{
    SyntheticPairingBackend, SyntheticPairingFault, SyntheticScalarHashBackend,
    SyntheticScalarHashFault,
};
use super::{
    DecodeTransferWitnessProductsParams, DecodeTransferWitnessProductsPayload,
    ISchnorrProverCapability, ProveTransferMaterialParams, ProveTransferMaterialPayload,
    SchnorrEnvelopePointsOverrides, SchnorrIdentityScope,
    SchnorrProverCapabilityConstructorParamsOverrides, SchnorrProverError, SchnorrSecretSlot,
    SchnorrTransferEquationSlot, SchnorrTransferNonceSeedsOverrides,
    SchnorrTransferStatementMaterialOverrides, build_schnorr_envelope_points,
    build_schnorr_prover_capability, build_schnorr_transfer_nonce_seeds,
    build_schnorr_transfer_statement_material,
};

/// Covers: CD-02, CR-09, BRANCH-PROVE-TRANSFER-SCOPE-METADATA-OR-CHAINED-EQUATION-REFUSAL, BRANCH-PROVE-TRANSFER-NONCE-SEED-OR-DUPLICATE-REFUSAL, BRANCH-PROVE-TRANSFER-COMMITMENT-CHALLENGE-OR-ZERO-RESPONSE-REFUSAL, BRANCH-PROVE-TRANSFER-MATERIAL-AND-BORROWED-VALID
/// Contract: prove_transfer_material and prove_transfer_from_borrowed_products enforce CD-08 grant scope, Boneh-Boyen pairing validity on (A_n, B_n), all six E_o-chained R_T equations, 5 pairwise-distinct nonces, and nonzero Schnorr responses across Resale, Asset Grant, and Alternative D.
/// Arrange: BN254 healthy, FalsePairingProduct, and forced-challenge provers with valid transfer/grant setups, mutated chained envelopes, public/duplicate nonces, and c = -k_x_s * x_s^{-1}.
/// Act: prove valid Resale and Asset Grant transfers, check chained verification equations independently, and evaluate pairing, equation, nonce, and zero-response refusals.
/// Assert: valid proof satisfies (-C1_o)^{s_x_s} * F_I^{s_s} * pk1_b^{s_rho} == R_c2 * (C2_n * C2_o^{-1})^c, BN254 populates Some(3 G2 first messages), and every refusal returns its exact SchnorrProverError variant.
#[test]
fn prove_transfer_enforces_chained_equations_pairing_validity_five_nonces_and_nonzero_responses() {
    // Arrange
    let bn_p = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let bls_p = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381);
    let healthy_h = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let prover = build_schnorr_prover_capability(
        bn_p,
        healthy_h,
        SchnorrProverCapabilityConstructorParamsOverrides::default(),
    );
    let grant_prover = build_schnorr_prover_capability(
        bls_p,
        healthy_h,
        SchnorrProverCapabilityConstructorParamsOverrides::default(),
    );
    let false_pair_prover = build_schnorr_prover_capability(
        SyntheticPairingBackend::with_fault(
            PairingCurveIdentifier::Bn254,
            SyntheticPairingFault::FalsePairingProduct,
        ),
        healthy_h,
        SchnorrProverCapabilityConstructorParamsOverrides::default(),
    );

    let resale_fx = build_valid_schnorr_transfer_fixture(
        &prover,
        SchnorrValidTransferFixtureOverrides {
            identity_scope: Some(SchnorrIdentityScope::Entitlement),
            purpose: Some(DeliveryPurpose::Resale),
            seed_byte: Some(0x21),
            ..SchnorrValidTransferFixtureOverrides::default()
        },
    );
    let bn_g1 = bn_p.g1_generator(GroupConstantParams, GroupConstantPayload);
    let bn_g2 = bn_p.g2_generator(GroupConstantParams, GroupConstantPayload);
    let bn_ps = encode_parameter_set_from_points(
        &bn_p,
        resale_fx.statement_context.credential_form(),
        resale_fx.statement_context.parameter_set_digest_bytes(),
        &bn_p.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &bn_g1,
                scalar: &decode_seed_scalar(&bn_p, seed_bytes32(0x23)),
            },
        ),
        &bn_p.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &bn_g1,
                scalar: &decode_seed_scalar(&bn_p, seed_bytes32(0x24)),
            },
        ),
        &bn_p.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &bn_g2,
                scalar: &decode_seed_scalar(&bn_p, seed_bytes32(0x25)),
            },
        ),
    );
    let author_x_sw = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(ElGamalSecretSlot::RecipientScalarX.canonical_secret_form()),
        secret_bytes: Some(seed_bytes32(0x28).to_vec()),
    });
    let author_y_sw = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(ElGamalSecretSlot::RecipientScalarY.canonical_secret_form()),
        secret_bytes: Some(seed_bytes32(0x29).to_vec()),
    });
    let bn_author_kp = prover
        .elgamal()
        .derive_recipient_keypair(
            DeriveRecipientKeypairParams {
                envelope_algebra: resale_fx.statement_context.envelope_algebra(),
            },
            DeriveRecipientKeypairPayload {
                scalar_x_seed: SecretScalarMaterialInput::CanonicalSecret(&author_x_sw),
                scalar_y_seed: SecretScalarMaterialInput::CanonicalSecret(&author_y_sw),
            },
        )
        .expect("BN254 author keypair derives");
    let bn_author_sk = encode_secret_key_product_for_suite(
        resale_fx.statement_context.suite_id_bytes(),
        &bn_author_kp.secret_key,
    );
    let bn_w_prod = encode_transfer_witness_product(
        resale_fx.statement_context.credential_form(),
        resale_fx.statement_context.parameter_set_digest_bytes(),
        wrap_secret_for_slot(
            SchnorrSecretSlot::TransferRerandomizationS,
            seed_bytes32(0x27),
        ),
    );
    let bn_c_prod = encode_wrap_coins_product(
        resale_fx.statement_context.credential_form(),
        resale_fx.statement_context.parameter_set_digest_bytes(),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinRho, seed_bytes32(0x2E)),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinSigma, seed_bytes32(0x2F)),
    );
    let witness = prover
        .decode_transfer_witness_products(
            DecodeTransferWitnessProductsParams {
                verifier_form: resale_fx.statement_context.verifier_form(),
                identity_scope: SchnorrIdentityScope::Entitlement,
                purpose: DeliveryPurpose::Resale,
            },
            DecodeTransferWitnessProductsPayload {
                parameter_set_product: &bn_ps,
                author_secret_key_product: &bn_author_sk,
                expected_author_public_key: Some(&resale_fx.statement_material.author_public_key),
                reissue_witness_product: &bn_w_prod,
                wrap_coins_product: &bn_c_prod,
            },
        )
        .expect("BN254 transfer witness decodes");
    let anchor = resale_fx.anchor;
    let stmt = resale_fx.statement_material;

    let grant_fx = build_valid_schnorr_transfer_fixture(
        &grant_prover,
        SchnorrValidTransferFixtureOverrides {
            identity_scope: Some(SchnorrIdentityScope::Asset),
            purpose: Some(DeliveryPurpose::Grant),
            seed_byte: Some(0x21),
            ..SchnorrValidTransferFixtureOverrides::default()
        },
    );
    let bls_g1 = bls_p.g1_generator(GroupConstantParams, GroupConstantPayload);
    let bls_g2 = bls_p.g2_generator(GroupConstantParams, GroupConstantPayload);
    let bls_ps = encode_parameter_set_from_points(
        &bls_p,
        grant_fx.statement_context.credential_form(),
        grant_fx.statement_context.parameter_set_digest_bytes(),
        &bls_p.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &bls_g1,
                scalar: &decode_seed_scalar(&bls_p, seed_bytes32(0x23)),
            },
        ),
        &bls_p.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &bls_g1,
                scalar: &decode_seed_scalar(&bls_p, seed_bytes32(0x24)),
            },
        ),
        &bls_p.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &bls_g2,
                scalar: &decode_seed_scalar(&bls_p, seed_bytes32(0x25)),
            },
        ),
    );
    let bls_author_kp = grant_prover
        .elgamal()
        .derive_recipient_keypair(
            DeriveRecipientKeypairParams {
                envelope_algebra: grant_fx.statement_context.envelope_algebra(),
            },
            DeriveRecipientKeypairPayload {
                scalar_x_seed: SecretScalarMaterialInput::CanonicalSecret(&author_x_sw),
                scalar_y_seed: SecretScalarMaterialInput::CanonicalSecret(&author_y_sw),
            },
        )
        .expect("BLS12-381 author keypair derives");
    let bls_author_sk = encode_secret_key_product_for_suite(
        grant_fx.statement_context.suite_id_bytes(),
        &bls_author_kp.secret_key,
    );
    let bls_w_prod = encode_transfer_witness_product(
        grant_fx.statement_context.credential_form(),
        grant_fx.statement_context.parameter_set_digest_bytes(),
        wrap_secret_for_slot(
            SchnorrSecretSlot::TransferRerandomizationS,
            seed_bytes32(0x27),
        ),
    );
    let bls_c_prod = encode_wrap_coins_product(
        grant_fx.statement_context.credential_form(),
        grant_fx.statement_context.parameter_set_digest_bytes(),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinRho, seed_bytes32(0x2E)),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinSigma, seed_bytes32(0x2F)),
    );
    let g_witness = grant_prover
        .decode_transfer_witness_products(
            DecodeTransferWitnessProductsParams {
                verifier_form: grant_fx.statement_context.verifier_form(),
                identity_scope: SchnorrIdentityScope::Asset,
                purpose: DeliveryPurpose::Grant,
            },
            DecodeTransferWitnessProductsPayload {
                parameter_set_product: &bls_ps,
                author_secret_key_product: &bls_author_sk,
                expected_author_public_key: Some(&grant_fx.statement_material.author_public_key),
                reissue_witness_product: &bls_w_prod,
                wrap_coins_product: &bls_c_prod,
            },
        )
        .expect("BLS12-381 grant witness decodes");
    let g_anchor = grant_fx.anchor;
    let g_stmt = grant_fx.statement_material;

    let k_x_b = seed_bytes32(51);
    let n1 = wrap_secret_for_slot(SchnorrSecretSlot::NonceAuthorX, k_x_b);
    let n2 = wrap_secret_for_slot(SchnorrSecretSlot::NonceAuthorY, seed_bytes32(53));
    let n3 = wrap_secret_for_slot(SchnorrSecretSlot::NonceRerandomizationS, seed_bytes32(59));
    let n4 = wrap_secret_for_slot(SchnorrSecretSlot::NonceWrapRho, seed_bytes32(61));
    let n5 = wrap_secret_for_slot(SchnorrSecretSlot::NonceWrapSigma, seed_bytes32(67));
    let nonces = build_schnorr_transfer_nonce_seeds(
        SecretScalarMaterialInput::CanonicalSecret(&n1),
        SecretScalarMaterialInput::CanonicalSecret(&n2),
        SecretScalarMaterialInput::CanonicalSecret(&n3),
        SecretScalarMaterialInput::CanonicalSecret(&n4),
        SecretScalarMaterialInput::CanonicalSecret(&n5),
        SchnorrTransferNonceSeedsOverrides,
    );
    let bad_chained_stmt = build_schnorr_transfer_statement_material(
        &bn_p,
        SchnorrTransferStatementMaterialOverrides {
            context: Some(stmt.context),
            author_public_key: Some(stmt.author_public_key.clone()),
            recipient_public_key: Some(stmt.recipient_public_key.clone()),
            previous_envelope_digest: Some(stmt.previous_envelope_digest),
            previous_envelope: Some(stmt.previous_envelope.clone()),
            new_envelope: Some(build_schnorr_envelope_points(
                &bn_p,
                SchnorrEnvelopePointsOverrides {
                    c1_g1: Some(stmt.new_envelope.c1_g1.clone()),
                    c2_g1: Some(anchor.g1.clone()),
                    d1_g2: Some(stmt.new_envelope.d1_g2.clone()),
                    d2_g2: Some(stmt.new_envelope.d2_g2.clone()),
                    ..SchnorrEnvelopePointsOverrides::default()
                },
            )),
        },
    );

    let unchanged_env_stmt = build_schnorr_transfer_statement_material(
        &bn_p,
        SchnorrTransferStatementMaterialOverrides {
            context: Some(stmt.context),
            previous_envelope: Some(stmt.previous_envelope.clone()),
            new_envelope: Some(stmt.previous_envelope.clone()),
            ..SchnorrTransferStatementMaterialOverrides::default()
        },
    );

    let pub_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: SCALAR_CANONICAL_BYTES,
    };
    let pub_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(pub_form),
        material: Some(SingleUseMaterial::Public(vec![
            0x77_u8;
            SCALAR_CANONICAL_BYTES
        ])),
    });
    let dup_n5 = wrap_secret_for_slot(SchnorrSecretSlot::NonceWrapSigma, k_x_b);

    let pairing = prover.pairing();
    let k_x_sc = decode_seed_scalar(pairing, k_x_b);
    let x_inv = pairing
        .scalar_invert(
            ScalarInvertParams,
            ScalarUnaryPayload {
                scalar: &witness.author_scalar_x,
            },
        )
        .expect("nonzero x_s inverts");
    let neg_k_x = pairing.scalar_neg(ScalarUnaryParams, ScalarUnaryPayload { scalar: &k_x_sc });
    let forced_c = pairing.scalar_mul(
        ScalarBinaryParams,
        ScalarBinaryPayload {
            lhs: &neg_k_x,
            rhs: &x_inv,
        },
    );
    let zero_resp_prover = build_schnorr_prover_capability(
        bn_p,
        SyntheticScalarHashBackend::with_fault(
            HashToScalarAlgorithmId::CShake256Wide,
            SyntheticScalarHashFault::ForceFixedChallenge(forced_c.be_bytes),
        ),
        SchnorrProverCapabilityConstructorParamsOverrides::default(),
    );

    // Act
    let proved_resale = prover
        .prove_transfer_material(
            ProveTransferMaterialParams,
            ProveTransferMaterialPayload {
                anchor: &anchor,
                statement: &stmt,
                witness: &witness,
                nonces,
            },
        )
        .expect("valid resale transfer proves");
    let proved_grant = grant_prover
        .prove_transfer_material(
            ProveTransferMaterialParams,
            ProveTransferMaterialPayload {
                anchor: &g_anchor,
                statement: &g_stmt,
                witness: &g_witness,
                nonces,
            },
        )
        .expect("valid Asset-scoped grant proves");

    let pairing_eq_refusal = false_pair_prover.prove_transfer_material(
        ProveTransferMaterialParams,
        ProveTransferMaterialPayload {
            anchor: &anchor,
            statement: &stmt,
            witness: &witness,
            nonces,
        },
    );
    let chained_c2_refusal = prover.prove_transfer_material(
        ProveTransferMaterialParams,
        ProveTransferMaterialPayload {
            anchor: &anchor,
            statement: &bad_chained_stmt,
            witness: &witness,
            nonces,
        },
    );
    let unchanged_refusal = prover.prove_transfer_material(
        ProveTransferMaterialParams,
        ProveTransferMaterialPayload {
            anchor: &anchor,
            statement: &unchanged_env_stmt,
            witness: &witness,
            nonces,
        },
    );
    let pub_nonce_refusal = prover.prove_transfer_material(
        ProveTransferMaterialParams,
        ProveTransferMaterialPayload {
            anchor: &anchor,
            statement: &stmt,
            witness: &witness,
            nonces: build_schnorr_transfer_nonce_seeds(
                SecretScalarMaterialInput::CanonicalSecret(&n1),
                SecretScalarMaterialInput::CanonicalSecret(&n2),
                SecretScalarMaterialInput::SingleUseCanonical {
                    wrapper: &pub_su,
                    accepted_form: pub_form,
                },
                SecretScalarMaterialInput::CanonicalSecret(&n4),
                SecretScalarMaterialInput::CanonicalSecret(&n5),
                SchnorrTransferNonceSeedsOverrides,
            ),
        },
    );
    let dup_nonce_refusal = prover.prove_transfer_material(
        ProveTransferMaterialParams,
        ProveTransferMaterialPayload {
            anchor: &anchor,
            statement: &stmt,
            witness: &witness,
            nonces: build_schnorr_transfer_nonce_seeds(
                SecretScalarMaterialInput::CanonicalSecret(&n1),
                SecretScalarMaterialInput::CanonicalSecret(&n2),
                SecretScalarMaterialInput::CanonicalSecret(&n3),
                SecretScalarMaterialInput::CanonicalSecret(&n4),
                SecretScalarMaterialInput::CanonicalSecret(&dup_n5),
                SchnorrTransferNonceSeedsOverrides,
            ),
        },
    );
    let zero_resp_refusal = zero_resp_prover.prove_transfer_material(
        ProveTransferMaterialParams,
        ProveTransferMaterialPayload {
            anchor: &anchor,
            statement: &stmt,
            witness: &witness,
            nonces,
        },
    );

    // Assert
    let neg_c1_o = pairing.g1_neg(
        GroupUnaryParams,
        GroupUnaryPayload {
            element: &stmt.previous_envelope.c1_g1,
        },
    );
    let t1 = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &neg_c1_o,
            scalar: &proved_resale.response_s_x_s,
        },
    );
    let t2 = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &anchor.target_point_f_i_g1,
            scalar: &proved_resale.response_s_s,
        },
    );
    let t3 = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &stmt.recipient_public_key.pk1_g1,
            scalar: &proved_resale.response_s_rho,
        },
    );
    let lhs_c2 = pairing.g1_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: &pairing.g1_add(GroupBinaryParams, GroupBinaryPayload { lhs: &t1, rhs: &t2 }),
            rhs: &t3,
        },
    );
    let delta_c2 = pairing.g1_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: &stmt.new_envelope.c2_g1,
            rhs: &pairing.g1_neg(
                GroupUnaryParams,
                GroupUnaryPayload {
                    element: &stmt.previous_envelope.c2_g1,
                },
            ),
        },
    );
    let rhs_c2 = pairing.g1_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: &proved_resale.first_messages.r_c2_g1,
            rhs: &pairing.g1_mul(
                GroupScalarMulParams,
                GroupScalarMulPayload {
                    element: &delta_c2,
                    scalar: &proved_resale.challenge_c,
                },
            ),
        },
    );
    assert_eq!(lhs_c2, rhs_c2);
    assert!(proved_resale.bn254_g2_first_messages.is_some());
    assert!(proved_grant.bn254_g2_first_messages.is_none());
    assert_eq!(
        pairing_eq_refusal,
        Err(SchnorrProverError::InvalidCredentialPairingEquation)
    );
    assert_eq!(
        chained_c2_refusal,
        Err(SchnorrProverError::TransferWitnessEquationViolation {
            equation: SchnorrTransferEquationSlot::ChainedCiphertextC2,
        })
    );
    assert_eq!(
        unchanged_refusal,
        Err(SchnorrProverError::UnchangedChainedEnvelope)
    );
    assert_eq!(
        pub_nonce_refusal,
        Err(SchnorrProverError::PublicSingleUseSeedRejected {
            slot: SchnorrSecretSlot::NonceRerandomizationS,
            actual_form: pub_form,
        })
    );
    assert_eq!(
        dup_nonce_refusal,
        Err(SchnorrProverError::DuplicateBlindingNonceScalars {
            first_slot: SchnorrSecretSlot::NonceAuthorX,
            second_slot: SchnorrSecretSlot::NonceWrapSigma,
        })
    );
    assert_eq!(
        zero_resp_refusal,
        Err(SchnorrProverError::ZeroSchnorrResponseScalar {
            slot: SchnorrSecretSlot::NonceAuthorX,
        })
    );
} // prove_transfer_enforces_chained_equations_pairing_validity_five_nonces_and_nonzero_responses
