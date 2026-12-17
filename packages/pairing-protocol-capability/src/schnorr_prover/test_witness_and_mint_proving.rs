//! Unit tests for non-consuming witness product decoding (`decode_mint_witness_products`, `decode_transfer_witness_products`).

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::pairing_trait::{
    GroupConstantParams, GroupConstantPayload, GroupScalarMulParams, GroupScalarMulPayload,
    IPairingCapability, PairingCurveIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use crate::elgamal_envelope::{
    DeriveRecipientKeypairParams, DeriveRecipientKeypairPayload, ElGamalSecretSlot,
    IElGamalEnvelopeCapability, SecretScalarMaterialInput,
};

use super::mock_fixtures::{
    decode_seed_scalar, encode_parameter_set_from_points, seed_bytes32, wrap_secret_for_slot,
};
use super::mock_product_helpers::{
    encode_mint_witness_product, encode_secret_key_product_for_suite,
    encode_transfer_witness_product, encode_wrap_coins_product,
};
use super::test_support_models::{SyntheticPairingBackend, SyntheticScalarHashBackend};
use super::{
    DecodeMintWitnessProductsParams, DecodeMintWitnessProductsPayload,
    DecodeTransferWitnessProductsParams, DecodeTransferWitnessProductsPayload,
    ISchnorrProverCapability, SchnorrIdentityScope, SchnorrMintEquationSlot,
    SchnorrProverCapabilityConstructorParamsOverrides, SchnorrProverError, SchnorrPublicKeyPoints,
    SchnorrSecretSlot, SchnorrTransferEquationSlot, build_schnorr_prover_capability,
};

/// Covers: CD-01, CD-02, CR-09, BRANCH-WITNESS-DECODE-VERIFIER-SCOPE-OR-GRANT-REFUSAL, BRANCH-WITNESS-DECODE-RECEIPT-OR-CROSS-DIGEST-REFUSAL, BRANCH-WITNESS-DECODE-SCALAR-DUPLICATE-OR-KEYPAIR-REFUSAL, BRANCH-WITNESS-DECODE-VALID
/// Contract: decode_mint_witness_products and decode_transfer_witness_products enforce verifier/scope/grant gating, cross-product parameter_set_digest agreement, and hpub / author-public-key consistency without consuming ReissueWitnessProduct or WrapCoinsProduct.
/// Arrange: BN254 SchnorrProverCapability with matching parameter-set, author-keypair, mint/transfer witness, and wrap-coin products, plus mismatched-digest, mismatched-hpub, mismatched-author-key, and Entitlement-Grant variations.
/// Act: invoke decode_mint_witness_products and decode_transfer_witness_products on valid and invalid inputs, then commit the borrowed single-use products.
/// Assert: valid calls return SchnorrMintWitnessMaterial and SchnorrTransferWitnessMaterial while leaving single-use products unconsumed for subsequent commit, and every refusal returns its exact SchnorrProverError variant.
#[test]
fn decode_witness_products_validates_digests_and_public_keys_without_consuming_single_use_inputs() {
    // Arrange
    let pairing = SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254);
    let scalar_hash = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let prover = build_schnorr_prover_capability(
        pairing,
        scalar_hash,
        SchnorrProverCapabilityConstructorParamsOverrides::default(),
    );

    let g1 = pairing.g1_generator(GroupConstantParams, GroupConstantPayload);
    let g2 = pairing.g2_generator(GroupConstantParams, GroupConstantPayload);
    let alpha_b = seed_bytes32(3);
    let r_b = seed_bytes32(5);
    let s_b = seed_bytes32(7);
    let rho_b = seed_bytes32(11);
    let sigma_b = seed_bytes32(13);
    let alpha = decode_seed_scalar(&pairing, alpha_b);
    let u0 = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &decode_seed_scalar(&pairing, seed_bytes32(17)),
        },
    );
    let hpub = pairing.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g2,
            scalar: &alpha,
        },
    );

    let digest_a = [0x41_u8; BYTES64_IDENTIFIER_BYTES];
    let digest_b = [0x42_u8; BYTES64_IDENTIFIER_BYTES];
    let cf = CredentialForm::BonehBoyenBn254Asset;
    let ps_prod = encode_parameter_set_from_points(&pairing, cf, digest_a, &u0, &u0, &hpub);

    let mint_witness_prod = encode_mint_witness_product(
        cf,
        digest_a,
        wrap_secret_for_slot(SchnorrSecretSlot::MintMasterAlpha, alpha_b),
        wrap_secret_for_slot(SchnorrSecretSlot::MintIssuanceR, r_b),
    );
    let wrong_alpha_witness_prod = encode_mint_witness_product(
        cf,
        digest_a,
        wrap_secret_for_slot(SchnorrSecretSlot::MintMasterAlpha, seed_bytes32(29)),
        wrap_secret_for_slot(SchnorrSecretSlot::MintIssuanceR, r_b),
    );
    let xfer_witness_prod = encode_transfer_witness_product(
        cf,
        digest_a,
        wrap_secret_for_slot(SchnorrSecretSlot::TransferRerandomizationS, s_b),
    );
    let coins_prod_a = encode_wrap_coins_product(
        cf,
        digest_a,
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinRho, rho_b),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinSigma, sigma_b),
    );
    let coins_prod_b = encode_wrap_coins_product(
        cf,
        digest_b,
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinRho, rho_b),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinSigma, sigma_b),
    );

    let author_kp = prover
        .elgamal()
        .derive_recipient_keypair(
            DeriveRecipientKeypairParams {
                envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBn254,
            },
            DeriveRecipientKeypairPayload {
                scalar_x_seed: SecretScalarMaterialInput::CanonicalSecret(&build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(
                            ElGamalSecretSlot::RecipientScalarX.canonical_secret_form(),
                        ),
                        secret_bytes: Some(seed_bytes32(19).to_vec()),
                    },
                )),
                scalar_y_seed: SecretScalarMaterialInput::CanonicalSecret(&build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(
                            ElGamalSecretSlot::RecipientScalarY.canonical_secret_form(),
                        ),
                        secret_bytes: Some(seed_bytes32(23).to_vec()),
                    },
                )),
            },
        )
        .expect("author keypair derives");
    let other_kp = prover
        .elgamal()
        .derive_recipient_keypair(
            DeriveRecipientKeypairParams {
                envelope_algebra: EnvelopeAlgebraIdentifier::ElGamalBn254,
            },
            DeriveRecipientKeypairPayload {
                scalar_x_seed: SecretScalarMaterialInput::CanonicalSecret(&build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(
                            ElGamalSecretSlot::RecipientScalarX.canonical_secret_form(),
                        ),
                        secret_bytes: Some(seed_bytes32(31).to_vec()),
                    },
                )),
                scalar_y_seed: SecretScalarMaterialInput::CanonicalSecret(&build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(
                            ElGamalSecretSlot::RecipientScalarY.canonical_secret_form(),
                        ),
                        secret_bytes: Some(seed_bytes32(37).to_vec()),
                    },
                )),
            },
        )
        .expect("other keypair derives");
    let author_sk_prod = encode_secret_key_product_for_suite(
        [0x11_u8; BYTES64_IDENTIFIER_BYTES],
        &author_kp.secret_key,
    );
    let author_pk_pts = SchnorrPublicKeyPoints::from(&author_kp.public_key);
    let wrong_pk_pts = SchnorrPublicKeyPoints::from(&other_kp.public_key);

    // Act
    let grant_refusal = prover.decode_transfer_witness_products(
        DecodeTransferWitnessProductsParams {
            verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
            identity_scope: SchnorrIdentityScope::Entitlement,
            purpose: DeliveryPurpose::Grant,
        },
        DecodeTransferWitnessProductsPayload {
            parameter_set_product: &ps_prod,
            author_secret_key_product: &author_sk_prod,
            expected_author_public_key: Some(&author_pk_pts),
            reissue_witness_product: &xfer_witness_prod,
            wrap_coins_product: &coins_prod_a,
        },
    );
    let non_transfer_purpose_refusal = prover.decode_transfer_witness_products(
        DecodeTransferWitnessProductsParams {
            verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
            identity_scope: SchnorrIdentityScope::Asset,
            purpose: DeliveryPurpose::Mint,
        },
        DecodeTransferWitnessProductsPayload {
            parameter_set_product: &ps_prod,
            author_secret_key_product: &author_sk_prod,
            expected_author_public_key: Some(&author_pk_pts),
            reissue_witness_product: &xfer_witness_prod,
            wrap_coins_product: &coins_prod_a,
        },
    );
    let digest_refusal = prover.decode_mint_witness_products(
        DecodeMintWitnessProductsParams {
            verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
            identity_scope: SchnorrIdentityScope::Asset,
        },
        DecodeMintWitnessProductsPayload {
            parameter_set_product: &ps_prod,
            reissue_witness_product: &mint_witness_prod,
            wrap_coins_product: &coins_prod_b,
        },
    );
    let hpub_refusal = prover.decode_mint_witness_products(
        DecodeMintWitnessProductsParams {
            verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
            identity_scope: SchnorrIdentityScope::Asset,
        },
        DecodeMintWitnessProductsPayload {
            parameter_set_product: &ps_prod,
            reissue_witness_product: &wrong_alpha_witness_prod,
            wrap_coins_product: &coins_prod_a,
        },
    );
    let author_pk_refusal = prover.decode_transfer_witness_products(
        DecodeTransferWitnessProductsParams {
            verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
            identity_scope: SchnorrIdentityScope::Asset,
            purpose: DeliveryPurpose::Resale,
        },
        DecodeTransferWitnessProductsPayload {
            parameter_set_product: &ps_prod,
            author_secret_key_product: &author_sk_prod,
            expected_author_public_key: Some(&wrong_pk_pts),
            reissue_witness_product: &xfer_witness_prod,
            wrap_coins_product: &coins_prod_a,
        },
    );

    let mint_witness = prover
        .decode_mint_witness_products(
            DecodeMintWitnessProductsParams {
                verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
                identity_scope: SchnorrIdentityScope::Asset,
            },
            DecodeMintWitnessProductsPayload {
                parameter_set_product: &ps_prod,
                reissue_witness_product: &mint_witness_prod,
                wrap_coins_product: &coins_prod_a,
            },
        )
        .expect("valid mint witness products decode");
    let xfer_witness = prover
        .decode_transfer_witness_products(
            DecodeTransferWitnessProductsParams {
                verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
                identity_scope: SchnorrIdentityScope::Asset,
                purpose: DeliveryPurpose::Grant,
            },
            DecodeTransferWitnessProductsPayload {
                parameter_set_product: &ps_prod,
                author_secret_key_product: &author_sk_prod,
                expected_author_public_key: Some(&author_pk_pts),
                reissue_witness_product: &xfer_witness_prod,
                wrap_coins_product: &coins_prod_a,
            },
        )
        .expect("valid transfer witness products decode");

    // Assert
    assert_eq!(
        grant_refusal,
        Err(SchnorrProverError::HolderAssistedGrantRefusedForScope {
            identity_scope: SchnorrIdentityScope::Entitlement,
        })
    );
    assert_eq!(
        non_transfer_purpose_refusal,
        Err(SchnorrProverError::RelationModeDisagreesWithPurpose {
            expected_chained_transfer: true,
            purpose: DeliveryPurpose::Mint,
        })
    );
    assert_eq!(
        digest_refusal,
        Err(SchnorrProverError::ParameterSetDigestDisagreement)
    );
    assert_eq!(
        hpub_refusal,
        Err(SchnorrProverError::MintWitnessEquationViolation {
            equation: SchnorrMintEquationSlot::MasterPublicKeyHpub,
        })
    );
    assert_eq!(
        author_pk_refusal,
        Err(SchnorrProverError::TransferWitnessEquationViolation {
            equation: SchnorrTransferEquationSlot::AuthorPublicKeyG1,
        })
    );
    assert_eq!(mint_witness.master_scalar_alpha, alpha);
    assert_eq!(xfer_witness.author_scalar_x, author_kp.secret_key.scalar_x);

    // Single-use products remain unconsumed after borrow decoding
    assert!(
        mint_witness_prod
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            })
            .is_ok()
    );
    assert!(
        coins_prod_a
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            })
            .is_ok()
    );
} // decode_witness_products_validates_digests_and_public_keys_without_consuming_single_use_inputs
