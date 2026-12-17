//! End-to-end cryptographically valid `R_M` mint/replacement fixture builder [`build_valid_schnorr_mint_fixture`] for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    EncodePointParams, GroupBinaryParams, GroupBinaryPayload, GroupConstantParams,
    GroupConstantPayload, GroupInspectPayload, GroupScalarMulParams, GroupScalarMulPayload,
    IPairingCapability, SourceGroupEncodingFormat,
};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES,
};
use protocol_products::merkle_commitment::MERKLE_ROOT_BYTE_LENGTH;

use crate::elgamal_envelope::{
    DeriveRecipientKeypairParams, DeriveRecipientKeypairPayload, EVM_PRINCIPAL_BYTE_LENGTH,
    ElGamalSecretSlot, IElGamalEnvelopeCapability, PROTOCOL_PRINCIPAL_BYTE_LENGTH,
    SecretScalarMaterialInput,
};

use super::interface::{
    SchnorrAssetRootScheme, SchnorrEntitlementBytes, SchnorrIdentityScope, SchnorrPqAnchorScheme,
    SchnorrPrincipalBytes, SchnorrSecretSlot, SchnorrStatementContext,
    SchnorrStatementContextConstructorParams,
};
use super::interface_capability::{
    DecodeMintStatementProductParams, DecodeMintStatementProductPayload, ISchnorrProverCapability,
    ProveMintFromBorrowedProductsParams, ProveMintFromBorrowedProductsPayload,
    ResolveVerificationAnchorParams, ResolveVerificationAnchorPayload,
    SchnorrSuiteDeclarationParams, SchnorrSuiteDeclarationPayload,
};
use super::interface_error::SchnorrValidMintFixture;
use super::interface_material::{SchnorrMintNonceSeeds, SchnorrProverCapability};
use super::mock::{
    DEFAULT_ASSET_ROOT_BYTE, DEFAULT_AUTHOR_BYTE, DEFAULT_CHAIN_ID, DEFAULT_CONTRACT_BYTE,
    DEFAULT_EXPIRY_UNIX_SECONDS, DEFAULT_PARAM_DIGEST_BYTE, DEFAULT_PQ_COMMITMENT_BYTE,
    DEFAULT_RECIPIENT_BYTE, DEFAULT_SHARED_T3_BYTE, DEFAULT_SOURCE_ENTITLEMENT_BYTE,
    DEFAULT_SUITE_ID_BYTE, default_verifier_form_for_curve,
};
use super::mock_product_helpers::{
    encode_envelope_product_from_evm_slices, encode_mint_proof_product_from_material,
    encode_mint_statement_product_from_context, encode_mint_witness_product,
    encode_public_key_product_for_suite, encode_wrap_coins_product,
};
pub(super) use super::mock_seed_helpers::{
    decode_seed_scalar, distinct_seed_byte, encode_parameter_set_from_points, seed_bytes32,
    wrap_secret_for_slot,
};

/// Optional configuration overrides for [`build_valid_schnorr_mint_fixture`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrValidMintFixtureOverrides {
    /// Optional replacement [`VerifierForm`] (defaults to suite's classical pairing verifier form).
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement [`SchnorrIdentityScope`] (defaults to `Entitlement` on `AlternativeDConjunctive*`, else `Asset`).
    pub identity_scope: Option<SchnorrIdentityScope>,
    /// Optional replacement [`DeliveryPurpose`] (`Mint` or `Replacement`; defaults to `Mint`).
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement [`SchnorrAssetRootScheme`] (`CtMerkle512_4kV1` by default).
    pub asset_root_scheme: Option<SchnorrAssetRootScheme>,
    /// When `Some(true)`, uses `Protocol64` principals and entitlements; defaults to `Evm20` / `EvmUint256`.
    pub use_protocol64_addressing: Option<bool>,
    /// Optional deterministic seed offset (`1..=200`).
    pub seed_byte: Option<u8>,
}

/// Builds a real end-to-end cryptographically valid [`SchnorrValidMintFixture`] over handed `prover`.
#[must_use]
pub fn build_valid_schnorr_mint_fixture<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    prover: &SchnorrProverCapability<P, H>,
    overrides: SchnorrValidMintFixtureOverrides,
) -> SchnorrValidMintFixture<P::G1Element, P::G2Element, P::Scalar> {
    let decl = prover.suite_declaration(
        SchnorrSuiteDeclarationParams,
        SchnorrSuiteDeclarationPayload,
    );
    let verifier_form = overrides
        .verifier_form
        .unwrap_or_else(|| default_verifier_form_for_curve(decl.curve()));
    let identity_scope =
        overrides
            .identity_scope
            .unwrap_or(if verifier_form.is_conjunctive_hybrid() {
                SchnorrIdentityScope::Entitlement
            } else {
                SchnorrIdentityScope::Asset
            });
    let purpose = overrides.purpose.unwrap_or(DeliveryPurpose::Mint);
    let credential_form = identity_scope
        .resolve_credential_form(verifier_form)
        .expect("valid (verifier_form, identity_scope) for mint fixture");
    let asset_root_scheme = overrides
        .asset_root_scheme
        .unwrap_or(SchnorrAssetRootScheme::CtMerkle512_4kV1);
    let use_pq64 = overrides.use_protocol64_addressing.unwrap_or(false);
    let base = overrides.seed_byte.unwrap_or(0x11);

    let pairing = prover.pairing();
    let g1 = pairing.g1_generator(GroupConstantParams, GroupConstantPayload);
    let g2 = pairing.g2_generator(GroupConstantParams, GroupConstantPayload);

    let u0_s = decode_seed_scalar(pairing, seed_bytes32(distinct_seed_byte(base, 1)));
    let u1_s = decode_seed_scalar(pairing, seed_bytes32(distinct_seed_byte(base, 2)));
    let alpha_bytes = seed_bytes32(distinct_seed_byte(base, 3));
    let alpha = decode_seed_scalar(pairing, alpha_bytes);
    let r_bytes = seed_bytes32(distinct_seed_byte(base, 4));
    let r_scalar = decode_seed_scalar(pairing, r_bytes);

    let u0 = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &u0_s,
        },
    );
    let u1 = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &u1_s,
        },
    );
    let hpub = pairing.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g2,
            scalar: &alpha,
        },
    );

    let param_digest_bytes = [DEFAULT_PARAM_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES];
    let parameter_set_product = encode_parameter_set_from_points(
        pairing,
        credential_form,
        param_digest_bytes,
        &u0,
        &u1,
        &hpub,
    );

    let mut asset_root_bytes = [DEFAULT_ASSET_ROOT_BYTE; MERKLE_ROOT_BYTE_LENGTH];
    if asset_root_scheme == SchnorrAssetRootScheme::Blake3Bao1k {
        asset_root_bytes[32..MERKLE_ROOT_BYTE_LENGTH].fill(0_u8);
    }

    let (contract, author, recipient, source_ent, target_ent) = if use_pq64 {
        let ent = SchnorrEntitlementBytes::Protocol64(
            [DEFAULT_SOURCE_ENTITLEMENT_BYTE; BYTES64_IDENTIFIER_BYTES],
        );
        (
            SchnorrPrincipalBytes::Protocol64(
                [DEFAULT_CONTRACT_BYTE; PROTOCOL_PRINCIPAL_BYTE_LENGTH],
            ),
            SchnorrPrincipalBytes::Protocol64(
                [DEFAULT_AUTHOR_BYTE; PROTOCOL_PRINCIPAL_BYTE_LENGTH],
            ),
            SchnorrPrincipalBytes::Protocol64(
                [DEFAULT_RECIPIENT_BYTE; PROTOCOL_PRINCIPAL_BYTE_LENGTH],
            ),
            ent,
            ent,
        )
    } else {
        let ent = SchnorrEntitlementBytes::EvmUint256(
            [DEFAULT_SOURCE_ENTITLEMENT_BYTE; EVM_UINT256_ENTITLEMENT_ID_BYTES],
        );
        (
            SchnorrPrincipalBytes::Evm20([DEFAULT_CONTRACT_BYTE; EVM_PRINCIPAL_BYTE_LENGTH]),
            SchnorrPrincipalBytes::Evm20([DEFAULT_AUTHOR_BYTE; EVM_PRINCIPAL_BYTE_LENGTH]),
            SchnorrPrincipalBytes::Evm20([DEFAULT_RECIPIENT_BYTE; EVM_PRINCIPAL_BYTE_LENGTH]),
            ent,
            ent,
        )
    };
    let (old_interval, new_interval) = match purpose {
        DeliveryPurpose::Mint => (0_u64, 0_u64),
        DeliveryPurpose::Replacement | DeliveryPurpose::Resale => (0_u64, 1_u64),
        DeliveryPurpose::Grant => (1_u64, 0_u64),
    };
    let shared_t3_context_digest = if verifier_form.is_conjunctive_hybrid() {
        Some([DEFAULT_SHARED_T3_BYTE; BYTES64_IDENTIFIER_BYTES])
    } else {
        None
    };

    let statement_context =
        SchnorrStatementContext::try_new(SchnorrStatementContextConstructorParams {
            verifier_form,
            identity_scope,
            purpose,
            suite_id_bytes: [DEFAULT_SUITE_ID_BYTE; BYTES64_IDENTIFIER_BYTES],
            chain_id: DEFAULT_CHAIN_ID,
            entitlement_contract: contract,
            asset_root_scheme,
            asset_root_bytes,
            parameter_set_digest_bytes: param_digest_bytes,
            source_entitlement: source_ent,
            target_entitlement: target_ent,
            old_interval,
            new_interval,
            author_principal: author,
            recipient_principal: recipient,
            pq_anchor_scheme: SchnorrPqAnchorScheme::MlDsa87,
            recipient_pq_key_commitment_bytes: [DEFAULT_PQ_COMMITMENT_BYTE;
                BYTES64_IDENTIFIER_BYTES],
            expiry_unix_seconds: DEFAULT_EXPIRY_UNIX_SECONDS,
            shared_t3_context_digest,
            previous_envelope_digest: None,
        })
        .expect("mint fixture statement context validates");

    let target_ent_slice = match identity_scope {
        SchnorrIdentityScope::Asset => None,
        SchnorrIdentityScope::Entitlement => Some(target_ent.as_bytes()),
    };
    let anchor = prover
        .resolve_verification_anchor(
            ResolveVerificationAnchorParams {
                verifier_form,
                identity_scope,
            },
            ResolveVerificationAnchorPayload {
                parameter_set_product: &parameter_set_product,
                asset_root_bytes,
                target_entitlement_bytes: target_ent_slice,
            },
        )
        .expect("mint fixture anchor resolves");

    let x_b_sw = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(ElGamalSecretSlot::RecipientScalarX.canonical_secret_form()),
        secret_bytes: Some(seed_bytes32(distinct_seed_byte(base, 5)).to_vec()),
    });
    let y_b_sw = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(ElGamalSecretSlot::RecipientScalarY.canonical_secret_form()),
        secret_bytes: Some(seed_bytes32(distinct_seed_byte(base, 6)).to_vec()),
    });
    let recipient_kp = prover
        .elgamal()
        .derive_recipient_keypair(
            DeriveRecipientKeypairParams {
                envelope_algebra: statement_context.envelope_algebra(),
            },
            DeriveRecipientKeypairPayload {
                scalar_x_seed: SecretScalarMaterialInput::CanonicalSecret(&x_b_sw),
                scalar_y_seed: SecretScalarMaterialInput::CanonicalSecret(&y_b_sw),
            },
        )
        .expect("recipient keypair derives");
    let recipient_public_key_product = encode_public_key_product_for_suite(
        statement_context.suite_id_bytes(),
        &recipient_kp.public_key,
    );

    let g1_alpha = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &alpha,
        },
    );
    let f_i_r = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &anchor.target_point_f_i_g1,
            scalar: &r_scalar,
        },
    );
    let point_a = pairing.g1_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: &g1_alpha,
            rhs: &f_i_r,
        },
    );
    let point_b = pairing.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g2,
            scalar: &r_scalar,
        },
    );

    let rho_bytes = seed_bytes32(distinct_seed_byte(base, 7));
    let sigma_bytes = seed_bytes32(distinct_seed_byte(base, 8));
    let rho = decode_seed_scalar(pairing, rho_bytes);
    let sigma = decode_seed_scalar(pairing, sigma_bytes);
    let c1_n = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g1,
            scalar: &rho,
        },
    );
    let pk1_rho = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &recipient_kp.public_key.pk1_g1,
            scalar: &rho,
        },
    );
    let c2_n = pairing.g1_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: &point_a,
            rhs: &pk1_rho,
        },
    );
    let d1_n = pairing.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &g2,
            scalar: &sigma,
        },
    );
    let pk2_sigma = pairing.g2_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &recipient_kp.public_key.pk2_g2,
            scalar: &sigma,
        },
    );
    let d2_n = pairing.g2_add(
        GroupBinaryParams,
        GroupBinaryPayload {
            lhs: &point_b,
            rhs: &pk2_sigma,
        },
    );

    let fmt = EncodePointParams {
        format: SourceGroupEncodingFormat::EvmPrecompile,
    };
    let new_envelope_product = encode_envelope_product_from_evm_slices(
        credential_form,
        param_digest_bytes,
        [0x91_u8; BYTES64_IDENTIFIER_BYTES],
        &pairing
            .encode_g1(fmt, GroupInspectPayload { element: &c1_n })
            .bytes,
        &pairing
            .encode_g1(fmt, GroupInspectPayload { element: &c2_n })
            .bytes,
        &pairing
            .encode_g2(fmt, GroupInspectPayload { element: &d1_n })
            .bytes,
        &pairing
            .encode_g2(fmt, GroupInspectPayload { element: &d2_n })
            .bytes,
    );

    let statement_product = encode_mint_statement_product_from_context(
        &statement_context,
        recipient_public_key_product.clone(),
        new_envelope_product.clone(),
    );
    let statement_material = prover
        .decode_mint_statement_product(
            DecodeMintStatementProductParams {
                expected_context: Some(statement_context),
            },
            DecodeMintStatementProductPayload {
                anchor: &anchor,
                statement_product: &statement_product,
            },
        )
        .expect("mint fixture statement decodes");

    let reissue_witness_product = encode_mint_witness_product(
        credential_form,
        param_digest_bytes,
        wrap_secret_for_slot(SchnorrSecretSlot::MintMasterAlpha, alpha_bytes),
        wrap_secret_for_slot(SchnorrSecretSlot::MintIssuanceR, r_bytes),
    );
    let wrap_coins_product = encode_wrap_coins_product(
        credential_form,
        param_digest_bytes,
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinRho, rho_bytes),
        wrap_secret_for_slot(SchnorrSecretSlot::WrapCoinSigma, sigma_bytes),
    );

    let n_alpha = wrap_secret_for_slot(
        SchnorrSecretSlot::NonceAlpha,
        seed_bytes32(distinct_seed_byte(base, 9)),
    );
    let n_r = wrap_secret_for_slot(
        SchnorrSecretSlot::NonceIssuanceR,
        seed_bytes32(distinct_seed_byte(base, 10)),
    );
    let n_rho = wrap_secret_for_slot(
        SchnorrSecretSlot::NonceWrapRho,
        seed_bytes32(distinct_seed_byte(base, 11)),
    );
    let n_sigma = wrap_secret_for_slot(
        SchnorrSecretSlot::NonceWrapSigma,
        seed_bytes32(distinct_seed_byte(base, 12)),
    );
    let proof_material = prover
        .prove_mint_from_borrowed_products(
            ProveMintFromBorrowedProductsParams,
            ProveMintFromBorrowedProductsPayload {
                context: statement_context,
                parameter_set_product: &parameter_set_product,
                statement_product: &statement_product,
                reissue_witness_product: &reissue_witness_product,
                wrap_coins_product: &wrap_coins_product,
                nonces: SchnorrMintNonceSeeds {
                    nonce_alpha_seed: SecretScalarMaterialInput::CanonicalSecret(&n_alpha),
                    nonce_r_seed: SecretScalarMaterialInput::CanonicalSecret(&n_r),
                    nonce_rho_seed: SecretScalarMaterialInput::CanonicalSecret(&n_rho),
                    nonce_sigma_seed: SecretScalarMaterialInput::CanonicalSecret(&n_sigma),
                },
            },
        )
        .expect("mint fixture proof material proves cleanly");
    let proof_product =
        encode_mint_proof_product_from_material(&statement_context, &proof_material);

    SchnorrValidMintFixture {
        anchor,
        statement_context,
        statement_material,
        statement_product,
        recipient_public_key_product,
        new_envelope_product,
        proof_material,
        proof_product,
    }
}
