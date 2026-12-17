//! Reusable `test-support` `Overrides` and `build_*` builders for all [`super::ISchnorrProverCapability`] trait-method `Payload` structs.

#![allow(clippy::expect_used, clippy::too_many_arguments)]

use protocol_products::credential_forms::{ParameterSetProduct, ReissueWitnessProduct};
use protocol_products::delivery_statements::DeliveryStatementProduct;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::envelope_and_pop_forms::{EnvelopeSecretKeyProduct, WrapCoinsProduct};
use protocol_products::merkle_commitment::MERKLE_ROOT_BYTE_LENGTH;

use crate::bb1_kem::{Bb1BoundIdentity, Bb1DecodedParameterSet};

use super::interface::SchnorrStatementContext;
use super::interface_capability::{
    AnchorFromBb1MaterialPayload, BuildMintChallengeTranscriptPayload,
    BuildTransferChallengeTranscriptPayload, DecodeMintStatementProductPayload,
    DecodeMintWitnessProductsPayload, DecodeTransferStatementProductPayload,
    DecodeTransferWitnessProductsPayload, DecodeVerificationAnchorPayload,
    ProveClassicalMintPayload, ProveClassicalTransferPayload, ProveMintFromBorrowedProductsPayload,
    ProveMintMaterialPayload, ProveTransferFromBorrowedProductsPayload,
    ProveTransferMaterialPayload, ResolveVerificationAnchorPayload, SchnorrSuiteDeclarationPayload,
};
use super::interface_material::{
    SchnorrMintFirstMessages, SchnorrMintNonceSeeds, SchnorrMintStatementMaterial,
    SchnorrMintWitnessMaterial, SchnorrPublicKeyPoints, SchnorrTransferFirstMessages,
    SchnorrTransferNonceSeeds, SchnorrTransferStatementMaterial, SchnorrTransferWitnessMaterial,
    SchnorrVerificationAnchor,
};
use super::mock::{
    DEFAULT_ASSET_ROOT_BYTE, DEFAULT_PARAM_DIGEST_BYTE,
    SchnorrStatementContextConstructorParamsOverrides, build_schnorr_statement_context,
};

/// Fieldless overrides for [`build_schnorr_suite_declaration_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrSuiteDeclarationPayloadOverrides;

/// Builds [`SchnorrSuiteDeclarationPayload`].
#[must_use]
pub const fn build_schnorr_suite_declaration_payload(
    _overrides: SchnorrSuiteDeclarationPayloadOverrides,
) -> SchnorrSuiteDeclarationPayload {
    SchnorrSuiteDeclarationPayload
}

/// Optional field overrides for [`build_decode_verification_anchor_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeVerificationAnchorPayloadOverrides {
    /// Optional replacement `parameter_set_digest_bytes`.
    pub parameter_set_digest_bytes: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds [`DecodeVerificationAnchorPayload`] over handed `hpub_g2_evm_bytes` and `target_point_f_i_g1_evm_bytes` slices.
#[must_use]
pub fn build_decode_verification_anchor_payload<'a>(
    hpub_g2_evm_bytes: &'a [u8],
    target_point_f_i_g1_evm_bytes: &'a [u8],
    overrides: DecodeVerificationAnchorPayloadOverrides,
) -> DecodeVerificationAnchorPayload<'a> {
    DecodeVerificationAnchorPayload {
        parameter_set_digest_bytes: overrides
            .parameter_set_digest_bytes
            .unwrap_or([DEFAULT_PARAM_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        hpub_g2_evm_bytes,
        target_point_f_i_g1_evm_bytes,
    }
}

/// Optional field overrides for [`build_anchor_from_bb1_material_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AnchorFromBb1MaterialPayloadOverrides {
    /// Optional replacement `parameter_set_digest_bytes`.
    pub parameter_set_digest_bytes: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds [`AnchorFromBb1MaterialPayload`] over handed `decoded_parameter_set` and `bound_identity`.
#[must_use]
pub fn build_anchor_from_bb1_material_payload<'a, S, G1, G2>(
    decoded_parameter_set: &'a Bb1DecodedParameterSet<G1, G2>,
    bound_identity: &'a Bb1BoundIdentity<S, G1>,
    overrides: AnchorFromBb1MaterialPayloadOverrides,
) -> AnchorFromBb1MaterialPayload<'a, S, G1, G2> {
    AnchorFromBb1MaterialPayload {
        parameter_set_digest_bytes: overrides
            .parameter_set_digest_bytes
            .unwrap_or([DEFAULT_PARAM_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        decoded_parameter_set,
        bound_identity,
    }
}

/// Optional field overrides for [`build_resolve_verification_anchor_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ResolveVerificationAnchorPayloadOverrides<'a> {
    /// Optional replacement `asset_root_bytes`.
    pub asset_root_bytes: Option<[u8; MERKLE_ROOT_BYTE_LENGTH]>,
    /// Optional replacement `target_entitlement_bytes`.
    pub target_entitlement_bytes: Option<&'a [u8]>,
}

/// Builds [`ResolveVerificationAnchorPayload`] over handed `parameter_set_product`.
#[must_use]
pub fn build_resolve_verification_anchor_payload<'a>(
    parameter_set_product: &'a ParameterSetProduct,
    overrides: ResolveVerificationAnchorPayloadOverrides<'a>,
) -> ResolveVerificationAnchorPayload<'a> {
    ResolveVerificationAnchorPayload {
        parameter_set_product,
        asset_root_bytes: overrides
            .asset_root_bytes
            .unwrap_or([DEFAULT_ASSET_ROOT_BYTE; MERKLE_ROOT_BYTE_LENGTH]),
        target_entitlement_bytes: overrides.target_entitlement_bytes,
    }
}

/// Fieldless overrides for [`build_decode_mint_statement_product_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeMintStatementProductPayloadOverrides;

/// Builds [`DecodeMintStatementProductPayload`] over handed `anchor` and `statement_product`.
#[must_use]
pub const fn build_decode_mint_statement_product_payload<'a, G1, G2>(
    anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    statement_product: &'a DeliveryStatementProduct,
    _overrides: DecodeMintStatementProductPayloadOverrides,
) -> DecodeMintStatementProductPayload<'a, G1, G2> {
    DecodeMintStatementProductPayload {
        anchor,
        statement_product,
    }
}

/// Fieldless overrides for [`build_decode_transfer_statement_product_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeTransferStatementProductPayloadOverrides;

/// Builds [`DecodeTransferStatementProductPayload`] over handed `anchor` and `statement_product`.
#[must_use]
pub const fn build_decode_transfer_statement_product_payload<'a, G1, G2>(
    anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    statement_product: &'a DeliveryStatementProduct,
    _overrides: DecodeTransferStatementProductPayloadOverrides,
) -> DecodeTransferStatementProductPayload<'a, G1, G2> {
    DecodeTransferStatementProductPayload {
        anchor,
        statement_product,
    }
}

/// Fieldless overrides for [`build_build_mint_challenge_transcript_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BuildMintChallengeTranscriptPayloadOverrides;

/// Builds [`BuildMintChallengeTranscriptPayload`] over handed `anchor`, `statement`, and `first_messages`.
#[must_use]
pub const fn build_build_mint_challenge_transcript_payload<'a, G1, G2>(
    anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    statement: &'a SchnorrMintStatementMaterial<G1, G2>,
    first_messages: &'a SchnorrMintFirstMessages<G1, G2>,
    _overrides: BuildMintChallengeTranscriptPayloadOverrides,
) -> BuildMintChallengeTranscriptPayload<'a, G1, G2> {
    BuildMintChallengeTranscriptPayload {
        anchor,
        statement,
        first_messages,
    }
}

/// Fieldless overrides for [`build_build_transfer_challenge_transcript_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BuildTransferChallengeTranscriptPayloadOverrides;

/// Builds [`BuildTransferChallengeTranscriptPayload`] over handed `anchor`, `statement`, and `first_messages`.
#[must_use]
pub const fn build_build_transfer_challenge_transcript_payload<'a, G1, G2>(
    anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    statement: &'a SchnorrTransferStatementMaterial<G1, G2>,
    first_messages: &'a SchnorrTransferFirstMessages<G1, G2>,
    _overrides: BuildTransferChallengeTranscriptPayloadOverrides,
) -> BuildTransferChallengeTranscriptPayload<'a, G1, G2> {
    BuildTransferChallengeTranscriptPayload {
        anchor,
        statement,
        first_messages,
    }
}

/// Fieldless overrides for [`build_decode_mint_witness_products_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeMintWitnessProductsPayloadOverrides;

/// Builds [`DecodeMintWitnessProductsPayload`] over handed borrowed products.
#[must_use]
pub const fn build_decode_mint_witness_products_payload<'a>(
    parameter_set_product: &'a ParameterSetProduct,
    reissue_witness_product: &'a ReissueWitnessProduct,
    wrap_coins_product: &'a WrapCoinsProduct,
    _overrides: DecodeMintWitnessProductsPayloadOverrides,
) -> DecodeMintWitnessProductsPayload<'a> {
    DecodeMintWitnessProductsPayload {
        parameter_set_product,
        reissue_witness_product,
        wrap_coins_product,
    }
}

/// Generic optional field overrides for [`build_decode_transfer_witness_products_payload`] without `Default` bounds on `G1` or `G2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeTransferWitnessProductsPayloadOverrides<'a, G1, G2> {
    /// Optional `expected_author_public_key` borrow.
    pub expected_author_public_key: Option<&'a SchnorrPublicKeyPoints<G1, G2>>,
}

impl<G1, G2> Default for DecodeTransferWitnessProductsPayloadOverrides<'_, G1, G2> {
    fn default() -> Self {
        Self {
            expected_author_public_key: None,
        }
    }
}

/// Builds [`DecodeTransferWitnessProductsPayload`] over handed borrowed products.
#[must_use]
pub const fn build_decode_transfer_witness_products_payload<'a, G1, G2>(
    parameter_set_product: &'a ParameterSetProduct,
    author_secret_key_product: &'a EnvelopeSecretKeyProduct,
    reissue_witness_product: &'a ReissueWitnessProduct,
    wrap_coins_product: &'a WrapCoinsProduct,
    overrides: DecodeTransferWitnessProductsPayloadOverrides<'a, G1, G2>,
) -> DecodeTransferWitnessProductsPayload<'a, G1, G2> {
    DecodeTransferWitnessProductsPayload {
        parameter_set_product,
        author_secret_key_product,
        expected_author_public_key: overrides.expected_author_public_key,
        reissue_witness_product,
        wrap_coins_product,
    }
}

/// Fieldless overrides for [`build_prove_mint_material_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProveMintMaterialPayloadOverrides;

/// Builds [`ProveMintMaterialPayload`] over handed `anchor`, `statement`, `witness`, and `nonces`.
#[must_use]
pub const fn build_prove_mint_material_payload<'a, S: zeroize::Zeroize, G1, G2>(
    anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    statement: &'a SchnorrMintStatementMaterial<G1, G2>,
    witness: &'a SchnorrMintWitnessMaterial<S>,
    nonces: SchnorrMintNonceSeeds<'a>,
    _overrides: ProveMintMaterialPayloadOverrides,
) -> ProveMintMaterialPayload<'a, S, G1, G2> {
    ProveMintMaterialPayload {
        anchor,
        statement,
        witness,
        nonces,
    }
}

/// Fieldless overrides for [`build_prove_transfer_material_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProveTransferMaterialPayloadOverrides;

/// Builds [`ProveTransferMaterialPayload`] over handed `anchor`, `statement`, `witness`, and `nonces`.
#[must_use]
pub const fn build_prove_transfer_material_payload<'a, S: zeroize::Zeroize, G1, G2>(
    anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    statement: &'a SchnorrTransferStatementMaterial<G1, G2>,
    witness: &'a SchnorrTransferWitnessMaterial<S>,
    nonces: SchnorrTransferNonceSeeds<'a>,
    _overrides: ProveTransferMaterialPayloadOverrides,
) -> ProveTransferMaterialPayload<'a, S, G1, G2> {
    ProveTransferMaterialPayload {
        anchor,
        statement,
        witness,
        nonces,
    }
}

/// Optional field overrides for [`build_prove_mint_from_borrowed_products_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProveMintFromBorrowedProductsPayloadOverrides {
    /// Optional replacement `context`.
    pub context: Option<SchnorrStatementContext>,
}

/// Builds [`ProveMintFromBorrowedProductsPayload`] over handed borrowed products and `nonces`.
#[must_use]
pub fn build_prove_mint_from_borrowed_products_payload<'a>(
    parameter_set_product: &'a ParameterSetProduct,
    statement_product: &'a DeliveryStatementProduct,
    reissue_witness_product: &'a ReissueWitnessProduct,
    wrap_coins_product: &'a WrapCoinsProduct,
    nonces: SchnorrMintNonceSeeds<'a>,
    overrides: ProveMintFromBorrowedProductsPayloadOverrides,
) -> ProveMintFromBorrowedProductsPayload<'a> {
    ProveMintFromBorrowedProductsPayload {
        context: overrides.context.unwrap_or_else(|| {
            build_schnorr_statement_context(
                SchnorrStatementContextConstructorParamsOverrides::default(),
            )
        }),
        parameter_set_product,
        statement_product,
        reissue_witness_product,
        wrap_coins_product,
        nonces,
    }
}

/// Optional field overrides for [`build_prove_transfer_from_borrowed_products_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProveTransferFromBorrowedProductsPayloadOverrides {
    /// Optional replacement `context`.
    pub context: Option<SchnorrStatementContext>,
}

/// Builds [`ProveTransferFromBorrowedProductsPayload`] over handed borrowed products and `nonces`.
#[must_use]
pub fn build_prove_transfer_from_borrowed_products_payload<'a>(
    parameter_set_product: &'a ParameterSetProduct,
    statement_product: &'a DeliveryStatementProduct,
    author_secret_key_product: &'a EnvelopeSecretKeyProduct,
    reissue_witness_product: &'a ReissueWitnessProduct,
    wrap_coins_product: &'a WrapCoinsProduct,
    nonces: SchnorrTransferNonceSeeds<'a>,
    overrides: ProveTransferFromBorrowedProductsPayloadOverrides,
) -> ProveTransferFromBorrowedProductsPayload<'a> {
    ProveTransferFromBorrowedProductsPayload {
        context: overrides.context.unwrap_or_else(|| {
            build_schnorr_statement_context(SchnorrStatementContextConstructorParamsOverrides {
                purpose: Some(protocol_products::delivery_statements::DeliveryPurpose::Resale),
                ..SchnorrStatementContextConstructorParamsOverrides::default()
            })
        }),
        parameter_set_product,
        statement_product,
        author_secret_key_product,
        reissue_witness_product,
        wrap_coins_product,
        nonces,
    }
}

/// Optional field overrides for [`build_prove_classical_mint_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProveClassicalMintPayloadOverrides {
    /// Optional replacement `context`.
    pub context: Option<SchnorrStatementContext>,
}

/// Builds move-only [`ProveClassicalMintPayload`] over handed products and `nonces`.
#[must_use]
pub fn build_prove_classical_mint_payload<'a>(
    parameter_set_product: &'a ParameterSetProduct,
    statement_product: &'a DeliveryStatementProduct,
    reissue_witness_product: ReissueWitnessProduct,
    wrap_coins_product: WrapCoinsProduct,
    nonces: SchnorrMintNonceSeeds<'a>,
    overrides: ProveClassicalMintPayloadOverrides,
) -> ProveClassicalMintPayload<'a> {
    ProveClassicalMintPayload {
        context: overrides.context.unwrap_or_else(|| {
            build_schnorr_statement_context(
                SchnorrStatementContextConstructorParamsOverrides::default(),
            )
        }),
        parameter_set_product,
        statement_product,
        reissue_witness_product,
        wrap_coins_product,
        nonces,
    }
}

/// Optional field overrides for [`build_prove_classical_transfer_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProveClassicalTransferPayloadOverrides {
    /// Optional replacement `context`.
    pub context: Option<SchnorrStatementContext>,
}

/// Builds move-only [`ProveClassicalTransferPayload`] over handed products and `nonces`.
#[must_use]
pub fn build_prove_classical_transfer_payload<'a>(
    parameter_set_product: &'a ParameterSetProduct,
    statement_product: &'a DeliveryStatementProduct,
    author_secret_key_product: &'a EnvelopeSecretKeyProduct,
    reissue_witness_product: ReissueWitnessProduct,
    wrap_coins_product: WrapCoinsProduct,
    nonces: SchnorrTransferNonceSeeds<'a>,
    overrides: ProveClassicalTransferPayloadOverrides,
) -> ProveClassicalTransferPayload<'a> {
    ProveClassicalTransferPayload {
        context: overrides.context.unwrap_or_else(|| {
            build_schnorr_statement_context(SchnorrStatementContextConstructorParamsOverrides {
                purpose: Some(protocol_products::delivery_statements::DeliveryPurpose::Resale),
                ..SchnorrStatementContextConstructorParamsOverrides::default()
            })
        }),
        parameter_set_product,
        statement_product,
        author_secret_key_product,
        reissue_witness_product,
        wrap_coins_product,
        nonces,
    }
}
