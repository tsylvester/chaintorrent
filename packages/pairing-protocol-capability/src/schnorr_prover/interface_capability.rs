//! Fixed 3-arity method `Params`, `Payload`, and two-arm `*Return` types and cohesive generic [`ISchnorrProverCapability`] trait for [`super`].

use protocol_products::credential_forms::{ParameterSetProduct, ReissueWitnessProduct};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementProduct, VerifierForm,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::envelope_and_pop_forms::{EnvelopeSecretKeyProduct, WrapCoinsProduct};
use protocol_products::merkle_commitment::MERKLE_ROOT_BYTE_LENGTH;

use crate::bb1_kem::{Bb1BoundIdentity, Bb1DecodedParameterSet};

use super::interface::{
    SchnorrIdentityScope, SchnorrProverSuiteDeclaration, SchnorrStatementContext,
};
use super::interface_error::{SchnorrClassicalProveError, SchnorrProverError};
use super::interface_material::{
    SchnorrChallengeTranscriptOutput, SchnorrClassicalMintOutput, SchnorrClassicalTransferOutput,
    SchnorrMintFirstMessages, SchnorrMintNonceSeeds, SchnorrMintProofMaterial,
    SchnorrMintStatementMaterial, SchnorrMintWitnessMaterial, SchnorrPublicKeyPoints,
    SchnorrTransferFirstMessages, SchnorrTransferNonceSeeds, SchnorrTransferProofMaterial,
    SchnorrTransferStatementMaterial, SchnorrTransferWitnessMaterial, SchnorrVerificationAnchor,
};

/// Fieldless control parameters for [`ISchnorrProverCapability::suite_declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SchnorrSuiteDeclarationParams;

/// Fieldless runtime payload for [`ISchnorrProverCapability::suite_declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SchnorrSuiteDeclarationPayload;

/// Control parameters for [`ISchnorrProverCapability::decode_verification_anchor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeVerificationAnchorParams {
    /// Target pairing [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Target [`SchnorrIdentityScope`] (`Asset` vs `Entitlement`).
    pub identity_scope: SchnorrIdentityScope,
}

/// Borrowed `EvmPrecompile` public verification-anchor payload for [`ISchnorrProverCapability::decode_verification_anchor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeVerificationAnchorPayload<'a> {
    /// Non-zero `64`-byte `ParameterSetDigest` bytes bound to the verification anchor.
    pub parameter_set_digest_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` bytes of issuer `G2` key `hpub`.
    pub hpub_g2_evm_bytes: &'a [u8],
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` bytes of Boneh–Boyen target point `F_I in G1 \ {O}`.
    pub target_point_f_i_g1_evm_bytes: &'a [u8],
}

/// Named two-arm outcome of [`ISchnorrProverCapability::decode_verification_anchor`] and [`ISchnorrProverCapability::anchor_from_bb1_material`].
pub type DecodeVerificationAnchorReturn<G1, G2> =
    Result<SchnorrVerificationAnchor<G1, G2>, SchnorrProverError>;

/// Control parameters for [`ISchnorrProverCapability::anchor_from_bb1_material`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AnchorFromBb1MaterialParams {
    /// Target pairing [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Target [`SchnorrIdentityScope`] (`Asset` vs `Entitlement`).
    pub identity_scope: SchnorrIdentityScope,
}

/// Borrowed decoded Boneh–Boyen parameter-set and bound-identity payload for [`ISchnorrProverCapability::anchor_from_bb1_material`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorFromBb1MaterialPayload<'a, S, G1, G2> {
    /// Non-zero `64`-byte `ParameterSetDigest` bytes of the Boneh–Boyen parameter set.
    pub parameter_set_digest_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Borrowed validated [`Bb1DecodedParameterSet`] `(g1, u0, u1, g2, hpub)`.
    pub decoded_parameter_set: &'a Bb1DecodedParameterSet<G1, G2>,
    /// Borrowed validated [`Bb1BoundIdentity`] `(I, F_I = u0 · u1^I)`.
    pub bound_identity: &'a Bb1BoundIdentity<S, G1>,
}

/// Control parameters for [`ISchnorrProverCapability::resolve_verification_anchor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ResolveVerificationAnchorParams {
    /// Target pairing [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Target [`SchnorrIdentityScope`] (`Asset` vs `Entitlement`).
    pub identity_scope: SchnorrIdentityScope,
}

/// Borrowed parameter-set product and identity-target slices for [`ISchnorrProverCapability::resolve_verification_anchor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ResolveVerificationAnchorPayload<'a> {
    /// Borrowed [`ParameterSetProduct`] decoded via non-consuming `decode_receipt`.
    pub parameter_set_product: &'a ParameterSetProduct,
    /// Non-zero `64`-byte asset Merkle-root commitment bytes.
    pub asset_root_bytes: [u8; MERKLE_ROOT_BYTE_LENGTH],
    /// Non-zero target entitlement bytes (`None` under `Asset`; `Some(1..=512 B)` under `Entitlement`).
    pub target_entitlement_bytes: Option<&'a [u8]>,
}

/// Named two-arm outcome of [`ISchnorrProverCapability::resolve_verification_anchor`].
pub type ResolveVerificationAnchorReturn<G1, G2> =
    Result<SchnorrVerificationAnchor<G1, G2>, SchnorrProverError>;

/// Control parameters for [`ISchnorrProverCapability::decode_mint_statement_product`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeMintStatementProductParams {
    /// Optional caller-expected [`SchnorrStatementContext`] verified against the decoded statement product.
    pub expected_context: Option<SchnorrStatementContext>,
}

/// Borrowed verification anchor and delivery-statement product payload for [`ISchnorrProverCapability::decode_mint_statement_product`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeMintStatementProductPayload<'a, G1, G2> {
    /// Borrowed validated [`SchnorrVerificationAnchor`] bound to the statement's `parameter_set_digest`.
    pub anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    /// Borrowed mint or replacement [`DeliveryStatementProduct`].
    pub statement_product: &'a DeliveryStatementProduct,
}

/// Named two-arm outcome of [`ISchnorrProverCapability::decode_mint_statement_product`].
pub type DecodeMintStatementProductReturn<G1, G2> =
    Result<SchnorrMintStatementMaterial<G1, G2>, SchnorrProverError>;

/// Control parameters for [`ISchnorrProverCapability::decode_transfer_statement_product`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeTransferStatementProductParams {
    /// Optional caller-expected [`SchnorrStatementContext`] verified against the decoded statement product.
    pub expected_context: Option<SchnorrStatementContext>,
}

/// Borrowed verification anchor and delivery-statement product payload for [`ISchnorrProverCapability::decode_transfer_statement_product`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeTransferStatementProductPayload<'a, G1, G2> {
    /// Borrowed validated [`SchnorrVerificationAnchor`] bound to the statement's `parameter_set_digest`.
    pub anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    /// Borrowed chained resale or grant [`DeliveryStatementProduct`].
    pub statement_product: &'a DeliveryStatementProduct,
}

/// Named two-arm outcome of [`ISchnorrProverCapability::decode_transfer_statement_product`].
pub type DecodeTransferStatementProductReturn<G1, G2> =
    Result<SchnorrTransferStatementMaterial<G1, G2>, SchnorrProverError>;

/// Fieldless control parameters for [`ISchnorrProverCapability::build_mint_challenge_transcript`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BuildMintChallengeTranscriptParams;

/// Borrowed anchor, statement material, and first-message commitments for [`ISchnorrProverCapability::build_mint_challenge_transcript`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildMintChallengeTranscriptPayload<'a, G1, G2> {
    /// Borrowed validated [`SchnorrVerificationAnchor`].
    pub anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    /// Borrowed validated [`SchnorrMintStatementMaterial`].
    pub statement: &'a SchnorrMintStatementMaterial<G1, G2>,
    /// Borrowed non-identity [`SchnorrMintFirstMessages`].
    pub first_messages: &'a SchnorrMintFirstMessages<G1, G2>,
}

/// Fieldless control parameters for [`ISchnorrProverCapability::build_transfer_challenge_transcript`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BuildTransferChallengeTranscriptParams;

/// Borrowed anchor, chained statement material, and first-message commitments for [`ISchnorrProverCapability::build_transfer_challenge_transcript`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildTransferChallengeTranscriptPayload<'a, G1, G2> {
    /// Borrowed validated [`SchnorrVerificationAnchor`].
    pub anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    /// Borrowed validated [`SchnorrTransferStatementMaterial`].
    pub statement: &'a SchnorrTransferStatementMaterial<G1, G2>,
    /// Borrowed non-identity [`SchnorrTransferFirstMessages`].
    pub first_messages: &'a SchnorrTransferFirstMessages<G1, G2>,
}

/// Named two-arm outcome of [`ISchnorrProverCapability::build_mint_challenge_transcript`] and [`ISchnorrProverCapability::build_transfer_challenge_transcript`].
pub type BuildChallengeTranscriptReturn<S> =
    Result<SchnorrChallengeTranscriptOutput<S>, SchnorrProverError>;

/// Control parameters for [`ISchnorrProverCapability::decode_mint_witness_products`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeMintWitnessProductsParams {
    /// Target pairing [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Target [`SchnorrIdentityScope`] (`Asset` vs `Entitlement`).
    pub identity_scope: SchnorrIdentityScope,
}

/// Non-consuming boundary-product borrow payload for [`ISchnorrProverCapability::decode_mint_witness_products`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct DecodeMintWitnessProductsPayload<'a> {
    /// Borrowed [`ParameterSetProduct`] validating `hpub == g2^alpha` and `parameter_set_digest`.
    pub parameter_set_product: &'a ParameterSetProduct,
    /// Borrowed move-only [`ReissueWitnessProduct`] (`WitnessOrigin::MintIssuance`) inspected without consumption.
    pub reissue_witness_product: &'a ReissueWitnessProduct,
    /// Borrowed move-only [`WrapCoinsProduct`] inspected without consumption.
    pub wrap_coins_product: &'a WrapCoinsProduct,
}

/// Named two-arm outcome of [`ISchnorrProverCapability::decode_mint_witness_products`].
pub type DecodeMintWitnessProductsReturn<S> =
    Result<SchnorrMintWitnessMaterial<S>, SchnorrProverError>;

/// Control parameters for [`ISchnorrProverCapability::decode_transfer_witness_products`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeTransferWitnessProductsParams {
    /// Target pairing [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Target [`SchnorrIdentityScope`] (`Asset` vs `Entitlement`).
    pub identity_scope: SchnorrIdentityScope,
    /// Target chained [`DeliveryPurpose`] (`Resale` or `Asset`-scoped `Grant`).
    pub purpose: DeliveryPurpose,
}

/// Non-consuming boundary-product borrow payload for [`ISchnorrProverCapability::decode_transfer_witness_products`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct DecodeTransferWitnessProductsPayload<'a, G1, G2> {
    /// Borrowed [`ParameterSetProduct`] validating generators and `parameter_set_digest`.
    pub parameter_set_product: &'a ParameterSetProduct,
    /// Borrowed author [`EnvelopeSecretKeyProduct`] `(x_s, y_s)` (`x_s != y_s`).
    pub author_secret_key_product: &'a EnvelopeSecretKeyProduct,
    /// Optional author [`SchnorrPublicKeyPoints`] against which `(g1^{x_s} == pk1_s, g2^{y_s} == pk2_s)` is enforced.
    pub expected_author_public_key: Option<&'a SchnorrPublicKeyPoints<G1, G2>>,
    /// Borrowed move-only [`ReissueWitnessProduct`] (`WitnessOrigin::TransferReissue`) inspected without consumption.
    pub reissue_witness_product: &'a ReissueWitnessProduct,
    /// Borrowed move-only [`WrapCoinsProduct`] inspected without consumption.
    pub wrap_coins_product: &'a WrapCoinsProduct,
}

/// Named two-arm outcome of [`ISchnorrProverCapability::decode_transfer_witness_products`].
pub type DecodeTransferWitnessProductsReturn<S> =
    Result<SchnorrTransferWitnessMaterial<S>, SchnorrProverError>;

/// Fieldless control parameters for [`ISchnorrProverCapability::prove_mint_material`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProveMintMaterialParams;

/// Borrowed anchor, statement, witness, and non-consuming nonce-seed payload for [`ISchnorrProverCapability::prove_mint_material`].
#[derive(Clone, Copy, Debug)]
pub struct ProveMintMaterialPayload<'a, S: zeroize::Zeroize, G1, G2> {
    /// Borrowed validated [`SchnorrVerificationAnchor`].
    pub anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    /// Borrowed validated [`SchnorrMintStatementMaterial`].
    pub statement: &'a SchnorrMintStatementMaterial<G1, G2>,
    /// Borrowed validated [`SchnorrMintWitnessMaterial`].
    pub witness: &'a SchnorrMintWitnessMaterial<S>,
    /// Four pairwise-distinct blinding nonce seeds `(k_alpha, k_r, k_rho, k_sigma)`.
    pub nonces: SchnorrMintNonceSeeds<'a>,
}

/// Named two-arm outcome of [`ISchnorrProverCapability::prove_mint_material`] and [`ISchnorrProverCapability::prove_mint_from_borrowed_products`].
pub type ProveMintMaterialReturn<G1, G2, S> =
    Result<SchnorrMintProofMaterial<G1, G2, S>, SchnorrProverError>;

/// Fieldless control parameters for [`ISchnorrProverCapability::prove_transfer_material`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProveTransferMaterialParams;

/// Borrowed anchor, chained statement, witness, and non-consuming nonce-seed payload for [`ISchnorrProverCapability::prove_transfer_material`].
#[derive(Clone, Copy, Debug)]
pub struct ProveTransferMaterialPayload<'a, S: zeroize::Zeroize, G1, G2> {
    /// Borrowed validated [`SchnorrVerificationAnchor`].
    pub anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    /// Borrowed validated [`SchnorrTransferStatementMaterial`].
    pub statement: &'a SchnorrTransferStatementMaterial<G1, G2>,
    /// Borrowed validated [`SchnorrTransferWitnessMaterial`].
    pub witness: &'a SchnorrTransferWitnessMaterial<S>,
    /// Five pairwise-distinct blinding nonce seeds `(k_x_s, k_y_s, k_s, k_rho, k_sigma)`.
    pub nonces: SchnorrTransferNonceSeeds<'a>,
}

/// Named two-arm outcome of [`ISchnorrProverCapability::prove_transfer_material`] and [`ISchnorrProverCapability::prove_transfer_from_borrowed_products`].
pub type ProveTransferMaterialReturn<G1, G2, S> =
    Result<SchnorrTransferProofMaterial<G1, G2, S>, SchnorrProverError>;

/// Fieldless control parameters for [`ISchnorrProverCapability::prove_mint_from_borrowed_products`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProveMintFromBorrowedProductsParams;

/// Non-consuming borrowed boundary-product payload for [`ISchnorrProverCapability::prove_mint_from_borrowed_products`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ProveMintFromBorrowedProductsPayload<'a> {
    /// Validated [`SchnorrStatementContext`] governing anchor resolution and statement agreement.
    pub context: SchnorrStatementContext,
    /// Borrowed [`ParameterSetProduct`].
    pub parameter_set_product: &'a ParameterSetProduct,
    /// Borrowed [`DeliveryStatementProduct`].
    pub statement_product: &'a DeliveryStatementProduct,
    /// Borrowed move-only [`ReissueWitnessProduct`] left unconsumed.
    pub reissue_witness_product: &'a ReissueWitnessProduct,
    /// Borrowed move-only [`WrapCoinsProduct`] left unconsumed.
    pub wrap_coins_product: &'a WrapCoinsProduct,
    /// Four pairwise-distinct blinding nonce seeds `(k_alpha, k_r, k_rho, k_sigma)`.
    pub nonces: SchnorrMintNonceSeeds<'a>,
}

/// Fieldless control parameters for [`ISchnorrProverCapability::prove_transfer_from_borrowed_products`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProveTransferFromBorrowedProductsParams;

/// Non-consuming borrowed boundary-product payload for [`ISchnorrProverCapability::prove_transfer_from_borrowed_products`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ProveTransferFromBorrowedProductsPayload<'a> {
    /// Validated [`SchnorrStatementContext`] governing anchor resolution, grant-scope gating, and statement agreement.
    pub context: SchnorrStatementContext,
    /// Borrowed [`ParameterSetProduct`].
    pub parameter_set_product: &'a ParameterSetProduct,
    /// Borrowed [`DeliveryStatementProduct`].
    pub statement_product: &'a DeliveryStatementProduct,
    /// Borrowed author [`EnvelopeSecretKeyProduct`].
    pub author_secret_key_product: &'a EnvelopeSecretKeyProduct,
    /// Borrowed move-only [`ReissueWitnessProduct`] left unconsumed.
    pub reissue_witness_product: &'a ReissueWitnessProduct,
    /// Borrowed move-only [`WrapCoinsProduct`] left unconsumed.
    pub wrap_coins_product: &'a WrapCoinsProduct,
    /// Five pairwise-distinct blinding nonce seeds `(k_x_s, k_y_s, k_s, k_rho, k_sigma)`.
    pub nonces: SchnorrTransferNonceSeeds<'a>,
}

/// Fieldless control parameters for [`ISchnorrProverCapability::prove_classical_mint`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProveClassicalMintParams;

/// Move-only classical single-use-committing payload for [`ISchnorrProverCapability::prove_classical_mint`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ProveClassicalMintPayload<'a> {
    /// Validated classical (`SchnorrG2Direct` or `SchnorrBn254G2FirstMessage`) [`SchnorrStatementContext`].
    pub context: SchnorrStatementContext,
    /// Borrowed [`ParameterSetProduct`].
    pub parameter_set_product: &'a ParameterSetProduct,
    /// Borrowed [`DeliveryStatementProduct`].
    pub statement_product: &'a DeliveryStatementProduct,
    /// Owned single-use [`ReissueWitnessProduct`] committed upon proof emission or recovered intact on pre-commit refusal.
    pub reissue_witness_product: ReissueWitnessProduct,
    /// Owned single-use [`WrapCoinsProduct`] committed upon proof emission or recovered intact on pre-commit refusal.
    pub wrap_coins_product: WrapCoinsProduct,
    /// Four pairwise-distinct blinding nonce seeds `(k_alpha, k_r, k_rho, k_sigma)`.
    pub nonces: SchnorrMintNonceSeeds<'a>,
}

/// Named two-arm outcome of [`ISchnorrProverCapability::prove_classical_mint`].
pub type ProveClassicalMintReturn<G1, G2, S> =
    Result<SchnorrClassicalMintOutput<G1, G2, S>, SchnorrClassicalProveError>;

/// Fieldless control parameters for [`ISchnorrProverCapability::prove_classical_transfer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProveClassicalTransferParams;

/// Move-only classical single-use-committing payload for [`ISchnorrProverCapability::prove_classical_transfer`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ProveClassicalTransferPayload<'a> {
    /// Validated classical (`SchnorrG2Direct` or `SchnorrBn254G2FirstMessage`) [`SchnorrStatementContext`].
    pub context: SchnorrStatementContext,
    /// Borrowed [`ParameterSetProduct`].
    pub parameter_set_product: &'a ParameterSetProduct,
    /// Borrowed [`DeliveryStatementProduct`].
    pub statement_product: &'a DeliveryStatementProduct,
    /// Borrowed author [`EnvelopeSecretKeyProduct`].
    pub author_secret_key_product: &'a EnvelopeSecretKeyProduct,
    /// Owned single-use [`ReissueWitnessProduct`] committed upon proof emission or recovered intact on pre-commit refusal.
    pub reissue_witness_product: ReissueWitnessProduct,
    /// Owned single-use [`WrapCoinsProduct`] committed upon proof emission or recovered intact on pre-commit refusal.
    pub wrap_coins_product: WrapCoinsProduct,
    /// Five pairwise-distinct blinding nonce seeds `(k_x_s, k_y_s, k_s, k_rho, k_sigma)`.
    pub nonces: SchnorrTransferNonceSeeds<'a>,
}

/// Named two-arm outcome of [`ISchnorrProverCapability::prove_classical_transfer`].
pub type ProveClassicalTransferReturn<G1, G2, S> =
    Result<SchnorrClassicalTransferOutput<G1, G2, S>, SchnorrClassicalProveError>;

/// Cohesive generic algebraic-capability trait for chained Schnorr Fiat–Shamir mint and transfer delivery-proof proving and transcript construction.
pub trait ISchnorrProverCapability: Send + Sync + 'static {
    /// Prime-field scalar `Fr` element with limb-redacting `Debug`, constant-time equality, and zeroization.
    type Scalar: Clone
        + std::fmt::Debug
        + PartialEq
        + Eq
        + subtle::ConstantTimeEq
        + zeroize::Zeroize
        + Send
        + Sync
        + 'static;

    /// Base-field prime-order `r`-torsion subgroup element in `G1`.
    type G1Element: Clone + std::fmt::Debug + PartialEq + Eq + Send + Sync + 'static;

    /// Sextic-twist prime-order `r`-torsion subgroup element in `G2`.
    type G2Element: Clone + std::fmt::Debug + PartialEq + Eq + Send + Sync + 'static;

    /// Projects the validated [`SchnorrProverSuiteDeclaration`] for this capability instantiation.
    fn suite_declaration(
        &self,
        params: SchnorrSuiteDeclarationParams,
        payload: SchnorrSuiteDeclarationPayload,
    ) -> SchnorrProverSuiteDeclaration;

    /// Decodes and subgroup-verifies `(hpub_g2, target_point_f_i_g1)` into a [`SchnorrVerificationAnchor`].
    fn decode_verification_anchor(
        &self,
        params: DecodeVerificationAnchorParams,
        payload: DecodeVerificationAnchorPayload<'_>,
    ) -> DecodeVerificationAnchorReturn<Self::G1Element, Self::G2Element>;

    /// Validates and projects a [`SchnorrVerificationAnchor`] from pre-decoded [`Bb1DecodedParameterSet`] and [`Bb1BoundIdentity`] material.
    fn anchor_from_bb1_material(
        &self,
        params: AnchorFromBb1MaterialParams,
        payload: AnchorFromBb1MaterialPayload<'_, Self::Scalar, Self::G1Element, Self::G2Element>,
    ) -> DecodeVerificationAnchorReturn<Self::G1Element, Self::G2Element>;

    /// Decodes a [`ParameterSetProduct`] and binds `(asset_root_bytes, target_entitlement_bytes)` into `F_I = u0 · u1^I` to construct a [`SchnorrVerificationAnchor`].
    fn resolve_verification_anchor(
        &self,
        params: ResolveVerificationAnchorParams,
        payload: ResolveVerificationAnchorPayload<'_>,
    ) -> ResolveVerificationAnchorReturn<Self::G1Element, Self::G2Element>;

    /// Decodes and subgroup-verifies a mint or replacement [`DeliveryStatementProduct`] against `payload.anchor` and optional `params.expected_context`.
    fn decode_mint_statement_product(
        &self,
        params: DecodeMintStatementProductParams,
        payload: DecodeMintStatementProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> DecodeMintStatementProductReturn<Self::G1Element, Self::G2Element>;

    /// Decodes and subgroup-verifies an `E_o`-chained resale or grant [`DeliveryStatementProduct`] against `payload.anchor` and optional `params.expected_context`.
    fn decode_transfer_statement_product(
        &self,
        params: DecodeTransferStatementProductParams,
        payload: DecodeTransferStatementProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> DecodeTransferStatementProductReturn<Self::G1Element, Self::G2Element>;

    /// Serializes the injective big-endian `R_M` Fiat–Shamir transcript and derives `challenge_c in Fr \ {0}`.
    fn build_mint_challenge_transcript(
        &self,
        params: BuildMintChallengeTranscriptParams,
        payload: BuildMintChallengeTranscriptPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> BuildChallengeTranscriptReturn<Self::Scalar>;

    /// Serializes the injective big-endian `E_o`-chained `R_T` Fiat–Shamir transcript and derives `challenge_c in Fr \ {0}`.
    fn build_transfer_challenge_transcript(
        &self,
        params: BuildTransferChallengeTranscriptParams,
        payload: BuildTransferChallengeTranscriptPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> BuildChallengeTranscriptReturn<Self::Scalar>;

    /// Non-consumingly decodes and cross-digest-validates mint witness and wrap-coin boundary products into [`SchnorrMintWitnessMaterial`].
    fn decode_mint_witness_products(
        &self,
        params: DecodeMintWitnessProductsParams,
        payload: DecodeMintWitnessProductsPayload<'_>,
    ) -> DecodeMintWitnessProductsReturn<Self::Scalar>;

    /// Non-consumingly decodes and cross-digest-validates author secret-key, transfer witness, and wrap-coin boundary products into [`SchnorrTransferWitnessMaterial`].
    fn decode_transfer_witness_products(
        &self,
        params: DecodeTransferWitnessProductsParams,
        payload: DecodeTransferWitnessProductsPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> DecodeTransferWitnessProductsReturn<Self::Scalar>;

    /// Proves all five `R_M` mint or replacement Schnorr equations without consuming any single-use seed wrapper.
    fn prove_mint_material(
        &self,
        params: ProveMintMaterialParams,
        payload: ProveMintMaterialPayload<'_, Self::Scalar, Self::G1Element, Self::G2Element>,
    ) -> ProveMintMaterialReturn<Self::G1Element, Self::G2Element, Self::Scalar>;

    /// Proves all six `E_o`-chained `R_T` resale or `Asset`-scoped grant Schnorr equations without consuming any single-use seed wrapper.
    fn prove_transfer_material(
        &self,
        params: ProveTransferMaterialParams,
        payload: ProveTransferMaterialPayload<'_, Self::Scalar, Self::G1Element, Self::G2Element>,
    ) -> ProveTransferMaterialReturn<Self::G1Element, Self::G2Element, Self::Scalar>;

    /// Non-consumingly resolves the verification anchor, decodes statement and witness products, and proves `R_M` (`ChainedSchnorr` or `Alternative D` pairing half).
    fn prove_mint_from_borrowed_products(
        &self,
        params: ProveMintFromBorrowedProductsParams,
        payload: ProveMintFromBorrowedProductsPayload<'_>,
    ) -> ProveMintMaterialReturn<Self::G1Element, Self::G2Element, Self::Scalar>;

    /// Non-consumingly resolves the verification anchor, decodes statement and witness products, and proves `E_o`-chained `R_T` (`ChainedSchnorr` or `Alternative D` pairing half).
    fn prove_transfer_from_borrowed_products(
        &self,
        params: ProveTransferFromBorrowedProductsParams,
        payload: ProveTransferFromBorrowedProductsPayload<'_>,
    ) -> ProveTransferMaterialReturn<Self::G1Element, Self::G2Element, Self::Scalar>;

    /// Proves a standalone classical (`SchnorrG2Direct` or `SchnorrBn254G2FirstMessage`) mint/replacement [`protocol_products::delivery_statements::DeliveryProofProduct`], committing single-use inputs or recovering them intact on pre-commit refusal.
    fn prove_classical_mint(
        &self,
        params: ProveClassicalMintParams,
        payload: ProveClassicalMintPayload<'_>,
    ) -> ProveClassicalMintReturn<Self::G1Element, Self::G2Element, Self::Scalar>;

    /// Proves a standalone classical (`SchnorrG2Direct` or `SchnorrBn254G2FirstMessage`) resale/grant [`protocol_products::delivery_statements::DeliveryProofProduct`], committing single-use inputs or recovering them intact on pre-commit refusal.
    fn prove_classical_transfer(
        &self,
        params: ProveClassicalTransferParams,
        payload: ProveClassicalTransferPayload<'_>,
    ) -> ProveClassicalTransferReturn<Self::G1Element, Self::G2Element, Self::Scalar>;
}
