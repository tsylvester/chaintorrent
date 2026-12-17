//! Fixed 3-arity method `Params`, `Payload`, and two-arm `*Return` types and cohesive generic [`ISchnorrVerifierCapability`] trait for [`super`].

use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryProofProduct, DeliveryStatementProduct, VerifierForm,
};

use crate::schnorr_prover::{
    SchnorrIdentityScope, SchnorrMintStatementMaterial, SchnorrStatementContext,
    SchnorrTransferStatementMaterial, SchnorrVerificationAnchor,
};

use super::interface::{
    SHARED_T3_CONTEXT_DIGEST_BYTES, SchnorrExpectedContractState, SchnorrVerifierSuiteDeclaration,
};
use super::interface_error::SchnorrVerifierError;
use super::interface_material::{
    SchnorrDecodedMintProof, SchnorrDecodedProof, SchnorrDecodedTransferProof,
    SchnorrDeliveryVerificationReceipt, SchnorrMintVerificationReceipt,
    SchnorrTransferVerificationReceipt,
};

/// Fieldless control parameters for [`ISchnorrVerifierCapability::suite_declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifierSuiteDeclarationParams;

/// Fieldless runtime payload for [`ISchnorrVerifierCapability::suite_declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifierSuiteDeclarationPayload;

/// Control parameters for [`ISchnorrVerifierCapability::decode_verification_anchor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifierDecodeAnchorParams {
    /// Target pairing [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Target [`SchnorrIdentityScope`] (`Asset` vs `Entitlement`).
    pub identity_scope: SchnorrIdentityScope,
}

/// Borrowed `EvmPrecompile` public verification-anchor payload for [`ISchnorrVerifierCapability::decode_verification_anchor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifierDecodeAnchorPayload<'a> {
    /// Non-zero `64`-byte `ParameterSetDigest` bytes bound to the verification anchor.
    pub parameter_set_digest_bytes: [u8; SHARED_T3_CONTEXT_DIGEST_BYTES],
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` bytes of issuer `G2` key `hpub`.
    pub hpub_g2_evm_bytes: &'a [u8],
    /// Canonical `SourceGroupEncodingFormat::EvmPrecompile` bytes of Boneh–Boyen target point `F_I in G1 \ {O}`.
    pub target_point_f_i_g1_evm_bytes: &'a [u8],
}

/// Named two-arm outcome of [`ISchnorrVerifierCapability::decode_verification_anchor`].
pub type VerifierDecodeAnchorReturn<G1, G2> =
    Result<SchnorrVerificationAnchor<G1, G2>, SchnorrVerifierError>;

/// Control parameters for [`ISchnorrVerifierCapability::decode_proof_product`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeSchnorrProofProductParams {
    /// Optional explicit [`DeliveryProofFormDescriptor`] required ahead of wire decoding (`None` admits any suite-compatible pairing proof form).
    pub accepted_form: Option<DeliveryProofFormDescriptor>,
}

/// Borrowed delivery-proof product and optional companion statement payload for [`ISchnorrVerifierCapability::decode_proof_product`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeSchnorrProofProductPayload<'a> {
    /// Borrowed [`DeliveryProofProduct`] decoded and subgroup-checked.
    pub proof_product: &'a DeliveryProofProduct,
    /// Optional companion [`DeliveryStatementProduct`] against which relational conformance is checked.
    pub expected_statement: Option<&'a DeliveryStatementProduct>,
}

/// Named two-arm outcome of [`ISchnorrVerifierCapability::decode_proof_product`].
pub type DecodeSchnorrProofProductReturn<G2, S> =
    Result<SchnorrDecodedProof<G2, S>, SchnorrVerifierError>;

/// Control parameters for [`ISchnorrVerifierCapability::verify_mint_material`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifyMintMaterialParams {
    /// Optional caller-expected [`SchnorrStatementContext`] verified against `payload.statement.context` (`CD-03`).
    pub expected_context: Option<SchnorrStatementContext>,
}

/// Borrowed anchor, decoded mint statement material, and decoded mint proof material for [`ISchnorrVerifierCapability::verify_mint_material`].
#[derive(Debug, PartialEq, Eq)]
pub struct VerifyMintMaterialPayload<'a, G1, G2, S> {
    /// Borrowed validated [`SchnorrVerificationAnchor`].
    pub anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    /// Borrowed validated [`SchnorrMintStatementMaterial`].
    pub statement: &'a SchnorrMintStatementMaterial<G1, G2>,
    /// Borrowed decoded [`SchnorrDecodedMintProof`].
    pub proof: &'a SchnorrDecodedMintProof<G2, S>,
}

impl<G1, G2, S> Clone for VerifyMintMaterialPayload<'_, G1, G2, S> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<G1, G2, S> Copy for VerifyMintMaterialPayload<'_, G1, G2, S> {}

/// Named two-arm outcome of [`ISchnorrVerifierCapability::verify_mint_material`] and [`ISchnorrVerifierCapability::verify_mint_products`].
pub type VerifyMintReturn<G1, G2, S> =
    Result<SchnorrMintVerificationReceipt<G1, G2, S>, SchnorrVerifierError>;

/// Control parameters for [`ISchnorrVerifierCapability::verify_transfer_material`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifyTransferMaterialParams {
    /// Optional caller-expected [`SchnorrStatementContext`] verified against `payload.statement.context` (`CD-03`).
    pub expected_context: Option<SchnorrStatementContext>,
}

/// Borrowed anchor, decoded chained transfer statement material, and decoded transfer proof material for [`ISchnorrVerifierCapability::verify_transfer_material`].
#[derive(Debug, PartialEq, Eq)]
pub struct VerifyTransferMaterialPayload<'a, G1, G2, S> {
    /// Borrowed validated [`SchnorrVerificationAnchor`].
    pub anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    /// Borrowed validated [`SchnorrTransferStatementMaterial`].
    pub statement: &'a SchnorrTransferStatementMaterial<G1, G2>,
    /// Borrowed decoded [`SchnorrDecodedTransferProof`].
    pub proof: &'a SchnorrDecodedTransferProof<G2, S>,
}

impl<G1, G2, S> Clone for VerifyTransferMaterialPayload<'_, G1, G2, S> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<G1, G2, S> Copy for VerifyTransferMaterialPayload<'_, G1, G2, S> {}

/// Named two-arm outcome of [`ISchnorrVerifierCapability::verify_transfer_material`] and [`ISchnorrVerifierCapability::verify_transfer_products`].
pub type VerifyTransferReturn<G1, G2, S> =
    Result<SchnorrTransferVerificationReceipt<G1, G2, S>, SchnorrVerifierError>;

/// Fieldless control parameters for [`ISchnorrVerifierCapability::verify_mint_products`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifyMintProductsParams;

/// Borrowed anchor, delivery-statement product, delivery-proof product, and contract-state expectations for [`ISchnorrVerifierCapability::verify_mint_products`].
#[derive(Debug, PartialEq, Eq)]
pub struct VerifyMintProductsPayload<'a, G1, G2> {
    /// Borrowed validated [`SchnorrVerificationAnchor`].
    pub anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    /// Borrowed mint or replacement [`DeliveryStatementProduct`].
    pub statement_product: &'a DeliveryStatementProduct,
    /// Borrowed mint or replacement [`DeliveryProofProduct`].
    pub proof_product: &'a DeliveryProofProduct,
    /// Optional contract-state expectations enforced against the decoded statement (`CD-03`).
    pub expected_contract_state: SchnorrExpectedContractState<'a>,
}

impl<G1, G2> Clone for VerifyMintProductsPayload<'_, G1, G2> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<G1, G2> Copy for VerifyMintProductsPayload<'_, G1, G2> {}

/// Fieldless control parameters for [`ISchnorrVerifierCapability::verify_transfer_products`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifyTransferProductsParams;

/// Borrowed anchor, chained delivery-statement product, delivery-proof product, and contract-state expectations for [`ISchnorrVerifierCapability::verify_transfer_products`].
#[derive(Debug, PartialEq, Eq)]
pub struct VerifyTransferProductsPayload<'a, G1, G2> {
    /// Borrowed validated [`SchnorrVerificationAnchor`].
    pub anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    /// Borrowed chained resale or grant [`DeliveryStatementProduct`].
    pub statement_product: &'a DeliveryStatementProduct,
    /// Borrowed chained resale or grant [`DeliveryProofProduct`].
    pub proof_product: &'a DeliveryProofProduct,
    /// Optional contract-state expectations enforced against the decoded statement (`CD-03`).
    pub expected_contract_state: SchnorrExpectedContractState<'a>,
}

impl<G1, G2> Clone for VerifyTransferProductsPayload<'_, G1, G2> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<G1, G2> Copy for VerifyTransferProductsPayload<'_, G1, G2> {}

/// Fieldless control parameters for [`ISchnorrVerifierCapability::verify_delivery_products`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifyDeliveryProductsParams;

/// Borrowed anchor, delivery-statement product, delivery-proof product, and contract-state expectations for [`ISchnorrVerifierCapability::verify_delivery_products`].
#[derive(Debug, PartialEq, Eq)]
pub struct VerifyDeliveryProductsPayload<'a, G1, G2> {
    /// Borrowed validated [`SchnorrVerificationAnchor`].
    pub anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    /// Borrowed mint, replacement, resale, or grant [`DeliveryStatementProduct`].
    pub statement_product: &'a DeliveryStatementProduct,
    /// Borrowed companion [`DeliveryProofProduct`].
    pub proof_product: &'a DeliveryProofProduct,
    /// Optional contract-state expectations enforced against the decoded statement (`CD-03`).
    pub expected_contract_state: SchnorrExpectedContractState<'a>,
}

impl<G1, G2> Clone for VerifyDeliveryProductsPayload<'_, G1, G2> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<G1, G2> Copy for VerifyDeliveryProductsPayload<'_, G1, G2> {}

/// Named two-arm outcome of [`ISchnorrVerifierCapability::verify_delivery_products`].
pub type VerifyDeliveryReturn<G1, G2, S> =
    Result<SchnorrDeliveryVerificationReceipt<G1, G2, S>, SchnorrVerifierError>;

/// Cohesive generic algebraic-capability trait for dual-form Schnorr Fiat–Shamir delivery-proof reference verification (`CR-09`, `CD-03`).
pub trait ISchnorrVerifierCapability: Send + Sync + 'static {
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

    /// Projects the validated [`SchnorrVerifierSuiteDeclaration`] for this capability instantiation.
    fn suite_declaration(
        &self,
        params: VerifierSuiteDeclarationParams,
        payload: VerifierSuiteDeclarationPayload,
    ) -> SchnorrVerifierSuiteDeclaration;

    /// Decodes and subgroup-verifies `(hpub_g2, target_point_f_i_g1)` into a [`SchnorrVerificationAnchor`].
    fn decode_verification_anchor(
        &self,
        params: VerifierDecodeAnchorParams,
        payload: VerifierDecodeAnchorPayload<'_>,
    ) -> VerifierDecodeAnchorReturn<Self::G1Element, Self::G2Element>;

    /// Decodes and subgroup-verifies a classical or `Alternative D` pairing-half [`DeliveryProofProduct`] into a [`SchnorrDecodedProof`].
    fn decode_proof_product(
        &self,
        params: DecodeSchnorrProofProductParams,
        payload: DecodeSchnorrProofProductPayload<'_>,
    ) -> DecodeSchnorrProofProductReturn<Self::G2Element, Self::Scalar>;

    /// Verifies all five `R_M` mint or replacement equations over decoded algebraic material (`G2DirectMsm` or `Bn254HashWeightedPairing`).
    fn verify_mint_material(
        &self,
        params: VerifyMintMaterialParams,
        payload: VerifyMintMaterialPayload<'_, Self::G1Element, Self::G2Element, Self::Scalar>,
    ) -> VerifyMintReturn<Self::G1Element, Self::G2Element, Self::Scalar>;

    /// Verifies all six `E_o`-chained `R_T` resale or `Asset`-scoped grant equations over decoded algebraic material (`G2DirectMsm` or `Bn254HashWeightedPairing`).
    fn verify_transfer_material(
        &self,
        params: VerifyTransferMaterialParams,
        payload: VerifyTransferMaterialPayload<'_, Self::G1Element, Self::G2Element, Self::Scalar>,
    ) -> VerifyTransferReturn<Self::G1Element, Self::G2Element, Self::Scalar>;

    /// Verifies a mint or replacement `(DeliveryStatementProduct, DeliveryProofProduct)` pair against `anchor` and `expected_contract_state` (`CD-03`).
    fn verify_mint_products(
        &self,
        params: VerifyMintProductsParams,
        payload: VerifyMintProductsPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> VerifyMintReturn<Self::G1Element, Self::G2Element, Self::Scalar>;

    /// Verifies an `E_o`-chained resale or `Asset`-scoped grant `(DeliveryStatementProduct, DeliveryProofProduct)` pair against `anchor` and `expected_contract_state` (`CD-03`).
    fn verify_transfer_products(
        &self,
        params: VerifyTransferProductsParams,
        payload: VerifyTransferProductsPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> VerifyTransferReturn<Self::G1Element, Self::G2Element, Self::Scalar>;

    /// Dispatches `(DeliveryStatementProduct, DeliveryProofProduct)` verification across unchained `R_M` and `E_o`-chained `R_T` against `anchor` and `expected_contract_state`.
    fn verify_delivery_products(
        &self,
        params: VerifyDeliveryProductsParams,
        payload: VerifyDeliveryProductsPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> VerifyDeliveryReturn<Self::G1Element, Self::G2Element, Self::Scalar>;
}
