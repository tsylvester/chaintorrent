//! Reusable `test-support` `Overrides` and `build_*` builders for [`super::ISchnorrVerifierCapability`] method `Payload` structs.

use protocol_products::delivery_statements::{DeliveryProofProduct, DeliveryStatementProduct};

use crate::schnorr_prover::{
    SchnorrMintStatementMaterial, SchnorrTransferStatementMaterial, SchnorrVerificationAnchor,
};

use super::interface::{SHARED_T3_CONTEXT_DIGEST_BYTES, SchnorrExpectedContractState};
use super::interface_capability::{
    DecodeSchnorrProofProductPayload, VerifierDecodeAnchorPayload, VerifierSuiteDeclarationPayload,
    VerifyDeliveryProductsPayload, VerifyMintMaterialPayload, VerifyMintProductsPayload,
    VerifyTransferMaterialPayload, VerifyTransferProductsPayload,
};
use super::interface_material::{SchnorrDecodedMintProof, SchnorrDecodedTransferProof};
use super::mock::{
    DEFAULT_ANCHOR_PARAM_DIGEST_BYTE, SchnorrExpectedContractStateOverrides,
    build_schnorr_expected_contract_state,
};

/// Fieldless overrides for [`build_verifier_suite_declaration_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifierSuiteDeclarationPayloadOverrides;

/// Builds [`VerifierSuiteDeclarationPayload`].
#[must_use]
pub const fn build_verifier_suite_declaration_payload(
    _overrides: VerifierSuiteDeclarationPayloadOverrides,
) -> VerifierSuiteDeclarationPayload {
    VerifierSuiteDeclarationPayload
}

/// Optional field overrides for [`build_verifier_decode_anchor_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifierDecodeAnchorPayloadOverrides {
    /// Optional replacement `parameter_set_digest_bytes`.
    pub parameter_set_digest_bytes: Option<[u8; SHARED_T3_CONTEXT_DIGEST_BYTES]>,
}

/// Builds [`VerifierDecodeAnchorPayload`] over handed `hpub_g2_evm_bytes` and `target_point_f_i_g1_evm_bytes` borrows.
#[must_use]
pub fn build_verifier_decode_anchor_payload<'a>(
    hpub_g2_evm_bytes: &'a [u8],
    target_point_f_i_g1_evm_bytes: &'a [u8],
    overrides: VerifierDecodeAnchorPayloadOverrides,
) -> VerifierDecodeAnchorPayload<'a> {
    VerifierDecodeAnchorPayload {
        parameter_set_digest_bytes: overrides
            .parameter_set_digest_bytes
            .unwrap_or([DEFAULT_ANCHOR_PARAM_DIGEST_BYTE; SHARED_T3_CONTEXT_DIGEST_BYTES]),
        hpub_g2_evm_bytes,
        target_point_f_i_g1_evm_bytes,
    }
}

/// Optional field overrides for [`build_decode_schnorr_proof_product_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeSchnorrProofProductPayloadOverrides<'a> {
    /// Optional companion [`DeliveryStatementProduct`] borrow.
    pub expected_statement: Option<&'a DeliveryStatementProduct>,
}

/// Builds [`DecodeSchnorrProofProductPayload`] over a handed `proof_product` borrow.
#[must_use]
pub const fn build_decode_schnorr_proof_product_payload<'a>(
    proof_product: &'a DeliveryProofProduct,
    overrides: DecodeSchnorrProofProductPayloadOverrides<'a>,
) -> DecodeSchnorrProofProductPayload<'a> {
    DecodeSchnorrProofProductPayload {
        proof_product,
        expected_statement: overrides.expected_statement,
    }
}

/// Fieldless overrides for [`build_verify_mint_material_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyMintMaterialPayloadOverrides;

/// Builds [`VerifyMintMaterialPayload`] over handed `anchor`, `statement`, and `proof` borrows.
#[must_use]
pub const fn build_verify_mint_material_payload<'a, G1, G2, S>(
    anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    statement: &'a SchnorrMintStatementMaterial<G1, G2>,
    proof: &'a SchnorrDecodedMintProof<G2, S>,
    _overrides: VerifyMintMaterialPayloadOverrides,
) -> VerifyMintMaterialPayload<'a, G1, G2, S> {
    VerifyMintMaterialPayload {
        anchor,
        statement,
        proof,
    }
}

/// Fieldless overrides for [`build_verify_transfer_material_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyTransferMaterialPayloadOverrides;

/// Builds [`VerifyTransferMaterialPayload`] over handed `anchor`, `statement`, and `proof` borrows.
#[must_use]
pub const fn build_verify_transfer_material_payload<'a, G1, G2, S>(
    anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    statement: &'a SchnorrTransferStatementMaterial<G1, G2>,
    proof: &'a SchnorrDecodedTransferProof<G2, S>,
    _overrides: VerifyTransferMaterialPayloadOverrides,
) -> VerifyTransferMaterialPayload<'a, G1, G2, S> {
    VerifyTransferMaterialPayload {
        anchor,
        statement,
        proof,
    }
}

/// Optional field overrides for [`build_verify_mint_products_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerifyMintProductsPayloadOverrides<'a> {
    /// Optional replacement `expected_contract_state`.
    pub expected_contract_state: Option<SchnorrExpectedContractState<'a>>,
}

/// Builds [`VerifyMintProductsPayload`] over handed `anchor`, `statement_product`, and `proof_product` borrows.
#[must_use]
pub fn build_verify_mint_products_payload<'a, G1, G2>(
    anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    statement_product: &'a DeliveryStatementProduct,
    proof_product: &'a DeliveryProofProduct,
    overrides: VerifyMintProductsPayloadOverrides<'a>,
) -> VerifyMintProductsPayload<'a, G1, G2> {
    VerifyMintProductsPayload {
        anchor,
        statement_product,
        proof_product,
        expected_contract_state: overrides.expected_contract_state.unwrap_or_else(|| {
            build_schnorr_expected_contract_state(SchnorrExpectedContractStateOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_verify_transfer_products_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerifyTransferProductsPayloadOverrides<'a> {
    /// Optional replacement `expected_contract_state`.
    pub expected_contract_state: Option<SchnorrExpectedContractState<'a>>,
}

/// Builds [`VerifyTransferProductsPayload`] over handed `anchor`, `statement_product`, and `proof_product` borrows.
#[must_use]
pub fn build_verify_transfer_products_payload<'a, G1, G2>(
    anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    statement_product: &'a DeliveryStatementProduct,
    proof_product: &'a DeliveryProofProduct,
    overrides: VerifyTransferProductsPayloadOverrides<'a>,
) -> VerifyTransferProductsPayload<'a, G1, G2> {
    VerifyTransferProductsPayload {
        anchor,
        statement_product,
        proof_product,
        expected_contract_state: overrides.expected_contract_state.unwrap_or_else(|| {
            build_schnorr_expected_contract_state(SchnorrExpectedContractStateOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_verify_delivery_products_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerifyDeliveryProductsPayloadOverrides<'a> {
    /// Optional replacement `expected_contract_state`.
    pub expected_contract_state: Option<SchnorrExpectedContractState<'a>>,
}

/// Builds [`VerifyDeliveryProductsPayload`] over handed `anchor`, `statement_product`, and `proof_product` borrows.
#[must_use]
pub fn build_verify_delivery_products_payload<'a, G1, G2>(
    anchor: &'a SchnorrVerificationAnchor<G1, G2>,
    statement_product: &'a DeliveryStatementProduct,
    proof_product: &'a DeliveryProofProduct,
    overrides: VerifyDeliveryProductsPayloadOverrides<'a>,
) -> VerifyDeliveryProductsPayload<'a, G1, G2> {
    VerifyDeliveryProductsPayload {
        anchor,
        statement_product,
        proof_product,
        expected_contract_state: overrides.expected_contract_state.unwrap_or_else(|| {
            build_schnorr_expected_contract_state(SchnorrExpectedContractStateOverrides::default())
        }),
    }
}
