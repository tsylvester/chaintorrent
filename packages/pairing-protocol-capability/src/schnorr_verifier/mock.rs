//! Reusable `test-support` `Overrides` and `build_*` builders for [`SchnorrVerifierSuiteDeclaration`], [`SchnorrExpectedContractState`], [`SchnorrVerifierCapability`], and trait-method `Params` structs.

#![allow(clippy::expect_used)]

use hash_to_scalar_capability::scalar_hash_trait::{
    AlgorithmIdParams, AlgorithmIdPayload, HashToScalarAlgorithmId, IHashToScalarCapability,
    ScalarFieldModulusId,
};
use pairing_capability::pairing_trait::{
    DeclarationParams, DeclarationPayload, IPairingCapability, PairingCurveIdentifier,
    PairingVerifierFormIdentifier, TargetGroupEncodingIdentifier,
};
use protocol_products::delivery_statements::{DeliveryProofFormDescriptor, VerifierForm};
use protocol_products::envelope_and_pop_forms::{EnvelopeProduct, EnvelopePublicKeyProduct};

use crate::schnorr_prover::{
    SchnorrIdentityScope, SchnorrProverCapability,
    SchnorrProverCapabilityConstructorParamsOverrides, SchnorrProverSuiteDeclaration,
    SchnorrProverSuiteDeclarationOverrides, SchnorrStatementContext,
    build_schnorr_prover_capability, build_schnorr_prover_suite_declaration,
};

use super::interface::{SchnorrExpectedContractState, SchnorrVerifierSuiteDeclaration};
use super::interface_capability::{
    DecodeSchnorrProofProductParams, VerifierDecodeAnchorParams, VerifierSuiteDeclarationParams,
    VerifyDeliveryProductsParams, VerifyMintMaterialParams, VerifyMintProductsParams,
    VerifyTransferMaterialParams, VerifyTransferProductsParams,
};
use super::interface_material::{
    SchnorrVerifierCapability, SchnorrVerifierCapabilityConstructorParams,
    SchnorrVerifierCapabilityFromProverParams,
};

pub(super) const DEFAULT_ANCHOR_PARAM_DIGEST_BYTE: u8 = 0x41;

pub(super) const fn default_verifier_form_for_curve(curve: PairingCurveIdentifier) -> VerifierForm {
    match curve {
        PairingCurveIdentifier::Bn254 => VerifierForm::SchnorrBn254G2FirstMessage,
        PairingCurveIdentifier::Bls12_381 => VerifierForm::SchnorrG2Direct,
    }
}

/// Optional field overrides for [`build_schnorr_verifier_suite_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrVerifierSuiteDeclarationOverrides {
    /// Optional replacement [`PairingCurveIdentifier`].
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement [`PairingVerifierFormIdentifier`].
    pub pairing_verifier_form: Option<PairingVerifierFormIdentifier>,
    /// Optional replacement [`TargetGroupEncodingIdentifier`].
    pub target_group_encoding: Option<TargetGroupEncodingIdentifier>,
    /// Optional replacement [`ScalarFieldModulusId`].
    pub scalar_modulus_id: Option<ScalarFieldModulusId>,
    /// Optional replacement [`HashToScalarAlgorithmId`].
    pub scalar_hash_algorithm: Option<HashToScalarAlgorithmId>,
    /// Optional explicit replacement [`SchnorrProverSuiteDeclaration`].
    pub prover_declaration: Option<SchnorrProverSuiteDeclaration>,
}

/// Builds a curve-consistent [`SchnorrVerifierSuiteDeclaration`] (`Bn254` + `CShake256Wide` by default).
#[must_use]
pub fn build_schnorr_verifier_suite_declaration(
    overrides: SchnorrVerifierSuiteDeclarationOverrides,
) -> SchnorrVerifierSuiteDeclaration {
    let prover_declaration = overrides.prover_declaration.unwrap_or_else(|| {
        build_schnorr_prover_suite_declaration(SchnorrProverSuiteDeclarationOverrides {
            curve: overrides.curve,
            pairing_verifier_form: overrides.pairing_verifier_form,
            target_group_encoding: overrides.target_group_encoding,
            scalar_modulus_id: overrides.scalar_modulus_id,
            scalar_hash_algorithm: overrides.scalar_hash_algorithm,
        })
    });
    SchnorrVerifierSuiteDeclaration { prover_declaration }
}

/// Optional field overrides for [`build_schnorr_expected_contract_state`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SchnorrExpectedContractStateOverrides<'a> {
    /// Optional expected [`SchnorrStatementContext`].
    pub expected_context: Option<SchnorrStatementContext>,
    /// Optional expected author [`EnvelopePublicKeyProduct`].
    pub expected_author_public_key: Option<&'a EnvelopePublicKeyProduct>,
    /// Optional expected recipient [`EnvelopePublicKeyProduct`].
    pub expected_recipient_public_key: Option<&'a EnvelopePublicKeyProduct>,
    /// Optional expected prior settled [`EnvelopeProduct`] `E_o`.
    pub expected_previous_envelope: Option<&'a EnvelopeProduct>,
    /// Optional expected newly delivered [`EnvelopeProduct`] `E_n`.
    pub expected_new_envelope: Option<&'a EnvelopeProduct>,
}

/// Builds a [`SchnorrExpectedContractState`] (all slots `None` for standalone verification by default).
#[must_use]
pub const fn build_schnorr_expected_contract_state<'a>(
    overrides: SchnorrExpectedContractStateOverrides<'a>,
) -> SchnorrExpectedContractState<'a> {
    SchnorrExpectedContractState {
        expected_context: overrides.expected_context,
        expected_author_public_key: overrides.expected_author_public_key,
        expected_recipient_public_key: overrides.expected_recipient_public_key,
        expected_previous_envelope: overrides.expected_previous_envelope,
        expected_new_envelope: overrides.expected_new_envelope,
    }
}

/// Optional field overrides for [`build_schnorr_verifier_capability_constructor_params`] and [`build_schnorr_verifier_capability`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrVerifierCapabilityConstructorParamsOverrides {
    /// Optional replacement `expected_curve` (defaults to `pairing.declaration(...).curve()`).
    pub expected_curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `expected_scalar_hash_algorithm` (defaults to `scalar_hash.algorithm_id(...)`).
    pub expected_scalar_hash_algorithm: Option<HashToScalarAlgorithmId>,
}

/// Builds [`SchnorrVerifierCapabilityConstructorParams`] aligned with handed `pairing` and `scalar_hash` collaborators.
#[must_use]
pub fn build_schnorr_verifier_capability_constructor_params<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    pairing: P,
    scalar_hash: H,
    overrides: SchnorrVerifierCapabilityConstructorParamsOverrides,
) -> SchnorrVerifierCapabilityConstructorParams<P, H> {
    let expected_curve = overrides.expected_curve.unwrap_or_else(|| {
        pairing
            .declaration(DeclarationParams, DeclarationPayload)
            .curve()
    });
    let expected_scalar_hash_algorithm = overrides
        .expected_scalar_hash_algorithm
        .unwrap_or_else(|| scalar_hash.algorithm_id(AlgorithmIdParams, AlgorithmIdPayload));
    SchnorrVerifierCapabilityConstructorParams {
        expected_curve,
        expected_scalar_hash_algorithm,
        pairing,
        scalar_hash,
    }
}

/// Generic optional field overrides for [`build_schnorr_verifier_capability_from_prover_params`] without `Default` bounds on `P` or `H`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchnorrVerifierCapabilityFromProverParamsOverrides<P, H> {
    /// Optional replacement [`SchnorrProverCapability`].
    pub prover: Option<SchnorrProverCapability<P, H>>,
}

impl<P, H> Default for SchnorrVerifierCapabilityFromProverParamsOverrides<P, H> {
    fn default() -> Self {
        Self { prover: None }
    }
}

/// Builds [`SchnorrVerifierCapabilityFromProverParams`] over handed `pairing` and `scalar_hash` collaborators.
#[must_use]
pub fn build_schnorr_verifier_capability_from_prover_params<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    pairing: P,
    scalar_hash: H,
    overrides: SchnorrVerifierCapabilityFromProverParamsOverrides<P, H>,
) -> SchnorrVerifierCapabilityFromProverParams<P, H> {
    SchnorrVerifierCapabilityFromProverParams {
        prover: overrides.prover.unwrap_or_else(|| {
            build_schnorr_prover_capability(
                pairing,
                scalar_hash,
                SchnorrProverCapabilityConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Builds a validated [`SchnorrVerifierCapability`] via [`SchnorrVerifierCapability::try_new`].
#[must_use]
pub fn build_schnorr_verifier_capability<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    pairing: P,
    scalar_hash: H,
    overrides: SchnorrVerifierCapabilityConstructorParamsOverrides,
) -> SchnorrVerifierCapability<P, H> {
    SchnorrVerifierCapability::try_new(build_schnorr_verifier_capability_constructor_params(
        pairing,
        scalar_hash,
        overrides,
    ))
    .expect(
        "built SchnorrVerifierCapabilityConstructorParams match handed collaborator declarations",
    )
}

/// Fieldless overrides for [`build_verifier_suite_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifierSuiteDeclarationParamsOverrides;

/// Builds [`VerifierSuiteDeclarationParams`].
#[must_use]
pub const fn build_verifier_suite_declaration_params(
    _overrides: VerifierSuiteDeclarationParamsOverrides,
) -> VerifierSuiteDeclarationParams {
    VerifierSuiteDeclarationParams
}

/// Optional field overrides for [`build_verifier_decode_anchor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifierDecodeAnchorParamsOverrides {
    /// Optional replacement `verifier_form`.
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `identity_scope`.
    pub identity_scope: Option<SchnorrIdentityScope>,
}

/// Builds [`VerifierDecodeAnchorParams`].
#[must_use]
pub fn build_verifier_decode_anchor_params(
    overrides: VerifierDecodeAnchorParamsOverrides,
) -> VerifierDecodeAnchorParams {
    let verifier_form = overrides
        .verifier_form
        .unwrap_or(VerifierForm::SchnorrBn254G2FirstMessage);
    let default_scope = if verifier_form.is_conjunctive_hybrid() {
        SchnorrIdentityScope::Entitlement
    } else {
        SchnorrIdentityScope::Asset
    };
    VerifierDecodeAnchorParams {
        verifier_form,
        identity_scope: overrides.identity_scope.unwrap_or(default_scope),
    }
}

/// Optional field overrides for [`build_decode_schnorr_proof_product_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeSchnorrProofProductParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<DeliveryProofFormDescriptor>,
}

/// Builds [`DecodeSchnorrProofProductParams`].
#[must_use]
pub const fn build_decode_schnorr_proof_product_params(
    overrides: DecodeSchnorrProofProductParamsOverrides,
) -> DecodeSchnorrProofProductParams {
    DecodeSchnorrProofProductParams {
        accepted_form: overrides.accepted_form,
    }
}

/// Optional field overrides for [`build_verify_mint_material_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyMintMaterialParamsOverrides {
    /// Optional replacement `expected_context`.
    pub expected_context: Option<SchnorrStatementContext>,
}

/// Builds [`VerifyMintMaterialParams`].
#[must_use]
pub const fn build_verify_mint_material_params(
    overrides: VerifyMintMaterialParamsOverrides,
) -> VerifyMintMaterialParams {
    VerifyMintMaterialParams {
        expected_context: overrides.expected_context,
    }
}

/// Optional field overrides for [`build_verify_transfer_material_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyTransferMaterialParamsOverrides {
    /// Optional replacement `expected_context`.
    pub expected_context: Option<SchnorrStatementContext>,
}

/// Builds [`VerifyTransferMaterialParams`].
#[must_use]
pub const fn build_verify_transfer_material_params(
    overrides: VerifyTransferMaterialParamsOverrides,
) -> VerifyTransferMaterialParams {
    VerifyTransferMaterialParams {
        expected_context: overrides.expected_context,
    }
}

/// Fieldless overrides for [`build_verify_mint_products_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyMintProductsParamsOverrides;

/// Builds [`VerifyMintProductsParams`].
#[must_use]
pub const fn build_verify_mint_products_params(
    _overrides: VerifyMintProductsParamsOverrides,
) -> VerifyMintProductsParams {
    VerifyMintProductsParams
}

/// Fieldless overrides for [`build_verify_transfer_products_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyTransferProductsParamsOverrides;

/// Builds [`VerifyTransferProductsParams`].
#[must_use]
pub const fn build_verify_transfer_products_params(
    _overrides: VerifyTransferProductsParamsOverrides,
) -> VerifyTransferProductsParams {
    VerifyTransferProductsParams
}

/// Fieldless overrides for [`build_verify_delivery_products_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyDeliveryProductsParamsOverrides;

/// Builds [`VerifyDeliveryProductsParams`].
#[must_use]
pub const fn build_verify_delivery_products_params(
    _overrides: VerifyDeliveryProductsParamsOverrides,
) -> VerifyDeliveryProductsParams {
    VerifyDeliveryProductsParams
}
