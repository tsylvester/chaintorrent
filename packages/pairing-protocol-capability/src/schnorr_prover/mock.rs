//! Reusable `test-support` `Overrides` and `build_*` builders for [`SchnorrStatementContext`], [`SchnorrProverSuiteDeclaration`], [`SchnorrProverCapability`], and trait-method `Params` structs.

#![allow(clippy::expect_used)]

use hash_to_scalar_capability::scalar_hash_trait::{
    AlgorithmIdParams, AlgorithmIdPayload, HashToScalarAlgorithmId, IHashToScalarCapability,
    ScalarFieldModulusId,
};
use pairing_capability::pairing_trait::{
    DeclarationParams, DeclarationPayload, IPairingCapability, PairingCurveIdentifier,
    PairingVerifierFormIdentifier, TargetGroupEncodingIdentifier,
};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES,
};
use protocol_products::merkle_commitment::MERKLE_ROOT_BYTE_LENGTH;

use crate::elgamal_envelope::EVM_PRINCIPAL_BYTE_LENGTH;

use super::interface::{
    SchnorrAssetRootScheme, SchnorrEntitlementBytes, SchnorrIdentityScope, SchnorrPqAnchorScheme,
    SchnorrPrincipalBytes, SchnorrProverSuiteDeclaration, SchnorrStatementContext,
    SchnorrStatementContextConstructorParams,
};
use super::interface_capability::{
    AnchorFromBb1MaterialParams, BuildMintChallengeTranscriptParams,
    BuildTransferChallengeTranscriptParams, DecodeMintStatementProductParams,
    DecodeMintWitnessProductsParams, DecodeTransferStatementProductParams,
    DecodeTransferWitnessProductsParams, DecodeVerificationAnchorParams, ProveClassicalMintParams,
    ProveClassicalTransferParams, ProveMintFromBorrowedProductsParams, ProveMintMaterialParams,
    ProveTransferFromBorrowedProductsParams, ProveTransferMaterialParams,
    ResolveVerificationAnchorParams, SchnorrSuiteDeclarationParams,
};
use super::interface_material::{
    SchnorrProverCapability, SchnorrProverCapabilityConstructorParams,
};

pub(super) const DEFAULT_SUITE_ID_BYTE: u8 = 0x11;
pub(super) const DEFAULT_CHAIN_ID: u64 = 8_453;
pub(super) const DEFAULT_CONTRACT_BYTE: u8 = 0x21;
pub(super) const DEFAULT_AUTHOR_BYTE: u8 = 0x22;
pub(super) const DEFAULT_RECIPIENT_BYTE: u8 = 0x23;
pub(super) const DEFAULT_ASSET_ROOT_BYTE: u8 = 0x31;
pub(super) const DEFAULT_PARAM_DIGEST_BYTE: u8 = 0x41;
pub(super) const DEFAULT_SOURCE_ENTITLEMENT_BYTE: u8 = 0x51;
pub(super) const DEFAULT_TARGET_ENTITLEMENT_BYTE: u8 = 0x52;
pub(super) const DEFAULT_PQ_COMMITMENT_BYTE: u8 = 0x61;
pub(super) const DEFAULT_SHARED_T3_BYTE: u8 = 0x71;
pub(super) const DEFAULT_PREV_ENVELOPE_DIGEST_BYTE: u8 = 0x81;
pub(super) const DEFAULT_EXPIRY_UNIX_SECONDS: u64 = 1_900_000_000;

pub(super) const fn default_verifier_form_for_curve(curve: PairingCurveIdentifier) -> VerifierForm {
    match curve {
        PairingCurveIdentifier::Bn254 => VerifierForm::SchnorrBn254G2FirstMessage,
        PairingCurveIdentifier::Bls12_381 => VerifierForm::SchnorrG2Direct,
    }
}

/// Optional field overrides for [`build_schnorr_statement_context_constructor_params`] and [`build_schnorr_statement_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrStatementContextConstructorParamsOverrides {
    /// Optional replacement [`VerifierForm`].
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement [`SchnorrIdentityScope`].
    pub identity_scope: Option<SchnorrIdentityScope>,
    /// Optional replacement [`DeliveryPurpose`].
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement `suite_id_bytes`.
    pub suite_id_bytes: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `chain_id`.
    pub chain_id: Option<u64>,
    /// Optional replacement `entitlement_contract`.
    pub entitlement_contract: Option<SchnorrPrincipalBytes>,
    /// Optional replacement `asset_root_scheme`.
    pub asset_root_scheme: Option<SchnorrAssetRootScheme>,
    /// Optional replacement `asset_root_bytes`.
    pub asset_root_bytes: Option<[u8; MERKLE_ROOT_BYTE_LENGTH]>,
    /// Optional replacement `parameter_set_digest_bytes`.
    pub parameter_set_digest_bytes: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `source_entitlement`.
    pub source_entitlement: Option<SchnorrEntitlementBytes>,
    /// Optional replacement `target_entitlement`.
    pub target_entitlement: Option<SchnorrEntitlementBytes>,
    /// Optional replacement `old_interval`.
    pub old_interval: Option<u64>,
    /// Optional replacement `new_interval`.
    pub new_interval: Option<u64>,
    /// Optional replacement `author_principal`.
    pub author_principal: Option<SchnorrPrincipalBytes>,
    /// Optional replacement `recipient_principal`.
    pub recipient_principal: Option<SchnorrPrincipalBytes>,
    /// Optional replacement `pq_anchor_scheme`.
    pub pq_anchor_scheme: Option<SchnorrPqAnchorScheme>,
    /// Optional replacement `recipient_pq_key_commitment_bytes`.
    pub recipient_pq_key_commitment_bytes: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `expiry_unix_seconds`.
    pub expiry_unix_seconds: Option<u64>,
    /// Optional explicit override for `shared_t3_context_digest`.
    pub shared_t3_context_digest: Option<Option<[u8; BYTES64_IDENTIFIER_BYTES]>>,
    /// Optional explicit override for `previous_envelope_digest`.
    pub previous_envelope_digest: Option<Option<[u8; BYTES64_IDENTIFIER_BYTES]>>,
}

/// Builds purpose- and verifier-aligned [`SchnorrStatementContextConstructorParams`] (`SchnorrBn254G2FirstMessage` + `Asset` + `Mint` by default).
#[must_use]
pub fn build_schnorr_statement_context_constructor_params(
    overrides: SchnorrStatementContextConstructorParamsOverrides,
) -> SchnorrStatementContextConstructorParams {
    let verifier_form = overrides
        .verifier_form
        .unwrap_or(VerifierForm::SchnorrBn254G2FirstMessage);
    let default_scope = if verifier_form.is_conjunctive_hybrid() {
        SchnorrIdentityScope::Entitlement
    } else {
        SchnorrIdentityScope::Asset
    };
    let identity_scope = overrides.identity_scope.unwrap_or(default_scope);
    let purpose = overrides.purpose.unwrap_or(DeliveryPurpose::Mint);
    let default_source = SchnorrEntitlementBytes::EvmUint256(
        [DEFAULT_SOURCE_ENTITLEMENT_BYTE; EVM_UINT256_ENTITLEMENT_ID_BYTES],
    );
    let source_entitlement = overrides.source_entitlement.unwrap_or(default_source);
    let default_target = if purpose.requires_distinct_entitlements() {
        match source_entitlement {
            SchnorrEntitlementBytes::EvmUint256(_) => SchnorrEntitlementBytes::EvmUint256(
                [DEFAULT_TARGET_ENTITLEMENT_BYTE; EVM_UINT256_ENTITLEMENT_ID_BYTES],
            ),
            SchnorrEntitlementBytes::Protocol64(_) => SchnorrEntitlementBytes::Protocol64(
                [DEFAULT_TARGET_ENTITLEMENT_BYTE; BYTES64_IDENTIFIER_BYTES],
            ),
        }
    } else {
        source_entitlement
    };
    let (default_old, default_new) = match purpose {
        DeliveryPurpose::Mint => (0_u64, 0_u64),
        DeliveryPurpose::Grant => (1_u64, 0_u64),
        DeliveryPurpose::Resale | DeliveryPurpose::Replacement => (0_u64, 1_u64),
    };
    let default_shared_t3 = if verifier_form.is_conjunctive_hybrid() {
        Some([DEFAULT_SHARED_T3_BYTE; BYTES64_IDENTIFIER_BYTES])
    } else {
        None
    };
    let default_prev_env = if purpose.chains_previous_envelope_in_schnorr() {
        Some([DEFAULT_PREV_ENVELOPE_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES])
    } else {
        None
    };
    let asset_root_scheme = overrides
        .asset_root_scheme
        .unwrap_or(SchnorrAssetRootScheme::CtMerkle512_4kV1);
    let mut default_root = [DEFAULT_ASSET_ROOT_BYTE; MERKLE_ROOT_BYTE_LENGTH];
    if asset_root_scheme == SchnorrAssetRootScheme::Blake3Bao1k {
        default_root[32..MERKLE_ROOT_BYTE_LENGTH].fill(0_u8);
    }

    SchnorrStatementContextConstructorParams {
        verifier_form,
        identity_scope,
        purpose,
        suite_id_bytes: overrides
            .suite_id_bytes
            .unwrap_or([DEFAULT_SUITE_ID_BYTE; BYTES64_IDENTIFIER_BYTES]),
        chain_id: overrides.chain_id.unwrap_or(DEFAULT_CHAIN_ID),
        entitlement_contract: overrides.entitlement_contract.unwrap_or(
            SchnorrPrincipalBytes::Evm20([DEFAULT_CONTRACT_BYTE; EVM_PRINCIPAL_BYTE_LENGTH]),
        ),
        asset_root_scheme,
        asset_root_bytes: overrides.asset_root_bytes.unwrap_or(default_root),
        parameter_set_digest_bytes: overrides
            .parameter_set_digest_bytes
            .unwrap_or([DEFAULT_PARAM_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        source_entitlement,
        target_entitlement: overrides.target_entitlement.unwrap_or(default_target),
        old_interval: overrides.old_interval.unwrap_or(default_old),
        new_interval: overrides.new_interval.unwrap_or(default_new),
        author_principal: overrides
            .author_principal
            .unwrap_or(SchnorrPrincipalBytes::Evm20(
                [DEFAULT_AUTHOR_BYTE; EVM_PRINCIPAL_BYTE_LENGTH],
            )),
        recipient_principal: overrides
            .recipient_principal
            .unwrap_or(SchnorrPrincipalBytes::Evm20(
                [DEFAULT_RECIPIENT_BYTE; EVM_PRINCIPAL_BYTE_LENGTH],
            )),
        pq_anchor_scheme: overrides
            .pq_anchor_scheme
            .unwrap_or(SchnorrPqAnchorScheme::MlDsa87),
        recipient_pq_key_commitment_bytes: overrides
            .recipient_pq_key_commitment_bytes
            .unwrap_or([DEFAULT_PQ_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
        expiry_unix_seconds: overrides
            .expiry_unix_seconds
            .unwrap_or(DEFAULT_EXPIRY_UNIX_SECONDS),
        shared_t3_context_digest: overrides
            .shared_t3_context_digest
            .unwrap_or(default_shared_t3),
        previous_envelope_digest: overrides
            .previous_envelope_digest
            .unwrap_or(default_prev_env),
    }
}

/// Builds a real validated [`SchnorrStatementContext`] via [`SchnorrStatementContext::try_new`].
#[must_use]
pub fn build_schnorr_statement_context(
    overrides: SchnorrStatementContextConstructorParamsOverrides,
) -> SchnorrStatementContext {
    SchnorrStatementContext::try_new(build_schnorr_statement_context_constructor_params(
        overrides,
    ))
    .expect("built SchnorrStatementContextConstructorParams satisfy context invariants")
}

/// Optional field overrides for [`build_schnorr_prover_suite_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrProverSuiteDeclarationOverrides {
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
}

/// Builds a curve-consistent [`SchnorrProverSuiteDeclaration`] (`Bn254` + `CShake256Wide` by default).
#[must_use]
pub fn build_schnorr_prover_suite_declaration(
    overrides: SchnorrProverSuiteDeclarationOverrides,
) -> SchnorrProverSuiteDeclaration {
    let curve = overrides.curve.unwrap_or(PairingCurveIdentifier::Bn254);
    let default_modulus = match curve {
        PairingCurveIdentifier::Bn254 => ScalarFieldModulusId::Bn254,
        PairingCurveIdentifier::Bls12_381 => ScalarFieldModulusId::Bls12381,
    };
    SchnorrProverSuiteDeclaration {
        curve,
        pairing_verifier_form: overrides
            .pairing_verifier_form
            .unwrap_or_else(|| curve.verifier_form()),
        target_group_encoding: overrides
            .target_group_encoding
            .unwrap_or_else(|| curve.canonical_target_group_encoding()),
        scalar_modulus_id: overrides.scalar_modulus_id.unwrap_or(default_modulus),
        scalar_hash_algorithm: overrides
            .scalar_hash_algorithm
            .unwrap_or(HashToScalarAlgorithmId::CShake256Wide),
    }
}

/// Optional field overrides for [`build_schnorr_prover_capability_constructor_params`] and [`build_schnorr_prover_capability`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrProverCapabilityConstructorParamsOverrides {
    /// Optional replacement `expected_curve` (defaults to `pairing.declaration(...).curve()`).
    pub expected_curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `expected_scalar_hash_algorithm` (defaults to `scalar_hash.algorithm_id(...)`).
    pub expected_scalar_hash_algorithm: Option<HashToScalarAlgorithmId>,
}

/// Builds [`SchnorrProverCapabilityConstructorParams`] aligned with handed `pairing` and `scalar_hash` collaborators.
#[must_use]
pub fn build_schnorr_prover_capability_constructor_params<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    pairing: P,
    scalar_hash: H,
    overrides: SchnorrProverCapabilityConstructorParamsOverrides,
) -> SchnorrProverCapabilityConstructorParams<P, H> {
    let expected_curve = overrides.expected_curve.unwrap_or_else(|| {
        pairing
            .declaration(DeclarationParams, DeclarationPayload)
            .curve()
    });
    let expected_scalar_hash_algorithm = overrides
        .expected_scalar_hash_algorithm
        .unwrap_or_else(|| scalar_hash.algorithm_id(AlgorithmIdParams, AlgorithmIdPayload));
    SchnorrProverCapabilityConstructorParams {
        expected_curve,
        expected_scalar_hash_algorithm,
        pairing,
        scalar_hash,
    }
}

/// Builds a validated [`SchnorrProverCapability`] via [`SchnorrProverCapability::try_new`].
#[must_use]
pub fn build_schnorr_prover_capability<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    pairing: P,
    scalar_hash: H,
    overrides: SchnorrProverCapabilityConstructorParamsOverrides,
) -> SchnorrProverCapability<P, H> {
    SchnorrProverCapability::try_new(build_schnorr_prover_capability_constructor_params(
        pairing,
        scalar_hash,
        overrides,
    ))
    .expect("built SchnorrProverCapabilityConstructorParams match handed collaborator declarations")
}

/// Fieldless overrides for [`build_schnorr_suite_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrSuiteDeclarationParamsOverrides;

/// Builds [`SchnorrSuiteDeclarationParams`].
#[must_use]
pub const fn build_schnorr_suite_declaration_params(
    _overrides: SchnorrSuiteDeclarationParamsOverrides,
) -> SchnorrSuiteDeclarationParams {
    SchnorrSuiteDeclarationParams
}

/// Optional field overrides for [`build_decode_verification_anchor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeVerificationAnchorParamsOverrides {
    /// Optional replacement `verifier_form`.
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `identity_scope`.
    pub identity_scope: Option<SchnorrIdentityScope>,
}

/// Builds [`DecodeVerificationAnchorParams`].
#[must_use]
pub fn build_decode_verification_anchor_params(
    overrides: DecodeVerificationAnchorParamsOverrides,
) -> DecodeVerificationAnchorParams {
    let verifier_form = overrides
        .verifier_form
        .unwrap_or(VerifierForm::SchnorrBn254G2FirstMessage);
    let default_scope = if verifier_form.is_conjunctive_hybrid() {
        SchnorrIdentityScope::Entitlement
    } else {
        SchnorrIdentityScope::Asset
    };
    DecodeVerificationAnchorParams {
        verifier_form,
        identity_scope: overrides.identity_scope.unwrap_or(default_scope),
    }
}

/// Optional field overrides for [`build_anchor_from_bb1_material_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AnchorFromBb1MaterialParamsOverrides {
    /// Optional replacement `verifier_form`.
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `identity_scope`.
    pub identity_scope: Option<SchnorrIdentityScope>,
}

/// Builds [`AnchorFromBb1MaterialParams`].
#[must_use]
pub fn build_anchor_from_bb1_material_params(
    overrides: AnchorFromBb1MaterialParamsOverrides,
) -> AnchorFromBb1MaterialParams {
    let verifier_form = overrides
        .verifier_form
        .unwrap_or(VerifierForm::SchnorrBn254G2FirstMessage);
    let default_scope = if verifier_form.is_conjunctive_hybrid() {
        SchnorrIdentityScope::Entitlement
    } else {
        SchnorrIdentityScope::Asset
    };
    AnchorFromBb1MaterialParams {
        verifier_form,
        identity_scope: overrides.identity_scope.unwrap_or(default_scope),
    }
}

/// Optional field overrides for [`build_resolve_verification_anchor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ResolveVerificationAnchorParamsOverrides {
    /// Optional replacement `verifier_form`.
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `identity_scope`.
    pub identity_scope: Option<SchnorrIdentityScope>,
}

/// Builds [`ResolveVerificationAnchorParams`].
#[must_use]
pub fn build_resolve_verification_anchor_params(
    overrides: ResolveVerificationAnchorParamsOverrides,
) -> ResolveVerificationAnchorParams {
    let verifier_form = overrides
        .verifier_form
        .unwrap_or(VerifierForm::SchnorrBn254G2FirstMessage);
    let default_scope = if verifier_form.is_conjunctive_hybrid() {
        SchnorrIdentityScope::Entitlement
    } else {
        SchnorrIdentityScope::Asset
    };
    ResolveVerificationAnchorParams {
        verifier_form,
        identity_scope: overrides.identity_scope.unwrap_or(default_scope),
    }
}

/// Optional field overrides for [`build_decode_mint_statement_product_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeMintStatementProductParamsOverrides {
    /// Optional replacement `expected_context`.
    pub expected_context: Option<SchnorrStatementContext>,
}

/// Builds [`DecodeMintStatementProductParams`].
#[must_use]
pub const fn build_decode_mint_statement_product_params(
    overrides: DecodeMintStatementProductParamsOverrides,
) -> DecodeMintStatementProductParams {
    DecodeMintStatementProductParams {
        expected_context: overrides.expected_context,
    }
}

/// Optional field overrides for [`build_decode_transfer_statement_product_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeTransferStatementProductParamsOverrides {
    /// Optional replacement `expected_context`.
    pub expected_context: Option<SchnorrStatementContext>,
}

/// Builds [`DecodeTransferStatementProductParams`].
#[must_use]
pub const fn build_decode_transfer_statement_product_params(
    overrides: DecodeTransferStatementProductParamsOverrides,
) -> DecodeTransferStatementProductParams {
    DecodeTransferStatementProductParams {
        expected_context: overrides.expected_context,
    }
}

/// Fieldless overrides for [`build_build_mint_challenge_transcript_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BuildMintChallengeTranscriptParamsOverrides;

/// Builds [`BuildMintChallengeTranscriptParams`].
#[must_use]
pub const fn build_build_mint_challenge_transcript_params(
    _overrides: BuildMintChallengeTranscriptParamsOverrides,
) -> BuildMintChallengeTranscriptParams {
    BuildMintChallengeTranscriptParams
}

/// Fieldless overrides for [`build_build_transfer_challenge_transcript_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BuildTransferChallengeTranscriptParamsOverrides;

/// Builds [`BuildTransferChallengeTranscriptParams`].
#[must_use]
pub const fn build_build_transfer_challenge_transcript_params(
    _overrides: BuildTransferChallengeTranscriptParamsOverrides,
) -> BuildTransferChallengeTranscriptParams {
    BuildTransferChallengeTranscriptParams
}

/// Optional field overrides for [`build_decode_mint_witness_products_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeMintWitnessProductsParamsOverrides {
    /// Optional replacement `verifier_form`.
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `identity_scope`.
    pub identity_scope: Option<SchnorrIdentityScope>,
}

/// Builds [`DecodeMintWitnessProductsParams`].
#[must_use]
pub fn build_decode_mint_witness_products_params(
    overrides: DecodeMintWitnessProductsParamsOverrides,
) -> DecodeMintWitnessProductsParams {
    let verifier_form = overrides
        .verifier_form
        .unwrap_or(VerifierForm::SchnorrBn254G2FirstMessage);
    let default_scope = if verifier_form.is_conjunctive_hybrid() {
        SchnorrIdentityScope::Entitlement
    } else {
        SchnorrIdentityScope::Asset
    };
    DecodeMintWitnessProductsParams {
        verifier_form,
        identity_scope: overrides.identity_scope.unwrap_or(default_scope),
    }
}

/// Optional field overrides for [`build_decode_transfer_witness_products_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeTransferWitnessProductsParamsOverrides {
    /// Optional replacement `verifier_form`.
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement `identity_scope`.
    pub identity_scope: Option<SchnorrIdentityScope>,
    /// Optional replacement `purpose`.
    pub purpose: Option<DeliveryPurpose>,
}

/// Builds [`DecodeTransferWitnessProductsParams`] (`Resale` by default).
#[must_use]
pub fn build_decode_transfer_witness_products_params(
    overrides: DecodeTransferWitnessProductsParamsOverrides,
) -> DecodeTransferWitnessProductsParams {
    let verifier_form = overrides
        .verifier_form
        .unwrap_or(VerifierForm::SchnorrBn254G2FirstMessage);
    let default_scope = if verifier_form.is_conjunctive_hybrid() {
        SchnorrIdentityScope::Entitlement
    } else {
        SchnorrIdentityScope::Asset
    };
    DecodeTransferWitnessProductsParams {
        verifier_form,
        identity_scope: overrides.identity_scope.unwrap_or(default_scope),
        purpose: overrides.purpose.unwrap_or(DeliveryPurpose::Resale),
    }
}

/// Fieldless overrides for [`build_prove_mint_material_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProveMintMaterialParamsOverrides;

/// Builds [`ProveMintMaterialParams`].
#[must_use]
pub const fn build_prove_mint_material_params(
    _overrides: ProveMintMaterialParamsOverrides,
) -> ProveMintMaterialParams {
    ProveMintMaterialParams
}

/// Fieldless overrides for [`build_prove_transfer_material_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProveTransferMaterialParamsOverrides;

/// Builds [`ProveTransferMaterialParams`].
#[must_use]
pub const fn build_prove_transfer_material_params(
    _overrides: ProveTransferMaterialParamsOverrides,
) -> ProveTransferMaterialParams {
    ProveTransferMaterialParams
}

/// Fieldless overrides for [`build_prove_mint_from_borrowed_products_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProveMintFromBorrowedProductsParamsOverrides;

/// Builds [`ProveMintFromBorrowedProductsParams`].
#[must_use]
pub const fn build_prove_mint_from_borrowed_products_params(
    _overrides: ProveMintFromBorrowedProductsParamsOverrides,
) -> ProveMintFromBorrowedProductsParams {
    ProveMintFromBorrowedProductsParams
}

/// Fieldless overrides for [`build_prove_transfer_from_borrowed_products_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProveTransferFromBorrowedProductsParamsOverrides;

/// Builds [`ProveTransferFromBorrowedProductsParams`].
#[must_use]
pub const fn build_prove_transfer_from_borrowed_products_params(
    _overrides: ProveTransferFromBorrowedProductsParamsOverrides,
) -> ProveTransferFromBorrowedProductsParams {
    ProveTransferFromBorrowedProductsParams
}

/// Fieldless overrides for [`build_prove_classical_mint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProveClassicalMintParamsOverrides;

/// Builds [`ProveClassicalMintParams`].
#[must_use]
pub const fn build_prove_classical_mint_params(
    _overrides: ProveClassicalMintParamsOverrides,
) -> ProveClassicalMintParams {
    ProveClassicalMintParams
}

/// Fieldless overrides for [`build_prove_classical_transfer_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProveClassicalTransferParamsOverrides;

/// Builds [`ProveClassicalTransferParams`].
#[must_use]
pub const fn build_prove_classical_transfer_params(
    _overrides: ProveClassicalTransferParamsOverrides,
) -> ProveClassicalTransferParams {
    ProveClassicalTransferParams
}
