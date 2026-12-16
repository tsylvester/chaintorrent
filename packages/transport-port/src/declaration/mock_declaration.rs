//! Reusable `test-support` builders for stage plan parameters, execution context, holder scope, and member declaration.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{StageIdempotencyKey, build_stage_idempotency_key};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use super::interface::{
    TransportCrashRepetitionPolicy, TransportFinalityProfile, TransportIdentifier,
    TransportObjectKind, TransportObjectTargetForm, TransportOperationKind,
    TransportPieceVerificationAuthority, TransportPostAdmissionRefusalCapability,
    TransportSlotRelation,
};
use super::interface_declaration::{
    TransportDeclaration, TransportDeclarationConstructorParams, TransportExecutionContext,
    TransportHolderScope, TransportHolderScopeConstructorParams, TransportStagePlanParams,
    TransportStagePlanParamsConstructorParams,
};
use super::mock::build_transport_object_target_form;

/// Optional field overrides for [`build_transport_stage_plan_params_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TransportStagePlanParamsConstructorParamsOverrides {
    /// Optional replacement [`TransportOperationKind`].
    pub operation_kind: Option<TransportOperationKind>,
    /// Optional replacement [`TransportObjectTargetForm`].
    pub target_form: Option<TransportObjectTargetForm>,
    /// Optional replacement [`SwarmLocatorKind`].
    pub locator_kind: Option<SwarmLocatorKind>,
    /// Optional replacement [`SwarmCodecKind`].
    pub swarm_codec_kind: Option<SwarmCodecKind>,
    /// Optional replacement `Option<CandidatePeerPolicy>`.
    pub peer_dial_policy: Option<Option<CandidatePeerPolicy>>,
}

/// Builds valid [`TransportStagePlanParamsConstructorParams`] aligning `peer_dial_policy` with `operation_kind`.
pub fn build_transport_stage_plan_params_constructor_params(
    overrides: TransportStagePlanParamsConstructorParamsOverrides,
) -> TransportStagePlanParamsConstructorParams {
    let operation_kind = overrides
        .operation_kind
        .unwrap_or(TransportOperationKind::AcquireVerifiedPieces);
    let default_policy = if operation_kind.uses_network_peers() {
        Some(CandidatePeerPolicy::GlobalUnicastAdmitted)
    } else {
        None
    };
    TransportStagePlanParamsConstructorParams {
        operation_kind,
        target_form: overrides
            .target_form
            .unwrap_or_else(|| build_transport_object_target_form(Default::default())),
        locator_kind: overrides
            .locator_kind
            .unwrap_or(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: overrides
            .swarm_codec_kind
            .unwrap_or(SwarmCodecKind::FieldFrame),
        peer_dial_policy: overrides.peer_dial_policy.unwrap_or(default_policy),
    }
}

/// Optional field overrides for [`build_transport_stage_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TransportStagePlanParamsOverrides {
    /// Optional replacement [`TransportOperationKind`].
    pub operation_kind: Option<TransportOperationKind>,
    /// Optional replacement [`TransportObjectTargetForm`].
    pub target_form: Option<TransportObjectTargetForm>,
    /// Optional replacement [`SwarmLocatorKind`].
    pub locator_kind: Option<SwarmLocatorKind>,
    /// Optional replacement [`SwarmCodecKind`].
    pub swarm_codec_kind: Option<SwarmCodecKind>,
    /// Optional replacement `Option<CandidatePeerPolicy>`.
    pub peer_dial_policy: Option<Option<CandidatePeerPolicy>>,
}

/// Builds a valid real [`TransportStagePlanParams`] via [`TransportStagePlanParams::try_new`].
pub fn build_transport_stage_plan_params(
    overrides: TransportStagePlanParamsOverrides,
) -> TransportStagePlanParams {
    TransportStagePlanParams::try_new(build_transport_stage_plan_params_constructor_params(
        TransportStagePlanParamsConstructorParamsOverrides {
            operation_kind: overrides.operation_kind,
            target_form: overrides.target_form,
            locator_kind: overrides.locator_kind,
            swarm_codec_kind: overrides.swarm_codec_kind,
            peer_dial_policy: overrides.peer_dial_policy,
        },
    ))
    .expect("built TransportStagePlanParamsConstructorParams satisfy stage plan invariants")
}

/// Optional field overrides for [`build_transport_execution_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TransportExecutionContextOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
}

/// Builds a valid [`TransportExecutionContext`] delegating default key creation to [`build_stage_idempotency_key`].
pub fn build_transport_execution_context(
    overrides: TransportExecutionContextOverrides,
) -> TransportExecutionContext {
    TransportExecutionContext {
        idempotency_key: overrides
            .idempotency_key
            .unwrap_or_else(|| build_stage_idempotency_key(Default::default())),
    }
}

/// Optional field overrides for [`build_transport_holder_scope_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportHolderScopeConstructorParamsOverrides {
    /// Optional replacement `BTreeSet<TransportOperationKind>`.
    pub allowed_operations: Option<BTreeSet<TransportOperationKind>>,
    /// Optional replacement `BTreeSet<TransportObjectKind>`.
    pub allowed_object_kinds: Option<BTreeSet<TransportObjectKind>>,
    /// Optional replacement `BTreeSet<SwarmLocatorKind>`.
    pub allowed_locator_kinds: Option<BTreeSet<SwarmLocatorKind>>,
    /// Optional replacement `BTreeSet<CandidatePeerPolicy>`.
    pub allowed_peer_dial_policies: Option<BTreeSet<CandidatePeerPolicy>>,
}

/// Builds valid [`TransportHolderScopeConstructorParams`] keeping `allowed_peer_dial_policies` consistent with `allowed_operations`.
pub fn build_transport_holder_scope_constructor_params(
    overrides: TransportHolderScopeConstructorParamsOverrides,
) -> TransportHolderScopeConstructorParams {
    let allowed_operations = overrides
        .allowed_operations
        .unwrap_or_else(|| TransportOperationKind::ALL.into_iter().collect());
    let has_network = allowed_operations.iter().any(|op| op.uses_network_peers());
    let default_policies = if has_network {
        [
            CandidatePeerPolicy::LocalNetworkAdmitted,
            CandidatePeerPolicy::GlobalUnicastAdmitted,
        ]
        .into_iter()
        .collect()
    } else {
        BTreeSet::new()
    };
    TransportHolderScopeConstructorParams {
        allowed_operations,
        allowed_object_kinds: overrides
            .allowed_object_kinds
            .unwrap_or_else(|| TransportObjectKind::ALL.into_iter().collect()),
        allowed_locator_kinds: overrides
            .allowed_locator_kinds
            .unwrap_or_else(|| SwarmLocatorKind::ALL.into_iter().collect()),
        allowed_peer_dial_policies: overrides
            .allowed_peer_dial_policies
            .unwrap_or(default_policies),
    }
}

/// Optional field overrides for [`build_transport_holder_scope`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportHolderScopeOverrides {
    /// Optional replacement `BTreeSet<TransportOperationKind>`.
    pub allowed_operations: Option<BTreeSet<TransportOperationKind>>,
    /// Optional replacement `BTreeSet<TransportObjectKind>`.
    pub allowed_object_kinds: Option<BTreeSet<TransportObjectKind>>,
    /// Optional replacement `BTreeSet<SwarmLocatorKind>`.
    pub allowed_locator_kinds: Option<BTreeSet<SwarmLocatorKind>>,
    /// Optional replacement `BTreeSet<CandidatePeerPolicy>`.
    pub allowed_peer_dial_policies: Option<BTreeSet<CandidatePeerPolicy>>,
}

/// Builds a valid real [`TransportHolderScope`] via [`TransportHolderScope::try_new`].
pub fn build_transport_holder_scope(
    overrides: TransportHolderScopeOverrides,
) -> TransportHolderScope {
    TransportHolderScope::try_new(build_transport_holder_scope_constructor_params(
        TransportHolderScopeConstructorParamsOverrides {
            allowed_operations: overrides.allowed_operations,
            allowed_object_kinds: overrides.allowed_object_kinds,
            allowed_locator_kinds: overrides.allowed_locator_kinds,
            allowed_peer_dial_policies: overrides.allowed_peer_dial_policies,
        },
    ))
    .expect("built TransportHolderScopeConstructorParams satisfy holder scope invariants")
}

/// Optional field overrides for [`build_transport_declaration_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportDeclarationConstructorParamsOverrides {
    /// Optional replacement [`TransportIdentifier`].
    pub identifier: Option<TransportIdentifier>,
    /// Optional replacement `BTreeSet<TransportOperationKind>`.
    pub supported_operations: Option<BTreeSet<TransportOperationKind>>,
    /// Optional replacement `BTreeSet<TransportObjectKind>`.
    pub accepted_object_kinds: Option<BTreeSet<TransportObjectKind>>,
    /// Optional replacement `BTreeSet<CommitmentSchemeId>`.
    pub accepted_commitment_schemes: Option<BTreeSet<CommitmentSchemeId>>,
    /// Optional replacement `BTreeSet<SwarmLocatorKind>`.
    pub accepted_locator_kinds: Option<BTreeSet<SwarmLocatorKind>>,
    /// Optional replacement `BTreeSet<MerkleCodecKind>`.
    pub accepted_merkle_codecs: Option<BTreeSet<MerkleCodecKind>>,
    /// Optional replacement `BTreeSet<SwarmCodecKind>`.
    pub accepted_swarm_codecs: Option<BTreeSet<SwarmCodecKind>>,
    /// Optional replacement `BTreeSet<PieceGeometryForm>`.
    pub accepted_geometry_forms: Option<BTreeSet<PieceGeometryForm>>,
    /// Optional replacement `BTreeSet<CandidatePeerPolicy>`.
    pub accepted_peer_dial_policies: Option<BTreeSet<CandidatePeerPolicy>>,
    /// Optional replacement `BTreeSet<TransportSlotRelation>`.
    pub required_slot_relations: Option<BTreeSet<TransportSlotRelation>>,
    /// Optional replacement [`TransportPieceVerificationAuthority`].
    pub verification_authority: Option<TransportPieceVerificationAuthority>,
    /// Optional replacement [`TransportFinalityProfile`].
    pub finality_profile: Option<TransportFinalityProfile>,
    /// Optional replacement [`TransportCrashRepetitionPolicy`].
    pub crash_repetition_policy: Option<TransportCrashRepetitionPolicy>,
    /// Optional replacement [`TransportPostAdmissionRefusalCapability`].
    pub post_admission_refusal_capability: Option<TransportPostAdmissionRefusalCapability>,
}

/// Builds valid [`TransportDeclarationConstructorParams`] covering all cohesive operations and mandatory slot relations.
pub fn build_transport_declaration_constructor_params(
    overrides: TransportDeclarationConstructorParamsOverrides,
) -> TransportDeclarationConstructorParams {
    TransportDeclarationConstructorParams {
        identifier: overrides.identifier.unwrap_or(TransportIdentifier::Rqbit),
        supported_operations: overrides
            .supported_operations
            .unwrap_or_else(|| TransportOperationKind::ALL.into_iter().collect()),
        accepted_object_kinds: overrides
            .accepted_object_kinds
            .unwrap_or_else(|| TransportObjectKind::ALL.into_iter().collect()),
        accepted_commitment_schemes: overrides
            .accepted_commitment_schemes
            .unwrap_or_else(|| CommitmentSchemeId::ALL.into_iter().collect()),
        accepted_locator_kinds: overrides
            .accepted_locator_kinds
            .unwrap_or_else(|| SwarmLocatorKind::ALL.into_iter().collect()),
        accepted_merkle_codecs: overrides
            .accepted_merkle_codecs
            .unwrap_or_else(|| MerkleCodecKind::ALL.into_iter().collect()),
        accepted_swarm_codecs: overrides
            .accepted_swarm_codecs
            .unwrap_or_else(|| SwarmCodecKind::ALL.into_iter().collect()),
        accepted_geometry_forms: overrides
            .accepted_geometry_forms
            .unwrap_or_else(|| PieceGeometryForm::ALL.into_iter().collect()),
        accepted_peer_dial_policies: overrides.accepted_peer_dial_policies.unwrap_or_else(|| {
            [
                CandidatePeerPolicy::LocalNetworkAdmitted,
                CandidatePeerPolicy::GlobalUnicastAdmitted,
            ]
            .into_iter()
            .collect()
        }),
        required_slot_relations: overrides
            .required_slot_relations
            .unwrap_or_else(|| TransportSlotRelation::ALL.into_iter().collect()),
        verification_authority: overrides
            .verification_authority
            .unwrap_or(TransportPieceVerificationAuthority::StreamingMerkleRootOnly),
        finality_profile: overrides
            .finality_profile
            .unwrap_or(TransportFinalityProfile::NonIrreversible),
        crash_repetition_policy: overrides
            .crash_repetition_policy
            .unwrap_or(TransportCrashRepetitionPolicy::IdempotentRetryableByPieceWindow),
        post_admission_refusal_capability: overrides
            .post_admission_refusal_capability
            .unwrap_or(TransportPostAdmissionRefusalCapability::CanRaiseValueOrPreEffectFailure),
    }
}

/// Optional field overrides for [`build_transport_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransportDeclarationOverrides {
    /// Optional replacement [`TransportIdentifier`].
    pub identifier: Option<TransportIdentifier>,
    /// Optional replacement `BTreeSet<TransportOperationKind>`.
    pub supported_operations: Option<BTreeSet<TransportOperationKind>>,
    /// Optional replacement `BTreeSet<TransportObjectKind>`.
    pub accepted_object_kinds: Option<BTreeSet<TransportObjectKind>>,
    /// Optional replacement `BTreeSet<CommitmentSchemeId>`.
    pub accepted_commitment_schemes: Option<BTreeSet<CommitmentSchemeId>>,
    /// Optional replacement `BTreeSet<SwarmLocatorKind>`.
    pub accepted_locator_kinds: Option<BTreeSet<SwarmLocatorKind>>,
    /// Optional replacement `BTreeSet<MerkleCodecKind>`.
    pub accepted_merkle_codecs: Option<BTreeSet<MerkleCodecKind>>,
    /// Optional replacement `BTreeSet<SwarmCodecKind>`.
    pub accepted_swarm_codecs: Option<BTreeSet<SwarmCodecKind>>,
    /// Optional replacement `BTreeSet<PieceGeometryForm>`.
    pub accepted_geometry_forms: Option<BTreeSet<PieceGeometryForm>>,
    /// Optional replacement `BTreeSet<CandidatePeerPolicy>`.
    pub accepted_peer_dial_policies: Option<BTreeSet<CandidatePeerPolicy>>,
    /// Optional replacement `BTreeSet<TransportSlotRelation>`.
    pub required_slot_relations: Option<BTreeSet<TransportSlotRelation>>,
    /// Optional replacement [`TransportPieceVerificationAuthority`].
    pub verification_authority: Option<TransportPieceVerificationAuthority>,
    /// Optional replacement [`TransportFinalityProfile`].
    pub finality_profile: Option<TransportFinalityProfile>,
    /// Optional replacement [`TransportCrashRepetitionPolicy`].
    pub crash_repetition_policy: Option<TransportCrashRepetitionPolicy>,
    /// Optional replacement [`TransportPostAdmissionRefusalCapability`].
    pub post_admission_refusal_capability: Option<TransportPostAdmissionRefusalCapability>,
}

/// Builds a valid real [`TransportDeclaration`] via [`TransportDeclaration::try_new`].
pub fn build_transport_declaration(
    overrides: TransportDeclarationOverrides,
) -> TransportDeclaration {
    TransportDeclaration::try_new(build_transport_declaration_constructor_params(
        TransportDeclarationConstructorParamsOverrides {
            identifier: overrides.identifier,
            supported_operations: overrides.supported_operations,
            accepted_object_kinds: overrides.accepted_object_kinds,
            accepted_commitment_schemes: overrides.accepted_commitment_schemes,
            accepted_locator_kinds: overrides.accepted_locator_kinds,
            accepted_merkle_codecs: overrides.accepted_merkle_codecs,
            accepted_swarm_codecs: overrides.accepted_swarm_codecs,
            accepted_geometry_forms: overrides.accepted_geometry_forms,
            accepted_peer_dial_policies: overrides.accepted_peer_dial_policies,
            required_slot_relations: overrides.required_slot_relations,
            verification_authority: overrides.verification_authority,
            finality_profile: overrides.finality_profile,
            crash_repetition_policy: overrides.crash_repetition_policy,
            post_admission_refusal_capability: overrides.post_admission_refusal_capability,
        },
    ))
    .expect("built TransportDeclarationConstructorParams satisfy member declaration invariants")
}
