//! Reusable `test-support` builders and function mock for [`super`], defaulting to a mutually consistent `AcquireVerifiedPieces` `DeploymentCiphertext` `CtMerkle512_4kV1` `BitTorrentV1` `LocalNetworkAdmitted` `StageExecution` composition with aligned `Some(TransportDagSlotProvenance)`.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::{
    MerkleOutboardForm, MerkleRootForm, MerkleVerifiedSliceForm,
};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
};

use crate::declaration::{
    TransportCrashRepetitionPolicy, TransportDeclaration, TransportFinalityProfile,
    TransportHolderScope, TransportIdentifier, TransportObjectTargetForm, TransportOperationKind,
    TransportOutputFieldInheritance, TransportPieceVerificationAuthority,
    TransportPostAdmissionRefusalCapability, TransportStagePlanParams,
    TransportStagePlanParamsOverrides, TransportTransferEnvelopeForm, TransportVerifiedOutputForm,
    build_transport_declaration, build_transport_holder_scope, build_transport_object_target_form,
    build_transport_stage_plan_params,
};

use super::interface::{
    AcceptTransportCompositionDeps, AcceptTransportCompositionParams,
    AcceptTransportCompositionPayload, AcceptTransportCompositionReturn, MIN_PROVENANCE_LINEAGE_ID,
    TransportAcceptedComposition, TransportDagSlotProvenance, TransportLocatorSetProvenance,
    TransportObjectTargetSlotForms, TransportPieceCoverageMode, TransportProvenanceToken,
    TransportProvenanceTokenConstructorParams, TransportTargetProvenance,
    TransportVerifiedPiecesProvenance, TransportVerifiedPiecesSlotForms,
};

const DEFAULT_DEPLOYMENT_ID_LINEAGE: u64 = 1_u64;
const DEFAULT_ROOT_LINEAGE: u64 = 2_u64;
const DEFAULT_EXTENT_LINEAGE: u64 = 3_u64;
const DEFAULT_GEOMETRY_LINEAGE: u64 = 4_u64;

fn default_acceptance_stage_plan_params() -> TransportStagePlanParams {
    build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::AcquireVerifiedPieces),
        target_form: Some(build_transport_object_target_form(Default::default())),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        peer_dial_policy: Some(Some(CandidatePeerPolicy::LocalNetworkAdmitted)),
    })
}

fn build_default_token(lineage_id: u64) -> TransportProvenanceToken {
    build_transport_provenance_token(TransportProvenanceTokenOverrides {
        lineage_id: Some(lineage_id),
    })
}

/// Optional field overrides for [`build_accept_transport_composition_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptTransportCompositionDepsOverrides;

/// Builds a valid fieldless [`AcceptTransportCompositionDeps`] instance.
pub fn build_accept_transport_composition_deps(
    _overrides: AcceptTransportCompositionDepsOverrides,
) -> AcceptTransportCompositionDeps {
    AcceptTransportCompositionDeps
}

/// Optional field overrides for [`build_transport_provenance_token_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportProvenanceTokenConstructorParamsOverrides {
    /// Optional replacement `lineage_id` (`>= MIN_PROVENANCE_LINEAGE_ID`).
    pub lineage_id: Option<u64>,
}

/// Builds valid [`TransportProvenanceTokenConstructorParams`] defaulting `lineage_id` to [`MIN_PROVENANCE_LINEAGE_ID`].
pub fn build_transport_provenance_token_constructor_params(
    overrides: TransportProvenanceTokenConstructorParamsOverrides,
) -> TransportProvenanceTokenConstructorParams {
    TransportProvenanceTokenConstructorParams {
        lineage_id: overrides.lineage_id.unwrap_or(MIN_PROVENANCE_LINEAGE_ID),
    }
}

/// Optional field overrides for [`build_transport_provenance_token`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportProvenanceTokenOverrides {
    /// Optional replacement `lineage_id` (`>= MIN_PROVENANCE_LINEAGE_ID`).
    pub lineage_id: Option<u64>,
}

/// Builds a valid [`TransportProvenanceToken`] via [`TransportProvenanceToken::try_new`].
pub fn build_transport_provenance_token(
    overrides: TransportProvenanceTokenOverrides,
) -> TransportProvenanceToken {
    TransportProvenanceToken::try_new(build_transport_provenance_token_constructor_params(
        TransportProvenanceTokenConstructorParamsOverrides {
            lineage_id: overrides.lineage_id,
        },
    ))
    .expect("built TransportProvenanceTokenConstructorParams satisfy nonzero lineage floor")
}

/// Optional field overrides for [`build_transport_object_target_slot_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportObjectTargetSlotFormsOverrides {
    /// Optional replacement [`TransportObjectTargetForm`].
    pub target_form: Option<TransportObjectTargetForm>,
    /// Optional replacement `Option<DeploymentIdFormDescriptor>`.
    pub deployment_id_form: Option<Option<DeploymentIdFormDescriptor>>,
    /// Optional replacement `Option<ParameterSetDigestFormDescriptor>`.
    pub parameter_set_digest_form: Option<Option<ParameterSetDigestFormDescriptor>>,
    /// Optional replacement [`MerkleRootForm`].
    pub object_root_form: Option<MerkleRootForm>,
    /// Optional replacement [`PieceGeometryForm`].
    pub piece_geometry_form: Option<PieceGeometryForm>,
}

/// Builds a valid [`TransportObjectTargetSlotForms`] aligning constituent descriptors to `target_form`.
pub fn build_transport_object_target_slot_forms(
    overrides: TransportObjectTargetSlotFormsOverrides,
) -> TransportObjectTargetSlotForms {
    let target_form = overrides
        .target_form
        .unwrap_or_else(|| build_transport_object_target_form(Default::default()));
    TransportObjectTargetSlotForms {
        target_form,
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or_else(|| target_form.deployment_id_form()),
        parameter_set_digest_form: overrides
            .parameter_set_digest_form
            .unwrap_or_else(|| target_form.parameter_set_digest_form()),
        object_root_form: overrides
            .object_root_form
            .unwrap_or_else(|| target_form.merkle_root_form()),
        piece_geometry_form: overrides
            .piece_geometry_form
            .unwrap_or(target_form.geometry_form),
    }
}

/// Optional field overrides for [`build_transport_verified_pieces_slot_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportVerifiedPiecesSlotFormsOverrides {
    /// Optional replacement `BTreeSet<MerkleVerifiedSliceForm>`.
    pub verified_slice_forms: Option<BTreeSet<MerkleVerifiedSliceForm>>,
    /// Optional replacement [`TransportPieceCoverageMode`].
    pub coverage_mode: Option<TransportPieceCoverageMode>,
}

/// Builds a valid [`TransportVerifiedPiecesSlotForms`] defaulting to `CompleteObjectExtent` over the default target's slice form.
pub fn build_transport_verified_pieces_slot_forms(
    overrides: TransportVerifiedPiecesSlotFormsOverrides,
) -> TransportVerifiedPiecesSlotForms {
    let default_target_form = build_transport_object_target_form(Default::default());
    TransportVerifiedPiecesSlotForms {
        verified_slice_forms: overrides
            .verified_slice_forms
            .unwrap_or_else(|| BTreeSet::from([default_target_form.merkle_verified_slice_form()])),
        coverage_mode: overrides
            .coverage_mode
            .unwrap_or(TransportPieceCoverageMode::CompleteObjectExtent),
    }
}

/// Optional field overrides for [`build_transport_target_provenance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportTargetProvenanceOverrides {
    /// Optional replacement `Option<TransportProvenanceToken>`.
    pub deployment_id_lineage: Option<Option<TransportProvenanceToken>>,
    /// Optional replacement `Option<TransportProvenanceToken>`.
    pub parameter_set_digest_lineage: Option<Option<TransportProvenanceToken>>,
    /// Optional replacement `root_lineage`.
    pub root_lineage: Option<TransportProvenanceToken>,
    /// Optional replacement `extent_lineage`.
    pub extent_lineage: Option<TransportProvenanceToken>,
    /// Optional replacement `geometry_lineage`.
    pub geometry_lineage: Option<TransportProvenanceToken>,
}

/// Builds a valid [`TransportTargetProvenance`] defaulting to `DeploymentCiphertext` lineage presence with distinct nonzero tokens.
pub fn build_transport_target_provenance(
    overrides: TransportTargetProvenanceOverrides,
) -> TransportTargetProvenance {
    TransportTargetProvenance {
        deployment_id_lineage: overrides
            .deployment_id_lineage
            .unwrap_or_else(|| Some(build_default_token(DEFAULT_DEPLOYMENT_ID_LINEAGE))),
        parameter_set_digest_lineage: overrides.parameter_set_digest_lineage.unwrap_or(None),
        root_lineage: overrides
            .root_lineage
            .unwrap_or_else(|| build_default_token(DEFAULT_ROOT_LINEAGE)),
        extent_lineage: overrides
            .extent_lineage
            .unwrap_or_else(|| build_default_token(DEFAULT_EXTENT_LINEAGE)),
        geometry_lineage: overrides
            .geometry_lineage
            .unwrap_or_else(|| build_default_token(DEFAULT_GEOMETRY_LINEAGE)),
    }
}

/// Optional field overrides for [`build_transport_verified_pieces_provenance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportVerifiedPiecesProvenanceOverrides {
    /// Optional replacement `root_lineage`.
    pub root_lineage: Option<TransportProvenanceToken>,
    /// Optional replacement `extent_lineage`.
    pub extent_lineage: Option<TransportProvenanceToken>,
    /// Optional replacement `geometry_lineage`.
    pub geometry_lineage: Option<TransportProvenanceToken>,
}

/// Builds a valid [`TransportVerifiedPiecesProvenance`] aligned with [`build_transport_target_provenance`].
pub fn build_transport_verified_pieces_provenance(
    overrides: TransportVerifiedPiecesProvenanceOverrides,
) -> TransportVerifiedPiecesProvenance {
    TransportVerifiedPiecesProvenance {
        root_lineage: overrides
            .root_lineage
            .unwrap_or_else(|| build_default_token(DEFAULT_ROOT_LINEAGE)),
        extent_lineage: overrides
            .extent_lineage
            .unwrap_or_else(|| build_default_token(DEFAULT_EXTENT_LINEAGE)),
        geometry_lineage: overrides
            .geometry_lineage
            .unwrap_or_else(|| build_default_token(DEFAULT_GEOMETRY_LINEAGE)),
    }
}

/// Optional field overrides for [`build_transport_locator_set_provenance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportLocatorSetProvenanceOverrides {
    /// Optional replacement `Option<TransportProvenanceToken>`.
    pub deployment_id_lineage: Option<Option<TransportProvenanceToken>>,
    /// Optional replacement `Option<TransportProvenanceToken>`.
    pub parameter_set_digest_lineage: Option<Option<TransportProvenanceToken>>,
    /// Optional replacement `root_lineage`.
    pub root_lineage: Option<TransportProvenanceToken>,
}

/// Builds a valid [`TransportLocatorSetProvenance`] aligned with [`build_transport_target_provenance`].
pub fn build_transport_locator_set_provenance(
    overrides: TransportLocatorSetProvenanceOverrides,
) -> TransportLocatorSetProvenance {
    TransportLocatorSetProvenance {
        deployment_id_lineage: overrides
            .deployment_id_lineage
            .unwrap_or_else(|| Some(build_default_token(DEFAULT_DEPLOYMENT_ID_LINEAGE))),
        parameter_set_digest_lineage: overrides.parameter_set_digest_lineage.unwrap_or(None),
        root_lineage: overrides
            .root_lineage
            .unwrap_or_else(|| build_default_token(DEFAULT_ROOT_LINEAGE)),
    }
}

/// Optional field overrides for [`build_transport_dag_slot_provenance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportDagSlotProvenanceOverrides {
    /// Optional replacement [`TransportTargetProvenance`].
    pub target: Option<TransportTargetProvenance>,
    /// Optional replacement `Option<TransportProvenanceToken>`.
    pub outboard_root_lineage: Option<Option<TransportProvenanceToken>>,
    /// Optional replacement `Option<TransportVerifiedPiecesProvenance>`.
    pub verified_pieces: Option<Option<TransportVerifiedPiecesProvenance>>,
    /// Optional replacement `Option<TransportLocatorSetProvenance>`.
    pub swarm_locators: Option<Option<TransportLocatorSetProvenance>>,
    /// Optional replacement `Option<TransportProvenanceToken>`.
    pub candidate_peers_root_lineage: Option<Option<TransportProvenanceToken>>,
}

/// Builds a valid [`TransportDagSlotProvenance`] aligned with the default `AcquireVerifiedPieces` composition.
pub fn build_transport_dag_slot_provenance(
    overrides: TransportDagSlotProvenanceOverrides,
) -> TransportDagSlotProvenance {
    let target = overrides
        .target
        .unwrap_or_else(|| build_transport_target_provenance(Default::default()));
    TransportDagSlotProvenance {
        target,
        outboard_root_lineage: overrides.outboard_root_lineage.unwrap_or(None),
        verified_pieces: overrides.verified_pieces.unwrap_or(None),
        swarm_locators: overrides.swarm_locators.unwrap_or_else(|| {
            Some(build_transport_locator_set_provenance(
                TransportLocatorSetProvenanceOverrides {
                    deployment_id_lineage: Some(target.deployment_id_lineage),
                    parameter_set_digest_lineage: Some(target.parameter_set_digest_lineage),
                    root_lineage: Some(target.root_lineage),
                },
            ))
        }),
        candidate_peers_root_lineage: overrides
            .candidate_peers_root_lineage
            .unwrap_or(Some(target.root_lineage)),
    }
}

/// Optional field overrides for [`build_accept_transport_composition_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptTransportCompositionParamsOverrides {
    /// Optional replacement [`TransportDeclaration`].
    pub declaration: Option<TransportDeclaration>,
    /// Optional replacement `Option<TransportHolderScope>`.
    pub holder_scope: Option<Option<TransportHolderScope>>,
    /// Optional replacement [`TransportStagePlanParams`].
    pub stage_plan_params: Option<TransportStagePlanParams>,
    /// Optional replacement [`IdempotencyScopeKind`].
    pub execution_scope: Option<IdempotencyScopeKind>,
}

/// Builds valid [`AcceptTransportCompositionParams`] defaulting to `AcquireVerifiedPieces` + `LocalNetworkAdmitted` + `StageExecution`.
pub fn build_accept_transport_composition_params(
    overrides: AcceptTransportCompositionParamsOverrides,
) -> AcceptTransportCompositionParams {
    AcceptTransportCompositionParams {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_transport_declaration(Default::default())),
        holder_scope: overrides
            .holder_scope
            .unwrap_or_else(|| Some(build_transport_holder_scope(Default::default()))),
        stage_plan_params: overrides
            .stage_plan_params
            .unwrap_or_else(default_acceptance_stage_plan_params),
        execution_scope: overrides
            .execution_scope
            .unwrap_or(IdempotencyScopeKind::StageExecution),
    }
}

/// Optional field overrides for [`build_accept_transport_composition_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptTransportCompositionPayloadOverrides {
    /// Optional replacement [`TransportTransferEnvelopeForm`].
    pub envelope_form: Option<TransportTransferEnvelopeForm>,
    /// Optional replacement [`TransportObjectTargetSlotForms`].
    pub object_target: Option<TransportObjectTargetSlotForms>,
    /// Optional replacement `Option<MerkleOutboardForm>`.
    pub outboard_form: Option<Option<MerkleOutboardForm>>,
    /// Optional replacement `Option<TransportVerifiedPiecesSlotForms>`.
    pub verified_pieces: Option<Option<TransportVerifiedPiecesSlotForms>>,
    /// Optional replacement `Option<BTreeSet<SwarmLocatorForm>>`.
    pub swarm_locator_forms: Option<Option<BTreeSet<SwarmLocatorForm>>>,
    /// Optional replacement `Option<BTreeSet<CandidatePeerForm>>`.
    pub candidate_peer_forms: Option<Option<BTreeSet<CandidatePeerForm>>>,
    /// Optional replacement `Option<TransportDagSlotProvenance>`.
    pub dag_provenance: Option<Option<TransportDagSlotProvenance>>,
}

/// Builds a valid [`AcceptTransportCompositionPayload`] aligned with [`build_accept_transport_composition_params`].
pub fn build_accept_transport_composition_payload(
    overrides: AcceptTransportCompositionPayloadOverrides,
) -> AcceptTransportCompositionPayload {
    let default_plan = default_acceptance_stage_plan_params();
    let expected_envelope = default_plan.expected_input_form();
    let expected_peer_form = expected_envelope
        .candidate_peer_form()
        .expect("default AcquireVerifiedPieces envelope form carries a candidate peer form");
    AcceptTransportCompositionPayload {
        envelope_form: overrides.envelope_form.unwrap_or(expected_envelope),
        object_target: overrides.object_target.unwrap_or_else(|| {
            build_transport_object_target_slot_forms(TransportObjectTargetSlotFormsOverrides {
                target_form: Some(default_plan.target_form()),
                ..Default::default()
            })
        }),
        outboard_form: overrides.outboard_form.unwrap_or(None),
        verified_pieces: overrides.verified_pieces.unwrap_or(None),
        swarm_locator_forms: overrides
            .swarm_locator_forms
            .unwrap_or_else(|| Some(BTreeSet::from([expected_envelope.locator_form()]))),
        candidate_peer_forms: overrides
            .candidate_peer_forms
            .unwrap_or_else(|| Some(BTreeSet::from([expected_peer_form]))),
        dag_provenance: overrides
            .dag_provenance
            .unwrap_or_else(|| Some(build_transport_dag_slot_provenance(Default::default()))),
    }
}

/// Optional field overrides for [`build_transport_accepted_composition`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportAcceptedCompositionOverrides {
    /// Optional replacement [`TransportIdentifier`].
    pub accepted_member: Option<TransportIdentifier>,
    /// Optional replacement [`TransportOperationKind`].
    pub operation_kind: Option<TransportOperationKind>,
    /// Optional replacement [`IdempotencyScopeKind`].
    pub execution_scope: Option<IdempotencyScopeKind>,
    /// Optional replacement [`TransportTransferEnvelopeForm`].
    pub accepted_envelope_form: Option<TransportTransferEnvelopeForm>,
    /// Optional replacement [`TransportVerifiedOutputForm`].
    pub computed_output_form: Option<TransportVerifiedOutputForm>,
    /// Optional replacement [`TransportOutputFieldInheritance`].
    pub output_field_inheritance: Option<TransportOutputFieldInheritance>,
    /// Optional replacement [`TransportPieceVerificationAuthority`].
    pub verification_authority: Option<TransportPieceVerificationAuthority>,
    /// Optional replacement [`TransportFinalityProfile`].
    pub finality_profile: Option<TransportFinalityProfile>,
    /// Optional replacement [`TransportCrashRepetitionPolicy`].
    pub crash_repetition_policy: Option<TransportCrashRepetitionPolicy>,
    /// Optional replacement [`TransportPostAdmissionRefusalCapability`].
    pub post_admission_refusal_capability: Option<TransportPostAdmissionRefusalCapability>,
}

/// Builds a valid [`TransportAcceptedComposition`] matching the default `AcquireVerifiedPieces` composition.
pub fn build_transport_accepted_composition(
    overrides: TransportAcceptedCompositionOverrides,
) -> TransportAcceptedComposition {
    let default_plan = default_acceptance_stage_plan_params();
    let computed_output_form = overrides
        .computed_output_form
        .unwrap_or_else(|| default_plan.computed_output_form());
    TransportAcceptedComposition {
        accepted_member: overrides
            .accepted_member
            .unwrap_or(TransportIdentifier::Rqbit),
        operation_kind: overrides
            .operation_kind
            .unwrap_or_else(|| default_plan.operation_kind()),
        execution_scope: overrides
            .execution_scope
            .unwrap_or(IdempotencyScopeKind::StageExecution),
        accepted_envelope_form: overrides
            .accepted_envelope_form
            .unwrap_or_else(|| default_plan.expected_input_form()),
        computed_output_form,
        output_field_inheritance: overrides
            .output_field_inheritance
            .unwrap_or_else(|| computed_output_form.field_inheritance()),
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

/// Production-typed standalone function mock for [`super::accept_transport_composition`] returning built defaults.
pub fn mock_accept_transport_composition(
    _deps: &AcceptTransportCompositionDeps,
    _params: AcceptTransportCompositionParams,
    _payload: AcceptTransportCompositionPayload,
) -> AcceptTransportCompositionReturn {
    Ok(build_transport_accepted_composition(Default::default()))
}
