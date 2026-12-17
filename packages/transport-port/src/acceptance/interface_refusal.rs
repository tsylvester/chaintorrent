//! Uniquely owned, thread-safe, secret-free [`TransportCompositionRefusal`] surface for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleOutboardForm, MerkleRootForm,
    MerkleVerifiedSliceForm,
};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
    SwarmLocatorScope,
};

use crate::declaration::{
    TransportCapabilityField, TransportFinalityProfile, TransportIdentifier, TransportInputSlot,
    TransportObjectKind, TransportObjectTargetForm, TransportOperationKind, TransportSlotRelation,
    TransportTransferEnvelopeForm,
};

use super::interface::{TransportAcceptanceDomain, TransportPieceCoverageMode};

/// Uniquely owned, thread-safe, secret-free pre-fold and receipt composition refusal for [`super`] (`IC-05`, `SW-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportCompositionRefusal {
    /// Pre-fold DAG provenance lineage identifier was `0_u64` (`< MIN_PROVENANCE_LINEAGE_ID`).
    ZeroProvenanceLineageId,
    /// Boundary text matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Identifier domain that refused `unrecognized_name`.
        domain: TransportAcceptanceDomain,
        /// Unrecognized boundary text spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain`.
    UnknownWireCode {
        /// Identifier domain that refused `wire_code`.
        domain: TransportAcceptanceDomain,
        /// Unrecognized `u8` wire code (`0_u8` or out of range).
        wire_code: u8,
    },
    /// `execution_scope` is incompatible with `finality_profile` (`SagaRun`, `SagaCompensation`, or `SagaFinalizer`).
    UnsupportedExecutionScope {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Refused execution scope.
        execution_scope: IdempotencyScopeKind,
        /// Member's declared finality profile.
        finality_profile: TransportFinalityProfile,
    },
    /// Least-authority [`crate::declaration::TransportHolderScope`] disallowed `operation_kind`.
    HolderScopeDisallowsOperation {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Violated holder capability field (`AllowedOperations`).
        capability_field: TransportCapabilityField,
        /// Disallowed transport operation kind.
        operation_kind: TransportOperationKind,
    },
    /// Least-authority [`crate::declaration::TransportHolderScope`] disallowed `object_kind`.
    HolderScopeDisallowsObjectKind {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Violated holder capability field (`AllowedObjectKinds`).
        capability_field: TransportCapabilityField,
        /// Disallowed swarm object kind.
        object_kind: TransportObjectKind,
    },
    /// Least-authority [`crate::declaration::TransportHolderScope`] disallowed `locator_kind`.
    HolderScopeDisallowsLocatorKind {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Violated holder capability field (`AllowedLocatorKinds`).
        capability_field: TransportCapabilityField,
        /// Disallowed swarm locator kind.
        locator_kind: SwarmLocatorKind,
    },
    /// Least-authority [`crate::declaration::TransportHolderScope`] disallowed `peer_dial_policy`.
    HolderScopeDisallowsPeerDialPolicy {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Violated holder capability field (`AllowedPeerDialPolicies`).
        capability_field: TransportCapabilityField,
        /// Disallowed candidate peer dial policy.
        peer_dial_policy: CandidatePeerPolicy,
    },
    /// Selected member's declaration does not accept `object_kind`.
    ObjectKindNotAcceptedByMember {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Violated member declaration capability field (`AcceptedObjectKinds`).
        capability_field: TransportCapabilityField,
        /// Unaccepted swarm object kind.
        object_kind: TransportObjectKind,
    },
    /// Selected member's declaration does not accept `commitment_scheme_id`.
    CommitmentSchemeNotAcceptedByMember {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Violated member declaration capability field (`AcceptedCommitmentSchemes`).
        capability_field: TransportCapabilityField,
        /// Unaccepted Merkle commitment scheme identifier.
        commitment_scheme_id: CommitmentSchemeId,
    },
    /// Selected member's declaration does not accept `merkle_codec_kind`.
    MerkleCodecNotAcceptedByMember {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Violated member declaration capability field (`AcceptedMerkleCodecs`).
        capability_field: TransportCapabilityField,
        /// Unaccepted Merkle codec kind.
        merkle_codec_kind: MerkleCodecKind,
    },
    /// Selected member's declaration does not accept `geometry_form`.
    PieceGeometryFormNotAcceptedByMember {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Violated member declaration capability field (`AcceptedGeometryForms`).
        capability_field: TransportCapabilityField,
        /// Unaccepted piece geometry form descriptor.
        geometry_form: PieceGeometryForm,
    },
    /// Selected member's declaration does not accept `locator_kind`.
    LocatorKindNotAcceptedByMember {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Violated member declaration capability field (`AcceptedLocatorKinds`).
        capability_field: TransportCapabilityField,
        /// Unaccepted swarm locator kind.
        locator_kind: SwarmLocatorKind,
    },
    /// Selected member's declaration does not accept `swarm_codec_kind`.
    SwarmCodecNotAcceptedByMember {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Violated member declaration capability field (`AcceptedSwarmCodecs`).
        capability_field: TransportCapabilityField,
        /// Unaccepted swarm codec kind.
        swarm_codec_kind: SwarmCodecKind,
    },
    /// Selected member's declaration does not accept `peer_dial_policy`.
    PeerDialPolicyNotAcceptedByMember {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Violated member declaration capability field (`AcceptedPeerDialPolicies`).
        capability_field: TransportCapabilityField,
        /// Unaccepted candidate peer dial policy.
        peer_dial_policy: CandidatePeerPolicy,
    },
    /// Incoming [`TransportTransferEnvelopeForm`] disagreed with `stage_plan_params.expected_input_form()`.
    EnvelopeFormMismatch {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Expected transfer envelope form descriptor.
        expected_form: TransportTransferEnvelopeForm,
        /// Actual incoming transfer envelope form descriptor.
        actual_form: TransportTransferEnvelopeForm,
    },
    /// Incoming [`TransportObjectTargetForm`] disagreed with `stage_plan_params.target_form()`.
    ObjectTargetFormMismatch {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Expected object target form descriptor.
        expected_form: TransportObjectTargetForm,
        /// Actual incoming object target form descriptor.
        actual_form: TransportObjectTargetForm,
    },
    /// Constituent [`DeploymentIdFormDescriptor`] presence disagreed with `object_kind`.
    TargetDeploymentIdFormMismatch {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Target swarm object kind.
        object_kind: TransportObjectKind,
        /// Expected optional [`DeploymentIdFormDescriptor`].
        expected_form: Option<DeploymentIdFormDescriptor>,
        /// Actual optional [`DeploymentIdFormDescriptor`].
        actual_form: Option<DeploymentIdFormDescriptor>,
    },
    /// Constituent [`ParameterSetDigestFormDescriptor`] presence disagreed with `object_kind`.
    TargetParameterSetDigestFormMismatch {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Target swarm object kind.
        object_kind: TransportObjectKind,
        /// Expected optional [`ParameterSetDigestFormDescriptor`].
        expected_form: Option<ParameterSetDigestFormDescriptor>,
        /// Actual optional [`ParameterSetDigestFormDescriptor`].
        actual_form: Option<ParameterSetDigestFormDescriptor>,
    },
    /// Constituent [`MerkleRootForm`] disagreed with `target_form.merkle_root_form()`.
    TargetMerkleRootFormMismatch {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Expected [`MerkleObjectRole`] (`Ciphertext` or `Sidecar`).
        expected_role: MerkleObjectRole,
        /// Expected [`MerkleRootForm`].
        expected_form: MerkleRootForm,
        /// Actual [`MerkleRootForm`].
        actual_form: MerkleRootForm,
    },
    /// Constituent [`PieceGeometryForm`] disagreed with `target_form.geometry_form`.
    TargetPieceGeometryFormMismatch {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Expected [`PieceGeometryForm`].
        expected_form: PieceGeometryForm,
        /// Actual [`PieceGeometryForm`].
        actual_form: PieceGeometryForm,
    },
    /// Required input slot for `operation_kind` was `None`.
    MissingRequiredInputSlot {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Selected transport operation kind.
        operation_kind: TransportOperationKind,
        /// Missing required input slot.
        slot: TransportInputSlot,
    },
    /// Input slot forbidden on `operation_kind` was `Some(_)`.
    UnexpectedInputSlotForOperation {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Selected transport operation kind.
        operation_kind: TransportOperationKind,
        /// Unexpected extraneous input slot.
        slot: TransportInputSlot,
    },
    /// Input slot carried an empty `BTreeSet` of form descriptors.
    EmptySlotFormDescriptorSet {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Input slot carrying an empty descriptor set.
        slot: TransportInputSlot,
    },
    /// [`MerkleOutboardForm`] disagreed with `target_form.merkle_outboard_form()`.
    OutboardFormMismatch {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Violated cross-slot relation (`TargetAndOutboardShareSchemeAndRoot`).
        relation: TransportSlotRelation,
        /// Expected [`MerkleOutboardForm`].
        expected_form: MerkleOutboardForm,
        /// Actual [`MerkleOutboardForm`].
        actual_form: MerkleOutboardForm,
    },
    /// A [`MerkleVerifiedSliceForm`] in `verified_pieces` disagreed with `target_form.merkle_verified_slice_form()`.
    VerifiedSliceFormMismatch {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Violated cross-slot relation (`TargetAndVerifiedSlicesShareRoleSchemeRootAndExtent`).
        relation: TransportSlotRelation,
        /// Expected [`MerkleVerifiedSliceForm`].
        expected_form: MerkleVerifiedSliceForm,
        /// Actual offending [`MerkleVerifiedSliceForm`].
        actual_form: MerkleVerifiedSliceForm,
    },
    /// `TranslateRootToLocator` received `IncrementalPieceWindow` rather than `CompleteObjectExtent`.
    IncompletePieceCoverageForTranslation {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Violated cross-slot relation (`VerifiedPiecesCoverRequestedGeometrySpans`).
        relation: TransportSlotRelation,
        /// Refused piece coverage mode.
        actual_coverage: TransportPieceCoverageMode,
    },
    /// A [`SwarmLocatorForm`] in `swarm_locator_forms` disagreed with `expected_input_form.locator_form()`.
    SwarmLocatorFormMismatch {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Violated cross-slot relation (`TargetAndLocatorsShareScopeIdentitiesAndRoot`).
        relation: TransportSlotRelation,
        /// Expected [`SwarmLocatorScope`].
        expected_scope: SwarmLocatorScope,
        /// Expected [`SwarmLocatorForm`].
        expected_form: SwarmLocatorForm,
        /// Actual offending [`SwarmLocatorForm`].
        actual_form: SwarmLocatorForm,
    },
    /// A [`CandidatePeerForm`] carried bogon-permissive [`CandidatePeerPolicy::ObservedUnfiltered`].
    UnfilteredCandidatePeerFormForbidden {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Offending unfiltered [`CandidatePeerForm`].
        actual_form: CandidatePeerForm,
    },
    /// A [`CandidatePeerForm`] in `candidate_peer_forms` disagreed with `expected_input_form.candidate_peer_form()`.
    CandidatePeerFormMismatch {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Violated cross-slot relation (`TargetAndCandidatePeersShareSchemeAndRoot`).
        relation: TransportSlotRelation,
        /// Expected [`CandidatePeerForm`].
        expected_form: CandidatePeerForm,
        /// Actual offending [`CandidatePeerForm`].
        actual_form: CandidatePeerForm,
    },
    /// Pre-fold [`super::TransportTargetProvenance`] identity-lineage presence disagreed with `object_kind`.
    TargetIdentityProvenanceShapeMismatch {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Target swarm object kind whose identity-lineage shape was violated.
        object_kind: TransportObjectKind,
    },
    /// Pre-fold [`super::TransportDagSlotProvenance`] omitted lineage provenance for a wired input slot.
    MissingSlotProvenance {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Wired input slot missing DAG lineage provenance.
        slot: TransportInputSlot,
    },
    /// Pre-fold [`super::TransportDagSlotProvenance`] supplied lineage provenance for an absent input slot.
    UnexpectedSlotProvenance {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Selected transport operation kind.
        operation_kind: TransportOperationKind,
        /// Absent input slot carrying unexpected DAG lineage provenance.
        slot: TransportInputSlot,
    },
    /// Pre-fold [`super::TransportDagSlotProvenance`] violated a cross-slot producer-lineage relation.
    SlotProvenanceRelationViolation {
        /// Selected transport member identifier.
        member: TransportIdentifier,
        /// Violated cross-slot relation.
        relation: TransportSlotRelation,
        /// Offending input slot whose producer lineage disagreed with `ObjectTarget`.
        slot: TransportInputSlot,
    },
}
