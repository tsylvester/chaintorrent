//! Public bounds, closed acceptance domain and piece-coverage identifiers, DAG provenance tokens, per-slot form-descriptor bundles, four-slot acceptance signature types, and secret-free [`TransportCompositionRefusal`] surface for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::{
    MerkleOutboardForm, MerkleRootForm, MerkleVerifiedSliceForm,
};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{CandidatePeerForm, SwarmLocatorForm};

use crate::declaration::{
    TransportCrashRepetitionPolicy, TransportDeclaration, TransportFinalityProfile,
    TransportHolderScope, TransportIdentifier, TransportObjectTargetForm, TransportOperationKind,
    TransportOutputFieldInheritance, TransportPieceVerificationAuthority,
    TransportPostAdmissionRefusalCapability, TransportStagePlanParams,
    TransportTransferEnvelopeForm, TransportVerifiedOutputForm,
};

pub use super::interface_refusal::TransportCompositionRefusal;

/// Nonzero floor for pre-fold DAG slot-lineage provenance tokens (`1_u64`) so zero-initialized `0_u64` sentinels fail closed.
pub const MIN_PROVENANCE_LINEAGE_ID: u64 = 1_u64;

pub(super) type InternalAcceptanceAdmissionReturn<T> = Result<T, TransportCompositionRefusal>;
pub(super) type InternalAcceptanceCheckReturn = Result<(), TransportCompositionRefusal>;

/// Closed identifier naming every identifier domain in [`super`] for typed unknown-spelling and unknown-wire-code refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportAcceptanceDomain {
    /// Closed [`TransportAcceptanceDomain`] domain (`"domain"`, wire code `1_u8`).
    Domain,
    /// Closed [`TransportPieceCoverageMode`] domain (`"piece_coverage_mode"`, wire code `2_u8`).
    PieceCoverageMode,
}

/// Two-arm boundary admission return type for [`TransportAcceptanceDomain`].
pub type TransportAcceptanceDomainAdmissionReturn =
    Result<TransportAcceptanceDomain, TransportCompositionRefusal>;

/// Closed piece-coverage classification distinguishing complete-object verified coverage from resumable incremental piece windows (`SW-01`).
///
/// # Examples
///
/// ```
/// // Covers: SW-01, BRANCH-ACCEPTANCE-IDENTIFIER-SPELLING, BRANCH-ACCEPTANCE-IDENTIFIER-WIRE-CODE, BRANCH-ACCEPTANCE-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-ACCEPTANCE-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: TransportPieceCoverageMode maps CompleteObjectExtent and IncrementalPieceWindow to distinct canonical spellings and nonzero wire codes that round-trip boundary admission.
/// // Arrange: TransportPieceCoverageMode::CompleteObjectExtent and TransportPieceCoverageMode::IncrementalPieceWindow.
/// // Act: project name and wire_code and admit back through try_from_name and try_from_wire_code.
/// // Assert: spellings are "complete_object_extent" and "incremental_piece_window", wire codes are 1_u8 and 2_u8, and boundary admissions return Ok for both variants.
/// use transport_port::acceptance::{TransportCompositionRefusal, TransportPieceCoverageMode};
///
/// // Arrange
/// let complete = TransportPieceCoverageMode::CompleteObjectExtent;
/// let incremental = TransportPieceCoverageMode::IncrementalPieceWindow;
///
/// // Act
/// let admitted_complete = TransportPieceCoverageMode::try_from_name(complete.name())?;
/// let admitted_incremental = TransportPieceCoverageMode::try_from_wire_code(incremental.wire_code())?;
///
/// // Assert
/// assert_eq!(complete.name(), "complete_object_extent");
/// assert_eq!(complete.wire_code(), 1_u8);
/// assert_eq!(incremental.name(), "incremental_piece_window");
/// assert_eq!(incremental.wire_code(), 2_u8);
/// assert_eq!(admitted_complete, TransportPieceCoverageMode::CompleteObjectExtent);
/// assert_eq!(admitted_incremental, TransportPieceCoverageMode::IncrementalPieceWindow);
/// # Ok::<(), TransportCompositionRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportPieceCoverageMode {
    /// Complete-object verified piece coverage (`"complete_object_extent"`, wire code `1_u8`).
    CompleteObjectExtent,
    /// Resumable incremental verified piece window (`"incremental_piece_window"`, wire code `2_u8`).
    IncrementalPieceWindow,
}

/// Two-arm boundary admission return type for [`TransportPieceCoverageMode`].
pub type TransportPieceCoverageModeAdmissionReturn =
    Result<TransportPieceCoverageMode, TransportCompositionRefusal>;

/// Constructor parameters for [`TransportProvenanceToken::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportProvenanceTokenConstructorParams {
    /// Candidate nonzero upstream producer lineage identifier (`>= MIN_PROVENANCE_LINEAGE_ID`).
    pub lineage_id: u64,
}

/// Two-arm outcome returned by [`TransportProvenanceToken::try_new`].
pub type TransportProvenanceTokenTryNewReturn =
    Result<TransportProvenanceToken, TransportCompositionRefusal>;

/// Validated nonzero pre-fold DAG slot-lineage provenance token (`IC-05`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, BRANCH-PROVENANCE-TOKEN-VALID, BRANCH-PROVENANCE-TOKEN-REFUSE-ZERO
/// // Contract: TransportProvenanceToken::try_new refuses 0_u64 with ZeroProvenanceLineageId and admits lineage identifiers >= MIN_PROVENANCE_LINEAGE_ID.
/// // Arrange: zero lineage parameter (0_u64) and nonzero lineage parameter (7_u64).
/// // Act: invoke TransportProvenanceToken::try_new on both candidates and inspect lineage_id().
/// // Assert: MIN_PROVENANCE_LINEAGE_ID equals 1_u64, 0_u64 fails with ZeroProvenanceLineageId, and 7_u64 yields lineage_id() == 7_u64.
/// use transport_port::acceptance::{
///     MIN_PROVENANCE_LINEAGE_ID, TransportCompositionRefusal, TransportProvenanceToken,
///     TransportProvenanceTokenConstructorParams,
/// };
///
/// // Arrange
/// let zero_params = TransportProvenanceTokenConstructorParams { lineage_id: 0_u64 };
/// let valid_params = TransportProvenanceTokenConstructorParams { lineage_id: 7_u64 };
///
/// // Act
/// let zero_outcome = TransportProvenanceToken::try_new(zero_params);
/// let token = TransportProvenanceToken::try_new(valid_params)?;
///
/// // Assert
/// assert_eq!(MIN_PROVENANCE_LINEAGE_ID, 1_u64);
/// assert_eq!(zero_outcome, Err(TransportCompositionRefusal::ZeroProvenanceLineageId));
/// assert_eq!(token.lineage_id(), 7_u64);
/// # Ok::<(), TransportCompositionRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportProvenanceToken {
    pub(super) lineage_id: u64,
}

/// Per-slot form-descriptor bundle for [`crate::declaration::TransportInputSlot::ObjectTarget`], pairing the composite target form with its constituent identity, root, and geometry form descriptors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportObjectTargetSlotForms {
    /// Composite swarm object target form descriptor.
    pub target_form: TransportObjectTargetForm,
    /// Optional [`DeploymentIdFormDescriptor`] (`Some(CanonicalBytes64)` on `DeploymentCiphertext` and `HeaderSidecar`, `None` on `RootScopedCiphertext`).
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    /// Optional [`ParameterSetDigestFormDescriptor`] (`Some(CanonicalBytes64)` strictly on `HeaderSidecar`, `None` otherwise).
    pub parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>,
    /// Merkle root form descriptor (`Ciphertext` or `Sidecar`).
    pub object_root_form: MerkleRootForm,
    /// Piece geometry form descriptor.
    pub piece_geometry_form: PieceGeometryForm,
}

/// Per-slot form-descriptor bundle for [`crate::declaration::TransportInputSlot::VerifiedPieces`], pairing ordered [`MerkleVerifiedSliceForm`] descriptors with [`TransportPieceCoverageMode`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportVerifiedPiecesSlotForms {
    /// Ordered set of [`MerkleVerifiedSliceForm`] descriptors emitted by upstream declarations or collected across received slice wrappers.
    pub verified_slice_forms: BTreeSet<MerkleVerifiedSliceForm>,
    /// Declared or received verified piece coverage mode.
    pub coverage_mode: TransportPieceCoverageMode,
}

/// Pre-fold DAG producer-lineage tokens for [`crate::declaration::TransportInputSlot::ObjectTarget`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportTargetProvenance {
    /// Optional `DeploymentId` producer lineage (`Some` on `DeploymentCiphertext` and `HeaderSidecar`, `None` on `RootScopedCiphertext`).
    pub deployment_id_lineage: Option<TransportProvenanceToken>,
    /// Optional `ParameterSetDigest` producer lineage (`Some` strictly on `HeaderSidecar`, `None` otherwise).
    pub parameter_set_digest_lineage: Option<TransportProvenanceToken>,
    /// Object `MerkleRoot` producer lineage.
    pub root_lineage: TransportProvenanceToken,
    /// Addressable byte extent producer lineage.
    pub extent_lineage: TransportProvenanceToken,
    /// `PieceGeometry` producer lineage.
    pub geometry_lineage: TransportProvenanceToken,
}

/// Pre-fold DAG producer-lineage tokens for [`crate::declaration::TransportInputSlot::VerifiedPieces`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportVerifiedPiecesProvenance {
    /// Verified-slice `MerkleRoot` producer lineage.
    pub root_lineage: TransportProvenanceToken,
    /// Verified-slice byte extent producer lineage.
    pub extent_lineage: TransportProvenanceToken,
    /// Verified-piece geometry span producer lineage.
    pub geometry_lineage: TransportProvenanceToken,
}

/// Pre-fold DAG producer-lineage tokens for [`crate::declaration::TransportInputSlot::SwarmLocators`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportLocatorSetProvenance {
    /// Optional `DeploymentId` producer lineage bound into locator target views.
    pub deployment_id_lineage: Option<TransportProvenanceToken>,
    /// Optional `ParameterSetDigest` producer lineage bound into sidecar locator target views.
    pub parameter_set_digest_lineage: Option<TransportProvenanceToken>,
    /// Object `MerkleRoot` producer lineage bound into locator target views.
    pub root_lineage: TransportProvenanceToken,
}

/// Composite pre-fold DAG slot-lineage provenance bundle enforcing [`crate::declaration::TransportSlotRelation`] invariants across upstream producer lineages (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportDagSlotProvenance {
    /// Producer-lineage tokens for [`crate::declaration::TransportInputSlot::ObjectTarget`].
    pub target: TransportTargetProvenance,
    /// Optional `MerkleRoot` producer lineage for [`crate::declaration::TransportInputSlot::Outboard`].
    pub outboard_root_lineage: Option<TransportProvenanceToken>,
    /// Optional producer-lineage tokens for [`crate::declaration::TransportInputSlot::VerifiedPieces`].
    pub verified_pieces: Option<TransportVerifiedPiecesProvenance>,
    /// Optional producer-lineage tokens for [`crate::declaration::TransportInputSlot::SwarmLocators`].
    pub swarm_locators: Option<TransportLocatorSetProvenance>,
    /// Optional `MerkleRoot` producer lineage for [`crate::declaration::TransportInputSlot::CandidatePeers`].
    pub candidate_peers_root_lineage: Option<TransportProvenanceToken>,
}

/// Fieldless dependency struct for [`super::accept_transport_composition`], preserving the four-slot standalone signature with zero unused handles.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptTransportCompositionDeps;

/// Fixed member declaration, optional least-authority holder scope, stage plan parameters, and execution scope for [`super::accept_transport_composition`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptTransportCompositionParams {
    /// Static or pre-fold member declaration under test.
    pub declaration: TransportDeclaration,
    /// Optional least-authority holder capability scope bounding permitted operations, object kinds, locator kinds, and peer dial policies.
    pub holder_scope: Option<TransportHolderScope>,
    /// Validated stage plan parameters fixing input and output form expectations.
    pub stage_plan_params: TransportStagePlanParams,
    /// Closed execution-scope classification (`StageExecution` or `InnerFamilyCall` admitted).
    pub execution_scope: IdempotencyScopeKind,
}

/// Incoming transfer-envelope form, per-slot form-descriptor bundles, and optional pre-fold DAG provenance for [`super::accept_transport_composition`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptTransportCompositionPayload {
    /// Incoming transfer-envelope form descriptor.
    pub envelope_form: TransportTransferEnvelopeForm,
    /// Form-descriptor bundle for [`crate::declaration::TransportInputSlot::ObjectTarget`].
    pub object_target: TransportObjectTargetSlotForms,
    /// Optional [`MerkleOutboardForm`] for [`crate::declaration::TransportInputSlot::Outboard`].
    pub outboard_form: Option<MerkleOutboardForm>,
    /// Optional verified-slice forms and coverage mode for [`crate::declaration::TransportInputSlot::VerifiedPieces`].
    pub verified_pieces: Option<TransportVerifiedPiecesSlotForms>,
    /// Optional ordered [`SwarmLocatorForm`] descriptor set for [`crate::declaration::TransportInputSlot::SwarmLocators`].
    pub swarm_locator_forms: Option<BTreeSet<SwarmLocatorForm>>,
    /// Optional ordered [`CandidatePeerForm`] descriptor set for [`crate::declaration::TransportInputSlot::CandidatePeers`] (`None` represents an unwired or empty optional slot).
    pub candidate_peer_forms: Option<BTreeSet<CandidatePeerForm>>,
    /// Optional pre-fold DAG slot-lineage provenance (`Some` during fold, `None` on pre-decode receipt check).
    pub dag_provenance: Option<TransportDagSlotProvenance>,
}

/// Direct computed output record emitted by [`super::accept_transport_composition`] with zero runtime payload bytes read (`IC-05`, `SW-01`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, SW-01, BRANCH-ACCEPT-COMPOSITION-ADMITTED
/// // Contract: accept_transport_composition admits an aligned AcquireVerifiedPieces composition and computes TransportVerifiedOutputForm and its field inheritance with zero payload bytes read.
/// // Arrange: Rqbit TransportDeclaration, AcquireVerifiedPieces TransportStagePlanParams, aligned slot forms, and aligned TransportDagSlotProvenance.
/// // Act: invoke accept_transport_composition with StageExecution scope.
/// // Assert: returns Ok(TransportAcceptedComposition) carrying accepted_member Rqbit, VerifiedPieceBatch output form, SwarmLocators locator_kind_origin inheritance, and StreamingMerkleRootOnly authority.
/// use std::collections::BTreeSet;
/// use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
/// use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
/// use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
/// use protocol_products::swarm_locators::{
///     CandidatePeerForm, CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
/// };
/// use transport_port::acceptance::{
///     AcceptTransportCompositionDeps, AcceptTransportCompositionParams,
///     AcceptTransportCompositionPayload, TransportDagSlotProvenance,
///     TransportLocatorSetProvenance, TransportObjectTargetSlotForms, TransportProvenanceToken,
///     TransportProvenanceTokenConstructorParams, TransportTargetProvenance,
///     accept_transport_composition,
/// };
/// use transport_port::declaration::{
///     TransportCrashRepetitionPolicy, TransportDeclaration,
///     TransportDeclarationConstructorParams, TransportFinalityProfile, TransportIdentifier,
///     TransportInputSlot, TransportObjectKind, TransportObjectTargetForm, TransportOperationKind,
///     TransportPieceVerificationAuthority, TransportPostAdmissionRefusalCapability,
///     TransportSlotRelation, TransportStagePlanParams, TransportStagePlanParamsConstructorParams,
///     TransportFieldOrigin, TransportVerifiedOutputForm,
/// };
///
/// // Arrange
/// let geometry_form = PieceGeometryForm::FieldFrame {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     extent_width: ExtentWireWidth::SixtyFour,
/// };
/// let target_form = TransportObjectTargetForm {
///     object_kind: TransportObjectKind::DeploymentCiphertext,
///     commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     merkle_codec_kind: MerkleCodecKind::FieldFrame,
///     geometry_form,
/// };
/// let declaration = TransportDeclaration::try_new(TransportDeclarationConstructorParams {
///     identifier: TransportIdentifier::Rqbit,
///     supported_operations: TransportOperationKind::ALL.into_iter().collect(),
///     accepted_object_kinds: TransportObjectKind::ALL.into_iter().collect(),
///     accepted_commitment_schemes: CommitmentSchemeId::ALL.into_iter().collect(),
///     accepted_locator_kinds: BTreeSet::from([SwarmLocatorKind::BitTorrentV1]),
///     accepted_merkle_codecs: MerkleCodecKind::ALL.into_iter().collect(),
///     accepted_swarm_codecs: SwarmCodecKind::ALL.into_iter().collect(),
///     accepted_geometry_forms: BTreeSet::from([geometry_form]),
///     accepted_peer_dial_policies: BTreeSet::from([CandidatePeerPolicy::LocalNetworkAdmitted]),
///     required_slot_relations: TransportSlotRelation::ALL.into_iter().collect(),
///     verification_authority: TransportPieceVerificationAuthority::StreamingMerkleRootOnly,
///     finality_profile: TransportFinalityProfile::NonIrreversible,
///     crash_repetition_policy: TransportCrashRepetitionPolicy::IdempotentRetryableByPieceWindow,
///     post_admission_refusal_capability:
///         TransportPostAdmissionRefusalCapability::CanRaiseValueOrPreEffectFailure,
/// }).unwrap();
/// let stage_plan_params = TransportStagePlanParams::try_new(TransportStagePlanParamsConstructorParams {
///     operation_kind: TransportOperationKind::AcquireVerifiedPieces,
///     target_form,
///     locator_kind: SwarmLocatorKind::BitTorrentV1,
///     swarm_codec_kind: SwarmCodecKind::FieldFrame,
///     peer_dial_policy: Some(CandidatePeerPolicy::LocalNetworkAdmitted),
/// }).unwrap();
/// let deploy_tok = TransportProvenanceToken::try_new(TransportProvenanceTokenConstructorParams { lineage_id: 1 }).unwrap();
/// let root_tok = TransportProvenanceToken::try_new(TransportProvenanceTokenConstructorParams { lineage_id: 2 }).unwrap();
/// let extent_tok = TransportProvenanceToken::try_new(TransportProvenanceTokenConstructorParams { lineage_id: 3 }).unwrap();
/// let geom_tok = TransportProvenanceToken::try_new(TransportProvenanceTokenConstructorParams { lineage_id: 4 }).unwrap();
///
/// // Act
/// let accepted = accept_transport_composition(
///     &AcceptTransportCompositionDeps,
///     AcceptTransportCompositionParams {
///         declaration,
///         holder_scope: None,
///         stage_plan_params,
///         execution_scope: IdempotencyScopeKind::StageExecution,
///     },
///     AcceptTransportCompositionPayload {
///         envelope_form: stage_plan_params.expected_input_form(),
///         object_target: TransportObjectTargetSlotForms {
///             target_form,
///             deployment_id_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
///             parameter_set_digest_form: None,
///             object_root_form: MerkleRootForm::Ciphertext {
///                 scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///                 codec_kind: MerkleCodecKind::FieldFrame,
///             },
///             piece_geometry_form: geometry_form,
///         },
///         outboard_form: None,
///         verified_pieces: None,
///         swarm_locator_forms: Some(BTreeSet::from([
///             SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
///                 scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///                 codec_kind: SwarmCodecKind::FieldFrame,
///             },
///         ])),
///         candidate_peer_forms: Some(BTreeSet::from([
///             CandidatePeerForm::LocalNetworkAdmitted {
///                 scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///                 codec_kind: SwarmCodecKind::FieldFrame,
///             },
///         ])),
///         dag_provenance: Some(TransportDagSlotProvenance {
///             target: TransportTargetProvenance {
///                 deployment_id_lineage: Some(deploy_tok),
///                 parameter_set_digest_lineage: None,
///                 root_lineage: root_tok,
///                 extent_lineage: extent_tok,
///                 geometry_lineage: geom_tok,
///             },
///             outboard_root_lineage: None,
///             verified_pieces: None,
///             swarm_locators: Some(TransportLocatorSetProvenance {
///                 deployment_id_lineage: Some(deploy_tok),
///                 parameter_set_digest_lineage: None,
///                 root_lineage: root_tok,
///             }),
///             candidate_peers_root_lineage: Some(root_tok),
///         }),
///     },
/// ).unwrap();
///
/// // Assert
/// assert_eq!(accepted.accepted_member, TransportIdentifier::Rqbit);
/// assert_eq!(
///     accepted.computed_output_form,
///     TransportVerifiedOutputForm::VerifiedPieceBatch {
///         target_form,
///         locator_kind: SwarmLocatorKind::BitTorrentV1,
///         swarm_codec_kind: SwarmCodecKind::FieldFrame,
///     }
/// );
/// assert_eq!(
///     accepted.output_field_inheritance.locator_kind_origin,
///     TransportFieldOrigin::InputSlot(TransportInputSlot::SwarmLocators)
/// );
/// assert_eq!(
///     accepted.verification_authority,
///     TransportPieceVerificationAuthority::StreamingMerkleRootOnly
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportAcceptedComposition {
    /// Admitted transport member identifier.
    pub accepted_member: TransportIdentifier,
    /// Admitted transport operation kind.
    pub operation_kind: TransportOperationKind,
    /// Admitted execution scope (`StageExecution` or `InnerFamilyCall`).
    pub execution_scope: IdempotencyScopeKind,
    /// Admitted incoming transfer-envelope form descriptor.
    pub accepted_envelope_form: TransportTransferEnvelopeForm,
    /// Deterministically computed output form descriptor.
    pub computed_output_form: TransportVerifiedOutputForm,
    /// Explicit input-slot and plan-parameter field inheritance of `computed_output_form`.
    pub output_field_inheritance: TransportOutputFieldInheritance,
    /// Member verification authority (`StreamingMerkleRootOnly`).
    pub verification_authority: TransportPieceVerificationAuthority,
    /// Member finality profile (`NonIrreversible`).
    pub finality_profile: TransportFinalityProfile,
    /// Member crash-repetition policy (`IdempotentRetryableByPieceWindow`).
    pub crash_repetition_policy: TransportCrashRepetitionPolicy,
    /// Member post-admission refusal capability (`CanRaiseValueOrPreEffectFailure`).
    pub post_admission_refusal_capability: TransportPostAdmissionRefusalCapability,
}

/// Direct two-arm outcome returned by [`super::accept_transport_composition`] with zero per-function return wrapper.
pub type AcceptTransportCompositionReturn =
    Result<TransportAcceptedComposition, TransportCompositionRefusal>;

/// Function-pointer signature of [`super::accept_transport_composition`].
pub type AcceptTransportCompositionFn = fn(
    &AcceptTransportCompositionDeps,
    AcceptTransportCompositionParams,
    AcceptTransportCompositionPayload,
) -> AcceptTransportCompositionReturn;
