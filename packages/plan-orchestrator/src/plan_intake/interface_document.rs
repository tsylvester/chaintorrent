//! Public narrowed compatibility-suite, parameter, stage, edge, settings, admitted-plan, and standalone entrypoint types for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::compatibility_suite::{
    SuiteCanonicalCodecIdentifier, SuiteChainFormsIdentifier, SuiteEnvelopeConstructionIdentifier,
    SuiteHashToScalarIdentifier, SuiteKdfIdentifier, SuiteKemConstructionIdentifier,
    SuitePayloadCipherIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};

use crate::error::{AdmittedDocumentByteLength, ConfigurationRefusal, SlotName, StageId};

use super::interface::{
    BoundedPlanText, PlanDocumentByteCeiling, PlanDocumentVersion, PlanName, StageParameterKey,
};
use super::interface_selection::AdmittedMemberSelection;

/// Closed release-set and statement-form compatibility binding making incompatible pairing-collaborator combinations unrepresentable (`IC-09`).
///
/// # Examples
///
/// ```
/// // Covers: IC-09@v2, BRANCH-COMPAT-RELEASE-BINDING-PROJECTIONS
/// // Contract: PlanCompatibilityReleaseBinding projects exact release_set_form, statement_form, and optional pairing collaborators across pure PQ and pairing-backed variants.
/// // Arrange: DualStagePurePostQuantumLattice and PostQuantumOnlyHybridDualCombiner bindings.
/// // Act: inspect release_set_form(), statement_form(), hash_to_scalar(), and target_group_encoding() on both variants.
/// // Assert: pure PQ projects None collaborators and hybrid projects Some(CShake256Wide) and Some(Bls12_381CfrgEip2537).
/// use plan_orchestrator::plan_intake::PlanCompatibilityReleaseBinding;
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
///     SuiteHashToScalarIdentifier, SuiteTargetGroupEncodingIdentifier,
/// };
///
/// // Arrange
/// let pure_pq = PlanCompatibilityReleaseBinding::DualStagePurePostQuantumLattice;
/// let hybrid = PlanCompatibilityReleaseBinding::PostQuantumOnlyHybridDualCombiner {
///     hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
///     target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
/// };
///
/// // Act
/// let pure_release = pure_pq.release_set_form();
/// let pure_statement = pure_pq.statement_form();
/// let pure_hts = pure_pq.hash_to_scalar();
/// let pure_tge = pure_pq.target_group_encoding();
/// let hybrid_release = hybrid.release_set_form();
/// let hybrid_statement = hybrid.statement_form();
/// let hybrid_hts = hybrid.hash_to_scalar();
/// let hybrid_tge = hybrid.target_group_encoding();
///
/// // Assert
/// assert_eq!(pure_release, ReleaseCompatibilitySetFormDescriptor::DualStage);
/// assert_eq!(
///     pure_statement,
///     CompatibilityStatementFormDescriptor::PurePostQuantumLattice
/// );
/// assert_eq!(pure_hts, None);
/// assert_eq!(pure_tge, None);
///
/// assert_eq!(hybrid_release, ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly);
/// assert_eq!(
///     hybrid_statement,
///     CompatibilityStatementFormDescriptor::HybridDualCombiner
/// );
/// assert_eq!(hybrid_hts, Some(SuiteHashToScalarIdentifier::CShake256Wide));
/// assert_eq!(
///     hybrid_tge,
///     Some(SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537)
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlanCompatibilityReleaseBinding {
    /// `DualStage` release bound to `PurePostQuantumLattice` (zero pairing collaborators).
    DualStagePurePostQuantumLattice,
    /// `DualStage` release bound to `HybridDualCombiner` with required pairing collaborators.
    DualStageHybridDualCombiner {
        /// Pairing hash-to-scalar collaborator identifier.
        hash_to_scalar: SuiteHashToScalarIdentifier,
        /// Pairing `Fp12` target-group encoding collaborator identifier.
        target_group_encoding: SuiteTargetGroupEncodingIdentifier,
    },
    /// `DualStage` release bound to `ClassicalPairingLaunch` with required pairing collaborators.
    DualStageClassicalPairingLaunch {
        /// Pairing hash-to-scalar collaborator identifier.
        hash_to_scalar: SuiteHashToScalarIdentifier,
        /// Pairing `Fp12` target-group encoding collaborator identifier.
        target_group_encoding: SuiteTargetGroupEncodingIdentifier,
    },
    /// `PostQuantumOnly` cutover release bound to `PurePostQuantumLattice` (zero pairing collaborators).
    PostQuantumOnlyPurePostQuantumLattice,
    /// `PostQuantumOnly` cutover release bound to `HybridDualCombiner` with required pairing collaborators.
    PostQuantumOnlyHybridDualCombiner {
        /// Pairing hash-to-scalar collaborator identifier.
        hash_to_scalar: SuiteHashToScalarIdentifier,
        /// Pairing `Fp12` target-group encoding collaborator identifier.
        target_group_encoding: SuiteTargetGroupEncodingIdentifier,
    },
}

/// Narrowed root `compatibility_suite` binding over [`protocol_products::compatibility_suite`] (`IC-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmittedPlanCompatibilityBinding {
    /// Release-set, statement-form, and optional pairing-collaborator binding.
    pub release_binding: PlanCompatibilityReleaseBinding,
    /// Settlement chain-forms profile identifier.
    pub chain_forms: SuiteChainFormsIdentifier,
    /// Credential-KEM construction identifier.
    pub kem: SuiteKemConstructionIdentifier,
    /// Recipient credential-envelope construction identifier.
    pub envelope: SuiteEnvelopeConstructionIdentifier,
    /// Verifiable-delivery proof construction identifier.
    pub proof: SuiteProofConstructionIdentifier,
    /// Deployment payload stream-cipher identifier.
    pub payload_cipher: SuitePayloadCipherIdentifier,
    /// Suite key-derivation function identifier.
    pub kdf: SuiteKdfIdentifier,
    /// Canonical framing codec identifier.
    pub canonical_codec: SuiteCanonicalCodecIdentifier,
}

/// Closed scalar value narrowed on entry from untrusted JSON plan parameters or settings (forbidding floats and `null`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrowedPlanScalar {
    /// Boolean scalar narrowed from JSON `true` or `false`.
    Bool(bool),
    /// Non-negative integer scalar narrowed deterministically via `serde_json::Number::as_u64`.
    UnsignedInt(u64),
    /// Negative integer scalar narrowed deterministically via `serde_json::Number::as_i64`.
    SignedInt(i64),
    /// Bounded control-byte-free UTF-8 string scalar narrowed via [`BoundedPlanText::try_new`].
    Text(BoundedPlanText),
}

/// Closed stage-parameter value narrowed on entry from untrusted JSON (zero `serde_json::Value` escape).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrowedPlanValue {
    /// Single narrowed scalar value.
    Scalar(NarrowedPlanScalar),
    /// Bounded ordered list of narrowed scalar values (`0..=MAX_STAGE_PARAMETER_LIST_ITEMS`).
    ScalarList(Vec<NarrowedPlanScalar>),
}

/// Named deterministic map of validated stage parameter keys to narrowed stage parameter values.
pub type StageParameterMap = BTreeMap<StageParameterKey, NarrowedPlanValue>;

/// Named deterministic map of validated settings keys to depth-bounded narrowed settings values.
pub type StageSettingsMap = BTreeMap<StageParameterKey, NarrowedSettingsValue>;

/// Named deterministic map of validated stage identifiers to admitted plan stages.
pub type AdmittedStageMap = BTreeMap<StageId, AdmittedPlanStage>;

/// Named deterministic set of admitted directed product-flow edges.
pub type AdmittedEdgeSet = BTreeSet<AdmittedPlanEdge>;

/// Named deterministic map of validated stage identifiers to narrowed per-stage operational settings maps.
pub type MemberSettingsMap = BTreeMap<StageId, StageSettingsMap>;

/// Closed operational member-settings value narrowed on entry with bounded recursive object depth (`<= MAX_MEMBER_SETTINGS_NESTING_DEPTH`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrowedSettingsValue {
    /// Single narrowed scalar setting value.
    Scalar(NarrowedPlanScalar),
    /// Bounded ordered list of narrowed scalar setting values (`0..=MAX_STAGE_PARAMETER_LIST_ITEMS`).
    ScalarList(Vec<NarrowedPlanScalar>),
    /// Bounded nested settings object (`0..=MAX_MEMBER_SETTINGS_ENTRY_COUNT` keys).
    Object(StageSettingsMap),
}

/// Narrowed admitted stage declaration linking a unique [`StageId`], closed [`AdmittedMemberSelection`], and [`StageParameterMap`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmittedPlanStage {
    /// Validated unique workflow stage identifier.
    pub stage_id: StageId,
    /// Closed `46`-family admitted member selection.
    pub selection: AdmittedMemberSelection,
    /// Bounded map of narrowed stage parameters (zero `serde_json::Value`).
    pub parameters: StageParameterMap,
}

/// Narrowed admitted directed product-flow edge binding one producer output slot to one consumer input slot.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmittedPlanEdge {
    /// Producer workflow stage identifier.
    pub from_stage: StageId,
    /// Producer canonical output slot name.
    pub from_output_slot: SlotName,
    /// Consumer workflow stage identifier.
    pub to_stage: StageId,
    /// Consumer canonical input slot name.
    pub to_input_slot: SlotName,
}

/// Validated, narrowed plan document emitted by [`super::admit_plan_document`] retaining zero `serde_json::Value` (`XA-01`, `IC-05`, `IC-09`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmittedPlanDocument {
    pub(super) admitted_byte_length: AdmittedDocumentByteLength,
    pub(super) schema_version: PlanDocumentVersion,
    pub(super) plan_name: PlanName,
    pub(super) compatibility_suite: Option<AdmittedPlanCompatibilityBinding>,
    pub(super) stages: AdmittedStageMap,
    pub(super) edges: AdmittedEdgeSet,
    pub(super) member_settings: MemberSettingsMap,
}

/// Fieldless `deps` slot for [`super::admit_plan_document`] confirming zero process-boundary collaborators.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitPlanDocumentDeps {}

/// Caller-supplied admission configuration for [`super::admit_plan_document`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitPlanDocumentParams {
    /// Bounded pre-parse raw JSON byte ceiling enforced ahead of `serde_json::from_slice`.
    pub byte_ceiling: PlanDocumentByteCeiling,
    /// Closed set of additive plan-document schema versions admitted by this caller.
    pub admitted_versions: BTreeSet<PlanDocumentVersion>,
}

/// Untrusted raw byte payload handed to [`super::admit_plan_document`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitPlanDocumentPayload<'a> {
    /// Raw untrusted UTF-8 JSON plan-document bytes.
    pub raw_document_bytes: &'a [u8],
}

/// Two-arm boundary admission return type for [`super::admit_plan_document`].
pub type AdmitPlanDocumentReturn = Result<AdmittedPlanDocument, ConfigurationRefusal>;

/// Named four-slot function-pointer type for [`super::admit_plan_document`].
pub type AdmitPlanDocumentFn = fn(
    &AdmitPlanDocumentDeps,
    AdmitPlanDocumentParams,
    AdmitPlanDocumentPayload<'_>,
) -> AdmitPlanDocumentReturn;
