//! Public fold bounds, closed-set identifiers, primitive validation error, named collection aliases, validated custody/expectation/effect value objects, folded stage and plan records, and `fold_plan` signature types for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use chain_port::ledger_views::ChainIdentifier;
use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, PaymentAssetIdFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::declaration_graph::DeclarationCollectionEnvelope;
use crate::error::{CompositionRefusal, SlotName, StageFinalityMode, StageId};
use crate::plan_intake::{
    AdmittedEdgeSet, AdmittedMemberSelection, AdmittedPlanCompatibilityBinding,
    AdmittedPlanDocument, MAX_PLAN_EDGES, MAX_PLAN_STAGES, PlanDocumentVersion, PlanName,
};

use super::interface_stage_input::StageAcceptanceInput;
use super::interface_stage_output::FoldedStageOutputForms;

/// Maximum number of stages admitted by the topological DAG fold (`128`, matching [`MAX_PLAN_STAGES`]).
pub const MAX_FOLD_STAGES: usize = MAX_PLAN_STAGES;

/// Maximum number of directed product-flow edges admitted by the topological DAG fold (`512`, matching [`MAX_PLAN_EDGES`]).
pub const MAX_FOLD_EDGES: usize = MAX_PLAN_EDGES;

/// Maximum number of single-use or secret slot-form declarations per stage in [`StageSlotCustodyBindings`] (`64`).
pub const MAX_CUSTODY_SLOTS_PER_STAGE: usize = 64;

/// Closed classifier indicating whether a stage executes idempotently/deduplicated or requires explicit plan-level crash-repetition admission (`IC-05`, `SI-10`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, SI-10, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING
/// // Contract: StageCrashRepetitionRequirement::ALL is strictly ascending in Ord and maps each variant to its canonical snake-case spelling.
/// // Arrange: StageCrashRepetitionRequirement::ALL.
/// // Act: inspect ALL ordering and name() across both variants.
/// // Assert: IdempotentOrDeduplicated < RequiresExplicitPlanAdmission and spellings match canonical snake-case.
/// use plan_orchestrator::fold::StageCrashRepetitionRequirement;
///
/// // Arrange
/// let all = StageCrashRepetitionRequirement::ALL;
///
/// // Act
/// let names = [all[0].name(), all[1].name()];
///
/// // Assert
/// assert!(all[0] < all[1]);
/// assert_eq!(
///     names,
///     [
///         "idempotent_or_deduplicated",
///         "requires_explicit_plan_admission",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StageCrashRepetitionRequirement {
    /// Stage executes idempotently or is deduplicated by key (`"idempotent_or_deduplicated"`).
    IdempotentOrDeduplicated,
    /// Stage may repeat its external effect after a crash unless explicitly admitted by the plan (`"requires_explicit_plan_admission"`).
    RequiresExplicitPlanAdmission,
}

/// Closed post-admission refusal posture making contradictory `refusal_can_follow_own_effect && !can_raise_post_admission_refusal` states unrepresentable (`IC-05`, `SI-10`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, SI-10, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-REFUSAL-POSTURE-PROJECTIONS
/// // Contract: StageRefusalPosture projects post-admission refusal and own-effect timing booleans across all three ordered variants.
/// // Arrange: StageRefusalPosture::ALL.
/// // Act: inspect name(), can_raise_post_admission_refusal(), and refusal_can_follow_own_effect() on each variant.
/// // Assert: NeverAfterAdmission -> (false, false), PreEffectOnly -> (true, false), MayFollowOwnEffect -> (true, true).
/// use plan_orchestrator::fold::StageRefusalPosture;
///
/// // Arrange
/// let [never, pre_effect, after_effect] = StageRefusalPosture::ALL;
///
/// // Act
/// let projections = [
///     (
///         never.name(),
///         never.can_raise_post_admission_refusal(),
///         never.refusal_can_follow_own_effect(),
///     ),
///     (
///         pre_effect.name(),
///         pre_effect.can_raise_post_admission_refusal(),
///         pre_effect.refusal_can_follow_own_effect(),
///     ),
///     (
///         after_effect.name(),
///         after_effect.can_raise_post_admission_refusal(),
///         after_effect.refusal_can_follow_own_effect(),
///     ),
/// ];
///
/// // Assert
/// assert!(never < pre_effect && pre_effect < after_effect);
/// assert_eq!(
///     projections,
///     [
///         ("never_after_admission", false, false),
///         ("pre_effect_only", true, false),
///         ("may_follow_own_effect", true, true),
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StageRefusalPosture {
    /// Stage never raises a post-admission refusal (`"never_after_admission"`).
    NeverAfterAdmission,
    /// Stage may raise a post-admission refusal only prior to its own irreversible effect (`"pre_effect_only"`).
    PreEffectOnly,
    /// Stage may raise a post-admission refusal even after its own irreversible effect (`"may_follow_own_effect"`).
    MayFollowOwnEffect,
}

/// Closed fold-phase identifier classifying each pre-construction verification step (`IC-05`, `IC-09`, `SI-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FoldCheckPhase {
    /// Plan DAG edge endpoints and cycle-freedom verification (`"dag_structure"`).
    DagStructure,
    /// Member declaration and stage fold-spec coverage verification (`"declaration_coverage"`).
    DeclarationCoverage,
    /// Pre-fold inner service-adapter capability expectation verification (`"inner_service_expectation"`).
    InnerServiceExpectation,
    /// Per-stage `46`-family acceptance evaluation (`"family_acceptance"`).
    FamilyAcceptance,
    /// Immutable `protocol-products::compatibility_suite` alignment verification (`"compatibility_suite"`).
    CompatibilitySuite,
    /// Secret form, single-use single-consumer, and crash-repetition verification (`"custody_and_repetition"`).
    CustodyAndRepetition,
    /// Compensable saga wiring and irreversible finality ordering verification (`"finality_ordering"`).
    FinalityOrdering,
}

/// Secret-free uniquely owned primitive validation error for fold value-object constructors (`IC-05`, `SI-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FoldPrimitiveError {
    /// Per-stage single-use or secret custody slot map exceeded [`MAX_CUSTODY_SLOTS_PER_STAGE`].
    CustodySlotsExceedMaximum {
        /// Observed slot map entry count (`> max_count`).
        actual_count: usize,
        /// Inclusive maximum slot map entry count ([`MAX_CUSTODY_SLOTS_PER_STAGE`]).
        max_count: usize,
    },
    /// Requested quorum endpoint floor fell below [`chain_port::declaration::MIN_QUORUM_ENDPOINT_COUNT`].
    InvalidQuorumEndpointFloor {
        /// Rejected caller-requested quorum endpoint floor.
        requested_endpoints: u8,
        /// Minimum required quorum endpoint count (`3`).
        min_required: u8,
    },
    /// `performs_irreversible_effect` disagreed with `finality_mode.is_some()`.
    InvalidIrreversibleFinalityProfile,
    /// `refusal_can_follow_own_effect` was set on a non-irreversible or non-refusal-capable stage.
    InvalidRefusalFollowsOwnEffectProfile,
}

/// Named ordered map from canonical slot name to [`SingleUseFormDescriptor`].
pub type SingleUseSlotFormMap = BTreeMap<SlotName, SingleUseFormDescriptor>;

/// Named ordered map from canonical slot name to [`SecretFormDescriptor`].
pub type SecretSlotFormMap = BTreeMap<SlotName, SecretFormDescriptor>;

/// Named ordered map from workflow [`StageId`] to its typed [`StageFoldSpec`].
pub type StageFoldSpecMap = BTreeMap<StageId, StageFoldSpec>;

/// Named ordered map from workflow [`StageId`] to its folded [`FoldedStage`].
pub type FoldedStageMap = BTreeMap<StageId, FoldedStage>;

/// Named ordered map from [`SingleUseSlotOrigin`] to its unique [`SingleUseConsumerBinding`].
pub type SingleUseConsumerMap = BTreeMap<SingleUseSlotOrigin, SingleUseConsumerBinding>;

/// Named ordered map from each [`StageId`] to its strictly downstream reachable [`StageId`] set.
pub type StageDownstreamMap = BTreeMap<StageId, BTreeSet<StageId>>;

/// Saga compensation and finalizer wiring flags declared for a workflow stage (`IC-05`, `SI-10`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, SI-10, BRANCH-SAGA-WIRING-COMPLETE, BRANCH-SAGA-WIRING-MISSING-COMPENSATION, BRANCH-SAGA-WIRING-MISSING-FINALIZER, BRANCH-SAGA-WIRING-MISSING-BOTH
/// // Contract: StageSagaHandlerWiring::missing_compensable_handler maps all four boolean pairs to None, Compensation, Finalizer, or CompensationAndFinalizer.
/// // Arrange: all four combinations of compensation_wired and finalizer_wired.
/// // Act: invoke missing_compensable_handler() on each wiring record.
/// // Assert: returns None when both wired, and the exact MissingCompensableHandlerKind otherwise.
/// use plan_orchestrator::error::MissingCompensableHandlerKind;
/// use plan_orchestrator::fold::StageSagaHandlerWiring;
///
/// // Arrange
/// let complete = StageSagaHandlerWiring {
///     compensation_wired: true,
///     finalizer_wired: true,
/// };
/// let no_comp = StageSagaHandlerWiring {
///     compensation_wired: false,
///     finalizer_wired: true,
/// };
/// let no_fin = StageSagaHandlerWiring {
///     compensation_wired: true,
///     finalizer_wired: false,
/// };
/// let neither = StageSagaHandlerWiring {
///     compensation_wired: false,
///     finalizer_wired: false,
/// };
///
/// // Act
/// let results = [
///     complete.missing_compensable_handler(),
///     no_comp.missing_compensable_handler(),
///     no_fin.missing_compensable_handler(),
///     neither.missing_compensable_handler(),
/// ];
///
/// // Assert
/// assert_eq!(
///     results,
///     [
///         None,
///         Some(MissingCompensableHandlerKind::Compensation),
///         Some(MissingCompensableHandlerKind::Finalizer),
///         Some(MissingCompensableHandlerKind::CompensationAndFinalizer),
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageSagaHandlerWiring {
    /// Whether an idempotent compensation handler is wired for this stage.
    pub compensation_wired: bool,
    /// Whether an idempotent post-refusal-window finalizer handler is wired for this stage.
    pub finalizer_wired: bool,
}

/// Boundary constructor parameters for [`StageEffectProfile::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageEffectProfileParams {
    /// Whether the stage performs an irreversible side effect.
    pub performs_irreversible_effect: bool,
    /// Required [`StageFinalityMode`] when `performs_irreversible_effect` is `true`, and `None` otherwise.
    pub finality_mode: Option<StageFinalityMode>,
    /// Whether the stage may raise a post-admission refusal.
    pub can_raise_post_admission_refusal: bool,
    /// Whether a post-admission refusal can follow the stage's own irreversible effect.
    pub refusal_can_follow_own_effect: bool,
    /// Crash-repetition admission requirement for this stage.
    pub crash_repetition: StageCrashRepetitionRequirement,
}

/// Parameter struct for infallible [`StageEffectProfile::non_irreversible`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonIrreversibleStageEffectParams {
    /// Whether the non-irreversible stage may raise a post-admission refusal.
    pub can_raise_post_admission_refusal: bool,
}

/// Parameter struct for infallible [`StageEffectProfile::irreversible`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IrreversibleStageEffectParams {
    /// Finality mode governing this irreversible stage.
    pub finality_mode: StageFinalityMode,
    /// Closed post-admission refusal posture guaranteeing own-effect consistency by construction.
    pub refusal_posture: StageRefusalPosture,
    /// Crash-repetition admission requirement for this irreversible stage.
    pub crash_repetition: StageCrashRepetitionRequirement,
}

/// Validated authoritative stage effect, finality, refusal, and crash-repetition profile (`IC-05`, `SI-10`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, SI-10, BRANCH-EFFECT-PROFILE-VALID-AND-ACCESSORS
/// // Contract: StageEffectProfile::non_irreversible and StageEffectProfile::irreversible construct valid profiles infallibly and expose exact copy accessors.
/// // Arrange: NonIrreversibleStageEffectParams and IrreversibleStageEffectParams with Compensable finality and PreEffectOnly posture.
/// // Act: construct both profiles and inspect all five accessors.
/// // Assert: non-irreversible yields false/None/true/false/IdempotentOrDeduplicated and irreversible yields true/Some(Compensable)/true/false/RequiresExplicitPlanAdmission.
/// use plan_orchestrator::error::StageFinalityMode;
/// use plan_orchestrator::fold::{
///     IrreversibleStageEffectParams, NonIrreversibleStageEffectParams,
///     StageCrashRepetitionRequirement, StageEffectProfile, StageRefusalPosture,
/// };
///
/// // Arrange
/// let non_irrev_params = NonIrreversibleStageEffectParams {
///     can_raise_post_admission_refusal: true,
/// };
/// let irrev_params = IrreversibleStageEffectParams {
///     finality_mode: StageFinalityMode::Compensable,
///     refusal_posture: StageRefusalPosture::PreEffectOnly,
///     crash_repetition: StageCrashRepetitionRequirement::RequiresExplicitPlanAdmission,
/// };
///
/// // Act
/// let non_irrev = StageEffectProfile::non_irreversible(non_irrev_params);
/// let irrev = StageEffectProfile::irreversible(irrev_params);
///
/// // Assert
/// assert!(!non_irrev.performs_irreversible_effect());
/// assert_eq!(non_irrev.finality_mode(), None);
/// assert!(non_irrev.can_raise_post_admission_refusal());
/// assert!(!non_irrev.refusal_can_follow_own_effect());
/// assert_eq!(
///     non_irrev.crash_repetition(),
///     StageCrashRepetitionRequirement::IdempotentOrDeduplicated
/// );
/// assert!(irrev.performs_irreversible_effect());
/// assert_eq!(irrev.finality_mode(), Some(StageFinalityMode::Compensable));
/// assert!(irrev.can_raise_post_admission_refusal());
/// assert!(!irrev.refusal_can_follow_own_effect());
/// assert_eq!(
///     irrev.crash_repetition(),
///     StageCrashRepetitionRequirement::RequiresExplicitPlanAdmission
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageEffectProfile {
    pub(super) performs_irreversible_effect: bool,
    pub(super) finality_mode: Option<StageFinalityMode>,
    pub(super) can_raise_post_admission_refusal: bool,
    pub(super) refusal_can_follow_own_effect: bool,
    pub(super) crash_repetition: StageCrashRepetitionRequirement,
}

/// Two-arm boundary constructor return type for [`StageEffectProfile::try_new`].
pub type StageEffectProfileReturn = Result<StageEffectProfile, FoldPrimitiveError>;

/// Expected deployment hash-card form and pricing flag verified against a pre-fold chain service declaration (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExpectedHashCardChainPolicy {
    /// Deployment hash-card form descriptor required to be admitted by the chain service.
    pub hash_card_form: DeploymentHashCardFormDescriptor,
    /// Whether the deployment hash card is priced (`true`) or free (`false`).
    pub is_priced: bool,
}

/// Boundary constructor parameters for [`StageInnerChainExpectation::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageInnerChainExpectationParams {
    /// Target chain whose pre-fold service declaration must satisfy every non-empty expectation below.
    pub target_chain: ChainIdentifier,
    /// Expected delivery verifier forms.
    pub expected_verifier_forms: BTreeSet<VerifierForm>,
    /// Expected `LI-01` content-terms forms.
    pub expected_content_terms_forms: BTreeSet<ContentTermsFormDescriptor>,
    /// Expected payment-asset identifier forms.
    pub expected_payment_asset_forms: BTreeSet<PaymentAssetIdFormDescriptor>,
    /// Optional expected deployment hash-card form and pricing policy.
    pub expected_hash_card_policy: Option<ExpectedHashCardChainPolicy>,
    /// Optional expected `XA-11` TLS 1.3 profile form descriptor.
    pub expected_tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    /// Optional minimum quorum RPC endpoint floor (`>= MIN_QUORUM_ENDPOINT_COUNT` when `Some`).
    pub minimum_quorum_endpoints: Option<u8>,
    /// Optional expected deployment-identifier allocation form descriptor.
    pub expected_deployment_id_form: Option<DeploymentIdFormDescriptor>,
}

/// Validated pre-fold inner chain service-adapter capability expectation (`IC-05`, `IC-09`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageInnerChainExpectation {
    pub(super) target_chain: ChainIdentifier,
    pub(super) expected_verifier_forms: BTreeSet<VerifierForm>,
    pub(super) expected_content_terms_forms: BTreeSet<ContentTermsFormDescriptor>,
    pub(super) expected_payment_asset_forms: BTreeSet<PaymentAssetIdFormDescriptor>,
    pub(super) expected_hash_card_policy: Option<ExpectedHashCardChainPolicy>,
    pub(super) expected_tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    pub(super) minimum_quorum_endpoints: Option<u8>,
    pub(super) expected_deployment_id_form: Option<DeploymentIdFormDescriptor>,
}

/// Two-arm boundary constructor return type for [`StageInnerChainExpectation::try_new`].
pub type StageInnerChainExpectationReturn = Result<StageInnerChainExpectation, FoldPrimitiveError>;

/// Boundary constructor parameters for [`StageSlotCustodyBindings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageSlotCustodyBindingsParams {
    /// Single-use output slots produced by this stage (`<= MAX_CUSTODY_SLOTS_PER_STAGE`).
    pub produced_single_use_slots: SingleUseSlotFormMap,
    /// Single-use input slots expected by this stage (`<= MAX_CUSTODY_SLOTS_PER_STAGE`).
    pub expected_single_use_input_slots: SingleUseSlotFormMap,
    /// Secret output slots produced by this stage (`<= MAX_CUSTODY_SLOTS_PER_STAGE`).
    pub produced_secret_slots: SecretSlotFormMap,
    /// Secret input slots expected by this stage (`<= MAX_CUSTODY_SLOTS_PER_STAGE`).
    pub expected_secret_input_slots: SecretSlotFormMap,
}

/// Parameter struct for infallible [`StageSlotCustodyBindings::empty`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyStageSlotCustodyBindingsParams {}

/// Validated per-stage single-use and secret slot-form declarations bounded to [`MAX_CUSTODY_SLOTS_PER_STAGE`] per map (`IC-05`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, BRANCH-CUSTODY-BINDINGS-VALID-AND-ACCESSORS
/// // Contract: StageSlotCustodyBindings::empty constructs an empty validated binding table infallibly and exposes empty maps across all four getters.
/// // Arrange: EmptyStageSlotCustodyBindingsParams.
/// // Act: construct via empty() and inspect all four slot map getters.
/// // Assert: all four maps are empty.
/// use plan_orchestrator::fold::{
///     EmptyStageSlotCustodyBindingsParams, StageSlotCustodyBindings,
/// };
///
/// // Arrange
/// let params = EmptyStageSlotCustodyBindingsParams {};
///
/// // Act
/// let bindings = StageSlotCustodyBindings::empty(params);
///
/// // Assert
/// assert!(bindings.produced_single_use_slots().is_empty());
/// assert!(bindings.expected_single_use_input_slots().is_empty());
/// assert!(bindings.produced_secret_slots().is_empty());
/// assert!(bindings.expected_secret_input_slots().is_empty());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageSlotCustodyBindings {
    pub(super) produced_single_use_slots: SingleUseSlotFormMap,
    pub(super) expected_single_use_input_slots: SingleUseSlotFormMap,
    pub(super) produced_secret_slots: SecretSlotFormMap,
    pub(super) expected_secret_input_slots: SecretSlotFormMap,
}

/// Two-arm boundary constructor return type for [`StageSlotCustodyBindings::try_new`].
pub type StageSlotCustodyBindingsReturn = Result<StageSlotCustodyBindings, FoldPrimitiveError>;

/// Producer origin key uniquely identifying one produced single-use output slot in the DAG (`IC-05`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleUseSlotOrigin {
    /// Workflow stage producing the single-use output slot.
    pub producer_stage: StageId,
    /// Canonical output slot name on `producer_stage`.
    pub output_slot: SlotName,
}

/// Unique consumer binding recorded in [`FoldedPlan::single_use_consumers`] (`IC-05`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleUseConsumerBinding {
    /// Workflow stage consuming the single-use output slot.
    pub consumer_stage: StageId,
    /// Canonical input slot name on `consumer_stage`.
    pub input_slot: SlotName,
    /// Verified single-use form descriptor traversing the edge.
    pub form_descriptor: SingleUseFormDescriptor,
}

/// Consumed single-use edge binding recorded on each consumer [`FoldedStage`] (`IC-05`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleUseEdgeBinding {
    /// Workflow stage producing the single-use output slot.
    pub producer_stage: StageId,
    /// Canonical output slot name on `producer_stage`.
    pub output_slot: SlotName,
    /// Canonical input slot name on the consuming stage.
    pub input_slot: SlotName,
    /// Verified single-use form descriptor traversing the edge.
    pub form_descriptor: SingleUseFormDescriptor,
}

/// Per-stage typed fold specification paired with an admitted plan stage in [`FoldPlanPayload`] (`IC-05`, `IC-09`, `SI-10`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageFoldSpec {
    /// Typed per-family acceptance inputs (omitting member declarations, which `fold_plan` supplies from `DeclarationCollectionEnvelope`).
    pub acceptance_input: StageAcceptanceInput,
    /// Saga compensation and finalizer handler wiring declared for this stage.
    pub saga_wiring: StageSagaHandlerWiring,
    /// Explicit plan-level admission for stages whose member effect may repeat after a crash.
    pub admits_crash_repetition: bool,
    /// Optional pre-fold inner chain service-adapter capability expectation.
    pub inner_chain_expectation: Option<StageInnerChainExpectation>,
    /// Per-stage single-use and secret slot-form declarations.
    pub custody_bindings: StageSlotCustodyBindings,
}

/// Checked stage finality and refusal-capability counts summarized on [`FoldedPlan`] (`IC-05`, `SI-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FoldedFinalitySummary {
    /// Count of non-irreversible stages in the folded plan.
    pub non_irreversible_count: usize,
    /// Count of `Compensable` irreversible stages in the folded plan.
    pub compensable_count: usize,
    /// Count of `Terminal` irreversible stages in the folded plan.
    pub terminal_count: usize,
    /// Count of `Resumable` irreversible stages in the folded plan.
    pub resumable_count: usize,
    /// Count of stages capable of raising a post-admission refusal.
    pub refusal_capable_count: usize,
}

/// Sealed per-stage fold record embedded inside [`FoldedPlan`] (`IC-05`, `IC-09`, `SI-10`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoldedStage {
    pub(super) stage_id: StageId,
    pub(super) selection: AdmittedMemberSelection,
    pub(super) accepted_output: FoldedStageOutputForms,
    pub(super) effect_profile: StageEffectProfile,
    pub(super) saga_wiring: StageSagaHandlerWiring,
    pub(super) admits_crash_repetition: bool,
    pub(super) produced_single_use_slots: SingleUseSlotFormMap,
    pub(super) consumed_single_use_edges: BTreeSet<SingleUseEdgeBinding>,
    pub(super) produced_secret_slots: SecretSlotFormMap,
    pub(super) consumed_secret_slots: SecretSlotFormMap,
    pub(super) strictly_downstream_stages: BTreeSet<StageId>,
}

/// Sealed pre-construction folded plan emitted exclusively by [`super::fold_plan`] (`IC-05`, `IC-09`, `SI-10`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoldedPlan {
    pub(super) plan_name: PlanName,
    pub(super) schema_version: PlanDocumentVersion,
    pub(super) compatibility_suite: Option<AdmittedPlanCompatibilityBinding>,
    pub(super) topological_stage_order: Vec<StageId>,
    pub(super) compensable_stage_order: Vec<StageId>,
    pub(super) reverse_compensable_stage_order: Vec<StageId>,
    pub(super) deepest_first_construction_order: Vec<AdmittedMemberSelection>,
    pub(super) stages: FoldedStageMap,
    pub(super) edges: AdmittedEdgeSet,
    pub(super) single_use_consumers: SingleUseConsumerMap,
    pub(super) finality_summary: FoldedFinalitySummary,
}

/// Fieldless `deps` slot for [`super::fold_plan`] confirming zero process-boundary collaborators.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FoldPlanDeps {}

/// Borrowed pre-fold declaration envelope parameter slot for [`super::fold_plan`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FoldPlanParams<'a> {
    /// Sealed static and pre-fold `chain-port` service-read declaration collection envelope.
    pub declaration_envelope: &'a DeclarationCollectionEnvelope,
}

/// Borrowed admitted plan and per-stage typed fold specifications payload slot for [`super::fold_plan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoldPlanPayload<'a> {
    /// Admitted plan document emitted by [`crate::plan_intake::admit_plan_document`].
    pub admitted_plan: &'a AdmittedPlanDocument,
    /// Per-stage typed fold specifications keyed by [`StageId`].
    pub stage_specs: StageFoldSpecMap,
}

/// Direct two-arm return type for [`super::fold_plan`].
pub type FoldPlanReturn = Result<FoldedPlan, CompositionRefusal>;

/// Named four-slot function-pointer signature for [`super::fold_plan`].
pub type FoldPlanFn =
    for<'a> fn(&FoldPlanDeps, FoldPlanParams<'a>, FoldPlanPayload<'a>) -> FoldPlanReturn;
