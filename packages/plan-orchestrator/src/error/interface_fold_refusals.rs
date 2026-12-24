//! Public bounded cycle-path primitives and narrowed fold composition refusal types for [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use super::interface::{
    ErrorPrimitiveValidationError, MissingCompensableHandlerKind, OrchestratorFamilyIdentifier,
    SlotName, StageFinalityMode, StageId,
};

/// Constructor parameters for [`BoundedFamilyCyclePath::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedFamilyCyclePathParams {
    /// Traversal-ordered cycle path of family identifiers (`1..=MAX_CYCLE_PATH_LENGTH`).
    pub nodes: Vec<OrchestratorFamilyIdentifier>,
}

/// Validated non-empty bounded family cycle path maintaining `1..=MAX_CYCLE_PATH_LENGTH` (`64`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v3, SI-10@v2, BRANCH-BOUNDED-FAMILY-CYCLE-VALID, BRANCH-BOUNDED-FAMILY-CYCLE-FROM-SIMPLE-AND-ACCESSORS
/// // Contract: BoundedFamilyCyclePath admits bounded non-empty paths via try_new, builds deduplicated simple cycles infallibly via from_simple_cycle, and exposes as_slice and into_vec.
/// // Arrange: a valid 3-node BoundedFamilyCyclePathParams and a SimpleFamilyCycleParams with duplicate intermediates and closing family repetition.
/// // Act: construct BoundedFamilyCyclePath via try_new and from_simple_cycle and inspect as_slice and into_vec.
/// // Assert: both paths preserve exact traversal order without duplicate intermediates and round-trip through as_slice and into_vec.
/// use plan_orchestrator::error::{
///     BoundedFamilyCyclePath, BoundedFamilyCyclePathParams, ErrorPrimitiveValidationError,
///     OrchestratorFamilyIdentifier, SimpleFamilyCycleParams,
/// };
///
/// // Arrange
/// let explicit_params = BoundedFamilyCyclePathParams {
///     nodes: vec![
///         OrchestratorFamilyIdentifier::Chain,
///         OrchestratorFamilyIdentifier::Payment,
///         OrchestratorFamilyIdentifier::Chain,
///     ],
/// };
/// let simple_params = SimpleFamilyCycleParams {
///     closing_family: OrchestratorFamilyIdentifier::Chain,
///     intermediate_families: vec![
///         OrchestratorFamilyIdentifier::Payment,
///         OrchestratorFamilyIdentifier::Chain,
///         OrchestratorFamilyIdentifier::Payment,
///     ],
/// };
///
/// // Act
/// let explicit_cycle = BoundedFamilyCyclePath::try_new(explicit_params)?;
/// let simple_cycle = BoundedFamilyCyclePath::from_simple_cycle(simple_params);
/// let expected = vec![
///     OrchestratorFamilyIdentifier::Chain,
///     OrchestratorFamilyIdentifier::Payment,
///     OrchestratorFamilyIdentifier::Chain,
/// ];
///
/// // Assert
/// assert_eq!(explicit_cycle.as_slice(), expected.as_slice());
/// assert_eq!(simple_cycle.as_slice(), expected.as_slice());
/// assert_eq!(simple_cycle.into_vec(), expected);
/// # Ok::<(), ErrorPrimitiveValidationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedFamilyCyclePath {
    pub(super) nodes: Vec<OrchestratorFamilyIdentifier>,
}

/// Two-arm constructor return type for [`BoundedFamilyCyclePath::try_new`].
pub type BoundedFamilyCyclePathReturn =
    Result<BoundedFamilyCyclePath, ErrorPrimitiveValidationError>;

/// Constructor parameters for infallible [`BoundedFamilyCyclePath::from_simple_cycle`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SimpleFamilyCycleParams {
    /// Family identifier opening and closing the declaration-graph cycle.
    pub closing_family: OrchestratorFamilyIdentifier,
    /// Traversal-ordered intermediate family identifiers deduplicated against `closing_family`.
    pub intermediate_families: Vec<OrchestratorFamilyIdentifier>,
}

/// Constructor parameters for [`BoundedStageCyclePath::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedStageCyclePathParams {
    /// Traversal-ordered cycle path of stage identifiers (`1..=MAX_CYCLE_PATH_LENGTH`).
    pub nodes: Vec<StageId>,
}

/// Validated non-empty bounded stage cycle path maintaining `1..=MAX_CYCLE_PATH_LENGTH` (`64`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v3, SI-10@v2, BRANCH-BOUNDED-STAGE-CYCLE-VALID, BRANCH-BOUNDED-STAGE-CYCLE-FROM-PREFIX-AND-ACCESSORS
/// // Contract: BoundedStageCyclePath admits bounded non-empty paths via try_new, builds deduplicated bounded cycle prefixes infallibly via from_cycle_prefix, and exposes as_slice and into_vec.
/// // Arrange: two validated StageId values and both explicit and prefix constructor parameters.
/// // Act: construct BoundedStageCyclePath via try_new and from_cycle_prefix and inspect as_slice and into_vec.
/// // Assert: both paths preserve exact traversal order and round-trip through as_slice and into_vec.
/// use plan_orchestrator::error::{
///     BoundedStageCyclePath, BoundedStageCyclePathParams, BoundedStageCyclePrefixParams,
///     ErrorPrimitiveValidationError, StageId, StageIdConstructorParams,
/// };
///
/// // Arrange
/// let stage_a = StageId::try_new(StageIdConstructorParams {
///     raw: "stage_a".to_owned(),
/// })?;
/// let stage_b = StageId::try_new(StageIdConstructorParams {
///     raw: "stage_b".to_owned(),
/// })?;
/// let explicit_params = BoundedStageCyclePathParams {
///     nodes: vec![stage_a.clone(), stage_b.clone(), stage_a.clone()],
/// };
/// let prefix_params = BoundedStageCyclePrefixParams {
///     closing_stage: stage_a.clone(),
///     intermediate_stages: vec![stage_b.clone(), stage_a.clone(), stage_b.clone()],
/// };
///
/// // Act
/// let explicit_cycle = BoundedStageCyclePath::try_new(explicit_params)?;
/// let prefix_cycle = BoundedStageCyclePath::from_cycle_prefix(prefix_params);
/// let expected = vec![stage_a.clone(), stage_b, stage_a];
///
/// // Assert
/// assert_eq!(explicit_cycle.as_slice(), expected.as_slice());
/// assert_eq!(prefix_cycle.as_slice(), expected.as_slice());
/// assert_eq!(prefix_cycle.into_vec(), expected);
/// # Ok::<(), ErrorPrimitiveValidationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedStageCyclePath {
    pub(super) nodes: Vec<StageId>,
}

/// Two-arm constructor return type for [`BoundedStageCyclePath::try_new`].
pub type BoundedStageCyclePathReturn = Result<BoundedStageCyclePath, ErrorPrimitiveValidationError>;

/// Constructor parameters for infallible [`BoundedStageCyclePath::from_cycle_prefix`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedStageCyclePrefixParams {
    /// Stage identifier opening and closing the plan DAG cycle prefix.
    pub closing_stage: StageId,
    /// Traversal-ordered intermediate stage identifiers deduplicated and capped at `MAX_CYCLE_PATH_LENGTH - 2`.
    pub intermediate_stages: Vec<StageId>,
}

/// Closed 11-variant fold composition refusal detail structurally excluding `FamilyAcceptance` and carrying bounded cycle paths.
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v3, SI-10@v2, XA-04@v3, BRANCH-VALIDATED-FOLD-DETAIL-WIDEN, BRANCH-COMP-FOLD-FROM-VALIDATED@v2
/// // Contract: ValidatedFoldCompositionRefusalDetail widens losslessly into CompositionRefusalDetail and constructs pointer-sized CompositionRefusal infallibly via CompositionRefusal::from_fold_violation.
/// // Arrange: a BoundedFamilyCyclePath constructed via from_simple_cycle wrapped in ValidatedFoldCompositionRefusalParams.
/// // Act: call CompositionRefusal::from_fold_violation and inspect size_of::<CompositionRefusal>(), detail(), failed_family(), and recovery_action().
/// // Assert: size_of::<CompositionRefusal>() equals size_of::<usize>() (< 128 bytes), detail equals CompositionRefusalDetail::DeclarationGraphCycle with matching cycle nodes, failed_family equals Some(Chain), and recovery_action equals ResolveIncompatibleCompositionAndRetry.
/// use plan_orchestrator::error::{
///     BoundedFamilyCyclePath, CompositionRefusal, CompositionRefusalDetail,
///     OrchestratorFamilyIdentifier, OrchestratorRecoveryAction, SimpleFamilyCycleParams,
///     ValidatedFoldCompositionRefusalDetail, ValidatedFoldCompositionRefusalParams,
/// };
///
/// // Arrange
/// let cycle = BoundedFamilyCyclePath::from_simple_cycle(SimpleFamilyCycleParams {
///     closing_family: OrchestratorFamilyIdentifier::Chain,
///     intermediate_families: vec![OrchestratorFamilyIdentifier::Payment],
/// });
/// let params = ValidatedFoldCompositionRefusalParams {
///     detail: ValidatedFoldCompositionRefusalDetail::DeclarationGraphCycle {
///         family_cycle: cycle,
///     },
/// };
///
/// // Act
/// let refusal = CompositionRefusal::from_fold_violation(params);
///
/// // Assert
/// assert_eq!(
///     std::mem::size_of::<CompositionRefusal>(),
///     std::mem::size_of::<usize>()
/// );
/// assert!(std::mem::size_of::<CompositionRefusal>() < 128);
/// assert_eq!(
///     refusal.detail(),
///     &CompositionRefusalDetail::DeclarationGraphCycle {
///         family_cycle: vec![
///             OrchestratorFamilyIdentifier::Chain,
///             OrchestratorFamilyIdentifier::Payment,
///             OrchestratorFamilyIdentifier::Chain,
///         ],
///     }
/// );
/// assert_eq!(refusal.failed_family(), Some(OrchestratorFamilyIdentifier::Chain));
/// assert_eq!(
///     refusal.recovery_action(),
///     OrchestratorRecoveryAction::ResolveIncompatibleCompositionAndRetry
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidatedFoldCompositionRefusalDetail {
    /// Declaration-graph inner-selection cycle ordered by traversal with closing family repeated (`1..=MAX_CYCLE_PATH_LENGTH`).
    DeclarationGraphCycle {
        /// Validated bounded cycle path of family identifiers.
        family_cycle: BoundedFamilyCyclePath,
    },
    /// Plan DAG stage dependency cycle ordered by traversal with closing stage repeated (`1..=MAX_CYCLE_PATH_LENGTH`).
    PlanDagCycle {
        /// Validated bounded cycle path of stage identifiers.
        stage_cycle: BoundedStageCyclePath,
    },
    /// Stage declared a dependency on an upstream stage absent from the plan.
    MissingStageDependency {
        /// Downstream stage declaring the missing dependency.
        stage_id: StageId,
        /// Missing upstream stage identifier.
        missing_upstream_stage: StageId,
    },
    /// Stage selected a family member whose static or service declaration was absent.
    MissingMemberDeclaration {
        /// Attributed workflow stage identifier.
        stage_id: StageId,
        /// Family identifier lacking the member declaration.
        family: OrchestratorFamilyIdentifier,
    },
    /// Outer stage's inner service-adapter form expectation did not match the wired inner family's declaration.
    InnerServiceExpectationMismatch {
        /// Attributed workflow stage identifier.
        stage_id: StageId,
        /// Outer family identifier declaring the inner expectation.
        family: OrchestratorFamilyIdentifier,
        /// Inner family identifier whose declaration failed the expectation.
        inner_family: OrchestratorFamilyIdentifier,
    },
    /// Stage compatibility-suite alignment failed against the immutable release compatibility suite.
    CompatibilitySuiteMismatch {
        /// Attributed workflow stage identifier.
        stage_id: StageId,
        /// Family identifier whose member failed compatibility-suite alignment.
        family: OrchestratorFamilyIdentifier,
    },
    /// More than one consumer stage claimed the same single-use output slot.
    SingleUseMultipleConsumers {
        /// Stage producing the single-use output slot.
        producer_stage: StageId,
        /// Canonical output slot identifier carrying the single-use product.
        output_slot: SlotName,
        /// First consumer stage bound to the single-use output slot.
        existing_consumer_stage: StageId,
        /// Second conflicting consumer stage attempting to consume the same single-use slot.
        conflicting_consumer_stage: StageId,
        /// Closed form descriptor of the contested single-use output.
        form_descriptor: SingleUseFormDescriptor,
    },
    /// Secret-bearing input or output form descriptor disagreed with the stage's expected secret form.
    SecretFormMismatch {
        /// Attributed workflow stage identifier.
        stage_id: StageId,
        /// Family identifier whose secret form expectation failed.
        family: OrchestratorFamilyIdentifier,
        /// Expected closed secret form descriptor.
        expected_form: SecretFormDescriptor,
        /// Actual closed secret form descriptor produced upstream.
        actual_form: SecretFormDescriptor,
    },
    /// Stage required crash-repetition admission not declared by its family member.
    UnadmittedCrashRepetition {
        /// Attributed workflow stage identifier.
        stage_id: StageId,
        /// Family identifier whose member lacked crash-repetition admission.
        family: OrchestratorFamilyIdentifier,
    },
    /// Stage finality ordering violated `compensable`/`terminal`/`resumable` DAG ordering rules.
    FinalityOrderingViolation {
        /// Stage at which finality ordering was violated.
        refusal_stage: StageId,
        /// Conflicting upstream or peer stage causing the ordering violation.
        conflicting_stage: StageId,
        /// Family identifier of the conflicting stage.
        conflicting_family: OrchestratorFamilyIdentifier,
        /// Finality mode of the conflicting stage.
        conflicting_finality: StageFinalityMode,
    },
    /// Compensable stage lacked its required compensation handler, finalizer handler, or both.
    UnwiredCompensableHandler {
        /// Attributed compensable workflow stage identifier.
        stage_id: StageId,
        /// Family identifier of the compensable stage.
        family: OrchestratorFamilyIdentifier,
        /// Classification of the missing compensable handler(s).
        missing_handler: MissingCompensableHandlerKind,
    },
}

/// Constructor parameters for infallible [`super::CompositionRefusal::from_fold_violation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedFoldCompositionRefusalParams {
    /// Validated non-`FamilyAcceptance` fold composition refusal detail.
    pub detail: ValidatedFoldCompositionRefusalDetail,
}
