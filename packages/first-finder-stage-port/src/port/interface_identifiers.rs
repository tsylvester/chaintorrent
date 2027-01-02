//! Bounded port-surface constants, closed port identifiers, narrowed compensable bootstrap phases, validated phase-action sum, and [`FirstFinderStagePortParams`] surface for [`super`].

use protocol_products::compatibility_suite::MAX_LOCATORS_PER_SWARM_OBJECT;

use crate::declaration::{FirstFinderBootstrapPhase, FirstFinderStagePlanParameters};
use crate::error::MAX_RECOVERED_PIECE_GROUP_KEYS;

use super::interface_error::FirstFinderStagePortValidationError;

/// Inclusive maximum UTF-8 byte length of an opaque upstream package alias key such as `name@version` (`256`, `FF-01`).
pub const MAX_UPSTREAM_PACKAGE_KEY_BYTES: usize = 256;

/// Inclusive minimum number of dependency-closure asset roots required under `ExplicitPublisherDependencyClosure` (`1`, `FF-09`).
pub const MIN_BOOTSTRAP_DEPENDENCY_CLOSURE_ASSETS: usize = 1;

/// Inclusive maximum number of dependency-closure asset roots admitted under `ExplicitPublisherDependencyClosure` (`1_024`, `FF-09`).
pub const MAX_BOOTSTRAP_DEPENDENCY_CLOSURE_ASSETS: usize = 1_024;

/// Inclusive maximum number of ciphertext locators, sidecar locators, or optional initial candidate peer observations (`8`, aligning with [`MAX_LOCATORS_PER_SWARM_OBJECT`]).
pub const MAX_BOOTSTRAP_SWARM_LOCATORS: usize = MAX_LOCATORS_PER_SWARM_OBJECT;

/// Inclusive maximum number of per-group capsules, encapsulated keys, wrapped keys, and sidecar entries (`1_024`, aligning with [`MAX_RECOVERED_PIECE_GROUP_KEYS`]).
pub const MAX_BOOTSTRAP_SIDECAR_ENTRIES: usize = MAX_RECOVERED_PIECE_GROUP_KEYS;

/// Closed identifier naming every wire-coded identifier domain in [`super`] for typed boundary admission refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderStagePortDomain {
    /// Port-domain identifier set itself (`"domain"`, wire code `1`).
    Domain,
    /// Lifecycle-action identifier set (`"lifecycle_action"`, wire code `2`).
    LifecycleAction,
    /// Invocation-kind identifier set (`"invocation_kind"`, wire code `3`).
    InvocationKind,
    /// Output-kind identifier set (`"output_kind"`, wire code `4`).
    OutputKind,
}

/// Two-arm boundary admission return alias for [`FirstFinderStagePortDomain`].
pub type FirstFinderStagePortDomainAdmissionReturn =
    Result<FirstFinderStagePortDomain, FirstFinderStagePortValidationError>;

/// Closed lifecycle action selecting normal stage execution, provisional finalization, or provisional compensation.
///
/// # Examples
///
/// ```
/// // Covers: FF-03, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-LIFECYCLE-ACTION-EXECUTE, BRANCH-LIFECYCLE-ACTION-FINALIZE-PROVISIONAL, BRANCH-LIFECYCLE-ACTION-COMPENSATE-PROVISIONAL
/// // Contract: FirstFinderStageLifecycleAction round-trips canonical names and nonzero wire codes and restricts provisional finalizer/compensation actions to Compensable phases and matching saga scopes.
/// // Arrange: all three closed FirstFinderStageLifecycleAction variants.
/// // Act: round-trip name and wire_code and evaluate admits_finality_mode and admits_idempotency_scope.
/// // Assert: Execute admits all finality modes under StageExecution/InnerFamilyCall while FinalizeProvisional and CompensateProvisional admit Compensable only under SagaFinalizer and SagaCompensation respectively.
/// use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
/// use first_finder_stage_port::declaration::FirstFinderStageFinalityMode;
/// use first_finder_stage_port::port::{
///     FirstFinderStageLifecycleAction, FirstFinderStagePortValidationError,
/// };
///
/// // Arrange
/// let actions = FirstFinderStageLifecycleAction::ALL;
///
/// // Act
/// for action in actions {
///     assert_eq!(FirstFinderStageLifecycleAction::try_from_name(action.name())?, action);
///     assert_eq!(
///         FirstFinderStageLifecycleAction::try_from_wire_code(action.wire_code())?,
///         action
///     );
/// }
///
/// // Assert
/// assert!(FirstFinderStageLifecycleAction::Execute.admits_finality_mode(
///     FirstFinderStageFinalityMode::Terminal
/// ));
/// assert!(FirstFinderStageLifecycleAction::Execute.admits_idempotency_scope(
///     ExecutionIdempotencyScopeKind::StageExecution
/// ));
/// assert!(!FirstFinderStageLifecycleAction::FinalizeProvisional.admits_finality_mode(
///     FirstFinderStageFinalityMode::Terminal
/// ));
/// assert!(FirstFinderStageLifecycleAction::FinalizeProvisional.admits_idempotency_scope(
///     ExecutionIdempotencyScopeKind::SagaFinalizer
/// ));
/// assert!(!FirstFinderStageLifecycleAction::CompensateProvisional.admits_finality_mode(
///     FirstFinderStageFinalityMode::Resumable
/// ));
/// assert!(FirstFinderStageLifecycleAction::CompensateProvisional.admits_idempotency_scope(
///     ExecutionIdempotencyScopeKind::SagaCompensation
/// ));
/// # Ok::<(), FirstFinderStagePortValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderStageLifecycleAction {
    /// Normal stage or phase execution (`"execute"`, wire code `1`).
    Execute,
    /// Idempotent finalizer over a provisional `Compensable` phase (`"finalize_provisional"`, wire code `2`).
    FinalizeProvisional,
    /// Idempotent compensation over a provisional `Compensable` phase (`"compensate_provisional"`, wire code `3`).
    CompensateProvisional,
}

/// Two-arm boundary admission return alias for [`FirstFinderStageLifecycleAction`].
pub type FirstFinderStageLifecycleActionAdmissionReturn =
    Result<FirstFinderStageLifecycleAction, FirstFinderStagePortValidationError>;

/// Closed invocation-envelope classification distinguishing fresh submission from key-only resume (`FF-03`, `FF-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderStageInvocationKind {
    /// Fresh invocation carrying typed boundary inputs (`"fresh"`, wire code `1`).
    Fresh,
    /// Key-only resume invocation carrying optional lease/fingerprint/checkpoint metadata (`"resume_by_key"`, wire code `2`).
    ResumeByKey,
}

/// Two-arm boundary admission return alias for [`FirstFinderStageInvocationKind`].
pub type FirstFinderStageInvocationKindAdmissionReturn =
    Result<FirstFinderStageInvocationKind, FirstFinderStagePortValidationError>;

/// Closed port-output classification mirroring [`crate::declaration::FirstFinderStageOutputForm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderStageOutputKind {
    /// Synchronous foreground CAS serve completed (`"foreground_cas_served"`, wire code `1`).
    ForegroundCasServed,
    /// Asynchronous escrow bootstrap, seeding, and self-grant completed (`"bootstrap_completed"`, wire code `2`).
    BootstrapCompleted,
    /// Durable lease-fenced bootstrap checkpoint recorded (`"bootstrap_checkpoint_recorded"`, wire code `3`).
    BootstrapCheckpointRecorded,
}

/// Two-arm boundary admission return alias for [`FirstFinderStageOutputKind`].
pub type FirstFinderStageOutputKindAdmissionReturn =
    Result<FirstFinderStageOutputKind, FirstFinderStagePortValidationError>;

/// Narrowed subset of [`FirstFinderBootstrapPhase`] restricted exclusively to `Compensable` phases (`FF-01` to `FF-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderCompensableBootstrapPhase {
    /// Synchronous foreground CAS serve (`"foreground_cas_serve"`).
    ForegroundCasServe,
    /// State-locked `FF-04` registry `deployment_id` allocation (`"registry_deployment_allocation"`).
    RegistryDeploymentAllocation,
    /// Asynchronous KEM setup and `k_j`-zeroized encryption (`"kem_setup_and_encryption"`).
    KemSetupAndEncryption,
}

/// Closed validated phase-action sum making provisional finalization and compensation on `Terminal` and `Resumable` phases unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderValidatedPhaseAction {
    /// Normal stage execution targeting any [`FirstFinderBootstrapPhase`].
    Execute {
        /// Target First Finder bootstrap phase.
        target_phase: FirstFinderBootstrapPhase,
    },
    /// Provisional finalization targeting a `Compensable` phase exclusively.
    FinalizeProvisional {
        /// Narrowed compensable bootstrap phase.
        target_phase: FirstFinderCompensableBootstrapPhase,
    },
    /// Provisional compensation targeting a `Compensable` phase exclusively.
    CompensateProvisional {
        /// Narrowed compensable bootstrap phase.
        target_phase: FirstFinderCompensableBootstrapPhase,
    },
}

/// Validated constructor parameters for infallible [`FirstFinderStagePortParams::from_validated`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderValidatedPortParams {
    /// Admitted First Finder stage plan parameters.
    pub plan_parameters: FirstFinderStagePlanParameters,
    /// Validated phase-and-lifecycle-action pairing.
    pub phase_action: FirstFinderValidatedPhaseAction,
}

/// Boundary constructor parameters for [`FirstFinderStagePortParams::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderStagePortParamsConstructorParams {
    /// Admitted First Finder stage plan parameters.
    pub plan_parameters: FirstFinderStagePlanParameters,
    /// Target First Finder bootstrap phase.
    pub target_phase: FirstFinderBootstrapPhase,
    /// Requested lifecycle action (`Execute`, `FinalizeProvisional`, or `CompensateProvisional`).
    pub lifecycle_action: FirstFinderStageLifecycleAction,
}

/// Two-arm boundary constructor return alias for [`FirstFinderStagePortParams::try_new`].
pub type FirstFinderStagePortParamsReturn =
    Result<FirstFinderStagePortParams, FirstFinderStagePortValidationError>;

/// Validated per-call parameters handed to [`super::IFirstFinderStagePort::invoke`].
///
/// # Examples
///
/// ```
/// // Covers: FF-03, BRANCH-COMPENSABLE-PHASE-WIDENING-AND-SPELLING, BRANCH-PORT-PARAMS-FROM-VALIDATED, BRANCH-PORT-PARAMS-VALID, BRANCH-PORT-PARAMS-DISALLOWED-FINALITY-ACTION
/// // Contract: FirstFinderStagePortParams admits valid (phase, lifecycle_action) pairs via from_validated/try_new and refuses provisional actions on Terminal/Resumable phases.
/// // Arrange: validated plan parameters for PurePostQuantumLattice and target phases ForegroundCasServe and EscrowRaceRegistration.
/// // Act: build params via from_validated and try_new for valid and invalid finality-action pairs.
/// // Assert: valid constructions expose exact phase/finality/action and Terminal+FinalizeProvisional fails with LifecycleActionDisallowedForPhaseFinality.
/// use first_finder_stage_port::declaration::{
///     ContentByteLimitPolicy, FirstFinderBootstrapOrigin, FirstFinderBootstrapPhase,
///     FirstFinderStageFinalityMode, FirstFinderStagePlanParameters,
///     FirstFinderStagePlanParametersConstructorParams, MAX_FIRST_FINDER_FRAME_BYTES,
///     MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
/// };
/// use first_finder_stage_port::port::{
///     FirstFinderCompensableBootstrapPhase, FirstFinderStageLifecycleAction,
///     FirstFinderStagePortParams, FirstFinderStagePortParamsConstructorParams,
///     FirstFinderStagePortValidationError, FirstFinderValidatedPhaseAction,
///     FirstFinderValidatedPortParams,
/// };
/// use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
/// use protocol_products::piece_geometry::CounterLayout;
///
/// // Arrange
/// let plan_parameters = FirstFinderStagePlanParameters::try_new(
///     FirstFinderStagePlanParametersConstructorParams {
///         origin: FirstFinderBootstrapOrigin::DirectOnMiss,
///         compatibility_statement_form:
///             CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///         commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///         chain_forms: SuiteChainFormsIdentifier::ChainPq,
///         signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///         min_settlement_tier: SettlementTierIdentifier::Hard,
///         require_self_grant_on_completion: true,
///         require_persistent_seeding_on_completion: true,
///         content_byte_limit_policy: ContentByteLimitPolicy::Unbounded,
///         max_verified_slice_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
///         max_frame_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
///     },
/// )?;
///
/// // Act
/// let finalized = FirstFinderStagePortParams::from_validated(FirstFinderValidatedPortParams {
///     plan_parameters,
///     phase_action: FirstFinderValidatedPhaseAction::FinalizeProvisional {
///         target_phase: FirstFinderCompensableBootstrapPhase::ForegroundCasServe,
///     },
/// });
/// let refused = FirstFinderStagePortParams::try_new(FirstFinderStagePortParamsConstructorParams {
///     plan_parameters,
///     target_phase: FirstFinderBootstrapPhase::EscrowRaceRegistration,
///     lifecycle_action: FirstFinderStageLifecycleAction::FinalizeProvisional,
/// });
///
/// // Assert
/// assert_eq!(finalized.target_phase(), FirstFinderBootstrapPhase::ForegroundCasServe);
/// assert_eq!(finalized.finality_mode(), FirstFinderStageFinalityMode::Compensable);
/// assert_eq!(
///     finalized.lifecycle_action(),
///     FirstFinderStageLifecycleAction::FinalizeProvisional
/// );
/// assert_eq!(
///     refused,
///     Err(
///         FirstFinderStagePortValidationError::LifecycleActionDisallowedForPhaseFinality {
///             phase: FirstFinderBootstrapPhase::EscrowRaceRegistration,
///             finality_mode: FirstFinderStageFinalityMode::Terminal,
///             lifecycle_action: FirstFinderStageLifecycleAction::FinalizeProvisional,
///         }
///     )
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderStagePortParams {
    pub(super) plan_parameters: FirstFinderStagePlanParameters,
    pub(super) target_phase: FirstFinderBootstrapPhase,
    pub(super) lifecycle_action: FirstFinderStageLifecycleAction,
}
