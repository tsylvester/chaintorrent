//! Cohesive `dyn`-compatible port-contract controller and subject-factory traits, [`OperatorEscalationSubstituteSubjectFactory`], four-slot runner types, and internal helper return aliases for [`super`].

use std::collections::BTreeSet;
use std::num::NonZeroU64;
use std::sync::Arc;

use idempotency_store_port::declaration::RetentionAndLeasePolicy;

use crate::call::OperatorEscalationPortHandle;
use crate::declaration::{
    DegradedDependencyKind, OperatorEscalationIdentifier, OperatorEscalationMemberDeclaration,
    OperatorRecoveryAction,
};
use crate::reconcile::EscalationDigestKeyMaterial;

use super::interface_identifiers_and_errors::{
    AdvanceSubjectClockReturn, OperatorEscalationPortContractCheck,
    OperatorEscalationPortContractFaultCoverage, OperatorEscalationPortContractFuture,
    OperatorEscalationPortContractViolation, PrepareEscalationPortContractSubjectFuture,
    TransitionSubjectStateReturn,
};
use super::interface_substitute::{
    AdvanceEscalationSubstituteClockParams, AdvanceEscalationSubstituteClockPayload,
    TransitionEscalationSubstituteStateParams, TransitionEscalationSubstituteStatePayload,
};

/// Cohesive, dynamically dispatchable fault-injection and virtual-clock controller driving prepared subjects during [`super::run_operator_escalation_port_contract`].
pub trait IOperatorEscalationPortContractController: Send + Sync {
    /// Transitions the prepared subject into `params.target_state`.
    fn transition_subject_state(
        &self,
        params: TransitionEscalationSubstituteStateParams,
        payload: TransitionEscalationSubstituteStatePayload,
    ) -> TransitionSubjectStateReturn;

    /// Advances the prepared subject's virtual clock by `params.delta_millis` and returns the updated Unix timestamp in milliseconds.
    fn advance_subject_clock(
        &self,
        params: AdvanceEscalationSubstituteClockParams,
        payload: AdvanceEscalationSubstituteClockPayload,
    ) -> AdvanceSubjectClockReturn;
}

/// Shared dynamically dispatchable [`IOperatorEscalationPortContractController`] handle.
pub type SharedOperatorEscalationPortContractController =
    Arc<dyn IOperatorEscalationPortContractController>;

/// Control parameters for [`IOperatorEscalationPortContractSubjectFactory::prepare_port_contract_subject`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareEscalationPortContractSubjectParams {
    /// Optional replacement [`OperatorEscalationMemberDeclaration`] narrowing or overriding the subject's accepted forms.
    pub declaration_override: Option<OperatorEscalationMemberDeclaration>,
    /// Starting virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
}

/// Fieldless invocation payload for [`IOperatorEscalationPortContractSubjectFactory::prepare_port_contract_subject`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareEscalationPortContractSubjectPayload;

/// Fresh isolated port-contract subject pairing its declaration, port handle, digest witness, timing policy, starting timestamp, and optional fault controller.
#[derive(Clone)]
pub struct PreparedEscalationPortContractSubject {
    /// Validated `Resumable` escalation member declaration bound to `port`.
    pub declaration: OperatorEscalationMemberDeclaration,
    /// Shared dynamically dispatchable [`crate::port::IOperatorEscalationPort`] handle under verification.
    pub port: OperatorEscalationPortHandle,
    /// Deterministic `KMAC256` digest witness aligned with `port`.
    pub digest_witness: EscalationDigestKeyMaterial,
    /// Lease and retention timing policy active on `port`.
    pub timing_policy: RetentionAndLeasePolicy,
    /// Starting virtual-clock Unix timestamp in milliseconds.
    pub current_unix_millis: u64,
    /// Optional fault and virtual-clock controller (`Some` on substitutes and deterministic fixtures; `None` on uncontrolled live services).
    pub fault_controller: Option<SharedOperatorEscalationPortContractController>,
}

/// Cohesive, dynamically dispatchable subject factory preparing fresh isolated subjects for [`super::run_operator_escalation_port_contract`].
pub trait IOperatorEscalationPortContractSubjectFactory: Send + Sync {
    /// Prepares a fresh isolated [`PreparedEscalationPortContractSubject`] initialized at `params.initial_unix_millis`.
    fn prepare_port_contract_subject<'a>(
        &'a self,
        params: PrepareEscalationPortContractSubjectParams,
        payload: PrepareEscalationPortContractSubjectPayload,
    ) -> PrepareEscalationPortContractSubjectFuture<'a>;
}

/// Shared dynamically dispatchable [`IOperatorEscalationPortContractSubjectFactory`] handle.
pub type SharedOperatorEscalationPortContractSubjectFactory =
    Arc<dyn IOperatorEscalationPortContractSubjectFactory>;

/// Constructor parameters for [`OperatorEscalationSubstituteSubjectFactory::try_new`].
#[derive(Clone, PartialEq, Eq)]
pub struct OperatorEscalationSubstituteSubjectFactoryConstructorParams {
    /// Default validated `Resumable` escalation member declaration shared across prepared subjects.
    pub declaration: OperatorEscalationMemberDeclaration,
    /// Default initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub default_initial_unix_millis: u64,
    /// Lease and retention timing policy shared across prepared subjects.
    pub timing_policy: RetentionAndLeasePolicy,
    /// Deterministic `KMAC256` witness material shared across prepared subjects.
    pub digest_witness: EscalationDigestKeyMaterial,
    /// Explicit degraded outside dependency for member error attribution (`XA-04`).
    pub degraded_dependency: DegradedDependencyKind,
    /// Explicit non-bypass safe operator recovery action for member error attribution (`XA-04`).
    pub recovery_action: OperatorRecoveryAction,
}

/// Validated subject factory constructing isolated [`super::OperatorEscalationPortSubstitute`] instances for [`super::run_operator_escalation_port_contract`].
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v2, BRANCH-SETUP-VALID, BRANCH-SUBSTITUTE-FROM-SUBJECT-FACTORY, BRANCH-FACTORY-PREPARE-PORT-CONTRACT-SUBJECT
/// // Contract: OperatorEscalationSubstituteSubjectFactory::try_new validates setup bounds, constructs substitutes infallibly via from_subject_factory, and prepares isolated subjects with Some(fault_controller).
/// // Arrange: valid OperatorEscalationSubstituteSubjectFactoryConstructorParams.
/// // Act: construct factory via try_new, construct a substitute via from_subject_factory, inspect its snapshot, and prepare a subject via prepare_port_contract_subject.
/// // Assert: factory accessors match inputs, from_subject_factory initializes Healthy state at 1_700_000_000_000, and prepared subject provides Some(fault_controller) at 1_700_000_000_000.
/// use std::future::Future;
/// use std::pin::pin;
/// use std::task::{Context, Poll, Waker};
/// use operator_escalation_port::declaration::OperatorEscalationIdentifier;
/// use operator_escalation_port::port_substitute::{
///     EscalationSubstituteFromFactoryParamsOverrides,
///     IOperatorEscalationPortContractSubjectFactory, InspectEscalationSubstituteParamsOverrides,
///     InspectEscalationSubstitutePayloadOverrides, OperatorEscalationPortSubstitute,
///     OperatorEscalationSubstituteState, OperatorEscalationSubstituteSubjectFactory,
///     OperatorEscalationSubstituteSubjectFactoryConstructorParamsOverrides,
///     PrepareEscalationPortContractSubjectParamsOverrides,
///     PrepareEscalationPortContractSubjectPayloadOverrides,
///     build_escalation_substitute_from_factory_params,
///     build_inspect_escalation_substitute_params, build_inspect_escalation_substitute_payload,
///     build_operator_escalation_substitute_subject_factory_constructor_params,
///     build_prepare_escalation_port_contract_subject_params,
///     build_prepare_escalation_port_contract_subject_payload,
/// };
///
/// // Arrange
/// let factory_params = build_operator_escalation_substitute_subject_factory_constructor_params(
///     OperatorEscalationSubstituteSubjectFactoryConstructorParamsOverrides {
///         default_initial_unix_millis: Some(1_700_000_000_000),
///         ..Default::default()
///     },
/// );
/// let waker = Waker::noop();
/// let mut cx = Context::from_waker(waker);
///
/// // Act
/// let factory = OperatorEscalationSubstituteSubjectFactory::try_new(factory_params)?;
/// let sub = OperatorEscalationPortSubstitute::from_subject_factory(
///     build_escalation_substitute_from_factory_params(
///         EscalationSubstituteFromFactoryParamsOverrides {
///             factory: Some(factory.clone()),
///             ..Default::default()
///         },
///     ),
/// );
/// let snapshot = sub.inspect_snapshot(
///     build_inspect_escalation_substitute_params(
///         InspectEscalationSubstituteParamsOverrides::default(),
///     ),
///     build_inspect_escalation_substitute_payload(
///         InspectEscalationSubstitutePayloadOverrides,
///     ),
/// );
/// let prepared = match pin!(factory.prepare_port_contract_subject(
///     build_prepare_escalation_port_contract_subject_params(
///         PrepareEscalationPortContractSubjectParamsOverrides {
///             initial_unix_millis: Some(factory.default_initial_unix_millis()),
///             ..Default::default()
///         },
///     ),
///     build_prepare_escalation_port_contract_subject_payload(
///         PrepareEscalationPortContractSubjectPayloadOverrides,
///     ),
/// ))
/// .as_mut()
/// .poll(&mut cx)
/// {
///     Poll::Ready(res) => res?,
///     Poll::Pending => unreachable!("factory returns ready future"),
/// };
///
/// // Assert
/// assert_eq!(factory.declaration().identifier(), OperatorEscalationIdentifier::Ipc);
/// assert_eq!(factory.default_initial_unix_millis(), 1_700_000_000_000);
/// assert_eq!(snapshot.active_state, OperatorEscalationSubstituteState::Healthy);
/// assert_eq!(snapshot.current_unix_millis, 1_700_000_000_000);
/// assert!(prepared.fault_controller.is_some());
/// assert_eq!(prepared.current_unix_millis, 1_700_000_000_000);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct OperatorEscalationSubstituteSubjectFactory {
    pub(super) declaration: OperatorEscalationMemberDeclaration,
    pub(super) default_initial_unix_millis: NonZeroU64,
    pub(super) timing_policy: RetentionAndLeasePolicy,
    pub(super) digest_witness: EscalationDigestKeyMaterial,
    pub(super) degraded_dependency: DegradedDependencyKind,
    pub(super) recovery_action: OperatorRecoveryAction,
}

/// Collaborator dependencies for [`super::run_operator_escalation_port_contract`].
#[derive(Clone)]
pub struct OperatorEscalationPortContractRunnerDeps {
    /// Subject factory constructing isolated escalation port subjects per check.
    pub subject_factory: SharedOperatorEscalationPortContractSubjectFactory,
}

/// Sample-count, deterministic seed, starting virtual clock, and fault-coverage parameters for [`super::run_operator_escalation_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationPortContractRunnerParams {
    /// Number of seeded samples per form (`MIN_PORT_CONTRACT_SAMPLES_PER_FORM..=MAX_PORT_CONTRACT_SAMPLES_PER_FORM`).
    pub sample_count_per_form: u32,
    /// Deterministic `u64` seed driving `proptest` sample generation.
    pub deterministic_seed: u64,
    /// Starting virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
    /// Fault-injection coverage mode (`FullFaultAndLeaseInjection` or `LiveServiceReachableOnly`).
    pub fault_coverage: OperatorEscalationPortContractFaultCoverage,
}

/// Fieldless invocation payload for [`super::run_operator_escalation_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationPortContractRunnerPayload;

/// Summary report returned when every applicable [`OperatorEscalationPortContractCheck`] passes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationPortContractReport {
    /// Verified escalation member identifier.
    pub member_identifier: OperatorEscalationIdentifier,
    /// Deterministic ordered set of verified [`OperatorEscalationPortContractCheck`] checks.
    pub verified_checks: BTreeSet<OperatorEscalationPortContractCheck>,
    /// Checked count of verified cases across all executed checks.
    pub verified_case_count: u32,
}

/// Four-slot standalone function-pointer signature implemented by [`super::run_operator_escalation_port_contract`].
pub type RunOperatorEscalationPortContractFn =
    for<'a> fn(
        &'a OperatorEscalationPortContractRunnerDeps,
        OperatorEscalationPortContractRunnerParams,
        OperatorEscalationPortContractRunnerPayload,
    ) -> OperatorEscalationPortContractFuture<'a>;

pub(super) type InternalCheckCountReturn =
    Result<u32, Box<OperatorEscalationPortContractViolation>>;
pub(super) type InternalCheckUnitReturn = Result<(), Box<OperatorEscalationPortContractViolation>>;
pub(super) type InternalPreparedSubjectReturn =
    Result<PreparedEscalationPortContractSubject, Box<OperatorEscalationPortContractViolation>>;
pub(super) type InternalAlertFingerprintReturn = Result<
    boundary_wrappers::idempotency_primitives::InputFingerprint,
    Box<OperatorEscalationPortContractViolation>,
>;
pub(super) type InternalAlertProductReturn = Result<
    crate::declaration::OperatorEscalationAlertProduct,
    Box<OperatorEscalationPortContractViolation>,
>;
pub(super) type InternalStageKeyReturn = Result<
    boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    Box<OperatorEscalationPortContractViolation>,
>;
pub(super) type InternalFencingTokenReturn = Result<
    boundary_wrappers::idempotency_primitives::FencingToken,
    Box<OperatorEscalationPortContractViolation>,
>;
