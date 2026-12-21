//! Cohesive `dyn`-compatible port-contract clock, fault-injector, and subject-factory traits, [`LifecycleSubstituteSubjectFactory`], and asynchronous four-slot port-contract runner types for [`super`].

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::IdempotencyStorePlanParams;
use idempotency_store_port::port_substitute::IdempotencyStoreSubstituteSubjectFactory;

use crate::call::LifecycleContractRegressionCase;
use crate::declaration::{LifecycleIdentifier, LifecycleMemberDeclaration};
use crate::error::LifecycleError;
use crate::port::ILifecyclePort;
use crate::reconcile::{LifecycleFingerprintCheck, SharedLifecyclePort};

use super::interface_errors::LifecyclePortContractReturn;
use super::interface_identifiers_and_errors::{
    LifecycleHostUnitKey, LifecyclePortContractFaultMode,
};

/// Control parameters for [`ILifecyclePortContractClock::advance_subject_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceLifecycleContractClockParams {
    /// Deterministic virtual-clock delta in Unix milliseconds.
    pub delta_millis: u64,
}

/// Fieldless payload for [`ILifecyclePortContractClock::advance_subject_clock`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceLifecycleContractClockPayload;

/// Direct two-arm return alias for [`ILifecyclePortContractClock::advance_subject_clock`].
pub type AdvanceLifecycleContractClockReturn = Result<u64, Box<LifecycleError>>;

/// Cohesive, dynamically dispatchable subject virtual-clock driver advancing lock TTLs and durable store leases without wall-clock sleeps.
pub trait ILifecyclePortContractClock: Send + Sync {
    /// Advances the prepared subject's clock by `params.delta_millis` and returns the updated Unix timestamp in milliseconds.
    fn advance_subject_clock(
        &self,
        params: AdvanceLifecycleContractClockParams,
        payload: AdvanceLifecycleContractClockPayload,
    ) -> AdvanceLifecycleContractClockReturn;
}

/// Shared dynamically dispatchable [`ILifecyclePortContractClock`] handle.
pub type SharedLifecyclePortContractClock = Arc<dyn ILifecyclePortContractClock>;

/// Control parameters for [`ILifecyclePortContractFaultInjector::apply_subject_fault`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApplyLifecycleContractFaultParams {
    /// Target vendor-neutral [`LifecyclePortContractFaultMode`] to activate.
    pub fault_mode: LifecyclePortContractFaultMode,
}

/// Invocation payload for [`ILifecyclePortContractFaultInjector::apply_subject_fault`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApplyLifecycleContractFaultPayload {
    /// Optional targeted [`LifecycleHostUnitKey`] (used by `WedgedFailedRuntimeForEscalation`; `None` applies across inspected daemon units).
    pub target_unit: Option<LifecycleHostUnitKey>,
}

/// Confirmation returned by [`ILifecyclePortContractFaultInjector::apply_subject_fault`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleContractFaultApplied {
    /// Newly active [`LifecyclePortContractFaultMode`].
    pub active_fault_mode: LifecyclePortContractFaultMode,
}

/// Direct two-arm return alias for [`ILifecyclePortContractFaultInjector::apply_subject_fault`].
pub type ApplyLifecycleContractFaultReturn =
    Result<LifecycleContractFaultApplied, Box<LifecycleError>>;

/// Cohesive, dynamically dispatchable fault injector applied across all eight [`LifecyclePortContractFaultMode`] postures on in-process substitutes and deterministic adapter fixtures.
pub trait ILifecyclePortContractFaultInjector: Send + Sync {
    /// Applies `params.fault_mode` (optionally scoped to `payload.target_unit`) on the prepared subject.
    fn apply_subject_fault(
        &self,
        params: ApplyLifecycleContractFaultParams,
        payload: ApplyLifecycleContractFaultPayload,
    ) -> ApplyLifecycleContractFaultReturn;
}

/// Shared dynamically dispatchable [`ILifecyclePortContractFaultInjector`] handle.
pub type SharedLifecyclePortContractFaultInjector = Arc<dyn ILifecyclePortContractFaultInjector>;

/// Control parameters for [`ILifecyclePortContractSubjectFactory::prepare_lifecycle_contract_subject`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareLifecycleContractSubjectParams {
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
}

/// Fieldless invocation payload for [`ILifecyclePortContractSubjectFactory::prepare_lifecycle_contract_subject`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareLifecycleContractSubjectPayload;

/// Move-only isolated subject bundle returned by [`ILifecyclePortContractSubjectFactory::prepare_lifecycle_contract_subject`].
pub struct PreparedLifecyclePortContractSubject {
    /// Static OS lifecycle member declaration published by the subject under test.
    pub declaration: LifecycleMemberDeclaration,
    /// Uniquely owned primary [`ILifecyclePort`] handle wired into `call_lifecycle`.
    pub call_port: Box<dyn ILifecyclePort>,
    /// Shared primary [`ILifecyclePort`] handle wired into `reconcile_lifecycle`.
    pub shared_port: SharedLifecyclePort,
    /// Competing peer-instance [`ILifecyclePort`] handle sharing the same host kernel for single-instance lock contention tests.
    pub competing_port: Box<dyn ILifecyclePort>,
    /// Registered durable `idempotency-store-port` member table shared with the subject.
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Holder-scoped `idempotency-store-port` call parameters shared with the subject.
    pub store_call_params: IdempotencyStoreCallParams,
    /// Secret-keyed `KMAC256` fingerprinting parameters matching the subject's store custody fingerprints.
    pub fingerprint_check: LifecycleFingerprintCheck,
    /// Starting virtual-clock Unix timestamp in milliseconds.
    pub current_unix_millis: u64,
    /// Virtual clock driver advancing host lock TTLs and backing store leases in lockstep.
    pub clock_driver: SharedLifecyclePortContractClock,
    /// Optional fault injector (`Some` on substitutes and deterministic adapter fixtures; `None` only on out-of-band live OS supervisor runs).
    pub fault_injector: Option<SharedLifecyclePortContractFaultInjector>,
}

/// Direct two-arm return alias for [`ILifecyclePortContractSubjectFactory::prepare_lifecycle_contract_subject`].
pub type PrepareLifecycleContractSubjectReturn =
    Result<PreparedLifecyclePortContractSubject, Box<LifecycleError>>;

/// Cohesive, dynamically dispatchable subject factory preparing isolated virtual-clock-driven lifecycle subjects for [`super::run_lifecycle_port_contract`].
pub trait ILifecyclePortContractSubjectFactory: Send + Sync {
    /// Prepares a fresh isolated [`PreparedLifecyclePortContractSubject`] initialized at `params.initial_unix_millis`.
    fn prepare_lifecycle_contract_subject(
        &self,
        params: PrepareLifecycleContractSubjectParams,
        payload: PrepareLifecycleContractSubjectPayload,
    ) -> PrepareLifecycleContractSubjectReturn;
}

/// Shared dynamically dispatchable [`ILifecyclePortContractSubjectFactory`] handle.
pub type SharedLifecyclePortContractSubjectFactory = Arc<dyn ILifecyclePortContractSubjectFactory>;

/// Fallible constructor parameters validated by [`LifecycleSubstituteSubjectFactory::try_new`].
#[derive(Clone, PartialEq, Eq)]
pub struct LifecycleSubstituteSubjectFactoryConstructorParams {
    /// Static OS lifecycle member declaration shared across prepared substitute subjects.
    pub declaration: LifecycleMemberDeclaration,
    /// Validated `idempotency-store-port` substitute subject factory minting isolated backing stores per check.
    pub store_factory: IdempotencyStoreSubstituteSubjectFactory,
    /// Holder-scoped `idempotency-store-port` plan parameters validated via `accept_idempotency_store_forms`.
    pub store_plan_params: IdempotencyStorePlanParams,
    /// Configured supervisor IPC deadline ceiling (`MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS`).
    pub configured_deadline_millis: u64,
    /// Secret-keyed `KMAC256` fingerprinting parameters validated for key and context bounds.
    pub fingerprint_check: LifecycleFingerprintCheck,
}

/// Validated subject factory constructing isolated [`super::LifecyclePortSubstitute`] and competing peer handles per port-contract check.
#[derive(Clone, PartialEq, Eq)]
pub struct LifecycleSubstituteSubjectFactory {
    pub(super) declaration: LifecycleMemberDeclaration,
    pub(super) store_factory: IdempotencyStoreSubstituteSubjectFactory,
    pub(super) store_plan_params: IdempotencyStorePlanParams,
    pub(super) configured_deadline_millis: u64,
    pub(super) fingerprint_check: LifecycleFingerprintCheck,
}

/// Collaborator dependencies for [`super::run_lifecycle_port_contract`].
#[derive(Clone)]
pub struct LifecyclePortContractDeps {
    /// Subject factory constructing isolated virtual-clock-driven lifecycle subjects per check.
    pub subject_factory: SharedLifecyclePortContractSubjectFactory,
}

/// Parameters governing [`super::run_lifecycle_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecyclePortContractParams {
    /// ChaCha-seeded `proptest` sample count executed per accepted form (`1..=MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM`).
    pub cases_per_form: u32,
    /// Starting virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
    /// When `true`, refuses prepared subjects whose `fault_injector` is `None`.
    pub require_fault_injection: bool,
}

/// Seed and persisted regression fixtures supplied to [`super::run_lifecycle_port_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecyclePortContractPayload {
    /// Deterministic `32`-byte `ChaCha` seed driving `proptest` generation.
    pub seed: [u8; 32],
    /// Persisted regression fixtures replayed ahead of seeded `proptest` runs.
    pub regression_cases: Vec<LifecycleContractRegressionCase>,
}

/// Verification summary returned by [`super::run_lifecycle_port_contract`] when all applicable checks pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecyclePortContractReport {
    /// Verified OS lifecycle member identifier reported by the subject declaration.
    pub member: LifecycleIdentifier,
    /// Number of closed [`super::LifecyclePortContractCheck`] checks executed and verified.
    pub verified_check_count: u16,
    /// Total deterministic and seeded contract cases verified across all executed checks.
    pub verified_case_count: usize,
}

/// Heap-allocated `Send` future returned by [`super::run_lifecycle_port_contract`].
pub type LifecyclePortContractFuture<'a> =
    Pin<Box<dyn Future<Output = LifecyclePortContractReturn> + Send + 'a>>;

/// Standalone asynchronous four-slot function-pointer signature implemented by [`super::run_lifecycle_port_contract`].
pub type LifecyclePortContractFn = for<'a> fn(
    &'a LifecyclePortContractDeps,
    LifecyclePortContractParams,
    LifecyclePortContractPayload,
) -> LifecyclePortContractFuture<'a>;
