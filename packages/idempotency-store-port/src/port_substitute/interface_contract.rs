//! Cohesive `dyn`-compatible port-contract clock and subject-factory traits, [`IdempotencyStoreSubstituteSubjectFactory`], four-slot runner types, and internal helper return aliases for [`super`].

use std::num::NonZeroU64;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::call::IdempotencyStoreRegisteredMember;
use crate::declaration::{
    IdempotencyNamespace, IdempotencyStoreDeclaration, IdempotencyStoreIdentifier,
    SingleUseCustodySlot,
};
use crate::error::OperationScopedReceiptSlot;

use super::interface_identifiers_and_errors::{
    AdvancePortContractClockReturn, IdempotencyStorePortContractRunnerReturn,
    IdempotencyStorePortContractViolation, IdempotencyStoreSubstituteMemberError,
    PreparePortContractSubjectReturn,
};
use super::interface_substitute::PersistedCustodySlot;

/// Control parameters for [`IIdempotencyStorePortContractClock::advance_subject_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvancePortContractClockParams {
    /// Deterministic virtual-clock delta in Unix milliseconds.
    pub delta_millis: u64,
}

/// Fieldless invocation payload for [`IIdempotencyStorePortContractClock::advance_subject_clock`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvancePortContractClockPayload;

/// Cohesive, dynamically dispatchable subject virtual-clock driver advancing lease and retention windows without wall-clock sleeps.
pub trait IIdempotencyStorePortContractClock: Send + Sync {
    /// Advances the prepared subject's clock by `params.delta_millis` and returns the updated Unix timestamp in milliseconds.
    fn advance_subject_clock(
        &self,
        params: AdvancePortContractClockParams,
        payload: AdvancePortContractClockPayload,
    ) -> AdvancePortContractClockReturn;
}

/// Shared dynamically dispatchable [`IIdempotencyStorePortContractClock`] handle.
pub type SharedIdempotencyStorePortContractClock = Arc<dyn IIdempotencyStorePortContractClock>;

/// Control parameters for [`IIdempotencyStorePortContractSubjectFactory::prepare_port_contract_subject`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PreparePortContractSubjectParams {
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
    /// Optional holder namespace confining the prepared subject handle.
    pub confined_namespace: Option<IdempotencyNamespace>,
}

/// Fieldless invocation payload for [`IIdempotencyStorePortContractSubjectFactory::prepare_port_contract_subject`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PreparePortContractSubjectPayload;

/// Fresh isolated port-contract subject pairing its registered member, starting timestamp, and virtual clock driver.
#[derive(Clone)]
pub struct PreparedPortContractSubject {
    /// Isolated registered store member and declaration under test.
    pub registered_member: IdempotencyStoreRegisteredMember,
    /// Starting virtual-clock Unix timestamp in milliseconds.
    pub current_unix_millis: u64,
    /// Virtual clock driver governing lease expiry and retention purge boundaries for `registered_member`.
    pub clock_driver: SharedIdempotencyStorePortContractClock,
}

/// Cohesive, dynamically dispatchable subject factory preparing isolated virtual-clock-driven subjects for [`super::run_idempotency_store_port_contract`].
pub trait IIdempotencyStorePortContractSubjectFactory: Send + Sync {
    /// Prepares a fresh isolated [`PreparedPortContractSubject`] initialized at `params.initial_unix_millis` and `params.confined_namespace`.
    fn prepare_port_contract_subject(
        &self,
        params: PreparePortContractSubjectParams,
        payload: PreparePortContractSubjectPayload,
    ) -> PreparePortContractSubjectReturn;
}

/// Shared dynamically dispatchable [`IIdempotencyStorePortContractSubjectFactory`] handle.
pub type SharedIdempotencyStorePortContractSubjectFactory =
    Arc<dyn IIdempotencyStorePortContractSubjectFactory>;

/// Constructor parameters for [`IdempotencyStoreSubstituteSubjectFactory::try_new`].
#[derive(Clone, PartialEq, Eq)]
pub struct IdempotencyStoreSubstituteSubjectFactoryConstructorParams {
    /// Store capability and bound declaration shared across prepared substitute subjects.
    pub declaration: IdempotencyStoreDeclaration,
    /// Default initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`) for baseline contract subjects.
    pub default_initial_unix_millis: u64,
    /// Non-zero `32`-byte `SecretFormDescriptor::WrappingKey` authenticating and encrypting at-rest custody slots.
    pub wrapping_key: SecretWrapper,
}

/// Validated subject factory constructing isolated [`super::IdempotencyStorePortSubstitute`] instances for both `crate::call` and `port_substitute` contract runners.
#[derive(Clone, PartialEq, Eq)]
pub struct IdempotencyStoreSubstituteSubjectFactory {
    pub(super) declaration: IdempotencyStoreDeclaration,
    pub(super) default_initial_unix_millis: NonZeroU64,
    pub(super) wrapping_key: SecretWrapper,
}

/// Collaborator dependencies for [`super::run_idempotency_store_port_contract`].
#[derive(Clone)]
pub struct IdempotencyStorePortContractRunnerDeps {
    /// Subject factory constructing isolated virtual-clock-driven store subjects per check.
    pub subject_factory: SharedIdempotencyStorePortContractSubjectFactory,
}

/// Deterministic seed, sample-count, and starting-clock parameters for [`super::run_idempotency_store_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyStorePortContractRunnerParams {
    /// `32`-byte `ChaCha` PRNG seed driving deterministic `proptest` sample generation.
    pub seed: [u8; 32],
    /// Generated `proptest` cases executed per operation (`>= 1`).
    pub generated_cases_per_operation: u16,
    /// Starting virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
}

/// Fieldless invocation payload for [`super::run_idempotency_store_port_contract`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyStorePortContractRunnerPayload;

/// Summary report returned when all ten [`super::IdempotencyStorePortContractCheck`] checks pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyStorePortContractReport {
    /// Store adapter member identifier reported by the subject's [`IdempotencyStoreDeclaration`].
    pub member_identifier: IdempotencyStoreIdentifier,
    /// Number of closed [`super::IdempotencyStorePortContractCheck`] checks verified (`10`).
    pub verified_check_count: u16,
    /// Total deterministic and seeded cases verified across all ten checks.
    pub verified_case_count: u32,
}

/// Standalone four-slot function pointer signature implemented by [`super::run_idempotency_store_port_contract`].
pub type RunIdempotencyStorePortContractFn = fn(
    &IdempotencyStorePortContractRunnerDeps,
    IdempotencyStorePortContractRunnerParams,
    IdempotencyStorePortContractRunnerPayload,
) -> IdempotencyStorePortContractRunnerReturn;

pub(super) struct PersistedCustodyBatch {
    pub(super) persisted_slots: Vec<PersistedCustodySlot>,
    pub(super) confirmations: Vec<crate::port::CustodyCommitConfirmation>,
}

pub(super) type InternalEnvelopeCheckReturn = Result<(), OperationScopedReceiptSlot>;
pub(super) type InternalCustodyPersistReturn =
    Result<PersistedCustodyBatch, IdempotencyStoreSubstituteMemberError>;
pub(super) type InternalCustodyDecodeReturn =
    Result<SingleUseCustodySlot, IdempotencyStoreSubstituteMemberError>;
pub(super) type InternalBytesDecodeReturn = Result<Vec<u8>, IdempotencyStoreSubstituteMemberError>;
pub(super) type InternalPortCheckReturn = Result<u32, IdempotencyStorePortContractViolation>;
pub(super) type InternalPortUnitCheckReturn = Result<(), IdempotencyStorePortContractViolation>;
pub(super) type InternalPortOutputReturn =
    Result<crate::port::IdempotencyStoreOutput, IdempotencyStorePortContractViolation>;
pub(super) type InternalPreparedSubjectReturn =
    Result<PreparedPortContractSubject, IdempotencyStorePortContractViolation>;
pub(super) type InternalClockAdvanceReturn = Result<u64, IdempotencyStorePortContractViolation>;
pub(super) type InternalPortErrorReturn =
    Result<crate::error::IdempotencyStoreError, IdempotencyStorePortContractViolation>;
