//! `test-support` subject-factory trait, closed suite and output-conformance identifiers, contract-runner input/report structs, and typed violation enum for [`super`].

use std::sync::Arc;

use crate::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, SingleUseCustodySlotForm,
};
use crate::error::IdempotencyStoreError;

use super::interface::IdempotencyStoreRegisteredMember;

/// Fieldless control parameter struct for [`IIdempotencyStoreContractSubjectFactory::prepare_registered_member`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareRegisteredMemberParams;

/// Fieldless payload struct for [`IIdempotencyStoreContractSubjectFactory::prepare_registered_member`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareRegisteredMemberPayload;

/// Direct two-arm return alias for [`IIdempotencyStoreContractSubjectFactory::prepare_registered_member`].
pub type PrepareRegisteredMemberReturn =
    Result<IdempotencyStoreRegisteredMember, IdempotencyStoreError>;

/// Object-safe subject factory constructing a fresh isolated [`IdempotencyStoreRegisteredMember`] per contract sample without leaking concrete or adapter types.
pub trait IIdempotencyStoreContractSubjectFactory: Send + Sync {
    /// Prepares an isolated durable idempotency-store member paired with its [`crate::declaration::IdempotencyStoreDeclaration`].
    fn prepare_registered_member(
        &self,
        params: PrepareRegisteredMemberParams,
        payload: PrepareRegisteredMemberPayload,
    ) -> PrepareRegisteredMemberReturn;
}

/// Shared dynamically dispatchable [`IIdempotencyStoreContractSubjectFactory`] handle.
pub type SharedIdempotencyStoreContractSubjectFactory =
    Arc<dyn IIdempotencyStoreContractSubjectFactory>;

/// Closed contract-runner suite identifier distinguishing producer and consumer contract suites.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyStoreContractKind {
    /// Producer contract suite verifying emitted [`crate::port::IdempotencyStoreOutput`] conformance across all eight operations.
    Producer,
    /// Consumer contract suite verifying accepted combinations, unaccepted descriptor refusals, bound edges, malformed encodings, and single-use move recovery.
    Consumer,
}

/// Closed emitted-output conformance check identifier reported inside [`IdempotencyStoreContractViolation::EmittedOutputConformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyStoreOutputConformanceCheck {
    /// Emitted [`crate::port::IdempotencyStoreOutput`] arm matches the requested [`IdempotencyStoreOperationKind`].
    VariantMatchesOperation,
    /// Embedded [`crate::declaration::IdempotencyStoreOutputForm`] equals the form returned by [`crate::acceptance::accept_idempotency_store_forms`].
    OutputFormMatchesAccepted,
    /// Emitted stage key, fencing token, and deadline timestamps satisfy causal and monotonic grant invariants.
    StageKeyAndFencingTokenConsistent,
    /// Custody commit confirmations and settled output slot claim statuses are strictly ascending by `slot_index` and match declared slots.
    AscendingSlotConfirmationsAndStatuses,
    /// Checkpointed [`crate::declaration::SagaRunProgressRecord`] matches run key, fencing token, and unsettled-vs-terminal deadline invariants.
    SagaCheckpointProgressConsistent,
    /// Listed lapsed records match `table_kind`, obey `batch_limit`, ascend strictly by key, and carry a consistent `next_cursor`.
    ScanOrderingCursorAndBatchBounds,
    /// Purged expired record count matches `table_kind` and stays within `batch_limit`.
    PurgeCountsWithinBatchCeiling,
}

/// Collaborator dependencies for [`super::run_idempotency_store_producer_contract`] and [`super::run_idempotency_store_consumer_contract`].
#[derive(Clone)]
pub struct IdempotencyStoreContractRunnerDeps {
    /// Subject factory constructing a fresh isolated [`IdempotencyStoreRegisteredMember`] per sample.
    pub subject_factory: SharedIdempotencyStoreContractSubjectFactory,
}

/// Deterministic seed and sample-count parameters for [`super::run_idempotency_store_producer_contract`] and [`super::run_idempotency_store_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyStoreContractRunnerParams {
    /// `32`-byte `ChaCha` PRNG seed driving deterministic `proptest` sample generation.
    pub seed: [u8; 32],
    /// Generated `proptest` cases executed per operation (`>= 1`).
    pub generated_cases_per_operation: u16,
}

/// Fieldless invocation payload for [`super::run_idempotency_store_producer_contract`] and [`super::run_idempotency_store_consumer_contract`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyStoreContractRunnerPayload;

/// Summary report returned on clean completion of [`super::run_idempotency_store_producer_contract`] or [`super::run_idempotency_store_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyStoreContractReport {
    /// Executed contract suite (`Producer` or `Consumer`).
    pub contract_kind: IdempotencyStoreContractKind,
    /// Member identifier reported by the subject's [`crate::declaration::IdempotencyStoreDeclaration`].
    pub member_identifier: IdempotencyStoreIdentifier,
    /// Total deterministic and seeded cases verified during the run.
    pub verified_case_count: u32,
}

/// Secret-free typed failure returned when a subject violates [`super::run_idempotency_store_producer_contract`] or [`super::run_idempotency_store_consumer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub enum IdempotencyStoreContractViolation {
    /// `params.generated_cases_per_operation` was configured as `0`.
    ZeroGeneratedCasesConfigured,
    /// Subject factory failed to construct an isolated [`IdempotencyStoreRegisteredMember`].
    SubjectPreparation {
        /// Contract suite during which preparation failed.
        contract_kind: IdempotencyStoreContractKind,
        /// Underlying [`IdempotencyStoreError`] preserved intact.
        source: Box<IdempotencyStoreError>,
    },
    /// Valid contract case unexpectedly returned an [`IdempotencyStoreError`].
    IdempotencyStoreCall {
        /// Contract suite during which the valid call failed.
        contract_kind: IdempotencyStoreContractKind,
        /// Underlying [`IdempotencyStoreError`] preserved intact.
        source: Box<IdempotencyStoreError>,
    },
    /// Invalid or settled-failure replay case failed to return the expected `ValueRefusal` error.
    ExpectedValueRefusalMissing {
        /// Contract suite observing the missing refusal.
        contract_kind: IdempotencyStoreContractKind,
        /// Store operation kind on which the refusal was expected.
        operation_kind: IdempotencyStoreOperationKind,
    },
    /// Emitted [`crate::port::IdempotencyStoreOutput`] violated an [`IdempotencyStoreOutputConformanceCheck`] invariant.
    EmittedOutputConformance {
        /// Store operation kind whose output failed conformance.
        operation_kind: IdempotencyStoreOperationKind,
        /// Specific output conformance invariant that failed.
        check: IdempotencyStoreOutputConformanceCheck,
    },
    /// Unconsumed or `NoEffectObserved`-released single-use slot count disagreed with the expected count.
    SingleUseRecoveryConformance {
        /// Store operation kind whose single-use recovery count disagreed.
        operation_kind: IdempotencyStoreOperationKind,
        /// Expected unconsumed or released single-use slot count.
        expected_slots: usize,
        /// Actual recovered or released single-use slot count.
        actual_slots: usize,
    },
    /// Claimed, released, or recovered single-use product failed its owning package's `decode_receipt` or `inspect_for_receipt` conformance check.
    ReceiptDecoderConformance {
        /// Store operation kind whose single-use product failed receipt decoding.
        operation_kind: IdempotencyStoreOperationKind,
        /// Closed single-use custody slot form descriptor that failed receipt decoding.
        slot_form: SingleUseCustodySlotForm,
    },
}

/// Direct two-arm return alias for [`super::run_idempotency_store_producer_contract`] and [`super::run_idempotency_store_consumer_contract`].
pub type IdempotencyStoreContractRunnerReturn =
    Result<IdempotencyStoreContractReport, IdempotencyStoreContractViolation>;

/// Standalone contract-runner function pointer signature implemented by [`super::run_idempotency_store_producer_contract`] and [`super::run_idempotency_store_consumer_contract`].
pub type RunIdempotencyStoreContractFn = fn(
    &IdempotencyStoreContractRunnerDeps,
    IdempotencyStoreContractRunnerParams,
    IdempotencyStoreContractRunnerPayload,
) -> IdempotencyStoreContractRunnerReturn;

pub(super) type InternalContractCheckReturn = Result<(), IdempotencyStoreContractViolation>;
pub(super) type InternalSubjectMemberReturn =
    Result<IdempotencyStoreRegisteredMember, IdempotencyStoreContractViolation>;
pub(super) type InternalContractOutputReturn =
    Result<crate::port::IdempotencyStoreOutput, IdempotencyStoreContractViolation>;
pub(super) type InternalContractFencingReturn = Result<
    boundary_wrappers::idempotency_primitives::FencingToken,
    IdempotencyStoreContractViolation,
>;
pub(super) type InternalContractCaseCountReturn = Result<u32, IdempotencyStoreContractViolation>;
pub(super) type InternalBoxedStrategy<T> = proptest::strategy::BoxedStrategy<T>;
