//! Reusable `test-support` producer-contract and consumer-contract check identifiers, subjects, four-slot types,
//! errors, return aliases, and `Send` future aliases for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};

use crate::declaration::{
    SingleUseCheckpointTicketView, SingleUseStorageCheckpointTicket, StorageCheckpointForm,
    StorageCheckpointRequestProduct, StorageDeclaration, StorageIdentifier, StoragePlanParams,
    StorageTableSchemaForm, StorageTransactionForm, StorageTransactionRequestProduct,
};
use crate::error::{StorageSingleUseInput, StorageUnconsumedInputs};
use crate::port::StoragePayload;

use super::interface::{StorageCallDeps, StorageRegisteredMember};

/// Maximum seeded `proptest` cases permitted per accepted or malformed form in [`super::run_storage_producer_contract`]
/// and [`super::run_storage_consumer_contract`] (`64`).
pub const MAX_CONTRACT_CASES_PER_FORM: u32 = 64;

/// Closed check identifier enumerating all three producer-contract invariants verified by [`super::run_storage_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageProducerContractCheck {
    /// Every accepted [`StorageTransactionForm`] emits a [`crate::declaration::StorageTransactionResponseProduct`] passing `decode_receipt` under the `result_form` computed by `accept_storage_forms`.
    AcceptedTransactionForm,
    /// Every accepted [`StorageCheckpointForm`] emits a [`crate::declaration::StorageCheckpointResponseProduct`] passing `decode_receipt` (or `ValueRefusal` with single-use recovery when unstageable).
    AcceptedCheckpointForm,
    /// Stageable mutating `Fresh` and `ResumeByKey` replays under identical `StageIdempotencyKey` emit identical valid `StorageOutput` receipts.
    DeterministicIdempotentReplay,
}

/// Closed form-descriptor subject under verification in [`super::run_storage_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageProducerContractSubject {
    /// Transaction-request form subject.
    Transaction(StorageTransactionForm),
    /// Checkpoint-request form subject.
    Checkpoint(StorageCheckpointForm),
}

/// Collaborator registry dependency slot for [`super::run_storage_producer_contract`].
#[derive(Clone, Debug)]
pub struct StorageProducerContractDeps {
    /// Validated [`StorageCallDeps`] registry holding the target storage member under test.
    pub call_deps: StorageCallDeps,
}

/// Target member selection, RNG seed, and per-form sample bound for [`super::run_storage_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageProducerContractParams {
    /// Target [`StorageIdentifier`] member inside [`StorageProducerContractDeps::call_deps`].
    pub identifier: StorageIdentifier,
    /// Deterministic `64`-bit base seed driving ChaCha `proptest` generation.
    pub seed: u64,
    /// Number of seeded cases executed per form (`1..=MAX_CONTRACT_CASES_PER_FORM`).
    pub cases_per_form: u32,
}

/// Reproducible minimal failing regression coordinates replayed ahead of seeded draws in [`super::run_storage_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageProducerContractRegressionCase {
    /// Closed producer-contract check to replay.
    pub check: StorageProducerContractCheck,
    /// Closed transaction or checkpoint form subject to replay.
    pub subject: StorageProducerContractSubject,
    /// Deterministic sample seed reproducing the failing `ValueTree`.
    pub sample_seed: u64,
    /// Zero-based sample index within `check` and `subject`.
    pub case_index: u32,
}

/// Persisted regression replay payload passed to [`super::run_storage_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageProducerContractPayload {
    /// Persisted regression cases replayed ahead of new seeded samples.
    pub regression_cases: Vec<StorageProducerContractRegressionCase>,
}

/// Success summary returned by [`super::run_storage_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageProducerContractSuccessReturn {
    /// Total count of replayed regression cases and seeded form cases verified (`usize::saturating_add`).
    pub cases_verified: usize,
}

/// Secret-free typed failure returned by [`super::run_storage_producer_contract`] (`Send + Sync + 'static`, zero `Arc` or `Rc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageProducerContractError {
    /// `params.cases_per_form` lay outside `1..=MAX_CONTRACT_CASES_PER_FORM`.
    InvalidCasesPerForm {
        /// Supplied `cases_per_form` value (`0` or `> MAX_CONTRACT_CASES_PER_FORM`).
        cases_per_form: u32,
        /// Maximum permitted `cases_per_form` ([`MAX_CONTRACT_CASES_PER_FORM`]).
        max_cases_per_form: u32,
    },
    /// `params.identifier` was absent from `deps.call_deps`.
    UnselectedMember {
        /// Unregistered [`StorageIdentifier`].
        identifier: StorageIdentifier,
    },
    /// Target storage member violated a producer-contract invariant.
    ContractViolation {
        /// Violated [`StorageProducerContractCheck`].
        check: StorageProducerContractCheck,
        /// Form-descriptor subject under which the violation occurred.
        subject: StorageProducerContractSubject,
        /// Secret-free diagnostic explanation of the discrepancy.
        detail: String,
        /// Minimized reproducible [`StorageProducerContractRegressionCase`] persisted for replay.
        minimized_regression_case: StorageProducerContractRegressionCase,
    },
}

/// Direct two-arm outcome returned by [`super::run_storage_producer_contract`].
pub type StorageProducerContractReturn =
    Result<StorageProducerContractSuccessReturn, StorageProducerContractError>;

/// Heap-allocated `Send` future returned by [`super::run_storage_producer_contract`].
pub type StorageProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = StorageProducerContractReturn> + Send + 'a>>;

/// Higher-ranked function signature alias for [`super::run_storage_producer_contract`] and `mock_run_storage_producer_contract`.
pub type StorageProducerContractFn = for<'a> fn(
    &'a StorageProducerContractDeps,
    StorageProducerContractParams,
    StorageProducerContractPayload,
) -> StorageProducerContractFuture<'a>;

/// Closed check identifier enumerating all four consumer-contract invariants verified by [`super::run_storage_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageConsumerContractCheck {
    /// Every accepted form and non-secret related multi-input combination succeeds across direct `IStoragePort::invoke` and `call_storage` (with empty attachments on `ReadSnapshot`, or `ValueRefusal` with single-use recovery when unstageable).
    AcceptedFormsAndMultiInputCombinationsSucceed,
    /// Every unaccepted closed form variant and cross-slot, cross-domain, `SagaRun`-scope, or invalid `ResumeByKey` case is refused across direct `IStoragePort::invoke` and `call_storage`.
    UnacceptedClosedFormVariantsRefused,
    /// Every admitted declared bound succeeds and every just-out-of-bounds value is refused across direct `IStoragePort::invoke` and `call_storage`.
    DeclaredBoundsAdmittedAndOutOfBoundsRefused,
    /// Shrinking malformed encodings, contradicting `CompareAndSwapRecord` preconditions, secret-bearing transaction attachments, non-empty `ReadSnapshot` attachments, and unseeded checkpoints fail with `ValueRefusal` and intact single-use move recovery.
    MalformedEncodingsRefusedWithSingleUseRecovery,
}

/// Closed form-descriptor subject under verification in [`super::run_storage_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageConsumerContractSubject {
    /// Table-schema form subject.
    TableSchema(StorageTableSchemaForm),
    /// Transaction-request form subject.
    Transaction(StorageTransactionForm),
    /// Checkpoint-request form subject.
    Checkpoint(StorageCheckpointForm),
}

/// Collaborator registry dependency slot for [`super::run_storage_consumer_contract`].
#[derive(Clone, Debug)]
pub struct StorageConsumerContractDeps {
    /// Validated [`StorageCallDeps`] registry holding the target storage member under test.
    pub call_deps: StorageCallDeps,
}

/// Target member selection, RNG seed, and per-form sample bound for [`super::run_storage_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageConsumerContractParams {
    /// Target [`StorageIdentifier`] member inside [`StorageConsumerContractDeps::call_deps`].
    pub identifier: StorageIdentifier,
    /// Deterministic `64`-bit base seed driving ChaCha `proptest` generation.
    pub seed: u64,
    /// Number of seeded cases executed per form (`1..=MAX_CONTRACT_CASES_PER_FORM`).
    pub cases_per_form: u32,
}

/// Reproducible minimal failing regression coordinates replayed ahead of seeded draws in [`super::run_storage_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageConsumerContractRegressionCase {
    /// Closed consumer-contract check to replay.
    pub check: StorageConsumerContractCheck,
    /// Closed table-schema, transaction, or checkpoint form subject to replay.
    pub subject: StorageConsumerContractSubject,
    /// Deterministic sample seed reproducing the failing `ValueTree`.
    pub sample_seed: u64,
    /// Zero-based sample index within `check` and `subject`.
    pub case_index: u32,
}

/// Persisted regression replay payload passed to [`super::run_storage_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageConsumerContractPayload {
    /// Persisted regression cases replayed ahead of new seeded samples.
    pub regression_cases: Vec<StorageConsumerContractRegressionCase>,
}

/// Success summary returned by [`super::run_storage_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageConsumerContractSuccessReturn {
    /// Total count of replayed regression cases and consumer-contract checks verified (`usize::saturating_add`).
    pub cases_verified: usize,
}

/// Secret-free typed failure returned by [`super::run_storage_consumer_contract`] (`Send + Sync + 'static`, zero `Arc` or `Rc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageConsumerContractError {
    /// `params.cases_per_form` lay outside `1..=MAX_CONTRACT_CASES_PER_FORM`.
    InvalidCasesPerForm {
        /// Supplied `cases_per_form` value (`0` or `> MAX_CONTRACT_CASES_PER_FORM`).
        cases_per_form: u32,
        /// Maximum permitted `cases_per_form` ([`MAX_CONTRACT_CASES_PER_FORM`]).
        max_cases_per_form: u32,
    },
    /// `params.identifier` was absent from `deps.call_deps`.
    UnselectedMember {
        /// Unregistered [`StorageIdentifier`].
        identifier: StorageIdentifier,
    },
    /// Target storage member violated a consumer-contract invariant.
    ContractViolation {
        /// Violated [`StorageConsumerContractCheck`].
        check: StorageConsumerContractCheck,
        /// Form-descriptor subject under which the violation occurred.
        subject: StorageConsumerContractSubject,
        /// Secret-free diagnostic explanation of the discrepancy.
        detail: String,
        /// Minimized reproducible [`StorageConsumerContractRegressionCase`] persisted for replay.
        minimized_regression_case: StorageConsumerContractRegressionCase,
    },
}

/// Direct two-arm outcome returned by [`super::run_storage_consumer_contract`].
pub type StorageConsumerContractReturn =
    Result<StorageConsumerContractSuccessReturn, StorageConsumerContractError>;

/// Heap-allocated `Send` future returned by [`super::run_storage_consumer_contract`].
pub type StorageConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = StorageConsumerContractReturn> + Send + 'a>>;

/// Higher-ranked function signature alias for [`super::run_storage_consumer_contract`] and `mock_run_storage_consumer_contract`.
pub type StorageConsumerContractFn = for<'a> fn(
    &'a StorageConsumerContractDeps,
    StorageConsumerContractParams,
    StorageConsumerContractPayload,
) -> StorageConsumerContractFuture<'a>;

pub(super) type InternalContractStepReturn = Result<(), String>;
pub(super) type InternalProducerUnitReturn = Result<(), StorageProducerContractError>;
pub(super) type InternalConsumerUnitReturn = Result<(), StorageConsumerContractError>;
pub(super) type InternalNormalizedTxReturn = Result<NormalizedTransactionInvocation, String>;
pub(super) type InternalNormalizedCpReturn = Result<NormalizedCheckpointInvocation, String>;
pub(super) type InternalTxProductDrawReturn = Result<StorageTransactionRequestProduct, String>;
pub(super) type InternalCpProductDrawReturn = Result<StorageCheckpointRequestProduct, String>;
pub(super) type InternalTicketDrawReturn = Result<SingleUseStorageCheckpointTicket, String>;
pub(super) type InternalStageKeyDrawReturn = Result<StageIdempotencyKey, String>;
pub(super) type InternalFencingTokenDrawReturn = Result<FencingToken, String>;
pub(super) type InternalFingerprintDrawReturn = Result<InputFingerprint, String>;
pub(super) type InternalPlanDrawReturn = Result<StoragePlanParams, String>;
pub(super) type InternalSingleUseVecDrawReturn = Result<Vec<StorageSingleUseInput>, String>;
pub(super) type InternalUnconsumedDrawReturn = Result<StorageUnconsumedInputs, String>;
pub(super) type InternalOptionalDrawReturn<T> = Result<Option<T>, String>;
pub(super) type InternalValidTxFrameReturn = Result<ValidTransactionFrame, String>;
pub(super) type InternalPayloadReturn = Result<StoragePayload, String>;
pub(super) type InternalCoherentUnacceptedTxReturn = Result<CoherentUnacceptedTxInvocation, String>;

pub(super) struct ValidTransactionFrame {
    pub(super) request: StorageTransactionRequestProduct,
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) fencing_token: Option<FencingToken>,
    pub(super) input_fingerprint: Option<InputFingerprint>,
}

pub(super) struct ExpectedRefusalCheck {
    pub(super) leg: ConsumerExecutionLeg,
    pub(super) plan: StoragePlanParams,
    pub(super) payload: StoragePayload,
    pub(super) expected_recovered: Vec<StorageSingleUseInput>,
    pub(super) accepted_detail: String,
    pub(super) recovery_detail: String,
}

pub(super) struct CoherentUnacceptedTxInvocation {
    pub(super) payload: StoragePayload,
    pub(super) expected_recovered: Vec<StorageSingleUseInput>,
}

#[derive(Clone, Copy)]
pub(super) struct ProducerCaseTarget<'a> {
    pub(super) call_deps: &'a StorageCallDeps,
    pub(super) identifier: StorageIdentifier,
    pub(super) declaration: &'a StorageDeclaration,
}

#[derive(Clone, Copy)]
pub(super) struct ProducerCaseCoordinates {
    pub(super) check: StorageProducerContractCheck,
    pub(super) subject: StorageProducerContractSubject,
    pub(super) sample_seed: u64,
    pub(super) case_index: u32,
}

#[derive(Clone, Copy)]
pub(super) struct ConsumerCaseTarget<'a> {
    pub(super) call_deps: &'a StorageCallDeps,
    pub(super) identifier: StorageIdentifier,
    pub(super) member: &'a StorageRegisteredMember,
}

#[derive(Clone, Copy)]
pub(super) struct ConsumerCaseCoordinates {
    pub(super) check: StorageConsumerContractCheck,
    pub(super) subject: StorageConsumerContractSubject,
    pub(super) sample_seed: u64,
    pub(super) case_index: u32,
}

#[derive(Clone, Copy)]
pub(super) struct SampleDrawCoordinates<'a> {
    pub(super) sample_seed: u64,
    pub(super) case_index: u32,
    pub(super) decisions: &'a [bool],
}

pub(super) struct RefusalRecoveryAssertionParams<'a> {
    pub(super) leg: ConsumerExecutionLeg,
    pub(super) plan_params: StoragePlanParams,
    pub(super) payload: StoragePayload,
    pub(super) expected_recovered: Vec<StorageSingleUseInput>,
    pub(super) context_label: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum ConsumerExecutionLeg {
    DirectPort,
    FamilyCall,
}

impl ConsumerExecutionLeg {
    pub(super) const ALL: [Self; 2] = [Self::DirectPort, Self::FamilyCall];

    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::DirectPort => "direct_port_invoke",
            Self::FamilyCall => "family_call_storage",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct ContractCallCursor {
    pub(super) base_seed: u64,
    pub(super) next_call_ordinal: u64,
    pub(super) next_checkpoint_ordinal: u64,
    pub(super) current_fencing_token: FencingToken,
}

#[derive(Clone, Debug)]
pub(super) struct NormalizedTransactionInvocation {
    pub(super) plan_params: StoragePlanParams,
    pub(super) prerequisite_request: Option<StorageTransactionRequestProduct>,
    pub(super) prerequisite_idempotency_key: Option<StageIdempotencyKey>,
    pub(super) prerequisite_fencing_token: Option<FencingToken>,
    pub(super) prerequisite_fingerprint: Option<InputFingerprint>,
    pub(super) target_request: StorageTransactionRequestProduct,
    pub(super) target_idempotency_key: StageIdempotencyKey,
    pub(super) target_fencing_token: Option<FencingToken>,
    pub(super) target_fingerprint: Option<InputFingerprint>,
}

#[derive(Clone, Debug)]
pub(super) struct NormalizedCheckpointInvocation {
    pub(super) prerequisite_form: Option<StorageCheckpointForm>,
    pub(super) prerequisite_accepted: bool,
    pub(super) prerequisite_plan: Option<StoragePlanParams>,
    pub(super) prerequisite_request: Option<StorageCheckpointRequestProduct>,
    pub(super) prerequisite_ticket_view: Option<SingleUseCheckpointTicketView>,
    pub(super) prerequisite_idempotency_key: Option<StageIdempotencyKey>,
    pub(super) prerequisite_fencing_token: Option<FencingToken>,
    pub(super) prerequisite_fingerprint: Option<InputFingerprint>,
    pub(super) target_plan: StoragePlanParams,
    pub(super) target_request: StorageCheckpointRequestProduct,
    pub(super) target_ticket_view: Option<SingleUseCheckpointTicketView>,
    pub(super) target_idempotency_key: StageIdempotencyKey,
    pub(super) target_fencing_token: Option<FencingToken>,
    pub(super) target_fingerprint: InputFingerprint,
}
