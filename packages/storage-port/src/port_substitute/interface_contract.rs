//! Reusable storage port-contract runner check identifiers, subjects, four-slot types, return/error/future aliases,
//! and internal contract-runner helper types for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};

use crate::call::{StorageCallDeps, StorageRegisteredMember};
use crate::declaration::{
    SingleUseStorageCheckpointTicket, StorageCheckpointForm, StorageCheckpointRequestProduct,
    StorageIdentifier, StorageKeyedRecordEntryView, StoragePlanParams, StorageRootIdentifier,
    StorageSchemaVersion, StorageTableSchemaForm, StorageTransactionForm,
    StorageTransactionRequestProduct,
};
use crate::error::{StorageSingleUseInput, StorageUnconsumedInputs};
use crate::port::StoragePayload;

/// Maximum seeded `proptest` cases permitted per form in [`super::run_storage_port_contract`] (`64`, aligned with
/// [`crate::call::MAX_CONTRACT_CASES_PER_FORM`]).
pub const MAX_PORT_CONTRACT_CASES_PER_FORM: u32 = 64;

/// Closed check identifier enumerating all five transactional, fencing, checkpoint, and custody invariants verified by
/// [`super::run_storage_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StoragePortContractCheck {
    /// Point `GetByKey`, bounded `RangeScan`, `UpsertRecord`, `CompareAndSwapRecord`, `DeleteByKey`, strictly ascending
    /// `canonical_sort_bytes()` ordering, and `SW-05` `CiphertextIndex` plus `CtMerkle512_4kV1` `CasIndex` round-trips.
    SnapshotReadWriteAndCanonicalOrdering,
    /// Multi-operation mid-batch `CompareAndSwapRecord` conflict aborting earlier batch writes with zero uncommitted rows
    /// visible to `ReadSnapshot` and intact by-move `StorageSingleUseInput` recovery.
    AtomicBatchRollbackAndSnapshotIsolation,
    /// Strictly increasing `FencingToken` admission, superseded-token refusal, `Fresh` and `ResumeByKey` idempotent replay,
    /// `KeyPayloadMismatch` refusal, and post-conflict `ReplayedFailure`.
    FencingTokenMonotonicityAndIdempotentReplay,
    /// `CreateCheckpoint`, `VerifyCheckpoint`, store-root-isolated `RollbackCheckpoint`, and ticket-gated
    /// `PrepareMigration` / `CommitMigration` lifecycle with unseeded and mismatched commit refusals.
    CheckpointVerifyRestoreAndSchemaMigrationLifecycle,
    /// Direct `IStoragePort::invoke` and `call_storage` descriptor, `SagaRun`-scope, `ResumeByKey`, shrinking malformed-encoding,
    /// header-mismatch, over-limit batch, unexpected read-snapshot attachment, and secret-bearing attachment refusals.
    ReceiptAcceptanceMalformedAndSingleUseCustodyRefusals,
}

/// Closed form-descriptor subject under verification in [`super::run_storage_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StoragePortContractSubject {
    /// Table-schema form subject.
    TableSchema(StorageTableSchemaForm),
    /// Transaction-request form subject.
    Transaction(StorageTransactionForm),
    /// Checkpoint-request form subject.
    Checkpoint(StorageCheckpointForm),
}

/// Collaborator registry dependency slot for [`super::run_storage_port_contract`].
#[derive(Clone, Debug)]
pub struct StoragePortContractDeps {
    /// Validated [`StorageCallDeps`] registry holding the target storage member under test.
    pub call_deps: StorageCallDeps,
}

/// Target member selection, deterministic RNG seed, and per-form sample ceiling for [`super::run_storage_port_contract`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, BRANCH-PORT-CONTRACT-INVALID-PARAMS-OR-UNSELECTED-MEMBER, BRANCH-PORT-CONTRACT-SUCCESS
/// // Contract: run_storage_port_contract refuses out-of-bounds cases_per_form before member lookup and verifies all five port-contract checks over a registered InMemoryStoragePort.
/// // Arrange: holder-scoped Jobs V1 StorageDeclaration wired into InMemoryStoragePort and StoragePortContractDeps.
/// // Act: invoke run_storage_port_contract with cases_per_form = 0 and with cases_per_form = 1.
/// // Assert: zero cases_per_form returns Err(InvalidCasesPerForm { 0, 64 }) and cases_per_form = 1 resolves to Ok(StoragePortContractSuccessReturn) with cases_verified >= 5.
/// use std::collections::BTreeSet;
/// use std::future::Future;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use storage_port::call::{
///     StorageCallDepsConstructorParamsOverrides, StorageRegisteredMemberOverrides,
///     build_storage_call_deps, build_storage_registered_member,
/// };
/// use storage_port::declaration::{
///     StorageCheckpointForm, StorageDeclarationConstructorParamsOverrides, StorageRootIdentifier,
///     StorageSchemaVersion, StorageTableSchemaForm, StorageTransactionForm,
///     build_storage_declaration,
/// };
/// use storage_port::port_substitute::{
///     InMemoryStoragePortConstructorParamsOverrides, MAX_PORT_CONTRACT_CASES_PER_FORM,
///     StoragePortContractDepsOverrides, StoragePortContractError,
///     StoragePortContractParamsOverrides, StoragePortContractPayloadOverrides,
///     build_in_memory_storage_port, build_storage_port_contract_deps,
///     build_storage_port_contract_params, build_storage_port_contract_payload,
///     run_storage_port_contract,
/// };
///
/// // Arrange
/// let jobs_schema = StorageTableSchemaForm::Jobs {
///     schema_version: StorageSchemaVersion::V1,
/// };
/// let declaration = build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
///     scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
///     accepted_table_schemas: Some(BTreeSet::from([jobs_schema])),
///     accepted_transaction_forms: Some(BTreeSet::from([
///         StorageTransactionForm::ReadSnapshot { table_schema: jobs_schema },
///         StorageTransactionForm::AtomicWrite { table_schema: jobs_schema },
///         StorageTransactionForm::LeaseFencedAtomicWrite { table_schema: jobs_schema },
///     ])),
///     accepted_checkpoint_forms: Some(BTreeSet::from([
///         StorageCheckpointForm::CreateCheckpoint {
///             store_root: StorageRootIdentifier::JobStore,
///             schema_version: StorageSchemaVersion::V1,
///         },
///         StorageCheckpointForm::VerifyCheckpoint {
///             store_root: StorageRootIdentifier::JobStore,
///             schema_version: StorageSchemaVersion::V1,
///         },
///         StorageCheckpointForm::RollbackCheckpoint {
///             store_root: StorageRootIdentifier::JobStore,
///             target_version: StorageSchemaVersion::V1,
///         },
///     ])),
///     ..StorageDeclarationConstructorParamsOverrides::default()
/// });
/// let port = Arc::new(build_in_memory_storage_port(
///     InMemoryStoragePortConstructorParamsOverrides {
///         declaration: Some(declaration.clone()),
///         initial_state: None,
///     },
/// ));
/// let deps = build_storage_port_contract_deps(StoragePortContractDepsOverrides {
///     call_deps: Some(build_storage_call_deps(
///         StorageCallDepsConstructorParamsOverrides {
///             members: Some(vec![build_storage_registered_member(
///                 port,
///                 StorageRegisteredMemberOverrides {
///                     declaration: Some(declaration),
///                 },
///             )]),
///         },
///     )),
/// });
/// let zero_params = build_storage_port_contract_params(StoragePortContractParamsOverrides {
///     cases_per_form: Some(0),
///     ..StoragePortContractParamsOverrides::default()
/// });
/// let valid_params = build_storage_port_contract_params(StoragePortContractParamsOverrides {
///     cases_per_form: Some(1),
///     ..StoragePortContractParamsOverrides::default()
/// });
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut zero_fut = run_storage_port_contract(
///     &deps,
///     zero_params,
///     build_storage_port_contract_payload(StoragePortContractPayloadOverrides::default()),
/// );
/// let Poll::Ready(zero_res) = zero_fut.as_mut().poll(&mut cx) else {
///     return Err("expected ready InvalidCasesPerForm outcome".into());
/// };
/// let mut valid_fut = run_storage_port_contract(
///     &deps,
///     valid_params,
///     build_storage_port_contract_payload(StoragePortContractPayloadOverrides::default()),
/// );
/// let Poll::Ready(valid_res) = valid_fut.as_mut().poll(&mut cx) else {
///     return Err("expected ready StoragePortContractReturn outcome".into());
/// };
///
/// // Assert
/// assert_eq!(
///     zero_res,
///     Err(StoragePortContractError::InvalidCasesPerForm {
///         cases_per_form: 0,
///         max_cases_per_form: MAX_PORT_CONTRACT_CASES_PER_FORM,
///     })
/// );
/// let summary = valid_res?;
/// assert!(summary.cases_verified >= 5);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoragePortContractParams {
    /// Target [`StorageIdentifier`] member inside [`StoragePortContractDeps::call_deps`].
    pub identifier: StorageIdentifier,
    /// Deterministic `64`-bit base seed driving ChaCha `proptest` sample generation.
    pub seed: u64,
    /// Number of seeded cases executed per form (`1..=MAX_PORT_CONTRACT_CASES_PER_FORM`).
    pub cases_per_form: u32,
}

/// Reproducible minimal failing regression coordinates replayed ahead of seeded draws in [`super::run_storage_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoragePortContractRegressionCase {
    /// Closed port-contract check to replay.
    pub check: StoragePortContractCheck,
    /// Closed table-schema, transaction, or checkpoint form subject to replay.
    pub subject: StoragePortContractSubject,
    /// Deterministic sample seed reproducing the failing `ValueTree`.
    pub sample_seed: u64,
    /// Zero-based sample index within `check` and `subject`.
    pub case_index: u32,
}

/// Persisted regression replay payload passed to [`super::run_storage_port_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoragePortContractPayload {
    /// Persisted regression cases replayed ahead of new seeded samples.
    pub regression_cases: Vec<StoragePortContractRegressionCase>,
}

/// Success summary returned by [`super::run_storage_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoragePortContractSuccessReturn {
    /// Total count of replayed regression cases and port-contract checks verified (`usize::saturating_add`).
    pub cases_verified: usize,
}

/// Secret-free typed failure returned by [`super::run_storage_port_contract`] (`Send + Sync + 'static`, zero `Arc` or `Rc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoragePortContractError {
    /// `params.cases_per_form` lay outside `1..=MAX_PORT_CONTRACT_CASES_PER_FORM`.
    InvalidCasesPerForm {
        /// Supplied `cases_per_form` value (`0` or `> MAX_PORT_CONTRACT_CASES_PER_FORM`).
        cases_per_form: u32,
        /// Maximum permitted `cases_per_form` ([`MAX_PORT_CONTRACT_CASES_PER_FORM`]).
        max_cases_per_form: u32,
    },
    /// `params.identifier` was absent from `deps.call_deps`.
    UnselectedMember {
        /// Unregistered [`StorageIdentifier`].
        identifier: StorageIdentifier,
    },
    /// Target storage member violated a port-contract invariant.
    ContractViolation {
        /// Violated [`StoragePortContractCheck`].
        check: StoragePortContractCheck,
        /// Form-descriptor subject under which the violation occurred.
        subject: StoragePortContractSubject,
        /// Secret-free diagnostic explanation of the discrepancy.
        detail: String,
        /// Minimized reproducible [`StoragePortContractRegressionCase`] persisted for replay.
        minimized_regression_case: StoragePortContractRegressionCase,
    },
}

/// Direct two-arm outcome returned by [`super::run_storage_port_contract`].
pub type StoragePortContractReturn =
    Result<StoragePortContractSuccessReturn, StoragePortContractError>;

/// Heap-allocated `Send` future returned by [`super::run_storage_port_contract`].
pub type StoragePortContractFuture<'a> =
    Pin<Box<dyn Future<Output = StoragePortContractReturn> + Send + 'a>>;

/// Higher-ranked function signature alias for [`super::run_storage_port_contract`] and `mock_run_storage_port_contract`.
pub type StoragePortContractFn = for<'a> fn(
    &'a StoragePortContractDeps,
    StoragePortContractParams,
    StoragePortContractPayload,
) -> StoragePortContractFuture<'a>;

#[cfg(test)]
pub(super) type BoxedSendTestFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum PortExecutionLeg {
    DirectPort,
    FamilyCall,
}

#[derive(Clone, Copy)]
pub(super) struct PortCaseTarget<'a> {
    pub(super) call_deps: &'a StorageCallDeps,
    pub(super) identifier: StorageIdentifier,
    pub(super) member: &'a StorageRegisteredMember,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PortCaseCoordinates {
    pub(super) check: StoragePortContractCheck,
    pub(super) subject: StoragePortContractSubject,
    pub(super) sample_seed: u64,
    pub(super) case_index: u32,
}

#[derive(Clone, Copy)]
pub(super) struct PortSampleDrawCoordinates<'a> {
    pub(super) sample_seed: u64,
    pub(super) case_index: u32,
    pub(super) decisions: &'a [bool],
}

pub(super) struct PortContractCallCursor {
    pub(super) base_seed: u64,
    pub(super) next_call_ordinal: u64,
    pub(super) next_checkpoint_ordinal: u64,
    pub(super) current_fencing_token: FencingToken,
}

pub(super) struct PortExpectedRefusalCheck {
    pub(super) leg: PortExecutionLeg,
    pub(super) plan_params: StoragePlanParams,
    pub(super) payload: StoragePayload,
    pub(super) expected_recovered: Vec<StorageSingleUseInput>,
    pub(super) context_label: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum PortContractStepFailure {
    ShrinkExhausted,
    Violation(String),
}

impl From<String> for PortContractStepFailure {
    fn from(detail: String) -> Self {
        Self::Violation(detail)
    }
}

pub(super) type InternalPortContractStepReturn = Result<(), PortContractStepFailure>;
pub(super) type InternalPortUnitReturn = Result<(), StoragePortContractError>;
pub(super) type InternalPortOptionalDrawReturn<T> = Result<Option<T>, String>;
pub(super) type InternalPortTxDrawReturn =
    Result<StorageTransactionRequestProduct, PortContractStepFailure>;
pub(super) type InternalPortCpDrawReturn =
    Result<StorageCheckpointRequestProduct, PortContractStepFailure>;
pub(super) type InternalPortTicketDrawReturn =
    Result<SingleUseStorageCheckpointTicket, PortContractStepFailure>;
pub(super) type InternalPortTicketBuildReturn = Result<SingleUseStorageCheckpointTicket, String>;
pub(super) type InternalPortStageKeyReturn = Result<StageIdempotencyKey, String>;
pub(super) type InternalPortFencingTokenReturn = Result<FencingToken, String>;
pub(super) type InternalPortFingerprintReturn = Result<InputFingerprint, String>;
pub(super) type InternalPortPlanReturn = Result<StoragePlanParams, String>;
#[derive(Clone, Copy)]
pub(super) struct ReadWriteTablePair {
    pub(super) schema: StorageTableSchemaForm,
    pub(super) write_form: StorageTransactionForm,
}

pub(super) struct MigrationLifecycleParams {
    pub(super) cp_form: StorageCheckpointForm,
    pub(super) store_root: StorageRootIdentifier,
    pub(super) source_version: StorageSchemaVersion,
    pub(super) target_version: StorageSchemaVersion,
    pub(super) requested_at_unix_millis: u64,
    pub(super) scoped_schemas: BTreeSet<StorageTableSchemaForm>,
}

pub(super) type InternalPortSingleUseVecReturn = Result<Vec<StorageSingleUseInput>, String>;
pub(super) type InternalPortUnconsumedReturn = Result<StorageUnconsumedInputs, String>;
pub(super) type InternalPortEntriesReturn = Result<Vec<StorageKeyedRecordEntryView>, String>;
pub(super) type InternalPortPayloadReturn = Result<StoragePayload, String>;
