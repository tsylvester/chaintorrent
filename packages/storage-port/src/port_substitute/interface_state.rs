//! Internal `pub(super)` in-memory store state, staged mutation, telemetry, and return aliases for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedSettlementFactKind, SettlementOutcomeEnvelope,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};

use crate::acceptance::{StorageInputForms, StorageOperationDomain};
use crate::declaration::{
    STORAGE_BYTES64_WIDTH, STORAGE_PRESENCE_NONCE_BYTES, SingleUseCheckpointTicketView,
    StorageBudgetDomain, StorageCheckpointForm, StorageCheckpointRequestView,
    StorageCheckpointResultForm, StorageHoldingKind, StorageInputSlot, StorageKeyedRecordEntryView,
    StorageRootIdentifier, StorageSchemaVersion, StorageTableSchemaForm, StorageTransactionForm,
    StorageTransactionRequestView,
};
use crate::error::{
    StorageError, StorageFailedOperationForm, StorageFailureScope, StoragePreCustodyDisposition,
    StorageUnconsumedInputs,
};
use crate::port::{StorageOutput, StoragePortReturn};

use super::interface::{
    StorageOuterEdgePreCustodyFault, StorageSubstituteMemberError, StorageSubstituteMode,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct OuterEdgeFaultConfig {
    pub(super) disposition: StoragePreCustodyDisposition,
    pub(super) fault: StorageOuterEdgePreCustodyFault,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct StorageCheckpointKey {
    pub(super) store_root: StorageRootIdentifier,
    pub(super) checkpoint_id_bytes64: [u8; STORAGE_BYTES64_WIDTH],
}

pub(super) type TableRowMap = BTreeMap<Vec<u8>, StorageKeyedRecordEntryView>;
pub(super) type StoreTableMap = BTreeMap<StorageTableSchemaForm, TableRowMap>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum StoredCheckpointRecord {
    ConsistentSnapshot {
        schema_version: StorageSchemaVersion,
        verified_table_count: u16,
        state_digest_bytes64: [u8; STORAGE_BYTES64_WIDTH],
        table_schemas: BTreeSet<StorageTableSchemaForm>,
        root_tables_snapshot: StoreTableMap,
    },
    Migration {
        source_version: StorageSchemaVersion,
        target_version: StorageSchemaVersion,
        verified_table_count: u16,
        state_digest_bytes64: [u8; STORAGE_BYTES64_WIDTH],
        migration_target_commitment: [u8; STORAGE_BYTES64_WIDTH],
        prepare_presence_nonce: [u8; STORAGE_PRESENCE_NONCE_BYTES],
        committed: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum StagedInFlightMutation {
    Transaction {
        form: StorageTransactionForm,
        view: StorageTransactionRequestView,
    },
    Checkpoint {
        form: StorageCheckpointForm,
        request_view: StorageCheckpointRequestView,
        ticket_view: Option<SingleUseCheckpointTicketView>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum IdempotencyRecord {
    InFlightLease {
        operation_form: StorageFailedOperationForm,
        input_fingerprint: InputFingerprint,
        active_lease_token: FencingToken,
        staged_mutation: Option<Box<StagedInFlightMutation>>,
    },
    ObservedFailure {
        operation_form: StorageFailedOperationForm,
        input_fingerprint: InputFingerprint,
        record_version: SettlementOutcomeRecordVersion,
        authoritative_fencing_token: FencingToken,
        settled_at_unix_millis: u64,
        observed_fact_kind: ObservedSettlementFactKind,
    },
    ClaimedSingleUseOutput {
        operation_form: StorageFailedOperationForm,
        input_fingerprint: InputFingerprint,
    },
    SettledOutput {
        operation_form: StorageFailedOperationForm,
        input_fingerprint: InputFingerprint,
        envelope: SettlementOutcomeEnvelope,
        output: StorageOutput,
    },
}

pub(super) struct SubstituteStoreState {
    pub(super) mode: StorageSubstituteMode,
    pub(super) outer_edge_fault: Option<OuterEdgeFaultConfig>,
    pub(super) exhausted_budget_domain: Option<StorageBudgetDomain>,
    pub(super) remaining_crashes_before_commit: u32,
    pub(super) remaining_ambiguous_in_flight_crashes: u32,
    pub(super) remaining_post_commit_failures: u32,
    pub(super) tables: StoreTableMap,
    pub(super) active_schema_versions: BTreeMap<StorageRootIdentifier, StorageSchemaVersion>,
    pub(super) checkpoints: BTreeMap<StorageCheckpointKey, StoredCheckpointRecord>,
    pub(super) idempotency_records: BTreeMap<StageIdempotencyKey, IdempotencyRecord>,
    pub(super) highest_fencing_token: Option<FencingToken>,
    pub(super) next_commit_unix_millis: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SubstituteSpanMetadata {
    pub(super) operation_domain: StorageOperationDomain,
    pub(super) store_root: StorageRootIdentifier,
    pub(super) table_schema: Option<StorageTableSchemaForm>,
    pub(super) failure_scope: StorageFailureScope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BoundReachedEvent {
    BatchOperations {
        actual_count: usize,
        max_batch_operations: u16,
    },
    BudgetQuota {
        budget_domain: StorageBudgetDomain,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SubstituteInvokeTelemetry {
    pub(super) metadata: SubstituteSpanMetadata,
    pub(super) duration_micros: u64,
    pub(super) bound_reached: Option<BoundReachedEvent>,
    pub(super) is_replay: bool,
}

pub(super) struct SubstituteSyncInvokeResult {
    pub(super) outcome: StoragePortReturn,
    pub(super) telemetry: SubstituteInvokeTelemetry,
}

pub(super) struct SubstituteTimer {
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) started_at: std::time::Instant,
}

pub(super) struct FreshInputAcceptanceProjection {
    pub(super) input_forms: StorageInputForms,
    pub(super) primary_request_slot: StorageInputSlot,
    pub(super) failure_scope: StorageFailureScope,
}

pub(super) struct ResumePlanAcceptanceProjection {
    pub(super) input_forms: StorageInputForms,
    pub(super) operation_form: StorageFailedOperationForm,
    pub(super) primary_plan_slot: StorageInputSlot,
    pub(super) failure_scope: StorageFailureScope,
    pub(super) mutates_state: bool,
}

pub(super) struct ValidatedFreshInvocation {
    pub(super) mutation: StagedInFlightMutation,
    pub(super) unconsumed_inputs: StorageUnconsumedInputs,
}

#[derive(Clone, Copy)]
pub(super) struct MutatingCallContext {
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) fencing_token: Option<FencingToken>,
    pub(super) input_fingerprint: Option<InputFingerprint>,
    pub(super) failure_scope: StorageFailureScope,
}

pub(super) struct PreparedMutatingExecution {
    pub(super) operation_form: StorageFailedOperationForm,
    pub(super) effective_fp: InputFingerprint,
    pub(super) mutation: StagedInFlightMutation,
    pub(super) unconsumed_inputs: StorageUnconsumedInputs,
}

pub(super) struct StagedTransactionOutcome {
    pub(super) table_schema: StorageTableSchemaForm,
    pub(super) working_table: TableRowMap,
    pub(super) applied_operation_count: u16,
    pub(super) retained_holding_kind: Option<StorageHoldingKind>,
}

pub(super) enum StagedCheckpointEffect {
    InsertCheckpoint {
        key: StorageCheckpointKey,
        record: StoredCheckpointRecord,
        verified_table_count: u16,
        state_digest_bytes64: [u8; STORAGE_BYTES64_WIDTH],
    },
    CommitMigration {
        key: StorageCheckpointKey,
        store_root: StorageRootIdentifier,
        target_version: StorageSchemaVersion,
        verified_table_count: u16,
        state_digest_bytes64: [u8; STORAGE_BYTES64_WIDTH],
    },
    RestoreRoot {
        store_root: StorageRootIdentifier,
        target_version: StorageSchemaVersion,
        root_tables_snapshot: StoreTableMap,
        verified_table_count: u16,
        state_digest_bytes64: [u8; STORAGE_BYTES64_WIDTH],
    },
}

pub(super) enum StagedCommitCandidate {
    Transaction {
        form: StorageTransactionForm,
        staged: StagedTransactionOutcome,
    },
    Checkpoint {
        checkpoint_id_bytes64: [u8; STORAGE_BYTES64_WIDTH],
        requested_at_unix_millis: u64,
        request_fencing_token: Option<FencingToken>,
        result_form: StorageCheckpointResultForm,
        effect: Box<StagedCheckpointEffect>,
    },
}

pub(super) struct DomainConflictFailure {
    pub(super) member_error: StorageSubstituteMemberError,
    pub(super) observed_fact_kind: ObservedSettlementFactKind,
}

pub(super) type InternalPortExecReturn = Result<StorageOutput, Box<StorageError>>;

pub(super) enum ExistingIdempotencyDisposition {
    Proceed(StorageUnconsumedInputs),
    Resolved(InternalPortExecReturn),
}

pub(super) type InternalValidatedFreshReturn = Result<ValidatedFreshInvocation, Box<StorageError>>;
pub(super) type InternalTxStagingReturn = Result<StagedTransactionOutcome, DomainConflictFailure>;
pub(super) type InternalCpStagingReturn = Result<StagedCheckpointEffect, DomainConflictFailure>;
pub(super) type InternalUnitMemberReturn = Result<(), StorageSubstituteMemberError>;
pub(super) type InternalEnvelopeMemberReturn =
    Result<SettlementOutcomeEnvelope, StorageSubstituteMemberError>;
pub(super) type InternalFencingTokenMemberReturn =
    Result<FencingToken, StorageSubstituteMemberError>;
