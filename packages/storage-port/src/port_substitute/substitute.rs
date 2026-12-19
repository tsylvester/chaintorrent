//! Stateful transactional in-memory [`IStoragePort`] boundary substitute [`InMemoryStoragePort`], hosting zero
//! standalone exported functions beside the struct.

use std::collections::BTreeMap;
use std::fmt::{Debug, Formatter};
use std::sync::{Mutex, MutexGuard, PoisonError};

use tracing::Instrument;

use crate::declaration::{
    MIN_STORAGE_UNIX_MILLIS, StorageDeclaration, StorageRootIdentifier, StorageSchemaVersion,
    StorageTableSchemaForm,
};
use crate::port::{IStoragePort, StorageCallFuture, StoragePayload, StoragePortParams};

use super::interface::{
    IdempotencyRecord, InMemoryStoragePortConstructorParams, OuterEdgeFaultConfig,
    StorageSubstituteMode, StorageSubstituteServiceState, SubstituteStoreState,
};
use super::substitute_helpers::{
    emit_substitute_telemetry, encode_lower_hex, project_substitute_span_metadata,
};

const INITIAL_SYNTHETIC_COMMIT_UNIX_MILLIS: u64 = 1_700_000_000_000;

/// Stateful deterministic in-memory [`IStoragePort`] substitute simulating crash rollback, uncommitted snapshot
/// isolation, checkpoint restore, lease-fencing conflicts, quota exhaustion, and outer-edge pre-custody refusals.
pub struct InMemoryStoragePort {
    pub(super) declaration: StorageDeclaration,
    pub(super) state: Mutex<SubstituteStoreState>,
}

impl InMemoryStoragePort {
    /// Constructs a stateful [`InMemoryStoragePort`] in the closed initial service state carried by `params` with zero
    /// runtime validation errors, zero `unwrap`/`expect`/`panic!`, and zero ad-hoc mutation methods outside [`IStoragePort`].
    #[must_use]
    pub fn new(params: InMemoryStoragePortConstructorParams) -> Self {
        let mut active_schema_versions = BTreeMap::new();
        for root in StorageRootIdentifier::ALL {
            active_schema_versions.insert(root, StorageSchemaVersion::V1);
        }

        let mut idempotency_records = BTreeMap::new();
        let mut outer_edge_fault = None;
        let mut exhausted_budget_domain = None;
        let mut remaining_crashes_before_commit = 0_u32;
        let mut remaining_ambiguous_in_flight_crashes = 0_u32;
        let mut remaining_post_commit_failures = 0_u32;
        let mut next_commit_unix_millis =
            INITIAL_SYNTHETIC_COMMIT_UNIX_MILLIS.max(MIN_STORAGE_UNIX_MILLIS);

        let (mode, highest_fencing_token) = match params.initial_state {
            StorageSubstituteServiceState::Operational {
                initial_fencing_floor,
            } => (StorageSubstituteMode::Operational, initial_fencing_floor),
            StorageSubstituteServiceState::OuterEdgePreCustodyFailure { disposition, fault } => {
                outer_edge_fault = Some(OuterEdgeFaultConfig { disposition, fault });
                (StorageSubstituteMode::OuterEdgePreCustodyFailure, None)
            }
            StorageSubstituteServiceState::BudgetDomainQuotaExhausted {
                exhausted_domain,
                initial_fencing_floor,
            } => {
                exhausted_budget_domain = Some(exhausted_domain);
                (
                    StorageSubstituteMode::BudgetDomainQuotaExhausted,
                    initial_fencing_floor,
                )
            }
            StorageSubstituteServiceState::CrashBeforeCommit {
                remaining_crashes,
                initial_fencing_floor,
            } => {
                remaining_crashes_before_commit = remaining_crashes;
                (
                    StorageSubstituteMode::CrashBeforeCommit,
                    initial_fencing_floor,
                )
            }
            StorageSubstituteServiceState::AmbiguousCrashInFlight {
                remaining_crashes,
                initial_fencing_floor,
            } => {
                remaining_ambiguous_in_flight_crashes = remaining_crashes;
                (
                    StorageSubstituteMode::AmbiguousCrashInFlight,
                    initial_fencing_floor,
                )
            }
            StorageSubstituteServiceState::SettledFailureAfterCommit {
                remaining_failures,
                initial_fencing_floor,
            } => {
                remaining_post_commit_failures = remaining_failures;
                (
                    StorageSubstituteMode::SettledFailureAfterCommit,
                    initial_fencing_floor,
                )
            }
            StorageSubstituteServiceState::SeededLiveLeaseKey {
                in_flight_key,
                input_fingerprint,
                operation_form,
                active_lease_token,
            } => {
                next_commit_unix_millis = in_flight_key
                    .issued_at_unix_millis()
                    .max(MIN_STORAGE_UNIX_MILLIS);
                idempotency_records.insert(
                    in_flight_key,
                    IdempotencyRecord::InFlightLease {
                        operation_form,
                        input_fingerprint,
                        active_lease_token,
                        staged_mutation: None,
                    },
                );
                (
                    StorageSubstituteMode::SeededLiveLeaseKey,
                    Some(active_lease_token),
                )
            }
            StorageSubstituteServiceState::SeededReplayedFailureKey {
                settled_key,
                input_fingerprint,
                operation_form,
                record_version,
                authoritative_fencing_token,
                observed_fact_kind,
            } => {
                let settled_at_unix_millis = settled_key
                    .issued_at_unix_millis()
                    .max(MIN_STORAGE_UNIX_MILLIS);
                next_commit_unix_millis = settled_at_unix_millis;
                idempotency_records.insert(
                    settled_key,
                    IdempotencyRecord::ObservedFailure {
                        operation_form,
                        input_fingerprint,
                        record_version,
                        authoritative_fencing_token,
                        settled_at_unix_millis,
                        observed_fact_kind,
                    },
                );
                (
                    StorageSubstituteMode::SeededReplayedFailureKey,
                    Some(authoritative_fencing_token),
                )
            }
            StorageSubstituteServiceState::ClaimedSingleUseOutputKey {
                claimed_key,
                input_fingerprint,
                operation_form,
                authoritative_fencing_token,
            } => {
                next_commit_unix_millis = claimed_key
                    .issued_at_unix_millis()
                    .max(MIN_STORAGE_UNIX_MILLIS);
                idempotency_records.insert(
                    claimed_key,
                    IdempotencyRecord::ClaimedSingleUseOutput {
                        operation_form,
                        input_fingerprint,
                    },
                );
                (
                    StorageSubstituteMode::ClaimedSingleUseOutputKey,
                    authoritative_fencing_token,
                )
            }
        };

        Self {
            declaration: params.declaration,
            state: Mutex::new(SubstituteStoreState {
                mode,
                outer_edge_fault,
                exhausted_budget_domain,
                remaining_crashes_before_commit,
                remaining_ambiguous_in_flight_crashes,
                remaining_post_commit_failures,
                tables: BTreeMap::new(),
                active_schema_versions,
                checkpoints: BTreeMap::new(),
                idempotency_records,
                highest_fencing_token,
                next_commit_unix_millis,
            }),
        }
    }

    pub(super) fn lock_state(&self) -> MutexGuard<'_, SubstituteStoreState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => PoisonError::into_inner(poisoned),
        }
    }
}

impl Debug for InMemoryStoragePort {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let guard = self.lock_state();
        f.debug_struct("InMemoryStoragePort")
            .field("declaration", &self.declaration)
            .field("mode", &guard.mode.name())
            .field("highest_fencing_token", &guard.highest_fencing_token)
            .field("table_count", &guard.tables.len())
            .field("checkpoint_count", &guard.checkpoints.len())
            .field("idempotency_record_count", &guard.idempotency_records.len())
            .finish()
    }
}

impl IStoragePort for InMemoryStoragePort {
    fn invoke<'a>(
        &'a self,
        params: StoragePortParams,
        payload: StoragePayload,
    ) -> StorageCallFuture<'a> {
        let metadata = project_substitute_span_metadata(params.plan_params, &payload.envelope);
        let correlation_hex = encode_lower_hex(payload.idempotency_key.correlation_id());
        let stage_digest_hex = encode_lower_hex(payload.idempotency_key.stage_identity_digest());
        let member_id = self.declaration.member_id();
        let table_schema_name = metadata.table_schema.map(StorageTableSchemaForm::name);
        let span = tracing::info_span!(
            "storage_port.in_memory_substitute.invoke",
            run_correlation_id = %correlation_hex,
            stage_identity_digest = %stage_digest_hex,
            member = member_id.name(),
            idempotency_scope = payload.idempotency_key.scope_kind().name(),
            issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis(),
            operation_domain = metadata.operation_domain.name(),
            store_root = metadata.store_root.name(),
            table_schema = ?table_schema_name,
        );

        let sync_result = self.execute_invoke_sync(params, payload, metadata);

        Box::pin(
            async move {
                emit_substitute_telemetry(member_id, &sync_result.outcome, sync_result.telemetry);
                sync_result.outcome
            }
            .instrument(span),
        )
    }
}
