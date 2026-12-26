//! Stateful in-test transactional [`IStoragePort`] harness with fault injection for producer-contract and
//! consumer-contract unit tests.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};

use crate::acceptance::{
    StorageAcceptanceDeps, StorageAcceptanceParams, StorageAcceptancePayload,
    StorageCheckpointInputForms, StorageInputForms, StorageMigrationTicketSlotForm,
    StorageTransactionInputForms, accept_storage_forms,
};
use crate::declaration::{
    STORAGE_BYTES64_WIDTH, StorageCheckpointForm, StorageCheckpointResponseConstructorParams,
    StorageCheckpointResponseProduct, StorageCheckpointResponseView, StorageCheckpointResultForm,
    StorageDeclaration, StorageInputSlot, StorageRootIdentifier, StorageSchemaVersion,
    StorageStageOperationPlan, StorageTableRecordView, StorageTableSchemaForm,
    StorageTransactionForm, StorageTransactionMode,
};
use crate::error::{
    EmptyStorageUnconsumedInputsParams, PreCustodyRefusalStorageErrorParams, StorageError,
    StoragePreCustodyDisposition, StorageRecoverableRefusalDetail, StorageUnconsumedInputs,
};
use crate::port::{
    IStoragePort, StorageCallFuture, StorageInput, StorageInvocationEnvelope, StorageOutput,
    StoragePayload, StoragePortParams, StoragePortReturn,
};

use super::interface::{BoxedSendTestFuture, RecordedPortInvocations};

pub(super) enum HarnessOutcome {
    Output(StorageOutput),
    Failure(Box<StorageError>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct CheckpointRootKey {
    pub(super) store_root: StorageRootIdentifier,
    pub(super) checkpoint_id: [u8; STORAGE_BYTES64_WIDTH],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PreparedMigrationState {
    pub(super) source_version: StorageSchemaVersion,
    pub(super) target_version: StorageSchemaVersion,
    pub(super) commitment: [u8; STORAGE_BYTES64_WIDTH],
}

#[derive(Clone)]
pub(super) struct SettledIdempotencyRecord {
    pub(super) fingerprint: Option<InputFingerprint>,
    pub(super) output: StorageOutput,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum HarnessFaultMode {
    None,
    EmitCrossDomainTransactionOutput,
    EmitMismatchedCheckpointResultForm,
    CorruptIdempotentReplay,
    RejectAcceptedForm,
    SkipDirectPortAcceptance,
    IgnoreBatchCeiling,
    DropSingleUseOnRefusal,
    DropSingleUseOnMalformedDecode,
    AllowSecretBearingAttachment,
    AllowReadSnapshotAttachment,
}

impl HarnessFaultMode {
    pub(super) const ALL: [Self; 11] = [
        Self::None,
        Self::EmitCrossDomainTransactionOutput,
        Self::EmitMismatchedCheckpointResultForm,
        Self::CorruptIdempotentReplay,
        Self::RejectAcceptedForm,
        Self::SkipDirectPortAcceptance,
        Self::IgnoreBatchCeiling,
        Self::DropSingleUseOnRefusal,
        Self::DropSingleUseOnMalformedDecode,
        Self::AllowSecretBearingAttachment,
        Self::AllowReadSnapshotAttachment,
    ];
}

#[derive(Clone)]
pub(super) struct StoredTableRow {
    pub(super) key: crate::declaration::StorageTableKeyView,
    pub(super) record: StorageTableRecordView,
}

#[derive(Default)]
pub(super) struct HarnessStoreState {
    pub(super) tables: BTreeMap<StorageTableSchemaForm, BTreeMap<Vec<u8>, StoredTableRow>>,
    pub(super) checkpoints: BTreeMap<CheckpointRootKey, StorageSchemaVersion>,
    pub(super) prepared_migrations: BTreeMap<CheckpointRootKey, PreparedMigrationState>,
    pub(super) settled: BTreeMap<StageIdempotencyKey, SettledIdempotencyRecord>,
    pub(super) highest_fencing_sequence: u64,
}

pub(super) struct ContractTestStoragePort {
    pub(super) declaration: StorageDeclaration,
    pub(super) fault_mode: HarnessFaultMode,
    state: Mutex<HarnessStoreState>,
}

impl ContractTestStoragePort {
    pub(super) fn new(declaration: StorageDeclaration, fault_mode: HarnessFaultMode) -> Self {
        Self {
            declaration,
            fault_mode,
            state: Mutex::new(HarnessStoreState::default()),
        }
    }

    pub(super) fn build_refusal_outcome(
        &self,
        expected_slot: StorageInputSlot,
        unconsumed: StorageUnconsumedInputs,
    ) -> HarnessOutcome {
        let recovered = if self.fault_mode == HarnessFaultMode::DropSingleUseOnRefusal {
            StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams)
        } else {
            unconsumed
        };
        HarnessOutcome::Failure(Box::new(StorageError::from_pre_custody_refusal(
            PreCustodyRefusalStorageErrorParams {
                disposition: StoragePreCustodyDisposition::ValueRefusal,
                detail: StorageRecoverableRefusalDetail::ReceiptFormRefusal { expected_slot },
                context: None,
                unconsumed_single_use_inputs: recovered,
            },
        )))
    }

    pub(super) fn build_decode_refusal_outcome(
        &self,
        expected_slot: StorageInputSlot,
        unconsumed: StorageUnconsumedInputs,
    ) -> HarnessOutcome {
        let recovered = if self.fault_mode == HarnessFaultMode::DropSingleUseOnRefusal
            || self.fault_mode == HarnessFaultMode::DropSingleUseOnMalformedDecode
        {
            StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams)
        } else {
            unconsumed
        };
        HarnessOutcome::Failure(Box::new(StorageError::from_pre_custody_refusal(
            PreCustodyRefusalStorageErrorParams {
                disposition: StoragePreCustodyDisposition::ValueRefusal,
                detail: StorageRecoverableRefusalDetail::ReceiptFormRefusal { expected_slot },
                context: None,
                unconsumed_single_use_inputs: recovered,
            },
        )))
    }

    fn execute_sync(&self, params: StoragePortParams, payload: StoragePayload) -> HarnessOutcome {
        let mut guard = self
            .state
            .lock()
            .expect("harness store mutex must not poison");
        if let Some(presented_token) = payload.fencing_token
            && presented_token.sequence() < guard.highest_fencing_sequence
        {
            return self.build_refusal_outcome(
                StorageInputSlot::TransactionRequestSlot,
                payload.envelope.into_unconsumed_inputs(),
            );
        }
        match payload.envelope {
            StorageInvocationEnvelope::ResumeByKey => {
                self.execute_resume_by_key(&mut guard, params, payload.idempotency_key)
            }
            StorageInvocationEnvelope::Fresh(input) => self.execute_fresh(
                &mut guard,
                params,
                payload.idempotency_key,
                payload.fencing_token,
                payload.input_fingerprint,
                input,
            ),
        }
    }

    fn execute_resume_by_key(
        &self,
        guard: &mut HarnessStoreState,
        params: StoragePortParams,
        idempotency_key: StageIdempotencyKey,
    ) -> HarnessOutcome {
        let (input_forms, primary_slot, mutates) = match params.plan_params.operation_plan() {
            StorageStageOperationPlan::Transaction {
                expected_table_schema,
                required_mode,
                requires_fencing_token,
                ..
            } => {
                let tx_form = match (required_mode, requires_fencing_token) {
                    (StorageTransactionMode::ReadOnlySnapshot, _) => {
                        StorageTransactionForm::ReadSnapshot {
                            table_schema: expected_table_schema,
                        }
                    }
                    (StorageTransactionMode::ReadWriteAtomic, false) => {
                        StorageTransactionForm::AtomicWrite {
                            table_schema: expected_table_schema,
                        }
                    }
                    (StorageTransactionMode::ReadWriteAtomic, true) => {
                        StorageTransactionForm::LeaseFencedAtomicWrite {
                            table_schema: expected_table_schema,
                        }
                    }
                };
                (
                    StorageInputForms::Transaction(StorageTransactionInputForms {
                        table_schema_form: expected_table_schema,
                        transaction_request_form: tx_form,
                        expected_budget_domain: None,
                        expected_commitment_scheme: None,
                        expected_locator_kind: None,
                        expected_principal_id_form: None,
                        expected_entitlement_id_form: None,
                        idempotency_scope: Some(idempotency_key.scope_kind()),
                    }),
                    StorageInputSlot::TransactionRequestSlot,
                    required_mode.mutates_state(),
                )
            }
            StorageStageOperationPlan::Checkpoint {
                target_store_root,
                operation_kind,
                source_or_active_version,
                target_version,
            } => {
                let cp_form = match operation_kind {
                    crate::declaration::StorageCheckpointOperationKind::CreateConsistentCheckpoint => {
                        StorageCheckpointForm::CreateCheckpoint {
                            store_root: target_store_root,
                            schema_version: source_or_active_version,
                        }
                    }
                    crate::declaration::StorageCheckpointOperationKind::VerifyCheckpointIntegrity => {
                        StorageCheckpointForm::VerifyCheckpoint {
                            store_root: target_store_root,
                            schema_version: source_or_active_version,
                        }
                    }
                    crate::declaration::StorageCheckpointOperationKind::PrepareSchemaMigration => {
                        StorageCheckpointForm::PrepareMigration {
                            store_root: target_store_root,
                            source_version: source_or_active_version,
                            target_version,
                        }
                    }
                    crate::declaration::StorageCheckpointOperationKind::CommitSchemaMigration => {
                        StorageCheckpointForm::CommitMigration {
                            store_root: target_store_root,
                            source_version: source_or_active_version,
                            target_version,
                        }
                    }
                    crate::declaration::StorageCheckpointOperationKind::RollbackToCheckpoint => {
                        StorageCheckpointForm::RollbackCheckpoint {
                            store_root: target_store_root,
                            target_version,
                        }
                    }
                };
                let ticket_slot = cp_form.single_use_ticket_form().map(|single_use_form| {
                    StorageMigrationTicketSlotForm {
                        ticket_checkpoint_form: cp_form,
                        single_use_form,
                    }
                });
                (
                    StorageInputForms::Checkpoint(StorageCheckpointInputForms {
                        checkpoint_request_form: cp_form,
                        migration_ticket_form: ticket_slot,
                        idempotency_scope: Some(idempotency_key.scope_kind()),
                    }),
                    StorageInputSlot::CheckpointRequestSlot,
                    operation_kind.mutates_state(),
                )
            }
        };

        if self.fault_mode != HarnessFaultMode::SkipDirectPortAcceptance {
            if let Err(refusal) = accept_storage_forms(
                &StorageAcceptanceDeps,
                StorageAcceptanceParams {
                    plan_params: params.plan_params,
                },
                StorageAcceptancePayload {
                    declaration: &self.declaration,
                    input_forms,
                },
            ) {
                return self.build_refusal_outcome(
                    refusal.refused_slot.unwrap_or(primary_slot),
                    StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
                );
            }
            if !self.declaration.performs_irreversible_effect() || !mutates {
                return self.build_refusal_outcome(
                    primary_slot,
                    StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
                );
            }
        }

        let Some(settled_rec) = guard.settled.get(&idempotency_key) else {
            return self.build_refusal_outcome(
                primary_slot,
                StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
            );
        };
        HarnessOutcome::Output(self.maybe_corrupt_replay(settled_rec.output.clone()))
    }

    pub(super) fn maybe_corrupt_replay(&self, output: StorageOutput) -> StorageOutput {
        if self.fault_mode != HarnessFaultMode::CorruptIdempotentReplay {
            return output;
        }
        match output {
            StorageOutput::Transaction(product) => {
                let bogus = StorageCheckpointResponseProduct::try_new(
                    StorageCheckpointResponseConstructorParams {
                        form: StorageCheckpointResultForm::CheckpointSnapshotReceipt {
                            store_root: StorageRootIdentifier::JobStore,
                            schema_version: StorageSchemaVersion::V1,
                        },
                        view: StorageCheckpointResponseView {
                            checkpoint_id_bytes64: [0x99_u8; STORAGE_BYTES64_WIDTH],
                            completed_at_unix_millis: 1_700_000_000_000,
                            authoritative_fencing_token: None,
                            verified_table_count: 1,
                            state_digest_bytes64: [0x77_u8; STORAGE_BYTES64_WIDTH],
                        },
                    },
                )
                .expect("bogus replay checkpoint receipt constructs cleanly");
                let _ = product;
                StorageOutput::Checkpoint(bogus)
            }
            StorageOutput::Checkpoint(product) => StorageOutput::Checkpoint(product),
        }
    }

    fn execute_fresh(
        &self,
        guard: &mut HarnessStoreState,
        params: StoragePortParams,
        idempotency_key: StageIdempotencyKey,
        fencing_token: Option<FencingToken>,
        input_fingerprint: Option<InputFingerprint>,
        input: StorageInput,
    ) -> HarnessOutcome {
        let (input_forms, primary_slot) = match &input {
            StorageInput::Transaction(tx_inputs) => {
                let tx_form = tx_inputs.request().form();
                let schema_slot = match params.plan_params.operation_plan() {
                    StorageStageOperationPlan::Transaction {
                        expected_table_schema,
                        ..
                    } => expected_table_schema,
                    StorageStageOperationPlan::Checkpoint { .. } => tx_form.table_schema(),
                };
                (
                    StorageInputForms::Transaction(StorageTransactionInputForms {
                        table_schema_form: schema_slot,
                        transaction_request_form: tx_form,
                        expected_budget_domain: None,
                        expected_commitment_scheme: None,
                        expected_locator_kind: None,
                        expected_principal_id_form: None,
                        expected_entitlement_id_form: None,
                        idempotency_scope: Some(idempotency_key.scope_kind()),
                    }),
                    StorageInputSlot::TransactionRequestSlot,
                )
            }
            StorageInput::Checkpoint(cp_inputs) => {
                let cp_form = cp_inputs.request.form();
                let ticket_slot = cp_inputs.migration_ticket.as_ref().map(|ticket| {
                    StorageMigrationTicketSlotForm {
                        ticket_checkpoint_form: ticket.checkpoint_form(),
                        single_use_form: ticket.single_use_form_descriptor(),
                    }
                });
                (
                    StorageInputForms::Checkpoint(StorageCheckpointInputForms {
                        checkpoint_request_form: cp_form,
                        migration_ticket_form: ticket_slot,
                        idempotency_scope: Some(idempotency_key.scope_kind()),
                    }),
                    StorageInputSlot::CheckpointRequestSlot,
                )
            }
        };

        if self.fault_mode != HarnessFaultMode::SkipDirectPortAcceptance
            && let Err(refusal) = accept_storage_forms(
                &StorageAcceptanceDeps,
                StorageAcceptanceParams {
                    plan_params: params.plan_params,
                },
                StorageAcceptancePayload {
                    declaration: &self.declaration,
                    input_forms,
                },
            )
        {
            return self.build_refusal_outcome(
                refusal.refused_slot.unwrap_or(primary_slot),
                input.into_unconsumed_inputs(),
            );
        }

        if self.fault_mode == HarnessFaultMode::RejectAcceptedForm {
            return self.build_refusal_outcome(primary_slot, input.into_unconsumed_inputs());
        }

        match input {
            StorageInput::Transaction(tx_inputs) => self.execute_fresh_transaction(
                guard,
                params,
                idempotency_key,
                fencing_token,
                input_fingerprint,
                tx_inputs,
            ),
            StorageInput::Checkpoint(cp_inputs) => self.execute_fresh_checkpoint(
                guard,
                idempotency_key,
                fencing_token,
                input_fingerprint,
                cp_inputs,
            ),
        }
    }
}

impl IStoragePort for ContractTestStoragePort {
    fn invoke<'a>(
        &'a self,
        params: StoragePortParams,
        payload: StoragePayload,
    ) -> StorageCallFuture<'a> {
        let outcome = self.execute_sync(params, payload);
        Box::pin(async move {
            match outcome {
                HarnessOutcome::Output(out) => Ok(out),
                HarnessOutcome::Failure(err) => Err(*err),
            }
        })
    }
}

pub(super) struct QueueStoragePort {
    pub(super) invocations: RecordedPortInvocations,
    outcomes: Mutex<Vec<StoragePortReturn>>,
}

impl QueueStoragePort {
    pub(super) fn with_outcomes(outcomes: Vec<StoragePortReturn>) -> Self {
        Self {
            invocations: Arc::new(Mutex::new(Vec::new())),
            outcomes: Mutex::new(outcomes),
        }
    }
}

impl IStoragePort for QueueStoragePort {
    fn invoke<'a>(
        &'a self,
        params: StoragePortParams,
        _payload: StoragePayload,
    ) -> StorageCallFuture<'a> {
        Box::pin(async move {
            self.invocations
                .lock()
                .expect("invocations mutex must not poison")
                .push(params);
            self.outcomes
                .lock()
                .expect("outcomes mutex must not poison")
                .remove(0)
        })
    }
}

pub(super) fn poll_ready<T>(mut fut: BoxedSendTestFuture<'_, T>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    match std::future::Future::poll(fut.as_mut(), &mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("ready in-memory test future must resolve on first poll"),
    }
}
