//! On-receipt `accept_storage_forms` projection and pre-custody byte/header/bound/attachment
//! validation for [`super::RedbStorageAdapter`] (`XA-03@v2`, `XA-04@v4`, `ST-02`).

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use protocol_products::deployment_identity::DeploymentIdReceiptParams;
use storage_port::acceptance::{
    StorageAcceptanceDeps, StorageAcceptanceParams, StorageAcceptancePayload,
    StorageCheckpointInputForms, StorageInputForms, StorageMigrationTicketSlotForm,
    StorageTransactionInputForms, accept_storage_forms,
};
use storage_port::declaration::{
    DecodeSingleUseStorageCheckpointTicketParams, DecodeStorageTransactionRequestParams,
    SingleUseCheckpointTicketView, StorageCheckpointForm, StorageCheckpointInvocationInputs,
    StorageCheckpointRequestView, StorageCrossSlotRelation, StorageDeclaration,
    StorageDeclarationError, StorageInputSlot, StoragePlanParams, StorageStageOperationPlan,
    StorageTransactionFencingView, StorageTransactionForm, StorageTransactionRequestView,
};
use storage_port::error::{
    CheckpointTicketUnconsumedInputParams, EmptyStorageUnconsumedInputsParams,
    PreCustodyRefusalStorageErrorParams, StorageDisposition, StorageError,
    StorageFailedOperationForm, StorageFailureScope, StoragePreCustodyDisposition,
    StorageRecoverableRefusalDetail, StorageSingleUseInput, StorageUnconsumedInputs,
};
use storage_port::port::{
    StorageInput, StorageInvocationEnvelope, StoragePayload, StoragePortParams,
    StorageTransactionInvocationInputs,
};

use crate::error::{RedbStorageError, RedbTableInvariantViolation};
use crate::settings::RedbStorageSettingKey;

use super::interface::REDB_STORAGE_TRACING_TARGET;
use super::invoke_events::{
    build_failure_context, emit_refusal_outcome_event, lift_member_error_with_event,
    project_plan_cp_form, project_plan_tx_form,
};

pub(super) enum ValidatedMutation {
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

pub(super) struct ValidatedFreshCall {
    pub(super) mutation: ValidatedMutation,
    pub(super) failure_scope: StorageFailureScope,
    pub(super) unconsumed_inputs: StorageUnconsumedInputs,
}

pub(super) struct ValidatedResumeCall {
    pub(super) operation_form: StorageFailedOperationForm,
    pub(super) failure_scope: StorageFailureScope,
}

pub(super) enum ValidatedInvokeIntake {
    Fresh(Box<ValidatedFreshCall>),
    Resume(ValidatedResumeCall),
}

fn validate_non_secret_single_use_receipt(
    item: &StorageSingleUseInput,
) -> Result<(), RedbStorageError> {
    match item {
        StorageSingleUseInput::CheckpointTicket(ticket) => {
            ticket
                .decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
                    accepted_form: ticket.checkpoint_form(),
                })
                .map_err(|err| RedbStorageError::StorageDeclaration(Box::new(err)))?;
            Ok(())
        }
        StorageSingleUseInput::DeploymentId(deploy) => {
            deploy
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: deploy.form_descriptor(),
                })
                .map_err(|err| {
                    RedbStorageError::StorageDeclaration(Box::new(
                        StorageDeclarationError::DeploymentIdentity(err),
                    ))
                })?;
            Ok(())
        }
        StorageSingleUseInput::BoundaryWrapper(wrapper) => {
            wrapper
                .inspect_for_receipt(ReceiptInspectionParams {
                    accepted_form: wrapper.form_descriptor(),
                })
                .map_err(|err| {
                    RedbStorageError::StorageDeclaration(Box::new(
                        StorageDeclarationError::SingleUseWrapper(err),
                    ))
                })?;
            Ok(())
        }
    }
}

fn validate_fresh_transaction(
    member_decl: &StorageDeclaration,
    plan_params: StoragePlanParams,
    idempotency_key: StageIdempotencyKey,
    fencing_token: Option<FencingToken>,
    input_fingerprint: Option<InputFingerprint>,
    tx_inputs: StorageTransactionInvocationInputs,
) -> Result<ValidatedFreshCall, Box<StorageError>> {
    let tx_form = tx_inputs.request().form();
    let table_id = tx_form.table_schema().table_id();
    let scope = StorageFailureScope::Transaction(tx_form);

    let decoded = match tx_inputs
        .request()
        .decode_receipt(DecodeStorageTransactionRequestParams {
            accepted_form: tx_form,
        }) {
        Ok(decoded) => decoded,
        Err(decl_err) => {
            return Err(lift_member_error_with_event(
                RedbStorageError::StorageDeclaration(Box::new(decl_err)),
                scope,
                idempotency_key,
                fencing_token,
                tx_inputs.into_unconsumed_inputs(),
            ));
        }
    };

    let header_aligned = match decoded.view.fencing {
        StorageTransactionFencingView::ReadOnly => {
            fencing_token.is_none() && input_fingerprint.is_none()
        }
        StorageTransactionFencingView::StageIdempotent {
            idempotency_key: inner_key,
            input_fingerprint: inner_fp,
        } => {
            inner_key == idempotency_key
                && fencing_token.is_none()
                && input_fingerprint == Some(inner_fp)
        }
        StorageTransactionFencingView::LeaseFenced {
            idempotency_key: inner_key,
            fencing_token: inner_tok,
            input_fingerprint: inner_fp,
        } => {
            inner_key == idempotency_key
                && fencing_token == Some(inner_tok)
                && input_fingerprint == Some(inner_fp)
        }
    };
    if !header_aligned {
        return Err(lift_member_error_with_event(
            RedbStorageError::TableInvariant {
                table_id,
                violation: RedbTableInvariantViolation::ValueEncodingMalformed,
            },
            scope,
            idempotency_key,
            fencing_token,
            tx_inputs.into_unconsumed_inputs(),
        ));
    }

    let plan_max = match plan_params.operation_plan() {
        StorageStageOperationPlan::Transaction {
            max_batch_operations,
            ..
        } => max_batch_operations,
        StorageStageOperationPlan::Checkpoint { .. } => {
            member_decl.max_operations_per_transaction()
        }
    };
    let effective_max = plan_max.min(member_decl.max_operations_per_transaction());
    if decoded.view.operations.len() > usize::from(effective_max) {
        return Err(lift_member_error_with_event(
            RedbStorageError::TableInvariant {
                table_id,
                violation: RedbTableInvariantViolation::ValueEncodingMalformed,
            },
            scope,
            idempotency_key,
            fencing_token,
            tx_inputs.into_unconsumed_inputs(),
        ));
    }

    if !tx_form.mode().mutates_state() && tx_inputs.has_attached_single_use_inputs() {
        return Err(lift_member_error_with_event(
            RedbStorageError::TableInvariant {
                table_id,
                violation: RedbTableInvariantViolation::ValueEncodingMalformed,
            },
            scope,
            idempotency_key,
            fencing_token,
            tx_inputs.into_unconsumed_inputs(),
        ));
    }

    if member_decl
        .cross_slot_relations()
        .contains(&StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence)
    {
        for item in tx_inputs.attached_single_use_inputs() {
            if item.secret_form().is_some() {
                return Err(lift_member_error_with_event(
                    RedbStorageError::TableInvariant {
                        table_id,
                        violation: RedbTableInvariantViolation::PersistedErrorForbidden,
                    },
                    scope,
                    idempotency_key,
                    fencing_token,
                    tx_inputs.into_unconsumed_inputs(),
                ));
            }
        }
    }

    for item in tx_inputs.attached_single_use_inputs() {
        if let Err(err) = validate_non_secret_single_use_receipt(item) {
            return Err(lift_member_error_with_event(
                err,
                scope,
                idempotency_key,
                fencing_token,
                tx_inputs.into_unconsumed_inputs(),
            ));
        }
    }

    Ok(ValidatedFreshCall {
        mutation: ValidatedMutation::Transaction {
            form: tx_form,
            view: decoded.view,
        },
        failure_scope: scope,
        unconsumed_inputs: tx_inputs.into_unconsumed_inputs(),
    })
}

fn validate_fresh_checkpoint(
    member_decl: &StorageDeclaration,
    idempotency_key: StageIdempotencyKey,
    fencing_token: Option<FencingToken>,
    input_fingerprint: Option<InputFingerprint>,
    cp_inputs: StorageCheckpointInvocationInputs,
) -> Result<ValidatedFreshCall, Box<StorageError>> {
    let cp_form = cp_inputs.request.form();
    let scope = StorageFailureScope::Checkpoint(cp_form);

    let validated = match cp_inputs.validate_for_form(cp_form) {
        Ok(validated) => validated,
        Err(decl_err) => {
            return Err(lift_member_error_with_event(
                RedbStorageError::StorageDeclaration(Box::new(decl_err)),
                scope,
                idempotency_key,
                fencing_token,
                StorageUnconsumedInputs::from_checkpoint_ticket(
                    CheckpointTicketUnconsumedInputParams {
                        migration_ticket: cp_inputs.migration_ticket,
                    },
                ),
            ));
        }
    };

    if validated.request_view.idempotency_key != idempotency_key
        || validated.request_view.fencing_token != fencing_token
        || input_fingerprint != Some(validated.request_view.input_fingerprint)
    {
        return Err(lift_member_error_with_event(
            RedbStorageError::CheckpointPrecondition {
                store_root: cp_form.store_root(),
                operation_kind: cp_form.operation_kind(),
            },
            scope,
            idempotency_key,
            fencing_token,
            StorageUnconsumedInputs::from_checkpoint_ticket(
                CheckpointTicketUnconsumedInputParams {
                    migration_ticket: cp_inputs.migration_ticket,
                },
            ),
        ));
    }

    let has_matching_root_schema = member_decl.accepted_table_schemas().iter().any(|s| {
        s.store_root() == cp_form.store_root()
            && s.schema_version() == cp_form.source_or_active_version()
    });
    for &table_schema in &validated.request_view.table_schemas {
        if !member_decl.accepted_table_schemas().contains(&table_schema)
            || (has_matching_root_schema && table_schema.store_root() != cp_form.store_root())
        {
            return Err(lift_member_error_with_event(
                RedbStorageError::CheckpointPrecondition {
                    store_root: cp_form.store_root(),
                    operation_kind: cp_form.operation_kind(),
                },
                scope,
                idempotency_key,
                fencing_token,
                StorageUnconsumedInputs::from_checkpoint_ticket(
                    CheckpointTicketUnconsumedInputParams {
                        migration_ticket: cp_inputs.migration_ticket,
                    },
                ),
            ));
        }
    }

    Ok(ValidatedFreshCall {
        mutation: ValidatedMutation::Checkpoint {
            form: cp_form,
            request_view: validated.request_view,
            ticket_view: validated.ticket_view,
        },
        failure_scope: scope,
        unconsumed_inputs: StorageUnconsumedInputs::from_checkpoint_ticket(
            CheckpointTicketUnconsumedInputParams {
                migration_ticket: cp_inputs.migration_ticket,
            },
        ),
    })
}

pub(super) fn validate_invoke_intake(
    member_decl: &StorageDeclaration,
    params: StoragePortParams,
    payload: StoragePayload,
) -> Result<ValidatedInvokeIntake, Box<StorageError>> {
    let idempotency_key = payload.idempotency_key;
    let fencing_token = payload.fencing_token;
    let input_fingerprint = payload.input_fingerprint;
    let scope_kind = idempotency_key.scope_kind();

    match payload.envelope {
        StorageInvocationEnvelope::Fresh(input) => {
            let (input_forms, primary_slot, failure_scope, target_root) = match &input {
                StorageInput::Transaction(tx_inputs) => {
                    let tx_form = tx_inputs.request().form();
                    let table_schema_form = match params.plan_params.operation_plan() {
                        StorageStageOperationPlan::Transaction {
                            expected_table_schema,
                            ..
                        } => expected_table_schema,
                        StorageStageOperationPlan::Checkpoint { .. } => tx_form.table_schema(),
                    };
                    (
                        StorageInputForms::Transaction(StorageTransactionInputForms {
                            table_schema_form,
                            transaction_request_form: tx_form,
                            expected_budget_domain: None,
                            expected_commitment_scheme: None,
                            expected_locator_kind: None,
                            expected_principal_id_form: None,
                            expected_entitlement_id_form: None,
                            idempotency_scope: Some(scope_kind),
                        }),
                        StorageInputSlot::TransactionRequestSlot,
                        StorageFailureScope::Transaction(tx_form),
                        tx_form.table_schema().store_root(),
                    )
                }
                StorageInput::Checkpoint(cp_inputs) => {
                    let cp_form = cp_inputs.request.form();
                    let migration_ticket_form = cp_inputs.migration_ticket.as_ref().map(|t| {
                        StorageMigrationTicketSlotForm {
                            ticket_checkpoint_form: t.checkpoint_form(),
                            single_use_form: t.single_use_form_descriptor(),
                        }
                    });
                    (
                        StorageInputForms::Checkpoint(StorageCheckpointInputForms {
                            checkpoint_request_form: cp_form,
                            migration_ticket_form,
                            idempotency_scope: Some(scope_kind),
                        }),
                        StorageInputSlot::CheckpointRequestSlot,
                        StorageFailureScope::Checkpoint(cp_form),
                        cp_form.store_root(),
                    )
                }
            };

            if let Err(refusal) = accept_storage_forms(
                &StorageAcceptanceDeps,
                StorageAcceptanceParams {
                    plan_params: params.plan_params,
                },
                StorageAcceptancePayload {
                    declaration: member_decl,
                    input_forms,
                },
            ) {
                if !member_decl.scoped_store_roots().contains(&target_root) {
                    tracing::warn!(
                        target: REDB_STORAGE_TRACING_TARGET,
                        setting_key = RedbStorageSettingKey::ScopedStoreRoots.name(),
                        store_root = target_root.name(),
                        "redb_storage_store_root_out_of_scope"
                    );
                }
                emit_refusal_outcome_event(
                    StorageDisposition::ValueRefusal,
                    "receipt_form_refusal",
                );
                let expected_slot = refusal.refused_slot.unwrap_or(primary_slot);
                return Err(Box::new(StorageError::from_pre_custody_refusal(
                    PreCustodyRefusalStorageErrorParams {
                        disposition: StoragePreCustodyDisposition::ValueRefusal,
                        detail: StorageRecoverableRefusalDetail::ReceiptFormRefusal {
                            expected_slot,
                        },
                        context: Some(build_failure_context(
                            failure_scope,
                            idempotency_key,
                            fencing_token,
                        )),
                        unconsumed_single_use_inputs: input.into_unconsumed_inputs(),
                    },
                )));
            }

            let fresh = match input {
                StorageInput::Transaction(tx_inputs) => validate_fresh_transaction(
                    member_decl,
                    params.plan_params,
                    idempotency_key,
                    fencing_token,
                    input_fingerprint,
                    tx_inputs,
                )?,
                StorageInput::Checkpoint(cp_inputs) => validate_fresh_checkpoint(
                    member_decl,
                    idempotency_key,
                    fencing_token,
                    input_fingerprint,
                    cp_inputs,
                )?,
            };
            Ok(ValidatedInvokeIntake::Fresh(Box::new(fresh)))
        }
        StorageInvocationEnvelope::ResumeByKey => {
            let (input_forms, operation_form, primary_slot, failure_scope, mutates_state) =
                match params.plan_params.operation_plan() {
                    StorageStageOperationPlan::Transaction {
                        expected_table_schema,
                        required_mode,
                        requires_fencing_token,
                        ..
                    } => {
                        let tx_form = project_plan_tx_form(
                            expected_table_schema,
                            required_mode,
                            requires_fencing_token,
                        );
                        (
                            StorageInputForms::Transaction(StorageTransactionInputForms {
                                table_schema_form: expected_table_schema,
                                transaction_request_form: tx_form,
                                expected_budget_domain: None,
                                expected_commitment_scheme: None,
                                expected_locator_kind: None,
                                expected_principal_id_form: None,
                                expected_entitlement_id_form: None,
                                idempotency_scope: Some(scope_kind),
                            }),
                            StorageFailedOperationForm::Transaction(tx_form),
                            StorageInputSlot::TransactionRequestSlot,
                            StorageFailureScope::Transaction(tx_form),
                            required_mode.mutates_state(),
                        )
                    }
                    StorageStageOperationPlan::Checkpoint {
                        target_store_root,
                        operation_kind,
                        source_or_active_version,
                        target_version,
                    } => {
                        let cp_form = project_plan_cp_form(
                            target_store_root,
                            operation_kind,
                            source_or_active_version,
                            target_version,
                        );
                        let migration_ticket_form = cp_form.single_use_ticket_form().map(|su| {
                            StorageMigrationTicketSlotForm {
                                ticket_checkpoint_form: cp_form,
                                single_use_form: su,
                            }
                        });
                        (
                            StorageInputForms::Checkpoint(StorageCheckpointInputForms {
                                checkpoint_request_form: cp_form,
                                migration_ticket_form,
                                idempotency_scope: Some(scope_kind),
                            }),
                            StorageFailedOperationForm::Checkpoint(cp_form),
                            StorageInputSlot::CheckpointRequestSlot,
                            StorageFailureScope::Checkpoint(cp_form),
                            operation_kind.mutates_state(),
                        )
                    }
                };

            let maybe_refused_slot = match accept_storage_forms(
                &StorageAcceptanceDeps,
                StorageAcceptanceParams {
                    plan_params: params.plan_params,
                },
                StorageAcceptancePayload {
                    declaration: member_decl,
                    input_forms,
                },
            ) {
                Err(refusal) => Some(refusal.refused_slot.unwrap_or(primary_slot)),
                Ok(_) => {
                    if !member_decl.performs_irreversible_effect() || !mutates_state {
                        Some(primary_slot)
                    } else {
                        None
                    }
                }
            };
            if let Some(expected_slot) = maybe_refused_slot {
                emit_refusal_outcome_event(
                    StorageDisposition::ValueRefusal,
                    "receipt_form_refusal",
                );
                return Err(Box::new(StorageError::from_pre_custody_refusal(
                    PreCustodyRefusalStorageErrorParams {
                        disposition: StoragePreCustodyDisposition::ValueRefusal,
                        detail: StorageRecoverableRefusalDetail::ReceiptFormRefusal {
                            expected_slot,
                        },
                        context: Some(build_failure_context(
                            failure_scope,
                            idempotency_key,
                            fencing_token,
                        )),
                        unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
                            EmptyStorageUnconsumedInputsParams,
                        ),
                    },
                )));
            }
            Ok(ValidatedInvokeIntake::Resume(ValidatedResumeCall {
                operation_form,
                failure_scope,
            }))
        }
    }
}
