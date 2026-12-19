//! Synchronous on-receipt form acceptance, outer-edge fault checks, and borrow-only pre-custody byte/header/bound/attachment
//! validation for [`super::InMemoryStoragePort`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use protocol_products::deployment_identity::DeploymentIdReceiptParams;

use crate::acceptance::{
    StorageAcceptanceDeps, StorageAcceptanceParams, StorageAcceptancePayload, accept_storage_forms,
};
use crate::declaration::{
    DecodeSingleUseStorageCheckpointTicketParams, DecodeStorageTransactionRequestParams,
    StorageCheckpointInvocationInputs, StorageCrossSlotRelation, StorageStageOperationPlan,
    StorageTransactionFencingView,
};
use crate::error::{
    CheckpointTicketUnconsumedInputParams, EmptyStorageUnconsumedInputsParams,
    PreCustodyMemberStorageErrorParams, PreCustodyRefusalStorageErrorParams,
    ScopedStorageFailureContextParams, StorageError, StorageFailedOperationForm,
    StorageFailureContext, StorageFailureScope, StoragePreCustodyDisposition,
    StorageRecoverableRefusalDetail, StorageSingleUseInput, StorageUnconsumedInputs,
};
use crate::port::{
    StorageInput, StorageInvocationEnvelope, StoragePayload, StoragePortParams,
    StorageTransactionInvocationInputs,
};

use super::interface::{
    BoundReachedEvent, InternalPortExecReturn, InternalUnitMemberReturn,
    InternalValidatedFreshReturn, MutatingCallContext, StagedInFlightMutation,
    StorageSubstituteMemberError, SubstituteInvokeTelemetry, SubstituteSpanMetadata,
    SubstituteSyncInvokeResult, SubstituteTimer, ValidatedFreshInvocation,
};
use super::substitute::InMemoryStoragePort;
use super::substitute_helpers::{project_fresh_acceptance, project_resume_acceptance};

fn validate_non_secret_single_use_receipt(
    item: &StorageSingleUseInput,
) -> InternalUnitMemberReturn {
    match item {
        StorageSingleUseInput::CheckpointTicket(ticket) => {
            ticket
                .decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
                    accepted_form: ticket.checkpoint_form(),
                })
                .map_err(StorageSubstituteMemberError::Declaration)?;
            Ok(())
        }
        StorageSingleUseInput::DeploymentId(deploy) => {
            deploy
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: deploy.form_descriptor(),
                })
                .map_err(StorageSubstituteMemberError::DeploymentIdentity)?;
            Ok(())
        }
        StorageSingleUseInput::BoundaryWrapper(wrapper) => {
            wrapper
                .inspect_for_receipt(ReceiptInspectionParams {
                    accepted_form: wrapper.form_descriptor(),
                })
                .map_err(StorageSubstituteMemberError::SingleUseWrapper)?;
            Ok(())
        }
    }
}

impl InMemoryStoragePort {
    pub(super) const fn build_failure_context(
        scope: StorageFailureScope,
        idempotency_key: StageIdempotencyKey,
        fencing_token: Option<FencingToken>,
    ) -> StorageFailureContext {
        StorageFailureContext::from_scope(ScopedStorageFailureContextParams {
            scope,
            stage_idempotency_key: Some(idempotency_key),
            fencing_token,
        })
    }

    pub(super) fn build_pre_custody_member_error(
        &self,
        disposition: StoragePreCustodyDisposition,
        member_error: StorageSubstituteMemberError,
        scope: StorageFailureScope,
        idempotency_key: StageIdempotencyKey,
        fencing_token: Option<FencingToken>,
        unconsumed_single_use_inputs: StorageUnconsumedInputs,
    ) -> Box<StorageError> {
        Box::new(StorageError::from_pre_custody_member(
            PreCustodyMemberStorageErrorParams {
                disposition,
                member_id: self.declaration.member_id(),
                source: Box::new(member_error),
                context: Some(Self::build_failure_context(
                    scope,
                    idempotency_key,
                    fencing_token,
                )),
                unconsumed_single_use_inputs,
            },
        ))
    }

    fn validate_fresh_transaction(
        &self,
        params: StoragePortParams,
        idempotency_key: StageIdempotencyKey,
        fencing_token: Option<FencingToken>,
        input_fingerprint: Option<InputFingerprint>,
        tx_inputs: StorageTransactionInvocationInputs,
        bound_reached: &mut Option<BoundReachedEvent>,
    ) -> InternalValidatedFreshReturn {
        let tx_form = tx_inputs.request().form();
        let scope = StorageFailureScope::Transaction(tx_form);
        let operation_form = StorageFailedOperationForm::Transaction(tx_form);

        let decoded =
            match tx_inputs
                .request()
                .decode_receipt(DecodeStorageTransactionRequestParams {
                    accepted_form: tx_form,
                }) {
                Ok(decoded) => decoded,
                Err(decl_err) => {
                    return Err(self.build_pre_custody_member_error(
                        StoragePreCustodyDisposition::ValueRefusal,
                        StorageSubstituteMemberError::Declaration(decl_err),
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
            return Err(self.build_pre_custody_member_error(
                StoragePreCustodyDisposition::ValueRefusal,
                StorageSubstituteMemberError::PayloadMetadataDisagreesWithRequest {
                    operation_form,
                },
                scope,
                idempotency_key,
                fencing_token,
                tx_inputs.into_unconsumed_inputs(),
            ));
        }

        let plan_max = match params.plan_params.operation_plan() {
            StorageStageOperationPlan::Transaction {
                max_batch_operations,
                ..
            } => max_batch_operations,
            StorageStageOperationPlan::Checkpoint { .. } => {
                self.declaration.max_operations_per_transaction()
            }
        };
        let effective_max = plan_max.min(self.declaration.max_operations_per_transaction());
        let actual_count = decoded.view.operations.len();
        if actual_count > usize::from(effective_max) {
            *bound_reached = Some(BoundReachedEvent::BatchOperations {
                actual_count,
                max_batch_operations: effective_max,
            });
            return Err(self.build_pre_custody_member_error(
                StoragePreCustodyDisposition::ValueRefusal,
                StorageSubstituteMemberError::BatchOperationsExceedPlanLimit {
                    actual_count,
                    max_batch_operations: effective_max,
                },
                scope,
                idempotency_key,
                fencing_token,
                tx_inputs.into_unconsumed_inputs(),
            ));
        }

        if !tx_form.mode().mutates_state() && tx_inputs.has_attached_single_use_inputs() {
            let attached_count = tx_inputs.attached_unconsumed_inputs().len();
            return Err(self.build_pre_custody_member_error(
                StoragePreCustodyDisposition::ValueRefusal,
                StorageSubstituteMemberError::UnexpectedSingleUseOnReadSnapshot { attached_count },
                scope,
                idempotency_key,
                fencing_token,
                tx_inputs.into_unconsumed_inputs(),
            ));
        }

        if self
            .declaration
            .cross_slot_relations()
            .contains(&StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence)
        {
            for item in tx_inputs.attached_single_use_inputs() {
                if let Some(secret_form) = item.secret_form() {
                    return Err(self.build_pre_custody_member_error(
                        StoragePreCustodyDisposition::ValueRefusal,
                        StorageSubstituteMemberError::SecretBearingSingleUseAttachment {
                            secret_form,
                            custody_class: secret_form.custody_class(),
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
            if let Err(member_err) = validate_non_secret_single_use_receipt(item) {
                return Err(self.build_pre_custody_member_error(
                    StoragePreCustodyDisposition::ValueRefusal,
                    member_err,
                    scope,
                    idempotency_key,
                    fencing_token,
                    tx_inputs.into_unconsumed_inputs(),
                ));
            }
        }

        Ok(ValidatedFreshInvocation {
            mutation: StagedInFlightMutation::Transaction {
                form: tx_form,
                view: decoded.view,
            },
            unconsumed_inputs: tx_inputs.into_unconsumed_inputs(),
        })
    }

    fn validate_fresh_checkpoint(
        &self,
        idempotency_key: StageIdempotencyKey,
        fencing_token: Option<FencingToken>,
        input_fingerprint: Option<InputFingerprint>,
        cp_inputs: StorageCheckpointInvocationInputs,
    ) -> InternalValidatedFreshReturn {
        let cp_form = cp_inputs.request.form();
        let scope = StorageFailureScope::Checkpoint(cp_form);
        let operation_form = StorageFailedOperationForm::Checkpoint(cp_form);

        let validated = match cp_inputs.validate_for_form(cp_form) {
            Ok(validated) => validated,
            Err(decl_err) => {
                return Err(self.build_pre_custody_member_error(
                    StoragePreCustodyDisposition::ValueRefusal,
                    StorageSubstituteMemberError::Declaration(decl_err),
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
            return Err(self.build_pre_custody_member_error(
                StoragePreCustodyDisposition::ValueRefusal,
                StorageSubstituteMemberError::PayloadMetadataDisagreesWithRequest {
                    operation_form,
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

        let has_matching_root_schema = self.declaration.accepted_table_schemas().iter().any(|s| {
            s.store_root() == cp_form.store_root()
                && s.schema_version() == cp_form.source_or_active_version()
        });
        for &table_schema in &validated.request_view.table_schemas {
            if !self
                .declaration
                .accepted_table_schemas()
                .contains(&table_schema)
                || (has_matching_root_schema && table_schema.store_root() != cp_form.store_root())
            {
                return Err(self.build_pre_custody_member_error(
                    StoragePreCustodyDisposition::ValueRefusal,
                    StorageSubstituteMemberError::UnacceptedCheckpointTableSchema {
                        checkpoint_form: cp_form,
                        table_schema,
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

        Ok(ValidatedFreshInvocation {
            mutation: StagedInFlightMutation::Checkpoint {
                form: cp_form,
                request_view: validated.request_view,
                ticket_view: validated.ticket_view,
            },
            unconsumed_inputs: StorageUnconsumedInputs::from_checkpoint_ticket(
                CheckpointTicketUnconsumedInputParams {
                    migration_ticket: cp_inputs.migration_ticket,
                },
            ),
        })
    }

    pub(super) fn execute_invoke_sync(
        &self,
        params: StoragePortParams,
        payload: StoragePayload,
        metadata: SubstituteSpanMetadata,
    ) -> SubstituteSyncInvokeResult {
        let timer = SubstituteTimer::start();
        let mut bound_reached = None;
        let mut is_replay = false;

        let exec_result: InternalPortExecReturn = match payload.envelope {
            StorageInvocationEnvelope::Fresh(input) => {
                let proj = project_fresh_acceptance(
                    params.plan_params,
                    payload.idempotency_key.scope_kind(),
                    &input,
                );
                if let Err(refusal) = accept_storage_forms(
                    &StorageAcceptanceDeps,
                    StorageAcceptanceParams {
                        plan_params: params.plan_params,
                    },
                    StorageAcceptancePayload {
                        declaration: &self.declaration,
                        input_forms: proj.input_forms,
                    },
                ) {
                    let expected_slot = refusal.refused_slot.unwrap_or(proj.primary_request_slot);
                    Err(Box::new(StorageError::from_pre_custody_refusal(
                        PreCustodyRefusalStorageErrorParams {
                            disposition: StoragePreCustodyDisposition::ValueRefusal,
                            detail: StorageRecoverableRefusalDetail::ReceiptFormRefusal {
                                expected_slot,
                            },
                            context: Some(Self::build_failure_context(
                                proj.failure_scope,
                                payload.idempotency_key,
                                payload.fencing_token,
                            )),
                            unconsumed_single_use_inputs: input.into_unconsumed_inputs(),
                        },
                    )))
                } else {
                    let mut guard = self.lock_state();
                    if let Some(outer_edge) = guard.outer_edge_fault {
                        Err(self.build_pre_custody_member_error(
                            outer_edge.disposition,
                            StorageSubstituteMemberError::OuterEdgePreCustody {
                                fault: outer_edge.fault,
                            },
                            proj.failure_scope,
                            payload.idempotency_key,
                            payload.fencing_token,
                            input.into_unconsumed_inputs(),
                        ))
                    } else {
                        let validated = match input {
                            StorageInput::Transaction(tx_inputs) => self
                                .validate_fresh_transaction(
                                    params,
                                    payload.idempotency_key,
                                    payload.fencing_token,
                                    payload.input_fingerprint,
                                    tx_inputs,
                                    &mut bound_reached,
                                ),
                            StorageInput::Checkpoint(cp_inputs) => self.validate_fresh_checkpoint(
                                payload.idempotency_key,
                                payload.fencing_token,
                                payload.input_fingerprint,
                                cp_inputs,
                            ),
                        };
                        match validated {
                            Err(boxed_err) => Err(boxed_err),
                            Ok(fresh) => self.execute_validated_fresh(
                                &mut guard,
                                MutatingCallContext {
                                    idempotency_key: payload.idempotency_key,
                                    fencing_token: payload.fencing_token,
                                    input_fingerprint: payload.input_fingerprint,
                                    failure_scope: proj.failure_scope,
                                },
                                fresh,
                                &mut bound_reached,
                                &mut is_replay,
                            ),
                        }
                    }
                }
            }
            StorageInvocationEnvelope::ResumeByKey => {
                let proj = project_resume_acceptance(
                    params.plan_params,
                    payload.idempotency_key.scope_kind(),
                );
                let maybe_refused_slot = match accept_storage_forms(
                    &StorageAcceptanceDeps,
                    StorageAcceptanceParams {
                        plan_params: params.plan_params,
                    },
                    StorageAcceptancePayload {
                        declaration: &self.declaration,
                        input_forms: proj.input_forms,
                    },
                ) {
                    Err(refusal) => Some(refusal.refused_slot.unwrap_or(proj.primary_plan_slot)),
                    Ok(_) => {
                        if !self.declaration.performs_irreversible_effect() || !proj.mutates_state {
                            Some(proj.primary_plan_slot)
                        } else {
                            None
                        }
                    }
                };

                if let Some(expected_slot) = maybe_refused_slot {
                    Err(Box::new(StorageError::from_pre_custody_refusal(
                        PreCustodyRefusalStorageErrorParams {
                            disposition: StoragePreCustodyDisposition::ValueRefusal,
                            detail: StorageRecoverableRefusalDetail::ReceiptFormRefusal {
                                expected_slot,
                            },
                            context: Some(Self::build_failure_context(
                                proj.failure_scope,
                                payload.idempotency_key,
                                payload.fencing_token,
                            )),
                            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
                                EmptyStorageUnconsumedInputsParams,
                            ),
                        },
                    )))
                } else {
                    let mut guard = self.lock_state();
                    if let Some(outer_edge) = guard.outer_edge_fault {
                        Err(self.build_pre_custody_member_error(
                            outer_edge.disposition,
                            StorageSubstituteMemberError::OuterEdgePreCustody {
                                fault: outer_edge.fault,
                            },
                            proj.failure_scope,
                            payload.idempotency_key,
                            payload.fencing_token,
                            StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
                        ))
                    } else {
                        self.execute_validated_resume(
                            &mut guard,
                            MutatingCallContext {
                                idempotency_key: payload.idempotency_key,
                                fencing_token: payload.fencing_token,
                                input_fingerprint: payload.input_fingerprint,
                                failure_scope: proj.failure_scope,
                            },
                            proj.operation_form,
                            &mut bound_reached,
                            &mut is_replay,
                        )
                    }
                }
            }
        };

        SubstituteSyncInvokeResult {
            outcome: exec_result.map_err(|boxed| *boxed),
            telemetry: SubstituteInvokeTelemetry {
                metadata,
                duration_micros: timer.elapsed_micros(),
                bound_reached,
                is_replay,
            },
        }
    }
}
