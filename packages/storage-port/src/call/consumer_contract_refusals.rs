//! `UnacceptedClosedFormVariantsRefused` consumer-contract check verifying omitted closed variants, cross-domain,
//! cross-slot, `SagaRun`-scope, and invalid `ResumeByKey` refusals across direct [`crate::port::IStoragePort::invoke`]
//! and [`super::call_storage`] with intact single-use move recovery.

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};

use crate::declaration::{
    DecodeStorageTransactionRequestParams,
    SingleUseStorageCheckpointTicketConstructorParamsOverrides, StorageCheckpointForm,
    StorageCheckpointInvocationInputs, StorageCheckpointOperationKind,
    StorageCheckpointRequestConstructorParamsOverrides, StoragePlanParams,
    StoragePlanParamsConstructorParams, StorageStageOperationPlan, StorageTableSchemaForm,
    StorageTransactionFencingView, StorageTransactionForm, StorageTransactionMode,
    StorageTransactionRequestConstructorParams,
    StorageTransactionRequestConstructorParamsOverrides, StorageTransactionRequestProduct,
    StorageTransactionRequestView, build_single_use_storage_checkpoint_ticket,
    build_storage_checkpoint_request_product, build_storage_transaction_request_product,
};
use crate::error::{
    EmptyStorageUnconsumedInputsParams, StorageDisposition, StorageSingleUseInput,
    StorageUnconsumedInputs,
};
use crate::port::{
    StorageInput, StorageInvocationEnvelope, StoragePayload, StorageTransactionInvocationInputs,
    StorageTransactionInvocationInputsParts,
};

use super::consumer_contract::invoke_consumer_leg;
use super::contract_draws::{
    build_non_secret_multi_input_single_use_vec, build_non_secret_multi_input_unconsumed,
};
use super::contract_staging::{plan_for_checkpoint_form, plan_for_transaction_form};
use super::interface_contract::{
    CoherentUnacceptedTxInvocation, ConsumerCaseTarget, ConsumerExecutionLeg, ContractCallCursor,
    InternalCoherentUnacceptedTxReturn, InternalContractStepReturn, RefusalRecoveryAssertionParams,
    StorageConsumerContractSubject,
};

fn build_coherent_unaccepted_tx_invocation(
    cursor: &mut ContractCallCursor,
    tx_form: StorageTransactionForm,
    tag: u8,
) -> InternalCoherentUnacceptedTxReturn {
    let seed_req = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(tx_form),
            view: None,
        },
    );
    let operations = seed_req
        .decode_receipt(DecodeStorageTransactionRequestParams {
            accepted_form: tx_form,
        })
        .map_err(|err| format!("unaccepted tx seed decode failed: {err}"))?
        .view
        .operations;
    let stage_key = cursor.next_admitted_stage_key()?;
    let (fencing, fencing_token, input_fingerprint) = match tx_form {
        StorageTransactionForm::ReadSnapshot { .. } => {
            (StorageTransactionFencingView::ReadOnly, None, None)
        }
        StorageTransactionForm::AtomicWrite { .. } => {
            let fp = cursor.next_fingerprint(tag)?;
            (
                StorageTransactionFencingView::StageIdempotent {
                    idempotency_key: stage_key,
                    input_fingerprint: fp,
                },
                None,
                Some(fp),
            )
        }
        StorageTransactionForm::LeaseFencedAtomicWrite { .. } => {
            let tok = cursor.next_fencing_token()?;
            let fp = cursor.next_fingerprint(tag)?;
            (
                StorageTransactionFencingView::LeaseFenced {
                    idempotency_key: stage_key,
                    fencing_token: tok,
                    input_fingerprint: fp,
                },
                Some(tok),
                Some(fp),
            )
        }
    };
    let request =
        StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
            form: tx_form,
            view: StorageTransactionRequestView {
                fencing,
                operations,
            },
        })
        .map_err(|err| format!("unaccepted tx coherent try_new failed: {err}"))?;
    let (attached, expected_recovered) = if tx_form.mode().mutates_state() {
        (
            build_non_secret_multi_input_unconsumed(tag)?,
            build_non_secret_multi_input_single_use_vec(tag)?,
        )
    } else {
        (
            StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
            Vec::new(),
        )
    };
    Ok(CoherentUnacceptedTxInvocation {
        payload: StoragePayload {
            idempotency_key: stage_key,
            fencing_token,
            input_fingerprint,
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                StorageTransactionInvocationInputs::from_parts(
                    StorageTransactionInvocationInputsParts {
                        request,
                        attached_single_use_inputs: attached,
                    },
                ),
            )),
        },
        expected_recovered,
    })
}

async fn assert_refused_with_recovery(
    target: ConsumerCaseTarget<'_>,
    assertion: RefusalRecoveryAssertionParams<'_>,
) -> InternalContractStepReturn {
    let leg = assertion.leg;
    let context_label = assertion.context_label;
    match invoke_consumer_leg(leg, target, assertion.plan_params, assertion.payload).await {
        Ok(_) => Err(format!(
            "leg `{}` spuriously accepted `{context_label}`",
            leg.name()
        )),
        Err(error) => {
            if error.disposition() != StorageDisposition::ValueRefusal {
                return Err(format!(
                    "leg `{}` `{context_label}` returned `{}` instead of value_refusal",
                    leg.name(),
                    error.disposition().name()
                ));
            }
            if error.into_unconsumed_single_use_inputs() != assertion.expected_recovered {
                return Err(format!(
                    "leg `{}` `{context_label}` failed single-use move recovery",
                    leg.name()
                ));
            }
            Ok(())
        }
    }
}

pub(super) async fn verify_unaccepted_variants_case(
    target: ConsumerCaseTarget<'_>,
    cursor: &mut ContractCallCursor,
    subject: StorageConsumerContractSubject,
) -> InternalContractStepReturn {
    let member = target.member;
    let max_ops = member.declaration.max_operations_per_transaction();
    match subject {
        StorageConsumerContractSubject::TableSchema(schema) => {
            if member
                .declaration
                .accepted_table_schemas()
                .contains(&schema)
            {
                return verify_cross_slot_and_scope_refusals_for_schema(
                    target, cursor, schema, max_ops,
                )
                .await;
            }
            for tx_form in [
                StorageTransactionForm::ReadSnapshot {
                    table_schema: schema,
                },
                StorageTransactionForm::AtomicWrite {
                    table_schema: schema,
                },
            ] {
                let plan = plan_for_transaction_form(tx_form, max_ops)?;
                for leg in ConsumerExecutionLeg::ALL {
                    let built = build_coherent_unaccepted_tx_invocation(
                        cursor,
                        tx_form,
                        schema.wire_code(),
                    )?;
                    assert_refused_with_recovery(
                        target,
                        RefusalRecoveryAssertionParams {
                            leg,
                            plan_params: plan,
                            payload: built.payload,
                            expected_recovered: built.expected_recovered,
                            context_label: schema.name(),
                        },
                    )
                    .await?;
                }
            }
            Ok(())
        }
        StorageConsumerContractSubject::Transaction(tx_form) => {
            if member
                .declaration
                .accepted_transaction_forms()
                .contains(&tx_form)
            {
                return verify_tx_scope_and_domain_refusals(target, cursor, tx_form, max_ops).await;
            }
            let plan = plan_for_transaction_form(tx_form, max_ops)?;
            for leg in ConsumerExecutionLeg::ALL {
                let built =
                    build_coherent_unaccepted_tx_invocation(cursor, tx_form, tx_form.wire_code())?;
                assert_refused_with_recovery(
                    target,
                    RefusalRecoveryAssertionParams {
                        leg,
                        plan_params: plan,
                        payload: built.payload,
                        expected_recovered: built.expected_recovered,
                        context_label: tx_form.name(),
                    },
                )
                .await?;
            }
            Ok(())
        }
        StorageConsumerContractSubject::Checkpoint(cp_form) => {
            if member
                .declaration
                .accepted_checkpoint_forms()
                .contains(&cp_form)
            {
                return verify_cp_ticket_and_resume_refusals(target, cursor, cp_form).await;
            }
            let plan = plan_for_checkpoint_form(cp_form)?;
            let req = build_storage_checkpoint_request_product(
                StorageCheckpointRequestConstructorParamsOverrides {
                    form: Some(cp_form),
                    view: None,
                },
            );
            for leg in ConsumerExecutionLeg::ALL {
                let stage_key = cursor.next_admitted_stage_key()?;
                let fp = cursor.next_fingerprint(cp_form.wire_code())?;
                let (ticket, expected) = if cp_form.requires_single_use_ticket() {
                    let t1 = build_single_use_storage_checkpoint_ticket(
                        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                            checkpoint_form: Some(cp_form),
                            view: None,
                        },
                    );
                    let t2 = build_single_use_storage_checkpoint_ticket(
                        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                            checkpoint_form: Some(cp_form),
                            view: None,
                        },
                    );
                    (Some(t1), vec![StorageSingleUseInput::CheckpointTicket(t2)])
                } else {
                    (None, Vec::new())
                };
                let payload = StoragePayload {
                    idempotency_key: stage_key,
                    fencing_token: None,
                    input_fingerprint: Some(fp),
                    envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                        StorageCheckpointInvocationInputs {
                            request: req.clone(),
                            migration_ticket: ticket,
                        },
                    )),
                };
                assert_refused_with_recovery(
                    target,
                    RefusalRecoveryAssertionParams {
                        leg,
                        plan_params: plan,
                        payload,
                        expected_recovered: expected,
                        context_label: cp_form.name(),
                    },
                )
                .await?;
            }
            Ok(())
        }
    }
}

async fn verify_cross_slot_and_scope_refusals_for_schema(
    target: ConsumerCaseTarget<'_>,
    cursor: &mut ContractCallCursor,
    schema: StorageTableSchemaForm,
    max_ops: u16,
) -> InternalContractStepReturn {
    let read_plan = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
        operation_plan: StorageStageOperationPlan::Transaction {
            expected_table_schema: schema,
            required_mode: StorageTransactionMode::ReadOnlySnapshot,
            requires_fencing_token: false,
            max_batch_operations: max_ops,
        },
    })
    .map_err(|err| format!("read plan failed: {err}"))?;
    for leg in ConsumerExecutionLeg::ALL {
        let stage_key = cursor.next_admitted_stage_key()?;
        let resume_payload = StoragePayload {
            idempotency_key: stage_key,
            fencing_token: None,
            input_fingerprint: None,
            envelope: StorageInvocationEnvelope::ResumeByKey,
        };
        assert_refused_with_recovery(
            target,
            RefusalRecoveryAssertionParams {
                leg,
                plan_params: read_plan,
                payload: resume_payload,
                expected_recovered: Vec::new(),
                context_label: "read_only_resume_by_key",
            },
        )
        .await?;
    }
    Ok(())
}

async fn verify_tx_scope_and_domain_refusals(
    target: ConsumerCaseTarget<'_>,
    cursor: &mut ContractCallCursor,
    tx_form: StorageTransactionForm,
    max_ops: u16,
) -> InternalContractStepReturn {
    let tx_plan = plan_for_transaction_form(tx_form, max_ops)?;
    let req = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(tx_form),
            view: None,
        },
    );
    let cp_plan = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
        operation_plan: StorageStageOperationPlan::Checkpoint {
            target_store_root: tx_form.table_schema().store_root(),
            operation_kind: StorageCheckpointOperationKind::CreateConsistentCheckpoint,
            source_or_active_version: tx_form.table_schema().schema_version(),
            target_version: tx_form.table_schema().schema_version(),
        },
    })
    .map_err(|err| format!("cross-domain cp plan failed: {err}"))?;

    for leg in ConsumerExecutionLeg::ALL {
        let saga_run_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind: IdempotencyScopeKind::SagaRun,
            correlation_id: [0x91_u8; CORRELATION_ID_BYTE_LENGTH],
            stage_identity_digest: [0x92_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            issued_at_unix_millis: 1_700_000_000_123,
        })
        .map_err(|err| format!("SagaRun key failed: {err}"))?;
        let attached_saga = build_non_secret_multi_input_unconsumed(0x71_u8)?;
        let expected_saga = build_non_secret_multi_input_single_use_vec(0x71_u8)?;
        let saga_payload = StoragePayload {
            idempotency_key: saga_run_key,
            fencing_token: None,
            input_fingerprint: None,
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                StorageTransactionInvocationInputs::from_parts(
                    StorageTransactionInvocationInputsParts {
                        request: req.clone(),
                        attached_single_use_inputs: attached_saga,
                    },
                ),
            )),
        };
        assert_refused_with_recovery(
            target,
            RefusalRecoveryAssertionParams {
                leg,
                plan_params: tx_plan,
                payload: saga_payload,
                expected_recovered: expected_saga,
                context_label: "saga_run_idempotency_scope",
            },
        )
        .await?;

        let stage_key = cursor.next_admitted_stage_key()?;
        let attached_dom = build_non_secret_multi_input_unconsumed(0x72_u8)?;
        let expected_dom = build_non_secret_multi_input_single_use_vec(0x72_u8)?;
        let dom_payload = StoragePayload {
            idempotency_key: stage_key,
            fencing_token: None,
            input_fingerprint: None,
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                StorageTransactionInvocationInputs::from_parts(
                    StorageTransactionInvocationInputsParts {
                        request: req.clone(),
                        attached_single_use_inputs: attached_dom,
                    },
                ),
            )),
        };
        assert_refused_with_recovery(
            target,
            RefusalRecoveryAssertionParams {
                leg,
                plan_params: cp_plan,
                payload: dom_payload,
                expected_recovered: expected_dom,
                context_label: "cross_domain_tx_on_checkpoint_plan",
            },
        )
        .await?;
    }
    Ok(())
}

async fn verify_cp_ticket_and_resume_refusals(
    target: ConsumerCaseTarget<'_>,
    cursor: &mut ContractCallCursor,
    cp_form: StorageCheckpointForm,
) -> InternalContractStepReturn {
    let plan = plan_for_checkpoint_form(cp_form)?;
    let req = build_storage_checkpoint_request_product(
        StorageCheckpointRequestConstructorParamsOverrides {
            form: Some(cp_form),
            view: None,
        },
    );
    for leg in ConsumerExecutionLeg::ALL {
        let stage_key = cursor.next_admitted_stage_key()?;
        let fp = cursor.next_fingerprint(0x79_u8)?;
        if cp_form.requires_single_use_ticket() {
            let missing_ticket_payload = StoragePayload {
                idempotency_key: stage_key,
                fencing_token: None,
                input_fingerprint: Some(fp),
                envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                    StorageCheckpointInvocationInputs {
                        request: req.clone(),
                        migration_ticket: None,
                    },
                )),
            };
            assert_refused_with_recovery(
                target,
                RefusalRecoveryAssertionParams {
                    leg,
                    plan_params: plan,
                    payload: missing_ticket_payload,
                    expected_recovered: Vec::new(),
                    context_label: "missing_required_migration_ticket",
                },
            )
            .await?;
        } else {
            let unexpected_t1 = build_single_use_storage_checkpoint_ticket(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            );
            let unexpected_t2 = build_single_use_storage_checkpoint_ticket(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            );
            let unexpected_payload = StoragePayload {
                idempotency_key: stage_key,
                fencing_token: None,
                input_fingerprint: Some(fp),
                envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                    StorageCheckpointInvocationInputs {
                        request: req.clone(),
                        migration_ticket: Some(unexpected_t1),
                    },
                )),
            };
            assert_refused_with_recovery(
                target,
                RefusalRecoveryAssertionParams {
                    leg,
                    plan_params: plan,
                    payload: unexpected_payload,
                    expected_recovered: vec![StorageSingleUseInput::CheckpointTicket(
                        unexpected_t2,
                    )],
                    context_label: "unexpected_migration_ticket",
                },
            )
            .await?;
        }
    }
    Ok(())
}
