//! `DeclaredBoundsAdmittedAndOutOfBoundsRefused` consumer-contract check across direct
//! [`crate::port::IStoragePort::invoke`] and [`super::call_storage`].

use std::collections::BTreeSet;

use crate::declaration::{
    DecodeStorageCheckpointResponseParams, DecodeStorageTransactionRequestParams,
    DecodeStorageTransactionResponseParams, MAX_TRANSACTION_OPERATIONS_U16,
    MIN_STORAGE_UNIX_MILLIS, STORAGE_BYTES64_WIDTH, STORAGE_PRESENCE_NONCE_BYTES,
    SingleUseCheckpointTicketView, SingleUseStorageCheckpointTicketConstructorParamsOverrides,
    StorageCheckpointForm, StorageCheckpointInvocationInputs,
    StorageCheckpointRequestConstructorParams, StorageCheckpointRequestProduct,
    StorageCheckpointRequestView, StorageCheckpointResultForm, StoragePlanParams,
    StoragePlanParamsConstructorParams, StorageStageOperationPlan, StorageTableSchemaForm,
    StorageTransactionFencingView, StorageTransactionForm,
    StorageTransactionRequestConstructorParams,
    StorageTransactionRequestConstructorParamsOverrides, StorageTransactionRequestProduct,
    StorageTransactionRequestView, StorageTransactionResultForm,
    build_single_use_storage_checkpoint_ticket, build_storage_transaction_request_product,
};
use crate::error::{StorageDisposition, StorageSingleUseInput};
use crate::port::{
    StorageInput, StorageInvocationEnvelope, StorageOutput, StoragePayload,
    StorageTransactionInvocationInputs, StorageTransactionInvocationInputsConstructorParams,
};

use super::consumer_contract::invoke_consumer_leg;
use super::contract_draws::build_non_secret_multi_input_single_use_vec;
use super::contract_staging::{
    mutating_prerequisite_for_checkpoint, plan_for_checkpoint_form, plan_for_transaction_form,
    reconstruct_ticket_from_view, select_scoped_checkpoint_table_schemas,
};
use super::interface_contract::{
    ConsumerCaseTarget, ConsumerExecutionLeg, ContractCallCursor, InternalContractStepReturn,
    StorageConsumerContractSubject,
};

pub(super) async fn verify_declared_bounds_case(
    target: ConsumerCaseTarget<'_>,
    cursor: &mut ContractCallCursor,
    subject: StorageConsumerContractSubject,
) -> InternalContractStepReturn {
    match subject {
        StorageConsumerContractSubject::TableSchema(schema) => {
            let tx_form = StorageTransactionForm::ReadSnapshot {
                table_schema: schema,
            };
            verify_tx_bounds(target, cursor, tx_form).await
        }
        StorageConsumerContractSubject::Transaction(tx_form) => {
            verify_tx_bounds(target, cursor, tx_form).await
        }
        StorageConsumerContractSubject::Checkpoint(cp_form) => {
            verify_cp_bounds(target, cursor, cp_form).await
        }
    }
}

async fn verify_tx_bounds(
    target: ConsumerCaseTarget<'_>,
    cursor: &mut ContractCallCursor,
    tx_form: StorageTransactionForm,
) -> InternalContractStepReturn {
    let member = target.member;
    let base_product = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(tx_form),
            view: None,
        },
    );
    let base_op = base_product
        .decode_receipt(DecodeStorageTransactionRequestParams {
            accepted_form: tx_form,
        })
        .map_err(|err| format!("base tx decode failed: {err}"))?
        .view
        .operations
        .into_iter()
        .next()
        .ok_or_else(|| String::from("base tx lacked operations"))?;

    let member_max = member.declaration.max_operations_per_transaction();
    let max_usize = usize::from(member_max);
    let expected_res_form = StorageTransactionResultForm::from_request_form(tx_form);

    for bound_count in [1_usize, max_usize] {
        for leg in ConsumerExecutionLeg::ALL {
            let stage_key = cursor.next_admitted_stage_key()?;
            let (fencing, tok_opt, fp_opt) = match tx_form {
                StorageTransactionForm::ReadSnapshot { .. } => {
                    (StorageTransactionFencingView::ReadOnly, None, None)
                }
                StorageTransactionForm::AtomicWrite { .. } => {
                    let fp = cursor.next_fingerprint(0x81_u8)?;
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
                    let fp = cursor.next_fingerprint(0x82_u8)?;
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
            let ops = vec![base_op.clone(); bound_count];
            let req = StorageTransactionRequestProduct::try_new(
                StorageTransactionRequestConstructorParams {
                    form: tx_form,
                    view: StorageTransactionRequestView {
                        fencing,
                        operations: ops,
                    },
                },
            )
            .map_err(|err| format!("in-bound tx try_new failed: {err}"))?;
            let attached_inputs = if tx_form.mode().mutates_state() {
                build_non_secret_multi_input_single_use_vec(0x80_u8)?
            } else {
                Vec::new()
            };
            let tx_inputs = StorageTransactionInvocationInputs::try_new(
                StorageTransactionInvocationInputsConstructorParams {
                    request: req,
                    attached_single_use_inputs: attached_inputs,
                },
            )
            .map_err(|err| format!("StorageTransactionInvocationInputs::try_new failed: {err}"))?;
            let plan = plan_for_transaction_form(tx_form, member_max)?;
            let payload = StoragePayload {
                idempotency_key: stage_key,
                fencing_token: tok_opt,
                input_fingerprint: fp_opt,
                envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(tx_inputs)),
            };
            let out = invoke_consumer_leg(leg, target, plan, payload)
                .await
                .map_err(|err| {
                    format!(
                        "leg `{}` rejected admitted bound {bound_count} on `{}`: {err}",
                        leg.name(),
                        tx_form.name()
                    )
                })?;
            let StorageOutput::Transaction(resp) = out else {
                return Err(String::from("unexpected Checkpoint output on tx bound"));
            };
            resp.decode_receipt(DecodeStorageTransactionResponseParams {
                accepted_form: expected_res_form,
                expected_request_form: Some(tx_form),
            })
            .map_err(|err| format!("in-bound tx response decode failed: {err}"))?;
        }
    }

    let tight_plan = plan_for_transaction_form(tx_form, 1_u16)?;
    for leg in ConsumerExecutionLeg::ALL {
        let stage_key = cursor.next_admitted_stage_key()?;
        let (fencing, tok_opt, fp_opt) = match tx_form {
            StorageTransactionForm::ReadSnapshot { .. } => {
                (StorageTransactionFencingView::ReadOnly, None, None)
            }
            StorageTransactionForm::AtomicWrite { .. } => {
                let fp = cursor.next_fingerprint(0x83_u8)?;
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
                let fp = cursor.next_fingerprint(0x84_u8)?;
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
        let over_req =
            StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
                form: tx_form,
                view: StorageTransactionRequestView {
                    fencing,
                    operations: vec![base_op.clone(), base_op.clone()],
                },
            })
            .map_err(|err| format!("2-op tx try_new failed: {err}"))?;
        let (attached_inputs, expected) = if tx_form.mode().mutates_state() {
            (
                build_non_secret_multi_input_single_use_vec(0x85_u8)?,
                build_non_secret_multi_input_single_use_vec(0x85_u8)?,
            )
        } else {
            (Vec::new(), Vec::new())
        };
        let over_inputs = StorageTransactionInvocationInputs::try_new(
            StorageTransactionInvocationInputsConstructorParams {
                request: over_req,
                attached_single_use_inputs: attached_inputs,
            },
        )
        .map_err(|err| format!("StorageTransactionInvocationInputs::try_new failed: {err}"))?;
        let over_payload = StoragePayload {
            idempotency_key: stage_key,
            fencing_token: tok_opt,
            input_fingerprint: fp_opt,
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(over_inputs)),
        };
        match invoke_consumer_leg(leg, target, tight_plan, over_payload).await {
            Ok(_) => {
                return Err(format!(
                    "leg `{}` accepted 2-op batch exceeding max_batch_operations=1 on `{}`",
                    leg.name(),
                    tx_form.name()
                ));
            }
            Err(error) => {
                if error.disposition() != StorageDisposition::ValueRefusal
                    || error.into_unconsumed_single_use_inputs() != expected
                {
                    return Err(format!(
                        "leg `{}` out-of-bounds batch refusal failed ValueRefusal/recovery on `{}`",
                        leg.name(),
                        tx_form.name()
                    ));
                }
            }
        }
    }

    if member_max < MAX_TRANSACTION_OPERATIONS_U16 {
        let over_member_plan = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
            operation_plan: StorageStageOperationPlan::Transaction {
                expected_table_schema: tx_form.table_schema(),
                required_mode: tx_form.mode(),
                requires_fencing_token: tx_form.requires_fencing_token(),
                max_batch_operations: member_max.saturating_add(1),
            },
        })
        .map_err(|err| format!("over_member_plan try_new failed: {err}"))?;
        for leg in ConsumerExecutionLeg::ALL {
            let stage_key = cursor.next_admitted_stage_key()?;
            let (attached_inputs, expected) = if tx_form.mode().mutates_state() {
                (
                    build_non_secret_multi_input_single_use_vec(0x86_u8)?,
                    build_non_secret_multi_input_single_use_vec(0x86_u8)?,
                )
            } else {
                (Vec::new(), Vec::new())
            };
            let over_member_inputs = StorageTransactionInvocationInputs::try_new(
                StorageTransactionInvocationInputsConstructorParams {
                    request: base_product.clone(),
                    attached_single_use_inputs: attached_inputs,
                },
            )
            .map_err(|err| format!("StorageTransactionInvocationInputs::try_new failed: {err}"))?;
            let payload = StoragePayload {
                idempotency_key: stage_key,
                fencing_token: None,
                input_fingerprint: None,
                envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                    over_member_inputs,
                )),
            };
            match invoke_consumer_leg(leg, target, over_member_plan, payload).await {
                Ok(_) => {
                    return Err(format!(
                        "leg `{}` accepted plan exceeding member max_operations_per_transaction",
                        leg.name()
                    ));
                }
                Err(error) => {
                    if error.disposition() != StorageDisposition::ValueRefusal
                        || error.into_unconsumed_single_use_inputs() != expected
                    {
                        return Err(String::from(
                            "over-member-ceiling refusal failed ValueRefusal/recovery",
                        ));
                    }
                }
            }
        }
    }

    Ok(())
}

async fn verify_cp_bounds(
    target: ConsumerCaseTarget<'_>,
    cursor: &mut ContractCallCursor,
    cp_form: StorageCheckpointForm,
) -> InternalContractStepReturn {
    let member = target.member;
    let all_ver_schemas: BTreeSet<StorageTableSchemaForm> = StorageTableSchemaForm::ALL
        .into_iter()
        .filter(|s| s.schema_version() == cp_form.source_or_active_version())
        .collect();
    let max_scoped =
        select_scoped_checkpoint_table_schemas(&member.declaration, cp_form, &all_ver_schemas);
    let min_scoped: BTreeSet<StorageTableSchemaForm> = max_scoped.iter().copied().take(1).collect();
    let prereq_opt = mutating_prerequisite_for_checkpoint(cp_form);
    let prereq_accepted = match prereq_opt {
        None => true,
        Some(p) => member.declaration.accepted_checkpoint_forms().contains(&p),
    };
    let expected_res_form = StorageCheckpointResultForm::from_request_form(cp_form);

    for schemas_bound in [min_scoped, max_scoped] {
        for leg in ConsumerExecutionLeg::ALL {
            let cp_id = cursor.next_checkpoint_id();
            let commitment = [0x9A_u8; STORAGE_BYTES64_WIDTH];
            if let Some(prereq_form) = prereq_opt
                && prereq_accepted
            {
                let p_key = cursor.next_admitted_stage_key()?;
                let p_fp = cursor.next_fingerprint(0x91_u8)?;
                let p_req = StorageCheckpointRequestProduct::try_new(
                    StorageCheckpointRequestConstructorParams {
                        form: prereq_form,
                        view: StorageCheckpointRequestView {
                            idempotency_key: p_key,
                            fencing_token: None,
                            input_fingerprint: p_fp,
                            checkpoint_id_bytes64: cp_id,
                            requested_at_unix_millis: MIN_STORAGE_UNIX_MILLIS,
                            table_schemas: schemas_bound.clone(),
                        },
                    },
                )
                .map_err(|err| format!("cp bound prereq try_new failed: {err}"))?;
                let p_ticket = if prereq_form.requires_single_use_ticket() {
                    Some(reconstruct_ticket_from_view(
                        prereq_form,
                        SingleUseCheckpointTicketView {
                            presence_nonce: [0x92_u8; STORAGE_PRESENCE_NONCE_BYTES],
                            migration_target_commitment: commitment,
                            issued_at_unix_millis: MIN_STORAGE_UNIX_MILLIS,
                        },
                    )?)
                } else {
                    None
                };
                let p_payload = StoragePayload {
                    idempotency_key: p_key,
                    fencing_token: None,
                    input_fingerprint: Some(p_fp),
                    envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                        StorageCheckpointInvocationInputs {
                            request: p_req,
                            migration_ticket: p_ticket,
                        },
                    )),
                };
                invoke_consumer_leg(
                    leg,
                    target,
                    plan_for_checkpoint_form(prereq_form)?,
                    p_payload,
                )
                .await
                .map_err(|err| format!("cp bound prereq failed: {err}"))?;
            }

            let t_key = cursor.next_admitted_stage_key()?;
            let t_fp = cursor.next_fingerprint(0x93_u8)?;
            let t_req = StorageCheckpointRequestProduct::try_new(
                StorageCheckpointRequestConstructorParams {
                    form: cp_form,
                    view: StorageCheckpointRequestView {
                        idempotency_key: t_key,
                        fencing_token: None,
                        input_fingerprint: t_fp,
                        checkpoint_id_bytes64: cp_id,
                        requested_at_unix_millis: MIN_STORAGE_UNIX_MILLIS,
                        table_schemas: schemas_bound.clone(),
                    },
                },
            )
            .map_err(|err| format!("cp bound target try_new failed: {err}"))?;
            let ticket_view = SingleUseCheckpointTicketView {
                presence_nonce: [0x94_u8; STORAGE_PRESENCE_NONCE_BYTES],
                migration_target_commitment: commitment,
                issued_at_unix_millis: MIN_STORAGE_UNIX_MILLIS,
            };
            let t_ticket = if cp_form.requires_single_use_ticket() {
                Some(reconstruct_ticket_from_view(cp_form, ticket_view)?)
            } else {
                None
            };
            let expected_rec = if cp_form.requires_single_use_ticket() {
                vec![StorageSingleUseInput::CheckpointTicket(
                    reconstruct_ticket_from_view(cp_form, ticket_view)?,
                )]
            } else {
                Vec::new()
            };
            let t_payload = StoragePayload {
                idempotency_key: t_key,
                fencing_token: None,
                input_fingerprint: Some(t_fp),
                envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                    StorageCheckpointInvocationInputs {
                        request: t_req,
                        migration_ticket: t_ticket,
                    },
                )),
            };
            let outcome =
                invoke_consumer_leg(leg, target, plan_for_checkpoint_form(cp_form)?, t_payload)
                    .await;

            if prereq_accepted {
                let StorageOutput::Checkpoint(resp) =
                    outcome.map_err(|err| format!("cp bound target failed: {err}"))?
                else {
                    return Err(String::from("unexpected tx output on cp bound"));
                };
                resp.decode_receipt(DecodeStorageCheckpointResponseParams {
                    accepted_form: expected_res_form,
                    expected_request_form: Some(cp_form),
                })
                .map_err(|err| format!("cp bound response decode failed: {err}"))?;
            } else {
                match outcome {
                    Ok(_) => {
                        return Err(String::from(
                            "unseeded cp bound spuriously succeeded without mutating prerequisite",
                        ));
                    }
                    Err(error) => {
                        if error.disposition() != StorageDisposition::ValueRefusal
                            || error.into_unconsumed_single_use_inputs() != expected_rec
                        {
                            return Err(String::from(
                                "unseeded cp bound failed ValueRefusal/ticket recovery",
                            ));
                        }
                    }
                }
            }
        }
    }

    if let Some(unaccepted_schema) = all_ver_schemas
        .into_iter()
        .find(|s| !member.declaration.accepted_table_schemas().contains(s))
    {
        let plan = plan_for_checkpoint_form(cp_form)?;
        for leg in ConsumerExecutionLeg::ALL {
            let t_key = cursor.next_admitted_stage_key()?;
            let t_fp = cursor.next_fingerprint(0x95_u8)?;
            let bad_req = StorageCheckpointRequestProduct::try_new(
                StorageCheckpointRequestConstructorParams {
                    form: cp_form,
                    view: StorageCheckpointRequestView {
                        idempotency_key: t_key,
                        fencing_token: None,
                        input_fingerprint: t_fp,
                        checkpoint_id_bytes64: cursor.next_checkpoint_id(),
                        requested_at_unix_millis: MIN_STORAGE_UNIX_MILLIS,
                        table_schemas: BTreeSet::from([unaccepted_schema]),
                    },
                },
            )
            .map_err(|err| format!("out-of-scope cp schema try_new failed: {err}"))?;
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
                idempotency_key: t_key,
                fencing_token: None,
                input_fingerprint: Some(t_fp),
                envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                    StorageCheckpointInvocationInputs {
                        request: bad_req,
                        migration_ticket: ticket,
                    },
                )),
            };
            match invoke_consumer_leg(leg, target, plan, payload).await {
                Ok(_) => {
                    return Err(String::from(
                        "checkpoint with unaccepted table_schema spuriously succeeded",
                    ));
                }
                Err(error) => {
                    if error.disposition() != StorageDisposition::ValueRefusal
                        || error.into_unconsumed_single_use_inputs() != expected
                    {
                        return Err(String::from(
                            "out-of-scope checkpoint schema failed ValueRefusal/recovery",
                        ));
                    }
                }
            }
        }
    }

    Ok(())
}
