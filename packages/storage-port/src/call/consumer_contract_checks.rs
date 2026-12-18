//! `MalformedEncodingsRefusedWithSingleUseRecovery` consumer-contract check verifying shrinking malformed encodings,
//! contradicting `CompareAndSwapRecord` precondition conflicts, and fresh never-staged `checkpoint_id_bytes64`
//! conflicts across direct [`crate::port::IStoragePort::invoke`] and [`super::call_storage`] with intact single-use move recovery.

use crate::declaration::{
    DecodeStorageCheckpointRequestParams, DecodeStorageTransactionRequestParams,
    MIN_STORAGE_UNIX_MILLIS, STORAGE_BYTES64_WIDTH, STORAGE_PRESENCE_NONCE_BYTES,
    SingleUseCheckpointTicketView, StorageCheckpointForm, StorageCheckpointInvocationInputs,
    StorageCheckpointRequestConstructorParams, StorageCheckpointRequestConstructorParamsOverrides,
    StorageCheckpointRequestProduct, StorageCheckpointRequestView, StorageTableOperationView,
    StorageTransactionFencingView, StorageTransactionForm,
    StorageTransactionRequestConstructorParams,
    StorageTransactionRequestConstructorParamsOverrides, StorageTransactionRequestProduct,
    StorageTransactionRequestView, build_storage_checkpoint_request_product,
    build_storage_transaction_request_product,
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
    build_multi_input_single_use_vec, build_multi_input_unconsumed,
    draw_malformed_cp_request_at_path, draw_malformed_ticket_at_path,
    draw_malformed_tx_request_at_path,
};
use super::contract_staging::{
    plan_for_checkpoint_form, plan_for_transaction_form, reconstruct_ticket_from_view,
    select_scoped_checkpoint_table_schemas,
};
use super::interface_contract::{
    ConsumerCaseTarget, ConsumerExecutionLeg, ContractCallCursor, InternalContractStepReturn,
    SampleDrawCoordinates, StorageConsumerContractSubject,
};

pub(super) async fn verify_malformed_and_conflicts_case(
    target: ConsumerCaseTarget<'_>,
    cursor: &mut ContractCallCursor,
    subject: StorageConsumerContractSubject,
    draw: SampleDrawCoordinates<'_>,
) -> InternalContractStepReturn {
    match subject {
        StorageConsumerContractSubject::TableSchema(schema) => {
            let tx_form = StorageTransactionForm::ReadSnapshot {
                table_schema: schema,
            };
            verify_malformed_and_cas_conflicts_tx(target, cursor, tx_form, draw).await
        }
        StorageConsumerContractSubject::Transaction(tx_form) => {
            verify_malformed_and_cas_conflicts_tx(target, cursor, tx_form, draw).await
        }
        StorageConsumerContractSubject::Checkpoint(cp_form) => {
            verify_malformed_and_unseeded_conflicts_cp(target, cursor, cp_form, draw).await
        }
    }
}

async fn verify_malformed_and_cas_conflicts_tx(
    target: ConsumerCaseTarget<'_>,
    cursor: &mut ContractCallCursor,
    tx_form: StorageTransactionForm,
    draw: SampleDrawCoordinates<'_>,
) -> InternalContractStepReturn {
    let member = target.member;
    let case_index = draw.case_index;
    let malformed = draw_malformed_tx_request_at_path(
        tx_form,
        draw.sample_seed,
        draw.case_index,
        draw.decisions,
    )?;
    let max_ops = member.declaration.max_operations_per_transaction();
    let plan = plan_for_transaction_form(tx_form, max_ops)?;

    for leg in ConsumerExecutionLeg::ALL {
        let stage_key = cursor.next_admitted_stage_key()?;
        let tok_opt = if tx_form.requires_fencing_token() {
            Some(cursor.next_fencing_token()?)
        } else {
            None
        };
        let fp_opt = if tx_form.mode().mutates_state() {
            Some(cursor.next_fingerprint(0xA1_u8)?)
        } else {
            None
        };
        let attached = build_multi_input_unconsumed(0xA2_u8)?;
        let expected = build_multi_input_single_use_vec(0xA2_u8)?;
        let payload = StoragePayload {
            idempotency_key: stage_key,
            fencing_token: tok_opt,
            input_fingerprint: fp_opt,
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                StorageTransactionInvocationInputs::from_parts(
                    StorageTransactionInvocationInputsParts {
                        request: malformed.clone(),
                        attached_single_use_inputs: attached,
                    },
                ),
            )),
        };
        match invoke_consumer_leg(leg, target, plan, payload).await {
            Ok(_) => {
                return Err(format!(
                    "leg `{}` accepted malformed tx encoding on `{}`",
                    leg.name(),
                    tx_form.name()
                ));
            }
            Err(error) => {
                if error.disposition() != StorageDisposition::ValueRefusal
                    || error.into_unconsumed_single_use_inputs() != expected
                {
                    return Err(format!(
                        "leg `{}` malformed tx refusal failed ValueRefusal/recovery on `{}`",
                        leg.name(),
                        tx_form.name()
                    ));
                }
            }
        }
    }

    if tx_form.mode().mutates_state() && case_index == 0 {
        let seed_tx = build_storage_transaction_request_product(
            StorageTransactionRequestConstructorParamsOverrides {
                form: Some(tx_form),
                view: None,
            },
        );
        let first_op = seed_tx
            .decode_receipt(DecodeStorageTransactionRequestParams {
                accepted_form: tx_form,
            })
            .map_err(|err| format!("seed mutating tx decode failed: {err}"))?
            .view
            .operations
            .into_iter()
            .next()
            .ok_or_else(|| String::from("seed mutating tx lacked operation"))?;
        let StorageTableOperationView::UpsertRecord { key, record } = first_op else {
            return Err(String::from("default mutating tx op was not UpsertRecord"));
        };

        for stage_delete_first in [true, false] {
            for leg in ConsumerExecutionLeg::ALL {
                let s_key = cursor.next_admitted_stage_key()?;
                let s_fp = cursor.next_fingerprint(0xA3_u8)?;
                let (s_fencing, s_tok) = if tx_form.requires_fencing_token() {
                    let tok = cursor.next_fencing_token()?;
                    (
                        StorageTransactionFencingView::LeaseFenced {
                            idempotency_key: s_key,
                            fencing_token: tok,
                            input_fingerprint: s_fp,
                        },
                        Some(tok),
                    )
                } else {
                    (
                        StorageTransactionFencingView::StageIdempotent {
                            idempotency_key: s_key,
                            input_fingerprint: s_fp,
                        },
                        None,
                    )
                };
                let stage_op = if stage_delete_first {
                    StorageTableOperationView::DeleteByKey { key: key.clone() }
                } else {
                    StorageTableOperationView::UpsertRecord {
                        key: key.clone(),
                        record: record.clone(),
                    }
                };
                let stage_req = StorageTransactionRequestProduct::try_new(
                    StorageTransactionRequestConstructorParams {
                        form: tx_form,
                        view: StorageTransactionRequestView {
                            fencing: s_fencing,
                            operations: vec![stage_op],
                        },
                    },
                )
                .map_err(|err| format!("CAS conflict staging try_new failed: {err}"))?;
                let stage_payload = StoragePayload {
                    idempotency_key: s_key,
                    fencing_token: s_tok,
                    input_fingerprint: Some(s_fp),
                    envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                        StorageTransactionInvocationInputs::from_parts(
                            StorageTransactionInvocationInputsParts {
                                request: stage_req,
                                attached_single_use_inputs: StorageUnconsumedInputs::from_empty(
                                    EmptyStorageUnconsumedInputsParams,
                                ),
                            },
                        ),
                    )),
                };
                invoke_consumer_leg(leg, target, plan, stage_payload)
                    .await
                    .map_err(|err| format!("CAS conflict stage setup failed: {err}"))?;

                let c_key = cursor.next_admitted_stage_key()?;
                let c_fp = cursor.next_fingerprint(0xA4_u8)?;
                let (c_fencing, c_tok) = if tx_form.requires_fencing_token() {
                    let tok = cursor.next_fencing_token()?;
                    (
                        StorageTransactionFencingView::LeaseFenced {
                            idempotency_key: c_key,
                            fencing_token: tok,
                            input_fingerprint: c_fp,
                        },
                        Some(tok),
                    )
                } else {
                    (
                        StorageTransactionFencingView::StageIdempotent {
                            idempotency_key: c_key,
                            input_fingerprint: c_fp,
                        },
                        None,
                    )
                };
                let contradicting_expected = if stage_delete_first {
                    Some(record.clone())
                } else {
                    None
                };
                let conflict_req = StorageTransactionRequestProduct::try_new(
                    StorageTransactionRequestConstructorParams {
                        form: tx_form,
                        view: StorageTransactionRequestView {
                            fencing: c_fencing,
                            operations: vec![StorageTableOperationView::CompareAndSwapRecord {
                                key: key.clone(),
                                expected_existing: contradicting_expected,
                                replacement: record.clone(),
                            }],
                        },
                    },
                )
                .map_err(|err| format!("CAS conflict request try_new failed: {err}"))?;
                let attached = build_multi_input_unconsumed(0xA5_u8)?;
                let expected = build_multi_input_single_use_vec(0xA5_u8)?;
                let conflict_payload = StoragePayload {
                    idempotency_key: c_key,
                    fencing_token: c_tok,
                    input_fingerprint: Some(c_fp),
                    envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                        StorageTransactionInvocationInputs::from_parts(
                            StorageTransactionInvocationInputsParts {
                                request: conflict_req,
                                attached_single_use_inputs: attached,
                            },
                        ),
                    )),
                };
                match invoke_consumer_leg(leg, target, plan, conflict_payload).await {
                    Ok(_) => {
                        return Err(format!(
                            "leg `{}` accepted contradicting CompareAndSwapRecord on `{}`",
                            leg.name(),
                            tx_form.name()
                        ));
                    }
                    Err(error) => {
                        if error.disposition() != StorageDisposition::ValueRefusal
                            || error.into_unconsumed_single_use_inputs() != expected
                        {
                            return Err(format!(
                                "leg `{}` CAS conflict failed ValueRefusal/recovery on `{}`",
                                leg.name(),
                                tx_form.name()
                            ));
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

async fn verify_malformed_and_unseeded_conflicts_cp(
    target: ConsumerCaseTarget<'_>,
    cursor: &mut ContractCallCursor,
    cp_form: StorageCheckpointForm,
    draw: SampleDrawCoordinates<'_>,
) -> InternalContractStepReturn {
    let member = target.member;
    let sample_seed = draw.sample_seed;
    let case_index = draw.case_index;
    let decisions = draw.decisions;
    let malformed_req =
        draw_malformed_cp_request_at_path(cp_form, sample_seed, case_index, decisions)?;
    let plan = plan_for_checkpoint_form(cp_form)?;
    let valid_ticket_view = SingleUseCheckpointTicketView {
        presence_nonce: [0xB1_u8; STORAGE_PRESENCE_NONCE_BYTES],
        migration_target_commitment: [0xB2_u8; STORAGE_BYTES64_WIDTH],
        issued_at_unix_millis: MIN_STORAGE_UNIX_MILLIS,
    };

    for leg in ConsumerExecutionLeg::ALL {
        let stage_key = cursor.next_admitted_stage_key()?;
        let fp = cursor.next_fingerprint(0xB3_u8)?;
        let (ticket, expected) = if cp_form.requires_single_use_ticket() {
            (
                Some(reconstruct_ticket_from_view(cp_form, valid_ticket_view)?),
                vec![StorageSingleUseInput::CheckpointTicket(
                    reconstruct_ticket_from_view(cp_form, valid_ticket_view)?,
                )],
            )
        } else {
            (None, Vec::new())
        };
        let payload = StoragePayload {
            idempotency_key: stage_key,
            fencing_token: None,
            input_fingerprint: Some(fp),
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                StorageCheckpointInvocationInputs {
                    request: malformed_req.clone(),
                    migration_ticket: ticket,
                },
            )),
        };
        match invoke_consumer_leg(leg, target, plan, payload).await {
            Ok(_) => {
                return Err(format!(
                    "leg `{}` accepted malformed checkpoint request on `{}`",
                    leg.name(),
                    cp_form.name()
                ));
            }
            Err(error) => {
                if error.disposition() != StorageDisposition::ValueRefusal
                    || error.into_unconsumed_single_use_inputs() != expected
                {
                    return Err(format!(
                        "leg `{}` malformed checkpoint refusal failed ValueRefusal/recovery",
                        leg.name()
                    ));
                }
            }
        }
    }

    let seed_cp = build_storage_checkpoint_request_product(
        StorageCheckpointRequestConstructorParamsOverrides {
            form: Some(cp_form),
            view: None,
        },
    );
    let seed_decoded = seed_cp
        .decode_receipt(DecodeStorageCheckpointRequestParams {
            accepted_form: cp_form,
        })
        .map_err(|err| format!("seed cp decode failed: {err}"))?;
    let scoped_schemas = select_scoped_checkpoint_table_schemas(
        &member.declaration,
        cp_form,
        &seed_decoded.view.table_schemas,
    );

    if cp_form.requires_single_use_ticket() {
        for leg in ConsumerExecutionLeg::ALL {
            let malformed_ticket =
                draw_malformed_ticket_at_path(cp_form, sample_seed, case_index, decisions)?;
            let expected_malformed_ticket =
                draw_malformed_ticket_at_path(cp_form, sample_seed, case_index, decisions)?;
            let stage_key = cursor.next_admitted_stage_key()?;
            let fp = cursor.next_fingerprint(0xB4_u8)?;
            let valid_req = StorageCheckpointRequestProduct::try_new(
                StorageCheckpointRequestConstructorParams {
                    form: cp_form,
                    view: StorageCheckpointRequestView {
                        idempotency_key: stage_key,
                        fencing_token: None,
                        input_fingerprint: fp,
                        checkpoint_id_bytes64: cursor.next_checkpoint_id(),
                        requested_at_unix_millis: MIN_STORAGE_UNIX_MILLIS,
                        table_schemas: scoped_schemas.clone(),
                    },
                },
            )
            .map_err(|err| format!("valid cp req for malformed ticket failed: {err}"))?;
            let payload = StoragePayload {
                idempotency_key: stage_key,
                fencing_token: None,
                input_fingerprint: Some(fp),
                envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                    StorageCheckpointInvocationInputs {
                        request: valid_req,
                        migration_ticket: Some(malformed_ticket),
                    },
                )),
            };
            match invoke_consumer_leg(leg, target, plan, payload).await {
                Ok(_) => {
                    return Err(format!(
                        "leg `{}` accepted malformed single-use ticket on `{}`",
                        leg.name(),
                        cp_form.name()
                    ));
                }
                Err(error) => {
                    let expected = vec![StorageSingleUseInput::CheckpointTicket(
                        expected_malformed_ticket,
                    )];
                    if error.disposition() != StorageDisposition::ValueRefusal
                        || error.into_unconsumed_single_use_inputs() != expected
                    {
                        return Err(format!(
                            "leg `{}` malformed ticket refusal failed ValueRefusal/recovery",
                            leg.name()
                        ));
                    }
                }
            }
        }
    }

    let is_prerequisite_dependent = match cp_form {
        StorageCheckpointForm::CreateCheckpoint { .. }
        | StorageCheckpointForm::PrepareMigration { .. } => false,
        StorageCheckpointForm::VerifyCheckpoint { .. }
        | StorageCheckpointForm::RollbackCheckpoint { .. }
        | StorageCheckpointForm::CommitMigration { .. } => true,
    };
    if is_prerequisite_dependent && case_index == 0 {
        for leg in ConsumerExecutionLeg::ALL {
            let stage_key = cursor.next_admitted_stage_key()?;
            let fp = cursor.next_fingerprint(0xB5_u8)?;
            let unseeded_req = StorageCheckpointRequestProduct::try_new(
                StorageCheckpointRequestConstructorParams {
                    form: cp_form,
                    view: StorageCheckpointRequestView {
                        idempotency_key: stage_key,
                        fencing_token: None,
                        input_fingerprint: fp,
                        checkpoint_id_bytes64: cursor.next_checkpoint_id(),
                        requested_at_unix_millis: MIN_STORAGE_UNIX_MILLIS,
                        table_schemas: scoped_schemas.clone(),
                    },
                },
            )
            .map_err(|err| format!("unseeded conflict cp try_new failed: {err}"))?;
            let (ticket, expected) = if cp_form.requires_single_use_ticket() {
                (
                    Some(reconstruct_ticket_from_view(cp_form, valid_ticket_view)?),
                    vec![StorageSingleUseInput::CheckpointTicket(
                        reconstruct_ticket_from_view(cp_form, valid_ticket_view)?,
                    )],
                )
            } else {
                (None, Vec::new())
            };
            let payload = StoragePayload {
                idempotency_key: stage_key,
                fencing_token: None,
                input_fingerprint: Some(fp),
                envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                    StorageCheckpointInvocationInputs {
                        request: unseeded_req,
                        migration_ticket: ticket,
                    },
                )),
            };
            match invoke_consumer_leg(leg, target, plan, payload).await {
                Ok(_) => {
                    return Err(format!(
                        "leg `{}` accepted never-staged checkpoint_id_bytes64 on `{}`",
                        leg.name(),
                        cp_form.name()
                    ));
                }
                Err(error) => {
                    if error.disposition() != StorageDisposition::ValueRefusal
                        || error.into_unconsumed_single_use_inputs() != expected
                    {
                        return Err(format!(
                            "leg `{}` never-staged checkpoint conflict failed ValueRefusal/recovery",
                            leg.name()
                        ));
                    }
                }
            }
        }
    }

    Ok(())
}
