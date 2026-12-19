//! `MalformedEncodingsRefusedWithSingleUseRecovery` consumer-contract check verifying shrinking malformed encodings,
//! secret-bearing transaction attachment refusals, non-empty `ReadSnapshot` attachment refusals, contradicting
//! `CompareAndSwapRecord` precondition conflicts, and fresh never-staged `checkpoint_id_bytes64` conflicts across direct
//! [`crate::port::IStoragePort::invoke`] and [`super::call_storage`] with intact single-use move recovery.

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
use crate::error::{StorageDisposition, StorageSingleUseInput};
use crate::port::{
    StorageInput, StorageInvocationEnvelope, StoragePayload, StorageTransactionInvocationInputs,
    StorageTransactionInvocationInputsConstructorParams,
};

use super::consumer_contract::invoke_consumer_leg;
use super::contract_draws::{
    build_non_secret_multi_input_single_use_vec, build_secret_bearing_single_use_vec,
    draw_malformed_cp_request_at_path, draw_malformed_ticket_at_path,
    draw_malformed_tx_request_at_path,
};
use super::contract_staging::{
    plan_for_checkpoint_form, plan_for_transaction_form, reconstruct_ticket_from_view,
    select_scoped_checkpoint_table_schemas,
};
use super::interface_contract::{
    ConsumerCaseTarget, ConsumerExecutionLeg, ContractCallCursor, ExpectedRefusalCheck,
    InternalContractStepReturn, InternalPayloadReturn, InternalValidTxFrameReturn,
    SampleDrawCoordinates, StorageConsumerContractSubject, ValidTransactionFrame,
};

async fn expect_value_refusal_with_recovery(
    target: ConsumerCaseTarget<'_>,
    check: ExpectedRefusalCheck,
) -> InternalContractStepReturn {
    match invoke_consumer_leg(check.leg, target, check.plan, check.payload).await {
        Ok(_) => Err(check.accepted_detail),
        Err(error) => {
            if error.disposition() != StorageDisposition::ValueRefusal
                || error.into_unconsumed_single_use_inputs() != check.expected_recovered
            {
                return Err(check.recovery_detail);
            }
            Ok(())
        }
    }
}

fn build_tx_payload_from_frame(
    frame: ValidTransactionFrame,
    attached_single_use_inputs: Vec<StorageSingleUseInput>,
) -> InternalPayloadReturn {
    let inputs = StorageTransactionInvocationInputs::try_new(
        StorageTransactionInvocationInputsConstructorParams {
            request: frame.request,
            attached_single_use_inputs,
        },
    )
    .map_err(|err| format!("StorageTransactionInvocationInputs::try_new failed: {err}"))?;
    Ok(StoragePayload {
        idempotency_key: frame.idempotency_key,
        fencing_token: frame.fencing_token,
        input_fingerprint: frame.input_fingerprint,
        envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(inputs)),
    })
}

fn build_valid_single_op_tx_frame(
    cursor: &mut ContractCallCursor,
    tx_form: StorageTransactionForm,
    base_op: &StorageTableOperationView,
    fp_tag: u8,
) -> InternalValidTxFrameReturn {
    let stage_key = cursor.next_admitted_stage_key()?;
    let (fencing, fencing_token, input_fingerprint) = match tx_form {
        StorageTransactionForm::ReadSnapshot { .. } => {
            (StorageTransactionFencingView::ReadOnly, None, None)
        }
        StorageTransactionForm::AtomicWrite { .. } => {
            let fp = cursor.next_fingerprint(fp_tag)?;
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
            let fp = cursor.next_fingerprint(fp_tag)?;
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
                operations: vec![base_op.clone()],
            },
        })
        .map_err(|err| format!("valid transaction frame try_new failed: {err}"))?;
    Ok(ValidTransactionFrame {
        request,
        idempotency_key: stage_key,
        fencing_token,
        input_fingerprint,
    })
}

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
        let (attached_inputs, expected) = if tx_form.mode().mutates_state() {
            (
                build_non_secret_multi_input_single_use_vec(0xA2_u8)?,
                build_non_secret_multi_input_single_use_vec(0xA2_u8)?,
            )
        } else {
            (Vec::new(), Vec::new())
        };
        let payload = build_tx_payload_from_frame(
            ValidTransactionFrame {
                request: malformed.clone(),
                idempotency_key: stage_key,
                fencing_token: tok_opt,
                input_fingerprint: fp_opt,
            },
            attached_inputs,
        )?;
        expect_value_refusal_with_recovery(
            target,
            ExpectedRefusalCheck {
                leg,
                plan,
                payload,
                expected_recovered: expected,
                accepted_detail: format!(
                    "leg `{}` accepted malformed tx encoding on `{}`",
                    leg.name(),
                    tx_form.name()
                ),
                recovery_detail: format!(
                    "leg `{}` malformed tx refusal failed ValueRefusal/recovery on `{}`",
                    leg.name(),
                    tx_form.name()
                ),
            },
        )
        .await?;
    }

    if case_index == 0 {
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
            .map_err(|err| format!("seed tx decode failed: {err}"))?
            .view
            .operations
            .into_iter()
            .next()
            .ok_or_else(|| String::from("seed tx lacked operation"))?;

        for leg in ConsumerExecutionLeg::ALL {
            let secret_frame = build_valid_single_op_tx_frame(cursor, tx_form, &first_op, 0xA6_u8)?;
            let attached_secret = build_secret_bearing_single_use_vec(0xA6_u8)?;
            let expected_secret = build_secret_bearing_single_use_vec(0xA6_u8)?;
            let secret_payload = build_tx_payload_from_frame(secret_frame, attached_secret)?;
            expect_value_refusal_with_recovery(
                target,
                ExpectedRefusalCheck {
                    leg,
                    plan,
                    payload: secret_payload,
                    expected_recovered: expected_secret,
                    accepted_detail: format!(
                        "leg `{}` accepted secret-bearing transaction attachment on `{}`",
                        leg.name(),
                        tx_form.name()
                    ),
                    recovery_detail: format!(
                        "leg `{}` secret-bearing transaction attachment refusal failed ValueRefusal/recovery on `{}`",
                        leg.name(),
                        tx_form.name()
                    ),
                },
            )
            .await?;
        }

        if !tx_form.mode().mutates_state() {
            for leg in ConsumerExecutionLeg::ALL {
                let read_frame =
                    build_valid_single_op_tx_frame(cursor, tx_form, &first_op, 0xA7_u8)?;
                let attached_non_secret = build_non_secret_multi_input_single_use_vec(0xA7_u8)?;
                let expected_non_secret = build_non_secret_multi_input_single_use_vec(0xA7_u8)?;
                let read_payload = build_tx_payload_from_frame(read_frame, attached_non_secret)?;
                expect_value_refusal_with_recovery(
                    target,
                    ExpectedRefusalCheck {
                        leg,
                        plan,
                        payload: read_payload,
                        expected_recovered: expected_non_secret,
                        accepted_detail: format!(
                            "leg `{}` accepted non-empty attached_single_use_inputs on ReadSnapshot `{}`",
                            leg.name(),
                            tx_form.name()
                        ),
                        recovery_detail: format!(
                            "leg `{}` ReadSnapshot attachment refusal failed ValueRefusal/recovery on `{}`",
                            leg.name(),
                            tx_form.name()
                        ),
                    },
                )
                .await?;
            }
        }

        if tx_form.mode().mutates_state() {
            let StorageTableOperationView::UpsertRecord { key, record } = first_op else {
                return Err(String::from("default mutating tx op was not UpsertRecord"));
            };

            for stage_delete_first in [true, false] {
                let stage_op = if stage_delete_first {
                    StorageTableOperationView::DeleteByKey { key: key.clone() }
                } else {
                    StorageTableOperationView::UpsertRecord {
                        key: key.clone(),
                        record: record.clone(),
                    }
                };
                let contradicting_expected = if stage_delete_first {
                    Some(record.clone())
                } else {
                    None
                };
                let conflict_op = StorageTableOperationView::CompareAndSwapRecord {
                    key: key.clone(),
                    expected_existing: contradicting_expected,
                    replacement: record.clone(),
                };
                for leg in ConsumerExecutionLeg::ALL {
                    let stage_frame =
                        build_valid_single_op_tx_frame(cursor, tx_form, &stage_op, 0xA3_u8)?;
                    let stage_payload = build_tx_payload_from_frame(stage_frame, Vec::new())?;
                    invoke_consumer_leg(leg, target, plan, stage_payload)
                        .await
                        .map_err(|err| format!("CAS conflict stage setup failed: {err}"))?;

                    let conflict_frame =
                        build_valid_single_op_tx_frame(cursor, tx_form, &conflict_op, 0xA4_u8)?;
                    let attached_conflict = build_non_secret_multi_input_single_use_vec(0xA5_u8)?;
                    let expected = build_non_secret_multi_input_single_use_vec(0xA5_u8)?;
                    let conflict_payload =
                        build_tx_payload_from_frame(conflict_frame, attached_conflict)?;
                    expect_value_refusal_with_recovery(
                        target,
                        ExpectedRefusalCheck {
                            leg,
                            plan,
                            payload: conflict_payload,
                            expected_recovered: expected,
                            accepted_detail: format!(
                                "leg `{}` accepted contradicting CompareAndSwapRecord on `{}`",
                                leg.name(),
                                tx_form.name()
                            ),
                            recovery_detail: format!(
                                "leg `{}` CAS conflict failed ValueRefusal/recovery on `{}`",
                                leg.name(),
                                tx_form.name()
                            ),
                        },
                    )
                    .await?;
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
        expect_value_refusal_with_recovery(
            target,
            ExpectedRefusalCheck {
                leg,
                plan,
                payload,
                expected_recovered: expected,
                accepted_detail: format!(
                    "leg `{}` accepted malformed checkpoint request on `{}`",
                    leg.name(),
                    cp_form.name()
                ),
                recovery_detail: format!(
                    "leg `{}` malformed checkpoint refusal failed ValueRefusal/recovery",
                    leg.name()
                ),
            },
        )
        .await?;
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
            expect_value_refusal_with_recovery(
                target,
                ExpectedRefusalCheck {
                    leg,
                    plan,
                    payload,
                    expected_recovered: vec![StorageSingleUseInput::CheckpointTicket(
                        expected_malformed_ticket,
                    )],
                    accepted_detail: format!(
                        "leg `{}` accepted malformed single-use ticket on `{}`",
                        leg.name(),
                        cp_form.name()
                    ),
                    recovery_detail: format!(
                        "leg `{}` malformed ticket refusal failed ValueRefusal/recovery",
                        leg.name()
                    ),
                },
            )
            .await?;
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
            expect_value_refusal_with_recovery(
                target,
                ExpectedRefusalCheck {
                    leg,
                    plan,
                    payload,
                    expected_recovered: expected,
                    accepted_detail: format!(
                        "leg `{}` accepted never-staged checkpoint_id_bytes64 on `{}`",
                        leg.name(),
                        cp_form.name()
                    ),
                    recovery_detail: format!(
                        "leg `{}` never-staged checkpoint conflict failed ValueRefusal/recovery",
                        leg.name()
                    ),
                },
            )
            .await?;
        }
    }

    Ok(())
}
