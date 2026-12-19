//! Implementation of [`super::StoragePortContractCheck::ReceiptAcceptanceMalformedAndSingleUseCustodyRefusals`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyScopeKind,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};

use crate::declaration::{
    DecodeStorageCheckpointRequestParams, DecodeStorageTransactionRequestParams,
    MIN_STORAGE_UNIX_MILLIS, STORAGE_BYTES64_WIDTH, STORAGE_PRESENCE_NONCE_BYTES,
    SingleUseCheckpointTicketView, StorageCheckpointForm, StorageCheckpointInvocationInputs,
    StorageCheckpointOperationKind, StorageCheckpointRequestConstructorParams,
    StorageCheckpointRequestConstructorParamsOverrides, StorageCheckpointRequestProduct,
    StorageCheckpointRequestView, StoragePlanParams, StoragePlanParamsConstructorParams,
    StorageStageOperationPlan, StorageTransactionFencingView, StorageTransactionForm,
    StorageTransactionMode, StorageTransactionRequestConstructorParams,
    StorageTransactionRequestConstructorParamsOverrides, StorageTransactionRequestProduct,
    StorageTransactionRequestView, build_storage_checkpoint_request_product,
    build_storage_transaction_request_product,
};
use crate::error::{
    EmptyStorageUnconsumedInputsParams, StorageSingleUseInput, StorageUnconsumedInputs,
};
use crate::port::{
    StorageInput, StorageInvocationEnvelope, StoragePayload, StorageTransactionInvocationInputs,
    StorageTransactionInvocationInputsConstructorParams, StorageTransactionInvocationInputsParts,
};

use super::interface_contract::{
    InternalPortContractStepReturn, PortCaseTarget, PortContractCallCursor, PortExecutionLeg,
    PortExpectedRefusalCheck, PortSampleDrawCoordinates, StoragePortContractSubject,
};
use super::port_contract_draws::{
    assert_port_refusal_with_recovery, build_coherent_tx_payload, build_non_secret_single_use_vec,
    build_non_secret_unconsumed, build_secret_bearing_single_use_vec, build_ticket_from_view,
    draw_malformed_cp_request, draw_malformed_ticket, draw_malformed_tx_request,
    plan_for_checkpoint, plan_for_transaction, select_scoped_checkpoint_schemas,
};

pub(super) async fn verify_receipt_malformed_and_custody_refusals(
    target: PortCaseTarget<'_>,
    cursor: &mut PortContractCallCursor,
    subject: StoragePortContractSubject,
    draw: PortSampleDrawCoordinates<'_>,
) -> InternalPortContractStepReturn {
    match subject {
        StoragePortContractSubject::TableSchema(schema) => {
            let read_form = StorageTransactionForm::ReadSnapshot {
                table_schema: schema,
            };
            if target
                .member
                .declaration
                .accepted_transaction_forms()
                .contains(&read_form)
            {
                verify_tx_refusals(target, cursor, read_form, draw).await
            } else if let Some(&tx_form) = target
                .member
                .declaration
                .accepted_transaction_forms()
                .iter()
                .find(|f| f.table_schema() == schema)
            {
                verify_tx_refusals(target, cursor, tx_form, draw).await
            } else {
                Ok(())
            }
        }
        StoragePortContractSubject::Transaction(tx_form) => {
            if target
                .member
                .declaration
                .accepted_transaction_forms()
                .contains(&tx_form)
            {
                verify_tx_refusals(target, cursor, tx_form, draw).await
            } else {
                Ok(())
            }
        }
        StoragePortContractSubject::Checkpoint(cp_form) => {
            if target
                .member
                .declaration
                .accepted_checkpoint_forms()
                .contains(&cp_form)
            {
                verify_cp_refusals(target, cursor, cp_form, draw).await
            } else {
                Ok(())
            }
        }
    }
}

async fn verify_tx_refusals(
    target: PortCaseTarget<'_>,
    cursor: &mut PortContractCallCursor,
    tx_form: StorageTransactionForm,
    draw: PortSampleDrawCoordinates<'_>,
) -> InternalPortContractStepReturn {
    let malformed_tx =
        draw_malformed_tx_request(tx_form, draw.sample_seed, draw.case_index, draw.decisions)?;
    let max_ops = target.member.declaration.max_operations_per_transaction();
    let tx_plan = plan_for_transaction(tx_form, max_ops)?;
    let tight_plan = plan_for_transaction(tx_form, 1_u16)?;
    let cross_cp_plan = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
        operation_plan: StorageStageOperationPlan::Checkpoint {
            target_store_root: tx_form.table_schema().store_root(),
            operation_kind: StorageCheckpointOperationKind::CreateConsistentCheckpoint,
            source_or_active_version: tx_form.table_schema().schema_version(),
            target_version: tx_form.table_schema().schema_version(),
        },
    })
    .map_err(|err| format!("cross_cp_plan try_new failed: {err}"))?;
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
        .map_err(|err| format!("seed_tx decode failed: {err}"))?
        .view
        .operations
        .into_iter()
        .next()
        .ok_or_else(|| String::from("seed_tx lacked operation"))?;

    for leg in PortExecutionLeg::ALL {
        let stage_key = cursor.next_admitted_stage_key()?;
        let tok_opt = if tx_form.requires_fencing_token() {
            Some(cursor.next_fencing_token()?)
        } else {
            None
        };
        let fp_opt = if tx_form.mode().mutates_state() {
            Some(cursor.next_fingerprint(0x51_u8)?)
        } else {
            None
        };
        let (mal_attached, mal_expected) = if tx_form.mode().mutates_state() {
            (
                build_non_secret_single_use_vec(0x51_u8)?,
                build_non_secret_single_use_vec(0x51_u8)?,
            )
        } else {
            (Vec::new(), Vec::new())
        };
        let mal_inputs = StorageTransactionInvocationInputs::try_new(
            StorageTransactionInvocationInputsConstructorParams {
                request: malformed_tx.clone(),
                attached_single_use_inputs: mal_attached,
            },
        )
        .map_err(|err| format!("mal_inputs try_new failed: {err}"))?;
        assert_port_refusal_with_recovery(
            target,
            PortExpectedRefusalCheck {
                leg,
                plan_params: tx_plan,
                payload: StoragePayload {
                    idempotency_key: stage_key,
                    fencing_token: tok_opt,
                    input_fingerprint: fp_opt,
                    envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                        mal_inputs,
                    )),
                },
                expected_recovered: mal_expected,
                context_label: "malformed_transaction_request_encoding",
            },
        )
        .await?;

        if draw.case_index == 0 {
            let saga_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
                scope_kind: IdempotencyScopeKind::SagaRun,
                correlation_id: [0x91_u8; CORRELATION_ID_BYTE_LENGTH],
                stage_identity_digest: [0x92_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
                issued_at_unix_millis: 1_700_000_000_999,
            })
            .map_err(|err| format!("SagaRun key try_new failed: {err}"))?;
            assert_port_refusal_with_recovery(
                target,
                PortExpectedRefusalCheck {
                    leg,
                    plan_params: tx_plan,
                    payload: StoragePayload {
                        idempotency_key: saga_key,
                        fencing_token: None,
                        input_fingerprint: None,
                        envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                            StorageTransactionInvocationInputs::from_parts(
                                StorageTransactionInvocationInputsParts {
                                    request: seed_tx.clone(),
                                    attached_single_use_inputs: build_non_secret_unconsumed(
                                        0x52_u8,
                                    )?,
                                },
                            ),
                        )),
                    },
                    expected_recovered: build_non_secret_single_use_vec(0x52_u8)?,
                    context_label: "disallowed_saga_run_idempotency_scope",
                },
            )
            .await?;

            let cross_key = cursor.next_admitted_stage_key()?;
            assert_port_refusal_with_recovery(
                target,
                PortExpectedRefusalCheck {
                    leg,
                    plan_params: cross_cp_plan,
                    payload: StoragePayload {
                        idempotency_key: cross_key,
                        fencing_token: None,
                        input_fingerprint: None,
                        envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                            StorageTransactionInvocationInputs::from_parts(
                                StorageTransactionInvocationInputsParts {
                                    request: seed_tx.clone(),
                                    attached_single_use_inputs: build_non_secret_unconsumed(
                                        0x53_u8,
                                    )?,
                                },
                            ),
                        )),
                    },
                    expected_recovered: build_non_secret_single_use_vec(0x53_u8)?,
                    context_label: "cross_domain_transaction_on_checkpoint_plan",
                },
            )
            .await?;

            let resume_key = cursor.next_admitted_stage_key()?;
            let resume_tok = if tx_form.requires_fencing_token() {
                Some(cursor.next_fencing_token()?)
            } else {
                None
            };
            assert_port_refusal_with_recovery(
                target,
                PortExpectedRefusalCheck {
                    leg,
                    plan_params: tx_plan,
                    payload: StoragePayload {
                        idempotency_key: resume_key,
                        fencing_token: resume_tok,
                        input_fingerprint: None,
                        envelope: StorageInvocationEnvelope::ResumeByKey,
                    },
                    expected_recovered: Vec::new(),
                    context_label: "read_only_or_unknown_resume_by_key",
                },
            )
            .await?;

            let header_key = cursor.next_admitted_stage_key()?;
            let (inner_fencing, mismatched_outer_tok, outer_fp) = match tx_form {
                StorageTransactionForm::ReadSnapshot { .. } => (
                    StorageTransactionFencingView::ReadOnly,
                    Some(FencingToken::initial()),
                    None,
                ),
                StorageTransactionForm::AtomicWrite { .. } => {
                    let fp = cursor.next_fingerprint(0x54_u8)?;
                    (
                        StorageTransactionFencingView::StageIdempotent {
                            idempotency_key: header_key,
                            input_fingerprint: fp,
                        },
                        Some(FencingToken::initial()),
                        Some(fp),
                    )
                }
                StorageTransactionForm::LeaseFencedAtomicWrite { .. } => {
                    let tok = cursor.next_fencing_token()?;
                    let fp = cursor.next_fingerprint(0x54_u8)?;
                    (
                        StorageTransactionFencingView::LeaseFenced {
                            idempotency_key: header_key,
                            fencing_token: tok,
                            input_fingerprint: fp,
                        },
                        None,
                        Some(fp),
                    )
                }
            };
            let header_req = StorageTransactionRequestProduct::try_new(
                StorageTransactionRequestConstructorParams {
                    form: tx_form,
                    view: StorageTransactionRequestView {
                        fencing: inner_fencing,
                        operations: vec![first_op.clone()],
                    },
                },
            )
            .map_err(|err| format!("header_req try_new failed: {err}"))?;
            let (hdr_attached, hdr_expected) = if tx_form.mode().mutates_state() {
                (
                    build_non_secret_unconsumed(0x54_u8)?,
                    build_non_secret_single_use_vec(0x54_u8)?,
                )
            } else {
                (
                    StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
                    Vec::new(),
                )
            };
            assert_port_refusal_with_recovery(
                target,
                PortExpectedRefusalCheck {
                    leg,
                    plan_params: tx_plan,
                    payload: StoragePayload {
                        idempotency_key: header_key,
                        fencing_token: mismatched_outer_tok,
                        input_fingerprint: outer_fp,
                        envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                            StorageTransactionInvocationInputs::from_parts(
                                StorageTransactionInvocationInputsParts {
                                    request: header_req,
                                    attached_single_use_inputs: hdr_attached,
                                },
                            ),
                        )),
                    },
                    expected_recovered: hdr_expected,
                    context_label: "payload_header_disagrees_with_request_fencing",
                },
            )
            .await?;

            let (over_attached, over_expected) = if tx_form.mode().mutates_state() {
                (
                    build_non_secret_single_use_vec(0x55_u8)?,
                    build_non_secret_single_use_vec(0x55_u8)?,
                )
            } else {
                (Vec::new(), Vec::new())
            };
            let over_payload = build_coherent_tx_payload(
                cursor,
                tx_form,
                vec![first_op.clone(), first_op.clone()],
                over_attached,
                0x55_u8,
            )?;
            assert_port_refusal_with_recovery(
                target,
                PortExpectedRefusalCheck {
                    leg,
                    plan_params: tight_plan,
                    payload: over_payload,
                    expected_recovered: over_expected,
                    context_label: "batch_operations_exceed_stage_plan_ceiling",
                },
            )
            .await?;

            if !tx_form.mode().mutates_state() {
                let read_attach_payload = build_coherent_tx_payload(
                    cursor,
                    tx_form,
                    vec![first_op.clone()],
                    build_non_secret_single_use_vec(0x56_u8)?,
                    0x56_u8,
                )?;
                assert_port_refusal_with_recovery(
                    target,
                    PortExpectedRefusalCheck {
                        leg,
                        plan_params: tx_plan,
                        payload: read_attach_payload,
                        expected_recovered: build_non_secret_single_use_vec(0x56_u8)?,
                        context_label: "unexpected_single_use_attachment_on_read_snapshot",
                    },
                )
                .await?;
            }

            let secret_payload = build_coherent_tx_payload(
                cursor,
                tx_form,
                vec![first_op.clone()],
                build_secret_bearing_single_use_vec(0x57_u8)?,
                0x57_u8,
            )?;
            assert_port_refusal_with_recovery(
                target,
                PortExpectedRefusalCheck {
                    leg,
                    plan_params: tx_plan,
                    payload: secret_payload,
                    expected_recovered: build_secret_bearing_single_use_vec(0x57_u8)?,
                    context_label: "secret_bearing_single_use_attachment_refusal",
                },
            )
            .await?;
        }
    }

    Ok(())
}

async fn verify_cp_refusals(
    target: PortCaseTarget<'_>,
    cursor: &mut PortContractCallCursor,
    cp_form: StorageCheckpointForm,
    draw: PortSampleDrawCoordinates<'_>,
) -> InternalPortContractStepReturn {
    let malformed_cp =
        draw_malformed_cp_request(cp_form, draw.sample_seed, draw.case_index, draw.decisions)?;
    let cp_plan = plan_for_checkpoint(cp_form)?;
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
        .map_err(|err| format!("seed_cp decode failed: {err}"))?;
    let scoped_schemas = select_scoped_checkpoint_schemas(
        &target.member.declaration,
        cp_form,
        &seed_decoded.view.table_schemas,
    );
    let valid_tv = SingleUseCheckpointTicketView {
        presence_nonce: [0x61_u8; STORAGE_PRESENCE_NONCE_BYTES],
        migration_target_commitment: [0x62_u8; STORAGE_BYTES64_WIDTH],
        issued_at_unix_millis: MIN_STORAGE_UNIX_MILLIS,
    };

    for leg in PortExecutionLeg::ALL {
        let stage_key = cursor.next_admitted_stage_key()?;
        let fp = cursor.next_fingerprint(0x63_u8)?;
        let (ticket, expected_rec) = if cp_form.requires_single_use_ticket() {
            (
                Some(build_ticket_from_view(cp_form, valid_tv)?),
                vec![StorageSingleUseInput::CheckpointTicket(
                    build_ticket_from_view(cp_form, valid_tv)?,
                )],
            )
        } else {
            (None, Vec::new())
        };
        assert_port_refusal_with_recovery(
            target,
            PortExpectedRefusalCheck {
                leg,
                plan_params: cp_plan,
                payload: StoragePayload {
                    idempotency_key: stage_key,
                    fencing_token: None,
                    input_fingerprint: Some(fp),
                    envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                        StorageCheckpointInvocationInputs {
                            request: malformed_cp.clone(),
                            migration_ticket: ticket,
                        },
                    )),
                },
                expected_recovered: expected_rec,
                context_label: "malformed_checkpoint_request_encoding",
            },
        )
        .await?;

        if cp_form.requires_single_use_ticket() {
            let bad_ticket =
                draw_malformed_ticket(cp_form, draw.sample_seed, draw.case_index, draw.decisions)?;
            let expected_bad =
                draw_malformed_ticket(cp_form, draw.sample_seed, draw.case_index, draw.decisions)?;
            let t_key = cursor.next_admitted_stage_key()?;
            let t_fp = cursor.next_fingerprint(0x64_u8)?;
            let valid_req = StorageCheckpointRequestProduct::try_new(
                StorageCheckpointRequestConstructorParams {
                    form: cp_form,
                    view: StorageCheckpointRequestView {
                        idempotency_key: t_key,
                        fencing_token: None,
                        input_fingerprint: t_fp,
                        checkpoint_id_bytes64: cursor.next_checkpoint_id(),
                        requested_at_unix_millis: MIN_STORAGE_UNIX_MILLIS,
                        table_schemas: scoped_schemas.clone(),
                    },
                },
            )
            .map_err(|err| format!("valid_req for malformed ticket failed: {err}"))?;
            assert_port_refusal_with_recovery(
                target,
                PortExpectedRefusalCheck {
                    leg,
                    plan_params: cp_plan,
                    payload: StoragePayload {
                        idempotency_key: t_key,
                        fencing_token: None,
                        input_fingerprint: Some(t_fp),
                        envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                            StorageCheckpointInvocationInputs {
                                request: valid_req,
                                migration_ticket: Some(bad_ticket),
                            },
                        )),
                    },
                    expected_recovered: vec![StorageSingleUseInput::CheckpointTicket(expected_bad)],
                    context_label: "malformed_single_use_migration_ticket_encoding",
                },
            )
            .await?;
        }

        if draw.case_index == 0
            && let Some(&first_schema) = target
                .member
                .declaration
                .accepted_table_schemas()
                .iter()
                .next()
        {
            let cross_tx_plan = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
                operation_plan: StorageStageOperationPlan::Transaction {
                    expected_table_schema: first_schema,
                    required_mode: StorageTransactionMode::ReadOnlySnapshot,
                    requires_fencing_token: false,
                    max_batch_operations: 1,
                },
            })
            .map_err(|err| format!("cross_tx_plan failed: {err}"))?;
            let c_key = cursor.next_admitted_stage_key()?;
            let c_fp = cursor.next_fingerprint(0x65_u8)?;
            let (ticket, expected_rec) = if cp_form.requires_single_use_ticket() {
                (
                    Some(build_ticket_from_view(cp_form, valid_tv)?),
                    vec![StorageSingleUseInput::CheckpointTicket(
                        build_ticket_from_view(cp_form, valid_tv)?,
                    )],
                )
            } else {
                (None, Vec::new())
            };
            assert_port_refusal_with_recovery(
                target,
                PortExpectedRefusalCheck {
                    leg,
                    plan_params: cross_tx_plan,
                    payload: StoragePayload {
                        idempotency_key: c_key,
                        fencing_token: None,
                        input_fingerprint: Some(c_fp),
                        envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                            StorageCheckpointInvocationInputs {
                                request: seed_cp.clone(),
                                migration_ticket: ticket,
                            },
                        )),
                    },
                    expected_recovered: expected_rec,
                    context_label: "cross_domain_checkpoint_on_transaction_plan",
                },
            )
            .await?;
        }
    }

    Ok(())
}
