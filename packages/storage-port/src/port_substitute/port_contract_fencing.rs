//! Implementation of [`super::StoragePortContractCheck::FencingTokenMonotonicityAndIdempotentReplay`].

use crate::declaration::{
    StorageTableOperationView, StorageTransactionFencingView,
    StorageTransactionRequestConstructorParams, StorageTransactionRequestProduct,
    StorageTransactionRequestView,
};
use crate::error::{StorageDisposition, StorageRefusalDetail};
use crate::port::{
    StorageInput, StorageInvocationEnvelope, StoragePayload, StorageTransactionInvocationInputs,
    StorageTransactionInvocationInputsConstructorParams,
};

use super::interface_contract::{
    InternalPortContractStepReturn, PortCaseTarget, PortContractCallCursor,
    PortContractStepFailure, PortExecutionLeg, PortExpectedRefusalCheck, PortSampleDrawCoordinates,
    StoragePortContractSubject,
};
use super::port_contract_checks::preferred_write_form_for_schema;
use super::port_contract_draws::{
    assert_port_refusal_with_recovery, build_coherent_tx_payload, build_non_secret_single_use_vec,
    draw_distinct_upsert_entries, invoke_port_leg, plan_for_transaction,
};

pub(super) async fn verify_fencing_monotonicity_and_replay(
    target: PortCaseTarget<'_>,
    cursor: &mut PortContractCallCursor,
    subject: StoragePortContractSubject,
    draw: PortSampleDrawCoordinates<'_>,
) -> InternalPortContractStepReturn {
    let write_form = match subject {
        StoragePortContractSubject::Transaction(tx_form) if tx_form.mode().mutates_state() => {
            tx_form
        }
        StoragePortContractSubject::TableSchema(schema) => {
            let Some(form) = preferred_write_form_for_schema(target, schema) else {
                return Ok(());
            };
            form
        }
        StoragePortContractSubject::Checkpoint(cp_form) => {
            let Some(schema) = target
                .member
                .declaration
                .accepted_table_schemas()
                .iter()
                .copied()
                .find(|s| s.store_root() == cp_form.store_root())
            else {
                return Ok(());
            };
            let Some(form) = preferred_write_form_for_schema(target, schema) else {
                return Ok(());
            };
            form
        }
        StoragePortContractSubject::Transaction(_) => return Ok(()),
    };
    if !target
        .member
        .declaration
        .accepted_transaction_forms()
        .contains(&write_form)
    {
        return Ok(());
    }

    let max_ops = target.member.declaration.max_operations_per_transaction();
    let write_plan = plan_for_transaction(write_form, max_ops)?;
    let entries = draw_distinct_upsert_entries(write_form.table_schema(), draw.sample_seed)?;
    let replay_entry = entries[0].clone();
    let conflict_entry = entries[1].clone();

    let replay_key = cursor.next_admitted_stage_key()?;
    let fp_a = cursor.next_fingerprint(0x31_u8)?;
    let fp_b = cursor.next_fingerprint(0x32_u8)?;
    let (fencing_a, fencing_b, tok_opt) = if write_form.requires_fencing_token() {
        let tok = cursor.next_fencing_token()?;
        (
            StorageTransactionFencingView::LeaseFenced {
                idempotency_key: replay_key,
                fencing_token: tok,
                input_fingerprint: fp_a,
            },
            StorageTransactionFencingView::LeaseFenced {
                idempotency_key: replay_key,
                fencing_token: tok,
                input_fingerprint: fp_b,
            },
            Some(tok),
        )
    } else {
        (
            StorageTransactionFencingView::StageIdempotent {
                idempotency_key: replay_key,
                input_fingerprint: fp_a,
            },
            StorageTransactionFencingView::StageIdempotent {
                idempotency_key: replay_key,
                input_fingerprint: fp_b,
            },
            None,
        )
    };

    let req_a =
        StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
            form: write_form,
            view: StorageTransactionRequestView {
                fencing: fencing_a,
                operations: vec![StorageTableOperationView::UpsertRecord {
                    key: replay_entry.key.clone(),
                    record: replay_entry.record.clone(),
                }],
            },
        })
        .map_err(|err| format!("replay req_a try_new failed: {err}"))?;
    let req_b =
        StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
            form: write_form,
            view: StorageTransactionRequestView {
                fencing: fencing_b,
                operations: vec![StorageTableOperationView::UpsertRecord {
                    key: replay_entry.key,
                    record: replay_entry.record,
                }],
            },
        })
        .map_err(|err| format!("replay req_b try_new failed: {err}"))?;

    let first_inputs = StorageTransactionInvocationInputs::try_new(
        StorageTransactionInvocationInputsConstructorParams {
            request: req_a.clone(),
            attached_single_use_inputs: Vec::new(),
        },
    )
    .map_err(|err| format!("first_inputs try_new failed: {err}"))?;
    let first_out = invoke_port_leg(
        PortExecutionLeg::FamilyCall,
        target,
        write_plan,
        StoragePayload {
            idempotency_key: replay_key,
            fencing_token: tok_opt,
            input_fingerprint: Some(fp_a),
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(first_inputs)),
        },
    )
    .await
    .map_err(|err| format!("initial mutating write for replay check failed: {err}"))?;

    let replay_inputs = StorageTransactionInvocationInputs::try_new(
        StorageTransactionInvocationInputsConstructorParams {
            request: req_a,
            attached_single_use_inputs: Vec::new(),
        },
    )
    .map_err(|err| format!("replay_inputs try_new failed: {err}"))?;
    let fresh_replay_out = invoke_port_leg(
        PortExecutionLeg::DirectPort,
        target,
        write_plan,
        StoragePayload {
            idempotency_key: replay_key,
            fencing_token: tok_opt,
            input_fingerprint: Some(fp_a),
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(replay_inputs)),
        },
    )
    .await
    .map_err(|err| format!("Fresh idempotent replay failed: {err}"))?;
    if fresh_replay_out != first_out {
        return Err(PortContractStepFailure::Violation(String::from(
            "Fresh idempotent replay returned divergent StorageOutput",
        )));
    }

    if target.member.declaration.performs_irreversible_effect() {
        let resume_out = invoke_port_leg(
            PortExecutionLeg::FamilyCall,
            target,
            write_plan,
            StoragePayload {
                idempotency_key: replay_key,
                fencing_token: tok_opt,
                input_fingerprint: None,
                envelope: StorageInvocationEnvelope::ResumeByKey,
            },
        )
        .await
        .map_err(|err| format!("ResumeByKey replay failed: {err}"))?;
        if resume_out != first_out {
            return Err(PortContractStepFailure::Violation(String::from(
                "ResumeByKey idempotent replay returned divergent StorageOutput",
            )));
        }
    }

    for leg in PortExecutionLeg::ALL {
        let mismatch_inputs = StorageTransactionInvocationInputs::try_new(
            StorageTransactionInvocationInputsConstructorParams {
                request: req_b.clone(),
                attached_single_use_inputs: build_non_secret_single_use_vec(0x33_u8)?,
            },
        )
        .map_err(|err| format!("mismatch_inputs try_new failed: {err}"))?;
        match invoke_port_leg(
            leg,
            target,
            write_plan,
            StoragePayload {
                idempotency_key: replay_key,
                fencing_token: tok_opt,
                input_fingerprint: Some(fp_b),
                envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                    mismatch_inputs,
                )),
            },
        )
        .await
        {
            Ok(_) => {
                return Err(PortContractStepFailure::Violation(format!(
                    "leg `{}` accepted KeyPayloadMismatch on existing StageIdempotencyKey",
                    leg.name()
                )));
            }
            Err(error) => {
                if error.disposition() != StorageDisposition::ValueRefusal
                    || error.refusal_detail() != Some(&StorageRefusalDetail::KeyPayloadMismatch)
                    || error.into_unconsumed_single_use_inputs()
                        != build_non_secret_single_use_vec(0x33_u8)?
                {
                    return Err(PortContractStepFailure::Violation(format!(
                        "leg `{}` KeyPayloadMismatch refusal violated expected detail or single-use recovery",
                        leg.name()
                    )));
                }
            }
        }
    }

    if write_form.requires_fencing_token() {
        let stale_tok = cursor.current_fencing_token();
        let high_tok = cursor.next_fencing_token()?;
        let high_key = cursor.next_admitted_stage_key()?;
        let high_fp = cursor.next_fingerprint(0x34_u8)?;
        let high_req =
            StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
                form: write_form,
                view: StorageTransactionRequestView {
                    fencing: StorageTransactionFencingView::LeaseFenced {
                        idempotency_key: high_key,
                        fencing_token: high_tok,
                        input_fingerprint: high_fp,
                    },
                    operations: vec![StorageTableOperationView::DeleteByKey {
                        key: conflict_entry.key.clone(),
                    }],
                },
            })
            .map_err(|err| format!("high_req try_new failed: {err}"))?;
        let high_inputs = StorageTransactionInvocationInputs::try_new(
            StorageTransactionInvocationInputsConstructorParams {
                request: high_req,
                attached_single_use_inputs: Vec::new(),
            },
        )
        .map_err(|err| format!("high_inputs try_new failed: {err}"))?;
        invoke_port_leg(
            PortExecutionLeg::FamilyCall,
            target,
            write_plan,
            StoragePayload {
                idempotency_key: high_key,
                fencing_token: Some(high_tok),
                input_fingerprint: Some(high_fp),
                envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(high_inputs)),
            },
        )
        .await
        .map_err(|err| format!("advancing high-water fencing token failed: {err}"))?;

        for leg in PortExecutionLeg::ALL {
            let stale_key = cursor.next_admitted_stage_key()?;
            let stale_fp = cursor.next_fingerprint(0x35_u8)?;
            let stale_req = StorageTransactionRequestProduct::try_new(
                StorageTransactionRequestConstructorParams {
                    form: write_form,
                    view: StorageTransactionRequestView {
                        fencing: StorageTransactionFencingView::LeaseFenced {
                            idempotency_key: stale_key,
                            fencing_token: stale_tok,
                            input_fingerprint: stale_fp,
                        },
                        operations: vec![StorageTableOperationView::DeleteByKey {
                            key: conflict_entry.key.clone(),
                        }],
                    },
                },
            )
            .map_err(|err| format!("stale_req try_new failed: {err}"))?;
            let stale_inputs = StorageTransactionInvocationInputs::try_new(
                StorageTransactionInvocationInputsConstructorParams {
                    request: stale_req,
                    attached_single_use_inputs: build_non_secret_single_use_vec(0x35_u8)?,
                },
            )
            .map_err(|err| format!("stale_inputs try_new failed: {err}"))?;
            assert_port_refusal_with_recovery(
                target,
                PortExpectedRefusalCheck {
                    leg,
                    plan_params: write_plan,
                    payload: StoragePayload {
                        idempotency_key: stale_key,
                        fencing_token: Some(stale_tok),
                        input_fingerprint: Some(stale_fp),
                        envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                            stale_inputs,
                        )),
                    },
                    expected_recovered: build_non_secret_single_use_vec(0x35_u8)?,
                    context_label: "superseded_fencing_token_refusal",
                },
            )
            .await?;
        }
    } else {
        let clear_payload = build_coherent_tx_payload(
            cursor,
            write_form,
            vec![StorageTableOperationView::DeleteByKey {
                key: conflict_entry.key.clone(),
            }],
            Vec::new(),
            0x36_u8,
        )?;
        invoke_port_leg(
            PortExecutionLeg::FamilyCall,
            target,
            write_plan,
            clear_payload,
        )
        .await
        .map_err(|err| format!("clear conflict_entry failed: {err}"))?;
    }

    if target.member.declaration.performs_irreversible_effect() {
        let conflict_key = cursor.next_admitted_stage_key()?;
        let conflict_fp = cursor.next_fingerprint(0x37_u8)?;
        let (conflict_fencing, conflict_tok) = if write_form.requires_fencing_token() {
            let tok = cursor.next_fencing_token()?;
            (
                StorageTransactionFencingView::LeaseFenced {
                    idempotency_key: conflict_key,
                    fencing_token: tok,
                    input_fingerprint: conflict_fp,
                },
                Some(tok),
            )
        } else {
            (
                StorageTransactionFencingView::StageIdempotent {
                    idempotency_key: conflict_key,
                    input_fingerprint: conflict_fp,
                },
                None,
            )
        };
        let conflict_req =
            StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
                form: write_form,
                view: StorageTransactionRequestView {
                    fencing: conflict_fencing,
                    operations: vec![StorageTableOperationView::CompareAndSwapRecord {
                        key: conflict_entry.key,
                        expected_existing: Some(conflict_entry.record.clone()),
                        replacement: conflict_entry.record,
                    }],
                },
            })
            .map_err(|err| format!("conflict_req try_new failed: {err}"))?;
        let first_conflict_inputs = StorageTransactionInvocationInputs::try_new(
            StorageTransactionInvocationInputsConstructorParams {
                request: conflict_req.clone(),
                attached_single_use_inputs: build_non_secret_single_use_vec(0x37_u8)?,
            },
        )
        .map_err(|err| format!("first_conflict_inputs try_new failed: {err}"))?;
        assert_port_refusal_with_recovery(
            target,
            PortExpectedRefusalCheck {
                leg: PortExecutionLeg::FamilyCall,
                plan_params: write_plan,
                payload: StoragePayload {
                    idempotency_key: conflict_key,
                    fencing_token: conflict_tok,
                    input_fingerprint: Some(conflict_fp),
                    envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                        first_conflict_inputs,
                    )),
                },
                expected_recovered: build_non_secret_single_use_vec(0x37_u8)?,
                context_label: "initial_domain_conflict_before_replayed_failure",
            },
        )
        .await?;

        let retry_conflict_inputs = StorageTransactionInvocationInputs::try_new(
            StorageTransactionInvocationInputsConstructorParams {
                request: conflict_req,
                attached_single_use_inputs: Vec::new(),
            },
        )
        .map_err(|err| format!("retry_conflict_inputs try_new failed: {err}"))?;
        match invoke_port_leg(
            PortExecutionLeg::FamilyCall,
            target,
            write_plan,
            StoragePayload {
                idempotency_key: conflict_key,
                fencing_token: conflict_tok,
                input_fingerprint: Some(conflict_fp),
                envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                    retry_conflict_inputs,
                )),
            },
        )
        .await
        {
            Ok(_) => {
                return Err(PortContractStepFailure::Violation(String::from(
                    "post-conflict retry spuriously succeeded instead of ReplayedFailure",
                )));
            }
            Err(error) => {
                if error.disposition() != StorageDisposition::ValueRefusal
                    || !matches!(
                        error.refusal_detail(),
                        Some(StorageRefusalDetail::ReplayedFailure { .. })
                    )
                {
                    return Err(PortContractStepFailure::Violation(String::from(
                        "post-conflict retry did not replay StorageRefusalDetail::ReplayedFailure",
                    )));
                }
            }
        }
    }

    Ok(())
}
