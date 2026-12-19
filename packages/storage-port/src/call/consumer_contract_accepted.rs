//! `AcceptedFormsAndMultiInputCombinationsSucceed` consumer-contract check across direct
//! [`crate::port::IStoragePort::invoke`] and [`super::call_storage`].

use crate::acceptance::{
    StorageAcceptanceDeps, StorageAcceptanceParams, StorageAcceptancePayload, StorageAcceptedForms,
    StorageCheckpointInputForms, StorageInputForms, StorageMigrationTicketSlotForm,
    StorageTransactionInputForms, accept_storage_forms,
};
use crate::declaration::{
    DecodeStorageCheckpointResponseParams, DecodeStorageTransactionResponseParams,
    StorageCheckpointForm, StorageCheckpointInvocationInputs, StorageTransactionForm,
};
use crate::error::{
    EmptyStorageUnconsumedInputsParams, StorageDisposition, StorageSingleUseInput,
    StorageUnconsumedInputs,
};
use crate::port::{
    StorageInput, StorageInvocationEnvelope, StorageOutput, StoragePayload,
    StorageTransactionInvocationInputs, StorageTransactionInvocationInputsConstructorParams,
    StorageTransactionInvocationInputsParts,
};

use super::consumer_contract::invoke_consumer_leg;
use super::contract_draws::{
    build_non_secret_multi_input_single_use_vec, draw_valid_cp_request_at_path,
    draw_valid_ticket_at_path, draw_valid_tx_request_at_path,
};
use super::contract_staging::{
    normalize_checkpoint_invocation, normalize_transaction_invocation, reconstruct_ticket_from_view,
};
use super::interface_contract::{
    ConsumerCaseTarget, ConsumerExecutionLeg, ContractCallCursor, InternalContractStepReturn,
    SampleDrawCoordinates, StorageConsumerContractSubject,
};

pub(super) async fn verify_accepted_forms_case(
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
            verify_accepted_tx_both_legs(target, cursor, tx_form, draw).await
        }
        StorageConsumerContractSubject::Transaction(tx_form) => {
            verify_accepted_tx_both_legs(target, cursor, tx_form, draw).await
        }
        StorageConsumerContractSubject::Checkpoint(cp_form) => {
            verify_accepted_cp_both_legs(target, cursor, cp_form, draw).await
        }
    }
}

async fn verify_accepted_tx_both_legs(
    target: ConsumerCaseTarget<'_>,
    cursor: &mut ContractCallCursor,
    tx_form: StorageTransactionForm,
    draw: SampleDrawCoordinates<'_>,
) -> InternalContractStepReturn {
    let member = target.member;
    let generated =
        draw_valid_tx_request_at_path(tx_form, draw.sample_seed, draw.case_index, draw.decisions)?;
    for leg in ConsumerExecutionLeg::ALL {
        let normalized =
            normalize_transaction_invocation(cursor, &member.declaration, tx_form, &generated)?;
        let accepted = accept_storage_forms(
            &StorageAcceptanceDeps,
            StorageAcceptanceParams {
                plan_params: normalized.plan_params,
            },
            StorageAcceptancePayload {
                declaration: &member.declaration,
                input_forms: StorageInputForms::Transaction(StorageTransactionInputForms {
                    table_schema_form: tx_form.table_schema(),
                    transaction_request_form: tx_form,
                    expected_budget_domain: None,
                    expected_commitment_scheme: None,
                    expected_locator_kind: None,
                    expected_principal_id_form: None,
                    expected_entitlement_id_form: None,
                    idempotency_scope: Some(normalized.target_idempotency_key.scope_kind()),
                }),
            },
        )
        .map_err(|err| format!("accept_storage_forms failed on accepted tx: {err}"))?;
        let StorageAcceptedForms::Transaction(accepted_tx) = accepted else {
            return Err(String::from("unexpected non-transaction accepted forms"));
        };

        if let (Some(prereq_req), Some(prereq_key)) = (
            normalized.prerequisite_request,
            normalized.prerequisite_idempotency_key,
        ) {
            let prereq_payload = StoragePayload {
                idempotency_key: prereq_key,
                fencing_token: normalized.prerequisite_fencing_token,
                input_fingerprint: normalized.prerequisite_fingerprint,
                envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                    StorageTransactionInvocationInputs::from_parts(
                        StorageTransactionInvocationInputsParts {
                            request: prereq_req,
                            attached_single_use_inputs: StorageUnconsumedInputs::from_empty(
                                EmptyStorageUnconsumedInputsParams,
                            ),
                        },
                    ),
                )),
            };
            invoke_consumer_leg(leg, target, normalized.plan_params, prereq_payload)
                .await
                .map_err(|err| {
                    format!(
                        "leg `{}` prerequisite CAS staging failed: {err}",
                        leg.name()
                    )
                })?;
        }

        let attached_inputs = if tx_form.mode().mutates_state() {
            build_non_secret_multi_input_single_use_vec(tx_form.wire_code())?
        } else {
            Vec::new()
        };
        let tx_inputs = StorageTransactionInvocationInputs::try_new(
            StorageTransactionInvocationInputsConstructorParams {
                request: normalized.target_request,
                attached_single_use_inputs: attached_inputs,
            },
        )
        .map_err(|err| format!("StorageTransactionInvocationInputs::try_new failed: {err}"))?;
        let target_payload = StoragePayload {
            idempotency_key: normalized.target_idempotency_key,
            fencing_token: normalized.target_fencing_token,
            input_fingerprint: normalized.target_fingerprint,
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(tx_inputs)),
        };
        let output = invoke_consumer_leg(leg, target, normalized.plan_params, target_payload)
            .await
            .map_err(|err| {
                format!(
                    "leg `{}` rejected accepted tx form `{}`: {err}",
                    leg.name(),
                    tx_form.name()
                )
            })?;
        let StorageOutput::Transaction(resp) = output else {
            return Err(format!(
                "leg `{}` emitted Checkpoint output for tx `{}`",
                leg.name(),
                tx_form.name()
            ));
        };
        resp.decode_receipt(DecodeStorageTransactionResponseParams {
            accepted_form: accepted_tx.result_form,
            expected_request_form: Some(tx_form),
        })
        .map_err(|err| {
            format!(
                "leg `{}` tx response failed decode_receipt: {err}",
                leg.name()
            )
        })?;
    }
    Ok(())
}

async fn verify_accepted_cp_both_legs(
    target: ConsumerCaseTarget<'_>,
    cursor: &mut ContractCallCursor,
    cp_form: StorageCheckpointForm,
    draw: SampleDrawCoordinates<'_>,
) -> InternalContractStepReturn {
    let member = target.member;
    let generated_req =
        draw_valid_cp_request_at_path(cp_form, draw.sample_seed, draw.case_index, draw.decisions)?;
    let generated_ticket = if cp_form.requires_single_use_ticket() {
        Some(draw_valid_ticket_at_path(
            cp_form,
            draw.sample_seed,
            draw.case_index,
            draw.decisions,
        )?)
    } else {
        None
    };

    for leg in ConsumerExecutionLeg::ALL {
        let normalized = normalize_checkpoint_invocation(
            cursor,
            &member.declaration,
            cp_form,
            &generated_req,
            generated_ticket.as_ref(),
        )?;
        let ticket_slot = cp_form.single_use_ticket_form().map(|single_use_form| {
            StorageMigrationTicketSlotForm {
                ticket_checkpoint_form: cp_form,
                single_use_form,
            }
        });
        let accepted = accept_storage_forms(
            &StorageAcceptanceDeps,
            StorageAcceptanceParams {
                plan_params: normalized.target_plan,
            },
            StorageAcceptancePayload {
                declaration: &member.declaration,
                input_forms: StorageInputForms::Checkpoint(StorageCheckpointInputForms {
                    checkpoint_request_form: cp_form,
                    migration_ticket_form: ticket_slot,
                    idempotency_scope: Some(normalized.target_idempotency_key.scope_kind()),
                }),
            },
        )
        .map_err(|err| format!("accept_storage_forms failed on accepted cp: {err}"))?;
        let StorageAcceptedForms::Checkpoint(accepted_cp) = accepted else {
            return Err(String::from("unexpected non-checkpoint accepted forms"));
        };

        if !normalized.prerequisite_accepted {
            let ticket = match normalized.target_ticket_view {
                Some(v) => Some(reconstruct_ticket_from_view(cp_form, v)?),
                None => None,
            };
            let expected_rec = match normalized.target_ticket_view {
                Some(v) => vec![StorageSingleUseInput::CheckpointTicket(
                    reconstruct_ticket_from_view(cp_form, v)?,
                )],
                None => Vec::new(),
            };
            let payload = StoragePayload {
                idempotency_key: normalized.target_idempotency_key,
                fencing_token: normalized.target_fencing_token,
                input_fingerprint: Some(normalized.target_fingerprint),
                envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                    StorageCheckpointInvocationInputs {
                        request: normalized.target_request,
                        migration_ticket: ticket,
                    },
                )),
            };
            match invoke_consumer_leg(leg, target, normalized.target_plan, payload).await {
                Ok(_) => {
                    return Err(format!(
                        "leg `{}` spuriously accepted unseeded cp `{}`",
                        leg.name(),
                        cp_form.name()
                    ));
                }
                Err(error) => {
                    if error.disposition() != StorageDisposition::ValueRefusal {
                        return Err(format!(
                            "leg `{}` unseeded cp `{}` returned non-ValueRefusal",
                            leg.name(),
                            cp_form.name()
                        ));
                    }
                    if error.into_unconsumed_single_use_inputs() != expected_rec {
                        return Err(format!(
                            "leg `{}` unseeded cp `{}` dropped single-use ticket",
                            leg.name(),
                            cp_form.name()
                        ));
                    }
                    continue;
                }
            }
        }

        if let (Some(p_form), Some(p_plan), Some(p_req), Some(p_key), Some(p_fp)) = (
            normalized.prerequisite_form,
            normalized.prerequisite_plan,
            normalized.prerequisite_request,
            normalized.prerequisite_idempotency_key,
            normalized.prerequisite_fingerprint,
        ) {
            let p_ticket = match normalized.prerequisite_ticket_view {
                Some(v) => Some(reconstruct_ticket_from_view(p_form, v)?),
                None => None,
            };
            let p_payload = StoragePayload {
                idempotency_key: p_key,
                fencing_token: normalized.prerequisite_fencing_token,
                input_fingerprint: Some(p_fp),
                envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                    StorageCheckpointInvocationInputs {
                        request: p_req,
                        migration_ticket: p_ticket,
                    },
                )),
            };
            invoke_consumer_leg(leg, target, p_plan, p_payload)
                .await
                .map_err(|err| {
                    format!("leg `{}` prerequisite cp staging failed: {err}", leg.name())
                })?;
        }

        let target_ticket = match normalized.target_ticket_view {
            Some(v) => Some(reconstruct_ticket_from_view(cp_form, v)?),
            None => None,
        };
        let target_payload = StoragePayload {
            idempotency_key: normalized.target_idempotency_key,
            fencing_token: normalized.target_fencing_token,
            input_fingerprint: Some(normalized.target_fingerprint),
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                StorageCheckpointInvocationInputs {
                    request: normalized.target_request,
                    migration_ticket: target_ticket,
                },
            )),
        };
        let output = invoke_consumer_leg(leg, target, normalized.target_plan, target_payload)
            .await
            .map_err(|err| {
                format!(
                    "leg `{}` rejected accepted cp form `{}`: {err}",
                    leg.name(),
                    cp_form.name()
                )
            })?;
        let StorageOutput::Checkpoint(resp) = output else {
            return Err(format!(
                "leg `{}` emitted Transaction output for cp `{}`",
                leg.name(),
                cp_form.name()
            ));
        };
        resp.decode_receipt(DecodeStorageCheckpointResponseParams {
            accepted_form: accepted_cp.result_form,
            expected_request_form: Some(cp_form),
        })
        .map_err(|err| {
            format!(
                "leg `{}` cp response failed decode_receipt: {err}",
                leg.name()
            )
        })?;
    }
    Ok(())
}
