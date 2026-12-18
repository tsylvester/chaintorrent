//! Per-sample transaction, checkpoint, and idempotent-replay verification steps for [`super::run_storage_producer_contract`].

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
    StorageTransactionInvocationInputs, StorageTransactionInvocationInputsParts,
};

use super::contract_draws::{
    draw_valid_cp_request_at_path, draw_valid_ticket_at_path, draw_valid_tx_request_at_path,
};
use super::contract_staging::{
    normalize_checkpoint_invocation, normalize_transaction_invocation, reconstruct_ticket_from_view,
};
use super::deps_and_call::call_storage;
use super::interface::StorageCallParams;
use super::interface_contract::{
    ContractCallCursor, InternalContractStepReturn, ProducerCaseTarget, SampleDrawCoordinates,
};

pub(super) async fn verify_transaction_producer_sample(
    target: ProducerCaseTarget<'_>,
    cursor: &mut ContractCallCursor,
    tx_form: StorageTransactionForm,
    draw: SampleDrawCoordinates<'_>,
    check_replay: bool,
) -> InternalContractStepReturn {
    let call_deps = target.call_deps;
    let identifier = target.identifier;
    let declaration = target.declaration;
    let generated =
        draw_valid_tx_request_at_path(tx_form, draw.sample_seed, draw.case_index, draw.decisions)?;
    let normalized = normalize_transaction_invocation(cursor, declaration, tx_form, &generated)?;
    let accepted = accept_storage_forms(
        &StorageAcceptanceDeps,
        StorageAcceptanceParams {
            plan_params: normalized.plan_params,
        },
        StorageAcceptancePayload {
            declaration,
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
    .map_err(|err| format!("accept_storage_forms rejected accepted transaction form: {err}"))?;
    let StorageAcceptedForms::Transaction(accepted_tx) = accepted else {
        return Err(String::from(
            "accept_storage_forms returned non-Transaction domain for transaction input",
        ));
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
        call_storage(
            call_deps,
            StorageCallParams {
                identifier,
                plan_params: normalized.plan_params,
            },
            prereq_payload,
        )
        .await
        .map_err(|err| format!("prerequisite CAS staging transaction failed: {err}"))?;
    }

    let first_payload = StoragePayload {
        idempotency_key: normalized.target_idempotency_key,
        fencing_token: normalized.target_fencing_token,
        input_fingerprint: normalized.target_fingerprint,
        envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
            StorageTransactionInvocationInputs::from_parts(
                StorageTransactionInvocationInputsParts {
                    request: normalized.target_request.clone(),
                    attached_single_use_inputs: StorageUnconsumedInputs::from_empty(
                        EmptyStorageUnconsumedInputsParams,
                    ),
                },
            ),
        )),
    };
    let first_output = call_storage(
        call_deps,
        StorageCallParams {
            identifier,
            plan_params: normalized.plan_params,
        },
        first_payload,
    )
    .await
    .map_err(|err| {
        format!(
            "accepted transaction form `{}` returned Err: {err}",
            tx_form.name()
        )
    })?;

    let StorageOutput::Transaction(first_resp) = &first_output else {
        return Err(format!(
            "transaction form `{}` emitted cross-domain Checkpoint output",
            tx_form.name()
        ));
    };
    if first_resp.form() != accepted_tx.result_form {
        return Err(format!(
            "transaction response form `{}` disagreed with computed `{}`",
            first_resp.form().name(),
            accepted_tx.result_form.name()
        ));
    }
    first_resp
        .decode_receipt(DecodeStorageTransactionResponseParams {
            accepted_form: accepted_tx.result_form,
            expected_request_form: Some(tx_form),
        })
        .map_err(|err| format!("transaction response failed decode_receipt: {err}"))?;

    if check_replay {
        let fresh_replay_payload = StoragePayload {
            idempotency_key: normalized.target_idempotency_key,
            fencing_token: normalized.target_fencing_token,
            input_fingerprint: normalized.target_fingerprint,
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                StorageTransactionInvocationInputs::from_parts(
                    StorageTransactionInvocationInputsParts {
                        request: normalized.target_request,
                        attached_single_use_inputs: StorageUnconsumedInputs::from_empty(
                            EmptyStorageUnconsumedInputsParams,
                        ),
                    },
                ),
            )),
        };
        let fresh_replay_out = call_storage(
            call_deps,
            StorageCallParams {
                identifier,
                plan_params: normalized.plan_params,
            },
            fresh_replay_payload,
        )
        .await
        .map_err(|err| format!("Fresh idempotent replay failed: {err}"))?;
        if fresh_replay_out != first_output {
            return Err(String::from(
                "Fresh idempotent transaction replay diverged from initial StorageOutput",
            ));
        }

        if declaration.performs_irreversible_effect() {
            let resume_payload = StoragePayload {
                idempotency_key: normalized.target_idempotency_key,
                fencing_token: normalized.target_fencing_token,
                input_fingerprint: None,
                envelope: StorageInvocationEnvelope::ResumeByKey,
            };
            let resume_out = call_storage(
                call_deps,
                StorageCallParams {
                    identifier,
                    plan_params: normalized.plan_params,
                },
                resume_payload,
            )
            .await
            .map_err(|err| format!("ResumeByKey idempotent transaction replay failed: {err}"))?;
            if resume_out != first_output {
                return Err(String::from(
                    "ResumeByKey transaction replay diverged from initial StorageOutput",
                ));
            }
        }
    }

    Ok(())
}

pub(super) async fn verify_checkpoint_producer_sample(
    target: ProducerCaseTarget<'_>,
    cursor: &mut ContractCallCursor,
    cp_form: StorageCheckpointForm,
    draw: SampleDrawCoordinates<'_>,
    check_replay: bool,
) -> InternalContractStepReturn {
    let call_deps = target.call_deps;
    let identifier = target.identifier;
    let declaration = target.declaration;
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
    let normalized = normalize_checkpoint_invocation(
        cursor,
        declaration,
        cp_form,
        &generated_req,
        generated_ticket.as_ref(),
    )?;

    let ticket_slot =
        cp_form
            .single_use_ticket_form()
            .map(|single_use_form| StorageMigrationTicketSlotForm {
                ticket_checkpoint_form: cp_form,
                single_use_form,
            });
    let accepted = accept_storage_forms(
        &StorageAcceptanceDeps,
        StorageAcceptanceParams {
            plan_params: normalized.target_plan,
        },
        StorageAcceptancePayload {
            declaration,
            input_forms: StorageInputForms::Checkpoint(StorageCheckpointInputForms {
                checkpoint_request_form: cp_form,
                migration_ticket_form: ticket_slot,
                idempotency_scope: Some(normalized.target_idempotency_key.scope_kind()),
            }),
        },
    )
    .map_err(|err| format!("accept_storage_forms rejected accepted checkpoint form: {err}"))?;
    let StorageAcceptedForms::Checkpoint(accepted_cp) = accepted else {
        return Err(String::from(
            "accept_storage_forms returned non-Checkpoint domain for checkpoint input",
        ));
    };

    if !normalized.prerequisite_accepted {
        let target_ticket = match normalized.target_ticket_view {
            Some(view) => Some(reconstruct_ticket_from_view(cp_form, view)?),
            None => None,
        };
        let expected_recovered = match normalized.target_ticket_view {
            Some(view) => vec![StorageSingleUseInput::CheckpointTicket(
                reconstruct_ticket_from_view(cp_form, view)?,
            )],
            None => Vec::new(),
        };
        let unseeded_payload = StoragePayload {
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
        match call_storage(
            call_deps,
            StorageCallParams {
                identifier,
                plan_params: normalized.target_plan,
            },
            unseeded_payload,
        )
        .await
        {
            Ok(_) => {
                return Err(format!(
                    "unseeded checkpoint `{}` spuriously succeeded without mutating prerequisite",
                    cp_form.name()
                ));
            }
            Err(error) => {
                if error.disposition() != StorageDisposition::ValueRefusal {
                    return Err(format!(
                        "unseeded checkpoint `{}` returned disposition `{}` instead of value_refusal",
                        cp_form.name(),
                        error.disposition().name()
                    ));
                }
                if error.into_unconsumed_single_use_inputs() != expected_recovered {
                    return Err(format!(
                        "unseeded checkpoint `{}` failed to recover single-use migration ticket intact",
                        cp_form.name()
                    ));
                }
                return Ok(());
            }
        }
    }

    if let (
        Some(prereq_form),
        Some(prereq_plan),
        Some(prereq_req),
        Some(prereq_key),
        Some(prereq_fp),
    ) = (
        normalized.prerequisite_form,
        normalized.prerequisite_plan,
        normalized.prerequisite_request,
        normalized.prerequisite_idempotency_key,
        normalized.prerequisite_fingerprint,
    ) {
        let prereq_ticket = match normalized.prerequisite_ticket_view {
            Some(view) => Some(reconstruct_ticket_from_view(prereq_form, view)?),
            None => None,
        };
        let prereq_payload = StoragePayload {
            idempotency_key: prereq_key,
            fencing_token: normalized.prerequisite_fencing_token,
            input_fingerprint: Some(prereq_fp),
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                StorageCheckpointInvocationInputs {
                    request: prereq_req,
                    migration_ticket: prereq_ticket,
                },
            )),
        };
        call_storage(
            call_deps,
            StorageCallParams {
                identifier,
                plan_params: prereq_plan,
            },
            prereq_payload,
        )
        .await
        .map_err(|err| format!("prerequisite checkpoint staging failed: {err}"))?;
    }

    let first_ticket = match normalized.target_ticket_view {
        Some(view) => Some(reconstruct_ticket_from_view(cp_form, view)?),
        None => None,
    };
    let first_payload = StoragePayload {
        idempotency_key: normalized.target_idempotency_key,
        fencing_token: normalized.target_fencing_token,
        input_fingerprint: Some(normalized.target_fingerprint),
        envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
            StorageCheckpointInvocationInputs {
                request: normalized.target_request.clone(),
                migration_ticket: first_ticket,
            },
        )),
    };
    let first_output = call_storage(
        call_deps,
        StorageCallParams {
            identifier,
            plan_params: normalized.target_plan,
        },
        first_payload,
    )
    .await
    .map_err(|err| {
        format!(
            "accepted checkpoint form `{}` returned Err: {err}",
            cp_form.name()
        )
    })?;

    let StorageOutput::Checkpoint(first_resp) = &first_output else {
        return Err(format!(
            "checkpoint form `{}` emitted cross-domain Transaction output",
            cp_form.name()
        ));
    };
    if first_resp.form() != accepted_cp.result_form {
        return Err(format!(
            "checkpoint response form `{}` disagreed with computed `{}`",
            first_resp.form().name(),
            accepted_cp.result_form.name()
        ));
    }
    first_resp
        .decode_receipt(DecodeStorageCheckpointResponseParams {
            accepted_form: accepted_cp.result_form,
            expected_request_form: Some(cp_form),
        })
        .map_err(|err| format!("checkpoint response failed decode_receipt: {err}"))?;

    if check_replay {
        let replay_ticket = match normalized.target_ticket_view {
            Some(view) => Some(reconstruct_ticket_from_view(cp_form, view)?),
            None => None,
        };
        let fresh_replay_payload = StoragePayload {
            idempotency_key: normalized.target_idempotency_key,
            fencing_token: normalized.target_fencing_token,
            input_fingerprint: Some(normalized.target_fingerprint),
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                StorageCheckpointInvocationInputs {
                    request: normalized.target_request,
                    migration_ticket: replay_ticket,
                },
            )),
        };
        let fresh_replay_out = call_storage(
            call_deps,
            StorageCallParams {
                identifier,
                plan_params: normalized.target_plan,
            },
            fresh_replay_payload,
        )
        .await
        .map_err(|err| format!("Fresh idempotent checkpoint replay failed: {err}"))?;
        if fresh_replay_out != first_output {
            return Err(String::from(
                "Fresh idempotent checkpoint replay diverged from initial StorageOutput",
            ));
        }

        if declaration.performs_irreversible_effect() {
            let resume_payload = StoragePayload {
                idempotency_key: normalized.target_idempotency_key,
                fencing_token: normalized.target_fencing_token,
                input_fingerprint: None,
                envelope: StorageInvocationEnvelope::ResumeByKey,
            };
            let resume_out = call_storage(
                call_deps,
                StorageCallParams {
                    identifier,
                    plan_params: normalized.target_plan,
                },
                resume_payload,
            )
            .await
            .map_err(|err| format!("ResumeByKey idempotent checkpoint replay failed: {err}"))?;
            if resume_out != first_output {
                return Err(String::from(
                    "ResumeByKey checkpoint replay diverged from initial StorageOutput",
                ));
            }
        }
    }

    Ok(())
}
