//! Reusable `test-support` producer-contract runner [`run_install_stage_producer_contract`] and per-slot output conformance checks for [`super`].

use std::collections::BTreeSet;

use crate::acceptance::{
    CheckpointLedgerReceiptFormDescriptor, InstallReceiptFormDescriptor, InstallStageOutputForms,
    InstallStageOutputSlotForm, RedirectBackupReceiptFormDescriptor,
    StoreMigrationReceiptFormDescriptor,
};
use crate::declaration::{
    HealthReportFormDescriptor, InstallCompositionFormDescriptor, InstallOperatingMode,
    InstallStageOutputSlot, MIN_CONFIG_SCHEMA_VERSION,
};
use crate::port::{
    InstallStageInvocationEnvelope, InstallStageOutput, MAX_COMPLETED_CHECKPOINTS_PER_RUN,
    MAX_SERVICE_ACTIONS_PER_RUN,
};

use super::dispatch::{call_install_stage, project_input_forms};
use super::interface::{InstallStageCallDeps, InstallStageCallParams};
use super::interface_contract::{
    InstallStageContractFuture, InstallStageContractReport, InstallStageContractViolation,
    InstallStageProducerContractParams, InstallStageProducerContractPayload,
};

fn install_receipt_conforms(
    expected_output_forms: &InstallStageOutputForms,
    expected: &InstallReceiptFormDescriptor,
    output: &InstallStageOutput,
) -> bool {
    let receipt = &output.install_receipt;
    let cache_only_clean = expected.operating_mode != InstallOperatingMode::CacheOnly
        || (receipt.identity_anchor_commitment.is_none() && receipt.did_document_anchor.is_none());
    receipt.member_id == expected_output_forms.member_id
        && receipt.operation == expected.operation
        && receipt.entry_surface == expected.entry_surface
        && receipt.control_surface == expected.control_surface
        && receipt.operating_mode == expected.operating_mode
        && receipt.platform == expected.platform
        && receipt.preserves_existing_user_state == expected.preserves_existing_user_state
        && receipt.config_schema_version >= MIN_CONFIG_SCHEMA_VERSION
        && receipt.update_schema_transition == expected.update_schema_transition
        && receipt.uninstall_policy == expected.uninstall_policy
        && receipt.service_actions_applied.len() <= MAX_SERVICE_ACTIONS_PER_RUN
        && cache_only_clean
}

fn store_migration_conforms(
    expected: &StoreMigrationReceiptFormDescriptor,
    output: &InstallStageOutput,
) -> bool {
    match &output.store_migration_receipt {
        Some(receipt) => {
            receipt.layout == expected.layout
                && receipt.ipc_isolated_from_store_roots == expected.ipc_isolated_from_store_roots
                && receipt.operation == expected.operation
        }
        None => false,
    }
}

fn redirect_backup_conforms(
    expected: &RedirectBackupReceiptFormDescriptor,
    output: &InstallStageOutput,
) -> bool {
    match &output.redirect_backup_receipt {
        Some(receipt) => {
            receipt.redirect_form == expected.redirect_form
                && receipt.backup_snapshot_required == expected.backup_snapshot_required
        }
        None => false,
    }
}

fn composition_statement_conforms(
    expected_output_forms: &InstallStageOutputForms,
    expected: &InstallCompositionFormDescriptor,
    output: &InstallStageOutput,
) -> bool {
    match &output.composition_statement_receipt {
        Some(receipt) => {
            receipt.form == *expected
                && receipt.swarm_provisioning == expected_output_forms.swarm_provisioning
                && expected
                    .required_endpoints()
                    .is_subset(&receipt.configured_endpoints)
        }
        None => false,
    }
}

fn health_report_conforms(
    expected: &HealthReportFormDescriptor,
    active_probe_timeout_millis: u64,
    output: &InstallStageOutput,
) -> bool {
    match &output.health_report {
        Some(report) => {
            report.form == *expected
                && report.probe_elapsed_millis <= active_probe_timeout_millis
                && output.admits_protected_operations()
        }
        None => false,
    }
}

fn checkpoint_ledger_conforms(
    expected: &CheckpointLedgerReceiptFormDescriptor,
    output: &InstallStageOutput,
) -> bool {
    let receipt = &output.checkpoint_ledger_receipt;
    if receipt.operation != expected.operation
        || receipt.finality_mode != expected.finality_mode
        || receipt.crash_repetition != expected.crash_repetition
        || receipt.outcome_record_version != expected.outcome_record_version
        || receipt.idempotency_scope != expected.idempotency_scope
        || receipt.completed_checkpoints.len() > MAX_COMPLETED_CHECKPOINTS_PER_RUN
        || receipt.settlement_outcome_envelope.record_version() != receipt.outcome_record_version
        || receipt.settlement_outcome_envelope.fencing_token()
            != receipt.authoritative_fencing_token
    {
        return false;
    }
    let mut seen_checkpoints = BTreeSet::new();
    for &checkpoint in &receipt.completed_checkpoints {
        if !seen_checkpoints.insert(checkpoint) {
            return false;
        }
    }
    expected.required_checkpoints.is_subset(&seen_checkpoints)
}

fn verify_output_conformance(
    case_index: usize,
    expected_output_forms: &InstallStageOutputForms,
    active_probe_timeout_millis: u64,
    output: &InstallStageOutput,
) -> Result<(), InstallStageContractViolation> {
    let expected_slots: BTreeSet<InstallStageOutputSlot> =
        expected_output_forms.output_slots.keys().copied().collect();
    let actual_slots = output.present_slots();
    if actual_slots != expected_slots {
        return Err(InstallStageContractViolation::OutputSlotSetMismatch {
            case_index,
            expected_slots,
            actual_slots,
        });
    }
    for (&slot, expected_slot_form) in &expected_output_forms.output_slots {
        let conforms = match expected_slot_form {
            InstallStageOutputSlotForm::InstallReceipt(expected) => {
                install_receipt_conforms(expected_output_forms, expected, output)
            }
            InstallStageOutputSlotForm::StoreMigrationReceipt(expected) => {
                store_migration_conforms(expected, output)
            }
            InstallStageOutputSlotForm::RedirectBackupReceipt(expected) => {
                redirect_backup_conforms(expected, output)
            }
            InstallStageOutputSlotForm::CompositionStatementReceipt(expected) => {
                composition_statement_conforms(expected_output_forms, expected, output)
            }
            InstallStageOutputSlotForm::HealthReport(expected) => {
                health_report_conforms(expected, active_probe_timeout_millis, output)
            }
            InstallStageOutputSlotForm::CheckpointLedgerReceipt(expected) => {
                checkpoint_ledger_conforms(expected, output)
            }
        };
        if !conforms {
            return Err(InstallStageContractViolation::OutputSlotConformanceBreach {
                case_index,
                slot,
            });
        }
    }
    Ok(())
}

/// Reusable `test-support` producer-contract runner proving every emitted [`InstallStageOutput`] conforms strictly to [`InstallStageOutputForms`] computed by `deps.admit_composition` and to port/declaration bounds (`SI-01`..`SI-20`, `IC-01`..`IC-08`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v3, BRANCH-PRODUCER-CONTRACT-EMPTY-CASES
/// // Contract: run_install_stage_producer_contract fails closed with EmptyAcceptedCases when given an empty case list.
/// // Arrange: default member declaration, a minimal IInstallStagePort, built call deps, and an empty producer contract payload.
/// // Act: poll run_install_stage_producer_contract.
/// // Assert: resolves to Err(InstallStageContractViolation::EmptyAcceptedCases).
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
/// use install_stage_port::call::{
///     InstallStageCallDepsOverrides, InstallStageContractViolation,
///     InstallStageProducerContractPayloadOverrides, build_install_stage_call_deps,
///     build_install_stage_producer_contract_params,
///     build_install_stage_producer_contract_payload, run_install_stage_producer_contract,
/// };
/// use install_stage_port::declaration::build_install_stage_member_declaration;
/// use install_stage_port::port::{
///     IInstallStagePort, InstallStageCallFuture, InstallStagePortParams, InstallStagePortPayload,
///     build_install_stage_output,
/// };
///
/// struct ExamplePort;
/// impl IInstallStagePort for ExamplePort {
///     fn invoke<'a>(
///         &'a self,
///         _params: InstallStagePortParams,
///         _payload: InstallStagePortPayload,
///     ) -> InstallStageCallFuture<'a> {
///         Box::pin(std::future::ready(Ok(build_install_stage_output(
///             Default::default(),
///         ))))
///     }
/// }
///
/// // Arrange
/// let declaration = build_install_stage_member_declaration(Default::default());
/// let port = ExamplePort;
/// let deps = build_install_stage_call_deps(
///     &declaration,
///     &port,
///     InstallStageCallDepsOverrides::default(),
/// );
/// let params = build_install_stage_producer_contract_params(Default::default());
/// let payload = build_install_stage_producer_contract_payload(
///     InstallStageProducerContractPayloadOverrides {
///         cases: Some(Vec::new()),
///     },
/// );
/// let waker = Waker::noop();
/// let mut cx = Context::from_waker(waker);
///
/// // Act
/// let mut fut = run_install_stage_producer_contract(&deps, params, payload);
/// let polled = Pin::as_mut(&mut fut).poll(&mut cx);
///
/// // Assert
/// assert_eq!(
///     polled,
///     Poll::Ready(Err(InstallStageContractViolation::EmptyAcceptedCases))
/// );
/// ```
pub fn run_install_stage_producer_contract<'a>(
    deps: &'a InstallStageCallDeps<'a>,
    params: InstallStageProducerContractParams,
    payload: InstallStageProducerContractPayload,
) -> InstallStageContractFuture<'a> {
    Box::pin(async move {
        if payload.cases.is_empty() {
            return Err(InstallStageContractViolation::EmptyAcceptedCases);
        }
        let Some(&member) = deps.members.get(&params.identifier) else {
            return Err(InstallStageContractViolation::UnregisteredMember {
                identifier: params.identifier,
            });
        };
        let case_count = payload.cases.len();
        for (case_index, case) in payload.cases.into_iter().enumerate() {
            let projected_input_forms = match &case.payload.envelope {
                InstallStageInvocationEnvelope::Fresh(input) => project_input_forms(input),
                InstallStageInvocationEnvelope::ResumeByKey => {
                    return Err(InstallStageContractViolation::NonFreshEnvelope { case_index });
                }
            };
            let expected_output_forms = match (deps.admit_composition)(
                member.declaration,
                case.acceptance_plan_params.clone(),
                projected_input_forms,
            ) {
                Ok(forms) => forms,
                Err(refusal) => {
                    return Err(InstallStageContractViolation::UnadmittedProducerCase {
                        case_index,
                        refusal,
                    });
                }
            };
            let operation = case.acceptance_plan_params.stage_params.operation();
            let active_probe_timeout_millis = case
                .acceptance_plan_params
                .stage_params
                .active_probe_timeout_millis();
            let call_params = InstallStageCallParams {
                identifier: params.identifier,
                acceptance_plan_params: case.acceptance_plan_params,
            };
            let output = match call_install_stage(deps, call_params, case.payload).await {
                Ok(output) => output,
                Err(error) => {
                    return Err(InstallStageContractViolation::AcceptedInvocationFailed {
                        case_index,
                        operation,
                        disposition: error.disposition(),
                        refusal_detail: error.refusal_detail().cloned(),
                    });
                }
            };
            verify_output_conformance(
                case_index,
                &expected_output_forms,
                active_probe_timeout_millis,
                &output,
            )?;
        }
        Ok(InstallStageContractReport {
            accepted_cases_verified: case_count,
            refusal_cases_verified: 0_usize,
        })
    })
}
