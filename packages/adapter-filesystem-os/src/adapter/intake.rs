//! Synchronous pre-effect intake orchestration for [`super::invoke`].

use filesystem_port::acceptance::{
    AcceptFilesystemStageDeps, AcceptFilesystemStageParams, FilesystemCompositionRefusal,
    accept_filesystem_stage,
};
use filesystem_port::call::FilesystemCallValidationError;
use filesystem_port::declaration::{
    FilesystemDeclaration, FilesystemInputSlot, FilesystemStagePlanParams,
};
use filesystem_port::error::FilesystemPreCustodyDisposition;
use filesystem_port::port::{
    FilesystemEntryKind, FilesystemFreshOperationDirective, FilesystemInvocationEnvelope,
    FilesystemPortCallPayload, FilesystemResumeOperationDirective, FilesystemTargetPathSpec,
    FilesystemWriteContent, FilesystemWritePayload,
};
use zeroize::Zeroizing;

use crate::error::{OsFilesystemFailureDetail, OsFilesystemPhase};
use crate::settings::OsFilesystemSettings;

use super::blocking_types::{BlockingOperationPlan, IntakeValidationReturn, ValidatedIntake};
use super::intake_receipts::{
    ReceiptCheckFailure, emit_refusal_setting_events, project_acceptance_payload,
    validate_receipts_and_bounds,
};
use super::telemetry_and_errors::{
    StageContextBuildParams, build_stage_error_context, emit_setting_event,
    lift_os_pre_custody_error, make_member_value_refusal, make_slot_refusal,
    package_stage_recovered_inputs,
};

/// Performs synchronous pre-effect execution-context, acceptance, operational-ceiling, receipt-decode, and cross-slot validation ahead of spawning blocking OS I/O.
pub(super) fn validate_invoke_intake(
    settings: &OsFilesystemSettings,
    declaration: &FilesystemDeclaration,
    plan_params: FilesystemStagePlanParams,
    payload: FilesystemPortCallPayload,
) -> IntakeValidationReturn {
    let holder_scope = settings.holder_scope();
    let operation_kind = plan_params.operation_kind();
    let stage_context = build_stage_error_context(StageContextBuildParams {
        holder_scope,
        operation_kind,
        optional_member_identifier: Some(declaration.identifier()),
        optional_target_path: Some(payload.envelope.target_path()),
        optional_idempotency_key: Some(payload.idempotency_key),
        optional_fencing_token: payload.optional_fencing_token,
    });

    if !plan_params.effect_declaration().is_irreversible()
        && matches!(
            payload.envelope,
            FilesystemInvocationEnvelope::ResumeByKey(_)
        )
    {
        return Err(make_member_value_refusal(
            stage_context,
            Box::new(
                FilesystemCallValidationError::ReadOnlyStageDisallowsKeyResume { operation_kind },
            ),
            payload.into_recovered_inputs(),
        ));
    }

    let staging_key_opt = match payload.validate_execution_context(operation_kind) {
        Ok(key_opt) => key_opt,
        Err(port_error) => {
            return Err(lift_os_pre_custody_error(
                stage_context,
                holder_scope,
                operation_kind,
                FilesystemPreCustodyDisposition::ValueRefusal,
                OsFilesystemFailureDetail::Port(port_error),
                payload.into_recovered_inputs(),
            ));
        }
    };

    if let FilesystemInvocationEnvelope::ResumeByKey(resume) = &payload.envelope
        && let FilesystemResumeOperationDirective::AtomicWrite {
            replacement_policy,
            settled_output_custody,
            ..
        } = resume.directive()
    {
        let write_matches = plan_params
            .expected_input_forms()
            .atomic_write_form()
            .is_some_and(|wf| {
                wf.replacement_policy() == *replacement_policy
                    && wf.settled_output_custody() == *settled_output_custody
            });
        if !write_matches {
            return Err(make_slot_refusal(
                stage_context,
                FilesystemInputSlot::AtomicWritePayload,
                payload.into_recovered_inputs(),
            ));
        }
    }

    if let FilesystemInvocationEnvelope::Fresh(fresh) = &payload.envelope
        && let Some(wp) = fresh.optional_write_payload()
        && !wp.matches_persistence_form()
    {
        return Err(make_slot_refusal(
            stage_context,
            FilesystemInputSlot::AtomicWritePayload,
            payload.into_recovered_inputs(),
        ));
    }

    let accept_payload = project_acceptance_payload(&plan_params, &payload);
    let expected_output_form = match accept_filesystem_stage(
        &AcceptFilesystemStageDeps,
        AcceptFilesystemStageParams {
            declaration,
            plan_params,
        },
        accept_payload,
    ) {
        Ok(form) => form,
        Err(refusal) => {
            emit_refusal_setting_events(&refusal);
            return match refusal.offending_slot() {
                Some(expected_slot) => Err(make_slot_refusal(
                    stage_context,
                    expected_slot,
                    payload.into_recovered_inputs(),
                )),
                None => match refusal {
                    FilesystemCompositionRefusal::HolderScopeMismatch {
                        declared_scope,
                        requested_scope,
                    } => Err(lift_os_pre_custody_error(
                        stage_context,
                        holder_scope,
                        operation_kind,
                        FilesystemPreCustodyDisposition::ValueRefusal,
                        OsFilesystemFailureDetail::HolderScopeMismatch {
                            adapter_scope: declared_scope,
                            requested_scope,
                        },
                        payload.into_recovered_inputs(),
                    )),
                    other @ (FilesystemCompositionRefusal::OperationNotAdmitted { .. }
                    | FilesystemCompositionRefusal::IoBytesExceedMemberCeiling { .. }
                    | FilesystemCompositionRefusal::DeadlineExceedsMemberCeiling { .. }
                    | FilesystemCompositionRefusal::IncompatiblePathFormForOperation { .. }
                    | FilesystemCompositionRefusal::DirectoryOperationRequiresDirectoryPermission {
                        ..
                    }
                    | FilesystemCompositionRefusal::PathFormNotAdmitted { .. }
                    | FilesystemCompositionRefusal::PermissionFormNotAdmitted { .. }
                    | FilesystemCompositionRefusal::AtomicWriteFormNotAdmitted { .. }
                    | FilesystemCompositionRefusal::SingleUseFormNotAdmitted { .. }
                    | FilesystemCompositionRefusal::FinalityNotAdmitted { .. }
                    | FilesystemCompositionRefusal::NestedCompensableFinalityOnSagaLeg { .. }
                    | FilesystemCompositionRefusal::CrashRepetitionNotAdmitted { .. }
                    | FilesystemCompositionRefusal::Declaration(_)
                    | FilesystemCompositionRefusal::TargetPathFormMismatch { .. }
                    | FilesystemCompositionRefusal::PrincipalIdFormMismatch { .. }
                    | FilesystemCompositionRefusal::DeploymentIdFormMismatch { .. }
                    | FilesystemCompositionRefusal::PrincipalPermissionFormMismatch { .. }
                    | FilesystemCompositionRefusal::MemoryOnlySecretPersistence { .. }
                    | FilesystemCompositionRefusal::AtomicWriteFormMismatch { .. }
                    | FilesystemCompositionRefusal::SecretPayloadFormMismatch { .. }
                    | FilesystemCompositionRefusal::SingleUseFormMismatch { .. }
                    | FilesystemCompositionRefusal::SingleUseDeploymentFormDisagreement { .. }
                    | FilesystemCompositionRefusal::MerkleRootFormMismatch { .. }
                    | FilesystemCompositionRefusal::InvalidExecutionScopeForOperation { .. }
                    | FilesystemCompositionRefusal::StagingTempScopeMismatch { .. }) => {
                        Err(make_member_value_refusal(
                            stage_context,
                            Box::new(other),
                            payload.into_recovered_inputs(),
                        ))
                    }
                },
            };
        }
    };

    if plan_params.max_io_bytes() > settings.max_io_bytes() {
        emit_setting_event(
            "settings.max_io_bytes",
            plan_params.max_io_bytes(),
            settings.max_io_bytes(),
        );
        return Err(lift_os_pre_custody_error(
            stage_context,
            holder_scope,
            operation_kind,
            FilesystemPreCustodyDisposition::ValueRefusal,
            OsFilesystemFailureDetail::WritePayloadExceedsMaxIo {
                actual_bytes: plan_params.max_io_bytes(),
                max_io_bytes: settings.max_io_bytes(),
            },
            payload.into_recovered_inputs(),
        ));
    }
    if plan_params.call_deadline_millis() > settings.call_deadline_millis() {
        emit_setting_event(
            "settings.call_deadline_millis",
            plan_params.call_deadline_millis(),
            settings.call_deadline_millis(),
        );
        return Err(lift_os_pre_custody_error(
            stage_context,
            holder_scope,
            operation_kind,
            FilesystemPreCustodyDisposition::ValueRefusal,
            OsFilesystemFailureDetail::CallDeadlineExceeded {
                deadline_millis: settings.call_deadline_millis(),
                phase: OsFilesystemPhase::DeadlineEnforcement,
            },
            payload.into_recovered_inputs(),
        ));
    }

    if let Some(failure) = validate_receipts_and_bounds(settings, &plan_params, &payload) {
        return match failure {
            ReceiptCheckFailure::Direct(source) => Err(make_member_value_refusal(
                stage_context,
                source,
                payload.into_recovered_inputs(),
            )),
            ReceiptCheckFailure::OsDetail(detail) => Err(lift_os_pre_custody_error(
                stage_context,
                holder_scope,
                operation_kind,
                FilesystemPreCustodyDisposition::ValueRefusal,
                detail,
                payload.into_recovered_inputs(),
            )),
        };
    }

    let effective_deadline_millis = plan_params
        .call_deadline_millis()
        .min(settings.call_deadline_millis());
    let single_use_input_form = plan_params.expected_input_forms().single_use_input_form();

    match payload.envelope {
        FilesystemInvocationEnvelope::Fresh(fresh) => {
            let parts = fresh.into_parts();
            let mut optional_custody_secret = None;
            let blocking_plan = match parts.directive {
                FilesystemFreshOperationDirective::EnsureDirectory => {
                    let includes_staging_dir = matches!(
                        parts.target_path.spec(),
                        FilesystemTargetPathSpec::RootDirectory {
                            includes_same_volume_staging_dir: true,
                            ..
                        }
                    );
                    BlockingOperationPlan::EnsureDirectory {
                        includes_staging_dir,
                    }
                }
                FilesystemFreshOperationDirective::ReadEntry {
                    missing_entry_policy,
                    optional_expected_secret_form,
                } => BlockingOperationPlan::ReadEntry {
                    missing_entry_policy,
                    optional_expected_secret_form,
                    expected_merkle_root_form: expected_output_form.verified_merkle_root_form(),
                    expected_merkle_root: parts.optional_merkle_root,
                    plan_max_io_bytes: plan_params.max_io_bytes(),
                    settings_max_io_bytes: settings.max_io_bytes(),
                },
                FilesystemFreshOperationDirective::AtomicWrite => {
                    let Some(staging_key) = staging_key_opt else {
                        return Err(lift_os_pre_custody_error(
                            stage_context,
                            holder_scope,
                            operation_kind,
                            FilesystemPreCustodyDisposition::ValueRefusal,
                            OsFilesystemFailureDetail::UnexpectedEntryKind {
                                expected_kind: FilesystemEntryKind::RegularFile,
                                phase: OsFilesystemPhase::StagingWrite,
                            },
                            package_stage_recovered_inputs(
                                parts.optional_single_use_token,
                                parts
                                    .optional_write_payload
                                    .and_then(FilesystemWritePayload::into_optional_secret_wrapper),
                            ),
                        ));
                    };
                    let Some(write_payload) = parts.optional_write_payload else {
                        return Err(make_slot_refusal(
                            stage_context,
                            FilesystemInputSlot::AtomicWritePayload,
                            package_stage_recovered_inputs(parts.optional_single_use_token, None),
                        ));
                    };
                    let write_form = write_payload.write_form();
                    let payload_bytes = match write_payload.content() {
                        FilesystemWriteContent::PublicOrAtRestCiphertext(bytes) => {
                            Zeroizing::new(bytes.clone())
                        }
                        FilesystemWriteContent::CustodyProtectedSecret(secret) => {
                            let borrowed = match secret.expose_for_custody() {
                                Ok(b) => b,
                                Err(err) => {
                                    return Err(lift_os_pre_custody_error(
                                        stage_context,
                                        holder_scope,
                                        operation_kind,
                                        FilesystemPreCustodyDisposition::ValueRefusal,
                                        OsFilesystemFailureDetail::SecretWrapper(err),
                                        package_stage_recovered_inputs(
                                            parts.optional_single_use_token,
                                            write_payload.into_optional_secret_wrapper(),
                                        ),
                                    ));
                                }
                            };
                            let copy = Zeroizing::new(borrowed.to_vec());
                            optional_custody_secret = write_payload.into_optional_secret_wrapper();
                            copy
                        }
                    };
                    BlockingOperationPlan::FreshAtomicWrite {
                        staging_key,
                        write_form,
                        payload_bytes,
                        optional_merkle_root: parts.optional_merkle_root,
                    }
                }
                FilesystemFreshOperationDirective::FinalizeProvisional {
                    provisional_staging_key,
                } => BlockingOperationPlan::FinalizeProvisional {
                    provisional_staging_key,
                },
                FilesystemFreshOperationDirective::CompensateProvisional {
                    provisional_staging_key,
                    rollback_mode,
                } => BlockingOperationPlan::CompensateProvisional {
                    provisional_staging_key,
                    rollback_mode,
                    is_resume: false,
                },
                FilesystemFreshOperationDirective::RemoveEntry => {
                    BlockingOperationPlan::RemoveEntry
                }
            };
            Ok(ValidatedIntake {
                stage_context,
                expected_output_form,
                target_path: parts.target_path,
                principal_permission: parts.principal_permission,
                is_fresh: true,
                effective_deadline_millis,
                optional_single_use_token: parts.optional_single_use_token,
                optional_custody_secret,
                single_use_input_form,
                blocking_plan,
            })
        }
        FilesystemInvocationEnvelope::ResumeByKey(resume) => {
            let target_path = resume.target_path().clone();
            let principal_permission = resume.principal_permission();
            let optional_merkle_root = resume.optional_merkle_root().cloned();
            let blocking_plan = match resume.directive() {
                FilesystemResumeOperationDirective::EnsureDirectory => {
                    let includes_staging_dir = matches!(
                        target_path.spec(),
                        FilesystemTargetPathSpec::RootDirectory {
                            includes_same_volume_staging_dir: true,
                            ..
                        }
                    );
                    BlockingOperationPlan::EnsureDirectory {
                        includes_staging_dir,
                    }
                }
                FilesystemResumeOperationDirective::AtomicWrite {
                    prior_staging_key,
                    replacement_policy,
                    settled_output_custody,
                    optional_expected_byte_length,
                } => {
                    let Some(write_form) = plan_params.expected_input_forms().atomic_write_form()
                    else {
                        return Err(make_slot_refusal(
                            stage_context,
                            FilesystemInputSlot::AtomicWritePayload,
                            None,
                        ));
                    };
                    BlockingOperationPlan::ResumeAtomicWrite {
                        prior_staging_key: prior_staging_key.clone(),
                        write_form,
                        replacement_policy: *replacement_policy,
                        settled_output_custody: *settled_output_custody,
                        optional_expected_byte_length: *optional_expected_byte_length,
                        optional_merkle_root,
                        plan_max_io_bytes: plan_params.max_io_bytes(),
                        settings_max_io_bytes: settings.max_io_bytes(),
                    }
                }
                FilesystemResumeOperationDirective::FinalizeProvisional {
                    provisional_staging_key,
                } => BlockingOperationPlan::FinalizeProvisional {
                    provisional_staging_key: provisional_staging_key.clone(),
                },
                FilesystemResumeOperationDirective::CompensateProvisional {
                    provisional_staging_key,
                    rollback_mode,
                } => BlockingOperationPlan::CompensateProvisional {
                    provisional_staging_key: provisional_staging_key.clone(),
                    rollback_mode: *rollback_mode,
                    is_resume: true,
                },
                FilesystemResumeOperationDirective::RemoveEntry => {
                    BlockingOperationPlan::RemoveEntry
                }
            };
            Ok(ValidatedIntake {
                stage_context,
                expected_output_form,
                target_path,
                principal_permission,
                is_fresh: false,
                effective_deadline_millis,
                optional_single_use_token: None,
                optional_custody_secret: None,
                single_use_input_form,
                blocking_plan,
            })
        }
    }
}
