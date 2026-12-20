//! Error-assembly, acceptance-projection, receipt/bound validation, staging-touch projection, and post-commit failure interception helpers for [`super::invoke_intake`].

use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdReceiptParams, PrincipalIdReceiptParams,
};
use protocol_products::merkle_commitment::DecodeMerkleRootParams;

use crate::acceptance::{AcceptFilesystemStagePayload, FilesystemCompositionRefusal};
use crate::declaration::{
    FilesystemInputSlot, FilesystemOperationKind, FilesystemStagePlanParams,
    PayloadPersistenceClass,
};
use crate::error::{
    BoxedFilesystemMemberError, FilesystemError, FilesystemErrorNewParams,
    FilesystemPostCustodyDisposition, FilesystemPreCustodyDisposition, FilesystemRecoveredInputs,
    FilesystemStageErrorContext, FilesystemTypedFailure,
};
use crate::port::{
    FilesystemInvocationEnvelope, FilesystemOutput, FilesystemPortCallPayload,
    FilesystemResumeOperationDirective, FilesystemSingleUseToken, FilesystemTargetPathSpec,
    FilesystemWriteContent, FilesystemWritePayload,
};

use super::interface::{FilesystemSubstituteState, SubstituteFilesystemMemberError};
use super::interface_substitute::{InternalInvokeReturn, StagingTouchProjection};
use super::virtual_tree::{
    emit_error_outcome_event, emit_ok_outcome_event, emit_setting_event,
    extract_merkle_root_from_view,
};

pub(super) fn make_pre_custody_member_err(
    stage_context: FilesystemStageErrorContext,
    disposition: FilesystemPreCustodyDisposition,
    source: BoxedFilesystemMemberError,
    optional_recovered_inputs: Option<FilesystemRecoveredInputs>,
) -> Box<FilesystemError> {
    let err = FilesystemError::new(FilesystemErrorNewParams {
        stage_context,
        failure: FilesystemTypedFailure::PreCustodyMember {
            disposition,
            source,
            optional_recovered_inputs,
        },
    });
    emit_error_outcome_event(&err);
    Box::new(err)
}

pub(super) fn make_slot_refusal_err(
    stage_context: FilesystemStageErrorContext,
    expected_slot: FilesystemInputSlot,
    optional_recovered_inputs: Option<FilesystemRecoveredInputs>,
) -> Box<FilesystemError> {
    let err = FilesystemError::new(FilesystemErrorNewParams {
        stage_context,
        failure: FilesystemTypedFailure::ReceiptFormRefusal {
            expected_slot,
            optional_recovered_inputs,
        },
    });
    emit_error_outcome_event(&err);
    Box::new(err)
}

pub(super) fn make_post_custody_member_err(
    stage_context: FilesystemStageErrorContext,
    disposition: FilesystemPostCustodyDisposition,
    source: BoxedFilesystemMemberError,
) -> Box<FilesystemError> {
    let err = FilesystemError::new(FilesystemErrorNewParams {
        stage_context,
        failure: FilesystemTypedFailure::PostCustodyMember {
            disposition,
            source,
        },
    });
    emit_error_outcome_event(&err);
    Box::new(err)
}

pub(super) fn project_acceptance_payload(
    plan_params: &FilesystemStagePlanParams,
    payload: &FilesystemPortCallPayload,
) -> AcceptFilesystemStagePayload {
    let target_path = payload.envelope.target_path();
    let (principal_id_form, deployment_id_form) = match target_path.spec() {
        FilesystemTargetPathSpec::IdentityPartitioned {
            principal_id,
            optional_deployment_id,
            ..
        } => (
            Some(principal_id.form_descriptor()),
            optional_deployment_id
                .as_ref()
                .map(DeploymentId::form_descriptor),
        ),
        FilesystemTargetPathSpec::RootDirectory { .. }
        | FilesystemTargetPathSpec::NamedRelativeEntry { .. }
        | FilesystemTargetPathSpec::ContentAddressedMerkle { .. }
        | FilesystemTargetPathSpec::SameVolumeStagingTemp { .. } => (None, None),
    };
    let execution_scope_kind = Some(payload.idempotency_key.scope_kind());

    match &payload.envelope {
        FilesystemInvocationEnvelope::Fresh(fresh) => {
            let slots = fresh.received_slot_descriptors();
            let secret_payload_form = match fresh
                .optional_write_payload()
                .map(FilesystemWritePayload::content)
            {
                Some(FilesystemWriteContent::CustodyProtectedSecret(secret)) => {
                    Some(secret.form_descriptor())
                }
                Some(FilesystemWriteContent::PublicOrAtRestCiphertext(_)) | None => None,
            };
            AcceptFilesystemStagePayload {
                target_path_form: slots.target_path_form,
                principal_permission_form: slots.principal_permission_form,
                atomic_write_form: slots.atomic_write_form,
                secret_payload_form,
                single_use_input_form: slots.single_use_input_form,
                merkle_root_form: slots.merkle_root_form,
                principal_id_form,
                deployment_id_form,
                execution_scope_kind,
            }
        }
        FilesystemInvocationEnvelope::ResumeByKey(resume) => {
            let expected_slots = plan_params.expected_input_forms();
            let atomic_write_form = expected_slots.atomic_write_form();
            let secret_payload_form = match atomic_write_form {
                Some(write_form) => match write_form.payload_persistence() {
                    PayloadPersistenceClass::CustodyProtectedSecret { secret_form } => {
                        Some(secret_form)
                    }
                    PayloadPersistenceClass::PublicOrAtRestCiphertext => None,
                },
                None => None,
            };
            AcceptFilesystemStagePayload {
                target_path_form: resume.target_path().path_form_descriptor(),
                principal_permission_form: resume.principal_permission(),
                atomic_write_form,
                secret_payload_form,
                single_use_input_form: expected_slots.single_use_input_form(),
                merkle_root_form: resume.optional_merkle_root().map(|m| m.form()),
                principal_id_form,
                deployment_id_form,
                execution_scope_kind,
            }
        }
    }
}

pub(super) fn emit_refusal_setting_events(refusal: &FilesystemCompositionRefusal) {
    match refusal {
        FilesystemCompositionRefusal::IoBytesExceedMemberCeiling {
            requested_max_io_bytes,
            member_max_supported_io_bytes,
        } => {
            emit_setting_event(
                "declaration.max_supported_io_bytes",
                *requested_max_io_bytes,
                *member_max_supported_io_bytes,
            );
        }
        FilesystemCompositionRefusal::DeadlineExceedsMemberCeiling {
            requested_deadline_millis,
            member_max_supported_deadline_millis,
        } => {
            emit_setting_event(
                "declaration.max_supported_deadline_millis",
                *requested_deadline_millis,
                *member_max_supported_deadline_millis,
            );
        }
        FilesystemCompositionRefusal::HolderScopeMismatch { .. }
        | FilesystemCompositionRefusal::OperationNotAdmitted { .. }
        | FilesystemCompositionRefusal::IncompatiblePathFormForOperation { .. }
        | FilesystemCompositionRefusal::DirectoryOperationRequiresDirectoryPermission { .. }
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
        | FilesystemCompositionRefusal::AtomicWriteFormMismatch { .. }
        | FilesystemCompositionRefusal::SecretPayloadFormMismatch { .. }
        | FilesystemCompositionRefusal::MemoryOnlySecretPersistence { .. }
        | FilesystemCompositionRefusal::SingleUseFormMismatch { .. }
        | FilesystemCompositionRefusal::SingleUseDeploymentFormDisagreement { .. }
        | FilesystemCompositionRefusal::MerkleRootFormMismatch { .. }
        | FilesystemCompositionRefusal::InvalidExecutionScopeForOperation { .. }
        | FilesystemCompositionRefusal::StagingTempScopeMismatch { .. } => {}
    }
}

pub(super) fn validate_receipts_and_bounds(
    plan_params: &FilesystemStagePlanParams,
    payload: &FilesystemPortCallPayload,
) -> Option<BoxedFilesystemMemberError> {
    let mut path_dep_bytes = None;
    if let FilesystemTargetPathSpec::IdentityPartitioned {
        principal_id,
        optional_deployment_id,
        ..
    } = payload.envelope.target_path().spec()
    {
        if let Err(err) = principal_id.decode_receipt(PrincipalIdReceiptParams {
            accepted_form: principal_id.form_descriptor(),
        }) {
            return Some(Box::new(err));
        }
        if let Some(dep_id) = optional_deployment_id {
            match dep_id.decode_receipt(DeploymentIdReceiptParams {
                accepted_form: dep_id.form_descriptor(),
            }) {
                Ok(dep_view) => {
                    path_dep_bytes = Some(dep_view.bytes);
                }
                Err(err) => return Some(Box::new(err)),
            }
        }
    }

    match &payload.envelope {
        FilesystemInvocationEnvelope::Fresh(fresh) => {
            if let Some(write_payload) = fresh.optional_write_payload() {
                if let FilesystemWriteContent::CustodyProtectedSecret(secret) =
                    write_payload.content()
                    && let Err(err) = secret.expose_for_custody()
                {
                    return Some(Box::new(err));
                }
                let actual_bytes = write_payload.payload_byte_length();
                let write_max = write_payload.write_form().max_payload_bytes();
                let stage_max = plan_params.max_io_bytes();
                if !write_payload.is_within_declared_max_bytes() {
                    emit_setting_event("write_form.max_payload_bytes", actual_bytes, write_max);
                    return Some(Box::new(
                        SubstituteFilesystemMemberError::WritePayloadExceedsStageCeiling {
                            actual_bytes,
                            declared_write_max_bytes: write_max,
                            stage_max_io_bytes: stage_max,
                        },
                    ));
                }
                if actual_bytes > stage_max {
                    emit_setting_event("plan_params.max_io_bytes", actual_bytes, stage_max);
                    return Some(Box::new(
                        SubstituteFilesystemMemberError::WritePayloadExceedsStageCeiling {
                            actual_bytes,
                            declared_write_max_bytes: write_max,
                            stage_max_io_bytes: stage_max,
                        },
                    ));
                }
            }
            if let Some(token) = fresh.optional_single_use_token() {
                match token {
                    FilesystemSingleUseToken::Wrapper(wrapper) => {
                        if let Err(err) = wrapper.inspect_for_receipt(ReceiptInspectionParams {
                            accepted_form: wrapper.form_descriptor(),
                        }) {
                            return Some(Box::new(err));
                        }
                        if let Err(err) = wrapper.expose_for_custody() {
                            return Some(Box::new(err));
                        }
                    }
                    FilesystemSingleUseToken::DeploymentAllocation(su_dep) => {
                        match su_dep.decode_receipt(DeploymentIdReceiptParams {
                            accepted_form: su_dep.form_descriptor(),
                        }) {
                            Ok(su_view) => {
                                if let Some(expected_dep_bytes) = path_dep_bytes
                                    && su_view.bytes != expected_dep_bytes
                                {
                                    return Some(Box::new(
                                        SubstituteFilesystemMemberError::SingleUseDeploymentValueDisagreement,
                                    ));
                                }
                            }
                            Err(err) => return Some(Box::new(err)),
                        }
                    }
                }
            }
        }
        FilesystemInvocationEnvelope::ResumeByKey(resume) => {
            if let FilesystemResumeOperationDirective::AtomicWrite {
                optional_expected_byte_length: Some(expected_bytes),
                ..
            } = resume.directive()
                && let Some(write_form) = plan_params.expected_input_forms().atomic_write_form()
            {
                let write_max = write_form.max_payload_bytes();
                let stage_max = plan_params.max_io_bytes();
                if *expected_bytes > write_max {
                    emit_setting_event("write_form.max_payload_bytes", *expected_bytes, write_max);
                    return Some(Box::new(
                        SubstituteFilesystemMemberError::ResumeExpectedBytesExceedStageCeiling {
                            expected_bytes: *expected_bytes,
                            declared_write_max_bytes: write_max,
                            stage_max_io_bytes: stage_max,
                        },
                    ));
                }
                if *expected_bytes > stage_max {
                    emit_setting_event("plan_params.max_io_bytes", *expected_bytes, stage_max);
                    return Some(Box::new(
                        SubstituteFilesystemMemberError::ResumeExpectedBytesExceedStageCeiling {
                            expected_bytes: *expected_bytes,
                            declared_write_max_bytes: write_max,
                            stage_max_io_bytes: stage_max,
                        },
                    ));
                }
            }
        }
    }

    let optional_merkle = match &payload.envelope {
        FilesystemInvocationEnvelope::Fresh(f) => f.optional_merkle_root(),
        FilesystemInvocationEnvelope::ResumeByKey(r) => r.optional_merkle_root(),
    };
    if let Some(merkle_product) = optional_merkle {
        let decoded = match merkle_product.decode_receipt(DecodeMerkleRootParams {
            accepted_form: merkle_product.form(),
        }) {
            Ok(decoded) => decoded,
            Err(err) => return Some(Box::new(err)),
        };
        if let FilesystemTargetPathSpec::ContentAddressedMerkle {
            merkle_root: path_root,
            ..
        } = payload.envelope.target_path().spec()
            && extract_merkle_root_from_view(decoded.view) != Some(*path_root)
        {
            return Some(Box::new(
                SubstituteFilesystemMemberError::ContentAddressedMerkleRootDisagreement,
            ));
        }
    }
    None
}

pub(super) fn touches_staging_info(payload: &FilesystemPortCallPayload) -> StagingTouchProjection {
    match &payload.envelope {
        FilesystemInvocationEnvelope::Fresh(fresh) => match fresh.directive() {
            crate::port::FilesystemFreshOperationDirective::EnsureDirectory => {
                StagingTouchProjection {
                    touches_staging_dir: matches!(
                        fresh.target_path().spec(),
                        FilesystemTargetPathSpec::RootDirectory {
                            includes_same_volume_staging_dir: true,
                            ..
                        }
                    ),
                    optional_artifact_name: None,
                }
            }
            crate::port::FilesystemFreshOperationDirective::AtomicWrite => StagingTouchProjection {
                touches_staging_dir: true,
                optional_artifact_name: None,
            },
            crate::port::FilesystemFreshOperationDirective::FinalizeProvisional {
                provisional_staging_key,
            }
            | crate::port::FilesystemFreshOperationDirective::CompensateProvisional {
                provisional_staging_key,
                ..
            } => StagingTouchProjection {
                touches_staging_dir: true,
                optional_artifact_name: Some(
                    provisional_staging_key
                        .provisional_backup_file_name()
                        .to_owned(),
                ),
            },
            crate::port::FilesystemFreshOperationDirective::ReadEntry { .. }
            | crate::port::FilesystemFreshOperationDirective::RemoveEntry => {
                StagingTouchProjection {
                    touches_staging_dir: false,
                    optional_artifact_name: None,
                }
            }
        },
        FilesystemInvocationEnvelope::ResumeByKey(resume) => match resume.directive() {
            FilesystemResumeOperationDirective::AtomicWrite {
                prior_staging_key, ..
            } => StagingTouchProjection {
                touches_staging_dir: true,
                optional_artifact_name: Some(prior_staging_key.staging_temp_file_name().to_owned()),
            },
            FilesystemResumeOperationDirective::FinalizeProvisional {
                provisional_staging_key,
            }
            | FilesystemResumeOperationDirective::CompensateProvisional {
                provisional_staging_key,
                ..
            } => StagingTouchProjection {
                touches_staging_dir: true,
                optional_artifact_name: Some(
                    provisional_staging_key
                        .provisional_backup_file_name()
                        .to_owned(),
                ),
            },
            FilesystemResumeOperationDirective::EnsureDirectory => StagingTouchProjection {
                touches_staging_dir: matches!(
                    resume.target_path().spec(),
                    FilesystemTargetPathSpec::RootDirectory {
                        includes_same_volume_staging_dir: true,
                        ..
                    }
                ),
                optional_artifact_name: None,
            },
            FilesystemResumeOperationDirective::RemoveEntry => StagingTouchProjection {
                touches_staging_dir: false,
                optional_artifact_name: None,
            },
        },
    }
}

pub(super) fn apply_post_commit_state(
    active_state: FilesystemSubstituteState,
    operation_kind: FilesystemOperationKind,
    stage_context: FilesystemStageErrorContext,
    output: FilesystemOutput,
) -> InternalInvokeReturn {
    if !operation_kind.is_irreversible_mutation() {
        emit_ok_outcome_event(operation_kind, output.applied_permission());
        return Ok(output);
    }
    match active_state {
        FilesystemSubstituteState::AmbiguousCrashAfterRenameBeforeConfirmation => {
            Err(make_post_custody_member_err(
                stage_context,
                FilesystemPostCustodyDisposition::AmbiguousInFlight,
                Box::new(
                    SubstituteFilesystemMemberError::UnconfirmedMutationAfterCommit {
                        operation_kind,
                    },
                ),
            ))
        }
        FilesystemSubstituteState::SettledPostCommitSyncFailure => {
            Err(make_post_custody_member_err(
                stage_context,
                FilesystemPostCustodyDisposition::SettledPostEffect,
                Box::new(
                    SubstituteFilesystemMemberError::PostCommitParentSyncFailed { operation_kind },
                ),
            ))
        }
        FilesystemSubstituteState::Healthy
        | FilesystemSubstituteState::PreEffectIoUnavailable
        | FilesystemSubstituteState::PreEffectPrincipalAccessDenied
        | FilesystemSubstituteState::DeadlineElapsedBeforeEffect
        | FilesystemSubstituteState::CrashAfterStagingBeforeRename
        | FilesystemSubstituteState::CrashAfterPartialStagingWrite => {
            emit_ok_outcome_event(operation_kind, output.applied_permission());
            Ok(output)
        }
    }
}
