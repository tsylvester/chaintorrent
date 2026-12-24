//! Acceptance-payload projection, declaration-ceiling telemetry, and borrow-only receipt-decode / byte-ceiling / cross-slot validation for [`super::intake`].

use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use filesystem_port::acceptance::{AcceptFilesystemStagePayload, FilesystemCompositionRefusal};
use filesystem_port::call::FilesystemCallValidationError;
use filesystem_port::declaration::{FilesystemStagePlanParams, PayloadPersistenceClass};
use filesystem_port::error::BoxedFilesystemMemberError;
use filesystem_port::port::{
    FilesystemInvocationEnvelope, FilesystemPortCallPayload, FilesystemResumeOperationDirective,
    FilesystemSingleUseToken, FilesystemTargetPathSpec, FilesystemWriteContent,
    FilesystemWritePayload,
};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdReceiptParams, PrincipalIdReceiptParams,
};
use protocol_products::merkle_commitment::{DecodeMerkleRootParams, MerkleRoot, MerkleRootView};

use crate::error::OsFilesystemFailureDetail;
use crate::settings::OsFilesystemSettings;

use super::telemetry_and_errors::emit_setting_event;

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
        } => emit_setting_event(
            "declaration.max_supported_io_bytes",
            *requested_max_io_bytes,
            *member_max_supported_io_bytes,
        ),
        FilesystemCompositionRefusal::DeadlineExceedsMemberCeiling {
            requested_deadline_millis,
            member_max_supported_deadline_millis,
        } => emit_setting_event(
            "declaration.max_supported_deadline_millis",
            *requested_deadline_millis,
            *member_max_supported_deadline_millis,
        ),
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

fn extract_merkle_root_from_view(view: MerkleRootView) -> Option<MerkleRoot> {
    match view {
        MerkleRootView::PlaintextPublic { root }
        | MerkleRootView::PlaintextKeyed { root, .. }
        | MerkleRootView::Ciphertext { root, .. }
        | MerkleRootView::Sidecar { root, .. }
        | MerkleRootView::ClaimSet { root } => Some(root),
        MerkleRootView::PlaintextAbsent => None,
    }
}

pub(super) enum ReceiptCheckFailure {
    Direct(BoxedFilesystemMemberError),
    OsDetail(OsFilesystemFailureDetail),
}

fn check_three_byte_ceilings(
    actual_bytes: u64,
    write_max: u64,
    stage_max: u64,
    settings_max: u64,
) -> Option<ReceiptCheckFailure> {
    if actual_bytes > write_max {
        emit_setting_event("write_form.max_payload_bytes", actual_bytes, write_max);
        return Some(ReceiptCheckFailure::OsDetail(
            OsFilesystemFailureDetail::WritePayloadExceedsMaxIo {
                actual_bytes,
                max_io_bytes: write_max,
            },
        ));
    }
    if actual_bytes > stage_max {
        emit_setting_event("plan_params.max_io_bytes", actual_bytes, stage_max);
        return Some(ReceiptCheckFailure::OsDetail(
            OsFilesystemFailureDetail::WritePayloadExceedsMaxIo {
                actual_bytes,
                max_io_bytes: stage_max,
            },
        ));
    }
    if actual_bytes > settings_max {
        emit_setting_event("settings.max_io_bytes", actual_bytes, settings_max);
        return Some(ReceiptCheckFailure::OsDetail(
            OsFilesystemFailureDetail::WritePayloadExceedsMaxIo {
                actual_bytes,
                max_io_bytes: settings_max,
            },
        ));
    }
    None
}

pub(super) fn validate_receipts_and_bounds(
    settings: &OsFilesystemSettings,
    plan_params: &FilesystemStagePlanParams,
    payload: &FilesystemPortCallPayload,
) -> Option<ReceiptCheckFailure> {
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
            return Some(ReceiptCheckFailure::Direct(Box::new(err)));
        }
        if let Some(dep_id) = optional_deployment_id {
            match dep_id.decode_receipt(DeploymentIdReceiptParams {
                accepted_form: dep_id.form_descriptor(),
            }) {
                Ok(dep_view) => {
                    path_dep_bytes = Some(dep_view.bytes);
                }
                Err(err) => return Some(ReceiptCheckFailure::Direct(Box::new(err))),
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
                    return Some(ReceiptCheckFailure::OsDetail(
                        OsFilesystemFailureDetail::SecretWrapper(err),
                    ));
                }
                if let Some(failure) = check_three_byte_ceilings(
                    write_payload.payload_byte_length(),
                    write_payload.write_form().max_payload_bytes(),
                    plan_params.max_io_bytes(),
                    settings.max_io_bytes(),
                ) {
                    return Some(failure);
                }
            }
            if let Some(token) = fresh.optional_single_use_token() {
                match token {
                    FilesystemSingleUseToken::Wrapper(wrapper) => {
                        if let Err(err) = wrapper.inspect_for_receipt(ReceiptInspectionParams {
                            accepted_form: wrapper.form_descriptor(),
                        }) {
                            return Some(ReceiptCheckFailure::OsDetail(
                                OsFilesystemFailureDetail::SingleUseWrapper(err),
                            ));
                        }
                        if let Err(err) = wrapper.expose_for_custody() {
                            return Some(ReceiptCheckFailure::OsDetail(
                                OsFilesystemFailureDetail::SingleUseWrapper(err),
                            ));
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
                                    return Some(ReceiptCheckFailure::Direct(Box::new(
                                        FilesystemCallValidationError::SingleUseDeploymentValueDisagreement,
                                    )));
                                }
                            }
                            Err(err) => return Some(ReceiptCheckFailure::Direct(Box::new(err))),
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
                && let Some(failure) = check_three_byte_ceilings(
                    *expected_bytes,
                    write_form.max_payload_bytes(),
                    plan_params.max_io_bytes(),
                    settings.max_io_bytes(),
                )
            {
                return Some(failure);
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
            Err(err) => return Some(ReceiptCheckFailure::Direct(Box::new(err))),
        };
        if let FilesystemTargetPathSpec::ContentAddressedMerkle {
            merkle_root: path_root,
            ..
        } = payload.envelope.target_path().spec()
            && extract_merkle_root_from_view(decoded.view) != Some(*path_root)
        {
            return Some(ReceiptCheckFailure::OsDetail(
                OsFilesystemFailureDetail::MerkleCommitmentMismatch {
                    path_form_kind: payload.envelope.target_path().path_form_kind(),
                },
            ));
        }
    }
    None
}
