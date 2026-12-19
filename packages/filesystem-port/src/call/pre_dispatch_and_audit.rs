//! Shared infallible stage error-context assembly, pre-decode acceptance payload projection, Merkle-view root extraction, and post-invoke output conformance auditing for [`super::call_filesystem`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKeyNarrowing;
use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdReceiptParams, PrincipalIdReceiptParams,
};
use protocol_products::merkle_commitment::{
    DecodeMerkleRootParams, MerkleRoot, MerkleRootNarrowing, MerkleRootProduct, MerkleRootView,
};

use crate::acceptance::{AcceptFilesystemStagePayload, FilesystemCompositionRefusal};
use crate::declaration::{
    FilesystemHolderScope, FilesystemOperationKind, FilesystemOutputFormDescriptor,
    FilesystemStagePlanParams, PayloadPersistenceClass,
};
use crate::error::{
    BoxedFilesystemMemberError, FilesystemIdentityHolderScope, FilesystemMutatingOperationKind,
    FilesystemStageErrorContext, FilesystemStageErrorContextNewParams,
    FilesystemStageOperationContext, FilesystemStageScopeContext, FilesystemUnindexedHolderScope,
};
use crate::port::{
    FilesystemEntryKind, FilesystemInvocationEnvelope, FilesystemOperationOutput, FilesystemOutput,
    FilesystemPortCallPayload, FilesystemReadContent, FilesystemReadOutcome,
    FilesystemResumeOperationDirective, FilesystemSingleUseToken, FilesystemTargetPathSpec,
    FilesystemWriteContent, FilesystemWritePayload,
};

use super::interface::{FilesystemCallValidationError, StageContextInputs};

const HEX_LOWER: [u8; 16] = *b"0123456789abcdef";

pub(super) fn encode_hex_slice(bytes: &[u8]) -> String {
    let cap = bytes.len().saturating_mul(2);
    let mut out = String::with_capacity(cap);
    for &byte in bytes {
        let hi = usize::from(byte >> 4_u8);
        let lo = usize::from(byte & 0x0F_u8);
        if let Some(&hi_ch) = HEX_LOWER.get(hi) {
            out.push(char::from(hi_ch));
        }
        if let Some(&lo_ch) = HEX_LOWER.get(lo) {
            out.push(char::from(lo_ch));
        }
    }
    out
}

const fn try_narrow_mutating_operation(
    op: FilesystemOperationKind,
) -> Option<FilesystemMutatingOperationKind> {
    match op {
        FilesystemOperationKind::ReadCommittedEntry => None,
        FilesystemOperationKind::EnsureScopedDirectory => {
            Some(FilesystemMutatingOperationKind::EnsureScopedDirectory)
        }
        FilesystemOperationKind::AtomicTempThenRenameWrite => {
            Some(FilesystemMutatingOperationKind::AtomicTempThenRenameWrite)
        }
        FilesystemOperationKind::FinalizeProvisionalWrite => {
            Some(FilesystemMutatingOperationKind::FinalizeProvisionalWrite)
        }
        FilesystemOperationKind::CompensateProvisionalWrite => {
            Some(FilesystemMutatingOperationKind::CompensateProvisionalWrite)
        }
        FilesystemOperationKind::RemoveScopedEntry => {
            Some(FilesystemMutatingOperationKind::RemoveScopedEntry)
        }
    }
}

pub(super) fn build_stage_error_context(
    inputs: StageContextInputs<'_>,
) -> FilesystemStageErrorContext {
    let scope = match inputs.holder_scope {
        FilesystemHolderScope::ConfigurationStore => {
            FilesystemStageScopeContext::IdentityPartitioned {
                holder_scope: FilesystemIdentityHolderScope::Configuration,
                optional_principal_id: inputs.target_path.optional_principal_id().cloned(),
            }
        }
        FilesystemHolderScope::JobAndIdempotencyStore => {
            FilesystemStageScopeContext::IdentityPartitioned {
                holder_scope: FilesystemIdentityHolderScope::JobAndIdempotency,
                optional_principal_id: inputs.target_path.optional_principal_id().cloned(),
            }
        }
        FilesystemHolderScope::CustodyKeyringStore => {
            FilesystemStageScopeContext::IdentityPartitioned {
                holder_scope: FilesystemIdentityHolderScope::CustodyKeyring,
                optional_principal_id: inputs.target_path.optional_principal_id().cloned(),
            }
        }
        FilesystemHolderScope::PlaintextCasStore => {
            let optional_merkle_root = inputs.target_path.optional_merkle_root().and_then(|root| {
                match root.into_narrowing() {
                    MerkleRootNarrowing::CtMerkle512_4kV1(ct_root) => Some(ct_root),
                    MerkleRootNarrowing::Blake3Bao1k(_) => None,
                }
            });
            FilesystemStageScopeContext::PlaintextCas {
                optional_merkle_root,
            }
        }
        FilesystemHolderScope::CiphertextStore => FilesystemStageScopeContext::Ciphertext {
            optional_merkle_root: inputs.target_path.optional_merkle_root(),
        },
        FilesystemHolderScope::IpcEndpointDirectory => FilesystemStageScopeContext::Unindexed {
            holder_scope: FilesystemUnindexedHolderScope::IpcEndpointDirectory,
        },
        FilesystemHolderScope::LogsAndMetricsStore => FilesystemStageScopeContext::Unindexed {
            holder_scope: FilesystemUnindexedHolderScope::LogsAndMetricsStore,
        },
        FilesystemHolderScope::TemporaryDirectory => FilesystemStageScopeContext::Unindexed {
            holder_scope: FilesystemUnindexedHolderScope::TemporaryDirectory,
        },
        FilesystemHolderScope::ServiceLifecycleStore => FilesystemStageScopeContext::Unindexed {
            holder_scope: FilesystemUnindexedHolderScope::ServiceLifecycleStore,
        },
        FilesystemHolderScope::PackageManagerConfigScope => {
            FilesystemStageScopeContext::Unindexed {
                holder_scope: FilesystemUnindexedHolderScope::PackageManagerConfigScope,
            }
        }
    };

    let operation = match (
        try_narrow_mutating_operation(inputs.operation_kind),
        inputs.idempotency_key.into_narrowing(),
    ) {
        (None, StageIdempotencyKeyNarrowing::SagaRun(_)) => {
            FilesystemStageOperationContext::ReadCommittedEntry {
                optional_idempotency_key: None,
            }
        }
        (None, StageIdempotencyKeyNarrowing::Execution(exec_key)) => {
            FilesystemStageOperationContext::ReadCommittedEntry {
                optional_idempotency_key: Some(exec_key),
            }
        }
        (Some(operation_kind), StageIdempotencyKeyNarrowing::SagaRun(_)) => {
            FilesystemStageOperationContext::UnkeyedMutation { operation_kind }
        }
        (Some(operation_kind), StageIdempotencyKeyNarrowing::Execution(exec_key)) => {
            FilesystemStageOperationContext::KeyedMutation {
                operation_kind,
                idempotency_key: exec_key,
                optional_fencing_token: inputs.optional_fencing_token,
            }
        }
    };

    FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
        scope,
        operation,
        optional_member_identifier: inputs.optional_member_identifier,
    })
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
                merkle_root_form: resume.optional_merkle_root().map(MerkleRootProduct::form),
                principal_id_form,
                deployment_id_form,
                execution_scope_kind,
            }
        }
    }
}

pub(super) const fn extract_merkle_root_from_view(view: MerkleRootView) -> Option<MerkleRoot> {
    match view {
        MerkleRootView::PlaintextPublic { root }
        | MerkleRootView::PlaintextKeyed { root, .. }
        | MerkleRootView::Ciphertext { root, .. }
        | MerkleRootView::Sidecar { root, .. }
        | MerkleRootView::ClaimSet { root } => Some(root),
        MerkleRootView::PlaintextAbsent => None,
    }
}

pub(super) fn audit_emitted_output(
    expected_output_form: FilesystemOutputFormDescriptor,
    output: &FilesystemOutput,
) -> Option<FilesystemCallValidationError> {
    if output.output_form() != expected_output_form {
        return Some(
            FilesystemCallValidationError::EmittedOutputFormDisagreement {
                expected: expected_output_form,
                actual: output.output_form(),
            },
        );
    }
    let expected_merkle_form = expected_output_form.verified_merkle_root_form();
    match output.detail() {
        FilesystemOperationOutput::AtomicWriteCommitted(write_outcome) => {
            if let Some(emitted_merkle) = write_outcome.optional_verified_merkle_root() {
                let accepted_form = expected_merkle_form.unwrap_or_else(|| emitted_merkle.form());
                match emitted_merkle.decode_receipt(DecodeMerkleRootParams { accepted_form }) {
                    Err(merkle_err) => {
                        return Some(FilesystemCallValidationError::MerkleCommitment(merkle_err));
                    }
                    Ok(decoded) => {
                        if let FilesystemTargetPathSpec::ContentAddressedMerkle {
                            merkle_root: path_root,
                            ..
                        } = output.target_path().spec()
                            && extract_merkle_root_from_view(decoded.view) != Some(*path_root)
                        {
                            return Some(
                                FilesystemCallValidationError::ContentAddressedMerkleRootDisagreement,
                            );
                        }
                    }
                }
            }
        }
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(read_entry)) => {
            if read_entry.entry_kind() == FilesystemEntryKind::RegularFile {
                if let Some(emitted_merkle) = read_entry.optional_verified_merkle_root() {
                    let accepted_form =
                        expected_merkle_form.unwrap_or_else(|| emitted_merkle.form());
                    match emitted_merkle.decode_receipt(DecodeMerkleRootParams { accepted_form }) {
                        Err(merkle_err) => {
                            return Some(FilesystemCallValidationError::MerkleCommitment(
                                merkle_err,
                            ));
                        }
                        Ok(decoded) => {
                            if let FilesystemTargetPathSpec::ContentAddressedMerkle {
                                merkle_root: path_root,
                                ..
                            } = output.target_path().spec()
                                && extract_merkle_root_from_view(decoded.view) != Some(*path_root)
                            {
                                return Some(
                                    FilesystemCallValidationError::ContentAddressedMerkleRootDisagreement,
                                );
                            }
                        }
                    }
                }
                if let FilesystemReadContent::CustodyProtectedSecret(secret) = read_entry.content()
                    && let Err(secret_err) = secret.expose_for_custody()
                {
                    return Some(FilesystemCallValidationError::SecretWrapper(secret_err));
                }
            }
        }
        FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Absent)
        | FilesystemOperationOutput::DirectoryEnsured { .. }
        | FilesystemOperationOutput::ProvisionalWriteFinalized { .. }
        | FilesystemOperationOutput::ProvisionalWriteCompensated { .. }
        | FilesystemOperationOutput::ScopedEntryRemoved { .. } => {}
    }
    None
}

pub(super) fn record_composition_ceiling_warning(
    span: &tracing::Span,
    composition_refusal: &FilesystemCompositionRefusal,
) {
    match composition_refusal {
        FilesystemCompositionRefusal::IoBytesExceedMemberCeiling {
            requested_max_io_bytes,
            member_max_supported_io_bytes,
        } => {
            span.in_scope(|| {
                tracing::warn!(
                    governed_setting = "max_supported_io_bytes",
                    requested_max_io_bytes,
                    member_max_supported_io_bytes,
                );
            });
        }
        FilesystemCompositionRefusal::DeadlineExceedsMemberCeiling {
            requested_deadline_millis,
            member_max_supported_deadline_millis,
        } => {
            span.in_scope(|| {
                tracing::warn!(
                    governed_setting = "max_supported_deadline_millis",
                    requested_deadline_millis,
                    member_max_supported_deadline_millis,
                );
            });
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
        | FilesystemCompositionRefusal::MemoryOnlySecretPersistence { .. }
        | FilesystemCompositionRefusal::AtomicWriteFormMismatch { .. }
        | FilesystemCompositionRefusal::SecretPayloadFormMismatch { .. }
        | FilesystemCompositionRefusal::SingleUseFormMismatch { .. }
        | FilesystemCompositionRefusal::SingleUseDeploymentFormDisagreement { .. }
        | FilesystemCompositionRefusal::MerkleRootFormMismatch { .. }
        | FilesystemCompositionRefusal::InvalidExecutionScopeForOperation { .. }
        | FilesystemCompositionRefusal::StagingTempScopeMismatch { .. } => {}
    }
}

pub(super) fn validate_pre_dispatch_receipts(
    span: &tracing::Span,
    plan_params: &FilesystemStagePlanParams,
    payload: &FilesystemPortCallPayload,
) -> Option<BoxedFilesystemMemberError> {
    let mut decoded_path_deployment_bytes = None;
    if let FilesystemTargetPathSpec::IdentityPartitioned {
        principal_id,
        optional_deployment_id,
        ..
    } = payload.envelope.target_path().spec()
    {
        if let Err(identity_error) = principal_id.decode_receipt(PrincipalIdReceiptParams {
            accepted_form: principal_id.form_descriptor(),
        }) {
            return Some(Box::new(identity_error));
        }
        if let Some(deployment_id) = optional_deployment_id {
            match deployment_id.decode_receipt(DeploymentIdReceiptParams {
                accepted_form: deployment_id.form_descriptor(),
            }) {
                Ok(view) => {
                    decoded_path_deployment_bytes = Some(view.bytes);
                }
                Err(identity_error) => return Some(Box::new(identity_error)),
            }
        }
    }

    match &payload.envelope {
        FilesystemInvocationEnvelope::Fresh(fresh) => {
            if let Some(write_payload) = fresh.optional_write_payload() {
                if let FilesystemWriteContent::CustodyProtectedSecret(secret) =
                    write_payload.content()
                    && let Err(secret_error) = secret.expose_for_custody()
                {
                    return Some(Box::new(secret_error));
                }
                let actual_bytes = write_payload.payload_byte_length();
                let declared_write_max_bytes = write_payload.write_form().max_payload_bytes();
                let stage_max_io_bytes = plan_params.max_io_bytes();
                if !write_payload.is_within_declared_max_bytes()
                    || actual_bytes > stage_max_io_bytes
                {
                    let governed_setting = if !write_payload.is_within_declared_max_bytes() {
                        "max_payload_bytes"
                    } else {
                        "max_io_bytes"
                    };
                    span.in_scope(|| {
                        tracing::warn!(
                            governed_setting,
                            actual_bytes,
                            declared_write_max_bytes,
                            stage_max_io_bytes,
                        );
                    });
                    return Some(Box::new(
                        FilesystemCallValidationError::WritePayloadBytesExceedStageCeiling {
                            actual_bytes,
                            declared_write_max_bytes,
                            stage_max_io_bytes,
                        },
                    ));
                }
            }
        }
        FilesystemInvocationEnvelope::ResumeByKey(resume) => {
            if let FilesystemResumeOperationDirective::AtomicWrite {
                optional_expected_byte_length: Some(expected_bytes),
                ..
            } = *resume.directive()
                && let Some(expected_write_form) =
                    plan_params.expected_input_forms().atomic_write_form()
            {
                let declared_write_max_bytes = expected_write_form.max_payload_bytes();
                let stage_max_io_bytes = plan_params.max_io_bytes();
                if expected_bytes > declared_write_max_bytes || expected_bytes > stage_max_io_bytes
                {
                    let governed_setting = if expected_bytes > declared_write_max_bytes {
                        "max_payload_bytes"
                    } else {
                        "max_io_bytes"
                    };
                    span.in_scope(|| {
                        tracing::warn!(
                            governed_setting,
                            expected_bytes,
                            declared_write_max_bytes,
                            stage_max_io_bytes,
                        );
                    });
                    return Some(Box::new(
                        FilesystemCallValidationError::ResumeExpectedBytesExceedStageCeiling {
                            expected_bytes,
                            declared_write_max_bytes,
                            stage_max_io_bytes,
                        },
                    ));
                }
            }
        }
    }

    if let FilesystemInvocationEnvelope::Fresh(ref fresh) = payload.envelope
        && let Some(token) = fresh.optional_single_use_token()
    {
        match token {
            FilesystemSingleUseToken::Wrapper(wrapper) => {
                let accepted_form = wrapper.form_descriptor();
                if let Err(single_use_err) =
                    wrapper.inspect_for_receipt(ReceiptInspectionParams { accepted_form })
                {
                    return Some(Box::new(single_use_err));
                }
                if let Err(single_use_err) = wrapper.expose_for_custody() {
                    return Some(Box::new(single_use_err));
                }
            }
            FilesystemSingleUseToken::DeploymentAllocation(single_use_deployment) => {
                match single_use_deployment.decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: single_use_deployment.form_descriptor(),
                }) {
                    Ok(single_use_view) => {
                        if let Some(expected_dep_bytes) = decoded_path_deployment_bytes
                            && single_use_view.bytes != expected_dep_bytes
                        {
                            return Some(Box::new(
                                FilesystemCallValidationError::SingleUseDeploymentValueDisagreement,
                            ));
                        }
                    }
                    Err(identity_error) => return Some(Box::new(identity_error)),
                }
            }
        }
    }

    let optional_merkle_root = match &payload.envelope {
        FilesystemInvocationEnvelope::Fresh(fresh) => fresh.optional_merkle_root(),
        FilesystemInvocationEnvelope::ResumeByKey(resume) => resume.optional_merkle_root(),
    };
    if let Some(merkle_root_product) = optional_merkle_root {
        let accepted_form = merkle_root_product.form();
        match merkle_root_product.decode_receipt(DecodeMerkleRootParams { accepted_form }) {
            Err(merkle_error) => return Some(Box::new(merkle_error)),
            Ok(decoded_merkle) => {
                if let FilesystemTargetPathSpec::ContentAddressedMerkle {
                    merkle_root: path_root,
                    ..
                } = payload.envelope.target_path().spec()
                    && extract_merkle_root_from_view(decoded_merkle.view) != Some(*path_root)
                {
                    return Some(Box::new(
                        FilesystemCallValidationError::ContentAddressedMerkleRootDisagreement,
                    ));
                }
            }
        }
    }

    None
}
