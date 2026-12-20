//! Pre-reclamation execution-context, primary acceptance, receipt-decoding, directive-bound, custody-slot, outcome-form, and companion-plan validation for [`super::dispatch`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, MIN_ISSUED_AT_UNIX_MILLIS, OutputSlotCustodyMode,
    StageIdempotencyKeyNarrowing,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use idempotency_store_port::declaration::{IdempotencyOutcomeArmForm, SingleUseCustodySlotForm};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdReceiptParams, PrincipalIdReceiptParams,
};
use protocol_products::merkle_commitment::{
    DecodeMerkleRootParams, MerkleCommitmentError, MerkleRootProduct,
};

use crate::acceptance::{
    AcceptFilesystemStageDeps, AcceptFilesystemStageParams, AcceptFilesystemStagePayload,
    accept_filesystem_stage,
};
use crate::declaration::{
    FilesystemDeclaration, FilesystemOperationKind, FilesystemPathFormDescriptor,
    PayloadPersistenceClass, StagingTempKeyDescriptor, StagingTempKeyParams,
};
use crate::port::{FilesystemResumeInput, FilesystemResumeInputParams, FilesystemTargetPathSpec};

use super::interface::{
    FILESYSTEM_SETTLED_OUTPUT_SLOT_INDEX, FilesystemNoEffectSettlementPolicy,
    FilesystemReconcileContextError, FilesystemReconcileDirective, FilesystemReconcileError,
    ReconcileFilesystemStageParams, ReconcileFilesystemStagePayload, ValidatedReconcilePlan,
    ValidatedReconcilePlanReturn, ValidationUnitReturn,
};
use super::telemetry_and_framing::{
    emit_ceiling_setting_event, emit_max_io_bytes_setting_event, extract_merkle_root,
};

fn validate_filesystem_custody_slot_form(
    slot_index: usize,
    slot_form: SingleUseCustodySlotForm,
) -> ValidationUnitReturn {
    match slot_form {
        SingleUseCustodySlotForm::RawWrapper(_)
        | SingleUseCustodySlotForm::DeploymentAllocation(_) => {
            let _ = slot_form
                .validate_custody_eligibility()
                .map_err(FilesystemReconcileError::IdempotencyDeclaration)?;
            Ok(())
        }
        SingleUseCustodySlotForm::IssuanceSecret(_)
        | SingleUseCustodySlotForm::SignedIntent(_)
        | SingleUseCustodySlotForm::ClaimVoucher(_) => {
            Err(FilesystemReconcileError::ExecutionContext(
                FilesystemReconcileContextError::UnsupportedFilesystemCustodySlotForm {
                    slot_index,
                    slot_form,
                },
            ))
        }
    }
}

fn custody_slot_matches_single_use_form(
    slot_form: SingleUseCustodySlotForm,
    expected_single_use_form: SingleUseFormDescriptor,
) -> bool {
    match slot_form {
        SingleUseCustodySlotForm::RawWrapper(form) => form == expected_single_use_form,
        SingleUseCustodySlotForm::DeploymentAllocation(dep_form) => {
            dep_form.single_use_form_descriptor() == expected_single_use_form
        }
        SingleUseCustodySlotForm::IssuanceSecret(_)
        | SingleUseCustodySlotForm::SignedIntent(_)
        | SingleUseCustodySlotForm::ClaimVoucher(_) => false,
    }
}

pub(super) fn validate_reconcile_inputs(
    declaration: &FilesystemDeclaration,
    params: &ReconcileFilesystemStageParams,
    payload: &ReconcileFilesystemStagePayload,
) -> ValidatedReconcilePlanReturn {
    let plan_op = params.stage_plan_params.operation_kind();
    let Some(finality) = params.stage_plan_params.effect_declaration().finality() else {
        return Err(FilesystemReconcileError::ExecutionContext(
            FilesystemReconcileContextError::ReadOnlyStageNotReconcilable {
                operation_kind: plan_op,
            },
        ));
    };
    if !plan_op.is_irreversible_mutation() {
        return Err(FilesystemReconcileError::ExecutionContext(
            FilesystemReconcileContextError::ReadOnlyStageNotReconcilable {
                operation_kind: plan_op,
            },
        ));
    }
    if payload.reconcile_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(FilesystemReconcileError::ExecutionContext(
            FilesystemReconcileContextError::ZeroReconcileStartTimestamp,
        ));
    }
    match payload.stage_key.into_narrowing() {
        StageIdempotencyKeyNarrowing::SagaRun(_) => {
            return Err(FilesystemReconcileError::ExecutionContext(
                FilesystemReconcileContextError::SagaRunKeyDisallowed,
            ));
        }
        StageIdempotencyKeyNarrowing::Execution(_) => {}
    }
    let directive_op = payload.directive.operation_kind();
    if directive_op != plan_op {
        return Err(FilesystemReconcileError::ExecutionContext(
            FilesystemReconcileContextError::DirectiveOperationMismatch {
                plan_operation: plan_op,
                directive_operation: directive_op,
            },
        ));
    }
    let plan_scope = params.stage_plan_params.holder_scope();
    let target_scope = payload.target_path.holder_scope();
    if target_scope != plan_scope {
        return Err(FilesystemReconcileError::ExecutionContext(
            FilesystemReconcileContextError::TargetHolderScopeMismatch {
                plan_scope,
                target_scope,
            },
        ));
    }
    if payload.no_effect_settlement_policy
        == FilesystemNoEffectSettlementPolicy::SettleObservedNoEffectOnValueRefusal
    {
        match payload.stage_key.scope_kind() {
            IdempotencyScopeKind::SagaFinalizer | IdempotencyScopeKind::SagaCompensation => {
                return Err(FilesystemReconcileError::ExecutionContext(
                    FilesystemReconcileContextError::NoEffectSettlementForbiddenOnSagaLeg {
                        execution_scope: payload.stage_key.scope_kind(),
                    },
                ));
            }
            IdempotencyScopeKind::StageExecution
            | IdempotencyScopeKind::InnerFamilyCall
            | IdempotencyScopeKind::SagaRun => {}
        }
    }

    let expected_slots = params.stage_plan_params.expected_input_forms();
    let atomic_write_form = expected_slots.atomic_write_form();
    let secret_payload_form = match atomic_write_form {
        Some(write_form) => match write_form.payload_persistence() {
            PayloadPersistenceClass::CustodyProtectedSecret { secret_form } => Some(secret_form),
            PayloadPersistenceClass::PublicOrAtRestCiphertext => None,
        },
        None => None,
    };
    let (principal_id_form, deployment_id_form) = match payload.target_path.spec() {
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

    let primary_acceptance_payload = AcceptFilesystemStagePayload {
        target_path_form: payload.target_path.path_form_descriptor(),
        principal_permission_form: payload.principal_permission,
        atomic_write_form,
        secret_payload_form,
        single_use_input_form: expected_slots.single_use_input_form(),
        merkle_root_form: payload
            .optional_merkle_root
            .as_ref()
            .map(MerkleRootProduct::form),
        principal_id_form,
        deployment_id_form,
        execution_scope_kind: Some(payload.stage_key.scope_kind()),
    };
    let computed_output_form = match accept_filesystem_stage(
        &AcceptFilesystemStageDeps,
        AcceptFilesystemStageParams {
            declaration,
            plan_params: params.stage_plan_params,
        },
        primary_acceptance_payload,
    ) {
        Ok(form) => form,
        Err(refusal) => {
            emit_ceiling_setting_event(&refusal);
            return Err(FilesystemReconcileError::StageAcceptance(Box::new(refusal)));
        }
    };

    match payload.target_path.spec() {
        FilesystemTargetPathSpec::IdentityPartitioned {
            principal_id,
            optional_deployment_id,
            ..
        } => {
            let _ = principal_id
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: principal_id.form_descriptor(),
                })
                .map_err(FilesystemReconcileError::DeploymentIdentityReceipt)?;
            if let Some(dep_id) = optional_deployment_id {
                let _ = dep_id
                    .decode_receipt(DeploymentIdReceiptParams {
                        accepted_form: dep_id.form_descriptor(),
                    })
                    .map_err(FilesystemReconcileError::DeploymentIdentityReceipt)?;
            }
        }
        FilesystemTargetPathSpec::RootDirectory { .. }
        | FilesystemTargetPathSpec::NamedRelativeEntry { .. }
        | FilesystemTargetPathSpec::ContentAddressedMerkle { .. }
        | FilesystemTargetPathSpec::SameVolumeStagingTemp { .. } => {}
    }

    if let Some(merkle_product) = &payload.optional_merkle_root {
        let decoded = merkle_product
            .decode_receipt(DecodeMerkleRootParams {
                accepted_form: merkle_product.form(),
            })
            .map_err(FilesystemReconcileError::MerkleCommitmentReceipt)?;
        match payload.target_path.spec() {
            FilesystemTargetPathSpec::ContentAddressedMerkle { merkle_root, .. } => {
                if extract_merkle_root(&decoded.view) != Some(*merkle_root) {
                    return Err(FilesystemReconcileError::MerkleCommitmentReceipt(
                        MerkleCommitmentError::ViewDoesNotMatchForm,
                    ));
                }
            }
            FilesystemTargetPathSpec::RootDirectory { .. }
            | FilesystemTargetPathSpec::NamedRelativeEntry { .. }
            | FilesystemTargetPathSpec::IdentityPartitioned { .. }
            | FilesystemTargetPathSpec::SameVolumeStagingTemp { .. } => {}
        }
    }

    match &payload.directive {
        FilesystemReconcileDirective::AtomicWrite {
            replacement_policy,
            settled_output_custody,
            optional_expected_byte_length,
            optional_override_staging_key,
        } => {
            if let Some(write_form) = atomic_write_form {
                let max_allowed = params
                    .stage_plan_params
                    .max_io_bytes()
                    .min(write_form.max_payload_bytes());
                if let Some(expected_bytes) = *optional_expected_byte_length
                    && expected_bytes > max_allowed
                {
                    emit_max_io_bytes_setting_event(expected_bytes, max_allowed);
                    return Err(FilesystemReconcileError::ExecutionContext(
                        FilesystemReconcileContextError::AtomicWriteDirectivePlanMismatch {
                            plan_write_form: write_form,
                        },
                    ));
                }
                let override_scope_ok = optional_override_staging_key
                    .as_ref()
                    .is_none_or(|k| k.scope_kind() == payload.stage_key.scope_kind());
                if *replacement_policy != write_form.replacement_policy()
                    || *settled_output_custody != write_form.settled_output_custody()
                    || !override_scope_ok
                {
                    return Err(FilesystemReconcileError::ExecutionContext(
                        FilesystemReconcileContextError::AtomicWriteDirectivePlanMismatch {
                            plan_write_form: write_form,
                        },
                    ));
                }
            }
        }
        FilesystemReconcileDirective::EnsureDirectory
        | FilesystemReconcileDirective::FinalizeProvisional { .. }
        | FilesystemReconcileDirective::CompensateProvisional { .. }
        | FilesystemReconcileDirective::RemoveEntry => {}
    }

    let preview_staging_key = StagingTempKeyDescriptor::from_lease_grant(StagingTempKeyParams {
        idempotency_key: &payload.stage_key,
        fencing_token: FencingToken::initial(),
    })
    .map_err(FilesystemReconcileError::Declaration)?;
    let _ = FilesystemResumeInput::try_new(FilesystemResumeInputParams {
        directive: payload
            .directive
            .clone()
            .into_resume_directive(preview_staging_key),
        target_path: payload.target_path.clone(),
        principal_permission: payload.principal_permission,
        optional_merkle_root: payload.optional_merkle_root.clone(),
    })
    .map_err(FilesystemReconcileError::FilesystemPortConstruction)?;

    for (slot_index, &slot_form) in payload.custodied_input_slots.iter().enumerate() {
        validate_filesystem_custody_slot_form(slot_index, slot_form)?;
    }
    let expected_su_input = expected_slots.single_use_input_form();
    let expected_single_use_slots = usize::from(expected_su_input.is_some());
    if payload.custodied_input_slots.len() != expected_single_use_slots {
        return Err(FilesystemReconcileError::ExecutionContext(
            FilesystemReconcileContextError::SingleUseCustodySlotMismatch {
                expected_single_use_slots,
                actual_custody_slots: payload.custodied_input_slots.len(),
            },
        ));
    }
    if let (Some(expected_su_form), Some(&actual_slot_form)) =
        (expected_su_input, payload.custodied_input_slots.first())
        && !custody_slot_matches_single_use_form(actual_slot_form, expected_su_form)
    {
        return Err(FilesystemReconcileError::ExecutionContext(
            FilesystemReconcileContextError::UnsupportedFilesystemCustodySlotForm {
                slot_index: 0,
                slot_form: actual_slot_form,
            },
        ));
    }

    let expected_version = finality.outcome_record_version();
    let actual_version = payload.expected_outcome_form.minimum_record_version();
    if actual_version != expected_version {
        return Err(FilesystemReconcileError::ExecutionContext(
            FilesystemReconcileContextError::OutcomeFormVersionOrArmInvalid {
                expected_version,
                actual_version,
            },
        ));
    }
    let expected_output_custody_mode = match atomic_write_form {
        Some(write_form) => write_form.settled_output_custody(),
        None => OutputSlotCustodyMode::PublicMultiUse,
    };
    let expected_output_slot = match payload.expected_outcome_form.arm_form() {
        IdempotencyOutcomeArmForm::OutputProducts { output_slots } => {
            let [slot] = output_slots.as_slice() else {
                return Err(FilesystemReconcileError::ExecutionContext(
                    FilesystemReconcileContextError::OutcomeFormVersionOrArmInvalid {
                        expected_version,
                        actual_version,
                    },
                ));
            };
            if slot.slot_index() != FILESYSTEM_SETTLED_OUTPUT_SLOT_INDEX
                || slot.custody_mode() != expected_output_custody_mode
            {
                return Err(FilesystemReconcileError::ExecutionContext(
                    FilesystemReconcileContextError::OutcomeFormVersionOrArmInvalid {
                        expected_version,
                        actual_version,
                    },
                ));
            }
            if let Some(out_su_form) = slot.single_use_custody_form() {
                validate_filesystem_custody_slot_form(0, out_su_form)?;
                if payload.custodied_input_slots.first().copied() != Some(out_su_form) {
                    return Err(FilesystemReconcileError::ExecutionContext(
                        FilesystemReconcileContextError::OutcomeFormVersionOrArmInvalid {
                            expected_version,
                            actual_version,
                        },
                    ));
                }
            }
            *slot
        }
        IdempotencyOutcomeArmForm::ObservedSettlement { .. } => {
            return Err(FilesystemReconcileError::ExecutionContext(
                FilesystemReconcileContextError::OutcomeFormVersionOrArmInvalid {
                    expected_version,
                    actual_version,
                },
            ));
        }
    };

    let optional_probe_output_form =
        if let Some(probe_plan) = params.optional_target_probe_plan_params {
            if probe_plan.operation_kind() != FilesystemOperationKind::ReadCommittedEntry
                || probe_plan.holder_scope() != plan_scope
                || probe_plan.expected_input_forms().target_path_form()
                    != expected_slots.target_path_form()
            {
                return Err(FilesystemReconcileError::ExecutionContext(
                    FilesystemReconcileContextError::InvalidTargetProbePlan {
                        actual_operation: probe_plan.operation_kind(),
                        actual_scope: probe_plan.holder_scope(),
                    },
                ));
            }
            let probe_accept = AcceptFilesystemStagePayload {
                target_path_form: payload.target_path.path_form_descriptor(),
                principal_permission_form: probe_plan
                    .expected_input_forms()
                    .principal_permission_form(),
                atomic_write_form: None,
                secret_payload_form: None,
                single_use_input_form: None,
                merkle_root_form: probe_plan.expected_input_forms().merkle_root_form(),
                principal_id_form,
                deployment_id_form,
                execution_scope_kind: Some(payload.stage_key.scope_kind()),
            };
            match accept_filesystem_stage(
                &AcceptFilesystemStageDeps,
                AcceptFilesystemStageParams {
                    declaration,
                    plan_params: probe_plan,
                },
                probe_accept,
            ) {
                Ok(form) => Some(form),
                Err(refusal) => {
                    emit_ceiling_setting_event(&refusal);
                    return Err(FilesystemReconcileError::TargetProbeAcceptance(Box::new(
                        refusal,
                    )));
                }
            }
        } else {
            None
        };

    if let Some(cleanup_plan) = params.optional_staging_cleanup_plan_params {
        let expected_staging_path_form = FilesystemPathFormDescriptor::SameVolumeStagingTemp {
            holder_scope: plan_scope,
            scope_kind: payload.stage_key.scope_kind(),
        };
        if cleanup_plan.operation_kind() != FilesystemOperationKind::RemoveScopedEntry
            || cleanup_plan.holder_scope() != plan_scope
            || cleanup_plan.expected_input_forms().target_path_form() != expected_staging_path_form
        {
            return Err(FilesystemReconcileError::ExecutionContext(
                FilesystemReconcileContextError::InvalidStagingCleanupPlan {
                    actual_operation: cleanup_plan.operation_kind(),
                    actual_scope: cleanup_plan.holder_scope(),
                },
            ));
        }
        let cleanup_accept = AcceptFilesystemStagePayload {
            target_path_form: expected_staging_path_form,
            principal_permission_form: cleanup_plan
                .expected_input_forms()
                .principal_permission_form(),
            atomic_write_form: None,
            secret_payload_form: None,
            single_use_input_form: None,
            merkle_root_form: None,
            principal_id_form: None,
            deployment_id_form: None,
            execution_scope_kind: Some(payload.stage_key.scope_kind()),
        };
        if let Err(refusal) = accept_filesystem_stage(
            &AcceptFilesystemStageDeps,
            AcceptFilesystemStageParams {
                declaration,
                plan_params: cleanup_plan,
            },
            cleanup_accept,
        ) {
            emit_ceiling_setting_event(&refusal);
            return Err(FilesystemReconcileError::StagingCleanupAcceptance(
                Box::new(refusal),
            ));
        }
    }

    Ok(ValidatedReconcilePlan {
        finality,
        computed_output_form,
        optional_probe_output_form,
        expected_output_slot,
    })
}
