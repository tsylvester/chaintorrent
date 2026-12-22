//! Pre-dispatch validation and custody-slot compatibility helpers for [`super::reconcile_resolution_stage`].

use boundary_wrappers::idempotency_primitives::{MIN_ISSUED_AT_UNIX_MILLIS, OutputSlotCustodyMode};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordForm, MAX_SCAN_BATCH_RECORDS,
    MAX_SINGLE_USE_CUSTODY_SLOTS, OutcomeOutputSlotDeclaration, SingleUseCustodySlotForm,
};

use crate::acceptance::{ResolutionStageAcceptanceParams, admit_resolution_stage_composition};
use crate::declaration::{
    ResolutionOperatingMode, ResolutionStageInputForm, ResolutionStageOutputForm,
};

use super::interface::{
    MIN_RECONCILE_SCAN_BATCH_LIMIT, PreDispatchValidationReturn, ResolutionStageReconcileDeps,
    ResolutionStageReconcileError, ResolutionStageReconcileMember, ResolutionStageReconcileParams,
    ResolutionStageReconcilePayload, ResolutionStageReconcileTarget,
};
use super::telemetry::{
    emit_max_single_use_custody_slots_setting_event, emit_scan_batch_limit_setting_event,
};

pub(super) struct ValidatedPreDispatch {
    pub(super) registered_member: ResolutionStageReconcileMember,
    pub(super) expected_output_form: ResolutionStageOutputForm,
    pub(super) slot_zero_declaration: OutcomeOutputSlotDeclaration,
}

pub(super) fn is_custody_slot_compatible(
    accepted_input_form: ResolutionStageInputForm,
    slot_form: SingleUseCustodySlotForm,
) -> bool {
    match accepted_input_form {
        ResolutionStageInputForm::EnqueueGrantRequestBatch {
            signed_intent_form, ..
        } => match slot_form {
            SingleUseCustodySlotForm::SignedIntent(actual) => actual == signed_intent_form,
            SingleUseCustodySlotForm::RawWrapper(_)
            | SingleUseCustodySlotForm::DeploymentAllocation(_)
            | SingleUseCustodySlotForm::IssuanceSecret(_)
            | SingleUseCustodySlotForm::ClaimVoucher(_) => false,
        },
        ResolutionStageInputForm::PrefetchSetMatch { .. }
        | ResolutionStageInputForm::ResolvePackageCacheOnly { .. }
        | ResolutionStageInputForm::ResolvePackageHedged { .. }
        | ResolutionStageInputForm::SynthesizeOutagePackument { .. }
        | ResolutionStageInputForm::EvaluateIndependenceHealth { .. } => false,
    }
}

fn validate_canonical_slot_zero_outcome_form(
    expected_outcome_form: &IdempotencyOutcomeRecordForm,
) -> Option<OutcomeOutputSlotDeclaration> {
    match expected_outcome_form.arm_form() {
        IdempotencyOutcomeArmForm::OutputProducts { output_slots } => {
            if let [single] = output_slots.as_slice() {
                let is_public_multi_use = match single.custody_mode() {
                    OutputSlotCustodyMode::PublicMultiUse => true,
                    OutputSlotCustodyMode::EncryptedMultiUse
                    | OutputSlotCustodyMode::PublicSingleUseClaimOnce
                    | OutputSlotCustodyMode::EncryptedSingleUseClaimOnce => false,
                };
                if single.slot_index() == 0_u16 && is_public_multi_use {
                    return Some(*single);
                }
            }
            None
        }
        IdempotencyOutcomeArmForm::ObservedSettlement { .. } => None,
    }
}

pub(super) fn validate_pre_dispatch(
    deps: &ResolutionStageReconcileDeps,
    params: &ResolutionStageReconcileParams,
    payload: &ResolutionStageReconcilePayload,
) -> PreDispatchValidationReturn {
    let registered_member = match deps.resolution_stage_members.get(&params.member_id) {
        Some(registered) if registered.declaration.member_id() == params.member_id => {
            registered.clone()
        }
        Some(_) | None => {
            return Err(ResolutionStageReconcileError::UnselectedMember {
                member_id: params.member_id,
            });
        }
    };

    if payload.reconciled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(ResolutionStageReconcileError::ZeroReconciliationTimestamp);
    }

    let operating_mode = params.plan_parameters.operating_mode();
    let operation_kind = params.plan_parameters.operation_kind();
    let is_default_hedged = match operating_mode {
        ResolutionOperatingMode::DefaultHedged => true,
        ResolutionOperatingMode::CacheOnly => false,
    };
    if !operation_kind.requires_reconciliation_on_lease_lapse() || !is_default_hedged {
        return Err(ResolutionStageReconcileError::OperationNotReconcilable {
            operating_mode,
            operation_kind,
        });
    }

    let expected_output_form =
        admit_resolution_stage_composition(ResolutionStageAcceptanceParams {
            declaration: &registered_member.declaration,
            plan_parameters: &params.plan_parameters,
            input_form: params.accepted_input_form,
        })
        .map_err(ResolutionStageReconcileError::Acceptance)?;

    if params.scan_batch_limit < MIN_RECONCILE_SCAN_BATCH_LIMIT
        || params.scan_batch_limit > MAX_SCAN_BATCH_RECORDS
    {
        emit_scan_batch_limit_setting_event(params.scan_batch_limit, "out_of_bounds");
        return Err(ResolutionStageReconcileError::ScanBatchLimitOutOfBounds {
            actual_limit: params.scan_batch_limit,
            min_limit: MIN_RECONCILE_SCAN_BATCH_LIMIT,
            max_limit: MAX_SCAN_BATCH_RECORDS,
        });
    }

    let Some(slot_zero_declaration) =
        validate_canonical_slot_zero_outcome_form(&params.expected_outcome_form)
    else {
        return Err(
            ResolutionStageReconcileError::ExpectedOutcomeFormUnsupported {
                expected_outcome_form: Box::new(params.expected_outcome_form.clone()),
            },
        );
    };

    if params.outcome_record_version < params.expected_outcome_form.minimum_record_version() {
        return Err(
            ResolutionStageReconcileError::OutcomeRecordVersionBelowMinimum {
                requested_version: params.outcome_record_version,
                minimum_version: params.expected_outcome_form.minimum_record_version(),
            },
        );
    }

    match &payload.target {
        ResolutionStageReconcileTarget::ScanLapsedBatch { .. } => {}
        ResolutionStageReconcileTarget::SingleStageKey {
            custodied_input_slots,
            ..
        } => {
            if custodied_input_slots.len() > MAX_SINGLE_USE_CUSTODY_SLOTS {
                emit_max_single_use_custody_slots_setting_event(custodied_input_slots.len());
                return Err(
                    ResolutionStageReconcileError::CustodiedSlotCountExceedsMaximum {
                        actual_count: custodied_input_slots.len(),
                        max_count: MAX_SINGLE_USE_CUSTODY_SLOTS,
                    },
                );
            }
            for (slot_index, &slot_form) in custodied_input_slots.iter().enumerate() {
                if !is_custody_slot_compatible(params.accepted_input_form, slot_form) {
                    return Err(ResolutionStageReconcileError::IncompatibleCustodiedSlot {
                        slot_index,
                        operation_kind,
                        slot_form,
                    });
                }
            }
        }
    }

    Ok(ValidatedPreDispatch {
        registered_member,
        expected_output_form,
        slot_zero_declaration,
    })
}
