//! Pre-flight validation, slot-observation classification, and custody/output verification helpers for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, MIN_ISSUED_AT_UNIX_MILLIS, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration,
    SingleOutputOutcomeFormParams, SingleUseCustodySlot, SingleUseCustodyValue,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};

use crate::acceptance::{
    CredentialStoreAcceptanceDeps, CredentialStoreAcceptanceParams,
    CredentialStoreAcceptancePayload, accept_credential_store,
};
use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreInputSlotForms, CredentialStoreOperationKind,
    CredentialStoreOperationPlan, CredentialStoreOutputSlotForms, CredentialStoreStagePlanParams,
    SingleSlotOperationPlan, SlotTransitionOperationPlan, WrappingKeySlotId,
    WrappingKeySlotLifecycleState, WrappingKeyWidthClass,
};
use crate::port::{
    CredentialStoreObservedSlot, CredentialStoreOutput, CredentialStoreSlotInspection,
    CredentialStoreSlotObservation, SingleSlotIrreversibleOperationKind,
    SingleSlotIrreversibleReceiptParams, SlotTransitionOperationKind, SlotTransitionReceiptParams,
    VerifyOutputSlotFormsParams,
};

use super::interface::{
    CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX, CredentialStoreCustodiedSlotViolation,
    CredentialStoreEmittedOutputViolation, CredentialStoreObservedConflictReason,
    CredentialStoreReconcileDeps, CredentialStoreReconcileError, CredentialStoreReconcileOutcome,
    CredentialStoreReconcileParams, CredentialStoreReconcilePayload,
    CredentialStoreReconcileResolution, CustodiedWrapperConformanceContext,
    EmittedOutputVerificationContext, ExpectedPublicOutputSlotAndForm, InternalCustodiedKeyReturn,
    InternalPreflightReturn, InternalUnitValidationReturn, ObservedSlotFencingConflictContext,
    PreflightContext, SingleSlotReconcileOutcomeParams, SlotInspectionMismatchContext,
    SlotTransitionReconcileOutcomeParams,
};

pub(super) enum ObservationDisposition {
    AlreadyApplied(CredentialStoreObservedSlot),
    PreEffect,
    Conflict(CredentialStoreObservedConflictReason),
}

const fn expected_related_slot_id(
    stage_plan_params: &CredentialStoreStagePlanParams,
) -> Option<WrappingKeySlotId> {
    match stage_plan_params.operation_plan() {
        CredentialStoreOperationPlan::SingleSlot(_) => None,
        CredentialStoreOperationPlan::SlotTransition(transition) => match transition {
            SlotTransitionOperationPlan::RotateWrappingKey { slot_pair, .. } => {
                Some(slot_pair.origin_slot_id())
            }
            SlotTransitionOperationPlan::RetireWrappingKey { slot_pair, .. } => {
                Some(slot_pair.target_slot_id())
            }
        },
    }
}

pub(super) fn build_outcome_from_plan(
    params: &CredentialStoreReconcileParams,
    resolution: CredentialStoreReconcileResolution,
    settled_fencing_token: FencingToken,
    retention_expires_at_unix_millis: u64,
    observed_slot: Option<CredentialStoreObservedSlot>,
) -> CredentialStoreReconcileOutcome {
    let member_identifier = params.credential_store_identifier;
    let holder_principal = params.stage_plan_params.holder_principal().clone();
    match params.stage_plan_params.operation_plan() {
        CredentialStoreOperationPlan::SingleSlot(single) => {
            let (operation, target_slot_id, wrapping_key_width) = match single {
                SingleSlotOperationPlan::StoreWrappingKey {
                    target_slot_id,
                    expected_width,
                    ..
                } => (
                    SingleSlotIrreversibleOperationKind::StoreWrappingKey,
                    target_slot_id,
                    expected_width,
                ),
                SingleSlotOperationPlan::FinalizeWrappingKey {
                    target_slot_id,
                    expected_width,
                } => (
                    SingleSlotIrreversibleOperationKind::FinalizeWrappingKey,
                    target_slot_id,
                    expected_width,
                ),
                SingleSlotOperationPlan::CompensateWrappingKey {
                    target_slot_id,
                    expected_width,
                } => (
                    SingleSlotIrreversibleOperationKind::CompensateWrappingKey,
                    target_slot_id,
                    expected_width,
                ),
                SingleSlotOperationPlan::LoadWrappingKey {
                    target_slot_id,
                    expected_width,
                } => (
                    SingleSlotIrreversibleOperationKind::StoreWrappingKey,
                    target_slot_id,
                    expected_width,
                ),
            };
            CredentialStoreReconcileOutcome::new_single_slot(SingleSlotReconcileOutcomeParams {
                resolution,
                receipt_params: SingleSlotIrreversibleReceiptParams {
                    member_identifier,
                    holder_principal,
                    operation,
                    target_slot_id,
                    wrapping_key_width,
                    settled_fencing_token,
                },
                retention_expires_at_unix_millis,
                observed_slot,
            })
        }
        CredentialStoreOperationPlan::SlotTransition(transition) => {
            let (operation, slot_pair, wrapping_key_width) = match transition {
                SlotTransitionOperationPlan::RotateWrappingKey {
                    slot_pair,
                    expected_width,
                    ..
                } => (
                    SlotTransitionOperationKind::RotateWrappingKey,
                    slot_pair,
                    expected_width,
                ),
                SlotTransitionOperationPlan::RetireWrappingKey {
                    slot_pair,
                    expected_width,
                } => (
                    SlotTransitionOperationKind::RetireWrappingKey,
                    slot_pair,
                    expected_width,
                ),
            };
            CredentialStoreReconcileOutcome::new_slot_transition(
                SlotTransitionReconcileOutcomeParams {
                    resolution,
                    receipt_params: SlotTransitionReceiptParams {
                        member_identifier,
                        holder_principal,
                        operation,
                        slot_pair,
                        wrapping_key_width,
                        settled_fencing_token,
                    },
                    retention_expires_at_unix_millis,
                    observed_slot,
                },
            )
        }
    }
}

pub(super) fn verify_supported_outcome_record_version(
    identifier: CredentialStoreIdentifier,
    supported_versions: &BTreeSet<SettlementOutcomeRecordVersion>,
    record_version: SettlementOutcomeRecordVersion,
) -> InternalUnitValidationReturn {
    if supported_versions.contains(&record_version) {
        Ok(())
    } else {
        Err(
            CredentialStoreReconcileError::UnsupportedOutcomeRecordVersion {
                identifier,
                record_version,
            },
        )
    }
}

pub(super) fn validate_preflight<'a>(
    deps: &'a CredentialStoreReconcileDeps,
    params: &CredentialStoreReconcileParams,
    payload: &CredentialStoreReconcilePayload,
) -> InternalPreflightReturn<'a> {
    if payload.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(CredentialStoreReconcileError::ZeroCallStartTimestamp);
    }
    let stage_key_issued_at_unix_millis = payload.stage_key.issued_at_unix_millis();
    if payload.call_started_at_unix_millis < stage_key_issued_at_unix_millis {
        return Err(
            CredentialStoreReconcileError::CallStartPrecedesStageKeyIssue {
                stage_key_issued_at_unix_millis,
                call_started_at_unix_millis: payload.call_started_at_unix_millis,
            },
        );
    }
    let operation_kind = params.stage_plan_params.operation_kind();
    if !operation_kind.performs_irreversible_effect() {
        return Err(CredentialStoreReconcileError::NonIrreversibleOperation { operation_kind });
    }
    let expected_scope = params.stage_plan_params.execution_scope();
    let actual_scope = payload.stage_key.execution_scope_kind();
    if actual_scope != expected_scope {
        return Err(CredentialStoreReconcileError::StageKeyScopeMismatch {
            expected_scope,
            actual_scope,
        });
    }
    let Some(member) = deps
        .credential_store_members
        .get(&params.credential_store_identifier)
    else {
        return Err(
            CredentialStoreReconcileError::UnselectedCredentialStoreMember {
                identifier: params.credential_store_identifier,
            },
        );
    };
    if member.declaration.identifier() != params.credential_store_identifier {
        return Err(
            CredentialStoreReconcileError::RegisteredMemberIdentifierMismatch {
                requested_identifier: params.credential_store_identifier,
                declared_identifier: member.declaration.identifier(),
            },
        );
    }
    verify_supported_outcome_record_version(
        params.credential_store_identifier,
        member.declaration.supported_outcome_record_versions(),
        params.outcome_record_version,
    )?;

    let input_forms = CredentialStoreInputSlotForms {
        holder_principal_form: params
            .stage_plan_params
            .holder_principal()
            .form_descriptor(),
        single_use_wrapping_key_form: if operation_kind.consumes_single_use_wrapping_key() {
            Some(
                params
                    .stage_plan_params
                    .expected_width()
                    .single_use_form_descriptor(),
            )
        } else {
            None
        },
    };
    let expected_output_forms = accept_credential_store(
        &CredentialStoreAcceptanceDeps {},
        CredentialStoreAcceptanceParams {
            declaration: member.declaration.clone(),
            plan_params: params.stage_plan_params.clone(),
        },
        CredentialStoreAcceptancePayload { input_forms },
    )
    .map_err(|refusal| CredentialStoreReconcileError::Acceptance(Box::new(refusal)))?;

    Ok(PreflightContext {
        member,
        expected_output_forms,
    })
}

pub(super) fn expected_public_output_slot_and_form(
    record_version: SettlementOutcomeRecordVersion,
) -> ExpectedPublicOutputSlotAndForm {
    let slot_declaration =
        OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
            slot_index: CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX,
            slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                MultiUseOutputCustodyMode::PublicCanonical,
            ),
        });
    let outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: record_version,
            output_slot: slot_declaration,
        });
    ExpectedPublicOutputSlotAndForm {
        slot_declaration,
        outcome_form,
    }
}

pub(super) fn verify_inspection_identity_and_fence(
    params: &CredentialStoreReconcileParams,
    active_fencing_token: FencingToken,
    inspection: &CredentialStoreSlotInspection,
) -> InternalUnitValidationReturn {
    let expected_identifier = params.credential_store_identifier;
    let expected_holder_principal = params.stage_plan_params.holder_principal();
    let expected_target_slot_id = params.stage_plan_params.primary_target_slot_id();
    if inspection.member_identifier() != expected_identifier
        || inspection.holder_principal() != expected_holder_principal
        || inspection.target_slot_id() != expected_target_slot_id
        || inspection.fencing_token() != active_fencing_token
    {
        return Err(
            CredentialStoreReconcileError::SlotInspectionIdentityMismatch(Box::new(
                SlotInspectionMismatchContext {
                    expected_identifier,
                    actual_identifier: inspection.member_identifier(),
                    expected_holder_principal: expected_holder_principal.clone(),
                    actual_holder_principal: inspection.holder_principal().clone(),
                    expected_target_slot_id,
                    actual_target_slot_id: inspection.target_slot_id(),
                    expected_fencing_token: active_fencing_token,
                    actual_fencing_token: inspection.fencing_token(),
                },
            )),
        );
    }

    if let CredentialStoreSlotObservation::Occupied(slot) = inspection.observation()
        && let Some(observed_fencing_token) = slot.recorded_fencing_token
        && observed_fencing_token > active_fencing_token
    {
        return Err(CredentialStoreReconcileError::ObservedSlotFencingConflict(
            Box::new(ObservedSlotFencingConflictContext {
                operation_kind: params.stage_plan_params.operation_kind(),
                target_slot_id: expected_target_slot_id,
                active_fencing_token,
                observed_fencing_token,
                observed_lifecycle_state: slot.lifecycle_state,
            }),
        ));
    }
    Ok(())
}

pub(super) fn classify_slot_observation(
    operation_kind: CredentialStoreOperationKind,
    expected_width: WrappingKeyWidthClass,
    observation: CredentialStoreSlotObservation,
) -> ObservationDisposition {
    match observation {
        CredentialStoreSlotObservation::Absent => match operation_kind {
            CredentialStoreOperationKind::StoreWrappingKey
            | CredentialStoreOperationKind::RotateWrappingKey
            | CredentialStoreOperationKind::CompensateWrappingKey => {
                ObservationDisposition::PreEffect
            }
            CredentialStoreOperationKind::FinalizeWrappingKey
            | CredentialStoreOperationKind::RetireWrappingKey
            | CredentialStoreOperationKind::LoadWrappingKey => ObservationDisposition::Conflict(
                CredentialStoreObservedConflictReason::MissingSourceSlot { operation_kind },
            ),
        },
        CredentialStoreSlotObservation::Occupied(slot) => {
            if slot.wrapping_key_width != expected_width {
                return ObservationDisposition::Conflict(
                    CredentialStoreObservedConflictReason::WrappingKeyWidthDisagreement {
                        expected_width,
                        observed_width: slot.wrapping_key_width,
                    },
                );
            }
            if slot.lifecycle_state == operation_kind.resulting_slot_state() {
                return ObservationDisposition::AlreadyApplied(slot);
            }
            let is_valid_pre_effect = match (operation_kind, slot.lifecycle_state) {
                (
                    CredentialStoreOperationKind::FinalizeWrappingKey
                    | CredentialStoreOperationKind::CompensateWrappingKey,
                    WrappingKeySlotLifecycleState::Provisional,
                )
                | (
                    CredentialStoreOperationKind::RetireWrappingKey,
                    WrappingKeySlotLifecycleState::Active,
                ) => true,
                (
                    CredentialStoreOperationKind::StoreWrappingKey
                    | CredentialStoreOperationKind::RotateWrappingKey
                    | CredentialStoreOperationKind::LoadWrappingKey,
                    WrappingKeySlotLifecycleState::Provisional
                    | WrappingKeySlotLifecycleState::Active
                    | WrappingKeySlotLifecycleState::CompensatedRemoved
                    | WrappingKeySlotLifecycleState::Retired,
                )
                | (
                    CredentialStoreOperationKind::FinalizeWrappingKey
                    | CredentialStoreOperationKind::CompensateWrappingKey,
                    WrappingKeySlotLifecycleState::Active
                    | WrappingKeySlotLifecycleState::CompensatedRemoved
                    | WrappingKeySlotLifecycleState::Retired,
                )
                | (
                    CredentialStoreOperationKind::RetireWrappingKey,
                    WrappingKeySlotLifecycleState::Provisional
                    | WrappingKeySlotLifecycleState::CompensatedRemoved
                    | WrappingKeySlotLifecycleState::Retired,
                ) => false,
            };
            if is_valid_pre_effect {
                ObservationDisposition::PreEffect
            } else {
                ObservationDisposition::Conflict(
                    CredentialStoreObservedConflictReason::IncompatibleLifecycleState {
                        operation_kind,
                        observed_state: slot.lifecycle_state,
                    },
                )
            }
        }
    }
}

pub(super) fn extract_validated_custodied_key(
    operation_kind: CredentialStoreOperationKind,
    expected_width: WrappingKeyWidthClass,
    mut slots: Vec<SingleUseCustodySlot>,
) -> InternalCustodiedKeyReturn {
    let expected_slots = usize::from(operation_kind.consumes_single_use_wrapping_key());
    let actual_slots = slots.len();
    if actual_slots != expected_slots {
        drop(slots);
        return Err(CredentialStoreReconcileError::InvalidCustodiedInputs {
            operation_kind,
            expected_slots,
            actual_slots,
        });
    }
    let Some(slot) = slots.pop() else {
        return Ok(None);
    };
    let actual_slot_index = slot.slot_index();
    if actual_slot_index != CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX {
        drop(slot);
        return Err(CredentialStoreReconcileError::CustodiedWrapperConformance(
            Box::new(CustodiedWrapperConformanceContext {
                operation_kind,
                expected_width,
                violation: CredentialStoreCustodiedSlotViolation::UnexpectedSlotIndex {
                    expected_slot_index: CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX,
                    actual_slot_index,
                },
            }),
        ));
    }
    let actual_slot_form = slot.slot_form();
    let wrapper = match slot.into_value() {
        SingleUseCustodyValue::RawWrapper(wrapper) => wrapper,
        other @ (SingleUseCustodyValue::DeploymentAllocation(_)
        | SingleUseCustodyValue::IssuanceSecret(_)
        | SingleUseCustodyValue::SignedIntent(_)
        | SingleUseCustodyValue::ClaimVoucher(_)) => {
            drop(other);
            return Err(CredentialStoreReconcileError::CustodiedWrapperConformance(
                Box::new(CustodiedWrapperConformanceContext {
                    operation_kind,
                    expected_width,
                    violation: CredentialStoreCustodiedSlotViolation::NonRawWrapperCustodyForm {
                        actual_slot_form,
                    },
                }),
            ));
        }
    };
    if let Err(wrapper_error) = wrapper.inspect_for_receipt(ReceiptInspectionParams {
        accepted_form: expected_width.single_use_form_descriptor(),
    }) {
        drop(wrapper);
        return Err(CredentialStoreReconcileError::CustodiedWrapperConformance(
            Box::new(CustodiedWrapperConformanceContext {
                operation_kind,
                expected_width,
                violation: CredentialStoreCustodiedSlotViolation::ReceiptInspection(wrapper_error),
            }),
        ));
    }
    if let Err(wrapper_error) = wrapper.expose_for_custody() {
        drop(wrapper);
        return Err(CredentialStoreReconcileError::CustodiedWrapperConformance(
            Box::new(CustodiedWrapperConformanceContext {
                operation_kind,
                expected_width,
                violation: CredentialStoreCustodiedSlotViolation::CustodyExposure(wrapper_error),
            }),
        ));
    }
    Ok(Some(wrapper))
}

pub(super) fn verify_emitted_output(
    params: &CredentialStoreReconcileParams,
    expected_output_forms: CredentialStoreOutputSlotForms,
    active_fencing_token: FencingToken,
    output: &CredentialStoreOutput,
) -> InternalUnitValidationReturn {
    let operation_kind = params.stage_plan_params.operation_kind();
    let wrap_violation = |violation: CredentialStoreEmittedOutputViolation| {
        CredentialStoreReconcileError::EmittedOutputVerification(Box::new(
            EmittedOutputVerificationContext {
                operation_kind,
                active_fencing_token,
                violation,
            },
        ))
    };

    output
        .verify_output_slot_forms(VerifyOutputSlotFormsParams {
            expected_forms: expected_output_forms,
        })
        .map_err(|err| {
            wrap_violation(CredentialStoreEmittedOutputViolation::SlotFormConformance(
                err,
            ))
        })?;

    let receipt = output.slot_receipt();
    if receipt.member_identifier() != params.credential_store_identifier {
        return Err(wrap_violation(
            CredentialStoreEmittedOutputViolation::MemberIdentifierDisagreement {
                expected_identifier: params.credential_store_identifier,
                actual_identifier: receipt.member_identifier(),
            },
        ));
    }
    if receipt.holder_principal() != params.stage_plan_params.holder_principal() {
        return Err(wrap_violation(
            CredentialStoreEmittedOutputViolation::HolderPrincipalDisagreement {
                expected_principal: params.stage_plan_params.holder_principal().clone(),
                actual_principal: receipt.holder_principal().clone(),
            },
        ));
    }
    if receipt.operation_kind() != operation_kind {
        return Err(wrap_violation(
            CredentialStoreEmittedOutputViolation::OperationKindDisagreement {
                expected_operation: operation_kind,
                actual_operation: receipt.operation_kind(),
            },
        ));
    }
    let expected_primary_slot = params.stage_plan_params.primary_target_slot_id();
    let expected_related_slot = expected_related_slot_id(&params.stage_plan_params);
    if receipt.primary_target_slot_id() != expected_primary_slot
        || receipt.related_slot_id() != expected_related_slot
    {
        return Err(wrap_violation(
            CredentialStoreEmittedOutputViolation::TargetSlotSubjectDisagreement {
                expected_primary_slot,
                actual_primary_slot: receipt.primary_target_slot_id(),
                expected_related_slot,
                actual_related_slot: receipt.related_slot_id(),
            },
        ));
    }
    if receipt.settled_fencing_token() != Some(active_fencing_token) {
        return Err(wrap_violation(
            CredentialStoreEmittedOutputViolation::SettledFencingTokenDisagreement {
                expected_fencing_token: active_fencing_token,
                actual_fencing_token: receipt.settled_fencing_token(),
            },
        ));
    }
    Ok(())
}
