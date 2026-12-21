//! Pre-reconciliation intake validation and lapsed stage-lease summary verification for [`super::reconcile_lifecycle`].

use boundary_wrappers::idempotency_primitives::{InputFingerprint, MIN_ISSUED_AT_UNIX_MILLIS};
use idempotency_store_port::declaration::SingleUseCustodySlotForm;
use idempotency_store_port::port::LapsedStageLeaseSummary;

use crate::acceptance::{
    LifecycleAcceptanceDeps, LifecycleAcceptanceParams, LifecycleAcceptancePayload,
    LifecycleAcceptedForms, accept_lifecycle,
};
use crate::declaration::{
    LifecycleAuthorizationSlotForm, LifecycleCommandProductReceiptParams, LifecycleCommandView,
    LifecycleOperationNarrowing, LifecycleProductKeyedDigestParams,
};

use super::interface::{
    LifecycleReconcileDeps, LifecycleReconcileError, LifecycleReconcileMember,
    LifecycleReconcileParams, LifecycleReconcilePayload, LifecycleReconcileTarget,
    LifecycleReconcileValidationError,
};

pub(super) struct ValidatedTargetCommand {
    pub(super) view: LifecycleCommandView,
    pub(super) computed_fingerprint: Option<InputFingerprint>,
}

pub(super) struct ValidatedReconcileIntake<'a> {
    pub(super) registered: &'a LifecycleReconcileMember,
    pub(super) accepted_forms: LifecycleAcceptedForms,
    pub(super) target_command: Option<ValidatedTargetCommand>,
}

fn validation_err(err: LifecycleReconcileValidationError) -> LifecycleReconcileError {
    LifecycleReconcileError::Validation(Box::new(err))
}

pub(super) fn validate_reconcile_intake<'a>(
    deps: &'a LifecycleReconcileDeps,
    params: &LifecycleReconcileParams,
    payload: &LifecycleReconcilePayload,
) -> Result<ValidatedReconcileIntake<'a>, LifecycleReconcileError> {
    if payload.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(validation_err(
            LifecycleReconcileValidationError::ZeroObservationTimestamp,
        ));
    }
    if payload.scan_batch_limit == 0 {
        return Err(validation_err(
            LifecycleReconcileValidationError::ScanBatchZero,
        ));
    }
    let Some(registered) = deps
        .lifecycle_members
        .get(&params.lifecycle_member)
        .filter(|member| member.declaration.identifier() == params.lifecycle_member)
    else {
        return Err(validation_err(
            LifecycleReconcileValidationError::UnselectedMember {
                identifier: params.lifecycle_member,
            },
        ));
    };
    match params.stage_plan_params.operation().into_narrowing() {
        LifecycleOperationNarrowing::Inspection(operation) => {
            return Err(validation_err(
                LifecycleReconcileValidationError::ReadOnlyInspection { operation },
            ));
        }
        LifecycleOperationNarrowing::PrimaryMutation(_)
        | LifecycleOperationNarrowing::SagaCompletion(_) => {}
    }
    let received_single_use_form = match params.stage_plan_params.authorization_slot() {
        LifecycleAuthorizationSlotForm::Absent => None,
        LifecycleAuthorizationSlotForm::Required(auth_form) => {
            Some(auth_form.single_use_form_descriptor())
        }
    };
    let accepted_forms = accept_lifecycle(
        &LifecycleAcceptanceDeps,
        LifecycleAcceptanceParams {
            declaration: registered.declaration.clone(),
            plan_params: params.stage_plan_params,
        },
        LifecycleAcceptancePayload {
            input_forms: params.stage_plan_params.expected_input_forms(),
            received_single_use_form,
        },
    )
    .map_err(LifecycleReconcileError::Acceptance)?;

    if !accepted_forms
        .admitted_execution_scopes
        .contains(&payload.stage_key.execution_scope_kind())
    {
        return Err(validation_err(
            LifecycleReconcileValidationError::ExecutionScopeMismatch {
                operation: params.stage_plan_params.operation(),
                actual_scope: payload.stage_key.execution_scope_kind(),
            },
        ));
    }

    let target_command = match &payload.target {
        LifecycleReconcileTarget::ResumeByKeyOnly => None,
        LifecycleReconcileTarget::InspectWithCommand(inspect) => {
            let cmd_view = inspect
                .target_command
                .decode_receipt(LifecycleCommandProductReceiptParams {
                    accepted_form: accepted_forms.accepted_command_form,
                })
                .map_err(|err| {
                    validation_err(LifecycleReconcileValidationError::TargetCommand(err))
                })?;
            let computed_fingerprint = match &inspect.fingerprint_check {
                None => None,
                Some(check) => {
                    let fp = inspect
                        .target_command
                        .input_fingerprint(LifecycleProductKeyedDigestParams {
                            secret: &check.secret,
                            digest_key: check.digest_key.expose_secret_bytes(),
                            context: check.context.as_slice(),
                        })
                        .map_err(|err| {
                            validation_err(LifecycleReconcileValidationError::TargetCommand(err))
                        })?;
                    Some(fp)
                }
            };
            Some(ValidatedTargetCommand {
                view: cmd_view,
                computed_fingerprint,
            })
        }
    };

    Ok(ValidatedReconcileIntake {
        registered,
        accepted_forms,
        target_command,
    })
}

pub(super) fn validate_lapsed_summary(
    accepted_forms: &LifecycleAcceptedForms,
    payload: &LifecycleReconcilePayload,
    lapsed_summary: &LapsedStageLeaseSummary,
    computed_command_fingerprint: Option<InputFingerprint>,
) -> Result<(), LifecycleReconcileError> {
    let actual_slots = lapsed_summary.custodied_slot_summaries.len();
    match accepted_forms.accepted_single_use_form {
        None => {
            if actual_slots != 0 {
                return Err(validation_err(
                    LifecycleReconcileValidationError::CustodySlotMismatch {
                        expected_slots: 0,
                        actual_slots,
                    },
                ));
            }
        }
        Some(expected_su_form) => {
            let expected_slot_form = SingleUseCustodySlotForm::RawWrapper(expected_su_form);
            let slot_matches = matches!(
                lapsed_summary.custodied_slot_summaries.as_slice(),
                [only] if only.slot_form == expected_slot_form
            );
            if !slot_matches {
                return Err(validation_err(
                    LifecycleReconcileValidationError::CustodySlotMismatch {
                        expected_slots: 1,
                        actual_slots,
                    },
                ));
            }
        }
    }
    if let Some(expected_fp) = payload.expected_fingerprint
        && lapsed_summary.input_fingerprint != expected_fp
    {
        return Err(validation_err(
            LifecycleReconcileValidationError::RecordedFingerprintMismatch {
                recorded: lapsed_summary.input_fingerprint,
                computed: expected_fp,
            },
        ));
    }
    if accepted_forms.accepted_authorization_slot == LifecycleAuthorizationSlotForm::Absent
        && let Some(computed_fp) = computed_command_fingerprint
        && lapsed_summary.input_fingerprint != computed_fp
    {
        return Err(validation_err(
            LifecycleReconcileValidationError::RecordedFingerprintMismatch {
                recorded: lapsed_summary.input_fingerprint,
                computed: computed_fp,
            },
        ));
    }
    Ok(())
}
