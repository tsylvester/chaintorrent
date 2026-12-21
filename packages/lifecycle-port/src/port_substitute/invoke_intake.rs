//! Pre-custody outer-edge refusal, acceptance/scope validation, and `Fresh`/`ResumeByKey` lease acquisition helpers for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint,
};
use idempotency_store_port::declaration::{ServiceDeduplicationIdentity, SingleUseCustodyValue};
use idempotency_store_port::port::{StageLeaseAcquisitionDecision, StageResumeDecision};

use crate::acceptance::{
    LifecycleAcceptanceDeps, LifecycleAcceptanceParams, LifecycleAcceptancePayload,
    LifecycleAcceptedForms, LifecycleCompositionRefusal, accept_lifecycle,
};
use crate::declaration::{
    LifecycleAuthorizationReceiptParams, LifecycleAuthorizationSlotForm,
    LifecycleCommandProductReceiptParams, LifecycleCommandView, LifecycleExpectedCommandRelation,
    LifecycleFamilyInput, LifecycleFamilyOutput, LifecycleInvocationEnvelope,
    LifecycleOperationKind, SingleUseLifecycleAuthorizationProduct,
};
use crate::error::{
    LifecycleError, LifecycleErrorSpec, LifecyclePreCustodyDisposition, LifecycleReceiptSlot,
    LifecycleVerifiedPreCustodyRefusalDetail,
};
use crate::port::{LifecyclePayload, LifecyclePortParams};

use super::identifiers_and_errors::lock_state;
use super::interface_errors::LifecycleSubstituteMemberError;
use super::interface_identifiers_and_errors::LifecycleSubstituteState;
use super::interface_substitute::{LifecyclePortSubstitute, StagedCommandKey};
use super::invoke::{box_err, commit_fresh_authorization};
use super::invoke_store::{
    build_custody_slots_for_acquire, build_dedup_identity, build_input_fingerprint_record,
    decode_replayed_outcome, map_store_error, reconstruct_authorization_from_wrapper,
};
use super::invoke_store_dispatch::{
    AcquireStoreInputs, call_store_acquire_lease, call_store_resume_by_key,
};
use super::invoke_telemetry::emit_deadline_setting_event;

pub(super) struct ActiveLeaseContext {
    pub(super) active_fencing_token: FencingToken,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) deduplication_identity: Option<ServiceDeduplicationIdentity>,
    pub(super) cmd_view: LifecycleCommandView,
    pub(super) fresh_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
    pub(super) is_fresh: bool,
}

pub(super) enum LeaseAcquisitionOutcome {
    Replayed(LifecycleFamilyOutput),
    Granted(Box<ActiveLeaseContext>),
}

fn extract_envelope_auth(
    envelope: LifecycleInvocationEnvelope,
) -> Option<SingleUseLifecycleAuthorizationProduct> {
    match envelope {
        LifecycleInvocationEnvelope::Fresh(input) => input.authorization,
        LifecycleInvocationEnvelope::ResumeByKey => None,
    }
}

const fn map_composition_refusal_slot(
    refusal: LifecycleCompositionRefusal,
) -> LifecycleReceiptSlot {
    match refusal.refused_input_slot() {
        Some(slot) => LifecycleReceiptSlot::from_input_slot(slot),
        None => match refusal {
            LifecycleCompositionRefusal::IncompatibleAuthorizationKindForOperation { .. }
            | LifecycleCompositionRefusal::MissingRequiredSlotRelation { .. } => {
                LifecycleReceiptSlot::Authorization
            }
            LifecycleCompositionRefusal::HostPlatformMismatch { .. }
            | LifecycleCompositionRefusal::UnacceptedPrivilegeScope { .. }
            | LifecycleCompositionRefusal::UnacceptedLockScope { .. }
            | LifecycleCompositionRefusal::UnacceptedPrincipalIdForm { .. }
            | LifecycleCompositionRefusal::UnacceptedBinaryRootCodec { .. }
            | LifecycleCompositionRefusal::UnacceptedOperation { .. }
            | LifecycleCompositionRefusal::UnacceptedFinalityMode { .. }
            | LifecycleCompositionRefusal::PostEffectRefusalRequiresCompensableFinality {
                ..
            }
            | LifecycleCompositionRefusal::UnadmittedCrashRepetition { .. }
            | LifecycleCompositionRefusal::UnacceptedCommandForm { .. }
            | LifecycleCompositionRefusal::CommandSlotFormMismatch { .. }
            | LifecycleCompositionRefusal::UnacceptedAuthorizationSlotForm { .. }
            | LifecycleCompositionRefusal::AuthorizationSlotFormMismatch { .. }
            | LifecycleCompositionRefusal::UnexpectedSingleUseWrapperForm { .. }
            | LifecycleCompositionRefusal::MemoryOnlySingleUseCustodyRefused { .. }
            | LifecycleCompositionRefusal::SingleUseAuthorizationWrapperFormMismatch { .. } => {
                LifecycleReceiptSlot::Command
            }
        },
    }
}

pub(super) fn check_outer_pre_custody_refusals(
    sub: &LifecyclePortSubstitute,
    initial_active_state: LifecycleSubstituteState,
    params: &LifecyclePortParams,
    payload: LifecyclePayload,
) -> Result<LifecyclePayload, Box<LifecycleError>> {
    let operation = params.plan_params.operation();
    match initial_active_state {
        LifecycleSubstituteState::PreCustodySupervisorUnavailable => {
            Err(box_err(LifecycleErrorSpec::PreCustodyMemberSource {
                disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                member_source: Box::new(LifecycleSubstituteMemberError::SupervisorUnavailable {
                    operation,
                }),
                unconsumed_authorization: extract_envelope_auth(payload.envelope),
            }))
        }
        LifecycleSubstituteState::PreCustodyDeadlineExceeded => {
            emit_deadline_setting_event(operation, sub.configured_deadline_millis);
            Err(box_err(LifecycleErrorSpec::PreCustodyMemberSource {
                disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                member_source: Box::new(
                    LifecycleSubstituteMemberError::OperationDeadlineExceeded {
                        operation,
                        effective_deadline_millis: sub.configured_deadline_millis,
                    },
                ),
                unconsumed_authorization: extract_envelope_auth(payload.envelope),
            }))
        }
        LifecycleSubstituteState::PreCustodyPrivilegeRefused => {
            Err(box_err(LifecycleErrorSpec::PreCustodyMemberSource {
                disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                member_source: Box::new(
                    LifecycleSubstituteMemberError::PrivilegeElevationRefused {
                        operation,
                        privilege_scope: params.plan_params.privilege_scope(),
                    },
                ),
                unconsumed_authorization: extract_envelope_auth(payload.envelope),
            }))
        }
        LifecycleSubstituteState::Healthy
        | LifecycleSubstituteState::StrictInstalledUnitPrerequisite
        | LifecycleSubstituteState::PostCustodyCrashBeforeEffect
        | LifecycleSubstituteState::PostEffectCrashBeforeSettle
        | LifecycleSubstituteState::SettledPostEffectVerificationFailed => Ok(payload),
    }
}

pub(super) fn validate_acceptance_and_scope(
    sub: &LifecyclePortSubstitute,
    params: &LifecyclePortParams,
    payload: LifecyclePayload,
) -> Result<(LifecycleAcceptedForms, LifecyclePayload), Box<LifecycleError>> {
    let operation = params.plan_params.operation();
    let (input_forms, received_single_use_form) = match &payload.envelope {
        LifecycleInvocationEnvelope::Fresh(input) => (
            input.input_forms(),
            input
                .authorization
                .as_ref()
                .map(SingleUseLifecycleAuthorizationProduct::single_use_form_descriptor),
        ),
        LifecycleInvocationEnvelope::ResumeByKey => (
            params.plan_params.expected_input_forms(),
            match params.plan_params.authorization_slot() {
                LifecycleAuthorizationSlotForm::Absent => None,
                LifecycleAuthorizationSlotForm::Required(auth_form) => {
                    Some(auth_form.single_use_form_descriptor())
                }
            },
        ),
    };
    let accepted_forms = match accept_lifecycle(
        &LifecycleAcceptanceDeps,
        LifecycleAcceptanceParams {
            declaration: sub.declaration.clone(),
            plan_params: params.plan_params,
        },
        LifecycleAcceptancePayload {
            input_forms,
            received_single_use_form,
        },
    ) {
        Ok(accepted) => accepted,
        Err(composition_refusal) => {
            return Err(box_err(LifecycleErrorSpec::PreCustodyRefusal {
                disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                    expected_slot: map_composition_refusal_slot(composition_refusal),
                },
                unconsumed_authorization: extract_envelope_auth(payload.envelope),
            }));
        }
    };
    let actual_scope = payload.idempotency_key.execution_scope_kind();
    if !accepted_forms
        .admitted_execution_scopes
        .contains(&actual_scope)
    {
        return Err(box_err(LifecycleErrorSpec::PreCustodyMemberSource {
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            member_source: Box::new(LifecycleSubstituteMemberError::ExecutionScopeRejected {
                operation,
                actual_scope,
            }),
            unconsumed_authorization: extract_envelope_auth(payload.envelope),
        }));
    }
    Ok((accepted_forms, payload))
}

pub(super) async fn acquire_or_resume_lease(
    sub: &LifecyclePortSubstitute,
    operation: LifecycleOperationKind,
    idempotency_key: ExecutionStageIdempotencyKey,
    initial_now: u64,
    accepted_forms: &LifecycleAcceptedForms,
    staged_key: &StagedCommandKey,
    envelope: LifecycleInvocationEnvelope,
) -> Result<LeaseAcquisitionOutcome, Box<LifecycleError>> {
    match envelope {
        LifecycleInvocationEnvelope::Fresh(input) => {
            acquire_fresh_lease(
                sub,
                idempotency_key,
                initial_now,
                accepted_forms,
                staged_key,
                input,
            )
            .await
        }
        LifecycleInvocationEnvelope::ResumeByKey => {
            resume_lease_by_key(
                sub,
                operation,
                idempotency_key,
                initial_now,
                accepted_forms,
                staged_key,
            )
            .await
        }
    }
}

async fn acquire_fresh_lease(
    sub: &LifecyclePortSubstitute,
    idempotency_key: ExecutionStageIdempotencyKey,
    initial_now: u64,
    accepted_forms: &LifecycleAcceptedForms,
    staged_key: &StagedCommandKey,
    input: LifecycleFamilyInput,
) -> Result<LeaseAcquisitionOutcome, Box<LifecycleError>> {
    let cmd_view = match input
        .command
        .decode_receipt(LifecycleCommandProductReceiptParams {
            accepted_form: accepted_forms.accepted_command_form,
        }) {
        Ok(view) => view,
        Err(source) => {
            return Err(box_err(LifecycleErrorSpec::PreCustodyMemberSource {
                disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                member_source: Box::new(LifecycleSubstituteMemberError::ProductReceipt {
                    slot: LifecycleReceiptSlot::Command,
                    source,
                }),
                unconsumed_authorization: input.authorization,
            }));
        }
    };
    if let (LifecycleAuthorizationSlotForm::Required(auth_form), Some(auth)) = (
        accepted_forms.accepted_authorization_slot,
        input.authorization.as_ref(),
    ) && let Err(source) = auth.decode_receipt(LifecycleAuthorizationReceiptParams {
        accepted_form: auth_form,
        expected_command: Some(LifecycleExpectedCommandRelation {
            command: &input.command,
            accepted_command_form: accepted_forms.accepted_command_form,
        }),
    }) {
        return Err(box_err(LifecycleErrorSpec::PreCustodyMemberSource {
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            member_source: Box::new(LifecycleSubstituteMemberError::ProductReceipt {
                slot: LifecycleReceiptSlot::Authorization,
                source,
            }),
            unconsumed_authorization: input.authorization,
        }));
    }

    let LifecycleFamilyInput {
        command,
        authorization,
    } = input;
    let (input_fingerprint_record, fingerprint_slots) = match build_input_fingerprint_record(
        &sub.fingerprint_check,
        &command,
        authorization.as_ref(),
    ) {
        Ok(pair) => pair,
        Err(source) => {
            return Err(box_err(LifecycleErrorSpec::PreCustodyMemberSource {
                disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                member_source: Box::new(LifecycleSubstituteMemberError::ProductReceipt {
                    slot: LifecycleReceiptSlot::Command,
                    source,
                }),
                unconsumed_authorization: authorization,
            }));
        }
    };
    let deduplication_identity = match build_dedup_identity(&cmd_view) {
        Ok(dedup) => dedup,
        Err(source) => {
            return Err(box_err(LifecycleErrorSpec::PreCustodyMemberSource {
                disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                member_source: Box::new(LifecycleSubstituteMemberError::ProductReceipt {
                    slot: LifecycleReceiptSlot::Command,
                    source,
                }),
                unconsumed_authorization: authorization,
            }));
        }
    };
    let (custody_slots, custody_slot_forms) =
        match build_custody_slots_for_acquire(authorization.as_ref()) {
            Ok(pair) => pair,
            Err(source) => {
                return Err(box_err(LifecycleErrorSpec::PreCustodyMemberSource {
                    disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                    member_source: Box::new(LifecycleSubstituteMemberError::ProductReceipt {
                        slot: LifecycleReceiptSlot::Authorization,
                        source,
                    }),
                    unconsumed_authorization: authorization,
                }));
            }
        };
    let composite_fingerprint = input_fingerprint_record.composite_fingerprint();
    let decision = match call_store_acquire_lease(
        sub,
        AcquireStoreInputs {
            stage_key: idempotency_key.into_stage_idempotency_key(),
            call_started_at_unix_millis: initial_now,
            input_fingerprint: input_fingerprint_record,
            fingerprint_slots,
            custody_slots,
            custody_slot_forms,
            deduplication_identity: deduplication_identity.clone(),
        },
    )
    .await
    {
        Ok(decision) => decision,
        Err(store_err) => {
            return Err(Box::new(map_store_error(store_err, authorization)));
        }
    };
    match decision {
        StageLeaseAcquisitionDecision::SettledReplay(settled_replay) => {
            let outcome =
                decode_replayed_outcome(&settled_replay, accepted_forms.computed_outcome_form)?;
            commit_fresh_authorization(authorization)?;
            Ok(LeaseAcquisitionOutcome::Replayed(LifecycleFamilyOutput {
                outcome,
            }))
        }
        StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
            {
                let mut guard = lock_state(&sub.shared_state);
                guard.staged_commands.insert(staged_key.clone(), command);
            }
            Ok(LeaseAcquisitionOutcome::Granted(Box::new(
                ActiveLeaseContext {
                    active_fencing_token: grant.active_fencing_token,
                    input_fingerprint: composite_fingerprint,
                    deduplication_identity: Some(deduplication_identity),
                    cmd_view,
                    fresh_authorization: authorization,
                    is_fresh: true,
                },
            )))
        }
    }
}

async fn resume_lease_by_key(
    sub: &LifecyclePortSubstitute,
    operation: LifecycleOperationKind,
    idempotency_key: ExecutionStageIdempotencyKey,
    initial_now: u64,
    accepted_forms: &LifecycleAcceptedForms,
    staged_key: &StagedCommandKey,
) -> Result<LeaseAcquisitionOutcome, Box<LifecycleError>> {
    let decision =
        match call_store_resume_by_key(sub, idempotency_key, initial_now, accepted_forms).await {
            Ok(decision) => decision,
            Err(store_err) => return Err(Box::new(map_store_error(store_err, None))),
        };
    match decision {
        StageResumeDecision::SettledReplay(settled_replay) => {
            let outcome =
                decode_replayed_outcome(&settled_replay, accepted_forms.computed_outcome_form)?;
            Ok(LeaseAcquisitionOutcome::Replayed(LifecycleFamilyOutput {
                outcome,
            }))
        }
        StageResumeDecision::ReclaimedInFlight(resumed) => {
            let staged_command = {
                let guard = lock_state(&sub.shared_state);
                guard.staged_commands.get(staged_key).cloned()
            };
            let Some(command) = staged_command else {
                return Err(box_err(LifecycleErrorSpec::PreCustodyMemberSource {
                    disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                    member_source: Box::new(
                        LifecycleSubstituteMemberError::MissingStagedCommandForResume { operation },
                    ),
                    unconsumed_authorization: None,
                }));
            };
            let cmd_view = command
                .decode_receipt(LifecycleCommandProductReceiptParams {
                    accepted_form: accepted_forms.accepted_command_form,
                })
                .map_err(|source| {
                    box_err(LifecycleErrorSpec::PreCustodyMemberSource {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        member_source: Box::new(LifecycleSubstituteMemberError::ProductReceipt {
                            slot: LifecycleReceiptSlot::Command,
                            source,
                        }),
                        unconsumed_authorization: None,
                    })
                })?;
            if let LifecycleAuthorizationSlotForm::Required(auth_form) =
                accepted_forms.accepted_authorization_slot
            {
                let slot = resumed.in_flight_custody_slots.first().ok_or_else(|| {
                    box_err(LifecycleErrorSpec::PreCustodyMemberSource {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        member_source: Box::new(LifecycleSubstituteMemberError::ProductReceipt {
                            slot: LifecycleReceiptSlot::Authorization,
                            source:
                                crate::declaration::LifecycleDeclarationError::EmptyProductEncoding,
                        }),
                        unconsumed_authorization: None,
                    })
                })?;
                let SingleUseCustodyValue::RawWrapper(wrapper) = slot.borrow_value() else {
                    return Err(box_err(LifecycleErrorSpec::PreCustodyMemberSource {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        member_source: Box::new(LifecycleSubstituteMemberError::ProductReceipt {
                            slot: LifecycleReceiptSlot::Authorization,
                            source:
                                crate::declaration::LifecycleDeclarationError::EmptyProductEncoding,
                        }),
                        unconsumed_authorization: None,
                    }));
                };
                let reconstructed = reconstruct_authorization_from_wrapper(auth_form, wrapper)
                    .map_err(|source| {
                        box_err(LifecycleErrorSpec::PreCustodyMemberSource {
                            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                            member_source: Box::new(
                                LifecycleSubstituteMemberError::ProductReceipt {
                                    slot: LifecycleReceiptSlot::Authorization,
                                    source,
                                },
                            ),
                            unconsumed_authorization: None,
                        })
                    })?;
                if let Err(source) =
                    reconstructed.decode_receipt(LifecycleAuthorizationReceiptParams {
                        accepted_form: auth_form,
                        expected_command: Some(LifecycleExpectedCommandRelation {
                            command: &command,
                            accepted_command_form: accepted_forms.accepted_command_form,
                        }),
                    })
                {
                    return Err(box_err(LifecycleErrorSpec::PreCustodyMemberSource {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        member_source: Box::new(LifecycleSubstituteMemberError::ProductReceipt {
                            slot: LifecycleReceiptSlot::Authorization,
                            source,
                        }),
                        unconsumed_authorization: None,
                    }));
                }
            }
            Ok(LeaseAcquisitionOutcome::Granted(Box::new(
                ActiveLeaseContext {
                    active_fencing_token: resumed.active_fencing_token,
                    input_fingerprint: resumed.recorded_fingerprint.composite_fingerprint(),
                    deduplication_identity: resumed.recorded_deduplication,
                    cmd_view,
                    fresh_authorization: None,
                    is_fresh: false,
                },
            )))
        }
    }
}
