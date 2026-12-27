//! Pre-custody acceptance/scope validation and `Fresh`/`ResumeByKey` durable lease acquisition helpers for [`super::execution`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint,
};
use idempotency_store_port::declaration::{ServiceDeduplicationIdentity, SingleUseCustodyValue};
use idempotency_store_port::port::{StageLeaseAcquisitionDecision, StageResumeDecision};
use lifecycle_port::acceptance::{
    LifecycleAcceptanceDeps, LifecycleAcceptanceParams, LifecycleAcceptancePayload,
    LifecycleAcceptedForms, LifecycleCompositionRefusal, accept_lifecycle,
};
use lifecycle_port::declaration::{
    LifecycleAuthorizationReceiptParams, LifecycleAuthorizationSlotForm,
    LifecycleAuthorizationView, LifecycleCommandProductReceiptParams, LifecycleCommandView,
    LifecycleExpectedCommandRelation, LifecycleFamilyInput, LifecycleFamilyOutput,
    LifecycleInvocationEnvelope, LifecycleOperationKind, SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePreCustodyDisposition, LifecycleReceiptSlot, LifecycleVerifiedPreCustodyRefusalDetail,
};
use lifecycle_port::port::{LifecyclePayload, LifecyclePortParams};

use crate::error::WindowsServiceSupervisorFailureKind;

use super::execution_helpers::{
    commit_fresh_authorization, extract_envelope_auth, supervisor_pre_custody_err,
};
use super::interface::{StagedCommandEntry, StagedCommandKey, WindowsServiceLifecycleAdapter};
use super::store_bridge::{
    build_custody_slots_for_acquire, build_dedup_identity, build_input_fingerprint_record,
    decode_replayed_outcome, map_store_error, reconstruct_authorization_from_wrapper,
};
use super::store_dispatch::{
    AcquireStoreInputs, call_store_acquire_lease, call_store_resume_by_key,
};

pub(super) struct ActiveLeaseContext {
    pub(super) active_fencing_token: FencingToken,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) deduplication_identity: Option<ServiceDeduplicationIdentity>,
    pub(super) cmd_view: LifecycleCommandView,
    pub(super) fresh_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
    pub(super) staged_authorization_view: Option<LifecycleAuthorizationView>,
    pub(super) is_fresh: bool,
}

pub(super) enum LeaseAcquisitionOutcome {
    Replayed(LifecycleFamilyOutput),
    Granted(Box<ActiveLeaseContext>),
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

pub(super) fn validate_acceptance_and_scope(
    adapter: &WindowsServiceLifecycleAdapter,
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
            declaration: adapter.declaration.clone(),
            plan_params: params.plan_params,
        },
        LifecycleAcceptancePayload {
            input_forms,
            received_single_use_form,
        },
    ) {
        Ok(accepted) => accepted,
        Err(refusal) => {
            return Err(Box::new(LifecycleError::new(
                LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyRefusal {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                            expected_slot: map_composition_refusal_slot(refusal),
                        },
                        unconsumed_authorization: extract_envelope_auth(payload.envelope),
                    },
                },
            )));
        }
    };
    let actual_scope = payload.idempotency_key.execution_scope_kind();
    if !accepted_forms
        .admitted_execution_scopes
        .contains(&actual_scope)
    {
        return Err(supervisor_pre_custody_err(
            operation,
            LifecyclePreCustodyDisposition::ValueRefusal,
            WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
            None,
            extract_envelope_auth(payload.envelope),
        ));
    }
    Ok((accepted_forms, payload))
}

pub(super) async fn acquire_or_resume_lease(
    adapter: &WindowsServiceLifecycleAdapter,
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
                adapter,
                operation,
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
                adapter,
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
    adapter: &WindowsServiceLifecycleAdapter,
    operation: LifecycleOperationKind,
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
        Err(_) => {
            return Err(supervisor_pre_custody_err(
                operation,
                LifecyclePreCustodyDisposition::ValueRefusal,
                WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
                None,
                input.authorization,
            ));
        }
    };
    let decoded_auth_view =
        if let (LifecycleAuthorizationSlotForm::Required(auth_form), Some(auth)) = (
            accepted_forms.accepted_authorization_slot,
            input.authorization.as_ref(),
        ) {
            match auth.decode_receipt(LifecycleAuthorizationReceiptParams {
                accepted_form: auth_form,
                expected_command: Some(LifecycleExpectedCommandRelation {
                    command: &input.command,
                    accepted_command_form: accepted_forms.accepted_command_form,
                }),
            }) {
                Ok(view) => Some(view),
                Err(_) => {
                    return Err(supervisor_pre_custody_err(
                        operation,
                        LifecyclePreCustodyDisposition::ValueRefusal,
                        WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
                        None,
                        input.authorization,
                    ));
                }
            }
        } else {
            None
        };

    let LifecycleFamilyInput {
        command,
        authorization,
    } = input;
    let (input_fingerprint_record, fingerprint_slots) =
        match build_input_fingerprint_record(adapter, &command, authorization.as_ref()) {
            Ok(pair) => pair,
            Err(_) => {
                return Err(supervisor_pre_custody_err(
                    operation,
                    LifecyclePreCustodyDisposition::ValueRefusal,
                    WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
                    None,
                    authorization,
                ));
            }
        };
    let deduplication_identity = match build_dedup_identity(adapter, &cmd_view) {
        Ok(dedup) => dedup,
        Err(_) => {
            return Err(supervisor_pre_custody_err(
                operation,
                LifecyclePreCustodyDisposition::ValueRefusal,
                WindowsServiceSupervisorFailureKind::BinaryPathPolicyViolation,
                None,
                authorization,
            ));
        }
    };
    let (custody_slots, custody_slot_forms) =
        match build_custody_slots_for_acquire(authorization.as_ref()) {
            Ok(pair) => pair,
            Err(_) => {
                return Err(supervisor_pre_custody_err(
                    operation,
                    LifecyclePreCustodyDisposition::ValueRefusal,
                    WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
                    None,
                    authorization,
                ));
            }
        };
    let composite_fingerprint = input_fingerprint_record.composite_fingerprint();
    let decision = match call_store_acquire_lease(
        adapter,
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
            return Err(Box::new(map_store_error(
                operation,
                store_err,
                authorization,
            )));
        }
    };
    match decision {
        StageLeaseAcquisitionDecision::SettledReplay(settled_replay) => {
            let outcome =
                decode_replayed_outcome(&settled_replay, accepted_forms.computed_outcome_form)?;
            commit_fresh_authorization(operation, authorization)?;
            Ok(LeaseAcquisitionOutcome::Replayed(LifecycleFamilyOutput {
                outcome,
            }))
        }
        StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
            {
                let mut guard = adapter
                    .staged_commands
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.insert(
                    staged_key.clone(),
                    StagedCommandEntry {
                        command,
                        authorization_view: decoded_auth_view.clone(),
                    },
                );
            }
            Ok(LeaseAcquisitionOutcome::Granted(Box::new(
                ActiveLeaseContext {
                    active_fencing_token: grant.active_fencing_token,
                    input_fingerprint: composite_fingerprint,
                    deduplication_identity: Some(deduplication_identity),
                    cmd_view,
                    fresh_authorization: authorization,
                    staged_authorization_view: decoded_auth_view,
                    is_fresh: true,
                },
            )))
        }
    }
}

async fn resume_lease_by_key(
    adapter: &WindowsServiceLifecycleAdapter,
    operation: LifecycleOperationKind,
    idempotency_key: ExecutionStageIdempotencyKey,
    initial_now: u64,
    accepted_forms: &LifecycleAcceptedForms,
    staged_key: &StagedCommandKey,
) -> Result<LeaseAcquisitionOutcome, Box<LifecycleError>> {
    let decision =
        match call_store_resume_by_key(adapter, idempotency_key, initial_now, accepted_forms).await
        {
            Ok(decision) => decision,
            Err(store_err) => return Err(Box::new(map_store_error(operation, store_err, None))),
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
                let guard = adapter
                    .staged_commands
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.get(staged_key).cloned()
            };
            let Some(staged_entry) = staged_command else {
                return Err(supervisor_pre_custody_err(
                    operation,
                    LifecyclePreCustodyDisposition::ValueRefusal,
                    WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
                    None,
                    None,
                ));
            };
            let command = staged_entry.command;
            let staged_auth_view = staged_entry.authorization_view;
            let cmd_view = command
                .decode_receipt(LifecycleCommandProductReceiptParams {
                    accepted_form: accepted_forms.accepted_command_form,
                })
                .map_err(|_| {
                    supervisor_pre_custody_err(
                        operation,
                        LifecyclePreCustodyDisposition::ValueRefusal,
                        WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
                        None,
                        None,
                    )
                })?;
            if let LifecycleAuthorizationSlotForm::Required(auth_form) =
                accepted_forms.accepted_authorization_slot
            {
                let Some(slot) = resumed.in_flight_custody_slots.first() else {
                    return Err(supervisor_pre_custody_err(
                        operation,
                        LifecyclePreCustodyDisposition::ValueRefusal,
                        WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
                        None,
                        None,
                    ));
                };
                let SingleUseCustodyValue::RawWrapper(wrapper) = slot.borrow_value() else {
                    return Err(supervisor_pre_custody_err(
                        operation,
                        LifecyclePreCustodyDisposition::ValueRefusal,
                        WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
                        None,
                        None,
                    ));
                };
                let reconstructed = reconstruct_authorization_from_wrapper(
                    auth_form,
                    wrapper,
                    staged_auth_view.as_ref(),
                )
                .map_err(|_| {
                    supervisor_pre_custody_err(
                        operation,
                        LifecyclePreCustodyDisposition::ValueRefusal,
                        WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
                        None,
                        None,
                    )
                })?;
                if reconstructed
                    .decode_receipt(LifecycleAuthorizationReceiptParams {
                        accepted_form: auth_form,
                        expected_command: Some(LifecycleExpectedCommandRelation {
                            command: &command,
                            accepted_command_form: accepted_forms.accepted_command_form,
                        }),
                    })
                    .is_err()
                {
                    return Err(supervisor_pre_custody_err(
                        operation,
                        LifecyclePreCustodyDisposition::ValueRefusal,
                        WindowsServiceSupervisorFailureKind::SupervisorProtocolFault,
                        None,
                        None,
                    ));
                }
            }
            Ok(LeaseAcquisitionOutcome::Granted(Box::new(
                ActiveLeaseContext {
                    active_fencing_token: resumed.active_fencing_token,
                    input_fingerprint: resumed.recorded_fingerprint.composite_fingerprint(),
                    deduplication_identity: resumed.recorded_deduplication,
                    cmd_view,
                    fresh_authorization: None,
                    staged_authorization_view: staged_auth_view,
                    is_fresh: false,
                },
            )))
        }
    }
}
