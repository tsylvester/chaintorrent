//! Exhaustive deterministic host-observation classification, `13`-byte observation-fact encoding, and provisional-adjusted outcome re-encoding for [`super::reconcile_lifecycle`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenComparison, ObservedSettlementFactKind,
};

use crate::declaration::{
    LifecycleCommandView, LifecycleEncodingVersion, LifecycleFinalityMode,
    LifecycleLockCommandView, LifecycleLockOutcomeView, LifecycleLockStatus,
    LifecycleOperationKind, LifecycleOutcomeFormDescriptor, LifecycleOutcomeProduct,
    LifecycleOutcomeProductConstructorParams, LifecycleOutcomeView, LifecycleServiceCommandView,
    LifecycleServiceOutcomeView, LifecycleServiceRegistrationState, LifecycleServiceRuntimeState,
    LifecycleTargetKind,
};

use super::interface::{
    LifecycleReconcileError, LifecycleReconcileValidationError, LifecycleUnresolvableReason,
    OBSERVED_LIFECYCLE_FACT_BYTE_LENGTH,
};

pub(super) enum HostObservationDecision {
    Applied,
    PendingExecution,
    ConflictObserved(ObservedSettlementFactKind),
    UnresolvableState(LifecycleUnresolvableReason),
}

pub(super) fn classify_host_observation(
    operation: LifecycleOperationKind,
    finality_mode: Option<LifecycleFinalityMode>,
    lapsed_fencing_token: FencingToken,
    target_command: &LifecycleCommandView,
    inspected: &LifecycleOutcomeView,
) -> HostObservationDecision {
    match (target_command, inspected) {
        (LifecycleCommandView::SingleInstanceLock(cmd), LifecycleOutcomeView::LockOutcome(obs)) => {
            classify_lock_observation(operation, lapsed_fencing_token, cmd, obs)
        }
        (LifecycleCommandView::DaemonService(cmd), LifecycleOutcomeView::ServiceOutcome(obs)) => {
            classify_service_observation(operation, finality_mode, lapsed_fencing_token, cmd, obs)
        }
        (LifecycleCommandView::SingleInstanceLock(_), LifecycleOutcomeView::ServiceOutcome(_))
        | (LifecycleCommandView::DaemonService(_), LifecycleOutcomeView::LockOutcome(_)) => {
            HostObservationDecision::ConflictObserved(
                ObservedSettlementFactKind::CounterpartyStateOccupied,
            )
        }
    }
}

fn classify_lock_observation(
    operation: LifecycleOperationKind,
    lapsed_fencing_token: FencingToken,
    cmd: &LifecycleLockCommandView,
    obs: &LifecycleLockOutcomeView,
) -> HostObservationDecision {
    let token_cmp = obs.fencing_token.compare_to_grant(lapsed_fencing_token);
    if token_cmp == FencingTokenComparison::AheadOfGrant {
        return HostObservationDecision::ConflictObserved(
            ObservedSettlementFactKind::CounterpartyStateOccupied,
        );
    }
    if obs.owner_principal != cmd.owner_principal {
        return HostObservationDecision::ConflictObserved(
            ObservedSettlementFactKind::CounterpartyStateOccupied,
        );
    }
    match operation {
        LifecycleOperationKind::AcquireLock => match obs.lock_status {
            LifecycleLockStatus::HeldByOtherInstance => HostObservationDecision::ConflictObserved(
                ObservedSettlementFactKind::CounterpartyStateOccupied,
            ),
            LifecycleLockStatus::HeldByCaller => match token_cmp {
                FencingTokenComparison::Current => HostObservationDecision::Applied,
                FencingTokenComparison::Superseded => HostObservationDecision::PendingExecution,
                FencingTokenComparison::AheadOfGrant => HostObservationDecision::ConflictObserved(
                    ObservedSettlementFactKind::CounterpartyStateOccupied,
                ),
            },
            LifecycleLockStatus::Unlocked => HostObservationDecision::PendingExecution,
        },
        LifecycleOperationKind::ReleaseLock => match obs.lock_status {
            LifecycleLockStatus::HeldByOtherInstance => HostObservationDecision::ConflictObserved(
                ObservedSettlementFactKind::CounterpartyStateOccupied,
            ),
            LifecycleLockStatus::Unlocked => HostObservationDecision::Applied,
            LifecycleLockStatus::HeldByCaller => HostObservationDecision::PendingExecution,
        },
        LifecycleOperationKind::InspectLock
        | LifecycleOperationKind::InstallService
        | LifecycleOperationKind::StartService
        | LifecycleOperationKind::StopService
        | LifecycleOperationKind::RestartService
        | LifecycleOperationKind::EnableService
        | LifecycleOperationKind::InspectService
        | LifecycleOperationKind::RemoveService
        | LifecycleOperationKind::FinalizeService
        | LifecycleOperationKind::CompensateService => HostObservationDecision::PendingExecution,
    }
}

fn classify_service_observation(
    operation: LifecycleOperationKind,
    finality_mode: Option<LifecycleFinalityMode>,
    lapsed_fencing_token: FencingToken,
    cmd: &LifecycleServiceCommandView,
    obs: &LifecycleServiceOutcomeView,
) -> HostObservationDecision {
    match obs.runtime_state {
        LifecycleServiceRuntimeState::Starting | LifecycleServiceRuntimeState::Stopping => {
            return HostObservationDecision::UnresolvableState(
                LifecycleUnresolvableReason::TransitionalRuntime {
                    runtime_state: obs.runtime_state,
                },
            );
        }
        LifecycleServiceRuntimeState::Failed => match operation {
            LifecycleOperationKind::InstallService
            | LifecycleOperationKind::StartService
            | LifecycleOperationKind::StopService
            | LifecycleOperationKind::EnableService
            | LifecycleOperationKind::FinalizeService => {
                return HostObservationDecision::UnresolvableState(
                    LifecycleUnresolvableReason::FailedRuntimeState,
                );
            }
            LifecycleOperationKind::RestartService
            | LifecycleOperationKind::RemoveService
            | LifecycleOperationKind::CompensateService
            | LifecycleOperationKind::AcquireLock
            | LifecycleOperationKind::ReleaseLock
            | LifecycleOperationKind::InspectLock
            | LifecycleOperationKind::InspectService => {}
        },
        LifecycleServiceRuntimeState::Stopped | LifecycleServiceRuntimeState::Running => {}
    }

    let token_cmp = obs.fencing_token.compare_to_grant(lapsed_fencing_token);
    if token_cmp == FencingTokenComparison::AheadOfGrant {
        return HostObservationDecision::ConflictObserved(
            ObservedSettlementFactKind::CounterpartyStateOccupied,
        );
    }
    if obs.owner_principal != cmd.owner_principal {
        return HostObservationDecision::ConflictObserved(
            ObservedSettlementFactKind::CounterpartyStateOccupied,
        );
    }
    if obs.registration_state != LifecycleServiceRegistrationState::NotInstalled {
        let suite_matches = obs.compatibility_suite_id == cmd.compatibility_suite_id;
        let binary_matches = obs.active_binary_commitment.as_ref() == Some(&cmd.binary_commitment);
        if !suite_matches || !binary_matches {
            return HostObservationDecision::ConflictObserved(
                ObservedSettlementFactKind::CounterpartyStateOccupied,
            );
        }
    }

    let expected_resumable_reg = if cmd.enable_on_boot {
        LifecycleServiceRegistrationState::InstalledEnabled
    } else {
        LifecycleServiceRegistrationState::InstalledDisabled
    };

    match operation {
        LifecycleOperationKind::InstallService => match finality_mode {
            Some(LifecycleFinalityMode::Compensable) => match obs.registration_state {
                LifecycleServiceRegistrationState::ProvisionalPendingFinalize => {
                    HostObservationDecision::Applied
                }
                LifecycleServiceRegistrationState::NotInstalled => {
                    HostObservationDecision::PendingExecution
                }
                LifecycleServiceRegistrationState::InstalledDisabled
                | LifecycleServiceRegistrationState::InstalledEnabled => {
                    HostObservationDecision::ConflictObserved(
                        ObservedSettlementFactKind::CounterpartyStateOccupied,
                    )
                }
            },
            Some(LifecycleFinalityMode::Resumable) | None => {
                if obs.registration_state == expected_resumable_reg {
                    HostObservationDecision::Applied
                } else {
                    HostObservationDecision::PendingExecution
                }
            }
        },
        LifecycleOperationKind::FinalizeService => match obs.registration_state {
            LifecycleServiceRegistrationState::NotInstalled => {
                HostObservationDecision::ConflictObserved(
                    ObservedSettlementFactKind::RevertedOnServiceState,
                )
            }
            LifecycleServiceRegistrationState::ProvisionalPendingFinalize => {
                HostObservationDecision::PendingExecution
            }
            LifecycleServiceRegistrationState::InstalledDisabled
            | LifecycleServiceRegistrationState::InstalledEnabled => {
                if obs.registration_state == expected_resumable_reg {
                    HostObservationDecision::Applied
                } else {
                    HostObservationDecision::PendingExecution
                }
            }
        },
        LifecycleOperationKind::StartService => match obs.registration_state {
            LifecycleServiceRegistrationState::NotInstalled => {
                HostObservationDecision::ConflictObserved(
                    ObservedSettlementFactKind::NoEffectObserved,
                )
            }
            LifecycleServiceRegistrationState::InstalledDisabled
            | LifecycleServiceRegistrationState::InstalledEnabled
            | LifecycleServiceRegistrationState::ProvisionalPendingFinalize => {
                match obs.runtime_state {
                    LifecycleServiceRuntimeState::Running => HostObservationDecision::Applied,
                    LifecycleServiceRuntimeState::Stopped
                    | LifecycleServiceRuntimeState::Starting
                    | LifecycleServiceRuntimeState::Stopping
                    | LifecycleServiceRuntimeState::Failed => {
                        HostObservationDecision::PendingExecution
                    }
                }
            }
        },
        LifecycleOperationKind::StopService => match obs.registration_state {
            LifecycleServiceRegistrationState::NotInstalled => {
                HostObservationDecision::ConflictObserved(
                    ObservedSettlementFactKind::NoEffectObserved,
                )
            }
            LifecycleServiceRegistrationState::InstalledDisabled
            | LifecycleServiceRegistrationState::InstalledEnabled
            | LifecycleServiceRegistrationState::ProvisionalPendingFinalize => {
                match obs.runtime_state {
                    LifecycleServiceRuntimeState::Stopped => HostObservationDecision::Applied,
                    LifecycleServiceRuntimeState::Running
                    | LifecycleServiceRuntimeState::Starting
                    | LifecycleServiceRuntimeState::Stopping
                    | LifecycleServiceRuntimeState::Failed => {
                        HostObservationDecision::PendingExecution
                    }
                }
            }
        },
        LifecycleOperationKind::RestartService => match obs.registration_state {
            LifecycleServiceRegistrationState::NotInstalled => {
                HostObservationDecision::ConflictObserved(
                    ObservedSettlementFactKind::NoEffectObserved,
                )
            }
            LifecycleServiceRegistrationState::InstalledDisabled
            | LifecycleServiceRegistrationState::InstalledEnabled
            | LifecycleServiceRegistrationState::ProvisionalPendingFinalize => {
                match obs.runtime_state {
                    LifecycleServiceRuntimeState::Running
                        if token_cmp == FencingTokenComparison::Current =>
                    {
                        HostObservationDecision::Applied
                    }
                    LifecycleServiceRuntimeState::Running
                    | LifecycleServiceRuntimeState::Stopped
                    | LifecycleServiceRuntimeState::Starting
                    | LifecycleServiceRuntimeState::Stopping
                    | LifecycleServiceRuntimeState::Failed => {
                        HostObservationDecision::PendingExecution
                    }
                }
            }
        },
        LifecycleOperationKind::EnableService => match obs.registration_state {
            LifecycleServiceRegistrationState::NotInstalled => {
                HostObservationDecision::ConflictObserved(
                    ObservedSettlementFactKind::NoEffectObserved,
                )
            }
            LifecycleServiceRegistrationState::InstalledEnabled => HostObservationDecision::Applied,
            LifecycleServiceRegistrationState::InstalledDisabled
            | LifecycleServiceRegistrationState::ProvisionalPendingFinalize => {
                HostObservationDecision::PendingExecution
            }
        },
        LifecycleOperationKind::RemoveService | LifecycleOperationKind::CompensateService => {
            match (obs.registration_state, obs.runtime_state) {
                (
                    LifecycleServiceRegistrationState::NotInstalled,
                    LifecycleServiceRuntimeState::Stopped,
                ) => HostObservationDecision::Applied,
                (
                    LifecycleServiceRegistrationState::NotInstalled,
                    LifecycleServiceRuntimeState::Running
                    | LifecycleServiceRuntimeState::Starting
                    | LifecycleServiceRuntimeState::Stopping
                    | LifecycleServiceRuntimeState::Failed,
                )
                | (
                    LifecycleServiceRegistrationState::InstalledDisabled
                    | LifecycleServiceRegistrationState::InstalledEnabled
                    | LifecycleServiceRegistrationState::ProvisionalPendingFinalize,
                    LifecycleServiceRuntimeState::Stopped
                    | LifecycleServiceRuntimeState::Starting
                    | LifecycleServiceRuntimeState::Running
                    | LifecycleServiceRuntimeState::Stopping
                    | LifecycleServiceRuntimeState::Failed,
                ) => HostObservationDecision::PendingExecution,
            }
        }
        LifecycleOperationKind::AcquireLock
        | LifecycleOperationKind::ReleaseLock
        | LifecycleOperationKind::InspectLock
        | LifecycleOperationKind::InspectService => HostObservationDecision::PendingExecution,
    }
}

pub(super) fn encode_observed_lifecycle_fact(
    operation: LifecycleOperationKind,
    inspected: &LifecycleOutcomeView,
) -> Vec<u8> {
    let (target_kind, status_or_reg_wire, runtime_or_zero_wire, fencing_seq) = match inspected {
        LifecycleOutcomeView::LockOutcome(view) => (
            LifecycleTargetKind::SingleInstanceLock,
            view.lock_status.wire_code(),
            0_u8,
            view.fencing_token.sequence(),
        ),
        LifecycleOutcomeView::ServiceOutcome(view) => (
            LifecycleTargetKind::DaemonService,
            view.registration_state.wire_code(),
            view.runtime_state.wire_code(),
            view.fencing_token.sequence(),
        ),
    };
    let mut bytes = Vec::with_capacity(OBSERVED_LIFECYCLE_FACT_BYTE_LENGTH);
    bytes.push(LifecycleEncodingVersion::V1.wire_code());
    bytes.push(operation.wire_code());
    bytes.push(target_kind.wire_code());
    bytes.push(status_or_reg_wire);
    bytes.push(runtime_or_zero_wire);
    bytes.extend_from_slice(&fencing_seq.to_be_bytes());
    bytes
}

pub(super) fn reencode_applied_outcome(
    computed_outcome_form: LifecycleOutcomeFormDescriptor,
    inspected: LifecycleOutcomeView,
) -> Result<LifecycleOutcomeProduct, LifecycleReconcileError> {
    let provisional = computed_outcome_form.is_provisional();
    let adjusted_view = match inspected {
        LifecycleOutcomeView::LockOutcome(mut view) => {
            view.provisional = provisional;
            LifecycleOutcomeView::LockOutcome(view)
        }
        LifecycleOutcomeView::ServiceOutcome(mut view) => {
            view.provisional = provisional;
            LifecycleOutcomeView::ServiceOutcome(view)
        }
    };
    LifecycleOutcomeProduct::try_new(LifecycleOutcomeProductConstructorParams {
        form_descriptor: computed_outcome_form,
        view: adjusted_view,
    })
    .map_err(|err| {
        LifecycleReconcileError::Validation(Box::new(
            LifecycleReconcileValidationError::SettledOutcomeDecode(err),
        ))
    })
}
