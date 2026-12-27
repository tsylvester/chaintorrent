//! OS daemon service lifecycle management, lapsed-lease reconciliations, consented host firewall mutations, and state-preserving uninstall teardown (`SI-06`, `SI-16`, `SI-17`, `SI-18`, `IC-03`, `IC-07`).

use cas_port::call::call_cas;
use credential_store_port::call::call_credential_store;
use credential_store_port::error::CredentialStoreDisposition;
use credential_store_port::reconcile::{CredentialStoreReconcileError, reconcile_credential_store};
use firewall_port::call::invoke_firewall;
use firewall_port::reconcile::{FirewallReconcileError, reconcile_firewall};
use install_stage_port::acceptance::InstallStageCompositionRefusal;
use install_stage_port::declaration::{
    InstallCheckpointKind, InstallOperationKind, InstallStageInputSlot,
};
use install_stage_port::error::InstallStageDisposition;
use install_stage_port::port::MAX_SERVICE_ACTIONS_PER_RUN;
use lifecycle_port::call::call_lifecycle;
use lifecycle_port::reconcile::reconcile_lifecycle;

use crate::error::{
    InstallCoordinatorError, InstallCoordinatorInnerError, InstallCoordinatorInnerErrorParams,
    InstallCoordinatorRefusal, InstallCoordinatorRefusalErrorParams,
};

use super::interface::{
    HostProvisioningDeps, HostProvisioningFuture, ServiceAndFirewallOutcome,
    ServiceAndFirewallParams, ServiceAndFirewallPayload,
};

fn service_checkpoint_violation(
    operation: InstallOperationKind,
    disposition_override: Option<InstallStageDisposition>,
) -> InstallCoordinatorError {
    InstallCoordinatorError::from_refusal(InstallCoordinatorRefusalErrorParams {
        refusal: InstallCoordinatorRefusal::CheckpointSequenceViolation {
            expected_checkpoint: InstallCheckpointKind::ServiceRegistered,
            observed_checkpoint: None,
        },
        disposition_override,
        operation: Some(operation),
        checkpoint: Some(InstallCheckpointKind::ServiceRegistered),
    })
}

const fn map_credential_store_disposition(
    disposition: CredentialStoreDisposition,
) -> InstallStageDisposition {
    match disposition {
        CredentialStoreDisposition::ValueRefusal => InstallStageDisposition::ValueRefusal,
        CredentialStoreDisposition::PreEffectFailure => InstallStageDisposition::PreEffectFailure,
        CredentialStoreDisposition::SettledPostEffectFailure => {
            InstallStageDisposition::SettledPostEffectFailure
        }
        CredentialStoreDisposition::AmbiguousInFlightFailure => {
            InstallStageDisposition::AmbiguousInFlightFailure
        }
    }
}

fn map_credential_store_reconcile_error(
    operation: InstallOperationKind,
    err: CredentialStoreReconcileError,
) -> InstallCoordinatorError {
    match err {
        CredentialStoreReconcileError::CredentialStore(fenced) => service_checkpoint_violation(
            operation,
            Some(map_credential_store_disposition(
                fenced.error().disposition(),
            )),
        ),
        CredentialStoreReconcileError::ZeroCallStartTimestamp
        | CredentialStoreReconcileError::CallStartPrecedesStageKeyIssue { .. }
        | CredentialStoreReconcileError::NonIrreversibleOperation { .. }
        | CredentialStoreReconcileError::StageKeyScopeMismatch { .. }
        | CredentialStoreReconcileError::UnselectedCredentialStoreMember { .. }
        | CredentialStoreReconcileError::RegisteredMemberIdentifierMismatch { .. }
        | CredentialStoreReconcileError::UnsupportedOutcomeRecordVersion { .. }
        | CredentialStoreReconcileError::Acceptance(_)
        | CredentialStoreReconcileError::IdempotencyStore(_)
        | CredentialStoreReconcileError::UnexpectedIdempotencyStoreOutput { .. }
        | CredentialStoreReconcileError::IncompatibleSettledOutcomeRecord(_)
        | CredentialStoreReconcileError::OutcomeRecordAssembly(_)
        | CredentialStoreReconcileError::SlotInspectionIdentityMismatch(_)
        | CredentialStoreReconcileError::ObservedSlotFencingConflict(_)
        | CredentialStoreReconcileError::SettledObservedConflict(_)
        | CredentialStoreReconcileError::InvalidCustodiedInputs { .. }
        | CredentialStoreReconcileError::CustodiedWrapperConformance(_)
        | CredentialStoreReconcileError::EmittedOutputVerification(_) => {
            service_checkpoint_violation(operation, None)
        }
    }
}

fn map_firewall_reconcile_error(
    operation: InstallOperationKind,
    err: FirewallReconcileError,
) -> InstallCoordinatorError {
    match err {
        FirewallReconcileError::FirewallQuery(fw_err) => {
            InstallCoordinatorError::from_inner_error(InstallCoordinatorInnerErrorParams {
                inner: InstallCoordinatorInnerError::from(fw_err),
                disposition_override: None,
                operation: Some(operation),
                checkpoint: Some(InstallCheckpointKind::ServiceRegistered),
            })
        }
        FirewallReconcileError::DefinitiveRefusalSettled(settled)
        | FirewallReconcileError::PostEffectFailureSettled(settled) => {
            InstallCoordinatorError::from_inner_error(InstallCoordinatorInnerErrorParams {
                inner: InstallCoordinatorInnerError::from(settled.port_error),
                disposition_override: None,
                operation: Some(operation),
                checkpoint: Some(InstallCheckpointKind::ServiceRegistered),
            })
        }
        FirewallReconcileError::UnsettledPortFailure(unsettled) => {
            InstallCoordinatorError::from_inner_error(InstallCoordinatorInnerErrorParams {
                inner: InstallCoordinatorInnerError::from(unsettled.port_error),
                disposition_override: None,
                operation: Some(operation),
                checkpoint: Some(InstallCheckpointKind::ServiceRegistered),
            })
        }
        FirewallReconcileError::Declaration(_)
        | FirewallReconcileError::PortConstruction(_)
        | FirewallReconcileError::FirewallComposition(_)
        | FirewallReconcileError::DeploymentIdentity(_)
        | FirewallReconcileError::IdempotencyPrimitive(_)
        | FirewallReconcileError::IdempotencyStoreDeclaration(_)
        | FirewallReconcileError::IdempotencyStore(_)
        | FirewallReconcileError::SingleUseWrapper(_)
        | FirewallReconcileError::OutcomeCodec(_)
        | FirewallReconcileError::UnregisteredFirewallMember { .. }
        | FirewallReconcileError::ReadOnlyStageCannotReconcile { .. }
        | FirewallReconcileError::ZeroCallStartTimestamp
        | FirewallReconcileError::SagaRunKeyNotStageExecution { .. }
        | FirewallReconcileError::IncompatibleExecutionScope { .. }
        | FirewallReconcileError::RuleSpecPlanMismatch(_)
        | FirewallReconcileError::QueryFormUnsupportedByMember { .. }
        | FirewallReconcileError::UnexpectedStoreOutput { .. }
        | FirewallReconcileError::NonMonotonicReclaimedToken { .. }
        | FirewallReconcileError::RecordedDeduplicationMismatch { .. }
        | FirewallReconcileError::InvalidCustodiedPresenceSlots { .. }
        | FirewallReconcileError::CustodiedSlotIndexMismatch { .. }
        | FirewallReconcileError::CustodiedSlotFormMismatch { .. }
        | FirewallReconcileError::RecordedFingerprintMismatch(_)
        | FirewallReconcileError::SettledFencingTokenMismatch { .. }
        | FirewallReconcileError::ContradictoryObservedRuleState(_) => {
            service_checkpoint_violation(operation, None)
        }
    }
}

/// Executes bounded OS daemon service lifecycle steps, optional lapsed-lease reconciliations, consented firewall rules, and state-preserving uninstall teardown (`SI-06`, `SI-16`, `SI-17`, `SI-18`, `IC-03`, `IC-07`).
pub(crate) fn manage_service_and_firewall<'a>(
    deps: &'a HostProvisioningDeps<'a>,
    params: ServiceAndFirewallParams,
    payload: ServiceAndFirewallPayload,
) -> HostProvisioningFuture<'a, ServiceAndFirewallOutcome> {
    Box::pin(async move {
        if payload.lifecycle_steps.len() > MAX_SERVICE_ACTIONS_PER_RUN {
            return Err(service_checkpoint_violation(
                params.operation,
                Some(InstallStageDisposition::ValueRefusal),
            ));
        }

        let uninstall_request =
            if params.operation == InstallOperationKind::StatePreservingUninstall {
                let Some(req) = payload.uninstall_request else {
                    return Err(InstallCoordinatorError::from_refusal(
                        InstallCoordinatorRefusalErrorParams {
                            refusal: InstallCoordinatorRefusal::Composition(Box::new(
                                InstallStageCompositionRefusal::MissingRequiredInputSlot {
                                    operation: params.operation,
                                    slot: InstallStageInputSlot::UninstallRequest,
                                },
                            )),
                            disposition_override: None,
                            operation: Some(params.operation),
                            checkpoint: Some(InstallCheckpointKind::ServiceRegistered),
                        },
                    ));
                };
                if req
                    .preservation_policy
                    .requires_explicit_removal_confirmation()
                    && !req.explicit_removal_confirmed
                {
                    return Err(InstallCoordinatorError::from_refusal(
                        InstallCoordinatorRefusalErrorParams {
                            refusal: InstallCoordinatorRefusal::UninstallRemovalUnconfirmed {
                                policy: req.preservation_policy,
                            },
                            disposition_override: None,
                            operation: Some(params.operation),
                            checkpoint: Some(InstallCheckpointKind::ServiceRegistered),
                        },
                    ));
                }
                Some(req)
            } else {
                None
            };

        if let Some((rec_params, rec_payload)) = payload.reconcile_lapsed_lifecycle {
            let Some(rec_deps) = deps.lifecycle_reconcile else {
                return Err(service_checkpoint_violation(params.operation, None));
            };
            if let Err(err) = reconcile_lifecycle(rec_deps, rec_params, rec_payload).await {
                if let Some(lc_err) = err.into_lifecycle_error() {
                    return Err(InstallCoordinatorError::from_inner_error(
                        InstallCoordinatorInnerErrorParams {
                            inner: InstallCoordinatorInnerError::from(lc_err),
                            disposition_override: None,
                            operation: Some(params.operation),
                            checkpoint: Some(InstallCheckpointKind::ServiceRegistered),
                        },
                    ));
                }
                return Err(service_checkpoint_violation(params.operation, None));
            }
        }

        if let Some((rec_params, rec_payload)) = payload.reconcile_lapsed_credential_store {
            let Some(rec_deps) = deps.credential_store_reconcile else {
                return Err(service_checkpoint_violation(params.operation, None));
            };
            if let Err(err) = reconcile_credential_store(rec_deps, rec_params, rec_payload).await {
                return Err(map_credential_store_reconcile_error(params.operation, err));
            }
        }

        if let Some((rec_params, rec_payload)) = payload.reconcile_lapsed_firewall {
            let Some(rec_deps) = deps.firewall_reconcile else {
                return Err(service_checkpoint_violation(params.operation, None));
            };
            if let Err(err) = reconcile_firewall(rec_deps, rec_params, rec_payload).await {
                return Err(map_firewall_reconcile_error(params.operation, err));
            }
        }

        let execute_lifecycle_steps = match uninstall_request {
            Some(req) => req.remove_owned_services,
            None => true,
        };
        let mut service_actions_applied = Vec::new();
        if execute_lifecycle_steps {
            for step in payload.lifecycle_steps {
                call_lifecycle(deps.lifecycle, step.params, step.payload)
                    .await
                    .map_err(|err| {
                        InstallCoordinatorError::from_inner_error(
                            InstallCoordinatorInnerErrorParams {
                                inner: InstallCoordinatorInnerError::from(err),
                                disposition_override: None,
                                operation: Some(params.operation),
                                checkpoint: Some(InstallCheckpointKind::ServiceRegistered),
                            },
                        )
                    })?;
                service_actions_applied.push(step.action);
            }
        }

        if let Some(req) = uninstall_request {
            let policy = req.preservation_policy;
            if !policy.preserves_identity_and_recovery()
                && let Some((cs_params, cs_payload)) = payload.uninstall_credential_store_dispatch
            {
                call_credential_store(deps.credential_store, cs_params, cs_payload)
                    .await
                    .map_err(|err| {
                        InstallCoordinatorError::from_inner_error(
                            InstallCoordinatorInnerErrorParams {
                                inner: InstallCoordinatorInnerError::from(err),
                                disposition_override: None,
                                operation: Some(params.operation),
                                checkpoint: Some(InstallCheckpointKind::ServiceRegistered),
                            },
                        )
                    })?;
            }
            if !policy.preserves_plaintext_cas()
                && let Some((cas_params, cas_payload)) = payload.uninstall_cas_dispatch
            {
                call_cas(deps.cas, cas_params, cas_payload)
                    .await
                    .map_err(|err| {
                        InstallCoordinatorError::from_inner_error(
                            InstallCoordinatorInnerErrorParams {
                                inner: InstallCoordinatorInnerError::from(err),
                                disposition_override: None,
                                operation: Some(params.operation),
                                checkpoint: Some(InstallCheckpointKind::ServiceRegistered),
                            },
                        )
                    })?;
            }
            return Ok(ServiceAndFirewallOutcome {
                service_actions_applied,
                firewall_rule_applied: false,
                identity_and_recovery_preserved: policy.preserves_identity_and_recovery(),
                plaintext_cas_preserved: policy.preserves_plaintext_cas(),
            });
        }

        let firewall_rule_applied = if params.firewall_consent_accepted {
            if let Some((fw_params, fw_payload)) = payload.firewall_dispatch {
                invoke_firewall(deps.firewall, fw_params, fw_payload)
                    .await
                    .map_err(|err| {
                        InstallCoordinatorError::from_inner_error(
                            InstallCoordinatorInnerErrorParams {
                                inner: InstallCoordinatorInnerError::from(err),
                                disposition_override: None,
                                operation: Some(params.operation),
                                checkpoint: Some(InstallCheckpointKind::ServiceRegistered),
                            },
                        )
                    })?;
                true
            } else {
                false
            }
        } else {
            false
        };

        Ok(ServiceAndFirewallOutcome {
            service_actions_applied,
            firewall_rule_applied,
            identity_and_recovery_preserved: true,
            plaintext_cas_preserved: true,
        })
    })
}
