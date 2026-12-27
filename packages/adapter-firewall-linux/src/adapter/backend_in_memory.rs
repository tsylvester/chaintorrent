//! Deterministic in-memory Linux `nftables`/`ufw` backend driver for `#[cfg(any(test, feature = "test-support"))]`.

use std::collections::BTreeMap;
#[cfg(test)]
use std::future::pending;
use std::future::ready;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use firewall_port::declaration::{
    FirewallFinalityMode, FirewallInterfaceTarget, FirewallOperationKind, FirewallPortRange,
    FirewallPortSelectionMode, FirewallRuleAppliedStatus, FirewallRuleLabel, FirewallRuleSpec,
};
use firewall_port::error::{FirewallPostCustodyDisposition, FirewallPreEffectDisposition};
use firewall_port::port::FirewallPortMappingStatus;
use firewall_port::port_substitute::FirewallSubstituteState;

use crate::error::{
    LinuxFirewallBackendKind, LinuxFirewallOsDetail, LinuxFirewallOsDetailParams,
    LinuxFirewallOsFailureCategory, LinuxFirewallPostCustodyOsFailureKind,
    LinuxFirewallPreEffectOsFailureKind,
};

use super::backend::{
    BackendMutateFuture, BackendMutateRequest, BackendMutationOutcome, BackendOsFailure,
    BackendQueryFuture, BackendQueryObservation, BackendQueryRequest, LinuxFirewallBackendDriver,
};
use super::backend_in_memory_rules::{
    compute_mapping_status, resolve_port_and_target, rule_conflicts,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InMemoryDriverMode {
    Substitute(FirewallSubstituteState),
    #[cfg(test)]
    SimulateDeadlineTimeout,
    #[cfg(test)]
    SimulateChainOrTableMissing,
    #[cfg(test)]
    SimulatePostMutationVerificationUncertain,
}

#[derive(Clone)]
pub(super) struct StoredInMemoryRule {
    pub(super) rule_spec: FirewallRuleSpec,
    pub(super) applied_status: FirewallRuleAppliedStatus,
    pub(super) effective_port_range: FirewallPortRange,
    pub(super) effective_interface_target: FirewallInterfaceTarget,
    pub(super) port_mapping_status: FirewallPortMappingStatus,
}

pub(super) struct InMemoryLinuxBackendState {
    pub(super) shared_mode: InMemoryDriverMode,
    pub(super) host_rules: BTreeMap<FirewallRuleLabel, StoredInMemoryRule>,
}

fn lock_backend(
    mutex: &Mutex<InMemoryLinuxBackendState>,
) -> MutexGuard<'_, InMemoryLinuxBackendState> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone)]
pub(super) struct InMemoryLinuxFirewallDriver {
    pub(super) backend_kind: LinuxFirewallBackendKind,
    pub(super) mode_override: Option<InMemoryDriverMode>,
    pub(super) state: Arc<Mutex<InMemoryLinuxBackendState>>,
}

impl InMemoryLinuxFirewallDriver {
    pub(super) fn new(
        backend_kind: LinuxFirewallBackendKind,
        initial_mode: InMemoryDriverMode,
    ) -> Self {
        Self {
            backend_kind,
            mode_override: None,
            state: Arc::new(Mutex::new(InMemoryLinuxBackendState {
                shared_mode: initial_mode,
                host_rules: BTreeMap::new(),
            })),
        }
    }

    #[cfg(test)]
    pub(super) fn with_mode_override(&self, mode_override: Option<InMemoryDriverMode>) -> Self {
        Self {
            backend_kind: self.backend_kind,
            mode_override,
            state: Arc::clone(&self.state),
        }
    }

    fn effective_mode(&self) -> InMemoryDriverMode {
        let guard = lock_backend(&self.state);
        self.mode_override.unwrap_or(guard.shared_mode)
    }
}

impl LinuxFirewallBackendDriver for InMemoryLinuxFirewallDriver {
    fn query_rule<'a>(&'a self, req: BackendQueryRequest) -> BackendQueryFuture<'a> {
        let mode = self.effective_mode();
        #[cfg(test)]
        if mode == InMemoryDriverMode::SimulateDeadlineTimeout {
            return Box::pin(pending());
        }
        #[cfg(test)]
        if mode == InMemoryDriverMode::SimulateChainOrTableMissing {
            return Box::pin(ready(Err(BackendOsFailure::PreEffect {
                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                failure_kind: LinuxFirewallPreEffectOsFailureKind::BackendCommandRejected,
                detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                    backend: self.backend_kind,
                    operation: FirewallOperationKind::QueryRule,
                    category: LinuxFirewallOsFailureCategory::ChainOrTableMissing,
                    os_errno: Some(2),
                    exit_status: Some(1),
                }),
                observed_status: FirewallRuleAppliedStatus::Absent,
            })));
        }
        if mode
            == InMemoryDriverMode::Substitute(FirewallSubstituteState::FirewallDaemonUnavailable)
        {
            return Box::pin(ready(Err(BackendOsFailure::PreEffect {
                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                failure_kind: LinuxFirewallPreEffectOsFailureKind::BackendUnavailable,
                detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                    backend: self.backend_kind,
                    operation: FirewallOperationKind::QueryRule,
                    category: LinuxFirewallOsFailureCategory::BinaryOrNetlinkUnavailable,
                    os_errno: Some(2),
                    exit_status: None,
                }),
                observed_status: FirewallRuleAppliedStatus::Absent,
            })));
        }
        let guard = lock_backend(&self.state);
        let observation = match guard.host_rules.get(req.rule_spec.rule_label()) {
            Some(stored) => {
                let port_conforms = match req.rule_spec.rule_form().base().port_selection_mode {
                    FirewallPortSelectionMode::Random => stored
                        .effective_port_range
                        .is_within(req.rule_spec.port_range()),
                    FirewallPortSelectionMode::ExplicitPort
                    | FirewallPortSelectionMode::ExplicitRange => {
                        stored.effective_port_range == req.rule_spec.port_range()
                    }
                };
                let target_conforms = stored.effective_interface_target.scope()
                    == req.rule_spec.interface_target().scope();
                let (eff_range, eff_target) = if port_conforms && target_conforms {
                    (
                        stored.effective_port_range,
                        stored.effective_interface_target,
                    )
                } else {
                    (req.rule_spec.port_range(), req.rule_spec.interface_target())
                };
                BackendQueryObservation {
                    applied_status: stored.applied_status,
                    effective_port_range: eff_range,
                    effective_interface_target: eff_target,
                    port_mapping_status: compute_mapping_status(
                        req.rule_spec.rule_form().base().port_mapping,
                        stored.applied_status,
                        mode,
                        Some(stored.port_mapping_status),
                    ),
                }
            }
            None => BackendQueryObservation {
                applied_status: FirewallRuleAppliedStatus::Absent,
                effective_port_range: req.rule_spec.port_range(),
                effective_interface_target: req.rule_spec.interface_target(),
                port_mapping_status: compute_mapping_status(
                    req.rule_spec.rule_form().base().port_mapping,
                    FirewallRuleAppliedStatus::Absent,
                    mode,
                    None,
                ),
            },
        };
        Box::pin(ready(Ok(observation)))
    }

    fn mutate_rule<'a>(&'a self, req: BackendMutateRequest) -> BackendMutateFuture<'a> {
        let _ = req.active_fencing_token;
        let mode = self.effective_mode();
        #[cfg(test)]
        if mode == InMemoryDriverMode::SimulateDeadlineTimeout {
            return Box::pin(pending());
        }
        #[cfg(test)]
        if mode == InMemoryDriverMode::SimulatePostMutationVerificationUncertain {
            return Box::pin(ready(Err(BackendOsFailure::PostCustody {
                disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                failure_kind: LinuxFirewallPostCustodyOsFailureKind::RuleStateAmbiguous,
                detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                    backend: self.backend_kind,
                    operation: req.operation,
                    category: LinuxFirewallOsFailureCategory::PostMutationVerificationUncertain,
                    os_errno: None,
                    exit_status: Some(1),
                }),
                reverted_on_host: false,
            })));
        }
        let mut guard = lock_backend(&self.state);
        let observed_status = guard
            .host_rules
            .get(req.rule_spec.rule_label())
            .map_or(FirewallRuleAppliedStatus::Absent, |r| r.applied_status);

        match mode {
            InMemoryDriverMode::Substitute(
                FirewallSubstituteState::CrashAfterLeaseBeforeHostMutation,
            ) => {
                return Box::pin(ready(Err(BackendOsFailure::PostCustody {
                    disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                    failure_kind: LinuxFirewallPostCustodyOsFailureKind::RuleStateAmbiguous,
                    detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                        backend: self.backend_kind,
                        operation: req.operation,
                        category: LinuxFirewallOsFailureCategory::PostMutationVerificationUncertain,
                        os_errno: None,
                        exit_status: None,
                    }),
                    reverted_on_host: false,
                })));
            }
            InMemoryDriverMode::Substitute(FirewallSubstituteState::FirewallDaemonUnavailable) => {
                return Box::pin(ready(Err(BackendOsFailure::PreEffect {
                    disposition: FirewallPreEffectDisposition::PreEffectFailure,
                    failure_kind: LinuxFirewallPreEffectOsFailureKind::BackendUnavailable,
                    detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                        backend: self.backend_kind,
                        operation: req.operation,
                        category: LinuxFirewallOsFailureCategory::BinaryOrNetlinkUnavailable,
                        os_errno: Some(2),
                        exit_status: None,
                    }),
                    observed_status,
                })));
            }
            InMemoryDriverMode::Substitute(FirewallSubstituteState::PrivilegeRefused) => {
                return Box::pin(ready(Err(BackendOsFailure::PreEffect {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    failure_kind: LinuxFirewallPreEffectOsFailureKind::PrivilegeEscalationRefused,
                    detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                        backend: self.backend_kind,
                        operation: req.operation,
                        category: LinuxFirewallOsFailureCategory::PermissionDenied,
                        os_errno: Some(13),
                        exit_status: None,
                    }),
                    observed_status,
                })));
            }
            InMemoryDriverMode::Substitute(FirewallSubstituteState::InteractiveConsentDeclined)
                if matches!(
                    req.operation,
                    FirewallOperationKind::ApplyRule | FirewallOperationKind::FinalizeRule
                ) =>
            {
                return Box::pin(ready(Err(BackendOsFailure::PreEffect {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    failure_kind: LinuxFirewallPreEffectOsFailureKind::ConsentDenied,
                    detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                        backend: self.backend_kind,
                        operation: req.operation,
                        category: LinuxFirewallOsFailureCategory::PolkitConsentRefused,
                        os_errno: Some(13),
                        exit_status: Some(126),
                    }),
                    observed_status,
                })));
            }
            #[cfg(test)]
            InMemoryDriverMode::SimulateChainOrTableMissing => {
                return Box::pin(ready(Err(BackendOsFailure::PreEffect {
                    disposition: FirewallPreEffectDisposition::PreEffectFailure,
                    failure_kind: LinuxFirewallPreEffectOsFailureKind::BackendCommandRejected,
                    detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                        backend: self.backend_kind,
                        operation: req.operation,
                        category: LinuxFirewallOsFailureCategory::ChainOrTableMissing,
                        os_errno: Some(2),
                        exit_status: Some(1),
                    }),
                    observed_status,
                })));
            }
            InMemoryDriverMode::Substitute(
                FirewallSubstituteState::Healthy
                | FirewallSubstituteState::PortMappingGatewayUnavailable
                | FirewallSubstituteState::InteractiveConsentDeclined
                | FirewallSubstituteState::CrashAfterHostMutationBeforeSettlement
                | FirewallSubstituteState::PostEffectRollbackFailed,
            ) => {}
            #[cfg(test)]
            InMemoryDriverMode::SimulateDeadlineTimeout
            | InMemoryDriverMode::SimulatePostMutationVerificationUncertain => {}
        }

        if req.operation == FirewallOperationKind::FinalizeRule
            && matches!(
                observed_status,
                FirewallRuleAppliedStatus::Absent | FirewallRuleAppliedStatus::CompensatedRemoved
            )
        {
            return Box::pin(ready(Err(BackendOsFailure::PreEffect {
                disposition: FirewallPreEffectDisposition::ValueRefusal,
                failure_kind: LinuxFirewallPreEffectOsFailureKind::BackendCommandRejected,
                detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                    backend: self.backend_kind,
                    operation: req.operation,
                    category: LinuxFirewallOsFailureCategory::RuleConflictOrNotFound,
                    os_errno: None,
                    exit_status: Some(1),
                }),
                observed_status,
            })));
        }

        if matches!(
            req.operation,
            FirewallOperationKind::ApplyRule | FirewallOperationKind::FinalizeRule
        ) && let Some(existing) = guard.host_rules.get(req.rule_spec.rule_label())
            && rule_conflicts(existing, &req.rule_spec, req.operation, req.finality_mode)
        {
            return Box::pin(ready(Err(BackendOsFailure::PreEffect {
                disposition: FirewallPreEffectDisposition::ValueRefusal,
                failure_kind: LinuxFirewallPreEffectOsFailureKind::BackendCommandRejected,
                detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                    backend: self.backend_kind,
                    operation: req.operation,
                    category: LinuxFirewallOsFailureCategory::RuleConflictOrNotFound,
                    os_errno: None,
                    exit_status: Some(1),
                }),
                observed_status: existing.applied_status,
            })));
        }

        let (effective_port_range, effective_interface_target) = match resolve_port_and_target(
            &req.rule_spec,
            &guard.host_rules,
            req.operation,
            self.backend_kind,
            observed_status,
        ) {
            Ok(resolved) => resolved,
            Err(err) => return Box::pin(ready(Err(err))),
        };

        let target_status = match (req.operation, req.finality_mode) {
            (FirewallOperationKind::ApplyRule, FirewallFinalityMode::Compensable) => {
                FirewallRuleAppliedStatus::Provisional
            }
            (FirewallOperationKind::ApplyRule, FirewallFinalityMode::Resumable)
            | (
                FirewallOperationKind::FinalizeRule,
                FirewallFinalityMode::Compensable | FirewallFinalityMode::Resumable,
            ) => FirewallRuleAppliedStatus::CommittedActive,
            (
                FirewallOperationKind::CompensateRule | FirewallOperationKind::QueryRule,
                FirewallFinalityMode::Compensable | FirewallFinalityMode::Resumable,
            ) => FirewallRuleAppliedStatus::CompensatedRemoved,
        };
        let port_mapping_status = compute_mapping_status(
            req.rule_spec.rule_form().base().port_mapping,
            target_status,
            mode,
            None,
        );

        if mode
            == InMemoryDriverMode::Substitute(
                FirewallSubstituteState::CrashAfterHostMutationBeforeSettlement,
            )
        {
            let _ = guard.host_rules.insert(
                req.rule_spec.rule_label().clone(),
                StoredInMemoryRule {
                    rule_spec: req.rule_spec,
                    applied_status: target_status,
                    effective_port_range,
                    effective_interface_target,
                    port_mapping_status,
                },
            );
            return Box::pin(ready(Err(BackendOsFailure::PostCustody {
                disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                failure_kind: LinuxFirewallPostCustodyOsFailureKind::RuleStateAmbiguous,
                detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                    backend: self.backend_kind,
                    operation: req.operation,
                    category: LinuxFirewallOsFailureCategory::PostMutationVerificationUncertain,
                    os_errno: None,
                    exit_status: None,
                }),
                reverted_on_host: false,
            })));
        }

        if mode == InMemoryDriverMode::Substitute(FirewallSubstituteState::PostEffectRollbackFailed)
        {
            let reverted_mapping = compute_mapping_status(
                req.rule_spec.rule_form().base().port_mapping,
                FirewallRuleAppliedStatus::CompensatedRemoved,
                mode,
                None,
            );
            let _ = guard.host_rules.insert(
                req.rule_spec.rule_label().clone(),
                StoredInMemoryRule {
                    rule_spec: req.rule_spec,
                    applied_status: FirewallRuleAppliedStatus::CompensatedRemoved,
                    effective_port_range,
                    effective_interface_target,
                    port_mapping_status: reverted_mapping,
                },
            );
            return Box::pin(ready(Err(BackendOsFailure::PostCustody {
                disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
                failure_kind: LinuxFirewallPostCustodyOsFailureKind::BackendCommandRejected,
                detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
                    backend: self.backend_kind,
                    operation: req.operation,
                    category: LinuxFirewallOsFailureCategory::PostMutationVerificationUncertain,
                    os_errno: None,
                    exit_status: Some(1),
                }),
                reverted_on_host: true,
            })));
        }

        let _ = guard.host_rules.insert(
            req.rule_spec.rule_label().clone(),
            StoredInMemoryRule {
                rule_spec: req.rule_spec,
                applied_status: target_status,
                effective_port_range,
                effective_interface_target,
                port_mapping_status,
            },
        );
        Box::pin(ready(Ok(BackendMutationOutcome {
            applied_status: target_status,
            effective_port_range,
            effective_interface_target,
            port_mapping_status,
        })))
    }
}
