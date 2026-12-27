//! Deterministic in-memory simulated backend and control handle for `test-support` adapter verification in [`super`].

use std::collections::BTreeMap;
use std::future::ready;
use std::sync::{Arc, Mutex, MutexGuard};

use firewall_port::declaration::{
    FirewallOperationKind, FirewallRuleAppliedStatus, FirewallRuleLabel,
};
use firewall_port::error::FirewallPreEffectDisposition;
use firewall_port::port_substitute::FirewallSubstituteState;

use crate::error::{
    WindowsFirewallComHresult, WindowsFirewallComHresultConstructorParams,
    WindowsFirewallComOperation, WindowsFirewallFailureKind, WindowsFirewallLocalDetail,
    WindowsFirewallLocalDetailConstructorParams,
};

use super::backend::{
    BackendMutationFault, BackendMutationFuture, BackendMutationRequest, BackendQueryFault,
    BackendQueryFuture, BackendQueryRequest, StoredWindowsRule, WindowsFirewallOsBackend,
    mutate_rules_table, query_rules_table,
};
use super::interface::{
    WindowsFirewallAdapter, WindowsFirewallAdapterDeps, WindowsFirewallAdapterParams,
    WindowsFirewallAdapterPayload, WindowsFirewallAdapterSetupError, WindowsFirewallAdapterState,
    lock_adapter_state,
};
use super::rules::{
    build_local_detail, compute_windows_port_mapping_status, resolve_windows_port_and_target,
    target_status_for,
};
use super::setup::build_adapter_with_backend;

/// Default negative Win32/COM failure HRESULT (`E_FAIL`, `0x80004005`) used by simulated COM API faults.
pub const TEST_WINDOWS_FIREWALL_SIMULATED_HRESULT: i32 = -2_147_467_259_i32;

/// Deterministic fault injection modes for the `test-support` simulated backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimulatedWindowsFirewallMode {
    /// Standard [`FirewallSubstituteState`] behavior for port-contract sweeps.
    SubstituteState(FirewallSubstituteState),
    /// Suspends forever so `tokio::time::timeout` elapses on `QueryRule` or mutations.
    HangPastDeadline,
    /// Returns a sanitized `ComApiFault` with `WindowsFirewallComOperation` and `WindowsFirewallComHresult`.
    ComApiFault,
    /// Refuses mutations with `ProfilePolicyDisabled` (`ValueRefusal`, no host mutation).
    ProfilePolicyDisabled,
}

#[derive(Clone)]
pub(super) struct SimulatedWindowsFirewallBackend {
    pub(super) shared_rules: Arc<Mutex<BTreeMap<FirewallRuleLabel, StoredWindowsRule>>>,
    pub(super) mode: Arc<Mutex<SimulatedWindowsFirewallMode>>,
}

impl SimulatedWindowsFirewallBackend {
    fn lock_rules(&self) -> MutexGuard<'_, BTreeMap<FirewallRuleLabel, StoredWindowsRule>> {
        match self.shared_rules.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn current_mode(&self) -> SimulatedWindowsFirewallMode {
        match self.mode.lock() {
            Ok(guard) => *guard,
            Err(poisoned) => *poisoned.into_inner(),
        }
    }
}

fn simulated_com_fault_detail(
    operation: FirewallOperationKind,
    com_operation: WindowsFirewallComOperation,
    rule_label: FirewallRuleLabel,
) -> WindowsFirewallLocalDetail {
    let hresult =
        match WindowsFirewallComHresult::try_new(WindowsFirewallComHresultConstructorParams {
            raw_code: TEST_WINDOWS_FIREWALL_SIMULATED_HRESULT,
        }) {
            Ok(hr) => hr,
            Err(_) => unreachable!("negative test HRESULT is always valid"),
        };
    match WindowsFirewallLocalDetail::try_new(WindowsFirewallLocalDetailConstructorParams {
        failure_kind: WindowsFirewallFailureKind::ComApiFault,
        operation,
        com_operation: Some(com_operation),
        hresult: Some(hresult),
        rule_label: Some(rule_label),
    }) {
        Ok(detail) => detail,
        Err(_) => unreachable!("ComApiFault with operation and HRESULT is always valid"),
    }
}

impl WindowsFirewallOsBackend for SimulatedWindowsFirewallBackend {
    fn query_rule<'a>(&'a self, req: BackendQueryRequest) -> BackendQueryFuture<'a> {
        let mode = self.current_mode();
        match mode {
            SimulatedWindowsFirewallMode::HangPastDeadline => Box::pin(std::future::pending()),
            SimulatedWindowsFirewallMode::ComApiFault => Box::pin(ready(Err(BackendQueryFault {
                detail: simulated_com_fault_detail(
                    FirewallOperationKind::QueryRule,
                    WindowsFirewallComOperation::QueryRule,
                    req.rule_spec.rule_label().clone(),
                ),
            }))),
            SimulatedWindowsFirewallMode::SubstituteState(
                FirewallSubstituteState::FirewallDaemonUnavailable,
            ) => Box::pin(ready(Err(BackendQueryFault {
                detail: build_local_detail(
                    WindowsFirewallFailureKind::ComServiceUnavailable,
                    FirewallOperationKind::QueryRule,
                    Some(req.rule_spec.rule_label().clone()),
                ),
            }))),
            SimulatedWindowsFirewallMode::SubstituteState(sub_state) => {
                let gateway_unavailable =
                    sub_state == FirewallSubstituteState::PortMappingGatewayUnavailable;
                let outcome = {
                    let guard = self.lock_rules();
                    query_rules_table(&guard, &req.rule_spec, gateway_unavailable)
                };
                Box::pin(ready(Ok(outcome)))
            }
            SimulatedWindowsFirewallMode::ProfilePolicyDisabled => {
                let outcome = {
                    let guard = self.lock_rules();
                    query_rules_table(&guard, &req.rule_spec, false)
                };
                Box::pin(ready(Ok(outcome)))
            }
        }
    }

    fn mutate_rule<'a>(&'a self, req: BackendMutationRequest) -> BackendMutationFuture<'a> {
        let mode = self.current_mode();
        match mode {
            SimulatedWindowsFirewallMode::HangPastDeadline => Box::pin(std::future::pending()),
            SimulatedWindowsFirewallMode::ComApiFault => {
                let com_op = match req.operation {
                    FirewallOperationKind::CompensateRule => {
                        WindowsFirewallComOperation::RemoveRule
                    }
                    FirewallOperationKind::QueryRule => WindowsFirewallComOperation::QueryRule,
                    FirewallOperationKind::ApplyRule | FirewallOperationKind::FinalizeRule => {
                        WindowsFirewallComOperation::AddRule
                    }
                };
                Box::pin(ready(Err(BackendMutationFault::AmbiguousInFlight {
                    detail: simulated_com_fault_detail(
                        req.operation,
                        com_op,
                        req.rule_spec.rule_label().clone(),
                    ),
                })))
            }
            SimulatedWindowsFirewallMode::ProfilePolicyDisabled => {
                let observed_status = {
                    let guard = self.lock_rules();
                    guard
                        .get(req.rule_spec.rule_label())
                        .map_or(FirewallRuleAppliedStatus::Absent, |r| r.applied_status)
                };
                Box::pin(ready(Err(BackendMutationFault::DefinitivePreMutation {
                    observed_status,
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    detail: build_local_detail(
                        WindowsFirewallFailureKind::ProfilePolicyDisabled,
                        req.operation,
                        Some(req.rule_spec.rule_label().clone()),
                    ),
                })))
            }
            SimulatedWindowsFirewallMode::SubstituteState(sub_state) => {
                let result = {
                    let mut guard = self.lock_rules();
                    let observed_status = guard
                        .get(req.rule_spec.rule_label())
                        .map_or(FirewallRuleAppliedStatus::Absent, |r| r.applied_status);
                    match sub_state {
                        FirewallSubstituteState::FirewallDaemonUnavailable => {
                            Err(BackendMutationFault::DefinitivePreMutation {
                                observed_status,
                                disposition: FirewallPreEffectDisposition::PreEffectFailure,
                                detail: build_local_detail(
                                    WindowsFirewallFailureKind::ComServiceUnavailable,
                                    req.operation,
                                    Some(req.rule_spec.rule_label().clone()),
                                ),
                            })
                        }
                        FirewallSubstituteState::PrivilegeRefused => {
                            Err(BackendMutationFault::DefinitivePreMutation {
                                observed_status,
                                disposition: FirewallPreEffectDisposition::ValueRefusal,
                                detail: build_local_detail(
                                    WindowsFirewallFailureKind::ElevationRequired,
                                    req.operation,
                                    Some(req.rule_spec.rule_label().clone()),
                                ),
                            })
                        }
                        FirewallSubstituteState::InteractiveConsentDeclined
                            if matches!(
                                req.operation,
                                FirewallOperationKind::ApplyRule
                                    | FirewallOperationKind::FinalizeRule
                            ) =>
                        {
                            Err(BackendMutationFault::DefinitivePreMutation {
                                observed_status,
                                disposition: FirewallPreEffectDisposition::ValueRefusal,
                                detail: build_local_detail(
                                    WindowsFirewallFailureKind::ConsentDeniedByOperator,
                                    req.operation,
                                    Some(req.rule_spec.rule_label().clone()),
                                ),
                            })
                        }
                        FirewallSubstituteState::CrashAfterLeaseBeforeHostMutation => {
                            Err(BackendMutationFault::AmbiguousInFlight {
                                detail: simulated_com_fault_detail(
                                    req.operation,
                                    WindowsFirewallComOperation::AddRule,
                                    req.rule_spec.rule_label().clone(),
                                ),
                            })
                        }
                        FirewallSubstituteState::CrashAfterHostMutationBeforeSettlement => {
                            match resolve_windows_port_and_target(
                                &req.rule_spec,
                                &guard,
                                req.operation,
                            ) {
                                Ok((effective_port_range, effective_interface_target)) => {
                                    let target_status =
                                        target_status_for(req.operation, req.finality_mode);
                                    let port_mapping_status = compute_windows_port_mapping_status(
                                        req.rule_spec.rule_form().base().port_mapping,
                                        target_status,
                                        false,
                                        None,
                                    );
                                    let _ = guard.insert(
                                        req.rule_spec.rule_label().clone(),
                                        StoredWindowsRule {
                                            applied_status: target_status,
                                            effective_port_range,
                                            effective_interface_target,
                                            port_mapping_status,
                                        },
                                    );
                                    Err(BackendMutationFault::AmbiguousInFlight {
                                        detail: simulated_com_fault_detail(
                                            req.operation,
                                            WindowsFirewallComOperation::AddRule,
                                            req.rule_spec.rule_label().clone(),
                                        ),
                                    })
                                }
                                Err(detail) => Err(BackendMutationFault::DefinitivePreMutation {
                                    observed_status,
                                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                                    detail,
                                }),
                            }
                        }
                        FirewallSubstituteState::PostEffectRollbackFailed => {
                            let (effective_port_range, effective_interface_target) =
                                resolve_windows_port_and_target(
                                    &req.rule_spec,
                                    &guard,
                                    req.operation,
                                )
                                .unwrap_or((
                                    req.rule_spec.port_range(),
                                    req.rule_spec.interface_target(),
                                ));
                            let reverted_mapping = compute_windows_port_mapping_status(
                                req.rule_spec.rule_form().base().port_mapping,
                                FirewallRuleAppliedStatus::CompensatedRemoved,
                                false,
                                None,
                            );
                            let _ = guard.insert(
                                req.rule_spec.rule_label().clone(),
                                StoredWindowsRule {
                                    applied_status: FirewallRuleAppliedStatus::CompensatedRemoved,
                                    effective_port_range,
                                    effective_interface_target,
                                    port_mapping_status: reverted_mapping,
                                },
                            );
                            Err(BackendMutationFault::PostEffectDrift {
                                detail: build_local_detail(
                                    WindowsFirewallFailureKind::RuleStateDriftObserved,
                                    req.operation,
                                    Some(req.rule_spec.rule_label().clone()),
                                ),
                            })
                        }
                        FirewallSubstituteState::Healthy
                        | FirewallSubstituteState::PortMappingGatewayUnavailable
                        | FirewallSubstituteState::InteractiveConsentDeclined => {
                            let gateway_unavailable =
                                sub_state == FirewallSubstituteState::PortMappingGatewayUnavailable;
                            mutate_rules_table(&mut guard, &req, gateway_unavailable)
                        }
                    }
                };
                Box::pin(ready(result))
            }
        }
    }
}

/// Control handle for a simulated test-support [`WindowsFirewallAdapter`] allowing mode transitions and virtual-clock advances.
#[derive(Clone)]
pub struct SimulatedWindowsFirewallControl {
    mode: Arc<Mutex<SimulatedWindowsFirewallMode>>,
    state: Arc<Mutex<WindowsFirewallAdapterState>>,
}

impl SimulatedWindowsFirewallControl {
    /// Transitions the simulated backend to `next_mode`.
    pub fn set_mode(&self, next_mode: SimulatedWindowsFirewallMode) {
        let mut guard = match self.mode.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = next_mode;
    }

    /// Advances the adapter's virtual Unix-millisecond clock by `delta_millis`.
    #[must_use]
    pub fn advance_virtual_clock(&self, delta_millis: u64) -> u64 {
        let mut guard = lock_adapter_state(&self.state);
        guard.current_unix_millis = guard.current_unix_millis.saturating_add(delta_millis);
        guard.current_unix_millis
    }
}

/// Builds a [`WindowsFirewallAdapter`] backed by a deterministic in-memory simulated backend and returns its control handle.
pub fn build_simulated_windows_firewall_adapter(
    deps: &WindowsFirewallAdapterDeps,
    params: WindowsFirewallAdapterParams,
    payload: WindowsFirewallAdapterPayload,
    initial_mode: SimulatedWindowsFirewallMode,
) -> Result<
    (WindowsFirewallAdapter, SimulatedWindowsFirewallControl),
    WindowsFirewallAdapterSetupError,
> {
    let mode = Arc::new(Mutex::new(initial_mode));
    let backend = Arc::new(SimulatedWindowsFirewallBackend {
        shared_rules: Arc::new(Mutex::new(BTreeMap::new())),
        mode: Arc::clone(&mode),
    });
    let adapter = build_adapter_with_backend(deps, params, payload, backend)?;
    let control = SimulatedWindowsFirewallControl {
        mode,
        state: Arc::clone(&adapter.state),
    };
    Ok((adapter, control))
}
