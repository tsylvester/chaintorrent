//! Private deterministic in-memory macOS Application Firewall and `pf` harness (`#[cfg(any(test, feature = "test-support"))]`) for [`super::backend`].

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use boundary_wrappers::idempotency_primitives::FencingToken;
use firewall_port::declaration::{
    FirewallFinalityMode, FirewallInterfaceTarget, FirewallInterfaceTargetConstructorParams,
    FirewallInterfaceTargetKind, FirewallOperationKind, FirewallPortRange,
    FirewallPortRangeConstructorParams, FirewallPortSelectionMode, FirewallRuleAppliedStatus,
    FirewallRuleLabel, FirewallRuleSpec, FirewallStageEffectMode, FirewallStagePlanParams,
};
use firewall_port::port::FirewallPortMappingStatus;
use protocol_products::swarm_locators::{Ipv4PeerEndpoint, Ipv6PeerEndpoint};

use crate::error::{
    MacosFirewallBackendSurface, MacosFirewallLocalCause, MacosFirewallPostCustodyCause,
};

use super::backend::{
    BackendMutationError, BackendMutationSuccess, BackendQueryObservation,
    compute_port_mapping_status,
};
use super::identifiers::lock_state;
use super::interface::{
    InMemoryMacosBackendState, InMemoryMacosHostRule, MacosFirewallAdapter,
    MacosFirewallAdapterHealthState, MacosHarnessBehavior,
};

enum HarnessAction {
    Success(BackendMutationSuccess),
    #[cfg(test)]
    SleepPreEffectDeadline(FirewallRuleAppliedStatus),
    ImmediateError(BackendMutationError),
}

struct InMemoryMutationRequest<'a> {
    backend: &'a mut InMemoryMacosBackendState,
    plan_params: FirewallStagePlanParams,
    finality_mode: FirewallFinalityMode,
    rule_spec: &'a FirewallRuleSpec,
    effective_behavior: MacosHarnessBehavior,
    surface: MacosFirewallBackendSurface,
    observed_status: FirewallRuleAppliedStatus,
}

fn observe_in_memory_rule(
    host_rules: &BTreeMap<FirewallRuleLabel, InMemoryMacosHostRule>,
    rule_spec: &FirewallRuleSpec,
    gateway_unavailable: bool,
) -> BackendQueryObservation {
    match host_rules.get(rule_spec.rule_label()) {
        Some(stored) => {
            let port_conforms = match rule_spec.rule_form().base().port_selection_mode {
                FirewallPortSelectionMode::Random => stored
                    .effective_port_range
                    .is_within(rule_spec.port_range()),
                FirewallPortSelectionMode::ExplicitPort
                | FirewallPortSelectionMode::ExplicitRange => {
                    stored.effective_port_range == rule_spec.port_range()
                }
            };
            let target_conforms =
                stored.effective_interface_target.scope() == rule_spec.interface_target().scope();
            let (eff_range, eff_target) = if port_conforms && target_conforms {
                (
                    stored.effective_port_range,
                    stored.effective_interface_target,
                )
            } else {
                (rule_spec.port_range(), rule_spec.interface_target())
            };
            let mapping = compute_port_mapping_status(
                rule_spec.rule_form().base().port_mapping,
                stored.applied_status,
                gateway_unavailable,
                Some(stored.port_mapping_status),
            );
            let next_health = if mapping == FirewallPortMappingStatus::UnavailableFallback {
                MacosFirewallAdapterHealthState::DegradedPortMapping
            } else {
                MacosFirewallAdapterHealthState::Ready
            };
            BackendQueryObservation {
                applied_status: stored.applied_status,
                effective_port_range: eff_range,
                effective_interface_target: eff_target,
                port_mapping_status: mapping,
                next_health,
            }
        }
        None => {
            let mapping = compute_port_mapping_status(
                rule_spec.rule_form().base().port_mapping,
                FirewallRuleAppliedStatus::Absent,
                gateway_unavailable,
                None,
            );
            BackendQueryObservation {
                applied_status: FirewallRuleAppliedStatus::Absent,
                effective_port_range: rule_spec.port_range(),
                effective_interface_target: rule_spec.interface_target(),
                port_mapping_status: mapping,
                next_health: MacosFirewallAdapterHealthState::Ready,
            }
        }
    }
}

pub(super) async fn try_run_harness_query(
    adapter: &MacosFirewallAdapter,
    rule_spec: &FirewallRuleSpec,
    surface: MacosFirewallBackendSurface,
    deadline_ms: u64,
) -> Option<Result<BackendQueryObservation, MacosFirewallLocalCause>> {
    let harness_step = {
        let mut guard = lock_state(&adapter.shared_state);
        if let Some(backend) = guard.in_memory_backend.as_mut() {
            let effective_behavior = adapter.handle_behavior_override.unwrap_or(backend.behavior);
            match effective_behavior {
                #[cfg(test)]
                MacosHarnessBehavior::QueryExceedsDeadline => Some(Err(true)),
                MacosHarnessBehavior::AnchorUnavailable => Some(Err(false)),
                #[cfg(test)]
                MacosHarnessBehavior::TransientQueryFailures { remaining } => {
                    if remaining > 0 {
                        if adapter.handle_behavior_override.is_none() {
                            backend.behavior = MacosHarnessBehavior::TransientQueryFailures {
                                remaining: remaining.saturating_sub(1),
                            };
                        }
                        Some(Err(false))
                    } else {
                        Some(Ok(observe_in_memory_rule(
                            &backend.host_rules,
                            rule_spec,
                            false,
                        )))
                    }
                }
                MacosHarnessBehavior::PortMappingUnavailable => Some(Ok(observe_in_memory_rule(
                    &backend.host_rules,
                    rule_spec,
                    true,
                ))),
                MacosHarnessBehavior::Healthy
                | MacosHarnessBehavior::ConsentDenied
                | MacosHarnessBehavior::PrivilegeRequired
                | MacosHarnessBehavior::AmbiguousAfterLeaseBeforeMutation
                | MacosHarnessBehavior::AmbiguousAfterHostMutationBeforeSettlement
                | MacosHarnessBehavior::PostEffectRollbackFailed => Some(Ok(
                    observe_in_memory_rule(&backend.host_rules, rule_spec, false),
                )),
                #[cfg(test)]
                MacosHarnessBehavior::PreEffectMutationExceedsDeadline => Some(Ok(
                    observe_in_memory_rule(&backend.host_rules, rule_spec, false),
                )),
            }
        } else {
            None
        }
    };
    let step = harness_step?;
    Some(match step {
        Ok(obs) => Ok(obs),
        Err(true) => {
            tokio::time::sleep(Duration::from_millis(deadline_ms.saturating_add(50))).await;
            Err(MacosFirewallLocalCause::CallDeadlineElapsed {
                operation: FirewallOperationKind::QueryRule,
                surface,
                deadline_millis: deadline_ms,
            })
        }
        Err(false) => Err(MacosFirewallLocalCause::AnchorUnavailable {
            operation: FirewallOperationKind::QueryRule,
            surface,
            os_status_code: Some(69),
        }),
    })
}

pub(super) async fn try_run_harness_mutation(
    adapter: &MacosFirewallAdapter,
    plan_params: FirewallStagePlanParams,
    finality_mode: FirewallFinalityMode,
    rule_spec: &FirewallRuleSpec,
    active_fencing_token: FencingToken,
    surface: MacosFirewallBackendSurface,
    pf_tag: String,
) -> Option<Result<BackendMutationSuccess, BackendMutationError>> {
    let operation = plan_params.operation_kind();
    let deadline_ms = adapter.settings.call_deadline_millis();
    let action = {
        let mut guard = lock_state(&adapter.shared_state);
        if let Some(backend) = guard.in_memory_backend.as_mut() {
            backend.observed_pf_tags.push(pf_tag);
            let effective_behavior = adapter.handle_behavior_override.unwrap_or(backend.behavior);
            let observed_status = backend
                .host_rules
                .get(rule_spec.rule_label())
                .map_or(FirewallRuleAppliedStatus::Absent, |r| r.applied_status);
            Some(match effective_behavior {
                MacosHarnessBehavior::AmbiguousAfterLeaseBeforeMutation => {
                    HarnessAction::ImmediateError(BackendMutationError::AmbiguousInFlight {
                        cause: MacosFirewallPostCustodyCause::BackendCommandRejected {
                            operation,
                            surface,
                            exit_code: Some(1),
                        },
                    })
                }
                #[cfg(test)]
                MacosHarnessBehavior::PreEffectMutationExceedsDeadline => {
                    HarnessAction::SleepPreEffectDeadline(observed_status)
                }
                MacosHarnessBehavior::AnchorUnavailable => {
                    HarnessAction::ImmediateError(BackendMutationError::PreEffect {
                        cause: MacosFirewallLocalCause::AnchorUnavailable {
                            operation,
                            surface,
                            os_status_code: Some(69),
                        },
                        observed_status,
                        is_value_refusal: false,
                    })
                }
                MacosHarnessBehavior::PrivilegeRequired => {
                    HarnessAction::ImmediateError(BackendMutationError::PreEffect {
                        cause: MacosFirewallLocalCause::PrivilegeRequired {
                            operation,
                            surface,
                            required_scope: plan_params.privilege_scope(),
                        },
                        observed_status,
                        is_value_refusal: true,
                    })
                }
                MacosHarnessBehavior::ConsentDenied
                    if matches!(
                        operation,
                        FirewallOperationKind::ApplyRule | FirewallOperationKind::FinalizeRule
                    ) =>
                {
                    HarnessAction::ImmediateError(BackendMutationError::PreEffect {
                        cause: MacosFirewallLocalCause::ConsentDenied { operation, surface },
                        observed_status,
                        is_value_refusal: true,
                    })
                }
                _ => apply_in_memory_mutation(InMemoryMutationRequest {
                    backend,
                    plan_params,
                    finality_mode,
                    rule_spec,
                    effective_behavior,
                    surface,
                    observed_status,
                }),
            })
        } else {
            None
        }
    }?;
    let _ = (active_fencing_token, deadline_ms);
    Some(match action {
        HarnessAction::Success(ok) => Ok(ok),
        HarnessAction::ImmediateError(err) => Err(err),
        #[cfg(test)]
        HarnessAction::SleepPreEffectDeadline(observed_status) => {
            tokio::time::sleep(Duration::from_millis(deadline_ms.saturating_add(50))).await;
            Err(BackendMutationError::PreEffect {
                cause: MacosFirewallLocalCause::CallDeadlineElapsed {
                    operation,
                    surface,
                    deadline_millis: deadline_ms,
                },
                observed_status,
                is_value_refusal: false,
            })
        }
    })
}

fn stored_rule_conflicts(
    stored: &InMemoryMacosHostRule,
    requested: &FirewallRuleSpec,
    operation: FirewallOperationKind,
    effect_mode: FirewallStageEffectMode,
) -> bool {
    if !matches!(
        stored.applied_status,
        FirewallRuleAppliedStatus::Provisional | FirewallRuleAppliedStatus::CommittedActive
    ) {
        return false;
    }
    if matches!(
        (operation, effect_mode, stored.applied_status),
        (
            FirewallOperationKind::ApplyRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            FirewallRuleAppliedStatus::CommittedActive,
        )
    ) {
        return true;
    }
    stored.rule_spec.rule_form().base() != requested.rule_form().base()
        || stored.rule_spec.port_range() != requested.port_range()
        || stored.rule_spec.interface_target() != requested.interface_target()
        || stored.rule_spec.authorizing_principal() != requested.authorizing_principal()
}

fn resolve_in_memory_port_and_target(
    rule_spec: &FirewallRuleSpec,
    existing_rules: &BTreeMap<FirewallRuleLabel, InMemoryMacosHostRule>,
    operation: FirewallOperationKind,
) -> Option<(FirewallPortRange, FirewallInterfaceTarget)> {
    match rule_spec.rule_form().base().port_selection_mode {
        FirewallPortSelectionMode::ExplicitPort | FirewallPortSelectionMode::ExplicitRange => {
            Some((rule_spec.port_range(), rule_spec.interface_target()))
        }
        FirewallPortSelectionMode::Random => {
            if matches!(
                operation,
                FirewallOperationKind::FinalizeRule | FirewallOperationKind::CompensateRule
            ) && let Some(stored) = existing_rules.get(rule_spec.rule_label())
                && stored
                    .effective_port_range
                    .is_within(rule_spec.port_range())
                && stored.effective_interface_target.scope() == rule_spec.interface_target().scope()
            {
                return Some((
                    stored.effective_port_range,
                    stored.effective_interface_target,
                ));
            }
            if matches!(operation, FirewallOperationKind::CompensateRule) {
                return Some((rule_spec.port_range(), rule_spec.interface_target()));
            }
            let mut occupied = BTreeSet::new();
            for (label, stored) in existing_rules {
                if label == rule_spec.rule_label() {
                    continue;
                }
                if matches!(
                    stored.applied_status,
                    FirewallRuleAppliedStatus::Provisional
                        | FirewallRuleAppliedStatus::CommittedActive
                ) {
                    let mut p = stored.effective_port_range.start_port();
                    loop {
                        occupied.insert(p);
                        if p == stored.effective_port_range.end_port() {
                            break;
                        }
                        p = p.saturating_add(1);
                    }
                }
            }
            let requested = rule_spec.port_range();
            let chosen = if let Some(spec_port) = rule_spec.interface_target().specific_port()
                && requested.contains_port(spec_port)
                && !occupied.contains(&spec_port)
            {
                spec_port
            } else {
                let mut found = None;
                let mut p = requested.start_port();
                loop {
                    if !occupied.contains(&p) {
                        found = Some(p);
                        break;
                    }
                    if p == requested.end_port() {
                        break;
                    }
                    p = p.saturating_add(1);
                }
                found.unwrap_or_else(|| {
                    rule_spec
                        .interface_target()
                        .specific_port()
                        .filter(|&port| requested.contains_port(port))
                        .unwrap_or_else(|| requested.start_port())
                })
            };
            let effective_range = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
                start_port: chosen,
                end_port: chosen,
            })
            .ok()?;
            let effective_target = match rule_spec.interface_target().kind() {
                FirewallInterfaceTargetKind::SpecificIpv4(ep) => {
                    FirewallInterfaceTarget::try_new(FirewallInterfaceTargetConstructorParams {
                        target: FirewallInterfaceTargetKind::SpecificIpv4(Ipv4PeerEndpoint {
                            octets: ep.octets,
                            port: chosen,
                        }),
                    })
                    .ok()?
                }
                FirewallInterfaceTargetKind::SpecificIpv6(ep) => {
                    FirewallInterfaceTarget::try_new(FirewallInterfaceTargetConstructorParams {
                        target: FirewallInterfaceTargetKind::SpecificIpv6(Ipv6PeerEndpoint {
                            octets: ep.octets,
                            port: chosen,
                        }),
                    })
                    .ok()?
                }
                FirewallInterfaceTargetKind::AllInterfaces
                | FirewallInterfaceTargetKind::LoopbackOnly
                | FirewallInterfaceTargetKind::LocalNetworkOnly
                | FirewallInterfaceTargetKind::GlobalUnicastOnly => rule_spec.interface_target(),
            };
            Some((effective_range, effective_target))
        }
    }
}

fn apply_in_memory_mutation(req: InMemoryMutationRequest<'_>) -> HarnessAction {
    let operation = req.plan_params.operation_kind();
    if operation == FirewallOperationKind::FinalizeRule
        && matches!(
            req.observed_status,
            FirewallRuleAppliedStatus::Absent | FirewallRuleAppliedStatus::CompensatedRemoved
        )
    {
        return HarnessAction::ImmediateError(BackendMutationError::PreEffect {
            cause: MacosFirewallLocalCause::RuleConflict {
                operation,
                surface: req.surface,
            },
            observed_status: req.observed_status,
            is_value_refusal: true,
        });
    }
    if operation == FirewallOperationKind::FinalizeRule
        && let Some(existing) = req.backend.host_rules.get(req.rule_spec.rule_label())
        && stored_rule_conflicts(
            existing,
            req.rule_spec,
            operation,
            req.plan_params.effect_mode(),
        )
    {
        return HarnessAction::ImmediateError(BackendMutationError::PreEffect {
            cause: MacosFirewallLocalCause::RuleConflict {
                operation,
                surface: req.surface,
            },
            observed_status: req.observed_status,
            is_value_refusal: true,
        });
    }
    let Some((effective_port_range, effective_interface_target)) =
        resolve_in_memory_port_and_target(req.rule_spec, &req.backend.host_rules, operation)
    else {
        return HarnessAction::ImmediateError(BackendMutationError::PreEffect {
            cause: MacosFirewallLocalCause::RuleConflict {
                operation,
                surface: req.surface,
            },
            observed_status: req.observed_status,
            is_value_refusal: true,
        });
    };
    let target_status = match (operation, req.finality_mode) {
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
    let gateway_unavailable = matches!(
        req.effective_behavior,
        MacosHarnessBehavior::PortMappingUnavailable
    );
    let port_mapping_status = compute_port_mapping_status(
        req.rule_spec.rule_form().base().port_mapping,
        target_status,
        gateway_unavailable,
        None,
    );

    if req.effective_behavior == MacosHarnessBehavior::AmbiguousAfterHostMutationBeforeSettlement {
        let _ = req.backend.host_rules.insert(
            req.rule_spec.rule_label().clone(),
            InMemoryMacosHostRule {
                rule_spec: req.rule_spec.clone(),
                applied_status: target_status,
                effective_port_range,
                effective_interface_target,
                port_mapping_status,
            },
        );
        return HarnessAction::ImmediateError(BackendMutationError::AmbiguousInFlight {
            cause: MacosFirewallPostCustodyCause::BackendCommandRejected {
                operation,
                surface: req.surface,
                exit_code: Some(1),
            },
        });
    }

    if req.effective_behavior == MacosHarnessBehavior::PostEffectRollbackFailed {
        let reverted_mapping = compute_port_mapping_status(
            req.rule_spec.rule_form().base().port_mapping,
            FirewallRuleAppliedStatus::CompensatedRemoved,
            gateway_unavailable,
            None,
        );
        let _ = req.backend.host_rules.insert(
            req.rule_spec.rule_label().clone(),
            InMemoryMacosHostRule {
                rule_spec: req.rule_spec.clone(),
                applied_status: FirewallRuleAppliedStatus::CompensatedRemoved,
                effective_port_range,
                effective_interface_target,
                port_mapping_status: reverted_mapping,
            },
        );
        return HarnessAction::ImmediateError(BackendMutationError::SettledPostEffectRollback {
            cause: MacosFirewallPostCustodyCause::BackendCommandRejected {
                operation,
                surface: req.surface,
                exit_code: Some(2),
            },
        });
    }

    let _ = req.backend.host_rules.insert(
        req.rule_spec.rule_label().clone(),
        InMemoryMacosHostRule {
            rule_spec: req.rule_spec.clone(),
            applied_status: target_status,
            effective_port_range,
            effective_interface_target,
            port_mapping_status,
        },
    );
    let next_health = if port_mapping_status == FirewallPortMappingStatus::UnavailableFallback {
        MacosFirewallAdapterHealthState::DegradedPortMapping
    } else {
        MacosFirewallAdapterHealthState::Ready
    };
    HarnessAction::Success(BackendMutationSuccess {
        applied_status: target_status,
        effective_port_range,
        effective_interface_target,
        port_mapping_status,
        next_health,
    })
}
