//! Rule-conflict, port-mapping status, and random listening-port resolution helpers for [`super::backend_in_memory`].

use std::collections::{BTreeMap, BTreeSet};

use firewall_port::declaration::{
    FirewallFinalityMode, FirewallInterfaceTarget, FirewallInterfaceTargetConstructorParams,
    FirewallInterfaceTargetKind, FirewallOperationKind, FirewallPortMappingPolicy,
    FirewallPortRange, FirewallPortRangeConstructorParams, FirewallPortSelectionMode,
    FirewallRuleAppliedStatus, FirewallRuleLabel, FirewallRuleSpec, FirewallStageEffectMode,
};
use firewall_port::error::FirewallPreEffectDisposition;
use firewall_port::port::FirewallPortMappingStatus;
use firewall_port::port_substitute::FirewallSubstituteState;
use protocol_products::swarm_locators::{Ipv4PeerEndpoint, Ipv6PeerEndpoint};

use crate::error::{
    LinuxFirewallBackendKind, LinuxFirewallOsDetail, LinuxFirewallOsDetailParams,
    LinuxFirewallOsFailureCategory, LinuxFirewallPreEffectOsFailureKind,
};

use super::backend::BackendOsFailure;
use super::backend_in_memory::{InMemoryDriverMode, StoredInMemoryRule};

pub(super) const fn compute_mapping_status(
    policy: FirewallPortMappingPolicy,
    applied_status: FirewallRuleAppliedStatus,
    mode: InMemoryDriverMode,
    stored_status: Option<FirewallPortMappingStatus>,
) -> FirewallPortMappingStatus {
    match policy {
        FirewallPortMappingPolicy::Off => FirewallPortMappingStatus::NotRequested,
        FirewallPortMappingPolicy::On => match applied_status {
            FirewallRuleAppliedStatus::Absent | FirewallRuleAppliedStatus::CompensatedRemoved => {
                FirewallPortMappingStatus::Unmapped
            }
            FirewallRuleAppliedStatus::Provisional | FirewallRuleAppliedStatus::CommittedActive => {
                if matches!(
                    mode,
                    InMemoryDriverMode::Substitute(
                        FirewallSubstituteState::PortMappingGatewayUnavailable
                    )
                ) {
                    FirewallPortMappingStatus::UnavailableFallback
                } else {
                    match stored_status {
                        Some(FirewallPortMappingStatus::UnavailableFallback) => {
                            FirewallPortMappingStatus::UnavailableFallback
                        }
                        Some(
                            FirewallPortMappingStatus::MappedActive
                            | FirewallPortMappingStatus::NotRequested
                            | FirewallPortMappingStatus::Unmapped,
                        )
                        | None => FirewallPortMappingStatus::MappedActive,
                    }
                }
            }
        },
    }
}

pub(super) fn rule_conflicts(
    stored: &StoredInMemoryRule,
    requested: &FirewallRuleSpec,
    operation: FirewallOperationKind,
    finality_mode: FirewallFinalityMode,
) -> bool {
    if !matches!(
        stored.applied_status,
        FirewallRuleAppliedStatus::Provisional | FirewallRuleAppliedStatus::CommittedActive
    ) {
        return false;
    }
    if matches!(
        (
            operation,
            FirewallStageEffectMode::IrreversibleMutation { finality_mode },
            stored.applied_status,
        ),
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

pub(super) fn resolve_port_and_target(
    rule_spec: &FirewallRuleSpec,
    existing_rules: &BTreeMap<FirewallRuleLabel, StoredInMemoryRule>,
    operation: FirewallOperationKind,
    backend_kind: LinuxFirewallBackendKind,
    observed_status: FirewallRuleAppliedStatus,
) -> Result<(FirewallPortRange, FirewallInterfaceTarget), BackendOsFailure> {
    let make_conflict = |category| BackendOsFailure::PreEffect {
        disposition: FirewallPreEffectDisposition::ValueRefusal,
        failure_kind: LinuxFirewallPreEffectOsFailureKind::BackendCommandRejected,
        detail: LinuxFirewallOsDetail::from_parts(LinuxFirewallOsDetailParams {
            backend: backend_kind,
            operation,
            category,
            os_errno: None,
            exit_status: Some(1),
        }),
        observed_status,
    };
    match rule_spec.rule_form().base().port_selection_mode {
        FirewallPortSelectionMode::ExplicitPort | FirewallPortSelectionMode::ExplicitRange => {
            Ok((rule_spec.port_range(), rule_spec.interface_target()))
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
                return Ok((
                    stored.effective_port_range,
                    stored.effective_interface_target,
                ));
            }
            if matches!(operation, FirewallOperationKind::CompensateRule) {
                return Ok((rule_spec.port_range(), rule_spec.interface_target()));
            }
            let mut occupied_ports = BTreeSet::new();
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
                        let _ = occupied_ports.insert(p);
                        if p == stored.effective_port_range.end_port() {
                            break;
                        }
                        p = p.saturating_add(1);
                    }
                }
            }
            let requested = rule_spec.port_range();
            let port = if let Some(spec_port) = rule_spec.interface_target().specific_port()
                && requested.contains_port(spec_port)
            {
                spec_port
            } else {
                let mut found = None;
                let mut p = requested.start_port();
                loop {
                    if !occupied_ports.contains(&p) {
                        found = Some(p);
                        break;
                    }
                    if p == requested.end_port() {
                        break;
                    }
                    p = p.saturating_add(1);
                }
                found.unwrap_or_else(|| requested.start_port())
            };
            let effective_range = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
                start_port: port,
                end_port: port,
            })
            .map_err(|_| make_conflict(LinuxFirewallOsFailureCategory::ProtocolOrParseError))?;
            let effective_target = match rule_spec.interface_target().kind() {
                FirewallInterfaceTargetKind::SpecificIpv4(ep) => {
                    FirewallInterfaceTarget::try_new(FirewallInterfaceTargetConstructorParams {
                        target: FirewallInterfaceTargetKind::SpecificIpv4(Ipv4PeerEndpoint {
                            octets: ep.octets,
                            port,
                        }),
                    })
                    .map_err(|_| {
                        make_conflict(LinuxFirewallOsFailureCategory::ProtocolOrParseError)
                    })?
                }
                FirewallInterfaceTargetKind::SpecificIpv6(ep) => {
                    FirewallInterfaceTarget::try_new(FirewallInterfaceTargetConstructorParams {
                        target: FirewallInterfaceTargetKind::SpecificIpv6(Ipv6PeerEndpoint {
                            octets: ep.octets,
                            port,
                        }),
                    })
                    .map_err(|_| {
                        make_conflict(LinuxFirewallOsFailureCategory::ProtocolOrParseError)
                    })?
                }
                FirewallInterfaceTargetKind::AllInterfaces
                | FirewallInterfaceTargetKind::LoopbackOnly
                | FirewallInterfaceTargetKind::LocalNetworkOnly
                | FirewallInterfaceTargetKind::GlobalUnicastOnly => rule_spec.interface_target(),
            };
            Ok((effective_range, effective_target))
        }
    }
}
