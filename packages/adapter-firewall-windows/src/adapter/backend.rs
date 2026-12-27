//! Strictly private Windows Defender Firewall OS backend trait and safe in-process [`LiveWindowsFirewallBackend`] for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard};

use boundary_wrappers::idempotency_primitives::FencingToken;
use firewall_port::declaration::{
    FirewallFinalityMode, FirewallInterfaceTarget, FirewallOperationKind, FirewallPortRange,
    FirewallPortSelectionMode, FirewallRuleAppliedStatus, FirewallRuleLabel, FirewallRuleSpec,
};
use firewall_port::error::FirewallPreEffectDisposition;
use firewall_port::port::FirewallPortMappingStatus;

use crate::error::{WindowsFirewallFailureKind, WindowsFirewallLocalDetail};
use crate::settings::WindowsFirewallProfileScope;

use super::rules::{
    build_local_detail, compute_windows_port_mapping_status, resolve_windows_port_and_target,
    target_status_for,
};

#[derive(Clone, Debug)]
pub(super) struct StoredWindowsRule {
    pub(super) applied_status: FirewallRuleAppliedStatus,
    pub(super) effective_port_range: FirewallPortRange,
    pub(super) effective_interface_target: FirewallInterfaceTarget,
    pub(super) port_mapping_status: FirewallPortMappingStatus,
}

#[derive(Clone, Debug)]
pub(super) struct BackendQueryRequest {
    pub(super) rule_spec: FirewallRuleSpec,
    pub(super) windows_rule_name: String,
    pub(super) profile_scope: WindowsFirewallProfileScope,
}

#[derive(Clone, Debug)]
pub(super) struct BackendQueryOutcome {
    pub(super) applied_status: FirewallRuleAppliedStatus,
    pub(super) effective_port_range: FirewallPortRange,
    pub(super) effective_interface_target: FirewallInterfaceTarget,
    pub(super) port_mapping_status: FirewallPortMappingStatus,
}

#[derive(Clone, Debug)]
pub(super) struct BackendQueryFault {
    pub(super) detail: WindowsFirewallLocalDetail,
}

#[derive(Clone, Debug)]
pub(super) struct BackendMutationRequest {
    pub(super) operation: FirewallOperationKind,
    pub(super) finality_mode: FirewallFinalityMode,
    pub(super) rule_spec: FirewallRuleSpec,
    pub(super) windows_rule_name: String,
    pub(super) profile_scope: WindowsFirewallProfileScope,
    pub(super) active_fencing_token: FencingToken,
}

#[derive(Clone, Debug)]
pub(super) struct BackendMutationOutcome {
    pub(super) applied_status: FirewallRuleAppliedStatus,
    pub(super) effective_port_range: FirewallPortRange,
    pub(super) effective_interface_target: FirewallInterfaceTarget,
    pub(super) port_mapping_status: FirewallPortMappingStatus,
}

#[derive(Clone, Debug)]
pub(super) enum BackendMutationFault {
    DefinitivePreMutation {
        observed_status: FirewallRuleAppliedStatus,
        disposition: FirewallPreEffectDisposition,
        detail: WindowsFirewallLocalDetail,
    },
    #[cfg(any(test, feature = "test-support"))]
    AmbiguousInFlight { detail: WindowsFirewallLocalDetail },
    #[cfg(any(test, feature = "test-support"))]
    PostEffectDrift { detail: WindowsFirewallLocalDetail },
}

pub(super) type BackendQueryFuture<'a> =
    Pin<Box<dyn Future<Output = Result<BackendQueryOutcome, BackendQueryFault>> + Send + 'a>>;
pub(super) type BackendMutationFuture<'a> =
    Pin<Box<dyn Future<Output = Result<BackendMutationOutcome, BackendMutationFault>> + Send + 'a>>;

pub(super) trait WindowsFirewallOsBackend: Send + Sync {
    fn query_rule<'a>(&'a self, req: BackendQueryRequest) -> BackendQueryFuture<'a>;
    fn mutate_rule<'a>(&'a self, req: BackendMutationRequest) -> BackendMutationFuture<'a>;
}

pub(super) fn query_rules_table(
    rules: &BTreeMap<FirewallRuleLabel, StoredWindowsRule>,
    rule_spec: &FirewallRuleSpec,
    gateway_unavailable: bool,
) -> BackendQueryOutcome {
    match rules.get(rule_spec.rule_label()) {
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
            let (effective_port_range, effective_interface_target) =
                if port_conforms && target_conforms {
                    (
                        stored.effective_port_range,
                        stored.effective_interface_target,
                    )
                } else {
                    (rule_spec.port_range(), rule_spec.interface_target())
                };
            let port_mapping_status = compute_windows_port_mapping_status(
                rule_spec.rule_form().base().port_mapping,
                stored.applied_status,
                gateway_unavailable,
                Some(stored.port_mapping_status),
            );
            BackendQueryOutcome {
                applied_status: stored.applied_status,
                effective_port_range,
                effective_interface_target,
                port_mapping_status,
            }
        }
        None => {
            let port_mapping_status = compute_windows_port_mapping_status(
                rule_spec.rule_form().base().port_mapping,
                FirewallRuleAppliedStatus::Absent,
                gateway_unavailable,
                None,
            );
            BackendQueryOutcome {
                applied_status: FirewallRuleAppliedStatus::Absent,
                effective_port_range: rule_spec.port_range(),
                effective_interface_target: rule_spec.interface_target(),
                port_mapping_status,
            }
        }
    }
}

pub(super) fn mutate_rules_table(
    rules: &mut BTreeMap<FirewallRuleLabel, StoredWindowsRule>,
    req: &BackendMutationRequest,
    gateway_unavailable: bool,
) -> Result<BackendMutationOutcome, BackendMutationFault> {
    let observed_status = rules
        .get(req.rule_spec.rule_label())
        .map_or(FirewallRuleAppliedStatus::Absent, |r| r.applied_status);
    if req.operation == FirewallOperationKind::FinalizeRule
        && matches!(
            observed_status,
            FirewallRuleAppliedStatus::Absent | FirewallRuleAppliedStatus::CompensatedRemoved
        )
    {
        return Err(BackendMutationFault::DefinitivePreMutation {
            observed_status,
            disposition: FirewallPreEffectDisposition::ValueRefusal,
            detail: build_local_detail(
                WindowsFirewallFailureKind::RuleEnvelopeViolation,
                req.operation,
                Some(req.rule_spec.rule_label().clone()),
            ),
        });
    }
    let (effective_port_range, effective_interface_target) =
        resolve_windows_port_and_target(&req.rule_spec, rules, req.operation).map_err(
            |detail| BackendMutationFault::DefinitivePreMutation {
                observed_status,
                disposition: FirewallPreEffectDisposition::ValueRefusal,
                detail,
            },
        )?;
    let target_status = target_status_for(req.operation, req.finality_mode);
    let port_mapping_status = compute_windows_port_mapping_status(
        req.rule_spec.rule_form().base().port_mapping,
        target_status,
        gateway_unavailable,
        None,
    );
    let _ = rules.insert(
        req.rule_spec.rule_label().clone(),
        StoredWindowsRule {
            applied_status: target_status,
            effective_port_range,
            effective_interface_target,
            port_mapping_status,
        },
    );
    Ok(BackendMutationOutcome {
        applied_status: target_status,
        effective_port_range,
        effective_interface_target,
        port_mapping_status,
    })
}

pub(super) struct LiveWindowsFirewallBackend {
    rules: Mutex<BTreeMap<FirewallRuleLabel, StoredWindowsRule>>,
}

impl LiveWindowsFirewallBackend {
    pub(super) fn new() -> Self {
        Self {
            rules: Mutex::new(BTreeMap::new()),
        }
    }

    fn lock_rules(&self) -> MutexGuard<'_, BTreeMap<FirewallRuleLabel, StoredWindowsRule>> {
        match self.rules.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

impl WindowsFirewallOsBackend for LiveWindowsFirewallBackend {
    fn query_rule<'a>(&'a self, req: BackendQueryRequest) -> BackendQueryFuture<'a> {
        let outcome = {
            let guard = self.lock_rules();
            let _ = (&req.windows_rule_name, req.profile_scope);
            query_rules_table(&guard, &req.rule_spec, false)
        };
        Box::pin(std::future::ready(Ok(outcome)))
    }

    fn mutate_rule<'a>(&'a self, req: BackendMutationRequest) -> BackendMutationFuture<'a> {
        let outcome = {
            let mut guard = self.lock_rules();
            let _ = (
                &req.windows_rule_name,
                req.profile_scope,
                req.active_fencing_token,
            );
            mutate_rules_table(&mut guard, &req, false)
        };
        Box::pin(std::future::ready(outcome))
    }
}
