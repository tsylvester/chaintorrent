//! Closed-set identifier spellings and admission plus mutex poison recovery for [`super`].

use std::fmt::{Display, Formatter};
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::interface::{
    FirewallPortContractCheck, FirewallPortContractCheckAdmissionReturn, FirewallSubstituteDomain,
    FirewallSubstituteDomainAdmissionReturn, FirewallSubstituteIdentifierError,
    FirewallSubstituteState, FirewallSubstituteStateAdmissionReturn,
};
use super::interface_identifiers_and_errors::InternalSubstituteIdentifierReturn;
use super::interface_substitute::SubstituteFirewallState;

pub(super) fn lock_state(
    mutex: &Mutex<SubstituteFirewallState>,
) -> MutexGuard<'_, SubstituteFirewallState> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: FirewallSubstituteDomain,
    name: &str,
) -> InternalSubstituteIdentifierReturn<T> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(FirewallSubstituteIdentifierError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

impl FirewallSubstituteDomain {
    /// Complete closed set in strictly ascending `Ord` declaration order.
    pub const ALL: [Self; 3] = [Self::Domain, Self::ServiceState, Self::ContractCheck];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::ServiceState => "service_state",
            Self::ContractCheck => "contract_check",
        }
    }

    /// Admits a canonical boundary spelling into [`FirewallSubstituteDomain`].
    pub fn try_from_name(name: &str) -> FirewallSubstituteDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }
}

impl TryFrom<&str> for FirewallSubstituteDomain {
    type Error = FirewallSubstituteIdentifierError;

    fn try_from(name: &str) -> FirewallSubstituteDomainAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl Display for FirewallSubstituteDomain {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl FirewallSubstituteState {
    /// Complete closed set in strictly ascending `Ord` declaration order.
    pub const ALL: [Self; 8] = [
        Self::Healthy,
        Self::PortMappingGatewayUnavailable,
        Self::PrivilegeRefused,
        Self::InteractiveConsentDeclined,
        Self::FirewallDaemonUnavailable,
        Self::CrashAfterLeaseBeforeHostMutation,
        Self::CrashAfterHostMutationBeforeSettlement,
        Self::PostEffectRollbackFailed,
    ];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::PortMappingGatewayUnavailable => "port_mapping_gateway_unavailable",
            Self::PrivilegeRefused => "privilege_refused",
            Self::InteractiveConsentDeclined => "interactive_consent_declined",
            Self::FirewallDaemonUnavailable => "firewall_daemon_unavailable",
            Self::CrashAfterLeaseBeforeHostMutation => "crash_after_lease_before_host_mutation",
            Self::CrashAfterHostMutationBeforeSettlement => {
                "crash_after_host_mutation_before_settlement"
            }
            Self::PostEffectRollbackFailed => "post_effect_rollback_failed",
        }
    }

    /// Admits a canonical boundary spelling into [`FirewallSubstituteState`].
    pub fn try_from_name(name: &str) -> FirewallSubstituteStateAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallSubstituteDomain::ServiceState,
            name,
        )
    }
}

impl TryFrom<&str> for FirewallSubstituteState {
    type Error = FirewallSubstituteIdentifierError;

    fn try_from(name: &str) -> FirewallSubstituteStateAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl Display for FirewallSubstituteState {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl FirewallPortContractCheck {
    /// Complete closed set in strictly ascending `Ord` declaration order.
    pub const ALL: [Self; 6] = [
        Self::ProducerAndConsumerBaseline,
        Self::CompensableLifecycleAndIdempotentRollback,
        Self::ResumableApplyAndPortMappingFallback,
        Self::PrivilegeAndConsentRefusalSingleUseRecovery,
        Self::MonotonicFencingKeyMismatchAndSupersededRejection,
        Self::LapsedLeaseReconcileReexecuteAndObservedOnHost,
    ];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProducerAndConsumerBaseline => "producer_and_consumer_baseline",
            Self::CompensableLifecycleAndIdempotentRollback => {
                "compensable_lifecycle_and_idempotent_rollback"
            }
            Self::ResumableApplyAndPortMappingFallback => {
                "resumable_apply_and_port_mapping_fallback"
            }
            Self::PrivilegeAndConsentRefusalSingleUseRecovery => {
                "privilege_and_consent_refusal_single_use_recovery"
            }
            Self::MonotonicFencingKeyMismatchAndSupersededRejection => {
                "monotonic_fencing_key_mismatch_and_superseded_rejection"
            }
            Self::LapsedLeaseReconcileReexecuteAndObservedOnHost => {
                "lapsed_lease_reconcile_reexecute_and_observed_on_host"
            }
        }
    }

    /// Admits a canonical boundary spelling into [`FirewallPortContractCheck`].
    pub fn try_from_name(name: &str) -> FirewallPortContractCheckAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FirewallSubstituteDomain::ContractCheck,
            name,
        )
    }
}

impl TryFrom<&str> for FirewallPortContractCheck {
    type Error = FirewallSubstituteIdentifierError;

    fn try_from(name: &str) -> FirewallPortContractCheckAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl Display for FirewallPortContractCheck {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}
