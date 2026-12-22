//! Closed-set identifier methods (`ALL`, `name`, `tag`, `from_name`, `from_tag`, `TryFrom`) and mutex lock helper for [`super`].

use std::sync::{Mutex, MutexGuard};

use super::interface::{
    RedirectPortContractCheck, RedirectPortContractCheckReturn, RedirectSubstituteAdmissionError,
    RedirectSubstituteDomain, RedirectSubstituteDomainReturn, RedirectSubstituteState,
    RedirectSubstituteStateReturn,
};

pub(super) fn lock_state<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl RedirectSubstituteDomain {
    /// Complete closed member set in strictly ascending `Ord` and nonzero `u8` tag order (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [Self::Domain, Self::ServiceState, Self::ContractCheck];

    /// Returns the total canonical lowercase snake-case spelling for this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::ServiceState => "service_state",
            Self::ContractCheck => "contract_check",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=3_u8`) for this domain.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::ServiceState => 2_u8,
            Self::ContractCheck => 3_u8,
        }
    }

    /// Admits a canonical snake-case domain spelling at a boundary.
    pub fn from_name(name: &str) -> RedirectSubstituteDomainReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RedirectSubstituteAdmissionError::UnrecognizedName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` tag (`1_u8..=3_u8`) at a boundary.
    pub fn from_tag(tag: u8) -> RedirectSubstituteDomainReturn {
        for variant in Self::ALL {
            if variant.tag() == tag {
                return Ok(variant);
            }
        }
        Err(RedirectSubstituteAdmissionError::OutOfRangeTag {
            domain: Self::Domain,
            tag,
        })
    }
}

impl TryFrom<&str> for RedirectSubstituteDomain {
    type Error = RedirectSubstituteAdmissionError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::from_name(value)
    }
}

impl TryFrom<u8> for RedirectSubstituteDomain {
    type Error = RedirectSubstituteAdmissionError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::from_tag(value)
    }
}

impl RedirectSubstituteState {
    /// Complete closed member set in strictly ascending `Ord` and nonzero `u8` tag order (`1_u8..=8_u8`).
    pub const ALL: [Self; 8] = [
        Self::Healthy,
        Self::PreCustodyHostUnavailable,
        Self::PreCustodyPermissionDenied,
        Self::ConfigDriftDetected,
        Self::CrashBeforeHostMutation,
        Self::CrashAfterHostMutation,
        Self::ExternalDriftDuringInFlight,
        Self::PostSettlementNotificationLost,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this substitute state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::PreCustodyHostUnavailable => "pre_custody_host_unavailable",
            Self::PreCustodyPermissionDenied => "pre_custody_permission_denied",
            Self::ConfigDriftDetected => "config_drift_detected",
            Self::CrashBeforeHostMutation => "crash_before_host_mutation",
            Self::CrashAfterHostMutation => "crash_after_host_mutation",
            Self::ExternalDriftDuringInFlight => "external_drift_during_in_flight",
            Self::PostSettlementNotificationLost => "post_settlement_notification_lost",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=8_u8`) for this substitute state.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Healthy => 1_u8,
            Self::PreCustodyHostUnavailable => 2_u8,
            Self::PreCustodyPermissionDenied => 3_u8,
            Self::ConfigDriftDetected => 4_u8,
            Self::CrashBeforeHostMutation => 5_u8,
            Self::CrashAfterHostMutation => 6_u8,
            Self::ExternalDriftDuringInFlight => 7_u8,
            Self::PostSettlementNotificationLost => 8_u8,
        }
    }

    /// Admits a canonical snake-case substitute state spelling at a boundary.
    pub fn from_name(name: &str) -> RedirectSubstituteStateReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RedirectSubstituteAdmissionError::UnrecognizedName {
            domain: RedirectSubstituteDomain::ServiceState,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` tag (`1_u8..=8_u8`) at a boundary.
    pub fn from_tag(tag: u8) -> RedirectSubstituteStateReturn {
        for variant in Self::ALL {
            if variant.tag() == tag {
                return Ok(variant);
            }
        }
        Err(RedirectSubstituteAdmissionError::OutOfRangeTag {
            domain: RedirectSubstituteDomain::ServiceState,
            tag,
        })
    }
}

impl TryFrom<&str> for RedirectSubstituteState {
    type Error = RedirectSubstituteAdmissionError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::from_name(value)
    }
}

impl TryFrom<u8> for RedirectSubstituteState {
    type Error = RedirectSubstituteAdmissionError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::from_tag(value)
    }
}

impl RedirectPortContractCheck {
    /// Complete closed member set in strictly ascending `Ord` and nonzero `u8` tag order (`1_u8..=10_u8`).
    pub const ALL: [Self; 10] = [
        Self::BaselineProducerAndConsumer,
        Self::PriorAbsentApplyAndRestore,
        Self::PriorPresentPassthroughPreservation,
        Self::FinalizerAndPostFinalizeRevert,
        Self::FailClosedDriftRefusal,
        Self::ForceRestoreOverDrift,
        Self::IdempotentResumeByKeyReplay,
        Self::KeyPayloadMismatchAndRecovery,
        Self::LapsedLeaseReconciliation,
        Self::MultiScopeIsolation,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this port-contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BaselineProducerAndConsumer => "baseline_producer_and_consumer",
            Self::PriorAbsentApplyAndRestore => "prior_absent_apply_and_restore",
            Self::PriorPresentPassthroughPreservation => "prior_present_passthrough_preservation",
            Self::FinalizerAndPostFinalizeRevert => "finalizer_and_post_finalize_revert",
            Self::FailClosedDriftRefusal => "fail_closed_drift_refusal",
            Self::ForceRestoreOverDrift => "force_restore_over_drift",
            Self::IdempotentResumeByKeyReplay => "idempotent_resume_by_key_replay",
            Self::KeyPayloadMismatchAndRecovery => "key_payload_mismatch_and_recovery",
            Self::LapsedLeaseReconciliation => "lapsed_lease_reconciliation",
            Self::MultiScopeIsolation => "multi_scope_isolation",
        }
    }

    /// Returns the distinct nonzero `u8` tag (`1_u8..=10_u8`) for this port-contract check.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::BaselineProducerAndConsumer => 1_u8,
            Self::PriorAbsentApplyAndRestore => 2_u8,
            Self::PriorPresentPassthroughPreservation => 3_u8,
            Self::FinalizerAndPostFinalizeRevert => 4_u8,
            Self::FailClosedDriftRefusal => 5_u8,
            Self::ForceRestoreOverDrift => 6_u8,
            Self::IdempotentResumeByKeyReplay => 7_u8,
            Self::KeyPayloadMismatchAndRecovery => 8_u8,
            Self::LapsedLeaseReconciliation => 9_u8,
            Self::MultiScopeIsolation => 10_u8,
        }
    }

    /// Admits a canonical snake-case check spelling at a boundary.
    pub fn from_name(name: &str) -> RedirectPortContractCheckReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(RedirectSubstituteAdmissionError::UnrecognizedName {
            domain: RedirectSubstituteDomain::ContractCheck,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` tag (`1_u8..=10_u8`) at a boundary.
    pub fn from_tag(tag: u8) -> RedirectPortContractCheckReturn {
        for variant in Self::ALL {
            if variant.tag() == tag {
                return Ok(variant);
            }
        }
        Err(RedirectSubstituteAdmissionError::OutOfRangeTag {
            domain: RedirectSubstituteDomain::ContractCheck,
            tag,
        })
    }
}

impl TryFrom<&str> for RedirectPortContractCheck {
    type Error = RedirectSubstituteAdmissionError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::from_name(value)
    }
}

impl TryFrom<u8> for RedirectPortContractCheck {
    type Error = RedirectSubstituteAdmissionError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::from_tag(value)
    }
}
