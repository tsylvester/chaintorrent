//! Closed-set `ALL`/`name`/`Display`, [`LifecycleSubstituteInstanceId`] constructors, and poison-recovering mutex helper for [`super`].

use std::fmt::{Display, Formatter};
use std::num::NonZeroU64;
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::interface_errors::{
    LifecycleSubstituteInstanceIdTryNewReturn, LifecycleSubstituteSetupError,
};
use super::interface_identifiers_and_errors::{
    LifecyclePortContractCheck, LifecyclePortContractFaultMode, LifecycleSubstituteInstanceId,
    LifecycleSubstituteInstanceIdConstructorParams, LifecycleSubstituteInstanceIdFromNonZeroParams,
    LifecycleSubstituteState,
};
use super::interface_substitute::SubstituteHostState;

pub(super) fn lock_state(
    mutex: &Mutex<SubstituteHostState>,
) -> MutexGuard<'_, SubstituteHostState> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl LifecycleSubstituteState {
    /// Complete closed member set in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::Healthy,
        Self::PreCustodySupervisorUnavailable,
        Self::PreCustodyDeadlineExceeded,
        Self::PreCustodyPrivilegeRefused,
        Self::StrictInstalledUnitPrerequisite,
        Self::PostCustodyCrashBeforeEffect,
        Self::PostEffectCrashBeforeSettle,
        Self::SettledPostEffectVerificationFailed,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this substitute state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::PreCustodySupervisorUnavailable => "pre_custody_supervisor_unavailable",
            Self::PreCustodyDeadlineExceeded => "pre_custody_deadline_exceeded",
            Self::PreCustodyPrivilegeRefused => "pre_custody_privilege_refused",
            Self::StrictInstalledUnitPrerequisite => "strict_installed_unit_prerequisite",
            Self::PostCustodyCrashBeforeEffect => "post_custody_crash_before_effect",
            Self::PostEffectCrashBeforeSettle => "post_effect_crash_before_settle",
            Self::SettledPostEffectVerificationFailed => "settled_post_effect_verification_failed",
        }
    }
}

impl Display for LifecycleSubstituteState {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl LifecyclePortContractFaultMode {
    /// Complete closed member set in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::Normal,
        Self::SupervisorUnavailableBeforeCustody,
        Self::PrivilegeRefusedBeforeCustody,
        Self::StrictPrerequisiteBeforeEffect,
        Self::CrashAfterCustodyBeforeEffect,
        Self::CrashAfterEffectBeforeSettle,
        Self::VerificationFailedAfterSettle,
        Self::WedgedFailedRuntimeForEscalation,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this fault mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::SupervisorUnavailableBeforeCustody => "supervisor_unavailable_before_custody",
            Self::PrivilegeRefusedBeforeCustody => "privilege_refused_before_custody",
            Self::StrictPrerequisiteBeforeEffect => "strict_prerequisite_before_effect",
            Self::CrashAfterCustodyBeforeEffect => "crash_after_custody_before_effect",
            Self::CrashAfterEffectBeforeSettle => "crash_after_effect_before_settle",
            Self::VerificationFailedAfterSettle => "verification_failed_after_settle",
            Self::WedgedFailedRuntimeForEscalation => "wedged_failed_runtime_for_escalation",
        }
    }
}

impl Display for LifecyclePortContractFaultMode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl LifecyclePortContractCheck {
    /// Complete closed member set in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 10] = [
        Self::RegisteredSubjectAndParameterBounds,
        Self::BaselineProducerAndConsumerConformance,
        Self::SingleInstanceLockContentionAndTtlExpiry,
        Self::CompensableServiceInstallAndFinalizeTransition,
        Self::CompensableServiceInstallAndCompensateRollback,
        Self::ResumableServiceLifecycleAndRebootEnablement,
        Self::IdempotentReplayKeyMismatchAndLiveLeaseConflict,
        Self::PreCustodyAndStrictPrerequisiteSingleUseRecovery,
        Self::LapsedLeaseReconciliationHostAppliedAndResumed,
        Self::LapsedLeaseReconciliationConflictAndEscalation,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this contract check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RegisteredSubjectAndParameterBounds => "registered_subject_and_parameter_bounds",
            Self::BaselineProducerAndConsumerConformance => {
                "baseline_producer_and_consumer_conformance"
            }
            Self::SingleInstanceLockContentionAndTtlExpiry => {
                "single_instance_lock_contention_and_ttl_expiry"
            }
            Self::CompensableServiceInstallAndFinalizeTransition => {
                "compensable_service_install_and_finalize_transition"
            }
            Self::CompensableServiceInstallAndCompensateRollback => {
                "compensable_service_install_and_compensate_rollback"
            }
            Self::ResumableServiceLifecycleAndRebootEnablement => {
                "resumable_service_lifecycle_and_reboot_enablement"
            }
            Self::IdempotentReplayKeyMismatchAndLiveLeaseConflict => {
                "idempotent_replay_key_mismatch_and_live_lease_conflict"
            }
            Self::PreCustodyAndStrictPrerequisiteSingleUseRecovery => {
                "pre_custody_and_strict_prerequisite_single_use_recovery"
            }
            Self::LapsedLeaseReconciliationHostAppliedAndResumed => {
                "lapsed_lease_reconciliation_host_applied_and_resumed"
            }
            Self::LapsedLeaseReconciliationConflictAndEscalation => {
                "lapsed_lease_reconciliation_conflict_and_escalation"
            }
        }
    }
}

impl Display for LifecyclePortContractCheck {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl LifecycleSubstituteInstanceId {
    /// Constructs the initial peer-instance identifier (`1_u64`) infallibly.
    #[must_use]
    pub const fn initial() -> Self {
        Self {
            id: NonZeroU64::MIN,
        }
    }

    /// Constructs a peer-instance identifier infallibly from a validated [`NonZeroU64`].
    #[must_use]
    pub const fn from_nonzero(params: LifecycleSubstituteInstanceIdFromNonZeroParams) -> Self {
        Self { id: params.id }
    }

    /// Validates a raw `u64` peer-instance identifier at a boundary, refusing `0_u64`.
    pub const fn try_new(
        params: LifecycleSubstituteInstanceIdConstructorParams,
    ) -> LifecycleSubstituteInstanceIdTryNewReturn {
        match NonZeroU64::new(params.raw_id) {
            Some(id) => Ok(Self { id }),
            None => Err(LifecycleSubstituteSetupError::ZeroInstanceIdentifier),
        }
    }

    /// Returns the underlying nonzero `u64` peer-instance identifier.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.id.get()
    }
}

impl Display for LifecycleSubstituteInstanceId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.get())
    }
}
