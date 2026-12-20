//! Closed reconcile identifier `ALL`, `name`, `wire_code`, `try_from_name`, `try_from_wire_code`, `TryFrom`, and `requires_operator_escalation` implementations for [`super`].

use super::interface_error::FilesystemReconcileContextError;
use super::interface_identifiers::{
    FilesystemNoEffectSettlementPolicy, FilesystemNoEffectSettlementPolicyReconcileAdmissionReturn,
    FilesystemReconcileDisposition, FilesystemReconcileDispositionReconcileAdmissionReturn,
    FilesystemReconcileDomain, FilesystemReconcileDomainReconcileAdmissionReturn,
    FilesystemReconcileOutcomeKind, FilesystemReconcileOutcomeKindReconcileAdmissionReturn,
    FilesystemTargetProbeState, FilesystemTargetProbeStateReconcileAdmissionReturn,
    InternalReconcileIdentifierAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    domain: FilesystemReconcileDomain,
    all: &[T],
    name_of: fn(T) -> &'static str,
    name: &str,
) -> InternalReconcileIdentifierAdmissionReturn<T> {
    for &variant in all {
        if name_of(variant) == name {
            return Ok(variant);
        }
    }
    Err(FilesystemReconcileContextError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    domain: FilesystemReconcileDomain,
    all: &[T],
    code_of: fn(T) -> u8,
    wire_code: u8,
) -> InternalReconcileIdentifierAdmissionReturn<T> {
    for &variant in all {
        if code_of(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(FilesystemReconcileContextError::UnknownWireCode { domain, wire_code })
}

impl FilesystemReconcileDomain {
    /// Complete closed set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::NoEffectPolicy,
        Self::OutcomeFlavor,
        Self::FailureDisposition,
        Self::TargetObservation,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::NoEffectPolicy => "no_effect_policy",
            Self::OutcomeFlavor => "outcome_flavor",
            Self::FailureDisposition => "failure_disposition",
            Self::TargetObservation => "target_observation",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`, `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::NoEffectPolicy => 2_u8,
            Self::OutcomeFlavor => 3_u8,
            Self::FailureDisposition => 4_u8,
            Self::TargetObservation => 5_u8,
        }
    }

    /// Fail-closed boundary admission from canonical lowercase snake-case text.
    pub fn try_from_name(name: &str) -> FilesystemReconcileDomainReconcileAdmissionReturn {
        admit_by_name(Self::Domain, &Self::ALL, Self::name, name)
    }

    /// Fail-closed boundary admission from nonzero `u8` wire code.
    pub fn try_from_wire_code(wire_code: u8) -> FilesystemReconcileDomainReconcileAdmissionReturn {
        admit_by_wire_code(Self::Domain, &Self::ALL, Self::wire_code, wire_code)
    }
}

impl TryFrom<&str> for FilesystemReconcileDomain {
    type Error = FilesystemReconcileContextError;

    fn try_from(value: &str) -> FilesystemReconcileDomainReconcileAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemReconcileDomain {
    type Error = FilesystemReconcileContextError;

    fn try_from(value: u8) -> FilesystemReconcileDomainReconcileAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FilesystemNoEffectSettlementPolicy {
    /// Complete closed set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [
        Self::RetainInFlightForRetryOrEscalation,
        Self::SettleObservedNoEffectOnValueRefusal,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RetainInFlightForRetryOrEscalation => "retain_in_flight_for_retry_or_escalation",
            Self::SettleObservedNoEffectOnValueRefusal => {
                "settle_observed_no_effect_on_value_refusal"
            }
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`, `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RetainInFlightForRetryOrEscalation => 1_u8,
            Self::SettleObservedNoEffectOnValueRefusal => 2_u8,
        }
    }

    /// Fail-closed boundary admission from canonical lowercase snake-case text.
    pub fn try_from_name(name: &str) -> FilesystemNoEffectSettlementPolicyReconcileAdmissionReturn {
        admit_by_name(
            FilesystemReconcileDomain::NoEffectPolicy,
            &Self::ALL,
            Self::name,
            name,
        )
    }

    /// Fail-closed boundary admission from nonzero `u8` wire code.
    pub fn try_from_wire_code(
        wire_code: u8,
    ) -> FilesystemNoEffectSettlementPolicyReconcileAdmissionReturn {
        admit_by_wire_code(
            FilesystemReconcileDomain::NoEffectPolicy,
            &Self::ALL,
            Self::wire_code,
            wire_code,
        )
    }
}

impl TryFrom<&str> for FilesystemNoEffectSettlementPolicy {
    type Error = FilesystemReconcileContextError;

    fn try_from(value: &str) -> FilesystemNoEffectSettlementPolicyReconcileAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemNoEffectSettlementPolicy {
    type Error = FilesystemReconcileContextError;

    fn try_from(value: u8) -> FilesystemNoEffectSettlementPolicyReconcileAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FilesystemReconcileOutcomeKind {
    /// Complete closed set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 3] = [
        Self::AlreadySettledReplay,
        Self::ReconciledCommitted,
        Self::SettledNoEffect,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AlreadySettledReplay => "already_settled_replay",
            Self::ReconciledCommitted => "reconciled_committed",
            Self::SettledNoEffect => "settled_no_effect",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`, `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AlreadySettledReplay => 1_u8,
            Self::ReconciledCommitted => 2_u8,
            Self::SettledNoEffect => 3_u8,
        }
    }

    /// Fail-closed boundary admission from canonical lowercase snake-case text.
    pub fn try_from_name(name: &str) -> FilesystemReconcileOutcomeKindReconcileAdmissionReturn {
        admit_by_name(
            FilesystemReconcileDomain::OutcomeFlavor,
            &Self::ALL,
            Self::name,
            name,
        )
    }

    /// Fail-closed boundary admission from nonzero `u8` wire code.
    pub fn try_from_wire_code(
        wire_code: u8,
    ) -> FilesystemReconcileOutcomeKindReconcileAdmissionReturn {
        admit_by_wire_code(
            FilesystemReconcileDomain::OutcomeFlavor,
            &Self::ALL,
            Self::wire_code,
            wire_code,
        )
    }
}

impl TryFrom<&str> for FilesystemReconcileOutcomeKind {
    type Error = FilesystemReconcileContextError;

    fn try_from(value: &str) -> FilesystemReconcileOutcomeKindReconcileAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemReconcileOutcomeKind {
    type Error = FilesystemReconcileContextError;

    fn try_from(value: u8) -> FilesystemReconcileOutcomeKindReconcileAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FilesystemReconcileDisposition {
    /// Complete closed set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::PreReclamationRefusal,
        Self::ActiveLeaseConflict,
        Self::RetryableTransient,
        Self::UnresolvableEscalationRequired,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PreReclamationRefusal => "pre_reclamation_refusal",
            Self::ActiveLeaseConflict => "active_lease_conflict",
            Self::RetryableTransient => "retryable_transient",
            Self::UnresolvableEscalationRequired => "unresolvable_escalation_required",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`, `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PreReclamationRefusal => 1_u8,
            Self::ActiveLeaseConflict => 2_u8,
            Self::RetryableTransient => 3_u8,
            Self::UnresolvableEscalationRequired => 4_u8,
        }
    }

    /// Returns `true` solely on [`Self::UnresolvableEscalationRequired`] so completers route unresolvable lapsed records to operator escalation without inspecting text.
    #[must_use]
    pub const fn requires_operator_escalation(self) -> bool {
        match self {
            Self::PreReclamationRefusal | Self::ActiveLeaseConflict | Self::RetryableTransient => {
                false
            }
            Self::UnresolvableEscalationRequired => true,
        }
    }

    /// Fail-closed boundary admission from canonical lowercase snake-case text.
    pub fn try_from_name(name: &str) -> FilesystemReconcileDispositionReconcileAdmissionReturn {
        admit_by_name(
            FilesystemReconcileDomain::FailureDisposition,
            &Self::ALL,
            Self::name,
            name,
        )
    }

    /// Fail-closed boundary admission from nonzero `u8` wire code.
    pub fn try_from_wire_code(
        wire_code: u8,
    ) -> FilesystemReconcileDispositionReconcileAdmissionReturn {
        admit_by_wire_code(
            FilesystemReconcileDomain::FailureDisposition,
            &Self::ALL,
            Self::wire_code,
            wire_code,
        )
    }
}

impl TryFrom<&str> for FilesystemReconcileDisposition {
    type Error = FilesystemReconcileContextError;

    fn try_from(value: &str) -> FilesystemReconcileDispositionReconcileAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemReconcileDisposition {
    type Error = FilesystemReconcileContextError;

    fn try_from(value: u8) -> FilesystemReconcileDispositionReconcileAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FilesystemTargetProbeState {
    /// Complete closed set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 3] = [Self::NotProbed, Self::ObservedAbsent, Self::ObservedPresent];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NotProbed => "not_probed",
            Self::ObservedAbsent => "observed_absent",
            Self::ObservedPresent => "observed_present",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`, `0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::NotProbed => 1_u8,
            Self::ObservedAbsent => 2_u8,
            Self::ObservedPresent => 3_u8,
        }
    }

    /// Fail-closed boundary admission from canonical lowercase snake-case text.
    pub fn try_from_name(name: &str) -> FilesystemTargetProbeStateReconcileAdmissionReturn {
        admit_by_name(
            FilesystemReconcileDomain::TargetObservation,
            &Self::ALL,
            Self::name,
            name,
        )
    }

    /// Fail-closed boundary admission from nonzero `u8` wire code.
    pub fn try_from_wire_code(wire_code: u8) -> FilesystemTargetProbeStateReconcileAdmissionReturn {
        admit_by_wire_code(
            FilesystemReconcileDomain::TargetObservation,
            &Self::ALL,
            Self::wire_code,
            wire_code,
        )
    }
}

impl TryFrom<&str> for FilesystemTargetProbeState {
    type Error = FilesystemReconcileContextError;

    fn try_from(value: &str) -> FilesystemTargetProbeStateReconcileAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemTargetProbeState {
    type Error = FilesystemReconcileContextError;

    fn try_from(value: u8) -> FilesystemTargetProbeStateReconcileAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
