//! Closed-set identifier constants (`ALL`), nonzero `wire_code`, canonical `name`, boundary admissions, `TryFrom`, and `default_recovery_action` for [`super`].

use firewall_port::error::FirewallRecoveryAction;

use super::interface::{
    WindowsFirewallComOperation, WindowsFirewallComOperationAdmissionReturn,
    WindowsFirewallErrorCauseKind, WindowsFirewallErrorCauseKindAdmissionReturn,
    WindowsFirewallErrorConstructionError, WindowsFirewallErrorDomain,
    WindowsFirewallErrorDomainAdmissionReturn, WindowsFirewallFailureKind,
    WindowsFirewallFailureKindAdmissionReturn,
};

fn admit_wire_code<T: Copy>(
    all: &[T],
    code: u8,
    domain: WindowsFirewallErrorDomain,
    wire_code_fn: fn(T) -> u8,
) -> Result<T, WindowsFirewallErrorConstructionError> {
    for &variant in all {
        if wire_code_fn(variant) == code {
            return Ok(variant);
        }
    }
    Err(WindowsFirewallErrorConstructionError::UnknownWireCode {
        domain,
        unrecognized_code: code,
    })
}

fn admit_name<T: Copy>(
    all: &[T],
    name: &str,
    domain: WindowsFirewallErrorDomain,
    name_fn: fn(T) -> &'static str,
) -> Result<T, WindowsFirewallErrorConstructionError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(WindowsFirewallErrorConstructionError::UnknownName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

impl WindowsFirewallErrorDomain {
    /// All [`WindowsFirewallErrorDomain`] variants in strictly ascending `wire_code` and `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::Domain,
        Self::FailureKind,
        Self::ComOperation,
        Self::CauseKind,
    ];

    /// Total nonzero wire code (`1..=4`; `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::FailureKind => 2_u8,
            Self::ComOperation => 3_u8,
            Self::CauseKind => 4_u8,
        }
    }

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::FailureKind => "failure_kind",
            Self::ComOperation => "com_operation",
            Self::CauseKind => "cause_kind",
        }
    }

    /// Boundary wire-code admission refusing `0_u8` and unrecognized codes.
    pub fn try_from_wire_code(code: u8) -> WindowsFirewallErrorDomainAdmissionReturn {
        admit_wire_code(
            &Self::ALL,
            code,
            WindowsFirewallErrorDomain::Domain,
            Self::wire_code,
        )
    }

    /// Boundary text admission refusing unrecognized spellings.
    pub fn try_from_name(name: &str) -> WindowsFirewallErrorDomainAdmissionReturn {
        admit_name(
            &Self::ALL,
            name,
            WindowsFirewallErrorDomain::Domain,
            Self::name,
        )
    }
}

impl TryFrom<u8> for WindowsFirewallErrorDomain {
    type Error = WindowsFirewallErrorConstructionError;

    fn try_from(value: u8) -> WindowsFirewallErrorDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl TryFrom<&str> for WindowsFirewallErrorDomain {
    type Error = WindowsFirewallErrorConstructionError;

    fn try_from(value: &str) -> WindowsFirewallErrorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl WindowsFirewallComOperation {
    /// All [`WindowsFirewallComOperation`] variants in strictly ascending `wire_code` and `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::InitializePolicy2,
        Self::EnumerateRules,
        Self::AddRule,
        Self::RemoveRule,
        Self::QueryRule,
        Self::VerifyProfileState,
    ];

    /// Total nonzero wire code (`1..=6`; `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::InitializePolicy2 => 1_u8,
            Self::EnumerateRules => 2_u8,
            Self::AddRule => 3_u8,
            Self::RemoveRule => 4_u8,
            Self::QueryRule => 5_u8,
            Self::VerifyProfileState => 6_u8,
        }
    }

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InitializePolicy2 => "initialize_policy2",
            Self::EnumerateRules => "enumerate_rules",
            Self::AddRule => "add_rule",
            Self::RemoveRule => "remove_rule",
            Self::QueryRule => "query_rule",
            Self::VerifyProfileState => "verify_profile_state",
        }
    }

    /// Boundary wire-code admission refusing `0_u8` and unrecognized codes.
    pub fn try_from_wire_code(code: u8) -> WindowsFirewallComOperationAdmissionReturn {
        admit_wire_code(
            &Self::ALL,
            code,
            WindowsFirewallErrorDomain::ComOperation,
            Self::wire_code,
        )
    }

    /// Boundary text admission refusing unrecognized spellings.
    pub fn try_from_name(name: &str) -> WindowsFirewallComOperationAdmissionReturn {
        admit_name(
            &Self::ALL,
            name,
            WindowsFirewallErrorDomain::ComOperation,
            Self::name,
        )
    }
}

impl TryFrom<u8> for WindowsFirewallComOperation {
    type Error = WindowsFirewallErrorConstructionError;

    fn try_from(value: u8) -> WindowsFirewallComOperationAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl TryFrom<&str> for WindowsFirewallComOperation {
    type Error = WindowsFirewallErrorConstructionError;

    fn try_from(value: &str) -> WindowsFirewallComOperationAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl WindowsFirewallFailureKind {
    /// All [`WindowsFirewallFailureKind`] variants in strictly ascending `wire_code` and `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::ConsentDeniedByOperator,
        Self::ElevationRequired,
        Self::ProfilePolicyDisabled,
        Self::RuleEnvelopeViolation,
        Self::ComServiceUnavailable,
        Self::CallDeadlineElapsed,
        Self::RuleStateDriftObserved,
        Self::ComApiFault,
    ];

    /// Total nonzero wire code (`1..=8`; `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ConsentDeniedByOperator => 1_u8,
            Self::ElevationRequired => 2_u8,
            Self::ProfilePolicyDisabled => 3_u8,
            Self::RuleEnvelopeViolation => 4_u8,
            Self::ComServiceUnavailable => 5_u8,
            Self::CallDeadlineElapsed => 6_u8,
            Self::RuleStateDriftObserved => 7_u8,
            Self::ComApiFault => 8_u8,
        }
    }

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ConsentDeniedByOperator => "consent_denied_by_operator",
            Self::ElevationRequired => "elevation_required",
            Self::ProfilePolicyDisabled => "profile_policy_disabled",
            Self::RuleEnvelopeViolation => "rule_envelope_violation",
            Self::ComServiceUnavailable => "com_service_unavailable",
            Self::CallDeadlineElapsed => "call_deadline_elapsed",
            Self::RuleStateDriftObserved => "rule_state_drift_observed",
            Self::ComApiFault => "com_api_fault",
        }
    }

    /// Boundary wire-code admission refusing `0_u8` and unrecognized codes.
    pub fn try_from_wire_code(code: u8) -> WindowsFirewallFailureKindAdmissionReturn {
        admit_wire_code(
            &Self::ALL,
            code,
            WindowsFirewallErrorDomain::FailureKind,
            Self::wire_code,
        )
    }

    /// Boundary text admission refusing unrecognized spellings.
    pub fn try_from_name(name: &str) -> WindowsFirewallFailureKindAdmissionReturn {
        admit_name(
            &Self::ALL,
            name,
            WindowsFirewallErrorDomain::FailureKind,
            Self::name,
        )
    }

    /// Maps this local failure kind to its deterministic, consent-preserving [`FirewallRecoveryAction`] (`SI-19`, `ST-06`, `XA-04@v2`).
    #[must_use]
    pub const fn default_recovery_action(self) -> FirewallRecoveryAction {
        match self {
            Self::ConsentDeniedByOperator
            | Self::ElevationRequired
            | Self::ProfilePolicyDisabled
            | Self::RuleEnvelopeViolation => FirewallRecoveryAction::ReverifyConsentedRuleInput,
            Self::ComServiceUnavailable | Self::ComApiFault => {
                FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs
            }
            Self::CallDeadlineElapsed => FirewallRecoveryAction::AwaitActiveLeaseOrReconcile,
            Self::RuleStateDriftObserved => {
                FirewallRecoveryAction::InspectSettledOutcomeOrCompensate
            }
        }
    }
}

impl TryFrom<u8> for WindowsFirewallFailureKind {
    type Error = WindowsFirewallErrorConstructionError;

    fn try_from(value: u8) -> WindowsFirewallFailureKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl TryFrom<&str> for WindowsFirewallFailureKind {
    type Error = WindowsFirewallErrorConstructionError;

    fn try_from(value: &str) -> WindowsFirewallFailureKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl WindowsFirewallErrorCauseKind {
    /// All [`WindowsFirewallErrorCauseKind`] variants in strictly ascending `wire_code` and `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::LocalFailure,
        Self::FirewallDeclaration,
        Self::IdempotencyStore,
    ];

    /// Total nonzero wire code (`1..=3`; `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::LocalFailure => 1_u8,
            Self::FirewallDeclaration => 2_u8,
            Self::IdempotencyStore => 3_u8,
        }
    }

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LocalFailure => "local_failure",
            Self::FirewallDeclaration => "firewall_declaration",
            Self::IdempotencyStore => "idempotency_store",
        }
    }

    /// Boundary wire-code admission refusing `0_u8` and unrecognized codes.
    pub fn try_from_wire_code(code: u8) -> WindowsFirewallErrorCauseKindAdmissionReturn {
        admit_wire_code(
            &Self::ALL,
            code,
            WindowsFirewallErrorDomain::CauseKind,
            Self::wire_code,
        )
    }

    /// Boundary text admission refusing unrecognized spellings.
    pub fn try_from_name(name: &str) -> WindowsFirewallErrorCauseKindAdmissionReturn {
        admit_name(
            &Self::ALL,
            name,
            WindowsFirewallErrorDomain::CauseKind,
            Self::name,
        )
    }
}

impl TryFrom<u8> for WindowsFirewallErrorCauseKind {
    type Error = WindowsFirewallErrorConstructionError;

    fn try_from(value: u8) -> WindowsFirewallErrorCauseKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl TryFrom<&str> for WindowsFirewallErrorCauseKind {
    type Error = WindowsFirewallErrorConstructionError;

    fn try_from(value: &str) -> WindowsFirewallErrorCauseKindAdmissionReturn {
        Self::try_from_name(value)
    }
}
