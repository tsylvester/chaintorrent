//! Closed-set identifier tables, canonical spellings, boundary text admissions, narrowed OS failure-kind widening, and [`LinuxFirewallOsDetail`] construction and getters for [`super`].

use firewall_port::declaration::FirewallOperationKind;

use super::interface::{
    LinuxFirewallBackendKind, LinuxFirewallBackendKindAdmissionReturn,
    LinuxFirewallErrorConstructionError, LinuxFirewallErrorDomain,
    LinuxFirewallErrorDomainAdmissionReturn, LinuxFirewallFailureKind,
    LinuxFirewallFailureKindAdmissionReturn, LinuxFirewallOsDetail, LinuxFirewallOsDetailParams,
    LinuxFirewallOsFailureCategory, LinuxFirewallOsFailureCategoryAdmissionReturn,
    LinuxFirewallPostCustodyOsFailureKind, LinuxFirewallPostCustodyOsFailureKindAdmissionReturn,
    LinuxFirewallPreEffectOsFailureKind, LinuxFirewallPreEffectOsFailureKindAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    domain: LinuxFirewallErrorDomain,
    name_of: fn(T) -> &'static str,
    candidate: &str,
) -> Result<T, LinuxFirewallErrorConstructionError> {
    for &variant in all {
        if name_of(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(LinuxFirewallErrorConstructionError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

impl LinuxFirewallErrorDomain {
    /// Complete closed set of [`LinuxFirewallErrorDomain`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 6] = [
        Self::Domain,
        Self::BackendKind,
        Self::FailureKind,
        Self::PreEffectOsFailureKind,
        Self::PostCustodyOsFailureKind,
        Self::OsFailureCategory,
    ];

    /// Returns the canonical lowercase snake-case spelling of this error domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::BackendKind => "backend_kind",
            Self::FailureKind => "failure_kind",
            Self::PreEffectOsFailureKind => "pre_effect_os_failure_kind",
            Self::PostCustodyOsFailureKind => "post_custody_os_failure_kind",
            Self::OsFailureCategory => "os_failure_category",
        }
    }

    /// Admits a canonical lowercase snake-case spelling or fails closed with [`LinuxFirewallErrorConstructionError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> LinuxFirewallErrorDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::Domain, Self::name, name)
    }
}

impl TryFrom<&str> for LinuxFirewallErrorDomain {
    type Error = LinuxFirewallErrorConstructionError;

    fn try_from(value: &str) -> LinuxFirewallErrorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl LinuxFirewallBackendKind {
    /// Complete closed set of [`LinuxFirewallBackendKind`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 2] = [Self::Nftables, Self::Ufw];

    /// Returns the canonical lowercase snake-case spelling of this Linux firewall backend kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Nftables => "nftables",
            Self::Ufw => "ufw",
        }
    }

    /// Admits a canonical lowercase snake-case spelling or fails closed with [`LinuxFirewallErrorConstructionError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> LinuxFirewallBackendKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            LinuxFirewallErrorDomain::BackendKind,
            Self::name,
            name,
        )
    }
}

impl TryFrom<&str> for LinuxFirewallBackendKind {
    type Error = LinuxFirewallErrorConstructionError;

    fn try_from(value: &str) -> LinuxFirewallBackendKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl LinuxFirewallFailureKind {
    /// Complete closed set of [`LinuxFirewallFailureKind`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 9] = [
        Self::DeclarationRefusal,
        Self::FirewallDeclarationRefusal,
        Self::IdempotencyStoreFailure,
        Self::ConsentDenied,
        Self::PrivilegeEscalationRefused,
        Self::BackendUnavailable,
        Self::RuleOperationTimeout,
        Self::BackendCommandRejected,
        Self::RuleStateAmbiguous,
    ];

    /// Returns the canonical lowercase snake-case spelling of this Linux firewall failure kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeclarationRefusal => "declaration_refusal",
            Self::FirewallDeclarationRefusal => "firewall_declaration_refusal",
            Self::IdempotencyStoreFailure => "idempotency_store_failure",
            Self::ConsentDenied => "consent_denied",
            Self::PrivilegeEscalationRefused => "privilege_escalation_refused",
            Self::BackendUnavailable => "backend_unavailable",
            Self::RuleOperationTimeout => "rule_operation_timeout",
            Self::BackendCommandRejected => "backend_command_rejected",
            Self::RuleStateAmbiguous => "rule_state_ambiguous",
        }
    }

    /// Admits a canonical lowercase snake-case spelling or fails closed with [`LinuxFirewallErrorConstructionError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> LinuxFirewallFailureKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            LinuxFirewallErrorDomain::FailureKind,
            Self::name,
            name,
        )
    }
}

impl TryFrom<&str> for LinuxFirewallFailureKind {
    type Error = LinuxFirewallErrorConstructionError;

    fn try_from(value: &str) -> LinuxFirewallFailureKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl LinuxFirewallPreEffectOsFailureKind {
    /// Complete closed set of [`LinuxFirewallPreEffectOsFailureKind`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 5] = [
        Self::ConsentDenied,
        Self::PrivilegeEscalationRefused,
        Self::BackendUnavailable,
        Self::RuleOperationTimeout,
        Self::BackendCommandRejected,
    ];

    /// Returns the canonical lowercase snake-case spelling matching [`LinuxFirewallFailureKind::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ConsentDenied => "consent_denied",
            Self::PrivilegeEscalationRefused => "privilege_escalation_refused",
            Self::BackendUnavailable => "backend_unavailable",
            Self::RuleOperationTimeout => "rule_operation_timeout",
            Self::BackendCommandRejected => "backend_command_rejected",
        }
    }

    /// Admits a canonical lowercase snake-case spelling or fails closed with [`LinuxFirewallErrorConstructionError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> LinuxFirewallPreEffectOsFailureKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            LinuxFirewallErrorDomain::PreEffectOsFailureKind,
            Self::name,
            name,
        )
    }

    /// Widens this narrowed pre-effect OS failure kind into [`LinuxFirewallFailureKind`] preserving spelling identity.
    #[must_use]
    pub const fn into_failure_kind(self) -> LinuxFirewallFailureKind {
        match self {
            Self::ConsentDenied => LinuxFirewallFailureKind::ConsentDenied,
            Self::PrivilegeEscalationRefused => {
                LinuxFirewallFailureKind::PrivilegeEscalationRefused
            }
            Self::BackendUnavailable => LinuxFirewallFailureKind::BackendUnavailable,
            Self::RuleOperationTimeout => LinuxFirewallFailureKind::RuleOperationTimeout,
            Self::BackendCommandRejected => LinuxFirewallFailureKind::BackendCommandRejected,
        }
    }
}

impl TryFrom<&str> for LinuxFirewallPreEffectOsFailureKind {
    type Error = LinuxFirewallErrorConstructionError;

    fn try_from(value: &str) -> LinuxFirewallPreEffectOsFailureKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl LinuxFirewallPostCustodyOsFailureKind {
    /// Complete closed set of [`LinuxFirewallPostCustodyOsFailureKind`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 3] = [
        Self::RuleOperationTimeout,
        Self::BackendCommandRejected,
        Self::RuleStateAmbiguous,
    ];

    /// Returns the canonical lowercase snake-case spelling matching [`LinuxFirewallFailureKind::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RuleOperationTimeout => "rule_operation_timeout",
            Self::BackendCommandRejected => "backend_command_rejected",
            Self::RuleStateAmbiguous => "rule_state_ambiguous",
        }
    }

    /// Admits a canonical lowercase snake-case spelling or fails closed with [`LinuxFirewallErrorConstructionError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> LinuxFirewallPostCustodyOsFailureKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            LinuxFirewallErrorDomain::PostCustodyOsFailureKind,
            Self::name,
            name,
        )
    }

    /// Widens this narrowed post-custody OS failure kind into [`LinuxFirewallFailureKind`] preserving spelling identity.
    #[must_use]
    pub const fn into_failure_kind(self) -> LinuxFirewallFailureKind {
        match self {
            Self::RuleOperationTimeout => LinuxFirewallFailureKind::RuleOperationTimeout,
            Self::BackendCommandRejected => LinuxFirewallFailureKind::BackendCommandRejected,
            Self::RuleStateAmbiguous => LinuxFirewallFailureKind::RuleStateAmbiguous,
        }
    }
}

impl TryFrom<&str> for LinuxFirewallPostCustodyOsFailureKind {
    type Error = LinuxFirewallErrorConstructionError;

    fn try_from(value: &str) -> LinuxFirewallPostCustodyOsFailureKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl LinuxFirewallOsFailureCategory {
    /// Complete closed set of [`LinuxFirewallOsFailureCategory`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 8] = [
        Self::PermissionDenied,
        Self::PolkitConsentRefused,
        Self::BinaryOrNetlinkUnavailable,
        Self::ChainOrTableMissing,
        Self::RuleConflictOrNotFound,
        Self::DeadlineExceeded,
        Self::ProtocolOrParseError,
        Self::PostMutationVerificationUncertain,
    ];

    /// Returns the canonical lowercase snake-case spelling of this confined OS failure category.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PermissionDenied => "permission_denied",
            Self::PolkitConsentRefused => "polkit_consent_refused",
            Self::BinaryOrNetlinkUnavailable => "binary_or_netlink_unavailable",
            Self::ChainOrTableMissing => "chain_or_table_missing",
            Self::RuleConflictOrNotFound => "rule_conflict_or_not_found",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::ProtocolOrParseError => "protocol_or_parse_error",
            Self::PostMutationVerificationUncertain => "post_mutation_verification_uncertain",
        }
    }

    /// Admits a canonical lowercase snake-case spelling or fails closed with [`LinuxFirewallErrorConstructionError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> LinuxFirewallOsFailureCategoryAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            LinuxFirewallErrorDomain::OsFailureCategory,
            Self::name,
            name,
        )
    }
}

impl TryFrom<&str> for LinuxFirewallOsFailureCategory {
    type Error = LinuxFirewallErrorConstructionError;

    fn try_from(value: &str) -> LinuxFirewallOsFailureCategoryAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl LinuxFirewallOsDetail {
    /// Infallibly seals confined secret-free Linux OS diagnostic fields into [`LinuxFirewallOsDetail`].
    #[must_use]
    pub const fn from_parts(params: LinuxFirewallOsDetailParams) -> Self {
        Self {
            backend: params.backend,
            operation: params.operation,
            category: params.category,
            os_errno: params.os_errno,
            exit_status: params.exit_status,
        }
    }

    /// Returns the Linux host firewall backend kind.
    #[must_use]
    pub const fn backend(self) -> LinuxFirewallBackendKind {
        self.backend
    }

    /// Returns the host firewall operation kind under execution.
    #[must_use]
    pub const fn operation(self) -> FirewallOperationKind {
        self.operation
    }

    /// Returns the confined Linux OS failure category.
    #[must_use]
    pub const fn category(self) -> LinuxFirewallOsFailureCategory {
        self.category
    }

    /// Returns the optional confined numeric POSIX `errno`.
    #[must_use]
    pub const fn os_errno(self) -> Option<i32> {
        self.os_errno
    }

    /// Returns the optional confined numeric subprocess exit status.
    #[must_use]
    pub const fn exit_status(self) -> Option<i32> {
        self.exit_status
    }
}
