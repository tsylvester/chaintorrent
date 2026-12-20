//! Closed identifier implementations (`ALL`, `name`, `wire_code`, `try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, `TryFrom<u8>`, scope/profile/job-state projections) for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use super::interface::{
    EscalationCrashRepetition, EscalationCrashRepetitionAdmissionReturn,
    EscalationInheritedProperty, EscalationInheritedPropertyAdmissionReturn,
    EscalationProtocolProfile, EscalationProtocolProfileAdmissionReturn, OperatorEscalationDomain,
    OperatorEscalationDomainAdmissionReturn, OperatorEscalationEncodingVersion,
    OperatorEscalationEncodingVersionAdmissionReturn, OperatorEscalationFinalityMode,
    OperatorEscalationFinalityModeAdmissionReturn, OperatorEscalationIdentifier,
    OperatorEscalationIdentifierAdmissionReturn, OperatorEscalationIncidentKind,
    OperatorEscalationIncidentKindAdmissionReturn, OperatorEscalationInnerDependencyKind,
    OperatorEscalationInnerDependencyKindAdmissionReturn, OperatorEscalationInputSlot,
    OperatorEscalationInputSlotAdmissionReturn,
};
use super::interface_error::OperatorEscalationDeclarationError;

macro_rules! impl_closed_identifier_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text into its owning closed identifier by scanning [`Self::ALL`].
            pub fn try_from_name(name: &str) -> $ret {
                for candidate in Self::ALL {
                    if candidate.name() == name {
                        return Ok(candidate);
                    }
                }
                Err(OperatorEscalationDeclarationError::UnknownIdentifierName {
                    domain: $domain,
                    unrecognized_name: name.to_owned(),
                })
            }

            /// Admits a boundary `u8` wire code into its owning closed identifier by scanning [`Self::ALL`].
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                for candidate in Self::ALL {
                    if candidate.wire_code() == wire_code {
                        return Ok(candidate);
                    }
                }
                Err(OperatorEscalationDeclarationError::UnknownWireCode {
                    domain: $domain,
                    wire_code,
                })
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = OperatorEscalationDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = OperatorEscalationDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl OperatorEscalationDomain {
    /// All closed [`OperatorEscalationDomain`] variants in canonical ascending `Ord` and `wire_code` (`1_u8..=18_u8`) order.
    pub const ALL: [Self; 18] = [
        Self::Domain,
        Self::EncodingVersion,
        Self::MemberIdentifier,
        Self::InputSlot,
        Self::FinalityMode,
        Self::CrashRepetition,
        Self::IncidentKind,
        Self::ProtocolProfile,
        Self::InheritedProperty,
        Self::EscalatedCapability,
        Self::DegradedDependency,
        Self::CompatibilityStatus,
        Self::DurableJobState,
        Self::RecoveryAction,
        Self::RecordDisposition,
        Self::AlertForm,
        Self::ReceiptForm,
        Self::InnerDependency,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::EncodingVersion => "encoding_version",
            Self::MemberIdentifier => "member_identifier",
            Self::InputSlot => "input_slot",
            Self::FinalityMode => "finality_mode",
            Self::CrashRepetition => "crash_repetition",
            Self::IncidentKind => "incident_kind",
            Self::ProtocolProfile => "protocol_profile",
            Self::InheritedProperty => "inherited_property",
            Self::EscalatedCapability => "escalated_capability",
            Self::DegradedDependency => "degraded_dependency",
            Self::CompatibilityStatus => "compatibility_status",
            Self::DurableJobState => "durable_job_state",
            Self::RecoveryAction => "recovery_action",
            Self::RecordDisposition => "record_disposition",
            Self::AlertForm => "alert_form",
            Self::ReceiptForm => "receipt_form",
            Self::InnerDependency => "inner_dependency",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=18_u8`) for this domain.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::EncodingVersion => 2_u8,
            Self::MemberIdentifier => 3_u8,
            Self::InputSlot => 4_u8,
            Self::FinalityMode => 5_u8,
            Self::CrashRepetition => 6_u8,
            Self::IncidentKind => 7_u8,
            Self::ProtocolProfile => 8_u8,
            Self::InheritedProperty => 9_u8,
            Self::EscalatedCapability => 10_u8,
            Self::DegradedDependency => 11_u8,
            Self::CompatibilityStatus => 12_u8,
            Self::DurableJobState => 13_u8,
            Self::RecoveryAction => 14_u8,
            Self::RecordDisposition => 15_u8,
            Self::AlertForm => 16_u8,
            Self::ReceiptForm => 17_u8,
            Self::InnerDependency => 18_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    OperatorEscalationDomain,
    OperatorEscalationDomainAdmissionReturn,
    OperatorEscalationDomain::Domain
);

impl OperatorEscalationEncodingVersion {
    /// All closed [`OperatorEscalationEncodingVersion`] variants in canonical ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the total canonical lowercase snake-case spelling for this encoding version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8`) for this encoding version.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    OperatorEscalationEncodingVersion,
    OperatorEscalationEncodingVersionAdmissionReturn,
    OperatorEscalationDomain::EncodingVersion
);

impl OperatorEscalationIdentifier {
    /// All closed [`OperatorEscalationIdentifier`] variants in canonical ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::Ipc];

    /// Returns the total canonical lowercase snake-case spelling for this member identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ipc => "operator_escalation_ipc",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8`) for this member identifier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Ipc => 1_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    OperatorEscalationIdentifier,
    OperatorEscalationIdentifierAdmissionReturn,
    OperatorEscalationDomain::MemberIdentifier
);

impl OperatorEscalationInputSlot {
    /// All closed [`OperatorEscalationInputSlot`] variants in canonical ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::IncidentAlert];

    /// Returns the total canonical lowercase snake-case spelling for this input slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IncidentAlert => "incident_alert",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8`) for this input slot.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::IncidentAlert => 1_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    OperatorEscalationInputSlot,
    OperatorEscalationInputSlotAdmissionReturn,
    OperatorEscalationDomain::InputSlot
);

impl OperatorEscalationFinalityMode {
    /// All closed [`OperatorEscalationFinalityMode`] variants in canonical ascending `Ord` and `wire_code` (`1_u8..=3_u8`) order.
    pub const ALL: [Self; 3] = [Self::Compensable, Self::Resumable, Self::Terminal];

    /// Returns the total canonical lowercase snake-case spelling for this finality mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Compensable => "compensable",
            Self::Resumable => "resumable",
            Self::Terminal => "terminal",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=3_u8`) for this finality mode.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Compensable => 1_u8,
            Self::Resumable => 2_u8,
            Self::Terminal => 3_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    OperatorEscalationFinalityMode,
    OperatorEscalationFinalityModeAdmissionReturn,
    OperatorEscalationDomain::FinalityMode
);

impl EscalationCrashRepetition {
    /// All closed [`EscalationCrashRepetition`] variants in canonical ascending `Ord` and `wire_code` (`1_u8..=2_u8`) order.
    pub const ALL: [Self; 2] = [Self::KeyDeduplicated, Self::MayRepeatAfterCrash];

    /// Returns the total canonical lowercase snake-case spelling for this crash-repetition classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::KeyDeduplicated => "key_deduplicated",
            Self::MayRepeatAfterCrash => "may_repeat_after_crash",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`) for this crash-repetition classification.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::KeyDeduplicated => 1_u8,
            Self::MayRepeatAfterCrash => 2_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    EscalationCrashRepetition,
    EscalationCrashRepetitionAdmissionReturn,
    OperatorEscalationDomain::CrashRepetition
);

impl OperatorEscalationIncidentKind {
    /// All closed [`OperatorEscalationIncidentKind`] variants in canonical ascending `Ord` and `wire_code` (`1_u8..=2_u8`) order.
    pub const ALL: [Self; 2] = [Self::UnresolvableLease, Self::CompensationFailure];

    /// Returns the total canonical lowercase snake-case spelling for this incident kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnresolvableLease => "unresolvable_lease",
            Self::CompensationFailure => "compensation_failure",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`) for this incident kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::UnresolvableLease => 1_u8,
            Self::CompensationFailure => 2_u8,
        }
    }

    /// Evaluates whether `scope_kind` is admitted on alerts and receipts of this incident kind.
    #[must_use]
    pub const fn admits_idempotency_scope(self, scope_kind: IdempotencyScopeKind) -> bool {
        match (self, scope_kind) {
            (
                Self::UnresolvableLease,
                IdempotencyScopeKind::SagaRun
                | IdempotencyScopeKind::StageExecution
                | IdempotencyScopeKind::InnerFamilyCall
                | IdempotencyScopeKind::SagaFinalizer,
            )
            | (
                Self::CompensationFailure,
                IdempotencyScopeKind::SagaCompensation | IdempotencyScopeKind::SagaRun,
            ) => true,
            (Self::UnresolvableLease, IdempotencyScopeKind::SagaCompensation)
            | (
                Self::CompensationFailure,
                IdempotencyScopeKind::StageExecution
                | IdempotencyScopeKind::InnerFamilyCall
                | IdempotencyScopeKind::SagaFinalizer,
            ) => false,
        }
    }
}

impl_closed_identifier_admissions!(
    OperatorEscalationIncidentKind,
    OperatorEscalationIncidentKindAdmissionReturn,
    OperatorEscalationDomain::IncidentKind
);

impl EscalationProtocolProfile {
    /// All closed [`EscalationProtocolProfile`] variants in canonical ascending `Ord` and `wire_code` (`1_u8..=3_u8`) order.
    pub const ALL: [Self; 3] = [Self::HostOnly, Self::BaseEvm, Self::ChainPq];

    /// Returns the total canonical lowercase snake-case spelling for this protocol profile.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HostOnly => "host_only",
            Self::BaseEvm => "base_evm",
            Self::ChainPq => "chain_pq",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=3_u8`) for this protocol profile.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::HostOnly => 1_u8,
            Self::BaseEvm => 2_u8,
            Self::ChainPq => 3_u8,
        }
    }

    /// Returns the expected [`Caip2ChainNamespace`] for protocol anchors under this profile (`None` on `HostOnly`).
    #[must_use]
    pub const fn expected_caip2_namespace(self) -> Option<Caip2ChainNamespace> {
        match self {
            Self::HostOnly => None,
            Self::BaseEvm => Some(Caip2ChainNamespace::Eip155),
            Self::ChainPq => Some(Caip2ChainNamespace::ChainPq),
        }
    }

    /// Returns the expected [`PrincipalIdFormDescriptor`] for protocol anchors under this profile (`None` on `HostOnly`).
    #[must_use]
    pub const fn expected_principal_form(self) -> Option<PrincipalIdFormDescriptor> {
        match self {
            Self::HostOnly => None,
            Self::BaseEvm => Some(PrincipalIdFormDescriptor::EvmBytes20),
            Self::ChainPq => Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        }
    }

    /// Returns the expected [`EntitlementIdFormDescriptor`] for protocol anchors under this profile (`None` on `HostOnly`).
    #[must_use]
    pub const fn expected_entitlement_form(self) -> Option<EntitlementIdFormDescriptor> {
        match self {
            Self::HostOnly => None,
            Self::BaseEvm => Some(EntitlementIdFormDescriptor::EvmUint256),
            Self::ChainPq => Some(EntitlementIdFormDescriptor::ProtocolBytes64),
        }
    }
}

impl_closed_identifier_admissions!(
    EscalationProtocolProfile,
    EscalationProtocolProfileAdmissionReturn,
    OperatorEscalationDomain::ProtocolProfile
);

impl EscalationInheritedProperty {
    /// All closed [`EscalationInheritedProperty`] variants in canonical ascending `Ord` and `wire_code` (`1_u8..=2_u8`) order.
    pub const ALL: [Self; 2] = [Self::IncidentKind, Self::ProtocolProfile];

    /// Returns the total canonical lowercase snake-case spelling for this inherited property.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IncidentKind => "incident_kind",
            Self::ProtocolProfile => "protocol_profile",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`) for this inherited property.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::IncidentKind => 1_u8,
            Self::ProtocolProfile => 2_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    EscalationInheritedProperty,
    EscalationInheritedPropertyAdmissionReturn,
    OperatorEscalationDomain::InheritedProperty
);

impl OperatorEscalationInnerDependencyKind {
    /// All closed [`OperatorEscalationInnerDependencyKind`] variants in canonical ascending `Ord` and `wire_code` (`1_u8..=2_u8`) order.
    pub const ALL: [Self; 2] = [Self::IdempotencyStore, Self::ProcessClock];

    /// Returns the total canonical lowercase snake-case spelling for this inner dependency kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IdempotencyStore => "idempotency_store",
            Self::ProcessClock => "process_clock",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`) for this inner dependency kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::IdempotencyStore => 1_u8,
            Self::ProcessClock => 2_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    OperatorEscalationInnerDependencyKind,
    OperatorEscalationInnerDependencyKindAdmissionReturn,
    OperatorEscalationDomain::InnerDependency
);
