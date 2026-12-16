//! Closed-set identifier projections, `Display`, boundary admissions, and predicates for operation, finality, crash-repetition, inner-family, and named slot enums in [`super`].

use std::fmt::{Display, Formatter};

use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    SeedHostCrashRepetitionBehavior, SeedHostCrashRepetitionBehaviorAdmissionReturn,
    SeedHostDeclarationError, SeedHostDomain, SeedHostFinalityMode,
    SeedHostFinalityModeAdmissionReturn, SeedHostInnerFamilyKind,
    SeedHostInnerFamilyKindAdmissionReturn, SeedHostInputSlot, SeedHostInputSlotAdmissionReturn,
    SeedHostOperationKind, SeedHostOperationKindAdmissionReturn, SeedHostOutputSlot,
    SeedHostOutputSlotAdmissionReturn,
};

macro_rules! impl_closed_identifier_admissions_and_display {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text into its owning closed variant by total comparison across `Self::ALL`.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary `u8` wire code into its owning closed variant by total comparison across `Self::ALL`.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl Display for $ty {
            fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.name())
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = SeedHostDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = SeedHostDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl SeedHostOperationKind {
    /// Complete ordered array of all seven closed [`SeedHostOperationKind`] variants (`1_u8..=7_u8`).
    pub const ALL: [Self; 7] = [
        Self::PinCustody,
        Self::FinalizeCustody,
        Self::CompensateCustody,
        Self::UpdateHoldingPolicy,
        Self::EvictVoluntary,
        Self::ChallengeCustody,
        Self::InspectArchive,
    ];

    /// Total canonical lowercase snake-case spelling for this operation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PinCustody => "pin_custody",
            Self::FinalizeCustody => "finalize_custody",
            Self::CompensateCustody => "compensate_custody",
            Self::UpdateHoldingPolicy => "update_holding_policy",
            Self::EvictVoluntary => "evict_voluntary",
            Self::ChallengeCustody => "challenge_custody",
            Self::InspectArchive => "inspect_archive",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PinCustody => 1_u8,
            Self::FinalizeCustody => 2_u8,
            Self::CompensateCustody => 3_u8,
            Self::UpdateHoldingPolicy => 4_u8,
            Self::EvictVoluntary => 5_u8,
            Self::ChallengeCustody => 6_u8,
            Self::InspectArchive => 7_u8,
        }
    }

    /// Returns `true` on custody-mutating and settlement operations and `false` on read-only `ChallengeCustody` and `InspectArchive`.
    #[must_use]
    pub const fn is_irreversible(self) -> bool {
        match self {
            Self::PinCustody
            | Self::FinalizeCustody
            | Self::CompensateCustody
            | Self::UpdateHoldingPolicy
            | Self::EvictVoluntary => true,
            Self::ChallengeCustody | Self::InspectArchive => false,
        }
    }

    /// Returns `true` solely on `FinalizeCustody` and `CompensateCustody`.
    #[must_use]
    pub const fn is_saga_settlement_step(self) -> bool {
        match self {
            Self::FinalizeCustody | Self::CompensateCustody => true,
            Self::PinCustody
            | Self::UpdateHoldingPolicy
            | Self::EvictVoluntary
            | Self::ChallengeCustody
            | Self::InspectArchive => false,
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    SeedHostOperationKind,
    SeedHostOperationKindAdmissionReturn,
    SeedHostDomain::OperationKind
);

impl SeedHostFinalityMode {
    /// Complete ordered array of all two closed [`SeedHostFinalityMode`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::Compensable, Self::Resumable];

    /// Total canonical lowercase snake-case spelling for this finality mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Compensable => "compensable",
            Self::Resumable => "resumable",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Compensable => 1_u8,
            Self::Resumable => 2_u8,
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    SeedHostFinalityMode,
    SeedHostFinalityModeAdmissionReturn,
    SeedHostDomain::FinalityMode
);

impl SeedHostCrashRepetitionBehavior {
    /// Complete ordered array of all two closed [`SeedHostCrashRepetitionBehavior`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::DeduplicatedByIdentity, Self::MayRepeatAfterCrash];

    /// Total canonical lowercase snake-case spelling for this crash-repetition behavior.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeduplicatedByIdentity => "deduplicated_by_identity",
            Self::MayRepeatAfterCrash => "may_repeat_after_crash",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DeduplicatedByIdentity => 1_u8,
            Self::MayRepeatAfterCrash => 2_u8,
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    SeedHostCrashRepetitionBehavior,
    SeedHostCrashRepetitionBehaviorAdmissionReturn,
    SeedHostDomain::CrashRepetition
);

impl SeedHostInnerFamilyKind {
    /// Complete ordered array of all six closed [`SeedHostInnerFamilyKind`] variants (`1_u8..=6_u8`).
    pub const ALL: [Self; 6] = [
        Self::Filesystem,
        Self::Storage,
        Self::Transport,
        Self::Hashing,
        Self::Entropy,
        Self::IdempotencyStore,
    ];

    /// Total canonical lowercase snake-case spelling for this inner family role.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Filesystem => "filesystem",
            Self::Storage => "storage",
            Self::Transport => "transport",
            Self::Hashing => "hashing",
            Self::Entropy => "entropy",
            Self::IdempotencyStore => "idempotency_store",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Filesystem => 1_u8,
            Self::Storage => 2_u8,
            Self::Transport => 3_u8,
            Self::Hashing => 4_u8,
            Self::Entropy => 5_u8,
            Self::IdempotencyStore => 6_u8,
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    SeedHostInnerFamilyKind,
    SeedHostInnerFamilyKindAdmissionReturn,
    SeedHostDomain::InnerFamily
);

impl SeedHostInputSlot {
    /// Complete ordered array of all nine closed [`SeedHostInputSlot`] variants (`1_u8..=9_u8`).
    pub const ALL: [Self; 9] = [
        Self::TargetRoot,
        Self::DeploymentId,
        Self::ParameterSetDigest,
        Self::PieceGeometry,
        Self::Outboard,
        Self::VerifiedSlice,
        Self::Locator,
        Self::ChallengeRequest,
        Self::SingleUseTicket,
    ];

    /// Total canonical lowercase snake-case spelling for this input product slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TargetRoot => "target_root",
            Self::DeploymentId => "deployment_id",
            Self::ParameterSetDigest => "parameter_set_digest",
            Self::PieceGeometry => "piece_geometry",
            Self::Outboard => "outboard",
            Self::VerifiedSlice => "verified_slice",
            Self::Locator => "locator",
            Self::ChallengeRequest => "challenge_request",
            Self::SingleUseTicket => "single_use_ticket",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=9_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::TargetRoot => 1_u8,
            Self::DeploymentId => 2_u8,
            Self::ParameterSetDigest => 3_u8,
            Self::PieceGeometry => 4_u8,
            Self::Outboard => 5_u8,
            Self::VerifiedSlice => 6_u8,
            Self::Locator => 7_u8,
            Self::ChallengeRequest => 8_u8,
            Self::SingleUseTicket => 9_u8,
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    SeedHostInputSlot,
    SeedHostInputSlotAdmissionReturn,
    SeedHostDomain::InputSlot
);

impl SeedHostOutputSlot {
    /// Complete ordered array of all four closed [`SeedHostOutputSlot`] variants (`1_u8..=4_u8`).
    pub const ALL: [Self; 4] = [
        Self::Root,
        Self::DeploymentId,
        Self::Locator,
        Self::AuditPacket,
    ];

    /// Total canonical lowercase snake-case spelling for this output product slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Root => "emitted_root",
            Self::DeploymentId => "emitted_deployment_id",
            Self::Locator => "emitted_locator",
            Self::AuditPacket => "emitted_audit_packet",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Root => 1_u8,
            Self::DeploymentId => 2_u8,
            Self::Locator => 3_u8,
            Self::AuditPacket => 4_u8,
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    SeedHostOutputSlot,
    SeedHostOutputSlotAdmissionReturn,
    SeedHostDomain::OutputSlot
);
