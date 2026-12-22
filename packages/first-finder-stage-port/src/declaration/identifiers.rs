//! `ALL`, canonical spellings, nonzero wire codes, boundary admissions, and finality predicates for domain, member, finality, and crash-repetition closed identifiers in [`super`].

use super::interface_error::FirstFinderStageDeclarationError;
use super::interface_identifiers::{
    FirstFinderStageCrashRepetitionPolicy, FirstFinderStageCrashRepetitionPolicyAdmissionReturn,
    FirstFinderStageDeclarationDomain, FirstFinderStageDeclarationDomainAdmissionReturn,
    FirstFinderStageFinalityMode, FirstFinderStageFinalityModeAdmissionReturn,
    FirstFinderStageIdentifier, FirstFinderStageIdentifierAdmissionReturn,
};

pub(super) fn admit_closed_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: FirstFinderStageDeclarationDomain,
    name: &str,
) -> Result<T, FirstFinderStageDeclarationError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(FirstFinderStageDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

impl FirstFinderStageIdentifier {
    /// All closed [`FirstFinderStageIdentifier`] variants in strictly ascending [`Ord`] and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::Bootstrap];

    /// Returns the distinct canonical lowercase snake-case spelling (`"bootstrap"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bootstrap => "bootstrap",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Bootstrap => 1_u8,
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`FirstFinderStageDeclarationDomain::Member`].
    pub fn try_from_name(name: &str) -> FirstFinderStageIdentifierAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            FirstFinderStageDeclarationDomain::Member,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code or fails closed under [`FirstFinderStageDeclarationDomain::Member`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderStageIdentifierAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Bootstrap),
            other => Err(FirstFinderStageDeclarationError::UnknownWireCode {
                domain: FirstFinderStageDeclarationDomain::Member,
                wire_code: other,
            }),
        }
    }
}

impl TryFrom<&str> for FirstFinderStageIdentifier {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: &str) -> FirstFinderStageIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderStageIdentifier {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: u8) -> FirstFinderStageIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderStageDeclarationDomain {
    /// All closed [`FirstFinderStageDeclarationDomain`] variants in strictly ascending [`Ord`] and `wire_code` order.
    pub const ALL: [Self; 14] = [
        Self::Domain,
        Self::Member,
        Self::FinalityMode,
        Self::CrashRepetitionPolicy,
        Self::BootstrapPhase,
        Self::RandomnessPolicy,
        Self::EscrowRaceDisposition,
        Self::EscrowHandoverState,
        Self::BootstrapOrigin,
        Self::CheckpointKind,
        Self::DeclaredSlotKind,
        Self::CrossSlotRelation,
        Self::OutputInheritanceRule,
        Self::InnerFamilySelection,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Member => "member",
            Self::FinalityMode => "finality_mode",
            Self::CrashRepetitionPolicy => "crash_repetition_policy",
            Self::BootstrapPhase => "bootstrap_phase",
            Self::RandomnessPolicy => "randomness_policy",
            Self::EscrowRaceDisposition => "escrow_race_disposition",
            Self::EscrowHandoverState => "escrow_handover_state",
            Self::BootstrapOrigin => "bootstrap_origin",
            Self::CheckpointKind => "checkpoint_kind",
            Self::DeclaredSlotKind => "declared_slot_kind",
            Self::CrossSlotRelation => "cross_slot_relation",
            Self::OutputInheritanceRule => "output_inheritance_rule",
            Self::InnerFamilySelection => "inner_family_selection",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=14_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::Member => 2_u8,
            Self::FinalityMode => 3_u8,
            Self::CrashRepetitionPolicy => 4_u8,
            Self::BootstrapPhase => 5_u8,
            Self::RandomnessPolicy => 6_u8,
            Self::EscrowRaceDisposition => 7_u8,
            Self::EscrowHandoverState => 8_u8,
            Self::BootstrapOrigin => 9_u8,
            Self::CheckpointKind => 10_u8,
            Self::DeclaredSlotKind => 11_u8,
            Self::CrossSlotRelation => 12_u8,
            Self::OutputInheritanceRule => 13_u8,
            Self::InnerFamilySelection => 14_u8,
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`FirstFinderStageDeclarationDomain::Domain`].
    pub fn try_from_name(name: &str) -> FirstFinderStageDeclarationDomainAdmissionReturn {
        admit_closed_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Admits a boundary nonzero `u8` wire code or fails closed under [`FirstFinderStageDeclarationDomain::Domain`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderStageDeclarationDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::Member),
            3_u8 => Ok(Self::FinalityMode),
            4_u8 => Ok(Self::CrashRepetitionPolicy),
            5_u8 => Ok(Self::BootstrapPhase),
            6_u8 => Ok(Self::RandomnessPolicy),
            7_u8 => Ok(Self::EscrowRaceDisposition),
            8_u8 => Ok(Self::EscrowHandoverState),
            9_u8 => Ok(Self::BootstrapOrigin),
            10_u8 => Ok(Self::CheckpointKind),
            11_u8 => Ok(Self::DeclaredSlotKind),
            12_u8 => Ok(Self::CrossSlotRelation),
            13_u8 => Ok(Self::OutputInheritanceRule),
            14_u8 => Ok(Self::InnerFamilySelection),
            other => Err(FirstFinderStageDeclarationError::UnknownWireCode {
                domain: Self::Domain,
                wire_code: other,
            }),
        }
    }
}

impl TryFrom<&str> for FirstFinderStageDeclarationDomain {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: &str) -> FirstFinderStageDeclarationDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderStageDeclarationDomain {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: u8) -> FirstFinderStageDeclarationDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderStageFinalityMode {
    /// All closed [`FirstFinderStageFinalityMode`] variants in strictly ascending [`Ord`] and `wire_code` order.
    pub const ALL: [Self; 3] = [Self::Compensable, Self::Terminal, Self::Resumable];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Compensable => "compensable",
            Self::Terminal => "terminal",
            Self::Resumable => "resumable",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Compensable => 1_u8,
            Self::Terminal => 2_u8,
            Self::Resumable => 3_u8,
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`FirstFinderStageDeclarationDomain::FinalityMode`].
    pub fn try_from_name(name: &str) -> FirstFinderStageFinalityModeAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            FirstFinderStageDeclarationDomain::FinalityMode,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code or fails closed under [`FirstFinderStageDeclarationDomain::FinalityMode`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderStageFinalityModeAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Compensable),
            2_u8 => Ok(Self::Terminal),
            3_u8 => Ok(Self::Resumable),
            other => Err(FirstFinderStageDeclarationError::UnknownWireCode {
                domain: FirstFinderStageDeclarationDomain::FinalityMode,
                wire_code: other,
            }),
        }
    }

    /// Returns `true` solely for [`Self::Compensable`], which requires both an idempotent finalizer and compensation.
    #[must_use]
    pub const fn requires_finalizer_and_compensation(self) -> bool {
        match self {
            Self::Compensable => true,
            Self::Terminal | Self::Resumable => false,
        }
    }

    /// Returns `true` solely for [`Self::Resumable`], which retries idempotently under its durable key to completion.
    #[must_use]
    pub const fn is_retried_to_completion_under_key(self) -> bool {
        match self {
            Self::Resumable => true,
            Self::Compensable | Self::Terminal => false,
        }
    }

    /// Returns `true` solely for [`Self::Compensable`], before the irreversible `Terminal` commit point.
    #[must_use]
    pub const fn permits_post_admission_refusal(self) -> bool {
        match self {
            Self::Compensable => true,
            Self::Terminal | Self::Resumable => false,
        }
    }
}

impl TryFrom<&str> for FirstFinderStageFinalityMode {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: &str) -> FirstFinderStageFinalityModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderStageFinalityMode {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: u8) -> FirstFinderStageFinalityModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderStageCrashRepetitionPolicy {
    /// All closed [`FirstFinderStageCrashRepetitionPolicy`] variants in strictly ascending [`Ord`] and `wire_code` order.
    pub const ALL: [Self; 3] = [
        Self::LeaseFencedReconcileByKey,
        Self::IdempotentCheckpointResume,
        Self::AtomicSingleCommit,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LeaseFencedReconcileByKey => "lease_fenced_reconcile_by_key",
            Self::IdempotentCheckpointResume => "idempotent_checkpoint_resume",
            Self::AtomicSingleCommit => "atomic_single_commit",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::LeaseFencedReconcileByKey => 1_u8,
            Self::IdempotentCheckpointResume => 2_u8,
            Self::AtomicSingleCommit => 3_u8,
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`FirstFinderStageDeclarationDomain::CrashRepetitionPolicy`].
    pub fn try_from_name(name: &str) -> FirstFinderStageCrashRepetitionPolicyAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            FirstFinderStageDeclarationDomain::CrashRepetitionPolicy,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code or fails closed under [`FirstFinderStageDeclarationDomain::CrashRepetitionPolicy`].
    pub fn try_from_wire_code(
        wire_code: u8,
    ) -> FirstFinderStageCrashRepetitionPolicyAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::LeaseFencedReconcileByKey),
            2_u8 => Ok(Self::IdempotentCheckpointResume),
            3_u8 => Ok(Self::AtomicSingleCommit),
            other => Err(FirstFinderStageDeclarationError::UnknownWireCode {
                domain: FirstFinderStageDeclarationDomain::CrashRepetitionPolicy,
                wire_code: other,
            }),
        }
    }
}

impl TryFrom<&str> for FirstFinderStageCrashRepetitionPolicy {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: &str) -> FirstFinderStageCrashRepetitionPolicyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderStageCrashRepetitionPolicy {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: u8) -> FirstFinderStageCrashRepetitionPolicyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
