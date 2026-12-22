//! `ALL`, canonical spellings, nonzero wire codes, boundary admissions, and lifecycle predicates for phase, randomness, race, handover, and origin closed identifiers in [`super`].

use super::identifiers::admit_closed_name;
use super::interface_error::FirstFinderStageDeclarationError;
use super::interface_identifiers::{
    FirstFinderBootstrapOrigin, FirstFinderBootstrapOriginAdmissionReturn,
    FirstFinderBootstrapPhase, FirstFinderBootstrapPhaseAdmissionReturn,
    FirstFinderEscrowHandoverState, FirstFinderEscrowHandoverStateAdmissionReturn,
    FirstFinderEscrowRaceDisposition, FirstFinderEscrowRaceDispositionAdmissionReturn,
    FirstFinderRandomnessPolicy, FirstFinderRandomnessPolicyAdmissionReturn,
    FirstFinderStageDeclarationDomain, FirstFinderStageFinalityMode,
};

impl FirstFinderBootstrapPhase {
    /// All closed [`FirstFinderBootstrapPhase`] variants in strictly ascending [`Ord`] and `wire_code` order.
    pub const ALL: [Self; 6] = [
        Self::ForegroundCasServe,
        Self::RegistryDeploymentAllocation,
        Self::KemSetupAndEncryption,
        Self::EscrowRaceRegistration,
        Self::PersistentSeedAndSelfGrant,
        Self::EscrowCustodyHandover,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ForegroundCasServe => "foreground_cas_serve",
            Self::RegistryDeploymentAllocation => "registry_deployment_allocation",
            Self::KemSetupAndEncryption => "kem_setup_and_encryption",
            Self::EscrowRaceRegistration => "escrow_race_registration",
            Self::PersistentSeedAndSelfGrant => "persistent_seed_and_self_grant",
            Self::EscrowCustodyHandover => "escrow_custody_handover",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ForegroundCasServe => 1_u8,
            Self::RegistryDeploymentAllocation => 2_u8,
            Self::KemSetupAndEncryption => 3_u8,
            Self::EscrowRaceRegistration => 4_u8,
            Self::PersistentSeedAndSelfGrant => 5_u8,
            Self::EscrowCustodyHandover => 6_u8,
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`FirstFinderStageDeclarationDomain::BootstrapPhase`].
    pub fn try_from_name(name: &str) -> FirstFinderBootstrapPhaseAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            FirstFinderStageDeclarationDomain::BootstrapPhase,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code or fails closed under [`FirstFinderStageDeclarationDomain::BootstrapPhase`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderBootstrapPhaseAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ForegroundCasServe),
            2_u8 => Ok(Self::RegistryDeploymentAllocation),
            3_u8 => Ok(Self::KemSetupAndEncryption),
            4_u8 => Ok(Self::EscrowRaceRegistration),
            5_u8 => Ok(Self::PersistentSeedAndSelfGrant),
            6_u8 => Ok(Self::EscrowCustodyHandover),
            other => Err(FirstFinderStageDeclarationError::UnknownWireCode {
                domain: FirstFinderStageDeclarationDomain::BootstrapPhase,
                wire_code: other,
            }),
        }
    }

    /// Projects the required [`FirstFinderStageFinalityMode`] for `self` (`FF-03`, `FF-05`, `FF-06`, `FF-07`).
    #[must_use]
    pub const fn finality_mode(self) -> FirstFinderStageFinalityMode {
        match self {
            Self::ForegroundCasServe
            | Self::RegistryDeploymentAllocation
            | Self::KemSetupAndEncryption => FirstFinderStageFinalityMode::Compensable,
            Self::EscrowRaceRegistration => FirstFinderStageFinalityMode::Terminal,
            Self::PersistentSeedAndSelfGrant | Self::EscrowCustodyHandover => {
                FirstFinderStageFinalityMode::Resumable
            }
        }
    }

    /// Returns `true` solely for synchronous [`Self::ForegroundCasServe`] (`FF-02`).
    #[must_use]
    pub const fn runs_in_foreground(self) -> bool {
        match self {
            Self::ForegroundCasServe => true,
            Self::RegistryDeploymentAllocation
            | Self::KemSetupAndEncryption
            | Self::EscrowRaceRegistration
            | Self::PersistentSeedAndSelfGrant
            | Self::EscrowCustodyHandover => false,
        }
    }

    /// Returns `false` for [`Self::ForegroundCasServe`] and `true` for all five asynchronous durable job phases (`FF-03`).
    #[must_use]
    pub const fn requires_durable_idempotency_key(self) -> bool {
        match self {
            Self::ForegroundCasServe => false,
            Self::RegistryDeploymentAllocation
            | Self::KemSetupAndEncryption
            | Self::EscrowRaceRegistration
            | Self::PersistentSeedAndSelfGrant
            | Self::EscrowCustodyHandover => true,
        }
    }
}

impl TryFrom<&str> for FirstFinderBootstrapPhase {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: &str) -> FirstFinderBootstrapPhaseAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderBootstrapPhase {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: u8) -> FirstFinderBootstrapPhaseAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderRandomnessPolicy {
    /// All closed [`FirstFinderRandomnessPolicy`] variants in strictly ascending [`Ord`] and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::CsprngOnly];

    /// Returns the distinct canonical lowercase snake-case spelling (`"csprng_only"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CsprngOnly => "csprng_only",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CsprngOnly => 1_u8,
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`FirstFinderStageDeclarationDomain::RandomnessPolicy`].
    pub fn try_from_name(name: &str) -> FirstFinderRandomnessPolicyAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            FirstFinderStageDeclarationDomain::RandomnessPolicy,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code or fails closed under [`FirstFinderStageDeclarationDomain::RandomnessPolicy`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderRandomnessPolicyAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::CsprngOnly),
            other => Err(FirstFinderStageDeclarationError::UnknownWireCode {
                domain: FirstFinderStageDeclarationDomain::RandomnessPolicy,
                wire_code: other,
            }),
        }
    }

    /// Returns `true`, enforcing entropy-port CSPRNG draws (`CR-05`, `FF-04`).
    #[must_use]
    pub const fn requires_entropy_port_draw(self) -> bool {
        match self {
            Self::CsprngOnly => true,
        }
    }

    /// Returns `true`, forbidding derivation from public material or publisher seeds (`CR-05`, `FF-04`).
    #[must_use]
    pub const fn forbids_public_or_seed_derivation(self) -> bool {
        match self {
            Self::CsprngOnly => true,
        }
    }
}

impl TryFrom<&str> for FirstFinderRandomnessPolicy {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: &str) -> FirstFinderRandomnessPolicyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderRandomnessPolicy {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: u8) -> FirstFinderRandomnessPolicyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderEscrowRaceDisposition {
    /// All closed [`FirstFinderEscrowRaceDisposition`] variants in strictly ascending [`Ord`] and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::CanonicalWinner, Self::RaceLoserZeroizedAndResolved];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CanonicalWinner => "canonical_winner",
            Self::RaceLoserZeroizedAndResolved => "race_loser_zeroized_and_resolved",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CanonicalWinner => 1_u8,
            Self::RaceLoserZeroizedAndResolved => 2_u8,
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`FirstFinderStageDeclarationDomain::EscrowRaceDisposition`].
    pub fn try_from_name(name: &str) -> FirstFinderEscrowRaceDispositionAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            FirstFinderStageDeclarationDomain::EscrowRaceDisposition,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code or fails closed under [`FirstFinderStageDeclarationDomain::EscrowRaceDisposition`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderEscrowRaceDispositionAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::CanonicalWinner),
            2_u8 => Ok(Self::RaceLoserZeroizedAndResolved),
            other => Err(FirstFinderStageDeclarationError::UnknownWireCode {
                domain: FirstFinderStageDeclarationDomain::EscrowRaceDisposition,
                wire_code: other,
            }),
        }
    }

    /// Returns `true` solely for [`Self::CanonicalWinner`], which retains escrow issuance-secret custody (`FF-05`, `FF-06`).
    #[must_use]
    pub const fn retains_escrow_issuance_secret(self) -> bool {
        match self {
            Self::CanonicalWinner => true,
            Self::RaceLoserZeroizedAndResolved => false,
        }
    }

    /// Returns `true` solely for [`Self::RaceLoserZeroizedAndResolved`], requiring full loser zeroization (`FF-05`).
    #[must_use]
    pub const fn requires_loser_material_zeroization(self) -> bool {
        match self {
            Self::CanonicalWinner => false,
            Self::RaceLoserZeroizedAndResolved => true,
        }
    }
}

impl TryFrom<&str> for FirstFinderEscrowRaceDisposition {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: &str) -> FirstFinderEscrowRaceDispositionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderEscrowRaceDisposition {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: u8) -> FirstFinderEscrowRaceDispositionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderEscrowHandoverState {
    /// All closed [`FirstFinderEscrowHandoverState`] variants in strictly ascending [`Ord`] and `wire_code` order.
    pub const ALL: [Self; 2] = [
        Self::RetainedAwaitingClaim,
        Self::HandoverAcknowledgedErased,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RetainedAwaitingClaim => "retained_awaiting_claim",
            Self::HandoverAcknowledgedErased => "handover_acknowledged_erased",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RetainedAwaitingClaim => 1_u8,
            Self::HandoverAcknowledgedErased => 2_u8,
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`FirstFinderStageDeclarationDomain::EscrowHandoverState`].
    pub fn try_from_name(name: &str) -> FirstFinderEscrowHandoverStateAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            FirstFinderStageDeclarationDomain::EscrowHandoverState,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code or fails closed under [`FirstFinderStageDeclarationDomain::EscrowHandoverState`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderEscrowHandoverStateAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::RetainedAwaitingClaim),
            2_u8 => Ok(Self::HandoverAcknowledgedErased),
            other => Err(FirstFinderStageDeclarationError::UnknownWireCode {
                domain: FirstFinderStageDeclarationDomain::EscrowHandoverState,
                wire_code: other,
            }),
        }
    }

    /// Returns `true` solely for [`Self::HandoverAcknowledgedErased`], forbidding premature erasure (`FF-06`).
    #[must_use]
    pub const fn permits_issuance_secret_erasure(self) -> bool {
        match self {
            Self::RetainedAwaitingClaim => false,
            Self::HandoverAcknowledgedErased => true,
        }
    }
}

impl TryFrom<&str> for FirstFinderEscrowHandoverState {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: &str) -> FirstFinderEscrowHandoverStateAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderEscrowHandoverState {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: u8) -> FirstFinderEscrowHandoverStateAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderBootstrapOrigin {
    /// All closed [`FirstFinderBootstrapOrigin`] variants in strictly ascending [`Ord`] and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::DirectOnMiss, Self::ExplicitPublisherDependencyClosure];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DirectOnMiss => "direct_on_miss",
            Self::ExplicitPublisherDependencyClosure => "explicit_publisher_dependency_closure",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DirectOnMiss => 1_u8,
            Self::ExplicitPublisherDependencyClosure => 2_u8,
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`FirstFinderStageDeclarationDomain::BootstrapOrigin`].
    pub fn try_from_name(name: &str) -> FirstFinderBootstrapOriginAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            FirstFinderStageDeclarationDomain::BootstrapOrigin,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code or fails closed under [`FirstFinderStageDeclarationDomain::BootstrapOrigin`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderBootstrapOriginAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::DirectOnMiss),
            2_u8 => Ok(Self::ExplicitPublisherDependencyClosure),
            other => Err(FirstFinderStageDeclarationError::UnknownWireCode {
                domain: FirstFinderStageDeclarationDomain::BootstrapOrigin,
                wire_code: other,
            }),
        }
    }
}

impl TryFrom<&str> for FirstFinderBootstrapOrigin {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: &str) -> FirstFinderBootstrapOriginAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderBootstrapOrigin {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: u8) -> FirstFinderBootstrapOriginAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
