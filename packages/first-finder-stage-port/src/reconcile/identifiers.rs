//! Closed reconciliation identifier spellings, nonzero wire codes, boundary admissions, durable phase projections, and [`FirstFinderDurablePhaseAction`] validation for [`super`].

use crate::declaration::{
    FirstFinderBootstrapPhase, FirstFinderCheckpointKind, FirstFinderStageFinalityMode,
};
use crate::port::{
    FirstFinderCompensableBootstrapPhase, FirstFinderStageLifecycleAction,
    FirstFinderValidatedPhaseAction,
};

use super::interface_errors::FirstFinderStageReconcileValidationError;
use super::interface_identifiers::{
    FirstFinderDurableBootstrapPhase, FirstFinderDurableBootstrapPhaseAdmissionReturn,
    FirstFinderDurableCompensablePhase, FirstFinderDurableCompensablePhaseAdmissionReturn,
    FirstFinderDurablePhaseAction, FirstFinderDurablePhaseActionConstructorParams,
    FirstFinderDurablePhaseActionReturn, FirstFinderStageReconcileDomain,
    FirstFinderStageReconcileDomainAdmissionReturn,
};

pub(super) fn admit_name_from_all<T: Copy>(
    domain: FirstFinderStageReconcileDomain,
    all: &[T],
    name_fn: fn(T) -> &'static str,
    name: &str,
) -> Result<T, FirstFinderStageReconcileValidationError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(
        FirstFinderStageReconcileValidationError::UnknownIdentifierName {
            domain,
            unrecognized_name: name.to_owned(),
        },
    )
}

impl FirstFinderStageReconcileDomain {
    /// Complete closed domain set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 6] = [
        Self::Domain,
        Self::DurablePhase,
        Self::CompensablePhase,
        Self::TargetKind,
        Self::OutcomeKind,
        Self::EscalationReason,
    ];

    /// Returns the total canonical lowercase snake-case spelling of `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::DurablePhase => "durable_phase",
            Self::CompensablePhase => "compensable_phase",
            Self::TargetKind => "target_kind",
            Self::OutcomeKind => "outcome_kind",
            Self::EscalationReason => "escalation_reason",
        }
    }

    /// Admits a canonical boundary text spelling into [`Self`], failing closed on unknown names.
    pub fn try_from_name(name: &str) -> FirstFinderStageReconcileDomainAdmissionReturn {
        admit_name_from_all(Self::Domain, &Self::ALL, Self::name, name)
    }

    /// Returns the distinct nonzero `u8` wire code of `self` (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::DurablePhase => 2_u8,
            Self::CompensablePhase => 3_u8,
            Self::TargetKind => 4_u8,
            Self::OutcomeKind => 5_u8,
            Self::EscalationReason => 6_u8,
        }
    }

    /// Admits a nonzero `u8` wire code into [`Self`], failing closed on `0_u8` and unrecognized codes.
    pub const fn try_from_wire_code(
        wire_code: u8,
    ) -> FirstFinderStageReconcileDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::DurablePhase),
            3_u8 => Ok(Self::CompensablePhase),
            4_u8 => Ok(Self::TargetKind),
            5_u8 => Ok(Self::OutcomeKind),
            6_u8 => Ok(Self::EscalationReason),
            0_u8 | 7_u8..=u8::MAX => {
                Err(FirstFinderStageReconcileValidationError::UnknownWireCode {
                    domain: Self::Domain,
                    wire_code,
                })
            }
        }
    }
}

impl TryFrom<&str> for FirstFinderStageReconcileDomain {
    type Error = FirstFinderStageReconcileValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderStageReconcileDomain {
    type Error = FirstFinderStageReconcileValidationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderDurableBootstrapPhase {
    /// Complete closed durable bootstrap phase set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::RegistryDeploymentAllocation,
        Self::KemSetupAndEncryption,
        Self::EscrowRaceRegistration,
        Self::PersistentSeedAndSelfGrant,
        Self::EscrowCustodyHandover,
    ];

    /// Returns the total canonical lowercase snake-case spelling of `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RegistryDeploymentAllocation => "registry_deployment_allocation",
            Self::KemSetupAndEncryption => "kem_setup_and_encryption",
            Self::EscrowRaceRegistration => "escrow_race_registration",
            Self::PersistentSeedAndSelfGrant => "persistent_seed_and_self_grant",
            Self::EscrowCustodyHandover => "escrow_custody_handover",
        }
    }

    /// Admits a canonical boundary text spelling into [`Self`], failing closed on unknown names.
    pub fn try_from_name(name: &str) -> FirstFinderDurableBootstrapPhaseAdmissionReturn {
        admit_name_from_all(
            FirstFinderStageReconcileDomain::DurablePhase,
            &Self::ALL,
            Self::name,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code of `self` (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RegistryDeploymentAllocation => 1_u8,
            Self::KemSetupAndEncryption => 2_u8,
            Self::EscrowRaceRegistration => 3_u8,
            Self::PersistentSeedAndSelfGrant => 4_u8,
            Self::EscrowCustodyHandover => 5_u8,
        }
    }

    /// Admits a nonzero `u8` wire code into [`Self`], failing closed on `0_u8` and unrecognized codes.
    pub const fn try_from_wire_code(
        wire_code: u8,
    ) -> FirstFinderDurableBootstrapPhaseAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::RegistryDeploymentAllocation),
            2_u8 => Ok(Self::KemSetupAndEncryption),
            3_u8 => Ok(Self::EscrowRaceRegistration),
            4_u8 => Ok(Self::PersistentSeedAndSelfGrant),
            5_u8 => Ok(Self::EscrowCustodyHandover),
            0_u8 | 6_u8..=u8::MAX => {
                Err(FirstFinderStageReconcileValidationError::UnknownWireCode {
                    domain: FirstFinderStageReconcileDomain::DurablePhase,
                    wire_code,
                })
            }
        }
    }

    /// Widens this durable bootstrap phase infallibly to [`FirstFinderBootstrapPhase`].
    #[must_use]
    pub const fn into_phase(self) -> FirstFinderBootstrapPhase {
        match self {
            Self::RegistryDeploymentAllocation => {
                FirstFinderBootstrapPhase::RegistryDeploymentAllocation
            }
            Self::KemSetupAndEncryption => FirstFinderBootstrapPhase::KemSetupAndEncryption,
            Self::EscrowRaceRegistration => FirstFinderBootstrapPhase::EscrowRaceRegistration,
            Self::PersistentSeedAndSelfGrant => {
                FirstFinderBootstrapPhase::PersistentSeedAndSelfGrant
            }
            Self::EscrowCustodyHandover => FirstFinderBootstrapPhase::EscrowCustodyHandover,
        }
    }

    /// Projects the closed [`FirstFinderStageFinalityMode`] of `self`.
    #[must_use]
    pub const fn finality_mode(self) -> FirstFinderStageFinalityMode {
        self.into_phase().finality_mode()
    }

    /// Projects the canonical durable [`FirstFinderCheckpointKind`] corresponding to `self`.
    #[must_use]
    pub const fn default_checkpoint_kind(self) -> FirstFinderCheckpointKind {
        match self {
            Self::RegistryDeploymentAllocation => FirstFinderCheckpointKind::DeploymentIdAllocated,
            Self::KemSetupAndEncryption => FirstFinderCheckpointKind::ArtifactsEncryptedAndWrapped,
            Self::EscrowRaceRegistration => {
                FirstFinderCheckpointKind::CanonicalDeploymentRegistered
            }
            Self::PersistentSeedAndSelfGrant => FirstFinderCheckpointKind::SeedAndSelfGrantSettled,
            Self::EscrowCustodyHandover => FirstFinderCheckpointKind::EscrowHandoverErased,
        }
    }

    /// Narrows `self` to [`FirstFinderDurableCompensablePhase`] when `self` is a pre-registration `Compensable` phase, or `None` on `Terminal` and `Resumable` phases.
    #[must_use]
    pub const fn into_compensable_phase(self) -> Option<FirstFinderDurableCompensablePhase> {
        match self {
            Self::RegistryDeploymentAllocation => {
                Some(FirstFinderDurableCompensablePhase::RegistryDeploymentAllocation)
            }
            Self::KemSetupAndEncryption => {
                Some(FirstFinderDurableCompensablePhase::KemSetupAndEncryption)
            }
            Self::EscrowRaceRegistration
            | Self::PersistentSeedAndSelfGrant
            | Self::EscrowCustodyHandover => None,
        }
    }

    /// Narrows a [`FirstFinderBootstrapPhase`] to [`Self`], refusing synchronous [`FirstFinderBootstrapPhase::ForegroundCasServe`].
    pub const fn try_from_bootstrap_phase(
        phase: FirstFinderBootstrapPhase,
    ) -> FirstFinderDurableBootstrapPhaseAdmissionReturn {
        match phase {
            FirstFinderBootstrapPhase::ForegroundCasServe => {
                Err(FirstFinderStageReconcileValidationError::ForegroundPhaseNotDurable)
            }
            FirstFinderBootstrapPhase::RegistryDeploymentAllocation => {
                Ok(Self::RegistryDeploymentAllocation)
            }
            FirstFinderBootstrapPhase::KemSetupAndEncryption => Ok(Self::KemSetupAndEncryption),
            FirstFinderBootstrapPhase::EscrowRaceRegistration => Ok(Self::EscrowRaceRegistration),
            FirstFinderBootstrapPhase::PersistentSeedAndSelfGrant => {
                Ok(Self::PersistentSeedAndSelfGrant)
            }
            FirstFinderBootstrapPhase::EscrowCustodyHandover => Ok(Self::EscrowCustodyHandover),
        }
    }
}

impl TryFrom<&str> for FirstFinderDurableBootstrapPhase {
    type Error = FirstFinderStageReconcileValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderDurableBootstrapPhase {
    type Error = FirstFinderStageReconcileValidationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderDurableCompensablePhase {
    /// Complete closed compensable durable phase set in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [
        Self::RegistryDeploymentAllocation,
        Self::KemSetupAndEncryption,
    ];

    /// Returns the total canonical lowercase snake-case spelling of `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RegistryDeploymentAllocation => "registry_deployment_allocation",
            Self::KemSetupAndEncryption => "kem_setup_and_encryption",
        }
    }

    /// Admits a canonical boundary text spelling into [`Self`], failing closed on unknown names.
    pub fn try_from_name(name: &str) -> FirstFinderDurableCompensablePhaseAdmissionReturn {
        admit_name_from_all(
            FirstFinderStageReconcileDomain::CompensablePhase,
            &Self::ALL,
            Self::name,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code of `self` (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RegistryDeploymentAllocation => 1_u8,
            Self::KemSetupAndEncryption => 2_u8,
        }
    }

    /// Admits a nonzero `u8` wire code into [`Self`], failing closed on `0_u8` and unrecognized codes.
    pub const fn try_from_wire_code(
        wire_code: u8,
    ) -> FirstFinderDurableCompensablePhaseAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::RegistryDeploymentAllocation),
            2_u8 => Ok(Self::KemSetupAndEncryption),
            0_u8 | 3_u8..=u8::MAX => {
                Err(FirstFinderStageReconcileValidationError::UnknownWireCode {
                    domain: FirstFinderStageReconcileDomain::CompensablePhase,
                    wire_code,
                })
            }
        }
    }

    /// Widens `self` infallibly to [`FirstFinderDurableBootstrapPhase`].
    #[must_use]
    pub const fn into_durable_phase(self) -> FirstFinderDurableBootstrapPhase {
        match self {
            Self::RegistryDeploymentAllocation => {
                FirstFinderDurableBootstrapPhase::RegistryDeploymentAllocation
            }
            Self::KemSetupAndEncryption => FirstFinderDurableBootstrapPhase::KemSetupAndEncryption,
        }
    }

    /// Widens `self` infallibly to [`FirstFinderCompensableBootstrapPhase`].
    #[must_use]
    pub const fn into_port_compensable_phase(self) -> FirstFinderCompensableBootstrapPhase {
        match self {
            Self::RegistryDeploymentAllocation => {
                FirstFinderCompensableBootstrapPhase::RegistryDeploymentAllocation
            }
            Self::KemSetupAndEncryption => {
                FirstFinderCompensableBootstrapPhase::KemSetupAndEncryption
            }
        }
    }

    /// Widens `self` infallibly to [`FirstFinderBootstrapPhase`].
    #[must_use]
    pub const fn into_phase(self) -> FirstFinderBootstrapPhase {
        self.into_durable_phase().into_phase()
    }
}

impl TryFrom<&str> for FirstFinderDurableCompensablePhase {
    type Error = FirstFinderStageReconcileValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderDurableCompensablePhase {
    type Error = FirstFinderStageReconcileValidationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderDurablePhaseAction {
    /// Validates that `params.target_phase` is durable and admits `params.lifecycle_action`.
    pub fn try_new(
        params: FirstFinderDurablePhaseActionConstructorParams,
    ) -> FirstFinderDurablePhaseActionReturn {
        let durable_phase =
            FirstFinderDurableBootstrapPhase::try_from_bootstrap_phase(params.target_phase)?;
        match params.lifecycle_action {
            FirstFinderStageLifecycleAction::Execute => Ok(Self::Execute {
                target_phase: durable_phase,
            }),
            FirstFinderStageLifecycleAction::FinalizeProvisional => {
                match durable_phase.into_compensable_phase() {
                    Some(target_phase) => Ok(Self::FinalizeProvisional { target_phase }),
                    None => Err(
                        FirstFinderStageReconcileValidationError::LifecycleActionDisallowedForPhase {
                            phase: durable_phase,
                            finality_mode: durable_phase.finality_mode(),
                            lifecycle_action: params.lifecycle_action,
                        },
                    ),
                }
            }
            FirstFinderStageLifecycleAction::CompensateProvisional => {
                match durable_phase.into_compensable_phase() {
                    Some(target_phase) => Ok(Self::CompensateProvisional { target_phase }),
                    None => Err(
                        FirstFinderStageReconcileValidationError::LifecycleActionDisallowedForPhase {
                            phase: durable_phase,
                            finality_mode: durable_phase.finality_mode(),
                            lifecycle_action: params.lifecycle_action,
                        },
                    ),
                }
            }
        }
    }

    /// Returns the targeted [`FirstFinderDurableBootstrapPhase`].
    #[must_use]
    pub const fn target_phase(self) -> FirstFinderDurableBootstrapPhase {
        match self {
            Self::Execute { target_phase } => target_phase,
            Self::FinalizeProvisional { target_phase }
            | Self::CompensateProvisional { target_phase } => target_phase.into_durable_phase(),
        }
    }

    /// Returns the [`FirstFinderStageFinalityMode`] of the targeted durable phase.
    #[must_use]
    pub const fn finality_mode(self) -> FirstFinderStageFinalityMode {
        self.target_phase().finality_mode()
    }

    /// Returns the [`FirstFinderStageLifecycleAction`] represented by `self`.
    #[must_use]
    pub const fn lifecycle_action(self) -> FirstFinderStageLifecycleAction {
        match self {
            Self::Execute { .. } => FirstFinderStageLifecycleAction::Execute,
            Self::FinalizeProvisional { .. } => {
                FirstFinderStageLifecycleAction::FinalizeProvisional
            }
            Self::CompensateProvisional { .. } => {
                FirstFinderStageLifecycleAction::CompensateProvisional
            }
        }
    }

    /// Converts `self` totally and infallibly into [`FirstFinderValidatedPhaseAction`] for [`crate::port::IFirstFinderStagePort::invoke`].
    #[must_use]
    pub const fn into_port_phase_action(self) -> FirstFinderValidatedPhaseAction {
        match self {
            Self::Execute { target_phase } => FirstFinderValidatedPhaseAction::Execute {
                target_phase: target_phase.into_phase(),
            },
            Self::FinalizeProvisional { target_phase } => {
                FirstFinderValidatedPhaseAction::FinalizeProvisional {
                    target_phase: target_phase.into_port_compensable_phase(),
                }
            }
            Self::CompensateProvisional { target_phase } => {
                FirstFinderValidatedPhaseAction::CompensateProvisional {
                    target_phase: target_phase.into_port_compensable_phase(),
                }
            }
        }
    }
}
