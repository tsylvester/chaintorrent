//! Closed port identifier implementations (`ALL`, `name`, `wire_code`, `try_from_name`, `try_from_wire_code`, `TryFrom`, lifecycle predicates), [`FirstFinderCompensableBootstrapPhase`], and [`FirstFinderStagePortParams`] for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::declaration::{
    FirstFinderBootstrapPhase, FirstFinderStageFinalityMode, FirstFinderStagePlanParameters,
};

use super::interface_error::FirstFinderStagePortValidationError;
use super::interface_identifiers::{
    FirstFinderCompensableBootstrapPhase, FirstFinderStageInvocationKind,
    FirstFinderStageInvocationKindAdmissionReturn, FirstFinderStageLifecycleAction,
    FirstFinderStageLifecycleActionAdmissionReturn, FirstFinderStageOutputKind,
    FirstFinderStageOutputKindAdmissionReturn, FirstFinderStagePortDomain,
    FirstFinderStagePortDomainAdmissionReturn, FirstFinderStagePortParams,
    FirstFinderStagePortParamsConstructorParams, FirstFinderStagePortParamsReturn,
    FirstFinderValidatedPhaseAction, FirstFinderValidatedPortParams,
};

fn admit_closed_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: FirstFinderStagePortDomain,
    name: &str,
) -> Result<T, FirstFinderStagePortValidationError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(FirstFinderStagePortValidationError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

impl FirstFinderStagePortDomain {
    /// All closed [`FirstFinderStagePortDomain`] variants in strictly ascending [`Ord`] and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::Domain,
        Self::LifecycleAction,
        Self::InvocationKind,
        Self::OutputKind,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::LifecycleAction => "lifecycle_action",
            Self::InvocationKind => "invocation_kind",
            Self::OutputKind => "output_kind",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::LifecycleAction => 2_u8,
            Self::InvocationKind => 3_u8,
            Self::OutputKind => 4_u8,
        }
    }

    /// Admits boundary text matching [`Self::ALL`] or fails closed under [`FirstFinderStagePortDomain::Domain`].
    pub fn try_from_name(name: &str) -> FirstFinderStagePortDomainAdmissionReturn {
        admit_closed_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Admits a boundary nonzero `u8` wire code or fails closed under [`FirstFinderStagePortDomain::Domain`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderStagePortDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::LifecycleAction),
            3_u8 => Ok(Self::InvocationKind),
            4_u8 => Ok(Self::OutputKind),
            other => Err(FirstFinderStagePortValidationError::UnknownWireCode {
                domain: Self::Domain,
                wire_code: other,
            }),
        }
    }
}

impl TryFrom<&str> for FirstFinderStagePortDomain {
    type Error = FirstFinderStagePortValidationError;

    fn try_from(value: &str) -> FirstFinderStagePortDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderStagePortDomain {
    type Error = FirstFinderStagePortValidationError;

    fn try_from(value: u8) -> FirstFinderStagePortDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderStageLifecycleAction {
    /// All closed [`FirstFinderStageLifecycleAction`] variants in strictly ascending [`Ord`] and `wire_code` order.
    pub const ALL: [Self; 3] = [
        Self::Execute,
        Self::FinalizeProvisional,
        Self::CompensateProvisional,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Execute => "execute",
            Self::FinalizeProvisional => "finalize_provisional",
            Self::CompensateProvisional => "compensate_provisional",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Execute => 1_u8,
            Self::FinalizeProvisional => 2_u8,
            Self::CompensateProvisional => 3_u8,
        }
    }

    /// Admits boundary text matching [`Self::ALL`] or fails closed under [`FirstFinderStagePortDomain::LifecycleAction`].
    pub fn try_from_name(name: &str) -> FirstFinderStageLifecycleActionAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            FirstFinderStagePortDomain::LifecycleAction,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code or fails closed under [`FirstFinderStagePortDomain::LifecycleAction`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderStageLifecycleActionAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Execute),
            2_u8 => Ok(Self::FinalizeProvisional),
            3_u8 => Ok(Self::CompensateProvisional),
            other => Err(FirstFinderStagePortValidationError::UnknownWireCode {
                domain: FirstFinderStagePortDomain::LifecycleAction,
                wire_code: other,
            }),
        }
    }

    /// Returns `true` iff `self` is permitted on a phase with `finality_mode`.
    #[must_use]
    pub const fn admits_finality_mode(self, finality_mode: FirstFinderStageFinalityMode) -> bool {
        match self {
            Self::Execute => match finality_mode {
                FirstFinderStageFinalityMode::Compensable
                | FirstFinderStageFinalityMode::Terminal
                | FirstFinderStageFinalityMode::Resumable => true,
            },
            Self::FinalizeProvisional | Self::CompensateProvisional => {
                finality_mode.requires_finalizer_and_compensation()
            }
        }
    }

    /// Returns `true` iff `self` is permitted under `scope`.
    #[must_use]
    pub const fn admits_idempotency_scope(self, scope: ExecutionIdempotencyScopeKind) -> bool {
        match self {
            Self::Execute => match scope {
                ExecutionIdempotencyScopeKind::StageExecution
                | ExecutionIdempotencyScopeKind::InnerFamilyCall => true,
                ExecutionIdempotencyScopeKind::SagaFinalizer
                | ExecutionIdempotencyScopeKind::SagaCompensation => false,
            },
            Self::FinalizeProvisional => match scope {
                ExecutionIdempotencyScopeKind::SagaFinalizer => true,
                ExecutionIdempotencyScopeKind::StageExecution
                | ExecutionIdempotencyScopeKind::InnerFamilyCall
                | ExecutionIdempotencyScopeKind::SagaCompensation => false,
            },
            Self::CompensateProvisional => match scope {
                ExecutionIdempotencyScopeKind::SagaCompensation => true,
                ExecutionIdempotencyScopeKind::StageExecution
                | ExecutionIdempotencyScopeKind::InnerFamilyCall
                | ExecutionIdempotencyScopeKind::SagaFinalizer => false,
            },
        }
    }
}

impl TryFrom<&str> for FirstFinderStageLifecycleAction {
    type Error = FirstFinderStagePortValidationError;

    fn try_from(value: &str) -> FirstFinderStageLifecycleActionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderStageLifecycleAction {
    type Error = FirstFinderStagePortValidationError;

    fn try_from(value: u8) -> FirstFinderStageLifecycleActionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderStageInvocationKind {
    /// All closed [`FirstFinderStageInvocationKind`] variants in strictly ascending [`Ord`] and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::Fresh, Self::ResumeByKey];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::ResumeByKey => "resume_by_key",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Fresh => 1_u8,
            Self::ResumeByKey => 2_u8,
        }
    }

    /// Admits boundary text matching [`Self::ALL`] or fails closed under [`FirstFinderStagePortDomain::InvocationKind`].
    pub fn try_from_name(name: &str) -> FirstFinderStageInvocationKindAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            FirstFinderStagePortDomain::InvocationKind,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code or fails closed under [`FirstFinderStagePortDomain::InvocationKind`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderStageInvocationKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Fresh),
            2_u8 => Ok(Self::ResumeByKey),
            other => Err(FirstFinderStagePortValidationError::UnknownWireCode {
                domain: FirstFinderStagePortDomain::InvocationKind,
                wire_code: other,
            }),
        }
    }
}

impl TryFrom<&str> for FirstFinderStageInvocationKind {
    type Error = FirstFinderStagePortValidationError;

    fn try_from(value: &str) -> FirstFinderStageInvocationKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderStageInvocationKind {
    type Error = FirstFinderStagePortValidationError;

    fn try_from(value: u8) -> FirstFinderStageInvocationKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderStageOutputKind {
    /// All closed [`FirstFinderStageOutputKind`] variants in strictly ascending [`Ord`] and `wire_code` order.
    pub const ALL: [Self; 3] = [
        Self::ForegroundCasServed,
        Self::BootstrapCompleted,
        Self::BootstrapCheckpointRecorded,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ForegroundCasServed => "foreground_cas_served",
            Self::BootstrapCompleted => "bootstrap_completed",
            Self::BootstrapCheckpointRecorded => "bootstrap_checkpoint_recorded",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ForegroundCasServed => 1_u8,
            Self::BootstrapCompleted => 2_u8,
            Self::BootstrapCheckpointRecorded => 3_u8,
        }
    }

    /// Admits boundary text matching [`Self::ALL`] or fails closed under [`FirstFinderStagePortDomain::OutputKind`].
    pub fn try_from_name(name: &str) -> FirstFinderStageOutputKindAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            FirstFinderStagePortDomain::OutputKind,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code or fails closed under [`FirstFinderStagePortDomain::OutputKind`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderStageOutputKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ForegroundCasServed),
            2_u8 => Ok(Self::BootstrapCompleted),
            3_u8 => Ok(Self::BootstrapCheckpointRecorded),
            other => Err(FirstFinderStagePortValidationError::UnknownWireCode {
                domain: FirstFinderStagePortDomain::OutputKind,
                wire_code: other,
            }),
        }
    }
}

impl TryFrom<&str> for FirstFinderStageOutputKind {
    type Error = FirstFinderStagePortValidationError;

    fn try_from(value: &str) -> FirstFinderStageOutputKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderStageOutputKind {
    type Error = FirstFinderStagePortValidationError;

    fn try_from(value: u8) -> FirstFinderStageOutputKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderCompensableBootstrapPhase {
    /// All closed [`FirstFinderCompensableBootstrapPhase`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 3] = [
        Self::ForegroundCasServe,
        Self::RegistryDeploymentAllocation,
        Self::KemSetupAndEncryption,
    ];

    /// Total infallible widening onto [`FirstFinderBootstrapPhase`].
    #[must_use]
    pub const fn into_phase(self) -> FirstFinderBootstrapPhase {
        match self {
            Self::ForegroundCasServe => FirstFinderBootstrapPhase::ForegroundCasServe,
            Self::RegistryDeploymentAllocation => {
                FirstFinderBootstrapPhase::RegistryDeploymentAllocation
            }
            Self::KemSetupAndEncryption => FirstFinderBootstrapPhase::KemSetupAndEncryption,
        }
    }

    /// Returns the distinct canonical lowercase snake-case spelling matching [`FirstFinderBootstrapPhase::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_phase().name()
    }
}

impl FirstFinderStagePortParams {
    /// Infallibly constructs validated port parameters from [`FirstFinderValidatedPortParams`] with zero runtime checks.
    #[must_use]
    pub const fn from_validated(params: FirstFinderValidatedPortParams) -> Self {
        let (target_phase, lifecycle_action) = match params.phase_action {
            FirstFinderValidatedPhaseAction::Execute { target_phase } => {
                (target_phase, FirstFinderStageLifecycleAction::Execute)
            }
            FirstFinderValidatedPhaseAction::FinalizeProvisional { target_phase } => (
                target_phase.into_phase(),
                FirstFinderStageLifecycleAction::FinalizeProvisional,
            ),
            FirstFinderValidatedPhaseAction::CompensateProvisional { target_phase } => (
                target_phase.into_phase(),
                FirstFinderStageLifecycleAction::CompensateProvisional,
            ),
        };
        Self {
            plan_parameters: params.plan_parameters,
            target_phase,
            lifecycle_action,
        }
    }

    /// Validates `(target_phase, lifecycle_action)` finality compatibility and delegates to [`Self::from_validated`].
    pub fn try_new(
        params: FirstFinderStagePortParamsConstructorParams,
    ) -> FirstFinderStagePortParamsReturn {
        let finality_mode = params.target_phase.finality_mode();
        if !params.lifecycle_action.admits_finality_mode(finality_mode) {
            return Err(
                FirstFinderStagePortValidationError::LifecycleActionDisallowedForPhaseFinality {
                    phase: params.target_phase,
                    finality_mode,
                    lifecycle_action: params.lifecycle_action,
                },
            );
        }
        let phase_action = match params.lifecycle_action {
            FirstFinderStageLifecycleAction::Execute => FirstFinderValidatedPhaseAction::Execute {
                target_phase: params.target_phase,
            },
            FirstFinderStageLifecycleAction::FinalizeProvisional => {
                let compensable = match params.target_phase {
                    FirstFinderBootstrapPhase::ForegroundCasServe => {
                        FirstFinderCompensableBootstrapPhase::ForegroundCasServe
                    }
                    FirstFinderBootstrapPhase::RegistryDeploymentAllocation => {
                        FirstFinderCompensableBootstrapPhase::RegistryDeploymentAllocation
                    }
                    FirstFinderBootstrapPhase::KemSetupAndEncryption => {
                        FirstFinderCompensableBootstrapPhase::KemSetupAndEncryption
                    }
                    FirstFinderBootstrapPhase::EscrowRaceRegistration
                    | FirstFinderBootstrapPhase::PersistentSeedAndSelfGrant
                    | FirstFinderBootstrapPhase::EscrowCustodyHandover => {
                        return Err(
                            FirstFinderStagePortValidationError::LifecycleActionDisallowedForPhaseFinality {
                                phase: params.target_phase,
                                finality_mode,
                                lifecycle_action: params.lifecycle_action,
                            },
                        );
                    }
                };
                FirstFinderValidatedPhaseAction::FinalizeProvisional {
                    target_phase: compensable,
                }
            }
            FirstFinderStageLifecycleAction::CompensateProvisional => {
                let compensable = match params.target_phase {
                    FirstFinderBootstrapPhase::ForegroundCasServe => {
                        FirstFinderCompensableBootstrapPhase::ForegroundCasServe
                    }
                    FirstFinderBootstrapPhase::RegistryDeploymentAllocation => {
                        FirstFinderCompensableBootstrapPhase::RegistryDeploymentAllocation
                    }
                    FirstFinderBootstrapPhase::KemSetupAndEncryption => {
                        FirstFinderCompensableBootstrapPhase::KemSetupAndEncryption
                    }
                    FirstFinderBootstrapPhase::EscrowRaceRegistration
                    | FirstFinderBootstrapPhase::PersistentSeedAndSelfGrant
                    | FirstFinderBootstrapPhase::EscrowCustodyHandover => {
                        return Err(
                            FirstFinderStagePortValidationError::LifecycleActionDisallowedForPhaseFinality {
                                phase: params.target_phase,
                                finality_mode,
                                lifecycle_action: params.lifecycle_action,
                            },
                        );
                    }
                };
                FirstFinderValidatedPhaseAction::CompensateProvisional {
                    target_phase: compensable,
                }
            }
        };
        Ok(Self::from_validated(FirstFinderValidatedPortParams {
            plan_parameters: params.plan_parameters,
            phase_action,
        }))
    }

    /// Returns the admitted [`FirstFinderStagePlanParameters`].
    #[must_use]
    pub const fn plan_parameters(&self) -> FirstFinderStagePlanParameters {
        self.plan_parameters
    }

    /// Returns the target [`FirstFinderBootstrapPhase`].
    #[must_use]
    pub const fn target_phase(&self) -> FirstFinderBootstrapPhase {
        self.target_phase
    }

    /// Returns the required [`FirstFinderStageFinalityMode`] of [`Self::target_phase`].
    #[must_use]
    pub const fn finality_mode(&self) -> FirstFinderStageFinalityMode {
        self.target_phase.finality_mode()
    }

    /// Returns the validated [`FirstFinderStageLifecycleAction`].
    #[must_use]
    pub const fn lifecycle_action(&self) -> FirstFinderStageLifecycleAction {
        self.lifecycle_action
    }
}
