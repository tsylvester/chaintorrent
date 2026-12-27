//! Constructors, accessors, reference downcasting, safe recovery guidance, [`InstallStageError`] projection, redacted [`std::fmt::Display`], and [`std::error::Error`] for [`InstallCoordinatorError`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use install_stage_port::declaration::{
    InstallCheckpointKind, InstallOperationKind, InstallStageIdentifier,
    InstallStageInnerFamilyKind,
};
use install_stage_port::error::{
    InstallStageDisposition, InstallStageError, InstallStageMemberRecoveryErrorParams,
    InstallStagePostEffectMemberErrorParams, InstallStageRecoveryAction,
    UnconsumedInstallStageInputs,
};

use super::interface::{
    InstallCoordinatorCause, InstallCoordinatorError, InstallCoordinatorErrorInner,
    InstallCoordinatorFailureDomain, InstallCoordinatorInnerError,
    InstallCoordinatorInnerErrorParams, InstallCoordinatorRefusal,
    InstallCoordinatorRefusalErrorParams,
};

impl InstallCoordinatorError {
    /// Infallibly constructs a pointer-sized [`InstallCoordinatorError`] from a coordinator-local refusal payload.
    #[must_use]
    pub fn from_refusal(params: InstallCoordinatorRefusalErrorParams) -> Self {
        let disposition = params
            .disposition_override
            .unwrap_or_else(|| params.refusal.default_disposition());
        Self {
            inner: Box::new(InstallCoordinatorErrorInner {
                disposition,
                operation: params.operation,
                checkpoint: params.checkpoint,
                cause: InstallCoordinatorCause::Refusal(params.refusal),
            }),
        }
    }

    /// Infallibly constructs a pointer-sized [`InstallCoordinatorError`] confining one of the `32` declared inner family errors unchanged.
    #[must_use]
    pub fn from_inner_error(params: InstallCoordinatorInnerErrorParams) -> Self {
        let disposition = params
            .disposition_override
            .unwrap_or_else(|| params.inner.disposition());
        Self {
            inner: Box::new(InstallCoordinatorErrorInner {
                disposition,
                operation: params.operation,
                checkpoint: params.checkpoint,
                cause: InstallCoordinatorCause::InnerFamily(params.inner),
            }),
        }
    }

    /// Returns the concrete-independent [`InstallStageDisposition`] of this coordinator error.
    #[must_use]
    pub const fn disposition(&self) -> InstallStageDisposition {
        self.inner.disposition
    }

    /// Returns the optional [`InstallOperationKind`] during which this coordinator error occurred.
    #[must_use]
    pub const fn operation(&self) -> Option<InstallOperationKind> {
        self.inner.operation
    }

    /// Returns the optional durable [`InstallCheckpointKind`] reached when this coordinator error occurred.
    #[must_use]
    pub const fn checkpoint(&self) -> Option<InstallCheckpointKind> {
        self.inner.checkpoint
    }

    /// Classifies this coordinator error by its owning [`InstallCoordinatorFailureDomain`] (`XA-04`).
    #[must_use]
    pub fn failure_domain(&self) -> InstallCoordinatorFailureDomain {
        match &self.inner.cause {
            InstallCoordinatorCause::Refusal(refusal) => refusal.failure_domain(),
            InstallCoordinatorCause::InnerFamily(_) => {
                InstallCoordinatorFailureDomain::InnerFamilyCall
            }
        }
    }

    /// Returns `Some(InstallStageInnerFamilyKind)` when this error confines an inner family error, or `None` on coordinator-local refusals.
    #[must_use]
    pub fn inner_family(&self) -> Option<InstallStageInnerFamilyKind> {
        match &self.inner.cause {
            InstallCoordinatorCause::Refusal(_) => None,
            InstallCoordinatorCause::InnerFamily(inner) => Some(inner.inner_family()),
        }
    }

    /// Borrows the coordinator-local [`InstallCoordinatorRefusal`] when present, or `None` on confined inner family errors.
    #[must_use]
    pub fn refusal(&self) -> Option<&InstallCoordinatorRefusal> {
        match &self.inner.cause {
            InstallCoordinatorCause::Refusal(refusal) => Some(refusal),
            InstallCoordinatorCause::InnerFamily(_) => None,
        }
    }

    /// Borrows the confined [`InstallCoordinatorInnerError`] when present, or `None` on coordinator-local refusals.
    #[must_use]
    pub fn inner_error(&self) -> Option<&InstallCoordinatorInnerError> {
        match &self.inner.cause {
            InstallCoordinatorCause::Refusal(_) => None,
            InstallCoordinatorCause::InnerFamily(inner) => Some(inner),
        }
    }

    /// Downcasts a confined inner family error by shared reference to concrete inner error type `E`, failing closed with `None` on type mismatch or coordinator-local refusals.
    #[must_use]
    pub fn downcast_inner_error_ref<E: Error + 'static>(&self) -> Option<&E> {
        match &self.inner.cause {
            InstallCoordinatorCause::Refusal(_) => None,
            InstallCoordinatorCause::InnerFamily(inner) => inner.downcast_ref::<E>(),
        }
    }

    /// Returns deterministic bypass-free [`InstallStageRecoveryAction`] guidance matching [`install_stage_port::error`] (`XA-04`).
    #[must_use]
    pub const fn safe_recovery_action(&self) -> InstallStageRecoveryAction {
        match self.disposition() {
            InstallStageDisposition::ValueRefusal => {
                InstallStageRecoveryAction::CorrectPlanOrInputs
            }
            InstallStageDisposition::PreEffectFailure => {
                InstallStageRecoveryAction::RetryWithRecoveredInputs
            }
            InstallStageDisposition::SettledPostEffectFailure => {
                InstallStageRecoveryAction::InspectSettledOutcomeOrCompensate
            }
            InstallStageDisposition::AmbiguousInFlightFailure => {
                InstallStageRecoveryAction::WaitOrReconcileActiveLease
            }
        }
    }

    /// Projects `self` into uniquely owned [`InstallStageError`], moving `unconsumed_inputs` intact on `ValueRefusal` and `PreEffectFailure` while dropping and zeroizing `unconsumed_inputs` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`.
    #[must_use]
    pub fn into_install_stage_error(
        self,
        unconsumed_inputs: UnconsumedInstallStageInputs,
    ) -> InstallStageError {
        let disposition = self.disposition();
        let operation = self.operation();
        let checkpoint = self.checkpoint();
        match disposition {
            InstallStageDisposition::ValueRefusal => {
                InstallStageError::value_refusal_member(InstallStageMemberRecoveryErrorParams {
                    member_source: Box::new(self),
                    operation,
                    checkpoint,
                    unconsumed_inputs,
                })
            }
            InstallStageDisposition::PreEffectFailure => {
                InstallStageError::pre_effect_member(InstallStageMemberRecoveryErrorParams {
                    member_source: Box::new(self),
                    operation,
                    checkpoint,
                    unconsumed_inputs,
                })
            }
            InstallStageDisposition::SettledPostEffectFailure => {
                drop(unconsumed_inputs);
                InstallStageError::settled_post_effect_member(
                    InstallStagePostEffectMemberErrorParams {
                        member_source: Box::new(self),
                        operation,
                        checkpoint,
                    },
                )
            }
            InstallStageDisposition::AmbiguousInFlightFailure => {
                drop(unconsumed_inputs);
                InstallStageError::ambiguous_in_flight_member(
                    InstallStagePostEffectMemberErrorParams {
                        member_source: Box::new(self),
                        operation,
                        checkpoint,
                    },
                )
            }
        }
    }
}

impl Display for InstallCoordinatorError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "install_stage(member={}, disposition={}, domain={}",
            InstallStageIdentifier::Coordinator.name(),
            self.disposition().name(),
            self.failure_domain().name(),
        )?;
        if let Some(operation) = self.operation() {
            write!(f, ", operation={}", operation.name())?;
        }
        if let Some(checkpoint) = self.checkpoint() {
            write!(f, ", checkpoint={}", checkpoint.name())?;
        }
        write!(f, ", recovery={}): ", self.safe_recovery_action().name())?;
        match &self.inner.cause {
            InstallCoordinatorCause::Refusal(refusal) => Display::fmt(refusal, f),
            InstallCoordinatorCause::InnerFamily(inner) => Display::fmt(inner, f),
        }
    }
}

impl Error for InstallCoordinatorError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.inner.cause {
            InstallCoordinatorCause::Refusal(refusal) => refusal.inner_source(),
            InstallCoordinatorCause::InnerFamily(inner) => Some(inner.as_std_error()),
        }
    }
}
