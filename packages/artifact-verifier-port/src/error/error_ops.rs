//! Boundary and infallible constructors, non-consuming inspection, opaque member-source downcasting, fail-closed recovery classification, and consuming single-use ticket recovery for [`ArtifactVerifierError`] and [`ArtifactVerifierErrorConstructionError`].

use std::error::Error;

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};

use crate::declaration::ArtifactVerifierIdentifier;

use super::interface::{
    ArtifactVerifierDisposition, ArtifactVerifierDispositionNarrowing, ArtifactVerifierError,
    ArtifactVerifierErrorCause, ArtifactVerifierErrorCauseRef,
    ArtifactVerifierErrorConstructionError, ArtifactVerifierErrorConstructorParams,
    ArtifactVerifierErrorReturn, ArtifactVerifierErrorTicketSplit, ArtifactVerifierRecoveryAction,
    ArtifactVerifierRefusalDetail, ArtifactVerifierRefusalDetailKind,
    ArtifactVerifierSingleUseGuardReason, ValidatedArtifactVerifierErrorParams,
    ValidatedArtifactVerifierErrorSpec,
};

impl ArtifactVerifierError {
    /// Boundary constructor enforcing that an unconsumed [`SingleUseWrapper`] is attached only under a pre-effect disposition and a recoverable cause, preserving any refused ticket inside [`ArtifactVerifierErrorConstructionError`].
    pub fn try_new(params: ArtifactVerifierErrorConstructorParams) -> ArtifactVerifierErrorReturn {
        let ArtifactVerifierErrorConstructorParams {
            disposition,
            cause,
            unconsumed_single_use_ticket,
        } = params;
        match unconsumed_single_use_ticket {
            None => Ok(Self {
                disposition,
                cause,
                unconsumed_single_use_ticket: None,
            }),
            Some(ticket) => match disposition.into_narrowing() {
                ArtifactVerifierDispositionNarrowing::PostOrInFlight(post_or_in_flight) => {
                    Err(ArtifactVerifierErrorConstructionError {
                        reason: ArtifactVerifierSingleUseGuardReason::PostOrInFlightDisposition {
                            disposition: post_or_in_flight,
                        },
                        unconsumed_single_use_ticket: ticket,
                    })
                }
                ArtifactVerifierDispositionNarrowing::PreEffect(_) => match &cause {
                    ArtifactVerifierErrorCause::RefusalDetail(detail)
                        if !detail.admits_unconsumed_single_use_ticket() =>
                    {
                        Err(ArtifactVerifierErrorConstructionError {
                            reason:
                                ArtifactVerifierSingleUseGuardReason::NonRecoverableRefusalDetail {
                                    detail_kind: detail.kind(),
                                },
                            unconsumed_single_use_ticket: ticket,
                        })
                    }
                    ArtifactVerifierErrorCause::MemberSource { .. }
                    | ArtifactVerifierErrorCause::RefusalDetail(_) => Ok(Self {
                        disposition,
                        cause,
                        unconsumed_single_use_ticket: Some(ticket),
                    }),
                },
            },
        }
    }

    /// Infallible production constructor mapping pre-validated [`ValidatedArtifactVerifierErrorParams`] into [`Self`] with zero runtime checks or panics.
    #[must_use]
    pub fn from_validated(params: ValidatedArtifactVerifierErrorParams) -> Self {
        match params.spec {
            ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource(spec) => Self {
                disposition: spec.disposition.into_disposition(),
                cause: ArtifactVerifierErrorCause::MemberSource {
                    verifier: spec.verifier,
                    source: spec.source,
                },
                unconsumed_single_use_ticket: spec.unconsumed_single_use_ticket,
            },
            ValidatedArtifactVerifierErrorSpec::PostOrInFlightMemberSource(spec) => Self {
                disposition: spec.disposition.into_disposition(),
                cause: ArtifactVerifierErrorCause::MemberSource {
                    verifier: spec.verifier,
                    source: spec.source,
                },
                unconsumed_single_use_ticket: None,
            },
            ValidatedArtifactVerifierErrorSpec::PreEffectRefusalDetail(spec) => Self {
                disposition: spec.disposition.into_disposition(),
                cause: ArtifactVerifierErrorCause::RefusalDetail(spec.detail.into_refusal_detail()),
                unconsumed_single_use_ticket: spec.unconsumed_single_use_ticket,
            },
            ValidatedArtifactVerifierErrorSpec::PostOrInFlightRefusalDetail(spec) => Self {
                disposition: spec.disposition.into_disposition(),
                cause: ArtifactVerifierErrorCause::RefusalDetail(spec.detail.into_refusal_detail()),
                unconsumed_single_use_ticket: None,
            },
            ValidatedArtifactVerifierErrorSpec::ReplayedFailure(spec) => Self {
                disposition: spec.disposition,
                cause: ArtifactVerifierErrorCause::RefusalDetail(
                    ArtifactVerifierRefusalDetail::ReplayedFailure {
                        outcome: spec.outcome,
                    },
                ),
                unconsumed_single_use_ticket: None,
            },
            ValidatedArtifactVerifierErrorSpec::AlreadyClaimedSingleUseOutput(spec) => Self {
                disposition: spec.disposition,
                cause: ArtifactVerifierErrorCause::RefusalDetail(
                    ArtifactVerifierRefusalDetail::AlreadyClaimedSingleUseOutput,
                ),
                unconsumed_single_use_ticket: None,
            },
        }
    }

    /// Projects the concrete-independent [`ArtifactVerifierDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> ArtifactVerifierDisposition {
        self.disposition
    }

    /// Projects the optional [`ArtifactVerifierIdentifier`] associated with this error.
    #[must_use]
    pub fn verifier(&self) -> Option<ArtifactVerifierIdentifier> {
        match &self.cause {
            ArtifactVerifierErrorCause::MemberSource { verifier, .. } => Some(*verifier),
            ArtifactVerifierErrorCause::RefusalDetail(detail) => detail.verifier(),
        }
    }

    /// Borrows the underlying cause as [`ArtifactVerifierErrorCauseRef`].
    #[must_use]
    pub fn cause(&self) -> ArtifactVerifierErrorCauseRef<'_> {
        match &self.cause {
            ArtifactVerifierErrorCause::MemberSource { verifier, source } => {
                ArtifactVerifierErrorCauseRef::MemberSource {
                    verifier: *verifier,
                    source: source.as_ref(),
                }
            }
            ArtifactVerifierErrorCause::RefusalDetail(detail) => {
                ArtifactVerifierErrorCauseRef::RefusalDetail(detail)
            }
        }
    }

    /// Borrows the closed [`ArtifactVerifierRefusalDetail`] when `self` carries a family-level refusal.
    #[must_use]
    pub fn refusal_detail(&self) -> Option<&ArtifactVerifierRefusalDetail> {
        match &self.cause {
            ArtifactVerifierErrorCause::MemberSource { .. } => None,
            ArtifactVerifierErrorCause::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Projects the closed [`ArtifactVerifierRefusalDetailKind`] when `self` carries a family-level refusal.
    #[must_use]
    pub fn refusal_detail_kind(&self) -> Option<ArtifactVerifierRefusalDetailKind> {
        self.refusal_detail()
            .map(ArtifactVerifierRefusalDetail::kind)
    }

    /// Borrows the opaque concrete or adapter member error when `self` carries [`ArtifactVerifierErrorCause::MemberSource`].
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        match &self.cause {
            ArtifactVerifierErrorCause::MemberSource { source, .. } => Some(source.as_ref()),
            ArtifactVerifierErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Downcasts the opaque member error by shared reference when `E` matches the member's dynamic error type (`S30`).
    #[must_use]
    pub fn downcast_member_source_ref<E: Error + 'static>(&self) -> Option<&E> {
        match &self.cause {
            ArtifactVerifierErrorCause::MemberSource { source, .. } => {
                let err_ref: &(dyn Error + 'static) = source.as_ref();
                err_ref.downcast_ref::<E>()
            }
            ArtifactVerifierErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Classifies `self` into its closed fail-closed [`ArtifactVerifierRecoveryAction`] (`XA-04`).
    #[must_use]
    pub fn recovery_action(&self) -> ArtifactVerifierRecoveryAction {
        match self.refusal_detail_kind() {
            Some(ArtifactVerifierRefusalDetailKind::LiveLeaseConflict) => {
                ArtifactVerifierRecoveryAction::AwaitActiveLease
            }
            Some(
                ArtifactVerifierRefusalDetailKind::KeyPayloadMismatch
                | ArtifactVerifierRefusalDetailKind::AlreadyClaimedOutput,
            ) => ArtifactVerifierRecoveryAction::IssueFreshExecutionKey,
            Some(ArtifactVerifierRefusalDetailKind::ReplayedFailure) => {
                ArtifactVerifierRecoveryAction::InspectRecordedSettlement
            }
            None
            | Some(
                ArtifactVerifierRefusalDetailKind::ReceiptForm
                | ArtifactVerifierRefusalDetailKind::UnselectedIdentifier,
            ) => match self.disposition {
                ArtifactVerifierDisposition::AmbiguousInFlightFailure => {
                    ArtifactVerifierRecoveryAction::AwaitActiveLease
                }
                ArtifactVerifierDisposition::SettledPostEffectFailure => {
                    ArtifactVerifierRecoveryAction::InspectRecordedSettlement
                }
                ArtifactVerifierDisposition::ValueRefusal => {
                    ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact
                }
                ArtifactVerifierDisposition::PreEffectFailure => {
                    ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry
                }
            },
        }
    }

    /// Borrows any unconsumed [`SingleUseWrapper`] ticket retained for pre-effect recovery.
    #[must_use]
    pub fn unconsumed_single_use_ticket(&self) -> Option<&SingleUseWrapper> {
        self.unconsumed_single_use_ticket.as_ref()
    }

    /// Projects the secret-free [`SingleUseFormDescriptor`] of any unconsumed ticket.
    #[must_use]
    pub fn unconsumed_single_use_ticket_form(&self) -> Option<SingleUseFormDescriptor> {
        self.unconsumed_single_use_ticket
            .as_ref()
            .map(SingleUseWrapper::form_descriptor)
    }

    /// Consumes `self` and moves out any unconsumed [`SingleUseWrapper`] ticket by value.
    #[must_use]
    pub fn into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper> {
        self.unconsumed_single_use_ticket
    }

    /// Consumes `self` and splits out any unconsumed [`SingleUseWrapper`] while retaining the intact [`ArtifactVerifierError`] and opaque member source.
    #[must_use]
    pub fn split_unconsumed_single_use_ticket(self) -> ArtifactVerifierErrorTicketSplit {
        let Self {
            disposition,
            cause,
            unconsumed_single_use_ticket,
        } = self;
        ArtifactVerifierErrorTicketSplit {
            error_without_ticket: Self {
                disposition,
                cause,
                unconsumed_single_use_ticket: None,
            },
            unconsumed_single_use_ticket,
        }
    }
}

impl ArtifactVerifierErrorConstructionError {
    /// Projects the closed [`ArtifactVerifierSingleUseGuardReason`] explaining why [`ArtifactVerifierError::try_new`] refused the attached ticket.
    #[must_use]
    pub const fn reason(&self) -> ArtifactVerifierSingleUseGuardReason {
        self.reason
    }

    /// Projects the secret-free [`SingleUseFormDescriptor`] of the preserved unconsumed ticket.
    #[must_use]
    pub fn unconsumed_ticket_form(&self) -> SingleUseFormDescriptor {
        self.unconsumed_single_use_ticket.form_descriptor()
    }

    /// Consumes `self` and moves out the preserved unconsumed [`SingleUseWrapper`] ticket by value.
    #[must_use]
    pub fn into_unconsumed_single_use_ticket(self) -> SingleUseWrapper {
        self.unconsumed_single_use_ticket
    }
}
