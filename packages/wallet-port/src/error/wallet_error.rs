//! Constructors, inspection, opaque member-source downcasting, and by-move single-use recovery for [`WalletError`] and [`WalletErrorInvariantError`].

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};

use crate::declaration::WalletIdentifier;

use super::interface::{
    LiveWalletRefusalErrorParams, PostCustodyMemberWalletErrorParams,
    RecoverableMemberWalletErrorParams, ReplayedWalletFailureErrorParams,
    ValidatedWalletErrorCause, ValidatedWalletErrorParams, WalletDisposition,
    WalletDispositionNarrowing, WalletError, WalletErrorCause, WalletErrorConstructorParams,
    WalletErrorInvariantError, WalletErrorInvariantErrorConstructorParams, WalletErrorParts,
    WalletErrorTryNewReturn, WalletErrorValidationReason, WalletFailedCapability,
    WalletMemberSourceRef, WalletRecoveryAction, WalletRefusalDetail,
};

const fn is_replayed_failure(cause: &WalletErrorCause) -> bool {
    match cause {
        WalletErrorCause::RefusalDetail(WalletRefusalDetail::ReplayedFailure { .. }) => true,
        WalletErrorCause::MemberSource(_)
        | WalletErrorCause::RefusalDetail(
            WalletRefusalDetail::ReceiptFormRefusal { .. }
            | WalletRefusalDetail::UnselectedIdentifier { .. }
            | WalletRefusalDetail::LiveLeaseConflict
            | WalletRefusalDetail::KeyPayloadMismatch
            | WalletRefusalDetail::AlreadyClaimedSingleUseOutput
            | WalletRefusalDetail::SecretIsolation { .. }
            | WalletRefusalDetail::DeclarationValidation { .. }
            | WalletRefusalDetail::NamespaceOrProtocol { .. }
            | WalletRefusalDetail::ChainOrAccountMismatch { .. }
            | WalletRefusalDetail::AccessScope { .. }
            | WalletRefusalDetail::SignerAuthority { .. }
            | WalletRefusalDetail::UserPromptRejected { .. }
            | WalletRefusalDetail::EmittedSignedIntentForm { .. }
            | WalletRefusalDetail::CompositionContract { .. },
        ) => false,
    }
}

impl WalletErrorInvariantError {
    /// Infallibly constructs a move-preserving [`WalletErrorInvariantError`].
    #[must_use]
    pub fn new(params: WalletErrorInvariantErrorConstructorParams) -> Self {
        Self {
            reason: params.reason,
            unconsumed_presence_ticket: params.unconsumed_presence_ticket,
        }
    }

    /// Borrows the secret-free [`WalletErrorValidationReason`].
    #[must_use]
    pub const fn reason(&self) -> &WalletErrorValidationReason {
        &self.reason
    }

    /// Borrows the preserved unconsumed [`SingleUseWrapper`] presence ticket, if any.
    #[must_use]
    pub const fn unconsumed_presence_ticket(&self) -> Option<&SingleUseWrapper> {
        self.unconsumed_presence_ticket.as_ref()
    }

    /// Consumes this invariant error and returns any preserved [`SingleUseWrapper`] presence ticket by move.
    #[must_use]
    pub fn into_unconsumed_presence_ticket(self) -> Option<SingleUseWrapper> {
        self.unconsumed_presence_ticket
    }
}

impl WalletError {
    /// Validates disposition, replay, and single-use presence-ticket recovery invariants and constructs [`WalletError`].
    ///
    /// # Errors
    ///
    /// Returns [`WalletErrorInvariantError`] (preserving any supplied [`SingleUseWrapper`] by move) when a single-use ticket is supplied on a post-custody disposition or `ReplayedFailure`, or when `ReplayedFailure` receives an unsettled disposition.
    pub fn try_new(params: WalletErrorConstructorParams) -> WalletErrorTryNewReturn {
        if is_replayed_failure(&params.cause) {
            if let Some(ticket) = params.unconsumed_presence_ticket {
                return Err(WalletErrorInvariantError::new(
                    WalletErrorInvariantErrorConstructorParams {
                        reason:
                            WalletErrorValidationReason::SingleUseTicketForbiddenOnReplayedFailure,
                        unconsumed_presence_ticket: Some(ticket),
                    },
                ));
            }
            match params.disposition {
                WalletDisposition::ValueRefusal | WalletDisposition::SettledPostEffectFailure => {}
                WalletDisposition::PreEffectFailure
                | WalletDisposition::AmbiguousInFlightFailure => {
                    return Err(WalletErrorInvariantError::new(
                        WalletErrorInvariantErrorConstructorParams {
                            reason:
                                WalletErrorValidationReason::InvalidDispositionForReplayedFailure {
                                    disposition: params.disposition,
                                },
                            unconsumed_presence_ticket: None,
                        },
                    ));
                }
            }
        } else {
            match params.disposition.into_narrowing() {
                WalletDispositionNarrowing::Recoverable(_) => {}
                WalletDispositionNarrowing::PostCustody(post_custody) => {
                    if let Some(ticket) = params.unconsumed_presence_ticket {
                        return Err(WalletErrorInvariantError::new(
                            WalletErrorInvariantErrorConstructorParams {
                                reason: WalletErrorValidationReason::SingleUseTicketForbiddenOnPostCustodyDisposition {
                                    disposition: post_custody,
                                },
                                unconsumed_presence_ticket: Some(ticket),
                            },
                        ));
                    }
                }
            }
        }
        Ok(Self {
            disposition: params.disposition,
            failed_capability: params.failed_capability,
            member_id: params.member_id,
            recovery_action: params.recovery_action,
            cause: params.cause,
            unconsumed_presence_ticket: params.unconsumed_presence_ticket,
        })
    }

    /// Infallibly constructs a [`WalletError`] from a compile-time [`ValidatedWalletErrorCause`].
    #[must_use]
    pub fn from_validated(params: ValidatedWalletErrorParams) -> Self {
        let (disposition, cause, unconsumed_presence_ticket) = match params.cause {
            ValidatedWalletErrorCause::RecoverableRefusal {
                disposition,
                detail,
                unconsumed_presence_ticket,
            } => (
                disposition.into_disposition(),
                WalletErrorCause::RefusalDetail(detail.into_refusal_detail()),
                unconsumed_presence_ticket,
            ),
            ValidatedWalletErrorCause::PostCustodyRefusal {
                disposition,
                detail,
            } => (
                disposition.into_disposition(),
                WalletErrorCause::RefusalDetail(detail.into_refusal_detail()),
                None,
            ),
            ValidatedWalletErrorCause::ReplayedFailure {
                disposition,
                outcome,
            } => (
                disposition.into_disposition(),
                WalletErrorCause::RefusalDetail(WalletRefusalDetail::ReplayedFailure { outcome }),
                None,
            ),
            ValidatedWalletErrorCause::RecoverableMemberSource {
                disposition,
                source,
                unconsumed_presence_ticket,
            } => (
                disposition.into_disposition(),
                WalletErrorCause::MemberSource(source),
                unconsumed_presence_ticket,
            ),
            ValidatedWalletErrorCause::PostCustodyMemberSource {
                disposition,
                source,
            } => (
                disposition.into_disposition(),
                WalletErrorCause::MemberSource(source),
                None,
            ),
        };
        Self {
            disposition,
            failed_capability: params.failed_capability,
            member_id: params.member_id,
            recovery_action: params.recovery_action,
            cause,
            unconsumed_presence_ticket,
        }
    }

    /// Infallibly constructs a recoverable live refusal [`WalletError`] carrying an optional moved presence ticket.
    #[must_use]
    pub fn from_live_refusal(params: LiveWalletRefusalErrorParams) -> Self {
        Self::from_validated(ValidatedWalletErrorParams {
            failed_capability: params.failed_capability,
            member_id: params.member_id,
            recovery_action: params.recovery_action,
            cause: ValidatedWalletErrorCause::RecoverableRefusal {
                disposition: params.disposition,
                detail: params.detail,
                unconsumed_presence_ticket: params.unconsumed_presence_ticket,
            },
        })
    }

    /// Infallibly constructs a settled replayed-failure [`WalletError`] over a data-only `ObservedSettlementOutcome`.
    #[must_use]
    pub fn from_replayed_failure(params: ReplayedWalletFailureErrorParams) -> Self {
        Self::from_validated(ValidatedWalletErrorParams {
            failed_capability: params.failed_capability,
            member_id: params.member_id,
            recovery_action: params.recovery_action,
            cause: ValidatedWalletErrorCause::ReplayedFailure {
                disposition: params.disposition,
                outcome: params.outcome,
            },
        })
    }

    /// Infallibly constructs a recoverable opaque member-source [`WalletError`] boxing `params.source` with unique ownership.
    #[must_use]
    pub fn from_recoverable_member_error<E: std::error::Error + Send + Sync + 'static>(
        params: RecoverableMemberWalletErrorParams<E>,
    ) -> Self {
        Self::from_validated(ValidatedWalletErrorParams {
            failed_capability: params.failed_capability,
            member_id: Some(params.member_id),
            recovery_action: params.recovery_action,
            cause: ValidatedWalletErrorCause::RecoverableMemberSource {
                disposition: params.disposition,
                source: Box::new(params.source),
                unconsumed_presence_ticket: params.unconsumed_presence_ticket,
            },
        })
    }

    /// Infallibly constructs a post-custody opaque member-source [`WalletError`] boxing `params.source` without single-use ticket retention.
    #[must_use]
    pub fn from_post_custody_member_error<E: std::error::Error + Send + Sync + 'static>(
        params: PostCustodyMemberWalletErrorParams<E>,
    ) -> Self {
        Self::from_validated(ValidatedWalletErrorParams {
            failed_capability: params.failed_capability,
            member_id: Some(params.member_id),
            recovery_action: params.recovery_action,
            cause: ValidatedWalletErrorCause::PostCustodyMemberSource {
                disposition: params.disposition,
                source: Box::new(params.source),
            },
        })
    }

    /// Returns the concrete-independent [`WalletDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> WalletDisposition {
        self.disposition
    }

    /// Returns the closed [`WalletFailedCapability`] attributed to this failure (`XA-04`).
    #[must_use]
    pub const fn failed_capability(&self) -> WalletFailedCapability {
        self.failed_capability
    }

    /// Returns the optional [`WalletIdentifier`] member associated with this failure.
    #[must_use]
    pub const fn member_id(&self) -> Option<WalletIdentifier> {
        self.member_id
    }

    /// Returns the actionable, bypass-free [`WalletRecoveryAction`] (`XA-04`, `IW-07`).
    #[must_use]
    pub const fn recovery_action(&self) -> WalletRecoveryAction {
        self.recovery_action
    }

    /// Borrows the closed [`WalletRefusalDetail`] when present, or returns `None` on a member error source.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&WalletRefusalDetail> {
        match &self.cause {
            WalletErrorCause::RefusalDetail(detail) => Some(detail),
            WalletErrorCause::MemberSource(_) => None,
        }
    }

    /// Returns `true` when this error carries an opaque concrete or adapter member error source.
    #[must_use]
    pub const fn has_member_source(&self) -> bool {
        matches!(&self.cause, WalletErrorCause::MemberSource(_))
    }

    /// Borrows the uniquely owned opaque member error source on [`WalletErrorCause::MemberSource`], or returns `None` on [`WalletErrorCause::RefusalDetail`].
    #[must_use]
    pub fn member_source(&self) -> WalletMemberSourceRef<'_> {
        match &self.cause {
            WalletErrorCause::MemberSource(source) => Some(source.as_ref()),
            WalletErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Recovers a concrete or adapter member error by reference when `self` carries [`WalletErrorCause::MemberSource`] of dynamic type `E`.
    #[must_use]
    pub fn downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E> {
        match &self.cause {
            WalletErrorCause::MemberSource(source) => source.as_ref().downcast_ref::<E>(),
            WalletErrorCause::RefusalDetail(_) => None,
        }
    }

    /// Borrows the unconsumed [`SingleUseWrapper`] presence ticket without consuming `self`.
    #[must_use]
    pub const fn unconsumed_presence_ticket(&self) -> Option<&SingleUseWrapper> {
        self.unconsumed_presence_ticket.as_ref()
    }

    /// Projects the closed [`SingleUseFormDescriptor`] of any unconsumed presence ticket without reading private payload bytes.
    #[must_use]
    pub fn unconsumed_presence_ticket_form(&self) -> Option<SingleUseFormDescriptor> {
        self.unconsumed_presence_ticket
            .as_ref()
            .map(SingleUseWrapper::form_descriptor)
    }

    /// Consumes this error by value and returns any unconsumed [`SingleUseWrapper`] presence ticket by move (`IW-07`).
    #[must_use]
    pub fn into_unconsumed_presence_ticket(self) -> Option<SingleUseWrapper> {
        self.unconsumed_presence_ticket
    }

    /// Consumes this error by value and returns all owned fields in [`WalletErrorParts`].
    #[must_use]
    pub fn into_parts(self) -> WalletErrorParts {
        WalletErrorParts {
            disposition: self.disposition,
            failed_capability: self.failed_capability,
            member_id: self.member_id,
            recovery_action: self.recovery_action,
            cause: self.cause,
            unconsumed_presence_ticket: self.unconsumed_presence_ticket,
        }
    }
}
