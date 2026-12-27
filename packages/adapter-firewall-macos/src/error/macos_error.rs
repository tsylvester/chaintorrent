//! Move-only [`MacosFirewallError`] constructors, inspection, single-use presence recovery, `FirewallError` lifting, and outer equality for [`super`].

use std::error::Error;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use firewall_port::declaration::{
    FirewallActivePresenceForm, FirewallDeclarationError, FirewallIdentifier,
    FirewallPresenceNonce, FirewallPresenceSlotFormDescriptor,
};
use firewall_port::error::{
    FirewallDisposition, FirewallDispositionNarrowing, FirewallError,
    FirewallPostCustodyMemberParams, FirewallPreEffectMemberParams, FirewallRecoveryAction,
    FirewallStdErrorSourceBorrow, FirewallUnconsumedDigestParams, FirewallUnconsumedDigestReturn,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreRefusalKind,
};

use crate::declaration::MACOS_FIREWALL_DECLARATION_IDENTIFIER;

use super::interface::{
    MacosFirewallBackendSurface, MacosFirewallCause, MacosFirewallDeclarationErrorParams,
    MacosFirewallError, MacosFirewallErrorConstructionError, MacosFirewallErrorConstructorParams,
    MacosFirewallErrorSplit, MacosFirewallErrorState, MacosFirewallErrorTryNewReturn,
    MacosFirewallFailureKind, MacosFirewallIdempotencyStoreErrorParams,
    MacosFirewallPostCustodyFaultParams, MacosFirewallPreEffectFaultParams,
};

const fn map_idempotency_store_disposition(
    disposition: IdempotencyStoreDisposition,
) -> FirewallDisposition {
    match disposition {
        IdempotencyStoreDisposition::ValueRefusal => FirewallDisposition::ValueRefusal,
        IdempotencyStoreDisposition::PreEffectFailure => FirewallDisposition::PreEffectFailure,
        IdempotencyStoreDisposition::SettledPostEffectFailure => {
            FirewallDisposition::SettledPostEffectFailure
        }
        IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
            FirewallDisposition::AmbiguousInFlightFailure
        }
    }
}

impl MacosFirewallError {
    /// Fallible boundary constructor validating disposition/cause compatibility and single-use presence recovery eligibility.
    pub fn try_new(params: MacosFirewallErrorConstructorParams) -> MacosFirewallErrorTryNewReturn {
        let MacosFirewallErrorConstructorParams {
            disposition,
            cause,
            unconsumed_presence_nonce,
        } = params;

        let disposition_compatible = match &cause {
            MacosFirewallCause::ConsentDenied { .. }
            | MacosFirewallCause::PrivilegeRequired { .. }
            | MacosFirewallCause::DeclarationViolation(_) => matches!(
                disposition.into_narrowing(),
                FirewallDispositionNarrowing::PreEffect(_)
            ),
            MacosFirewallCause::IdempotencyStoreFault(inner) => {
                map_idempotency_store_disposition(inner.disposition()) == disposition
            }
            MacosFirewallCause::AnchorUnavailable { .. }
            | MacosFirewallCause::RuleConflict { .. }
            | MacosFirewallCause::CallDeadlineElapsed { .. }
            | MacosFirewallCause::BackendCommandRejected { .. } => true,
        };
        if !disposition_compatible {
            drop(unconsumed_presence_nonce);
            return Err(
                MacosFirewallErrorConstructionError::IncompatibleDispositionForCause {
                    failure_kind: cause.failure_kind(),
                    disposition,
                },
            );
        }

        if let FirewallDispositionNarrowing::PostCustody(post_disposition) =
            disposition.into_narrowing()
            && let Some(nonce) = unconsumed_presence_nonce
        {
            drop(nonce);
            return Err(
                MacosFirewallErrorConstructionError::UnconsumedPresenceOnPostCustodyDisposition {
                    disposition: post_disposition,
                },
            );
        }

        if let MacosFirewallCause::IdempotencyStoreFault(inner) = &cause
            && inner.refusal_kind() == Some(IdempotencyStoreRefusalKind::ReplayedFailure)
            && let Some(nonce) = unconsumed_presence_nonce
        {
            drop(nonce);
            return Err(
                MacosFirewallErrorConstructionError::UnconsumedPresenceOnReplayedStoreFailure,
            );
        }

        Ok(Self {
            state: Box::new(MacosFirewallErrorState {
                disposition,
                cause,
                unconsumed_presence_nonce,
            }),
        })
    }

    /// Infallibly constructs a pre-effect macOS-local [`MacosFirewallError`] with optional unconsumed [`FirewallPresenceNonce`].
    #[must_use]
    pub fn from_pre_effect_macos_fault(params: MacosFirewallPreEffectFaultParams) -> Self {
        Self {
            state: Box::new(MacosFirewallErrorState {
                disposition: params.disposition.into_disposition(),
                cause: params.cause.into_cause(),
                unconsumed_presence_nonce: params.unconsumed_presence_nonce,
            }),
        }
    }

    /// Infallibly constructs a post-custody macOS-local [`MacosFirewallError`] carrying zero unconsumed single-use input.
    #[must_use]
    pub fn from_post_custody_macos_fault(params: MacosFirewallPostCustodyFaultParams) -> Self {
        Self {
            state: Box::new(MacosFirewallErrorState {
                disposition: params.disposition.into_disposition(),
                cause: params.cause.into_cause(),
                unconsumed_presence_nonce: None,
            }),
        }
    }

    /// Infallibly constructs a pre-effect [`MacosFirewallError`] preserving an upstream [`FirewallDeclarationError`] unchanged.
    #[must_use]
    pub fn from_declaration_error(params: MacosFirewallDeclarationErrorParams) -> Self {
        Self {
            state: Box::new(MacosFirewallErrorState {
                disposition: params.disposition.into_disposition(),
                cause: MacosFirewallCause::DeclarationViolation(params.error),
                unconsumed_presence_nonce: params.unconsumed_presence_nonce,
            }),
        }
    }

    /// Infallibly lifts an inner [`IdempotencyStoreError`] unchanged with zero unconsumed presence nonce.
    #[must_use]
    pub fn from_idempotency_store_error_without_presence(error: IdempotencyStoreError) -> Self {
        let disposition = map_idempotency_store_disposition(error.disposition());
        Self {
            state: Box::new(MacosFirewallErrorState {
                disposition,
                cause: MacosFirewallCause::IdempotencyStoreFault(Box::new(error)),
                unconsumed_presence_nonce: None,
            }),
        }
    }

    /// Fallibly lifts an inner [`IdempotencyStoreError`] with optional unconsumed [`FirewallPresenceNonce`], enforcing disposition and replay eligibility.
    pub fn try_from_idempotency_store_error(
        params: MacosFirewallIdempotencyStoreErrorParams,
    ) -> MacosFirewallErrorTryNewReturn {
        let disposition = map_idempotency_store_disposition(params.error.disposition());
        Self::try_new(MacosFirewallErrorConstructorParams {
            disposition,
            cause: MacosFirewallCause::IdempotencyStoreFault(Box::new(params.error)),
            unconsumed_presence_nonce: params.unconsumed_presence_nonce,
        })
    }

    /// Returns the fixed macOS host firewall platform identifier ([`MACOS_FIREWALL_DECLARATION_IDENTIFIER`]).
    #[must_use]
    pub const fn platform(&self) -> FirewallIdentifier {
        MACOS_FIREWALL_DECLARATION_IDENTIFIER
    }

    /// Returns the concrete-independent [`FirewallDisposition`] classifying this failure.
    #[must_use]
    pub const fn disposition(&self) -> FirewallDisposition {
        self.state.disposition
    }

    /// Returns the closed [`MacosFirewallFailureKind`] classifying this failure.
    #[must_use]
    pub const fn failure_kind(&self) -> MacosFirewallFailureKind {
        self.state.cause.failure_kind()
    }

    /// Returns the closed [`MacosFirewallBackendSurface`] identifying the failed macOS capability.
    #[must_use]
    pub const fn backend_surface(&self) -> MacosFirewallBackendSurface {
        self.state.cause.backend_surface()
    }

    /// Classifies this failure onto its deterministic, consent-preserving [`FirewallRecoveryAction`] (`XA-04@v2`, `SI-19`).
    #[must_use]
    pub fn recovery_action(&self) -> FirewallRecoveryAction {
        if let MacosFirewallCause::IdempotencyStoreFault(inner) = &self.state.cause {
            match inner.refusal_kind() {
                Some(IdempotencyStoreRefusalKind::LiveLeaseConflict) => {
                    return FirewallRecoveryAction::AwaitActiveLeaseOrReconcile;
                }
                Some(
                    IdempotencyStoreRefusalKind::ReplayedFailure
                    | IdempotencyStoreRefusalKind::AlreadyClaimedSingleUseOutput,
                ) => {
                    return FirewallRecoveryAction::InspectSettledOutcomeOrCompensate;
                }
                Some(IdempotencyStoreRefusalKind::UnselectedIdentifier) => {
                    return FirewallRecoveryAction::CheckConfiguredAdapterSelection;
                }
                Some(
                    IdempotencyStoreRefusalKind::ReceiptFormRefusal
                    | IdempotencyStoreRefusalKind::SupersededFencingToken
                    | IdempotencyStoreRefusalKind::LeaseLapsed
                    | IdempotencyStoreRefusalKind::KeyPayloadMismatch
                    | IdempotencyStoreRefusalKind::RecordNotFound
                    | IdempotencyStoreRefusalKind::RecordNotSettled
                    | IdempotencyStoreRefusalKind::RecordAlreadySettled,
                )
                | None => {}
            }
        }
        match self.state.disposition {
            FirewallDisposition::AmbiguousInFlightFailure => {
                FirewallRecoveryAction::AwaitActiveLeaseOrReconcile
            }
            FirewallDisposition::SettledPostEffectFailure => {
                FirewallRecoveryAction::InspectSettledOutcomeOrCompensate
            }
            FirewallDisposition::ValueRefusal => FirewallRecoveryAction::ReverifyConsentedRuleInput,
            FirewallDisposition::PreEffectFailure => match &self.state.cause {
                MacosFirewallCause::ConsentDenied { .. }
                | MacosFirewallCause::PrivilegeRequired { .. }
                | MacosFirewallCause::DeclarationViolation(_) => {
                    FirewallRecoveryAction::ReverifyConsentedRuleInput
                }
                MacosFirewallCause::AnchorUnavailable { .. }
                | MacosFirewallCause::RuleConflict { .. }
                | MacosFirewallCause::CallDeadlineElapsed { .. }
                | MacosFirewallCause::BackendCommandRejected { .. }
                | MacosFirewallCause::IdempotencyStoreFault(_) => {
                    FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs
                }
            },
        }
    }

    /// Borrows the closed [`MacosFirewallCause`] carried by this error.
    #[must_use]
    pub const fn cause(&self) -> &MacosFirewallCause {
        &self.state.cause
    }

    /// Borrows the preserved upstream [`FirewallDeclarationError`] when `cause` is [`MacosFirewallCause::DeclarationViolation`].
    #[must_use]
    pub fn declaration_error(&self) -> Option<&FirewallDeclarationError> {
        match &self.state.cause {
            MacosFirewallCause::DeclarationViolation(inner) => Some(inner),
            MacosFirewallCause::ConsentDenied { .. }
            | MacosFirewallCause::PrivilegeRequired { .. }
            | MacosFirewallCause::AnchorUnavailable { .. }
            | MacosFirewallCause::RuleConflict { .. }
            | MacosFirewallCause::CallDeadlineElapsed { .. }
            | MacosFirewallCause::BackendCommandRejected { .. }
            | MacosFirewallCause::IdempotencyStoreFault(_) => None,
        }
    }

    /// Borrows the preserved inner [`IdempotencyStoreError`] when `cause` is [`MacosFirewallCause::IdempotencyStoreFault`].
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match &self.state.cause {
            MacosFirewallCause::IdempotencyStoreFault(inner) => Some(inner.as_ref()),
            MacosFirewallCause::ConsentDenied { .. }
            | MacosFirewallCause::PrivilegeRequired { .. }
            | MacosFirewallCause::AnchorUnavailable { .. }
            | MacosFirewallCause::RuleConflict { .. }
            | MacosFirewallCause::CallDeadlineElapsed { .. }
            | MacosFirewallCause::BackendCommandRejected { .. }
            | MacosFirewallCause::DeclarationViolation(_) => None,
        }
    }

    /// Reports whether an unconsumed single-use [`FirewallPresenceNonce`] is carried for by-value recovery.
    #[must_use]
    pub const fn has_unconsumed_presence_nonce(&self) -> bool {
        self.state.unconsumed_presence_nonce.is_some()
    }

    /// Borrows the carried unconsumed [`FirewallPresenceNonce`] without consuming `self`.
    #[must_use]
    pub fn unconsumed_presence_nonce(&self) -> Option<&FirewallPresenceNonce> {
        self.state.unconsumed_presence_nonce.as_ref()
    }

    /// Projects the narrowed [`FirewallActivePresenceForm`] of any carried unconsumed presence nonce.
    #[must_use]
    pub fn unconsumed_presence_active_form(&self) -> Option<FirewallActivePresenceForm> {
        self.unconsumed_presence_nonce()
            .map(FirewallPresenceNonce::active_form)
    }

    /// Projects the widened [`FirewallPresenceSlotFormDescriptor`] of any carried unconsumed presence nonce.
    #[must_use]
    pub fn unconsumed_presence_slot_form(&self) -> Option<FirewallPresenceSlotFormDescriptor> {
        self.unconsumed_presence_nonce()
            .map(FirewallPresenceNonce::slot_form)
    }

    /// Projects the underlying [`SingleUseFormDescriptor`] of any carried unconsumed presence nonce.
    #[must_use]
    pub fn unconsumed_single_use_form_descriptor(&self) -> Option<SingleUseFormDescriptor> {
        self.unconsumed_presence_nonce()
            .map(FirewallPresenceNonce::single_use_form_descriptor)
    }

    /// Computes a domain-separated `64`-byte `KMAC256` [`boundary_wrappers::secret_wrapper::KeyedDigest`] over any carried unconsumed presence nonce without consuming `self`.
    pub fn unconsumed_presence_keyed_digest(
        &self,
        params: FirewallUnconsumedDigestParams<'_>,
    ) -> FirewallUnconsumedDigestReturn {
        match self.unconsumed_presence_nonce() {
            None => Ok(None),
            Some(nonce) => nonce
                .keyed_digest(params.digest_key, params.context)
                .map(Some),
        }
    }

    /// Consumes `self` by value to move out any unconsumed [`FirewallPresenceNonce`] intact.
    #[must_use]
    pub fn into_unconsumed_presence_nonce(self) -> Option<FirewallPresenceNonce> {
        self.state.unconsumed_presence_nonce
    }

    /// Consumes `self` by value into [`MacosFirewallErrorSplit`], moving any unconsumed [`FirewallPresenceNonce`] out while leaving `error_without_presence` intact.
    #[must_use]
    pub fn split_unconsumed_presence_nonce(self) -> MacosFirewallErrorSplit {
        let MacosFirewallErrorState {
            disposition,
            cause,
            unconsumed_presence_nonce,
        } = *self.state;
        MacosFirewallErrorSplit {
            error_without_presence: Self {
                state: Box::new(MacosFirewallErrorState {
                    disposition,
                    cause,
                    unconsumed_presence_nonce: None,
                }),
            },
            unconsumed_presence_nonce,
        }
    }

    /// Lifts `self` into the concrete-independent [`FirewallError`] family error, hoisting any pre-effect unconsumed [`FirewallPresenceNonce`] onto the outer family error and preserving `self` unchanged for composition-root downcasting.
    #[must_use]
    pub fn into_firewall_error(self) -> FirewallError {
        match self.disposition().into_narrowing() {
            FirewallDispositionNarrowing::PreEffect(pre_disposition) => {
                let MacosFirewallErrorSplit {
                    error_without_presence,
                    unconsumed_presence_nonce,
                } = self.split_unconsumed_presence_nonce();
                FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
                    disposition: pre_disposition,
                    member_source: Box::new(error_without_presence),
                    unconsumed_presence_nonce,
                })
            }
            FirewallDispositionNarrowing::PostCustody(post_disposition) => {
                FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
                    disposition: post_disposition,
                    member_source: Box::new(self),
                })
            }
        }
    }
}

impl From<MacosFirewallError> for FirewallError {
    fn from(error: MacosFirewallError) -> Self {
        error.into_firewall_error()
    }
}

impl Error for MacosFirewallError {
    fn source(&self) -> FirewallStdErrorSourceBorrow<'_> {
        match &self.state.cause {
            MacosFirewallCause::DeclarationViolation(inner) => Some(inner),
            MacosFirewallCause::IdempotencyStoreFault(inner) => Some(inner.as_ref()),
            MacosFirewallCause::ConsentDenied { .. }
            | MacosFirewallCause::PrivilegeRequired { .. }
            | MacosFirewallCause::AnchorUnavailable { .. }
            | MacosFirewallCause::RuleConflict { .. }
            | MacosFirewallCause::CallDeadlineElapsed { .. }
            | MacosFirewallCause::BackendCommandRejected { .. } => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
fn presence_nonces_equal(
    left: Option<&FirewallPresenceNonce>,
    right: Option<&FirewallPresenceNonce>,
) -> bool {
    left == right
}

#[cfg(not(any(test, feature = "test-support")))]
fn presence_nonces_equal(
    left: Option<&FirewallPresenceNonce>,
    right: Option<&FirewallPresenceNonce>,
) -> bool {
    left.map(FirewallPresenceNonce::active_form) == right.map(FirewallPresenceNonce::active_form)
}

impl PartialEq for MacosFirewallError {
    fn eq(&self, other: &Self) -> bool {
        self.state.disposition == other.state.disposition
            && self.state.cause == other.state.cause
            && presence_nonces_equal(
                self.state.unconsumed_presence_nonce.as_ref(),
                other.state.unconsumed_presence_nonce.as_ref(),
            )
    }
}

impl Eq for MacosFirewallError {}

impl PartialEq for MacosFirewallErrorSplit {
    fn eq(&self, other: &Self) -> bool {
        self.error_without_presence == other.error_without_presence
            && presence_nonces_equal(
                self.unconsumed_presence_nonce.as_ref(),
                other.unconsumed_presence_nonce.as_ref(),
            )
    }
}

impl Eq for MacosFirewallErrorSplit {}
