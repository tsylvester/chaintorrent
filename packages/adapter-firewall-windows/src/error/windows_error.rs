//! Move-only [`WindowsFirewallError`] constructors, inspection, `recovery_action`, single-use presence recovery, `into_firewall_error` lifting, `Error::source`, and outer equality for [`super`].

use std::error::Error;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use firewall_port::declaration::{
    FirewallActivePresenceForm, FirewallDeclarationError, FirewallIdentifier,
    FirewallPresenceNonce, FirewallPresenceSlotFormDescriptor,
};
use firewall_port::error::{
    BoxedFirewallMemberError, FirewallDisposition, FirewallDispositionNarrowing, FirewallError,
    FirewallPostCustodyMemberParams, FirewallPreEffectMemberParams, FirewallRecoveryAction,
    FirewallStdErrorSourceBorrow, FirewallUnconsumedDigestParams, FirewallUnconsumedDigestReturn,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreRefusalKind,
};

use crate::declaration::WINDOWS_FIREWALL_IDENTIFIER;

use super::interface::{
    WindowsFirewallDeclarationFailureParams, WindowsFirewallError, WindowsFirewallErrorCause,
    WindowsFirewallErrorCauseKind, WindowsFirewallErrorConstructionError,
    WindowsFirewallErrorConstructorParams, WindowsFirewallErrorSplit, WindowsFirewallErrorState,
    WindowsFirewallErrorTryNewReturn, WindowsFirewallIdempotencyStoreFailureParams,
    WindowsFirewallLocalDetail, WindowsFirewallPostCustodyLocalParams,
    WindowsFirewallPreEffectLocalParams, WindowsFirewallStoreOnlyFailureParams,
};

const fn map_store_disposition(disposition: IdempotencyStoreDisposition) -> FirewallDisposition {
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

impl WindowsFirewallError {
    /// Fallible boundary constructor enforcing that unconsumed single-use presence nonces never attach to post-custody dispositions or inner `ReplayedFailure` store errors.
    pub fn try_new(
        params: WindowsFirewallErrorConstructorParams,
    ) -> WindowsFirewallErrorTryNewReturn {
        let WindowsFirewallErrorConstructorParams {
            disposition,
            cause,
            unconsumed_presence_nonce,
        } = params;

        match disposition.into_narrowing() {
            FirewallDispositionNarrowing::PostCustody(post_disposition) => {
                if let Some(nonce) = unconsumed_presence_nonce {
                    drop(nonce);
                    return Err(
                        WindowsFirewallErrorConstructionError::UnconsumedPresenceOnPostCustodyDisposition {
                            disposition: post_disposition,
                        },
                    );
                }
                Ok(Self {
                    state: Box::new(WindowsFirewallErrorState::PostCustody {
                        disposition: post_disposition,
                        cause,
                    }),
                })
            }
            FirewallDispositionNarrowing::PreEffect(pre_disposition) => {
                let is_replayed_store = match &cause {
                    WindowsFirewallErrorCause::IdempotencyStore(store_error) => {
                        store_error.refusal_kind()
                            == Some(IdempotencyStoreRefusalKind::ReplayedFailure)
                    }
                    WindowsFirewallErrorCause::LocalFailure(_)
                    | WindowsFirewallErrorCause::FirewallDeclaration(_) => false,
                };
                if is_replayed_store && let Some(nonce) = unconsumed_presence_nonce {
                    drop(nonce);
                    return Err(
                        WindowsFirewallErrorConstructionError::UnconsumedPresenceOnReplayedStoreFailure,
                    );
                }
                Ok(Self {
                    state: Box::new(WindowsFirewallErrorState::PreEffect {
                        disposition: pre_disposition,
                        cause,
                        unconsumed_presence_nonce,
                    }),
                })
            }
        }
    }

    /// Fallible store-lifting constructor mapping inner [`IdempotencyStoreDisposition`] onto [`FirewallDisposition`] while enforcing single-use presence invariants.
    pub fn try_from_idempotency_store_error(
        params: WindowsFirewallIdempotencyStoreFailureParams,
    ) -> WindowsFirewallErrorTryNewReturn {
        let disposition = map_store_disposition(params.error.disposition());
        Self::try_new(WindowsFirewallErrorConstructorParams {
            disposition,
            cause: WindowsFirewallErrorCause::IdempotencyStore(Box::new(params.error)),
            unconsumed_presence_nonce: params.unconsumed_presence_nonce,
        })
    }

    /// Infallibly constructs a pre-effect local [`WindowsFirewallError`] with optional unconsumed [`FirewallPresenceNonce`].
    #[must_use]
    pub fn from_pre_effect_local(params: WindowsFirewallPreEffectLocalParams) -> Self {
        Self {
            state: Box::new(WindowsFirewallErrorState::PreEffect {
                disposition: params.disposition,
                cause: WindowsFirewallErrorCause::LocalFailure(params.detail),
                unconsumed_presence_nonce: params.unconsumed_presence_nonce,
            }),
        }
    }

    /// Infallibly constructs a post-custody local [`WindowsFirewallError`] carrying zero unconsumed single-use input slot.
    #[must_use]
    pub fn from_post_custody_local(params: WindowsFirewallPostCustodyLocalParams) -> Self {
        Self {
            state: Box::new(WindowsFirewallErrorState::PostCustody {
                disposition: params.disposition,
                cause: WindowsFirewallErrorCause::LocalFailure(params.detail),
            }),
        }
    }

    /// Infallibly constructs a pre-effect [`WindowsFirewallError`] carrying an upstream [`FirewallDeclarationError`] unchanged.
    #[must_use]
    pub fn from_declaration_error(params: WindowsFirewallDeclarationFailureParams) -> Self {
        Self {
            state: Box::new(WindowsFirewallErrorState::PreEffect {
                disposition: params.disposition,
                cause: WindowsFirewallErrorCause::FirewallDeclaration(params.error),
                unconsumed_presence_nonce: params.unconsumed_presence_nonce,
            }),
        }
    }

    /// Infallibly constructs a presence-free [`WindowsFirewallError`] preserving an inner [`IdempotencyStoreError`] unchanged.
    #[must_use]
    pub fn from_idempotency_store_without_presence(
        params: WindowsFirewallStoreOnlyFailureParams,
    ) -> Self {
        let disposition = map_store_disposition(params.error.disposition());
        let cause = WindowsFirewallErrorCause::IdempotencyStore(Box::new(params.error));
        match disposition.into_narrowing() {
            FirewallDispositionNarrowing::PreEffect(pre_disposition) => Self {
                state: Box::new(WindowsFirewallErrorState::PreEffect {
                    disposition: pre_disposition,
                    cause,
                    unconsumed_presence_nonce: None,
                }),
            },
            FirewallDispositionNarrowing::PostCustody(post_disposition) => Self {
                state: Box::new(WindowsFirewallErrorState::PostCustody {
                    disposition: post_disposition,
                    cause,
                }),
            },
        }
    }

    /// Returns the fixed target host platform identifier (`FirewallIdentifier::Windows`).
    #[must_use]
    pub const fn target_platform(&self) -> FirewallIdentifier {
        WINDOWS_FIREWALL_IDENTIFIER
    }

    /// Returns the concrete-independent [`FirewallDisposition`] classifying this failure.
    #[must_use]
    pub const fn disposition(&self) -> FirewallDisposition {
        match &*self.state {
            WindowsFirewallErrorState::PreEffect { disposition, .. } => {
                disposition.into_disposition()
            }
            WindowsFirewallErrorState::PostCustody { disposition, .. } => {
                disposition.into_disposition()
            }
        }
    }

    /// Classifies which cause arm this error carries.
    #[must_use]
    pub const fn cause_kind(&self) -> WindowsFirewallErrorCauseKind {
        self.cause().kind()
    }

    /// Borrows the closed [`WindowsFirewallErrorCause`].
    #[must_use]
    pub const fn cause(&self) -> &WindowsFirewallErrorCause {
        match &*self.state {
            WindowsFirewallErrorState::PreEffect { cause, .. }
            | WindowsFirewallErrorState::PostCustody { cause, .. } => cause,
        }
    }

    /// Borrows the sanitized [`WindowsFirewallLocalDetail`] when this error holds a local failure.
    #[must_use]
    pub const fn local_detail(&self) -> Option<&WindowsFirewallLocalDetail> {
        self.cause().local_detail()
    }

    /// Borrows the upstream [`FirewallDeclarationError`] when this error holds a declaration failure.
    #[must_use]
    pub const fn firewall_declaration_error(&self) -> Option<&FirewallDeclarationError> {
        self.cause().firewall_declaration_error()
    }

    /// Borrows the inner [`IdempotencyStoreError`] when this error holds a store failure.
    #[must_use]
    pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        self.cause().idempotency_store_error()
    }

    /// Classifies this error onto its deterministic, consent-preserving [`FirewallRecoveryAction`] (`SI-19`, `ST-06`, `XA-04@v2`).
    #[must_use]
    pub fn recovery_action(&self) -> FirewallRecoveryAction {
        match self.cause() {
            WindowsFirewallErrorCause::LocalFailure(detail) => match self.disposition() {
                FirewallDisposition::SettledPostEffectFailure => {
                    FirewallRecoveryAction::InspectSettledOutcomeOrCompensate
                }
                FirewallDisposition::AmbiguousInFlightFailure => {
                    FirewallRecoveryAction::AwaitActiveLeaseOrReconcile
                }
                FirewallDisposition::ValueRefusal | FirewallDisposition::PreEffectFailure => {
                    detail.failure_kind().default_recovery_action()
                }
            },
            WindowsFirewallErrorCause::FirewallDeclaration(_) => {
                FirewallRecoveryAction::ReverifyConsentedRuleInput
            }
            WindowsFirewallErrorCause::IdempotencyStore(store_err) => {
                match store_err.refusal_kind() {
                    Some(
                        IdempotencyStoreRefusalKind::ReceiptFormRefusal
                        | IdempotencyStoreRefusalKind::KeyPayloadMismatch,
                    ) => FirewallRecoveryAction::ReverifyConsentedRuleInput,
                    Some(IdempotencyStoreRefusalKind::UnselectedIdentifier) => {
                        FirewallRecoveryAction::CheckConfiguredAdapterSelection
                    }
                    Some(
                        IdempotencyStoreRefusalKind::LiveLeaseConflict
                        | IdempotencyStoreRefusalKind::SupersededFencingToken
                        | IdempotencyStoreRefusalKind::LeaseLapsed,
                    ) => FirewallRecoveryAction::AwaitActiveLeaseOrReconcile,
                    Some(
                        IdempotencyStoreRefusalKind::ReplayedFailure
                        | IdempotencyStoreRefusalKind::RecordAlreadySettled
                        | IdempotencyStoreRefusalKind::AlreadyClaimedSingleUseOutput,
                    ) => FirewallRecoveryAction::InspectSettledOutcomeOrCompensate,
                    Some(
                        IdempotencyStoreRefusalKind::RecordNotFound
                        | IdempotencyStoreRefusalKind::RecordNotSettled,
                    ) => FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs,
                    None => match store_err.disposition() {
                        IdempotencyStoreDisposition::ValueRefusal => {
                            FirewallRecoveryAction::ReverifyConsentedRuleInput
                        }
                        IdempotencyStoreDisposition::PreEffectFailure => {
                            FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs
                        }
                        IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
                            FirewallRecoveryAction::AwaitActiveLeaseOrReconcile
                        }
                        IdempotencyStoreDisposition::SettledPostEffectFailure => {
                            FirewallRecoveryAction::InspectSettledOutcomeOrCompensate
                        }
                    },
                }
            }
        }
    }

    /// Reports whether an unconsumed single-use [`FirewallPresenceNonce`] is carried for by-value recovery.
    #[must_use]
    pub const fn has_unconsumed_presence_nonce(&self) -> bool {
        self.unconsumed_presence_nonce().is_some()
    }

    /// Borrows the carried unconsumed [`FirewallPresenceNonce`] without consuming `self`.
    #[must_use]
    pub const fn unconsumed_presence_nonce(&self) -> Option<&FirewallPresenceNonce> {
        match &*self.state {
            WindowsFirewallErrorState::PreEffect {
                unconsumed_presence_nonce,
                ..
            } => unconsumed_presence_nonce.as_ref(),
            WindowsFirewallErrorState::PostCustody { .. } => None,
        }
    }

    /// Projects the narrowed [`FirewallActivePresenceForm`] of any carried unconsumed presence nonce.
    #[must_use]
    pub const fn unconsumed_presence_active_form(&self) -> Option<FirewallActivePresenceForm> {
        match self.unconsumed_presence_nonce() {
            Some(nonce) => Some(nonce.active_form()),
            None => None,
        }
    }

    /// Projects the widened [`FirewallPresenceSlotFormDescriptor`] of any carried unconsumed presence nonce.
    #[must_use]
    pub const fn unconsumed_presence_slot_form(
        &self,
    ) -> Option<FirewallPresenceSlotFormDescriptor> {
        match self.unconsumed_presence_nonce() {
            Some(nonce) => Some(nonce.slot_form()),
            None => None,
        }
    }

    /// Projects the underlying [`SingleUseFormDescriptor`] of any carried unconsumed presence nonce.
    #[must_use]
    pub const fn unconsumed_single_use_form_descriptor(&self) -> Option<SingleUseFormDescriptor> {
        match self.unconsumed_presence_nonce() {
            Some(nonce) => Some(nonce.single_use_form_descriptor()),
            None => None,
        }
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
        match *self.state {
            WindowsFirewallErrorState::PreEffect {
                unconsumed_presence_nonce,
                ..
            } => unconsumed_presence_nonce,
            WindowsFirewallErrorState::PostCustody { .. } => None,
        }
    }

    /// Consumes `self` by value into [`WindowsFirewallErrorSplit`] preserving the presence-free error alongside any recovered [`FirewallPresenceNonce`].
    #[must_use]
    pub fn split_unconsumed_presence_nonce(self) -> WindowsFirewallErrorSplit {
        match *self.state {
            WindowsFirewallErrorState::PreEffect {
                disposition,
                cause,
                unconsumed_presence_nonce,
            } => WindowsFirewallErrorSplit {
                error_without_presence: Self {
                    state: Box::new(WindowsFirewallErrorState::PreEffect {
                        disposition,
                        cause,
                        unconsumed_presence_nonce: None,
                    }),
                },
                unconsumed_presence_nonce,
            },
            WindowsFirewallErrorState::PostCustody { disposition, cause } => {
                WindowsFirewallErrorSplit {
                    error_without_presence: Self {
                        state: Box::new(WindowsFirewallErrorState::PostCustody {
                            disposition,
                            cause,
                        }),
                    },
                    unconsumed_presence_nonce: None,
                }
            }
        }
    }

    /// Lifts `self` into pointer-sized [`FirewallError`], hoisting any unconsumed [`FirewallPresenceNonce`] onto [`FirewallError`] and preserving the presence-free `WindowsFirewallError` as the opaque [`BoxedFirewallMemberError`].
    #[must_use]
    pub fn into_firewall_error(self) -> FirewallError {
        match self.disposition().into_narrowing() {
            FirewallDispositionNarrowing::PreEffect(disposition) => {
                let WindowsFirewallErrorSplit {
                    error_without_presence,
                    unconsumed_presence_nonce,
                } = self.split_unconsumed_presence_nonce();
                let member_source: BoxedFirewallMemberError = Box::new(error_without_presence);
                FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
                    disposition,
                    member_source,
                    unconsumed_presence_nonce,
                })
            }
            FirewallDispositionNarrowing::PostCustody(disposition) => {
                let member_source: BoxedFirewallMemberError = Box::new(self);
                FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
                    disposition,
                    member_source,
                })
            }
        }
    }
}

impl Error for WindowsFirewallError {
    fn source(&self) -> FirewallStdErrorSourceBorrow<'_> {
        match self.cause() {
            WindowsFirewallErrorCause::LocalFailure(_) => None,
            WindowsFirewallErrorCause::FirewallDeclaration(decl_err) => Some(decl_err),
            WindowsFirewallErrorCause::IdempotencyStore(store_err) => Some(store_err.as_ref()),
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

impl PartialEq for WindowsFirewallError {
    fn eq(&self, other: &Self) -> bool {
        self.disposition() == other.disposition()
            && self.cause() == other.cause()
            && presence_nonces_equal(
                self.unconsumed_presence_nonce(),
                other.unconsumed_presence_nonce(),
            )
    }
}

impl Eq for WindowsFirewallError {}

impl PartialEq for WindowsFirewallErrorSplit {
    fn eq(&self, other: &Self) -> bool {
        self.error_without_presence == other.error_without_presence
            && presence_nonces_equal(
                self.unconsumed_presence_nonce.as_ref(),
                other.unconsumed_presence_nonce.as_ref(),
            )
    }
}

impl Eq for WindowsFirewallErrorSplit {}
