//! Move-only [`FirewallError`] constructors, inspection, single-use presence recovery, `KMAC256` fingerprinting, and outer equality for [`super`].

use std::error::Error;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::declaration::{
    FirewallActivePresenceForm, FirewallPresenceNonce, FirewallPresenceSlotFormDescriptor,
};

use super::interface::{
    FirewallCauseKind, FirewallDisposition, FirewallDispositionNarrowing, FirewallError,
    FirewallErrorCause, FirewallErrorConstructionError, FirewallErrorConstructorParams,
    FirewallErrorParts, FirewallErrorState, FirewallErrorTryNewReturn, FirewallMemberSourceBorrow,
    FirewallPostCustodyMemberParams, FirewallPostCustodyRefusalParams,
    FirewallPreEffectMemberParams, FirewallPreEffectRefusalParams, FirewallRecoveryAction,
    FirewallRefusalDetail, FirewallRefusalDetailNarrowing, FirewallRefusalKind,
    FirewallReplayedFailureParams, FirewallStdErrorSourceBorrow, FirewallUnconsumedDigestParams,
    FirewallUnconsumedDigestReturn,
};

impl FirewallError {
    /// Fallible boundary constructor enforcing that unconsumed single-use presence nonces never attach to post-custody dispositions or replayed failures.
    pub fn try_new(params: FirewallErrorConstructorParams) -> FirewallErrorTryNewReturn {
        let FirewallErrorConstructorParams {
            disposition,
            cause,
            unconsumed_presence_nonce,
        } = params;

        match disposition.into_narrowing() {
            FirewallDispositionNarrowing::PostCustody(post_disposition) => {
                if let Some(nonce) = unconsumed_presence_nonce {
                    drop(nonce);
                    return Err(
                        FirewallErrorConstructionError::UnconsumedPresenceOnPostCustodyDisposition {
                            disposition: post_disposition,
                        },
                    );
                }
                match cause {
                    FirewallErrorCause::MemberSource(member_source) => Ok(
                        Self::from_post_custody_member(FirewallPostCustodyMemberParams {
                            disposition: post_disposition,
                            member_source,
                        }),
                    ),
                    FirewallErrorCause::RefusalDetail(detail) => match detail.into_narrowing() {
                        FirewallRefusalDetailNarrowing::PreEffect(pre_detail) => Ok(
                            Self::from_post_custody_refusal(FirewallPostCustodyRefusalParams {
                                disposition: post_disposition,
                                detail: pre_detail,
                            }),
                        ),
                        FirewallRefusalDetailNarrowing::ReplayedFailure(outcome) => {
                            Ok(Self::from_replayed_failure(FirewallReplayedFailureParams {
                                disposition: post_disposition.into_disposition(),
                                outcome,
                            }))
                        }
                    },
                }
            }
            FirewallDispositionNarrowing::PreEffect(pre_disposition) => match cause {
                FirewallErrorCause::MemberSource(member_source) => Ok(
                    Self::from_pre_effect_member(FirewallPreEffectMemberParams {
                        disposition: pre_disposition,
                        member_source,
                        unconsumed_presence_nonce,
                    }),
                ),
                FirewallErrorCause::RefusalDetail(detail) => match detail.into_narrowing() {
                    FirewallRefusalDetailNarrowing::PreEffect(pre_detail) => Ok(
                        Self::from_pre_effect_refusal(FirewallPreEffectRefusalParams {
                            disposition: pre_disposition,
                            detail: pre_detail,
                            unconsumed_presence_nonce,
                        }),
                    ),
                    FirewallRefusalDetailNarrowing::ReplayedFailure(outcome) => {
                        if let Some(nonce) = unconsumed_presence_nonce {
                            drop(nonce);
                            return Err(
                                FirewallErrorConstructionError::UnconsumedPresenceOnReplayedFailure,
                            );
                        }
                        Ok(Self::from_replayed_failure(FirewallReplayedFailureParams {
                            disposition: pre_disposition.into_disposition(),
                            outcome,
                        }))
                    }
                },
            },
        }
    }

    /// Infallibly constructs a pre-effect opaque member-source [`FirewallError`] with optional unconsumed [`FirewallPresenceNonce`].
    #[must_use]
    pub fn from_pre_effect_member(params: FirewallPreEffectMemberParams) -> Self {
        Self {
            state: Box::new(FirewallErrorState::PreEffectMember {
                disposition: params.disposition,
                member_source: params.member_source,
                unconsumed_presence_nonce: params.unconsumed_presence_nonce,
            }),
        }
    }

    /// Infallibly constructs a post-custody opaque member-source [`FirewallError`] carrying zero unconsumed single-use input slot.
    #[must_use]
    pub fn from_post_custody_member(params: FirewallPostCustodyMemberParams) -> Self {
        Self {
            state: Box::new(FirewallErrorState::PostCustodyMember {
                disposition: params.disposition,
                member_source: params.member_source,
            }),
        }
    }

    /// Infallibly constructs a pre-effect non-replay refusal [`FirewallError`] with optional unconsumed [`FirewallPresenceNonce`].
    #[must_use]
    pub fn from_pre_effect_refusal(params: FirewallPreEffectRefusalParams) -> Self {
        Self {
            state: Box::new(FirewallErrorState::PreEffectRefusal {
                disposition: params.disposition,
                detail: params.detail.into_refusal_detail(),
                unconsumed_presence_nonce: params.unconsumed_presence_nonce,
            }),
        }
    }

    /// Infallibly constructs a post-custody non-replay refusal [`FirewallError`] carrying zero unconsumed single-use input slot.
    #[must_use]
    pub fn from_post_custody_refusal(params: FirewallPostCustodyRefusalParams) -> Self {
        Self {
            state: Box::new(FirewallErrorState::PostCustodyRefusal {
                disposition: params.disposition,
                detail: params.detail.into_refusal_detail(),
            }),
        }
    }

    /// Infallibly constructs a data-only settled `ReplayedFailure` [`FirewallError`] carrying zero unconsumed single-use input slot.
    #[must_use]
    pub fn from_replayed_failure(params: FirewallReplayedFailureParams) -> Self {
        Self {
            state: Box::new(FirewallErrorState::ReplayedFailure {
                disposition: params.disposition,
                detail: FirewallRefusalDetail::ReplayedFailure {
                    outcome: params.outcome,
                },
            }),
        }
    }

    /// Returns the concrete-independent [`FirewallDisposition`] classifying this failure.
    #[must_use]
    pub const fn disposition(&self) -> FirewallDisposition {
        match &*self.state {
            FirewallErrorState::PreEffectMember { disposition, .. }
            | FirewallErrorState::PreEffectRefusal { disposition, .. } => {
                disposition.into_disposition()
            }
            FirewallErrorState::PostCustodyMember { disposition, .. }
            | FirewallErrorState::PostCustodyRefusal { disposition, .. } => {
                disposition.into_disposition()
            }
            FirewallErrorState::ReplayedFailure { disposition, .. } => *disposition,
        }
    }

    /// Classifies whether this failure carries an opaque member source or a closed family-level refusal detail.
    #[must_use]
    pub const fn cause_kind(&self) -> FirewallCauseKind {
        match &*self.state {
            FirewallErrorState::PreEffectMember { .. }
            | FirewallErrorState::PostCustodyMember { .. } => FirewallCauseKind::MemberSource,
            FirewallErrorState::PreEffectRefusal { .. }
            | FirewallErrorState::PostCustodyRefusal { .. }
            | FirewallErrorState::ReplayedFailure { .. } => FirewallCauseKind::RefusalDetail,
        }
    }

    /// Borrows the closed [`FirewallRefusalDetail`] when this error carries a family-level refusal.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&FirewallRefusalDetail> {
        match &*self.state {
            FirewallErrorState::PreEffectMember { .. }
            | FirewallErrorState::PostCustodyMember { .. } => None,
            FirewallErrorState::PreEffectRefusal { detail, .. }
            | FirewallErrorState::PostCustodyRefusal { detail, .. }
            | FirewallErrorState::ReplayedFailure { detail, .. } => Some(detail),
        }
    }

    /// Projects the closed [`FirewallRefusalKind`] when this error carries a family-level refusal.
    #[must_use]
    pub const fn refusal_kind(&self) -> Option<FirewallRefusalKind> {
        match self.refusal_detail() {
            Some(detail) => Some(detail.kind()),
            None => None,
        }
    }

    /// Classifies this error onto its deterministic, consent-preserving [`FirewallRecoveryAction`] (`SI-19`, `XA-04@v2`).
    #[must_use]
    pub const fn recovery_action(&self) -> FirewallRecoveryAction {
        match self.refusal_kind() {
            Some(refusal_kind) => match refusal_kind {
                FirewallRefusalKind::ReceiptFormRefusal
                | FirewallRefusalKind::KeyPayloadMismatch => {
                    FirewallRecoveryAction::ReverifyConsentedRuleInput
                }
                FirewallRefusalKind::UnselectedIdentifier => {
                    FirewallRecoveryAction::CheckConfiguredAdapterSelection
                }
                FirewallRefusalKind::LiveLeaseConflict => {
                    FirewallRecoveryAction::AwaitActiveLeaseOrReconcile
                }
                FirewallRefusalKind::ReplayedFailure
                | FirewallRefusalKind::AlreadyClaimedSingleUseOutput => {
                    FirewallRecoveryAction::InspectSettledOutcomeOrCompensate
                }
            },
            None => match self.disposition() {
                FirewallDisposition::ValueRefusal => {
                    FirewallRecoveryAction::ReverifyConsentedRuleInput
                }
                FirewallDisposition::PreEffectFailure => {
                    FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs
                }
                FirewallDisposition::AmbiguousInFlightFailure => {
                    FirewallRecoveryAction::AwaitActiveLeaseOrReconcile
                }
                FirewallDisposition::SettledPostEffectFailure => {
                    FirewallRecoveryAction::InspectSettledOutcomeOrCompensate
                }
            },
        }
    }

    /// Borrows the uniquely owned opaque member error by shared trait-object reference when present.
    #[must_use]
    pub fn member_source(&self) -> FirewallMemberSourceBorrow<'_> {
        match &*self.state {
            FirewallErrorState::PreEffectMember { member_source, .. }
            | FirewallErrorState::PostCustodyMember { member_source, .. } => {
                Some(member_source.as_ref())
            }
            FirewallErrorState::PreEffectRefusal { .. }
            | FirewallErrorState::PostCustodyRefusal { .. }
            | FirewallErrorState::ReplayedFailure { .. } => None,
        }
    }

    /// Downcasts the opaque member error by shared reference when `self` holds concrete error type `E`.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        match &*self.state {
            FirewallErrorState::PreEffectMember { member_source, .. }
            | FirewallErrorState::PostCustodyMember { member_source, .. } => {
                member_source.downcast_ref::<E>()
            }
            FirewallErrorState::PreEffectRefusal { .. }
            | FirewallErrorState::PostCustodyRefusal { .. }
            | FirewallErrorState::ReplayedFailure { .. } => None,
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
            FirewallErrorState::PreEffectMember {
                unconsumed_presence_nonce,
                ..
            }
            | FirewallErrorState::PreEffectRefusal {
                unconsumed_presence_nonce,
                ..
            } => unconsumed_presence_nonce.as_ref(),
            FirewallErrorState::PostCustodyMember { .. }
            | FirewallErrorState::PostCustodyRefusal { .. }
            | FirewallErrorState::ReplayedFailure { .. } => None,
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
            FirewallErrorState::PreEffectMember {
                unconsumed_presence_nonce,
                ..
            }
            | FirewallErrorState::PreEffectRefusal {
                unconsumed_presence_nonce,
                ..
            } => unconsumed_presence_nonce,
            FirewallErrorState::PostCustodyMember { .. }
            | FirewallErrorState::PostCustodyRefusal { .. }
            | FirewallErrorState::ReplayedFailure { .. } => None,
        }
    }

    /// Consumes `self` by value into [`FirewallErrorParts`] carrying disposition, cause, and any unconsumed [`FirewallPresenceNonce`].
    #[must_use]
    pub fn into_parts(self) -> FirewallErrorParts {
        match *self.state {
            FirewallErrorState::PreEffectMember {
                disposition,
                member_source,
                unconsumed_presence_nonce,
            } => FirewallErrorParts {
                disposition: disposition.into_disposition(),
                cause: FirewallErrorCause::MemberSource(member_source),
                unconsumed_presence_nonce,
            },
            FirewallErrorState::PostCustodyMember {
                disposition,
                member_source,
            } => FirewallErrorParts {
                disposition: disposition.into_disposition(),
                cause: FirewallErrorCause::MemberSource(member_source),
                unconsumed_presence_nonce: None,
            },
            FirewallErrorState::PreEffectRefusal {
                disposition,
                detail,
                unconsumed_presence_nonce,
            } => FirewallErrorParts {
                disposition: disposition.into_disposition(),
                cause: FirewallErrorCause::RefusalDetail(detail),
                unconsumed_presence_nonce,
            },
            FirewallErrorState::PostCustodyRefusal {
                disposition,
                detail,
            } => FirewallErrorParts {
                disposition: disposition.into_disposition(),
                cause: FirewallErrorCause::RefusalDetail(detail),
                unconsumed_presence_nonce: None,
            },
            FirewallErrorState::ReplayedFailure {
                disposition,
                detail,
            } => FirewallErrorParts {
                disposition,
                cause: FirewallErrorCause::RefusalDetail(detail),
                unconsumed_presence_nonce: None,
            },
        }
    }
}

impl Error for FirewallError {
    fn source(&self) -> FirewallStdErrorSourceBorrow<'_> {
        match &*self.state {
            FirewallErrorState::PreEffectMember { member_source, .. }
            | FirewallErrorState::PostCustodyMember { member_source, .. } => {
                Some(member_source.as_ref())
            }
            FirewallErrorState::PreEffectRefusal { .. }
            | FirewallErrorState::PostCustodyRefusal { .. }
            | FirewallErrorState::ReplayedFailure { .. } => None,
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

impl PartialEq for FirewallError {
    fn eq(&self, other: &Self) -> bool {
        if self.disposition() != other.disposition() {
            return false;
        }
        let causes_match = match (self.refusal_detail(), other.refusal_detail()) {
            (None, None) => true,
            (Some(left), Some(right)) => left == right,
            (None, Some(_)) | (Some(_), None) => false,
        };
        causes_match
            && presence_nonces_equal(
                self.unconsumed_presence_nonce(),
                other.unconsumed_presence_nonce(),
            )
    }
}

impl Eq for FirewallError {}

impl PartialEq for FirewallErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.cause == other.cause
            && presence_nonces_equal(
                self.unconsumed_presence_nonce.as_ref(),
                other.unconsumed_presence_nonce.as_ref(),
            )
    }
}

impl Eq for FirewallErrorParts {}
