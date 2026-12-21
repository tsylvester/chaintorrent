//! Constructors, accessors, bounded source-chain traversal, consuming single-use recovery, `Error` impl, and parameter equality for [`super::RedirectError`] and [`super::RedirectErrorValidationError`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};

use crate::declaration::RedirectDeclarationError;

use super::interface::{
    MAX_ERROR_SOURCE_CHAIN_DEPTH, RedirectDisposition, RedirectDispositionCustodyNarrowing,
    RedirectDispositionReplayNarrowing, RedirectError, RedirectErrorCause, RedirectErrorCauseKind,
    RedirectErrorConstructorParams, RedirectErrorParts, RedirectErrorSingleUseSplit,
    RedirectErrorTryNewReturn, RedirectErrorValidationError, RedirectLiveRefusalDetail,
    RedirectPostCustodyMemberErrorParams, RedirectPostCustodyRefusalDetailParams,
    RedirectPreEffectMemberErrorParams, RedirectPreEffectRefusalDetailParams, RedirectReceiptSlot,
    RedirectRefusalDetail, RedirectRefusalDetailNarrowing, RedirectReplayedFailureParams,
    RedirectSingleUseCommitErrorParams,
};

impl RedirectError {
    /// Fallible boundary constructor enforcing custody-versus-single-use and `ReplayedFailure` disposition invariants.
    pub fn try_new(params: RedirectErrorConstructorParams) -> RedirectErrorTryNewReturn {
        let RedirectErrorConstructorParams {
            disposition,
            cause,
            unconsumed_single_use,
        } = params;

        match cause {
            RedirectErrorCause::MemberSource(member_source) => {
                match disposition.into_custody_narrowing() {
                    RedirectDispositionCustodyNarrowing::PreEffect(pre_disp) => Ok(
                        Self::from_pre_effect_member(RedirectPreEffectMemberErrorParams {
                            disposition: pre_disp,
                            member_source,
                            unconsumed_single_use,
                        }),
                    ),
                    RedirectDispositionCustodyNarrowing::PostCustody(post_disp) => {
                        if let Some(wrapper) = unconsumed_single_use {
                            return Err(
                                RedirectErrorValidationError::PostCustodyCarriesSingleUse {
                                    disposition: post_disp.into_disposition(),
                                    unconsumed_single_use: wrapper,
                                },
                            );
                        }
                        Ok(Self::from_post_custody_member(
                            RedirectPostCustodyMemberErrorParams {
                                disposition: post_disp,
                                member_source,
                            },
                        ))
                    }
                }
            }
            RedirectErrorCause::RefusalDetail(detail) => match detail.into_narrowing() {
                RedirectRefusalDetailNarrowing::ReplayedFailure(outcome) => {
                    if let Some(wrapper) = unconsumed_single_use {
                        return Err(
                            RedirectErrorValidationError::ReplayedFailureCarriesSingleUse {
                                unconsumed_single_use: wrapper,
                            },
                        );
                    }
                    match disposition.into_replay_narrowing() {
                        RedirectDispositionReplayNarrowing::Replay(replay_disp) => {
                            Ok(Self::from_replayed_failure(RedirectReplayedFailureParams {
                                disposition: replay_disp,
                                outcome,
                            }))
                        }
                        RedirectDispositionReplayNarrowing::NonReplay(non_replay_disp) => Err(
                            RedirectErrorValidationError::InvalidReplayedFailureDisposition {
                                disposition: non_replay_disp,
                            },
                        ),
                    }
                }
                RedirectRefusalDetailNarrowing::Live(live_detail) => {
                    match disposition.into_custody_narrowing() {
                        RedirectDispositionCustodyNarrowing::PreEffect(pre_disp) => {
                            Ok(Self::from_pre_effect_refusal_detail(
                                RedirectPreEffectRefusalDetailParams {
                                    disposition: pre_disp,
                                    detail: live_detail,
                                    unconsumed_single_use,
                                },
                            ))
                        }
                        RedirectDispositionCustodyNarrowing::PostCustody(post_disp) => {
                            if let Some(wrapper) = unconsumed_single_use {
                                return Err(
                                    RedirectErrorValidationError::PostCustodyCarriesSingleUse {
                                        disposition: post_disp.into_disposition(),
                                        unconsumed_single_use: wrapper,
                                    },
                                );
                            }
                            Ok(Self::from_post_custody_refusal_detail(
                                RedirectPostCustodyRefusalDetailParams {
                                    disposition: post_disp,
                                    detail: live_detail,
                                },
                            ))
                        }
                    }
                }
            },
        }
    }

    /// Infallibly constructs a pre-effect opaque member-source [`RedirectError`] with optional unconsumed [`SingleUseWrapper`].
    #[must_use]
    pub fn from_pre_effect_member(params: RedirectPreEffectMemberErrorParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            cause: RedirectErrorCause::MemberSource(params.member_source),
            unconsumed_single_use: params.unconsumed_single_use,
        }
    }

    /// Infallibly constructs a post-custody opaque member-source [`RedirectError`] with `unconsumed_single_use == None`.
    #[must_use]
    pub fn from_post_custody_member(params: RedirectPostCustodyMemberErrorParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            cause: RedirectErrorCause::MemberSource(params.member_source),
            unconsumed_single_use: None,
        }
    }

    /// Infallibly constructs a pre-effect live refusal [`RedirectError`] with optional unconsumed [`SingleUseWrapper`].
    #[must_use]
    pub fn from_pre_effect_refusal_detail(params: RedirectPreEffectRefusalDetailParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            cause: RedirectErrorCause::RefusalDetail(params.detail.into_refusal_detail()),
            unconsumed_single_use: params.unconsumed_single_use,
        }
    }

    /// Infallibly constructs a post-custody live refusal [`RedirectError`] with `unconsumed_single_use == None`.
    #[must_use]
    pub fn from_post_custody_refusal_detail(
        params: RedirectPostCustodyRefusalDetailParams,
    ) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            cause: RedirectErrorCause::RefusalDetail(params.detail.into_refusal_detail()),
            unconsumed_single_use: None,
        }
    }

    /// Infallibly constructs a settled data-only `ReplayedFailure` [`RedirectError`] with `unconsumed_single_use == None`.
    #[must_use]
    pub fn from_replayed_failure(params: RedirectReplayedFailureParams) -> Self {
        Self {
            disposition: params.disposition.into_disposition(),
            cause: RedirectErrorCause::RefusalDetail(RedirectRefusalDetail::ReplayedFailure {
                outcome: params.outcome,
            }),
            unconsumed_single_use: None,
        }
    }

    /// Infallibly constructs a pre-effect `ReceiptFormRefusal` on `InputConsentNonce` from a refused [`boundary_wrappers::single_use_wrapper::SingleUseCommitError`], preserving its unconsumed [`SingleUseWrapper`].
    #[must_use]
    pub fn from_single_use_commit_error(params: RedirectSingleUseCommitErrorParams) -> Self {
        let reason = params.commit_error.reason;
        let wrapper = params.commit_error.into_unconsumed();
        Self::from_pre_effect_refusal_detail(RedirectPreEffectRefusalDetailParams {
            disposition: params.disposition,
            detail: RedirectLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: RedirectReceiptSlot::InputConsentNonce,
                declaration_error: Some(RedirectDeclarationError::SingleUseWrapper(reason)),
            },
            unconsumed_single_use: Some(wrapper),
        })
    }

    /// Returns the concrete-independent [`RedirectDisposition`] classifying this failure.
    #[must_use]
    pub const fn disposition(&self) -> RedirectDisposition {
        self.disposition
    }

    /// Classifies whether `self` carries an opaque member source or a closed family-level refusal detail.
    #[must_use]
    pub const fn cause_kind(&self) -> RedirectErrorCauseKind {
        self.cause.cause_kind()
    }

    /// Borrows the closed [`RedirectErrorCause`] held by `self`.
    #[must_use]
    pub const fn cause(&self) -> &RedirectErrorCause {
        &self.cause
    }

    /// Borrows the closed [`RedirectRefusalDetail`] when `self` carries a family-level refusal.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&RedirectRefusalDetail> {
        self.cause.refusal_detail()
    }

    /// Borrows the underlying [`RedirectDeclarationError`] when `self` carries a `ReceiptFormRefusal` with one.
    #[must_use]
    pub const fn declaration_error(&self) -> Option<&RedirectDeclarationError> {
        match self.cause.refusal_detail() {
            Some(detail) => detail.declaration_error(),
            None => None,
        }
    }

    /// Borrows the uniquely owned opaque member error when `self` carries [`RedirectErrorCause::MemberSource`].
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        self.cause.member_source()
    }

    /// Downcasts the opaque member error by shared reference when `self` carries concrete member error type `E`.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        self.cause.downcast_member_source::<E>()
    }

    /// Traverses `std::error::Error::source` up to [`MAX_ERROR_SOURCE_CHAIN_DEPTH`] hops to recover the first ancestor matching type `E`.
    #[must_use]
    pub fn find_source_in_chain<E: Error + 'static>(&self) -> Option<&E> {
        let mut current: Option<&(dyn Error + 'static)> = self.source();
        for _ in 0..MAX_ERROR_SOURCE_CHAIN_DEPTH {
            let src = current?;
            if let Some(found) = src.downcast_ref::<E>() {
                return Some(found);
            }
            current = src.source();
        }
        None
    }

    /// Reports whether `self` carries an unconsumed move-only [`SingleUseWrapper`] for pre-effect recovery.
    #[must_use]
    pub const fn has_unconsumed_single_use(&self) -> bool {
        self.unconsumed_single_use.is_some()
    }

    /// Borrows the [`SingleUseFormDescriptor`] of any carried unconsumed [`SingleUseWrapper`] without consuming `self`.
    #[must_use]
    pub const fn unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor> {
        match self.unconsumed_single_use.as_ref() {
            Some(wrapper) => Some(wrapper.form_descriptor()),
            None => None,
        }
    }

    /// Projects the [`SecretFormDescriptor`] of any carried secret-backed [`SingleUseWrapper`] (`None` when absent or `PublicUnscoped`).
    #[must_use]
    pub const fn unconsumed_secret_form(&self) -> Option<SecretFormDescriptor> {
        match self.unconsumed_single_use_form() {
            Some(form) => form.secret_form(),
            None => None,
        }
    }

    /// Consumes `self` by move to recover any carried unconsumed [`SingleUseWrapper`].
    #[must_use]
    pub fn into_unconsumed_single_use(self) -> Option<SingleUseWrapper> {
        self.unconsumed_single_use
    }

    /// Consumes `self` into [`RedirectErrorSingleUseSplit`], extracting any unconsumed [`SingleUseWrapper`] while preserving `RedirectError` intact with `unconsumed_single_use == None`.
    #[must_use]
    pub fn take_unconsumed_single_use(self) -> RedirectErrorSingleUseSplit {
        let Self {
            disposition,
            cause,
            unconsumed_single_use,
        } = self;
        RedirectErrorSingleUseSplit {
            error: Self {
                disposition,
                cause,
                unconsumed_single_use: None,
            },
            unconsumed_single_use,
        }
    }

    /// Consumes `self` into [`RedirectErrorParts`] moving disposition, cause, and any unconsumed [`SingleUseWrapper`] out by value.
    #[must_use]
    pub fn into_parts(self) -> RedirectErrorParts {
        RedirectErrorParts {
            disposition: self.disposition,
            cause: self.cause,
            unconsumed_single_use: self.unconsumed_single_use,
        }
    }
}

impl Error for RedirectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            RedirectErrorCause::MemberSource(source) => Some(source.as_ref()),
            RedirectErrorCause::RefusalDetail(detail) => match detail {
                RedirectRefusalDetail::ReceiptFormRefusal {
                    declaration_error: Some(decl_err),
                    ..
                } => Some(decl_err),
                RedirectRefusalDetail::ReceiptFormRefusal {
                    declaration_error: None,
                    ..
                }
                | RedirectRefusalDetail::UnselectedIdentifier { .. }
                | RedirectRefusalDetail::ReplayedFailure { .. }
                | RedirectRefusalDetail::LiveLeaseConflict
                | RedirectRefusalDetail::KeyPayloadMismatch
                | RedirectRefusalDetail::AlreadyClaimedSingleUseOutput => None,
            },
        }
    }
}

impl RedirectErrorValidationError {
    /// Reports whether `self` carries an intact unconsumed [`SingleUseWrapper`] returned by move.
    #[must_use]
    pub const fn has_unconsumed_single_use(&self) -> bool {
        match self {
            Self::PostCustodyCarriesSingleUse { .. }
            | Self::ReplayedFailureCarriesSingleUse { .. } => true,
            Self::InvalidReplayedFailureDisposition { .. } => false,
        }
    }

    /// Borrows the [`SingleUseFormDescriptor`] of any carried unconsumed [`SingleUseWrapper`] without consuming `self`.
    #[must_use]
    pub const fn unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor> {
        match self {
            Self::PostCustodyCarriesSingleUse {
                unconsumed_single_use,
                ..
            }
            | Self::ReplayedFailureCarriesSingleUse {
                unconsumed_single_use,
            } => Some(unconsumed_single_use.form_descriptor()),
            Self::InvalidReplayedFailureDisposition { .. } => None,
        }
    }

    /// Consumes `self` by move to recover any carried unconsumed [`SingleUseWrapper`].
    #[must_use]
    pub fn into_unconsumed_single_use(self) -> Option<SingleUseWrapper> {
        match self {
            Self::PostCustodyCarriesSingleUse {
                unconsumed_single_use,
                ..
            }
            | Self::ReplayedFailureCarriesSingleUse {
                unconsumed_single_use,
            } => Some(unconsumed_single_use),
            Self::InvalidReplayedFailureDisposition { .. } => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for RedirectPreEffectMemberErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.unconsumed_single_use == other.unconsumed_single_use
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for RedirectPreEffectMemberErrorParams {}

impl PartialEq for RedirectPostCustodyMemberErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
    }
}

impl Eq for RedirectPostCustodyMemberErrorParams {}
