//! Family-level refusal detail projections, widening/narrowing, and [`super::RedirectErrorCause`] inspection, downcasting, and structural equality for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;

use crate::declaration::RedirectDeclarationError;

use super::interface::{
    RedirectErrorCause, RedirectErrorCauseKind, RedirectLiveRefusalDetail, RedirectRefusalDetail,
    RedirectRefusalDetailNarrowing, RedirectRefusalKind,
};

impl RedirectLiveRefusalDetail {
    /// Projects `self` onto its closed [`RedirectRefusalKind`].
    #[must_use]
    pub const fn kind(&self) -> RedirectRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => RedirectRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => RedirectRefusalKind::UnselectedIdentifier,
            Self::LiveLeaseConflict => RedirectRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => RedirectRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                RedirectRefusalKind::AlreadyClaimedSingleUseOutput
            }
        }
    }

    /// Borrows the underlying [`RedirectDeclarationError`] when `self` is `ReceiptFormRefusal { declaration_error: Some(_), .. }`.
    #[must_use]
    pub const fn declaration_error(&self) -> Option<&RedirectDeclarationError> {
        match self {
            Self::ReceiptFormRefusal {
                declaration_error, ..
            } => declaration_error.as_ref(),
            Self::UnselectedIdentifier { .. }
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => None,
        }
    }

    /// Infallibly widens `self` into [`RedirectRefusalDetail`] without cloning.
    #[must_use]
    pub fn into_refusal_detail(self) -> RedirectRefusalDetail {
        match self {
            Self::ReceiptFormRefusal {
                expected_slot,
                declaration_error,
            } => RedirectRefusalDetail::ReceiptFormRefusal {
                expected_slot,
                declaration_error,
            },
            Self::UnselectedIdentifier { identifier } => {
                RedirectRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::LiveLeaseConflict => RedirectRefusalDetail::LiveLeaseConflict,
            Self::KeyPayloadMismatch => RedirectRefusalDetail::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                RedirectRefusalDetail::AlreadyClaimedSingleUseOutput
            }
        }
    }
}

impl RedirectRefusalDetail {
    /// Projects `self` onto its closed [`RedirectRefusalKind`].
    #[must_use]
    pub const fn kind(&self) -> RedirectRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => RedirectRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => RedirectRefusalKind::UnselectedIdentifier,
            Self::ReplayedFailure { .. } => RedirectRefusalKind::ReplayedFailure,
            Self::LiveLeaseConflict => RedirectRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => RedirectRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                RedirectRefusalKind::AlreadyClaimedSingleUseOutput
            }
        }
    }

    /// Borrows the underlying [`RedirectDeclarationError`] when `self` is `ReceiptFormRefusal { declaration_error: Some(_), .. }`.
    #[must_use]
    pub const fn declaration_error(&self) -> Option<&RedirectDeclarationError> {
        match self {
            Self::ReceiptFormRefusal {
                declaration_error, ..
            } => declaration_error.as_ref(),
            Self::UnselectedIdentifier { .. }
            | Self::ReplayedFailure { .. }
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => None,
        }
    }

    /// Borrows the data-only [`ObservedSettlementOutcome`] when `self` is [`Self::ReplayedFailure`].
    #[must_use]
    pub const fn replayed_outcome(&self) -> Option<&ObservedSettlementOutcome> {
        match self {
            Self::ReplayedFailure { outcome } => Some(outcome),
            Self::ReceiptFormRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => None,
        }
    }

    /// Consumes `self` into live [`RedirectLiveRefusalDetail`] vs settled [`RedirectRefusalDetailNarrowing::ReplayedFailure`].
    #[must_use]
    pub fn into_narrowing(self) -> RedirectRefusalDetailNarrowing {
        match self {
            Self::ReceiptFormRefusal {
                expected_slot,
                declaration_error,
            } => RedirectRefusalDetailNarrowing::Live(
                RedirectLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot,
                    declaration_error,
                },
            ),
            Self::UnselectedIdentifier { identifier } => RedirectRefusalDetailNarrowing::Live(
                RedirectLiveRefusalDetail::UnselectedIdentifier { identifier },
            ),
            Self::ReplayedFailure { outcome } => {
                RedirectRefusalDetailNarrowing::ReplayedFailure(outcome)
            }
            Self::LiveLeaseConflict => {
                RedirectRefusalDetailNarrowing::Live(RedirectLiveRefusalDetail::LiveLeaseConflict)
            }
            Self::KeyPayloadMismatch => {
                RedirectRefusalDetailNarrowing::Live(RedirectLiveRefusalDetail::KeyPayloadMismatch)
            }
            Self::AlreadyClaimedSingleUseOutput => RedirectRefusalDetailNarrowing::Live(
                RedirectLiveRefusalDetail::AlreadyClaimedSingleUseOutput,
            ),
        }
    }
}

impl RedirectErrorCause {
    /// Classifies whether `self` holds an opaque member source or a closed family-level refusal detail.
    #[must_use]
    pub const fn cause_kind(&self) -> RedirectErrorCauseKind {
        match self {
            Self::MemberSource(_) => RedirectErrorCauseKind::MemberSource,
            Self::RefusalDetail(_) => RedirectErrorCauseKind::RefusalDetail,
        }
    }

    /// Borrows the closed [`RedirectRefusalDetail`] when `self` is [`Self::RefusalDetail`].
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&RedirectRefusalDetail> {
        match self {
            Self::MemberSource(_) => None,
            Self::RefusalDetail(detail) => Some(detail),
        }
    }

    /// Borrows the uniquely owned opaque member error when `self` is [`Self::MemberSource`].
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        match self {
            Self::MemberSource(source) => Some(source.as_ref()),
            Self::RefusalDetail(_) => None,
        }
    }

    /// Downcasts the opaque member error by shared reference when `self` holds concrete error type `E`.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        match self {
            Self::MemberSource(source) => source.downcast_ref::<E>(),
            Self::RefusalDetail(_) => None,
        }
    }
}

impl PartialEq for RedirectErrorCause {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::MemberSource(_), Self::MemberSource(_)) => true,
            (Self::RefusalDetail(lhs), Self::RefusalDetail(rhs)) => lhs == rhs,
            (Self::MemberSource(_), Self::RefusalDetail(_))
            | (Self::RefusalDetail(_), Self::MemberSource(_)) => false,
        }
    }
}

impl Eq for RedirectErrorCause {}
