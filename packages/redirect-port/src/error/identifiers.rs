//! Closed-set unit identifier tables, canonical spellings and tags, boundary admission, and receipt-slot projections for [`super`].

use crate::declaration::RedirectInputSlot;

use super::interface::{
    RedirectErrorAdmissionError, RedirectErrorCauseKind, RedirectErrorCauseKindReturn,
    RedirectErrorDomain, RedirectErrorDomainReturn, RedirectReceiptSlot, RedirectReceiptSlotReturn,
    RedirectRefusalKind, RedirectRefusalKindReturn,
};

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: RedirectErrorDomain,
    name: &str,
) -> Result<T, RedirectErrorAdmissionError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(RedirectErrorAdmissionError::UnrecognizedIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

pub(super) fn admit_by_tag<T: Copy>(
    all: &[T],
    tag_fn: fn(T) -> u8,
    domain: RedirectErrorDomain,
    tag: u8,
) -> Result<T, RedirectErrorAdmissionError> {
    for &variant in all {
        if tag_fn(variant) == tag {
            return Ok(variant);
        }
    }
    Err(RedirectErrorAdmissionError::OutOfRangeIdentifierTag { domain, tag })
}

impl RedirectErrorDomain {
    /// Complete ordered array of all [`RedirectErrorDomain`] variants in strictly ascending `Ord` and tag order.
    pub const ALL: [Self; 8] = [
        Self::Domain,
        Self::Disposition,
        Self::PreEffectDisposition,
        Self::PostCustodyDisposition,
        Self::ReplayDisposition,
        Self::ErrorCauseKind,
        Self::RefusalKind,
        Self::ReceiptSlot,
    ];

    /// Canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Disposition => "disposition",
            Self::PreEffectDisposition => "pre_effect_disposition",
            Self::PostCustodyDisposition => "post_custody_disposition",
            Self::ReplayDisposition => "replay_disposition",
            Self::ErrorCauseKind => "error_cause_kind",
            Self::RefusalKind => "refusal_kind",
            Self::ReceiptSlot => "receipt_slot",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=8_u8`) for `self`.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::Disposition => 2_u8,
            Self::PreEffectDisposition => 3_u8,
            Self::PostCustodyDisposition => 4_u8,
            Self::ReplayDisposition => 5_u8,
            Self::ErrorCauseKind => 6_u8,
            Self::RefusalKind => 7_u8,
            Self::ReceiptSlot => 8_u8,
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`RedirectErrorDomain`].
    pub fn from_name(name: &str) -> RedirectErrorDomainReturn {
        admit_by_name(&Self::ALL, Self::name, RedirectErrorDomain::Domain, name)
    }

    /// Admits a nonzero boundary tag into [`RedirectErrorDomain`].
    pub fn from_tag(tag: u8) -> RedirectErrorDomainReturn {
        admit_by_tag(&Self::ALL, Self::tag, RedirectErrorDomain::Domain, tag)
    }
}

impl TryFrom<&str> for RedirectErrorDomain {
    type Error = RedirectErrorAdmissionError;

    fn try_from(name: &str) -> RedirectErrorDomainReturn {
        Self::from_name(name)
    }
}

impl TryFrom<u8> for RedirectErrorDomain {
    type Error = RedirectErrorAdmissionError;

    fn try_from(tag: u8) -> RedirectErrorDomainReturn {
        Self::from_tag(tag)
    }
}

impl RedirectErrorCauseKind {
    /// Complete ordered array of all [`RedirectErrorCauseKind`] variants in strictly ascending `Ord` and tag order.
    pub const ALL: [Self; 2] = [Self::MemberSource, Self::RefusalDetail];

    /// Canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemberSource => "member_source",
            Self::RefusalDetail => "refusal_detail",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=2_u8`) for `self`.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::MemberSource => 1_u8,
            Self::RefusalDetail => 2_u8,
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`RedirectErrorCauseKind`].
    pub fn from_name(name: &str) -> RedirectErrorCauseKindReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            RedirectErrorDomain::ErrorCauseKind,
            name,
        )
    }

    /// Admits a nonzero boundary tag into [`RedirectErrorCauseKind`].
    pub fn from_tag(tag: u8) -> RedirectErrorCauseKindReturn {
        admit_by_tag(
            &Self::ALL,
            Self::tag,
            RedirectErrorDomain::ErrorCauseKind,
            tag,
        )
    }
}

impl TryFrom<&str> for RedirectErrorCauseKind {
    type Error = RedirectErrorAdmissionError;

    fn try_from(name: &str) -> RedirectErrorCauseKindReturn {
        Self::from_name(name)
    }
}

impl TryFrom<u8> for RedirectErrorCauseKind {
    type Error = RedirectErrorAdmissionError;

    fn try_from(tag: u8) -> RedirectErrorCauseKindReturn {
        Self::from_tag(tag)
    }
}

impl RedirectRefusalKind {
    /// Complete ordered array of all [`RedirectRefusalKind`] variants in strictly ascending `Ord` and tag order.
    pub const ALL: [Self; 6] = [
        Self::ReceiptFormRefusal,
        Self::UnselectedIdentifier,
        Self::ReplayedFailure,
        Self::LiveLeaseConflict,
        Self::KeyPayloadMismatch,
        Self::AlreadyClaimedSingleUseOutput,
    ];

    /// Canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReceiptFormRefusal => "receipt_form_refusal",
            Self::UnselectedIdentifier => "unselected_identifier",
            Self::ReplayedFailure => "replayed_failure",
            Self::LiveLeaseConflict => "live_lease_conflict",
            Self::KeyPayloadMismatch => "key_payload_mismatch",
            Self::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=6_u8`) for `self`.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ReceiptFormRefusal => 1_u8,
            Self::UnselectedIdentifier => 2_u8,
            Self::ReplayedFailure => 3_u8,
            Self::LiveLeaseConflict => 4_u8,
            Self::KeyPayloadMismatch => 5_u8,
            Self::AlreadyClaimedSingleUseOutput => 6_u8,
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`RedirectRefusalKind`].
    pub fn from_name(name: &str) -> RedirectRefusalKindReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            RedirectErrorDomain::RefusalKind,
            name,
        )
    }

    /// Admits a nonzero boundary tag into [`RedirectRefusalKind`].
    pub fn from_tag(tag: u8) -> RedirectRefusalKindReturn {
        admit_by_tag(&Self::ALL, Self::tag, RedirectErrorDomain::RefusalKind, tag)
    }
}

impl TryFrom<&str> for RedirectRefusalKind {
    type Error = RedirectErrorAdmissionError;

    fn try_from(name: &str) -> RedirectRefusalKindReturn {
        Self::from_name(name)
    }
}

impl TryFrom<u8> for RedirectRefusalKind {
    type Error = RedirectErrorAdmissionError;

    fn try_from(tag: u8) -> RedirectRefusalKindReturn {
        Self::from_tag(tag)
    }
}

impl RedirectReceiptSlot {
    /// Complete ordered array of all [`RedirectReceiptSlot`] variants in strictly ascending `Ord` and tag order.
    pub const ALL: [Self; 7] = [
        Self::ExecutionIdempotencyScope,
        Self::InputScopeTarget,
        Self::InputConsentNonce,
        Self::InputPriorSnapshot,
        Self::OutputOperation,
        Self::OutputActiveScope,
        Self::OutputBackupSnapshot,
    ];

    /// Canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ExecutionIdempotencyScope => "execution_idempotency_scope",
            Self::InputScopeTarget => "input_scope_target",
            Self::InputConsentNonce => "input_consent_nonce",
            Self::InputPriorSnapshot => "input_prior_snapshot",
            Self::OutputOperation => "output_operation",
            Self::OutputActiveScope => "output_active_scope",
            Self::OutputBackupSnapshot => "output_backup_snapshot",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=7_u8`) for `self`.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ExecutionIdempotencyScope => 1_u8,
            Self::InputScopeTarget => 2_u8,
            Self::InputConsentNonce => 3_u8,
            Self::InputPriorSnapshot => 4_u8,
            Self::OutputOperation => 5_u8,
            Self::OutputActiveScope => 6_u8,
            Self::OutputBackupSnapshot => 7_u8,
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`RedirectReceiptSlot`].
    pub fn from_name(name: &str) -> RedirectReceiptSlotReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            RedirectErrorDomain::ReceiptSlot,
            name,
        )
    }

    /// Admits a nonzero boundary tag into [`RedirectReceiptSlot`].
    pub fn from_tag(tag: u8) -> RedirectReceiptSlotReturn {
        admit_by_tag(&Self::ALL, Self::tag, RedirectErrorDomain::ReceiptSlot, tag)
    }

    /// Bijectively maps an input slot from [`crate::declaration`] to its `Input*` [`RedirectReceiptSlot`].
    #[must_use]
    pub const fn from_input_slot(slot: RedirectInputSlot) -> Self {
        match slot {
            RedirectInputSlot::ScopeTarget => Self::InputScopeTarget,
            RedirectInputSlot::ConsentNonce => Self::InputConsentNonce,
            RedirectInputSlot::PriorSnapshot => Self::InputPriorSnapshot,
        }
    }

    /// Projects `Input*` receipt slots back to [`RedirectInputSlot`], returning `None` for execution-key and output slots.
    #[must_use]
    pub const fn as_input_slot(self) -> Option<RedirectInputSlot> {
        match self {
            Self::InputScopeTarget => Some(RedirectInputSlot::ScopeTarget),
            Self::InputConsentNonce => Some(RedirectInputSlot::ConsentNonce),
            Self::InputPriorSnapshot => Some(RedirectInputSlot::PriorSnapshot),
            Self::ExecutionIdempotencyScope
            | Self::OutputOperation
            | Self::OutputActiveScope
            | Self::OutputBackupSnapshot => None,
        }
    }
}

impl TryFrom<&str> for RedirectReceiptSlot {
    type Error = RedirectErrorAdmissionError;

    fn try_from(name: &str) -> RedirectReceiptSlotReturn {
        Self::from_name(name)
    }
}

impl TryFrom<u8> for RedirectReceiptSlot {
    type Error = RedirectErrorAdmissionError;

    fn try_from(tag: u8) -> RedirectReceiptSlotReturn {
        Self::from_tag(tag)
    }
}
