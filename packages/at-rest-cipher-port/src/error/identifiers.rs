//! Closed error-domain, disposition, narrowed disposition, cause-kind, refusal-kind, and receipt-slot identifier admissions and form-descriptor projections for [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;

use crate::declaration::{AtRestPlaintextFormDescriptor, AtRestRecoverableInput};

use super::interface::{
    AtRestCipherCause, AtRestCipherCauseKind, AtRestCipherCauseKindAdmissionReturn,
    AtRestCipherDisposition, AtRestCipherDispositionAdmissionReturn, AtRestCipherErrorDomain,
    AtRestCipherErrorDomainAdmissionReturn, AtRestCipherErrorValidationReason,
    AtRestCipherRefusalDetail, AtRestCipherRefusalKind, AtRestCipherRefusalKindAdmissionReturn,
    AtRestLiveRefusalDetail, AtRestPostEffectDisposition, AtRestPreEffectDisposition,
    AtRestReceiptSlot, AtRestReceiptSlotAdmissionReturn, AtRestRecoverableInputDescriptors,
    InternalErrorIdentifierAdmissionReturn,
};

fn admit_error_identifier_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: AtRestCipherErrorDomain,
    candidate: &str,
) -> InternalErrorIdentifierAdmissionReturn<T> {
    for variant in all {
        if name_fn(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(AtRestCipherErrorValidationReason::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

macro_rules! impl_closed_error_identifier {
    (
        $ty:ident,
        $domain:expr,
        $ret:ty,
        $count:expr,
        [ $( $variant:ident => $name:literal ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete ordered array of all closed variants in strictly ascending `Ord` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Total canonical lowercase snake-case spelling for structured instrumentation rendering.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Admits boundary text matching one canonical variant spelling in [`Self::ALL`], failing closed otherwise.
            pub fn try_from_name(name: &str) -> $ret {
                admit_error_identifier_by_name(&Self::ALL, Self::name, $domain, name)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = AtRestCipherErrorValidationReason;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }
    };
}

impl_closed_error_identifier!(
    AtRestCipherErrorDomain,
    AtRestCipherErrorDomain::Domain,
    AtRestCipherErrorDomainAdmissionReturn,
    5,
    [
        Domain => "domain",
        Disposition => "disposition",
        CauseKind => "cause_kind",
        RefusalKind => "refusal_kind",
        ReceiptSlot => "receipt_slot",
    ]
);

impl_closed_error_identifier!(
    AtRestCipherDisposition,
    AtRestCipherErrorDomain::Disposition,
    AtRestCipherDispositionAdmissionReturn,
    4,
    [
        ValueRefusal => "value_refusal",
        PreEffectFailure => "pre_effect_failure",
        SettledPostEffectFailure => "settled_post_effect_failure",
        AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
    ]
);

impl_closed_error_identifier!(
    AtRestCipherCauseKind,
    AtRestCipherErrorDomain::CauseKind,
    AtRestCipherCauseKindAdmissionReturn,
    2,
    [
        MemberSource => "member_source",
        RefusalDetail => "refusal_detail",
    ]
);

impl_closed_error_identifier!(
    AtRestCipherRefusalKind,
    AtRestCipherErrorDomain::RefusalKind,
    AtRestCipherRefusalKindAdmissionReturn,
    6,
    [
        ReceiptFormRefusal => "receipt_form_refusal",
        UnselectedIdentifier => "unselected_identifier",
        ReplayedFailure => "replayed_failure",
        LiveLeaseConflict => "live_lease_conflict",
        KeyPayloadMismatch => "key_payload_mismatch",
        AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
    ]
);

impl_closed_error_identifier!(
    AtRestReceiptSlot,
    AtRestCipherErrorDomain::ReceiptSlot,
    AtRestReceiptSlotAdmissionReturn,
    7,
    [
        PlaintextSubject => "plaintext_subject",
        AssociatedDataContext => "associated_data_context",
        PairwiseSessionKey => "pairwise_session_key",
        Ciphertext => "ciphertext",
        ErasureReason => "erasure_reason",
        ErasureReceipt => "erasure_receipt",
        ClockTimestamp => "clock_timestamp",
    ]
);

impl AtRestCipherDisposition {
    /// Reports whether this disposition admits returning unconsumed pre-effect secret and single-use custody wrappers.
    #[must_use]
    pub const fn admits_recoverable_input(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }
}

impl AtRestPreEffectDisposition {
    /// Complete ordered array of all closed pre-effect dispositions in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Total canonical lowercase snake-case spelling matching widened [`AtRestCipherDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Total infallible widening into [`AtRestCipherDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> AtRestCipherDisposition {
        match self {
            Self::ValueRefusal => AtRestCipherDisposition::ValueRefusal,
            Self::PreEffectFailure => AtRestCipherDisposition::PreEffectFailure,
        }
    }
}

impl AtRestPostEffectDisposition {
    /// Complete ordered array of all closed post-effect dispositions in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::SettledPostEffect, Self::AmbiguousInFlight];

    /// Total canonical lowercase snake-case spelling matching widened [`AtRestCipherDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledPostEffect => "settled_post_effect_failure",
            Self::AmbiguousInFlight => "ambiguous_in_flight_failure",
        }
    }

    /// Total infallible widening into [`AtRestCipherDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> AtRestCipherDisposition {
        match self {
            Self::SettledPostEffect => AtRestCipherDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => AtRestCipherDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl AtRestLiveRefusalDetail {
    /// Projects the closed [`AtRestCipherRefusalKind`] for this live non-replay refusal detail.
    #[must_use]
    pub const fn kind(self) -> AtRestCipherRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => AtRestCipherRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => AtRestCipherRefusalKind::UnselectedIdentifier,
            Self::LiveLeaseConflict => AtRestCipherRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => AtRestCipherRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                AtRestCipherRefusalKind::AlreadyClaimedSingleUseOutput
            }
        }
    }

    /// Total infallible widening into [`AtRestCipherRefusalDetail`].
    #[must_use]
    pub const fn into_refusal_detail(self) -> AtRestCipherRefusalDetail {
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                AtRestCipherRefusalDetail::ReceiptFormRefusal { expected_slot }
            }
            Self::UnselectedIdentifier { identifier } => {
                AtRestCipherRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::LiveLeaseConflict => AtRestCipherRefusalDetail::LiveLeaseConflict,
            Self::KeyPayloadMismatch => AtRestCipherRefusalDetail::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                AtRestCipherRefusalDetail::AlreadyClaimedSingleUseOutput
            }
        }
    }
}

impl AtRestCipherRefusalDetail {
    /// Projects the closed [`AtRestCipherRefusalKind`] without borrowing carried payload values.
    #[must_use]
    pub const fn kind(&self) -> AtRestCipherRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => AtRestCipherRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => AtRestCipherRefusalKind::UnselectedIdentifier,
            Self::ReplayedFailure { .. } => AtRestCipherRefusalKind::ReplayedFailure,
            Self::LiveLeaseConflict => AtRestCipherRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => AtRestCipherRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                AtRestCipherRefusalKind::AlreadyClaimedSingleUseOutput
            }
        }
    }
}

impl AtRestCipherCause {
    /// Projects the closed [`AtRestCipherCauseKind`] distinguishing opaque member sources from family refusal details.
    #[must_use]
    pub const fn kind(&self) -> AtRestCipherCauseKind {
        match self {
            Self::MemberSource { .. } => AtRestCipherCauseKind::MemberSource,
            Self::RefusalDetail(_) => AtRestCipherCauseKind::RefusalDetail,
        }
    }
}

impl AtRestRecoverableInputDescriptors {
    /// Projects `Some(AtRestPlaintextFormDescriptor)` on `CustodySubject` and `SubjectWithPairwise`, or `None` on `PairwiseSessionKey`.
    #[must_use]
    pub const fn subject_form(self) -> Option<AtRestPlaintextFormDescriptor> {
        match self {
            Self::CustodySubject(subject_form) | Self::SubjectWithPairwise { subject_form, .. } => {
                Some(subject_form)
            }
            Self::PairwiseSessionKey(_) => None,
        }
    }

    /// Projects `Some(SecretFormDescriptor)` on `PairwiseSessionKey` and `SubjectWithPairwise`, or `None` on `CustodySubject`.
    #[must_use]
    pub const fn pairwise_session_key_form(self) -> Option<SecretFormDescriptor> {
        match self {
            Self::PairwiseSessionKey(pairwise_session_key_form)
            | Self::SubjectWithPairwise {
                pairwise_session_key_form,
                ..
            } => Some(pairwise_session_key_form),
            Self::CustodySubject(_) => None,
        }
    }

    /// Projects closed form descriptors from 3-arm `input` without reading, copying, or exposing secret bytes (`CR-07@v2`).
    #[must_use]
    pub fn from_recoverable_input(input: &AtRestRecoverableInput) -> Self {
        match input {
            AtRestRecoverableInput::CustodySubject(subject) => {
                Self::CustodySubject(subject.form_descriptor())
            }
            AtRestRecoverableInput::PairwiseSessionKey(pairwise_session_key) => {
                Self::PairwiseSessionKey(pairwise_session_key.form_descriptor())
            }
            AtRestRecoverableInput::SubjectWithPairwise {
                subject,
                pairwise_session_key,
            } => Self::SubjectWithPairwise {
                subject_form: subject.form_descriptor(),
                pairwise_session_key_form: pairwise_session_key.form_descriptor(),
            },
        }
    }
}
