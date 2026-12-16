//! Narrow compile-time lifecycle-valid disposition and cause projections plus total infallible `CipherError::from_valid` and `From<CipherValidErrorParams>` construction for [`super`].

use std::fmt::{Display, Formatter};

use super::interface::{
    CipherAmbiguousInFlightCause, CipherCause, CipherDisposition, CipherError,
    CipherPreEffectCause, CipherRecoveredSingleUseInputs, CipherRefusalDetail,
    CipherReplayedDisposition, CipherSettledPostEffectCause, CipherValidErrorParams,
    CipherValueRefusalCause,
};

impl CipherReplayedDisposition {
    /// Complete ordered array of all three closed [`CipherReplayedDisposition`] variants.
    pub const ALL: [Self; 3] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
    ];

    /// Total canonical lowercase snake-case spelling for this replayed failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
        }
    }

    /// Projects this narrow replayed disposition onto its matching [`CipherDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> CipherDisposition {
        match self {
            Self::ValueRefusal => CipherDisposition::ValueRefusal,
            Self::PreEffectFailure => CipherDisposition::PreEffectFailure,
            Self::SettledPostEffectFailure => CipherDisposition::SettledPostEffectFailure,
        }
    }
}

impl From<CipherReplayedDisposition> for CipherDisposition {
    fn from(value: CipherReplayedDisposition) -> Self {
        value.into_disposition()
    }
}

impl Display for CipherReplayedDisposition {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl CipherValueRefusalCause {
    /// Projects this narrow `ValueRefusal` cause onto [`CipherCause`].
    #[must_use]
    pub fn into_cause(self) -> CipherCause {
        match self {
            Self::MemberSource {
                member_identifier,
                source,
            } => CipherCause::MemberSource {
                member_identifier,
                source,
            },
            Self::ReceiptFormRefusal { slot, reason } => {
                CipherCause::FamilyRefusal(CipherRefusalDetail::ReceiptFormRefusal { slot, reason })
            }
            Self::CounterOverflow { reason } => {
                CipherCause::FamilyRefusal(CipherRefusalDetail::CounterOverflow { reason })
            }
            Self::AlignmentRefusal { reason } => {
                CipherCause::FamilyRefusal(CipherRefusalDetail::AlignmentRefusal { reason })
            }
            Self::UnselectedIdentifier { identifier } => {
                CipherCause::FamilyRefusal(CipherRefusalDetail::UnselectedIdentifier { identifier })
            }
            Self::KeyPayloadMismatch => {
                CipherCause::FamilyRefusal(CipherRefusalDetail::KeyPayloadMismatch)
            }
        }
    }
}

impl From<CipherValueRefusalCause> for CipherCause {
    fn from(cause: CipherValueRefusalCause) -> Self {
        cause.into_cause()
    }
}

impl CipherPreEffectCause {
    /// Projects this narrow `PreEffectFailure` cause onto [`CipherCause`].
    #[must_use]
    pub fn into_cause(self) -> CipherCause {
        match self {
            Self::MemberSource {
                member_identifier,
                source,
            } => CipherCause::MemberSource {
                member_identifier,
                source,
            },
            Self::ReceiptFormRefusal { slot, reason } => {
                CipherCause::FamilyRefusal(CipherRefusalDetail::ReceiptFormRefusal { slot, reason })
            }
            Self::CounterOverflow { reason } => {
                CipherCause::FamilyRefusal(CipherRefusalDetail::CounterOverflow { reason })
            }
            Self::AlignmentRefusal { reason } => {
                CipherCause::FamilyRefusal(CipherRefusalDetail::AlignmentRefusal { reason })
            }
            Self::UnselectedIdentifier { identifier } => {
                CipherCause::FamilyRefusal(CipherRefusalDetail::UnselectedIdentifier { identifier })
            }
            Self::KeyPayloadMismatch => {
                CipherCause::FamilyRefusal(CipherRefusalDetail::KeyPayloadMismatch)
            }
            Self::LiveLeaseConflict => {
                CipherCause::FamilyRefusal(CipherRefusalDetail::LiveLeaseConflict)
            }
        }
    }
}

impl From<CipherPreEffectCause> for CipherCause {
    fn from(cause: CipherPreEffectCause) -> Self {
        cause.into_cause()
    }
}

impl CipherSettledPostEffectCause {
    /// Projects this narrow `SettledPostEffectFailure` cause onto [`CipherCause`].
    #[must_use]
    pub fn into_cause(self) -> CipherCause {
        match self {
            Self::MemberSource {
                member_identifier,
                source,
            } => CipherCause::MemberSource {
                member_identifier,
                source,
            },
            Self::AlreadyClaimedSingleUseOutput => {
                CipherCause::FamilyRefusal(CipherRefusalDetail::AlreadyClaimedSingleUseOutput)
            }
        }
    }
}

impl From<CipherSettledPostEffectCause> for CipherCause {
    fn from(cause: CipherSettledPostEffectCause) -> Self {
        cause.into_cause()
    }
}

impl CipherAmbiguousInFlightCause {
    /// Projects this narrow `AmbiguousInFlightFailure` cause onto [`CipherCause`].
    #[must_use]
    pub fn into_cause(self) -> CipherCause {
        match self {
            Self::MemberSource {
                member_identifier,
                source,
            } => CipherCause::MemberSource {
                member_identifier,
                source,
            },
            Self::LiveLeaseConflict => {
                CipherCause::FamilyRefusal(CipherRefusalDetail::LiveLeaseConflict)
            }
        }
    }
}

impl From<CipherAmbiguousInFlightCause> for CipherCause {
    fn from(cause: CipherAmbiguousInFlightCause) -> Self {
        cause.into_cause()
    }
}

impl CipherError {
    /// Constructs [`CipherError`] infallibly from compile-time lifecycle-valid [`CipherValidErrorParams`] with zero runtime validation failure arm.
    #[must_use]
    pub fn from_valid(params: CipherValidErrorParams) -> Self {
        match params {
            CipherValidErrorParams::ValueRefusal {
                cause,
                unconsumed_inputs,
            } => Self::from_unchecked(
                CipherDisposition::ValueRefusal,
                cause.into_cause(),
                unconsumed_inputs,
            ),
            CipherValidErrorParams::PreEffectFailure {
                cause,
                unconsumed_inputs,
            } => Self::from_unchecked(
                CipherDisposition::PreEffectFailure,
                cause.into_cause(),
                unconsumed_inputs,
            ),
            CipherValidErrorParams::ReplayedFailure {
                disposition,
                outcome,
            } => Self::from_unchecked(
                disposition.into_disposition(),
                CipherCause::FamilyRefusal(CipherRefusalDetail::ReplayedFailure { outcome }),
                CipherRecoveredSingleUseInputs {
                    piece_group_key: None,
                    initialization_vector: None,
                },
            ),
            CipherValidErrorParams::SettledPostEffectFailure { cause } => Self::from_unchecked(
                CipherDisposition::SettledPostEffectFailure,
                cause.into_cause(),
                CipherRecoveredSingleUseInputs {
                    piece_group_key: None,
                    initialization_vector: None,
                },
            ),
            CipherValidErrorParams::AmbiguousInFlightFailure { cause } => Self::from_unchecked(
                CipherDisposition::AmbiguousInFlightFailure,
                cause.into_cause(),
                CipherRecoveredSingleUseInputs {
                    piece_group_key: None,
                    initialization_vector: None,
                },
            ),
        }
    }
}

impl From<CipherValidErrorParams> for CipherError {
    fn from(params: CipherValidErrorParams) -> Self {
        Self::from_valid(params)
    }
}
