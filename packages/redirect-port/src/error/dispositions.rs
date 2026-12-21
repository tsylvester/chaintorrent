//! Closed-set disposition tables, canonical spellings and tags, boundary admission, custody/replay predicates, and narrowings/widenings for [`super`].

use super::identifiers::{admit_by_name, admit_by_tag};
use super::interface::{
    RedirectDisposition, RedirectDispositionCustodyNarrowing, RedirectDispositionReplayNarrowing,
    RedirectDispositionReturn, RedirectErrorAdmissionError, RedirectErrorDomain,
    RedirectPostCustodyDisposition, RedirectPostCustodyDispositionReturn,
    RedirectPreEffectDisposition, RedirectPreEffectDispositionReturn, RedirectReplayDisposition,
    RedirectReplayDispositionReturn,
};

impl RedirectDisposition {
    /// Complete ordered array of all [`RedirectDisposition`] variants in strictly ascending `Ord` and tag order.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=4_u8`) for `self`.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
            Self::SettledPostEffectFailure => 3_u8,
            Self::AmbiguousInFlightFailure => 4_u8,
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`RedirectDisposition`].
    pub fn from_name(name: &str) -> RedirectDispositionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            RedirectErrorDomain::Disposition,
            name,
        )
    }

    /// Admits a nonzero boundary tag into [`RedirectDisposition`].
    pub fn from_tag(tag: u8) -> RedirectDispositionReturn {
        admit_by_tag(&Self::ALL, Self::tag, RedirectErrorDomain::Disposition, tag)
    }

    /// Reports whether `self` admits attaching an unconsumed single-use wrapper (`ValueRefusal` and `PreEffectFailure`).
    #[must_use]
    pub const fn admits_unconsumed_single_use(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Reports whether `self` admits a settled `ReplayedFailure` observation (`ValueRefusal` and `SettledPostEffectFailure`).
    #[must_use]
    pub const fn admits_replayed_failure(self) -> bool {
        match self {
            Self::ValueRefusal | Self::SettledPostEffectFailure => true,
            Self::PreEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Consumes `self` into the closed pre-effect vs post-custody [`RedirectDispositionCustodyNarrowing`] partition.
    #[must_use]
    pub const fn into_custody_narrowing(self) -> RedirectDispositionCustodyNarrowing {
        match self {
            Self::ValueRefusal => RedirectDispositionCustodyNarrowing::PreEffect(
                RedirectPreEffectDisposition::ValueRefusal,
            ),
            Self::PreEffectFailure => RedirectDispositionCustodyNarrowing::PreEffect(
                RedirectPreEffectDisposition::PreEffectFailure,
            ),
            Self::SettledPostEffectFailure => RedirectDispositionCustodyNarrowing::PostCustody(
                RedirectPostCustodyDisposition::SettledPostEffectFailure,
            ),
            Self::AmbiguousInFlightFailure => RedirectDispositionCustodyNarrowing::PostCustody(
                RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
            ),
        }
    }

    /// Consumes `self` into the closed replay-admitted vs non-replay [`RedirectDispositionReplayNarrowing`] partition.
    #[must_use]
    pub const fn into_replay_narrowing(self) -> RedirectDispositionReplayNarrowing {
        match self {
            Self::ValueRefusal => {
                RedirectDispositionReplayNarrowing::Replay(RedirectReplayDisposition::ValueRefusal)
            }
            Self::SettledPostEffectFailure => RedirectDispositionReplayNarrowing::Replay(
                RedirectReplayDisposition::SettledPostEffectFailure,
            ),
            Self::PreEffectFailure => {
                RedirectDispositionReplayNarrowing::NonReplay(Self::PreEffectFailure)
            }
            Self::AmbiguousInFlightFailure => {
                RedirectDispositionReplayNarrowing::NonReplay(Self::AmbiguousInFlightFailure)
            }
        }
    }
}

impl TryFrom<&str> for RedirectDisposition {
    type Error = RedirectErrorAdmissionError;

    fn try_from(name: &str) -> RedirectDispositionReturn {
        Self::from_name(name)
    }
}

impl TryFrom<u8> for RedirectDisposition {
    type Error = RedirectErrorAdmissionError;

    fn try_from(tag: u8) -> RedirectDispositionReturn {
        Self::from_tag(tag)
    }
}

impl RedirectPreEffectDisposition {
    /// Complete ordered array of all [`RedirectPreEffectDisposition`] variants in strictly ascending `Ord` and tag order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=2_u8`) for `self`.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`RedirectPreEffectDisposition`].
    pub fn from_name(name: &str) -> RedirectPreEffectDispositionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            RedirectErrorDomain::PreEffectDisposition,
            name,
        )
    }

    /// Admits a nonzero boundary tag into [`RedirectPreEffectDisposition`].
    pub fn from_tag(tag: u8) -> RedirectPreEffectDispositionReturn {
        admit_by_tag(
            &Self::ALL,
            Self::tag,
            RedirectErrorDomain::PreEffectDisposition,
            tag,
        )
    }

    /// Infallibly widens `self` into [`RedirectDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> RedirectDisposition {
        match self {
            Self::ValueRefusal => RedirectDisposition::ValueRefusal,
            Self::PreEffectFailure => RedirectDisposition::PreEffectFailure,
        }
    }
}

impl TryFrom<&str> for RedirectPreEffectDisposition {
    type Error = RedirectErrorAdmissionError;

    fn try_from(name: &str) -> RedirectPreEffectDispositionReturn {
        Self::from_name(name)
    }
}

impl TryFrom<u8> for RedirectPreEffectDisposition {
    type Error = RedirectErrorAdmissionError;

    fn try_from(tag: u8) -> RedirectPreEffectDispositionReturn {
        Self::from_tag(tag)
    }
}

impl RedirectPostCustodyDisposition {
    /// Complete ordered array of all [`RedirectPostCustodyDisposition`] variants in strictly ascending `Ord` and tag order.
    pub const ALL: [Self; 2] = [
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=2_u8`) for `self`.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::SettledPostEffectFailure => 1_u8,
            Self::AmbiguousInFlightFailure => 2_u8,
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`RedirectPostCustodyDisposition`].
    pub fn from_name(name: &str) -> RedirectPostCustodyDispositionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            RedirectErrorDomain::PostCustodyDisposition,
            name,
        )
    }

    /// Admits a nonzero boundary tag into [`RedirectPostCustodyDisposition`].
    pub fn from_tag(tag: u8) -> RedirectPostCustodyDispositionReturn {
        admit_by_tag(
            &Self::ALL,
            Self::tag,
            RedirectErrorDomain::PostCustodyDisposition,
            tag,
        )
    }

    /// Infallibly widens `self` into [`RedirectDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> RedirectDisposition {
        match self {
            Self::SettledPostEffectFailure => RedirectDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlightFailure => RedirectDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl TryFrom<&str> for RedirectPostCustodyDisposition {
    type Error = RedirectErrorAdmissionError;

    fn try_from(name: &str) -> RedirectPostCustodyDispositionReturn {
        Self::from_name(name)
    }
}

impl TryFrom<u8> for RedirectPostCustodyDisposition {
    type Error = RedirectErrorAdmissionError;

    fn try_from(tag: u8) -> RedirectPostCustodyDispositionReturn {
        Self::from_tag(tag)
    }
}

impl RedirectReplayDisposition {
    /// Complete ordered array of all [`RedirectReplayDisposition`] variants in strictly ascending `Ord` and tag order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::SettledPostEffectFailure];

    /// Canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=2_u8`) for `self`.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::SettledPostEffectFailure => 2_u8,
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`RedirectReplayDisposition`].
    pub fn from_name(name: &str) -> RedirectReplayDispositionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            RedirectErrorDomain::ReplayDisposition,
            name,
        )
    }

    /// Admits a nonzero boundary tag into [`RedirectReplayDisposition`].
    pub fn from_tag(tag: u8) -> RedirectReplayDispositionReturn {
        admit_by_tag(
            &Self::ALL,
            Self::tag,
            RedirectErrorDomain::ReplayDisposition,
            tag,
        )
    }

    /// Infallibly widens `self` into [`RedirectDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> RedirectDisposition {
        match self {
            Self::ValueRefusal => RedirectDisposition::ValueRefusal,
            Self::SettledPostEffectFailure => RedirectDisposition::SettledPostEffectFailure,
        }
    }
}

impl TryFrom<&str> for RedirectReplayDisposition {
    type Error = RedirectErrorAdmissionError;

    fn try_from(name: &str) -> RedirectReplayDispositionReturn {
        Self::from_name(name)
    }
}

impl TryFrom<u8> for RedirectReplayDisposition {
    type Error = RedirectErrorAdmissionError;

    fn try_from(tag: u8) -> RedirectReplayDispositionReturn {
        Self::from_tag(tag)
    }
}
