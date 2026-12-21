//! Closed-set unit identifier tables, canonical spellings and tags, and boundary admission for [`super`].

use super::interface::{
    RedirectPortAdmissionError, RedirectPortDomain, RedirectPortDomainReturn,
    RedirectSettlementObservationKind, RedirectSettlementObservationKindReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: RedirectPortDomain,
    name: &str,
) -> Result<T, RedirectPortAdmissionError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(RedirectPortAdmissionError::UnrecognizedIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

fn admit_by_tag<T: Copy>(
    all: &[T],
    tag_fn: fn(T) -> u8,
    domain: RedirectPortDomain,
    tag: u8,
) -> Result<T, RedirectPortAdmissionError> {
    for &variant in all {
        if tag_fn(variant) == tag {
            return Ok(variant);
        }
    }
    Err(RedirectPortAdmissionError::OutOfRangeIdentifierTag { domain, tag })
}

impl RedirectPortDomain {
    /// Complete ordered array of all [`RedirectPortDomain`] variants in strictly ascending `Ord` and tag order.
    pub const ALL: [Self; 2] = [Self::Domain, Self::ObservationKind];

    /// Canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::ObservationKind => "observation_kind",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=2_u8`) for `self`.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::ObservationKind => 2_u8,
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`RedirectPortDomain`].
    pub fn from_name(name: &str) -> RedirectPortDomainReturn {
        admit_by_name(&Self::ALL, Self::name, RedirectPortDomain::Domain, name)
    }

    /// Admits a nonzero boundary tag into [`RedirectPortDomain`].
    pub fn from_tag(tag: u8) -> RedirectPortDomainReturn {
        admit_by_tag(&Self::ALL, Self::tag, RedirectPortDomain::Domain, tag)
    }
}

impl TryFrom<&str> for RedirectPortDomain {
    type Error = RedirectPortAdmissionError;

    fn try_from(name: &str) -> RedirectPortDomainReturn {
        Self::from_name(name)
    }
}

impl TryFrom<u8> for RedirectPortDomain {
    type Error = RedirectPortAdmissionError;

    fn try_from(tag: u8) -> RedirectPortDomainReturn {
        Self::from_tag(tag)
    }
}

impl RedirectSettlementObservationKind {
    /// Complete ordered array of all [`RedirectSettlementObservationKind`] variants in strictly ascending `Ord` and tag order.
    pub const ALL: [Self; 3] = [
        Self::UnappliedOnHost,
        Self::CommittedOutput,
        Self::ObservedServiceState,
    ];

    /// Canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnappliedOnHost => "unapplied_on_host",
            Self::CommittedOutput => "committed_output",
            Self::ObservedServiceState => "observed_service_state",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=3_u8`) for `self`.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::UnappliedOnHost => 1_u8,
            Self::CommittedOutput => 2_u8,
            Self::ObservedServiceState => 3_u8,
        }
    }

    /// Admits a canonical lowercase snake-case boundary spelling into [`RedirectSettlementObservationKind`].
    pub fn from_name(name: &str) -> RedirectSettlementObservationKindReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            RedirectPortDomain::ObservationKind,
            name,
        )
    }

    /// Admits a nonzero boundary tag into [`RedirectSettlementObservationKind`].
    pub fn from_tag(tag: u8) -> RedirectSettlementObservationKindReturn {
        admit_by_tag(
            &Self::ALL,
            Self::tag,
            RedirectPortDomain::ObservationKind,
            tag,
        )
    }
}

impl TryFrom<&str> for RedirectSettlementObservationKind {
    type Error = RedirectPortAdmissionError;

    fn try_from(name: &str) -> RedirectSettlementObservationKindReturn {
        Self::from_name(name)
    }
}

impl TryFrom<u8> for RedirectSettlementObservationKind {
    type Error = RedirectPortAdmissionError;

    fn try_from(tag: u8) -> RedirectSettlementObservationKindReturn {
        Self::from_tag(tag)
    }
}
