//! `ALL`, canonical spellings, boundary admission, disposition narrowing, and [`PairingUnknownIdentifierError`] implementations for [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use super::interface::{
    PairingDispositionNarrowing, PairingErrorDomain, PairingErrorDomainAdmissionReturn,
    PairingPostCustodyDisposition, PairingPostCustodyDispositionAdmissionReturn,
    PairingPreEffectDisposition, PairingPreEffectDispositionAdmissionReturn,
    PairingStageDisposition, PairingStageDispositionAdmissionReturn, PairingUnknownIdentifierError,
    PairingUnknownIdentifierErrorParams,
};

pub(super) fn admit_closed_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: PairingErrorDomain,
    name: &str,
) -> Result<T, PairingUnknownIdentifierError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(PairingUnknownIdentifierError::new(
        PairingUnknownIdentifierErrorParams {
            domain,
            unrecognized_name: name.to_owned(),
        },
    ))
}

impl PairingErrorDomain {
    /// All closed [`PairingErrorDomain`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 8] = [
        Self::Domain,
        Self::Disposition,
        Self::PreEffectDisposition,
        Self::PostCustodyDisposition,
        Self::RefusalKind,
        Self::FailedCapability,
        Self::RecoveryAction,
        Self::RecoverableInputsKind,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Disposition => "disposition",
            Self::PreEffectDisposition => "pre_effect_disposition",
            Self::PostCustodyDisposition => "post_custody_disposition",
            Self::RefusalKind => "refusal_kind",
            Self::FailedCapability => "failed_capability",
            Self::RecoveryAction => "recovery_action",
            Self::RecoverableInputsKind => "recoverable_inputs_kind",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingErrorDomain::Domain`].
    pub fn try_from_name(name: &str) -> PairingErrorDomainAdmissionReturn {
        admit_closed_name(&Self::ALL, Self::name, Self::Domain, name)
    }
}

impl TryFrom<&str> for PairingErrorDomain {
    type Error = PairingUnknownIdentifierError;

    fn try_from(value: &str) -> PairingErrorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingStageDisposition {
    /// All closed [`PairingStageDisposition`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingErrorDomain::Disposition`].
    pub fn try_from_name(name: &str) -> PairingStageDispositionAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingErrorDomain::Disposition,
            name,
        )
    }

    /// Returns `true` on `ValueRefusal` and `PreEffectFailure`, and `false` on post-custody dispositions.
    #[must_use]
    pub const fn admits_recoverable_single_use_inputs(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Narrows `self` into [`PairingDispositionNarrowing`] via one exhaustive `match` checking nothing again.
    #[must_use]
    pub const fn into_narrowing(self) -> PairingDispositionNarrowing {
        match self {
            Self::ValueRefusal => {
                PairingDispositionNarrowing::PreEffect(PairingPreEffectDisposition::ValueRefusal)
            }
            Self::PreEffectFailure => PairingDispositionNarrowing::PreEffect(
                PairingPreEffectDisposition::PreEffectFailure,
            ),
            Self::SettledPostEffectFailure => PairingDispositionNarrowing::PostCustody(
                PairingPostCustodyDisposition::SettledPostEffect,
            ),
            Self::AmbiguousInFlightFailure => PairingDispositionNarrowing::PostCustody(
                PairingPostCustodyDisposition::AmbiguousInFlight,
            ),
        }
    }
}

impl TryFrom<&str> for PairingStageDisposition {
    type Error = PairingUnknownIdentifierError;

    fn try_from(value: &str) -> PairingStageDispositionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingPreEffectDisposition {
    /// All closed [`PairingPreEffectDisposition`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingErrorDomain::PreEffectDisposition`].
    pub fn try_from_name(name: &str) -> PairingPreEffectDispositionAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingErrorDomain::PreEffectDisposition,
            name,
        )
    }

    /// Widens this pre-effect disposition infallibly to [`PairingStageDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> PairingStageDisposition {
        match self {
            Self::ValueRefusal => PairingStageDisposition::ValueRefusal,
            Self::PreEffectFailure => PairingStageDisposition::PreEffectFailure,
        }
    }
}

impl TryFrom<&str> for PairingPreEffectDisposition {
    type Error = PairingUnknownIdentifierError;

    fn try_from(value: &str) -> PairingPreEffectDispositionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingPostCustodyDisposition {
    /// All closed [`PairingPostCustodyDisposition`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 2] = [Self::SettledPostEffect, Self::AmbiguousInFlight];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledPostEffect => "settled_post_effect_failure",
            Self::AmbiguousInFlight => "ambiguous_in_flight_failure",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingErrorDomain::PostCustodyDisposition`].
    pub fn try_from_name(name: &str) -> PairingPostCustodyDispositionAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingErrorDomain::PostCustodyDisposition,
            name,
        )
    }

    /// Widens this post-custody disposition infallibly to [`PairingStageDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> PairingStageDisposition {
        match self {
            Self::SettledPostEffect => PairingStageDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => PairingStageDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl TryFrom<&str> for PairingPostCustodyDisposition {
    type Error = PairingUnknownIdentifierError;

    fn try_from(value: &str) -> PairingPostCustodyDispositionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingUnknownIdentifierError {
    /// Constructs a [`PairingUnknownIdentifierError`] infallibly from its typed [`PairingErrorDomain`] and unrecognized spelling.
    #[must_use]
    pub fn new(params: PairingUnknownIdentifierErrorParams) -> Self {
        Self {
            domain: params.domain,
            unrecognized_name: params.unrecognized_name,
        }
    }

    /// Returns the closed [`PairingErrorDomain`] whose boundary lookup failed.
    #[must_use]
    pub const fn domain(&self) -> PairingErrorDomain {
        self.domain
    }

    /// Borrows the unrecognized boundary spelling text.
    #[must_use]
    pub fn unrecognized_name(&self) -> &str {
        &self.unrecognized_name
    }
}

impl Display for PairingUnknownIdentifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unrecognized pairing error identifier in domain {}: {}",
            self.domain.name(),
            self.unrecognized_name
        )
    }
}

impl Error for PairingUnknownIdentifierError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
