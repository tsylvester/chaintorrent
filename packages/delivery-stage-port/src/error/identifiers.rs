//! `ALL` slices, canonical spellings, nonzero `u8` wire codes, boundary admissions, and disposition projections/narrowings for domain and disposition identifiers in [`super`].

use super::interface::{
    DeliveryStageDisposition, DeliveryStageDispositionAdmissionReturn,
    DeliveryStageDispositionPhase, DeliveryStageErrorDomain,
    DeliveryStageErrorDomainAdmissionReturn, DeliveryStageErrorIdentifierError,
    PostCustodyDeliveryDisposition, PreEffectDeliveryDisposition, ReplayedFailureDisposition,
};

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: DeliveryStageErrorDomain,
    name: &str,
) -> Result<T, DeliveryStageErrorIdentifierError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(DeliveryStageErrorIdentifierError::UnrecognizedName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

macro_rules! impl_identifier_try_from {
    ($ty:ty, $ret:ty) => {
        impl TryFrom<&str> for $ty {
            type Error = DeliveryStageErrorIdentifierError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = DeliveryStageErrorIdentifierError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl DeliveryStageErrorDomain {
    /// Complete ordered array of all `5` closed [`DeliveryStageErrorDomain`] variants.
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::Disposition,
        Self::Capability,
        Self::RecoveryAction,
        Self::RefusalKind,
    ];

    /// Total canonical lowercase snake-case spelling for this identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Disposition => "disposition",
            Self::Capability => "capability",
            Self::RecoveryAction => "recovery_action",
            Self::RefusalKind => "refusal_kind",
        }
    }

    /// Admits boundary text into [`DeliveryStageErrorDomain`].
    pub fn try_from_name(name: &str) -> DeliveryStageErrorDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::Disposition => 2,
            Self::Capability => 3,
            Self::RecoveryAction => 4,
            Self::RefusalKind => 5,
        }
    }

    /// Admits a boundary `u8` wire code into [`DeliveryStageErrorDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> DeliveryStageErrorDomainAdmissionReturn {
        match wire_code {
            1 => Ok(Self::Domain),
            2 => Ok(Self::Disposition),
            3 => Ok(Self::Capability),
            4 => Ok(Self::RecoveryAction),
            5 => Ok(Self::RefusalKind),
            _ => Err(DeliveryStageErrorIdentifierError::InvalidWireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl_identifier_try_from!(
    DeliveryStageErrorDomain,
    DeliveryStageErrorDomainAdmissionReturn
);

impl DeliveryStageDisposition {
    /// Complete ordered array of all `4` closed [`DeliveryStageDisposition`] variants.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Total canonical lowercase snake-case spelling for this failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Admits boundary text into [`DeliveryStageDisposition`].
    pub fn try_from_name(name: &str) -> DeliveryStageDispositionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStageErrorDomain::Disposition,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1,
            Self::PreEffectFailure => 2,
            Self::SettledPostEffectFailure => 3,
            Self::AmbiguousInFlightFailure => 4,
        }
    }

    /// Admits a boundary `u8` wire code into [`DeliveryStageDisposition`].
    pub fn try_from_wire_code(wire_code: u8) -> DeliveryStageDispositionAdmissionReturn {
        match wire_code {
            1 => Ok(Self::ValueRefusal),
            2 => Ok(Self::PreEffectFailure),
            3 => Ok(Self::SettledPostEffectFailure),
            4 => Ok(Self::AmbiguousInFlightFailure),
            _ => Err(DeliveryStageErrorIdentifierError::InvalidWireCode {
                domain: DeliveryStageErrorDomain::Disposition,
                wire_code,
            }),
        }
    }

    /// Returns `true` for pre-effect dispositions (`ValueRefusal`, `PreEffectFailure`) admitting move-only single-use input recovery.
    #[must_use]
    pub const fn admits_pre_effect_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Returns `true` solely for `AmbiguousInFlightFailure`, where callers must reconcile the in-flight lease.
    #[must_use]
    pub const fn requires_reconciliation(self) -> bool {
        match self {
            Self::AmbiguousInFlightFailure => true,
            Self::ValueRefusal | Self::PreEffectFailure | Self::SettledPostEffectFailure => false,
        }
    }

    /// Returns `true` when an irreversible delivery effect may have executed (`SettledPostEffectFailure`, `AmbiguousInFlightFailure`).
    #[must_use]
    pub const fn effect_may_have_occurred(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => false,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => true,
        }
    }

    /// Consumes `self` into its narrowed [`DeliveryStageDispositionPhase`] via one exhaustive `match`.
    #[must_use]
    pub const fn into_phase(self) -> DeliveryStageDispositionPhase {
        match self {
            Self::ValueRefusal => {
                DeliveryStageDispositionPhase::PreEffect(PreEffectDeliveryDisposition::ValueRefusal)
            }
            Self::PreEffectFailure => DeliveryStageDispositionPhase::PreEffect(
                PreEffectDeliveryDisposition::PreEffectFailure,
            ),
            Self::SettledPostEffectFailure => DeliveryStageDispositionPhase::PostCustody(
                PostCustodyDeliveryDisposition::SettledPostEffect,
            ),
            Self::AmbiguousInFlightFailure => DeliveryStageDispositionPhase::PostCustody(
                PostCustodyDeliveryDisposition::AmbiguousInFlight,
            ),
        }
    }
}

impl_identifier_try_from!(
    DeliveryStageDisposition,
    DeliveryStageDispositionAdmissionReturn
);

impl PreEffectDeliveryDisposition {
    /// Complete ordered array of all `2` narrowed [`PreEffectDeliveryDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Total infallible widening onto [`DeliveryStageDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> DeliveryStageDisposition {
        match self {
            Self::ValueRefusal => DeliveryStageDisposition::ValueRefusal,
            Self::PreEffectFailure => DeliveryStageDisposition::PreEffectFailure,
        }
    }

    /// Total canonical lowercase snake-case spelling matching [`DeliveryStageDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_disposition().name()
    }

    /// Distinct nonzero `u8` wire code matching [`DeliveryStageDisposition::wire_code`] (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        self.into_disposition().wire_code()
    }
}

impl PostCustodyDeliveryDisposition {
    /// Complete ordered array of all `2` narrowed [`PostCustodyDeliveryDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::SettledPostEffect, Self::AmbiguousInFlight];

    /// Total infallible widening onto [`DeliveryStageDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> DeliveryStageDisposition {
        match self {
            Self::SettledPostEffect => DeliveryStageDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => DeliveryStageDisposition::AmbiguousInFlightFailure,
        }
    }

    /// Total canonical lowercase snake-case spelling matching [`DeliveryStageDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_disposition().name()
    }

    /// Distinct nonzero `u8` wire code matching [`DeliveryStageDisposition::wire_code`] (`3_u8`, `4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        self.into_disposition().wire_code()
    }
}

impl ReplayedFailureDisposition {
    /// Complete ordered array of all `2` narrowed [`ReplayedFailureDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::SettledPostEffectFailure];

    /// Total infallible widening onto [`DeliveryStageDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> DeliveryStageDisposition {
        match self {
            Self::ValueRefusal => DeliveryStageDisposition::ValueRefusal,
            Self::SettledPostEffectFailure => DeliveryStageDisposition::SettledPostEffectFailure,
        }
    }

    /// Total canonical lowercase snake-case spelling matching [`DeliveryStageDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_disposition().name()
    }

    /// Distinct nonzero `u8` wire code matching [`DeliveryStageDisposition::wire_code`] (`1_u8`, `3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        self.into_disposition().wire_code()
    }
}
