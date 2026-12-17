//! Spellings, nonzero wire codes, boundary admissions, widening projections, and [`TransportNetworkOperationKind::narrow`] for closed disposition and network-operation subsets in [`super`].

use crate::declaration::TransportOperationKind;

use super::interface::{TransportDisposition, TransportErrorDomain, TransportErrorValidationError};
use super::interface_narrowings_and_params::{
    TransportAlreadyClaimedDisposition, TransportAlreadyClaimedDispositionAdmissionReturn,
    TransportLiveLeaseDisposition, TransportLiveLeaseDispositionAdmissionReturn,
    TransportNetworkOperationKind, TransportNetworkOperationKindAdmissionReturn,
    TransportOperationKindNarrowing, TransportReplayedFailureDisposition,
    TransportReplayedFailureDispositionAdmissionReturn, TransportUnselectedIdentifierDisposition,
    TransportUnselectedIdentifierDispositionAdmissionReturn,
};
use super::projections::{admit_by_name, admit_by_wire_code};

macro_rules! impl_closed_subset_identifier_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text into its owning closed variant by scanning [`Self::ALL`].
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary `u8` wire code into its owning closed variant by scanning [`Self::ALL`].
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = TransportErrorValidationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = TransportErrorValidationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl TransportUnselectedIdentifierDisposition {
    /// Complete ordered array of all two closed [`TransportUnselectedIdentifierDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Total canonical lowercase snake-case spelling for this unselected-identifier disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
        }
    }

    /// Widens this narrowed subset variant infallibly into [`TransportDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> TransportDisposition {
        match self {
            Self::ValueRefusal => TransportDisposition::ValueRefusal,
            Self::PreEffectFailure => TransportDisposition::PreEffectFailure,
        }
    }
}

impl_closed_subset_identifier_admissions!(
    TransportUnselectedIdentifierDisposition,
    TransportUnselectedIdentifierDispositionAdmissionReturn,
    TransportErrorDomain::UnselectedIdentifierDisposition
);

impl TransportLiveLeaseDisposition {
    /// Complete ordered array of all two closed [`TransportLiveLeaseDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::PreEffectFailure, Self::AmbiguousInFlightFailure];

    /// Total canonical lowercase snake-case spelling for this live-lease disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PreEffectFailure => "pre_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PreEffectFailure => 1_u8,
            Self::AmbiguousInFlightFailure => 2_u8,
        }
    }

    /// Widens this narrowed subset variant infallibly into [`TransportDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> TransportDisposition {
        match self {
            Self::PreEffectFailure => TransportDisposition::PreEffectFailure,
            Self::AmbiguousInFlightFailure => TransportDisposition::AmbiguousInFlightFailure,
        }
    }
}

impl_closed_subset_identifier_admissions!(
    TransportLiveLeaseDisposition,
    TransportLiveLeaseDispositionAdmissionReturn,
    TransportErrorDomain::LiveLeaseDisposition
);

impl TransportAlreadyClaimedDisposition {
    /// Complete ordered array of all two closed [`TransportAlreadyClaimedDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::SettledPostEffectFailure];

    /// Total canonical lowercase snake-case spelling for this already-claimed disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::SettledPostEffectFailure => 2_u8,
        }
    }

    /// Widens this narrowed subset variant infallibly into [`TransportDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> TransportDisposition {
        match self {
            Self::ValueRefusal => TransportDisposition::ValueRefusal,
            Self::SettledPostEffectFailure => TransportDisposition::SettledPostEffectFailure,
        }
    }
}

impl_closed_subset_identifier_admissions!(
    TransportAlreadyClaimedDisposition,
    TransportAlreadyClaimedDispositionAdmissionReturn,
    TransportErrorDomain::AlreadyClaimedDisposition
);

impl TransportReplayedFailureDisposition {
    /// Complete ordered array of all two closed [`TransportReplayedFailureDisposition`] variants.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::SettledPostEffectFailure];

    /// Total canonical lowercase snake-case spelling for this replayed-failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::SettledPostEffectFailure => 2_u8,
        }
    }

    /// Widens this narrowed subset variant infallibly into [`TransportDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> TransportDisposition {
        match self {
            Self::ValueRefusal => TransportDisposition::ValueRefusal,
            Self::SettledPostEffectFailure => TransportDisposition::SettledPostEffectFailure,
        }
    }
}

impl_closed_subset_identifier_admissions!(
    TransportReplayedFailureDisposition,
    TransportReplayedFailureDispositionAdmissionReturn,
    TransportErrorDomain::ReplayedFailureDisposition
);

impl TransportNetworkOperationKind {
    /// Complete ordered array of all two closed [`TransportNetworkOperationKind`] variants.
    pub const ALL: [Self; 2] = [
        Self::AcquireVerifiedPieces,
        Self::StageVerifiedObjectForSeeding,
    ];

    /// Total canonical lowercase snake-case spelling for this network operation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcquireVerifiedPieces => "acquire_verified_pieces",
            Self::StageVerifiedObjectForSeeding => "stage_verified_object_for_seeding",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AcquireVerifiedPieces => 1_u8,
            Self::StageVerifiedObjectForSeeding => 2_u8,
        }
    }

    /// Widens this narrowed network operation kind infallibly into [`TransportOperationKind`].
    #[must_use]
    pub const fn into_operation_kind(self) -> TransportOperationKind {
        match self {
            Self::AcquireVerifiedPieces => TransportOperationKind::AcquireVerifiedPieces,
            Self::StageVerifiedObjectForSeeding => {
                TransportOperationKind::StageVerifiedObjectForSeeding
            }
        }
    }

    /// Totally partitions any [`TransportOperationKind`] into [`TransportOperationKindNarrowing`] with zero runtime checks (`SW-06@v3`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SW-06@v3, BRANCH-NARROW-NETWORK-OPERATION-KIND
    /// // Contract: TransportNetworkOperationKind::narrow partitions TranslateRootToLocator into NonNetwork and AcquireVerifiedPieces or StageVerifiedObjectForSeeding into Network without runtime checks, and into_operation_kind widens back identically.
    /// // Arrange: TransportOperationKind::TranslateRootToLocator and TransportOperationKind::AcquireVerifiedPieces.
    /// // Act: narrow both operation kinds and widen TransportNetworkOperationKind::AcquireVerifiedPieces via into_operation_kind.
    /// // Assert: TranslateRootToLocator maps to NonNetwork, AcquireVerifiedPieces maps to Network(AcquireVerifiedPieces), and widening restores TransportOperationKind::AcquireVerifiedPieces.
    /// use transport_port::declaration::TransportOperationKind;
    /// use transport_port::error::{TransportNetworkOperationKind, TransportOperationKindNarrowing};
    ///
    /// // Arrange
    /// let translate = TransportOperationKind::TranslateRootToLocator;
    /// let acquire = TransportOperationKind::AcquireVerifiedPieces;
    ///
    /// // Act
    /// let narrowed_translate = TransportNetworkOperationKind::narrow(translate);
    /// let narrowed_acquire = TransportNetworkOperationKind::narrow(acquire);
    /// let widened_acquire = TransportNetworkOperationKind::AcquireVerifiedPieces.into_operation_kind();
    ///
    /// // Assert
    /// assert_eq!(
    ///     narrowed_translate,
    ///     TransportOperationKindNarrowing::NonNetwork(TransportOperationKind::TranslateRootToLocator)
    /// );
    /// assert_eq!(
    ///     narrowed_acquire,
    ///     TransportOperationKindNarrowing::Network(
    ///         TransportNetworkOperationKind::AcquireVerifiedPieces
    ///     )
    /// );
    /// assert_eq!(widened_acquire, TransportOperationKind::AcquireVerifiedPieces);
    /// ```
    #[must_use]
    pub const fn narrow(operation_kind: TransportOperationKind) -> TransportOperationKindNarrowing {
        match operation_kind {
            TransportOperationKind::TranslateRootToLocator => {
                TransportOperationKindNarrowing::NonNetwork(
                    TransportOperationKind::TranslateRootToLocator,
                )
            }
            TransportOperationKind::AcquireVerifiedPieces => {
                TransportOperationKindNarrowing::Network(Self::AcquireVerifiedPieces)
            }
            TransportOperationKind::StageVerifiedObjectForSeeding => {
                TransportOperationKindNarrowing::Network(Self::StageVerifiedObjectForSeeding)
            }
        }
    }
}

impl_closed_subset_identifier_admissions!(
    TransportNetworkOperationKind,
    TransportNetworkOperationKindAdmissionReturn,
    TransportErrorDomain::NetworkOperationKind
);
