//! Closed wire-coded identifier tables, canonical spellings, wire-code admissions, disposition predicates/narrowings, and `XA-04` safe recovery guidance for [`super`].

use super::interface_identifiers::{
    FirstFinderPostEffectDisposition, FirstFinderPreEffectDisposition,
    FirstFinderRefusalDetailKind, FirstFinderRefusalDetailKindAdmissionReturn,
    FirstFinderSettledRefusalDisposition, FirstFinderStageCauseKind,
    FirstFinderStageCauseKindAdmissionReturn, FirstFinderStageDisposition,
    FirstFinderStageDispositionAdmissionReturn, FirstFinderStageDispositionNarrowing,
    FirstFinderStageErrorDomain, FirstFinderStageErrorDomainAdmissionReturn,
};
use super::interface_refusal::FirstFinderStageErrorValidationError;

impl FirstFinderStageErrorDomain {
    /// All closed variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=6_u8`).
    pub const ALL: [Self; 6] = [
        Self::Domain,
        Self::Disposition,
        Self::CauseKind,
        Self::RefusalDetailKind,
        Self::FailedCapability,
        Self::RecoveryAction,
    ];

    /// Returns the canonical lowercase snake-case spelling of `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Disposition => "disposition",
            Self::CauseKind => "cause_kind",
            Self::RefusalDetailKind => "refusal_detail_kind",
            Self::FailedCapability => "failed_capability",
            Self::RecoveryAction => "recovery_action",
        }
    }

    /// Admits a canonical boundary text spelling or returns [`FirstFinderStageErrorValidationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> FirstFinderStageErrorDomainAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(
            FirstFinderStageErrorValidationError::UnknownIdentifierName {
                domain: Self::Domain,
                unrecognized_name: name.to_owned(),
            },
        )
    }

    /// Returns the distinct nonzero `u8` wire code of `self` (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::Disposition => 2_u8,
            Self::CauseKind => 3_u8,
            Self::RefusalDetailKind => 4_u8,
            Self::FailedCapability => 5_u8,
            Self::RecoveryAction => 6_u8,
        }
    }

    /// Admits a nonzero boundary `u8` wire code or returns [`FirstFinderStageErrorValidationError::UnknownWireCode`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderStageErrorDomainAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Domain),
            2_u8 => Ok(Self::Disposition),
            3_u8 => Ok(Self::CauseKind),
            4_u8 => Ok(Self::RefusalDetailKind),
            5_u8 => Ok(Self::FailedCapability),
            6_u8 => Ok(Self::RecoveryAction),
            _ => Err(FirstFinderStageErrorValidationError::UnknownWireCode {
                domain: Self::Domain,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for FirstFinderStageErrorDomain {
    type Error = FirstFinderStageErrorValidationError;

    fn try_from(value: &str) -> FirstFinderStageErrorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderStageErrorDomain {
    type Error = FirstFinderStageErrorValidationError;

    fn try_from(value: u8) -> FirstFinderStageErrorDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderStageDisposition {
    /// All closed variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=4_u8`).
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Returns the canonical lowercase snake-case spelling of `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Admits a canonical boundary text spelling or returns [`FirstFinderStageErrorValidationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> FirstFinderStageDispositionAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(
            FirstFinderStageErrorValidationError::UnknownIdentifierName {
                domain: FirstFinderStageErrorDomain::Disposition,
                unrecognized_name: name.to_owned(),
            },
        )
    }

    /// Returns the distinct nonzero `u8` wire code of `self` (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
            Self::SettledPostEffectFailure => 3_u8,
            Self::AmbiguousInFlightFailure => 4_u8,
        }
    }

    /// Admits a nonzero boundary `u8` wire code or returns [`FirstFinderStageErrorValidationError::UnknownWireCode`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderStageDispositionAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ValueRefusal),
            2_u8 => Ok(Self::PreEffectFailure),
            3_u8 => Ok(Self::SettledPostEffectFailure),
            4_u8 => Ok(Self::AmbiguousInFlightFailure),
            _ => Err(FirstFinderStageErrorValidationError::UnknownWireCode {
                domain: FirstFinderStageErrorDomain::Disposition,
                wire_code,
            }),
        }
    }

    /// Returns `true` iff `self` permits pre-effect move recovery of unconsumed single-use inputs.
    #[must_use]
    pub const fn permits_unconsumed_input_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }

    /// Returns `true` iff `self` indicates an irreversible effect is in flight or settled.
    #[must_use]
    pub const fn indicates_effect_in_flight_or_settled(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => false,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => true,
        }
    }

    /// Consumes `self` and narrows it into pre-effect recoverable vs in-flight/settled subsets.
    #[must_use]
    pub const fn into_narrowing(self) -> FirstFinderStageDispositionNarrowing {
        match self {
            Self::ValueRefusal => FirstFinderStageDispositionNarrowing::PreEffectRecoverable(
                FirstFinderPreEffectDisposition::ValueRefusal,
            ),
            Self::PreEffectFailure => FirstFinderStageDispositionNarrowing::PreEffectRecoverable(
                FirstFinderPreEffectDisposition::PreEffectFailure,
            ),
            Self::SettledPostEffectFailure => {
                FirstFinderStageDispositionNarrowing::InFlightOrSettled(
                    FirstFinderPostEffectDisposition::SettledPostEffect,
                )
            }
            Self::AmbiguousInFlightFailure => {
                FirstFinderStageDispositionNarrowing::InFlightOrSettled(
                    FirstFinderPostEffectDisposition::AmbiguousInFlight,
                )
            }
        }
    }
}

impl TryFrom<&str> for FirstFinderStageDisposition {
    type Error = FirstFinderStageErrorValidationError;

    fn try_from(value: &str) -> FirstFinderStageDispositionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderStageDisposition {
    type Error = FirstFinderStageErrorValidationError;

    fn try_from(value: u8) -> FirstFinderStageDispositionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderPreEffectDisposition {
    /// All closed pre-effect disposition variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::PreEffectFailure];

    /// Widens `self` infallibly into [`FirstFinderStageDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> FirstFinderStageDisposition {
        match self {
            Self::ValueRefusal => FirstFinderStageDisposition::ValueRefusal,
            Self::PreEffectFailure => FirstFinderStageDisposition::PreEffectFailure,
        }
    }

    /// Returns the canonical lowercase snake-case spelling matching [`FirstFinderStageDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_disposition().name()
    }
}

impl FirstFinderPostEffectDisposition {
    /// All closed post-effect/in-flight disposition variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::SettledPostEffect, Self::AmbiguousInFlight];

    /// Widens `self` infallibly into [`FirstFinderStageDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> FirstFinderStageDisposition {
        match self {
            Self::SettledPostEffect => FirstFinderStageDisposition::SettledPostEffectFailure,
            Self::AmbiguousInFlight => FirstFinderStageDisposition::AmbiguousInFlightFailure,
        }
    }

    /// Returns the canonical lowercase snake-case spelling matching [`FirstFinderStageDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_disposition().name()
    }
}

impl FirstFinderSettledRefusalDisposition {
    /// All closed settled-refusal disposition variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::ValueRefusal, Self::SettledPostEffectFailure];

    /// Widens `self` infallibly into [`FirstFinderStageDisposition`].
    #[must_use]
    pub const fn into_disposition(self) -> FirstFinderStageDisposition {
        match self {
            Self::ValueRefusal => FirstFinderStageDisposition::ValueRefusal,
            Self::SettledPostEffectFailure => FirstFinderStageDisposition::SettledPostEffectFailure,
        }
    }

    /// Returns the canonical lowercase snake-case spelling matching [`FirstFinderStageDisposition::name`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_disposition().name()
    }
}

impl FirstFinderStageCauseKind {
    /// All closed variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::MemberSource, Self::RefusalDetail];

    /// Returns the canonical lowercase snake-case spelling of `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemberSource => "member_source",
            Self::RefusalDetail => "refusal_detail",
        }
    }

    /// Admits a canonical boundary text spelling or returns [`FirstFinderStageErrorValidationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> FirstFinderStageCauseKindAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(
            FirstFinderStageErrorValidationError::UnknownIdentifierName {
                domain: FirstFinderStageErrorDomain::CauseKind,
                unrecognized_name: name.to_owned(),
            },
        )
    }

    /// Returns the distinct nonzero `u8` wire code of `self` (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MemberSource => 1_u8,
            Self::RefusalDetail => 2_u8,
        }
    }

    /// Admits a nonzero boundary `u8` wire code or returns [`FirstFinderStageErrorValidationError::UnknownWireCode`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderStageCauseKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::MemberSource),
            2_u8 => Ok(Self::RefusalDetail),
            _ => Err(FirstFinderStageErrorValidationError::UnknownWireCode {
                domain: FirstFinderStageErrorDomain::CauseKind,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for FirstFinderStageCauseKind {
    type Error = FirstFinderStageErrorValidationError;

    fn try_from(value: &str) -> FirstFinderStageCauseKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderStageCauseKind {
    type Error = FirstFinderStageErrorValidationError;

    fn try_from(value: u8) -> FirstFinderStageCauseKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderRefusalDetailKind {
    /// All closed variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=6_u8`).
    pub const ALL: [Self; 6] = [
        Self::ReceiptFormRefusal,
        Self::UnselectedIdentifier,
        Self::ReplayedFailure,
        Self::LiveLeaseConflict,
        Self::KeyPayloadMismatch,
        Self::AlreadyClaimedSingleUseOutput,
    ];

    /// Returns the canonical lowercase snake-case spelling of `self`.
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

    /// Admits a canonical boundary text spelling or returns [`FirstFinderStageErrorValidationError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> FirstFinderRefusalDetailKindAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(
            FirstFinderStageErrorValidationError::UnknownIdentifierName {
                domain: FirstFinderStageErrorDomain::RefusalDetailKind,
                unrecognized_name: name.to_owned(),
            },
        )
    }

    /// Returns the distinct nonzero `u8` wire code of `self` (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ReceiptFormRefusal => 1_u8,
            Self::UnselectedIdentifier => 2_u8,
            Self::ReplayedFailure => 3_u8,
            Self::LiveLeaseConflict => 4_u8,
            Self::KeyPayloadMismatch => 5_u8,
            Self::AlreadyClaimedSingleUseOutput => 6_u8,
        }
    }

    /// Admits a nonzero boundary `u8` wire code or returns [`FirstFinderStageErrorValidationError::UnknownWireCode`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderRefusalDetailKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ReceiptFormRefusal),
            2_u8 => Ok(Self::UnselectedIdentifier),
            3_u8 => Ok(Self::ReplayedFailure),
            4_u8 => Ok(Self::LiveLeaseConflict),
            5_u8 => Ok(Self::KeyPayloadMismatch),
            6_u8 => Ok(Self::AlreadyClaimedSingleUseOutput),
            _ => Err(FirstFinderStageErrorValidationError::UnknownWireCode {
                domain: FirstFinderStageErrorDomain::RefusalDetailKind,
                wire_code,
            }),
        }
    }
}

impl TryFrom<&str> for FirstFinderRefusalDetailKind {
    type Error = FirstFinderStageErrorValidationError;

    fn try_from(value: &str) -> FirstFinderRefusalDetailKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderRefusalDetailKind {
    type Error = FirstFinderStageErrorValidationError;

    fn try_from(value: u8) -> FirstFinderRefusalDetailKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
