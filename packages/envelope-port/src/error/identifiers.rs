//! Closed domain, disposition, cause-kind, refusal-kind, and slot-form-kind identifier spellings, boundary text and `u8` wire-code admissions, and pre-effect single-use recovery classification for [`super`].

use super::interface::{
    EnvelopeCauseKind, EnvelopeCauseKindAdmissionReturn, EnvelopeDisposition,
    EnvelopeDispositionAdmissionReturn, EnvelopeErrorDomain, EnvelopeErrorDomainAdmissionReturn,
    EnvelopeErrorValidationFailure, EnvelopeRefusalKind, EnvelopeRefusalKindAdmissionReturn,
    EnvelopeSlotFormKind, EnvelopeSlotFormKindAdmissionReturn, InternalAdmissionReturn,
};

/// Scans `all` for a variant whose canonical `name_fn` matches `name`, failing closed with [`EnvelopeErrorValidationFailure::UnknownIdentifierName`].
pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: EnvelopeErrorDomain,
    name: &str,
) -> InternalAdmissionReturn<T> {
    for &candidate in all {
        if name_fn(candidate) == name {
            return Ok(candidate);
        }
    }
    Err(EnvelopeErrorValidationFailure::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

/// Scans `all` for a variant whose nonzero `code_fn` matches `wire_code`, failing closed with [`EnvelopeErrorValidationFailure::UnknownWireCode`].
pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: EnvelopeErrorDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for &candidate in all {
        if code_fn(candidate) == wire_code {
            return Ok(candidate);
        }
    }
    Err(EnvelopeErrorValidationFailure::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_closed_u8_identifier_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text into its owning closed variant.
            ///
            /// # Errors
            ///
            /// Returns [`EnvelopeErrorValidationFailure::UnknownIdentifierName`] when `name` matches no variant in `Self::ALL`.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary nonzero `u8` wire code into its owning closed variant.
            ///
            /// # Errors
            ///
            /// Returns [`EnvelopeErrorValidationFailure::UnknownWireCode`] when `wire_code` matches no variant in `Self::ALL` (including `0_u8`).
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = EnvelopeErrorValidationFailure;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = EnvelopeErrorValidationFailure;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl EnvelopeErrorDomain {
    /// Complete ordered array of all `5` closed [`EnvelopeErrorDomain`] variants.
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::Disposition,
        Self::CauseKind,
        Self::RefusalKind,
        Self::SlotFormKind,
    ];

    /// Total canonical lowercase snake-case spelling for this closed domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Disposition => "disposition",
            Self::CauseKind => "cause_kind",
            Self::RefusalKind => "refusal_kind",
            Self::SlotFormKind => "slot_form_kind",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::Disposition => 2,
            Self::CauseKind => 3,
            Self::RefusalKind => 4,
            Self::SlotFormKind => 5,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    EnvelopeErrorDomain,
    EnvelopeErrorDomainAdmissionReturn,
    EnvelopeErrorDomain::Domain
);

impl EnvelopeDisposition {
    /// Complete ordered array of all `4` closed [`EnvelopeDisposition`] variants.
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

    /// Returns `true` when this disposition permits carrying unconsumed single-use `WrapCoinsProduct` inputs by move (`CR-04`, `IW-05`).
    #[must_use]
    pub const fn admits_unconsumed_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    EnvelopeDisposition,
    EnvelopeDispositionAdmissionReturn,
    EnvelopeErrorDomain::Disposition
);

impl EnvelopeCauseKind {
    /// Complete ordered array of both closed [`EnvelopeCauseKind`] variants.
    pub const ALL: [Self; 2] = [Self::MemberSource, Self::FamilyRefusal];

    /// Total canonical lowercase snake-case spelling for this cause classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemberSource => "member_source",
            Self::FamilyRefusal => "family_refusal",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MemberSource => 1,
            Self::FamilyRefusal => 2,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    EnvelopeCauseKind,
    EnvelopeCauseKindAdmissionReturn,
    EnvelopeErrorDomain::CauseKind
);

impl EnvelopeRefusalKind {
    /// Complete ordered array of all `6` closed [`EnvelopeRefusalKind`] variants.
    pub const ALL: [Self; 6] = [
        Self::ReceiptFormRefusal,
        Self::UnselectedIdentifier,
        Self::ReplayedFailure,
        Self::LiveLeaseConflict,
        Self::KeyPayloadMismatch,
        Self::AlreadyClaimedSingleUseOutput,
    ];

    /// Total canonical lowercase snake-case spelling for this family refusal classification.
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

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ReceiptFormRefusal => 1,
            Self::UnselectedIdentifier => 2,
            Self::ReplayedFailure => 3,
            Self::LiveLeaseConflict => 4,
            Self::KeyPayloadMismatch => 5,
            Self::AlreadyClaimedSingleUseOutput => 6,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    EnvelopeRefusalKind,
    EnvelopeRefusalKindAdmissionReturn,
    EnvelopeErrorDomain::RefusalKind
);

impl EnvelopeSlotFormKind {
    /// Complete ordered array of all `14` closed [`EnvelopeSlotFormKind`] variants.
    pub const ALL: [Self; 14] = [
        Self::Secret,
        Self::SingleUse,
        Self::CommitMode,
        Self::CompatibilitySuiteId,
        Self::PrincipalId,
        Self::ParameterSetDigest,
        Self::HandshakeKeyCommitment,
        Self::PqKeyCommitment,
        Self::CredentialProduct,
        Self::EnvelopePublicKey,
        Self::EnvelopeSecretKey,
        Self::PopStatement,
        Self::EnvelopeProduct,
        Self::WrapCoins,
    ];

    /// Total canonical lowercase snake-case spelling for this slot descriptor domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::SingleUse => "single_use",
            Self::CommitMode => "commit_mode",
            Self::CompatibilitySuiteId => "compatibility_suite_id",
            Self::PrincipalId => "principal_id",
            Self::ParameterSetDigest => "parameter_set_digest",
            Self::HandshakeKeyCommitment => "handshake_key_commitment",
            Self::PqKeyCommitment => "pq_key_commitment",
            Self::CredentialProduct => "credential_product",
            Self::EnvelopePublicKey => "envelope_public_key",
            Self::EnvelopeSecretKey => "envelope_secret_key",
            Self::PopStatement => "pop_statement",
            Self::EnvelopeProduct => "envelope_product",
            Self::WrapCoins => "wrap_coins",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=14_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Secret => 1,
            Self::SingleUse => 2,
            Self::CommitMode => 3,
            Self::CompatibilitySuiteId => 4,
            Self::PrincipalId => 5,
            Self::ParameterSetDigest => 6,
            Self::HandshakeKeyCommitment => 7,
            Self::PqKeyCommitment => 8,
            Self::CredentialProduct => 9,
            Self::EnvelopePublicKey => 10,
            Self::EnvelopeSecretKey => 11,
            Self::PopStatement => 12,
            Self::EnvelopeProduct => 13,
            Self::WrapCoins => 14,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    EnvelopeSlotFormKind,
    EnvelopeSlotFormKindAdmissionReturn,
    EnvelopeErrorDomain::SlotFormKind
);
