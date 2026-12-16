//! Closed unit-variant error identifier `ALL`, `name`, `wire_code`, `try_from_name`, `try_from_wire_code`, and `KdfDisposition` pre-effect recovery implementations for [`super`].

use super::interface::{
    InternalAdmissionReturn, KdfCauseKind, KdfCauseKindAdmissionReturn, KdfDisposition,
    KdfDispositionAdmissionReturn, KdfErrorDomain, KdfErrorDomainAdmissionReturn,
    KdfErrorInvariantError, KdfReceiptMismatchKind, KdfReceiptMismatchKindAdmissionReturn,
    KdfRefusalKind, KdfRefusalKindAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: KdfErrorDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for &variant in all {
        if name_of(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(KdfErrorInvariantError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: KdfErrorDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for &variant in all {
        if code_of(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(KdfErrorInvariantError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_closed_identifier_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text into its owning closed variant by scanning `Self::ALL`.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary nonzero `u8` wire code into its owning closed variant by scanning `Self::ALL`.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = KdfErrorInvariantError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = KdfErrorInvariantError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl KdfErrorDomain {
    /// Complete ordered array of all five closed [`KdfErrorDomain`] variants.
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::Disposition,
        Self::CauseKind,
        Self::RefusalKind,
        Self::ReceiptMismatchKind,
    ];

    /// Total canonical lowercase snake-case spelling for this error domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Disposition => "disposition",
            Self::CauseKind => "cause_kind",
            Self::RefusalKind => "refusal_kind",
            Self::ReceiptMismatchKind => "receipt_mismatch_kind",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::Disposition => 2_u8,
            Self::CauseKind => 3_u8,
            Self::RefusalKind => 4_u8,
            Self::ReceiptMismatchKind => 5_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    KdfErrorDomain,
    KdfErrorDomainAdmissionReturn,
    KdfErrorDomain::Domain
);

impl KdfDisposition {
    /// Complete ordered array of all four closed [`KdfDisposition`] variants.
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
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
            Self::SettledPostEffectFailure => 3_u8,
            Self::AmbiguousInFlightFailure => 4_u8,
        }
    }

    /// Reports whether single-use secret inputs have not entered store custody and may be returned unchanged by move.
    #[must_use]
    pub const fn admits_unconsumed_single_use_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }
}

impl_closed_identifier_admissions!(
    KdfDisposition,
    KdfDispositionAdmissionReturn,
    KdfErrorDomain::Disposition
);

impl KdfCauseKind {
    /// Complete ordered array of both closed [`KdfCauseKind`] variants.
    pub const ALL: [Self; 2] = [Self::OpaqueMemberSource, Self::FamilyRefusal];

    /// Total canonical lowercase snake-case spelling for this error cause kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OpaqueMemberSource => "opaque_member_source",
            Self::FamilyRefusal => "family_refusal",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::OpaqueMemberSource => 1_u8,
            Self::FamilyRefusal => 2_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    KdfCauseKind,
    KdfCauseKindAdmissionReturn,
    KdfErrorDomain::CauseKind
);

impl KdfRefusalKind {
    /// Complete ordered array of all six closed [`KdfRefusalKind`] variants.
    pub const ALL: [Self; 6] = [
        Self::ReceiptFormRefusal,
        Self::UnselectedIdentifier,
        Self::ReplayedFailure,
        Self::LiveLeaseConflict,
        Self::KeyPayloadMismatch,
        Self::AlreadyClaimedSingleUseOutput,
    ];

    /// Total canonical lowercase snake-case spelling for this family-refusal kind.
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
            Self::ReceiptFormRefusal => 1_u8,
            Self::UnselectedIdentifier => 2_u8,
            Self::ReplayedFailure => 3_u8,
            Self::LiveLeaseConflict => 4_u8,
            Self::KeyPayloadMismatch => 5_u8,
            Self::AlreadyClaimedSingleUseOutput => 6_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    KdfRefusalKind,
    KdfRefusalKindAdmissionReturn,
    KdfErrorDomain::RefusalKind
);

impl KdfReceiptMismatchKind {
    /// Complete ordered array of all nine closed [`KdfReceiptMismatchKind`] variants.
    pub const ALL: [Self; 9] = [
        Self::UnacceptedKeyInputForm,
        Self::MissingSecondaryKey,
        Self::UnexpectedSecondaryKey,
        Self::UnacceptedContextForm,
        Self::DeploymentOrParameterSetIdentityMismatch,
        Self::PieceGroupGeometryMismatch,
        Self::SidecarOrCapsuleSuiteMismatch,
        Self::OutputFormOrPieceGroupTargetMismatch,
        Self::CrossSlotRelationViolation,
    ];

    /// Total canonical lowercase snake-case spelling for this receipt-mismatch kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnacceptedKeyInputForm => "unaccepted_key_input_form",
            Self::MissingSecondaryKey => "missing_secondary_key",
            Self::UnexpectedSecondaryKey => "unexpected_secondary_key",
            Self::UnacceptedContextForm => "unaccepted_context_form",
            Self::DeploymentOrParameterSetIdentityMismatch => {
                "deployment_or_parameter_set_identity_mismatch"
            }
            Self::PieceGroupGeometryMismatch => "piece_group_geometry_mismatch",
            Self::SidecarOrCapsuleSuiteMismatch => "sidecar_or_capsule_suite_mismatch",
            Self::OutputFormOrPieceGroupTargetMismatch => {
                "output_form_or_piece_group_target_mismatch"
            }
            Self::CrossSlotRelationViolation => "cross_slot_relation_violation",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=9_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::UnacceptedKeyInputForm => 1_u8,
            Self::MissingSecondaryKey => 2_u8,
            Self::UnexpectedSecondaryKey => 3_u8,
            Self::UnacceptedContextForm => 4_u8,
            Self::DeploymentOrParameterSetIdentityMismatch => 5_u8,
            Self::PieceGroupGeometryMismatch => 6_u8,
            Self::SidecarOrCapsuleSuiteMismatch => 7_u8,
            Self::OutputFormOrPieceGroupTargetMismatch => 8_u8,
            Self::CrossSlotRelationViolation => 9_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    KdfReceiptMismatchKind,
    KdfReceiptMismatchKindAdmissionReturn,
    KdfErrorDomain::ReceiptMismatchKind
);
