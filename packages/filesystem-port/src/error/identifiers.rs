//! Closed identifier `ALL` slices, canonical snake-case spellings, nonzero `u8` wire codes, boundary admissions, disposition/refusal predicates, and refusal-detail formatting for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;

use super::interface::{
    FilesystemCauseKind, FilesystemCauseKindAdmissionReturn, FilesystemDisposition,
    FilesystemDispositionAdmissionReturn, FilesystemErrorCause, FilesystemErrorConstructionReason,
    FilesystemErrorDomain, FilesystemErrorDomainAdmissionReturn, FilesystemRefusalDetail,
    FilesystemRefusalKind, FilesystemRefusalKindAdmissionReturn,
    InternalErrorIdentifierAdmissionReturn,
};

/// Admits boundary `name` into `T` by total comparison across `all`, or fails closed with [`FilesystemErrorConstructionReason::UnknownIdentifierName`].
fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: FilesystemErrorDomain,
    name: &str,
) -> InternalErrorIdentifierAdmissionReturn<T> {
    for &candidate in all {
        if name_fn(candidate) == name {
            return Ok(candidate);
        }
    }
    Err(FilesystemErrorConstructionReason::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

/// Admits boundary `wire_code` into `T` by total comparison across `all`, or fails closed with [`FilesystemErrorConstructionReason::UnknownWireCode`].
fn admit_by_wire_code<T: Copy>(
    all: &[T],
    wire_fn: fn(T) -> u8,
    domain: FilesystemErrorDomain,
    wire_code: u8,
) -> InternalErrorIdentifierAdmissionReturn<T> {
    for &candidate in all {
        if wire_fn(candidate) == wire_code {
            return Ok(candidate);
        }
    }
    Err(FilesystemErrorConstructionReason::UnknownWireCode { domain, wire_code })
}

impl FilesystemErrorDomain {
    /// Complete ordered slice of all four closed [`FilesystemErrorDomain`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::Domain,
        Self::Disposition,
        Self::CauseKind,
        Self::RefusalKind,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this error domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Disposition => "disposition",
            Self::CauseKind => "cause_kind",
            Self::RefusalKind => "refusal_kind",
        }
    }

    /// Admits boundary text into [`FilesystemErrorDomain`].
    pub fn try_from_name(name: &str) -> FilesystemErrorDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`) for this error domain.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::Disposition => 2_u8,
            Self::CauseKind => 3_u8,
            Self::RefusalKind => 4_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`FilesystemErrorDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> FilesystemErrorDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for FilesystemErrorDomain {
    type Error = FilesystemErrorConstructionReason;

    fn try_from(value: &str) -> FilesystemErrorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemErrorDomain {
    type Error = FilesystemErrorConstructionReason;

    fn try_from(value: u8) -> FilesystemErrorDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FilesystemDisposition {
    /// Complete ordered slice of all four closed [`FilesystemDisposition`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Admits boundary text into [`FilesystemDisposition`].
    pub fn try_from_name(name: &str) -> FilesystemDispositionAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FilesystemErrorDomain::Disposition,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`) for this failure disposition.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
            Self::SettledPostEffectFailure => 3_u8,
            Self::AmbiguousInFlightFailure => 4_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`FilesystemDisposition`].
    pub fn try_from_wire_code(wire_code: u8) -> FilesystemDispositionAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemErrorDomain::Disposition,
            wire_code,
        )
    }

    /// Returns `true` when the failure occurred prior to transferring single-use custody to durable store custody or committing the filesystem mutation.
    #[must_use]
    pub const fn admits_pre_custody_recovery(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }
}

impl TryFrom<&str> for FilesystemDisposition {
    type Error = FilesystemErrorConstructionReason;

    fn try_from(value: &str) -> FilesystemDispositionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemDisposition {
    type Error = FilesystemErrorConstructionReason;

    fn try_from(value: u8) -> FilesystemDispositionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FilesystemCauseKind {
    /// Complete ordered slice of both closed [`FilesystemCauseKind`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::MemberSource, Self::RefusalDetail];

    /// Returns the total canonical lowercase snake-case spelling for this error cause kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemberSource => "member_source",
            Self::RefusalDetail => "refusal_detail",
        }
    }

    /// Admits boundary text into [`FilesystemCauseKind`].
    pub fn try_from_name(name: &str) -> FilesystemCauseKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FilesystemErrorDomain::CauseKind,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8` or `2_u8`) for this error cause kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MemberSource => 1_u8,
            Self::RefusalDetail => 2_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`FilesystemCauseKind`].
    pub fn try_from_wire_code(wire_code: u8) -> FilesystemCauseKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemErrorDomain::CauseKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for FilesystemCauseKind {
    type Error = FilesystemErrorConstructionReason;

    fn try_from(value: &str) -> FilesystemCauseKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemCauseKind {
    type Error = FilesystemErrorConstructionReason;

    fn try_from(value: u8) -> FilesystemCauseKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FilesystemRefusalKind {
    /// Complete ordered slice of all six closed [`FilesystemRefusalKind`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 6] = [
        Self::ReceiptFormRefusal,
        Self::UnselectedIdentifier,
        Self::ReplayedFailure,
        Self::LiveLeaseConflict,
        Self::KeyPayloadMismatch,
        Self::AlreadyClaimedSingleUseOutput,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this family refusal kind.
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

    /// Admits boundary text into [`FilesystemRefusalKind`].
    pub fn try_from_name(name: &str) -> FilesystemRefusalKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FilesystemErrorDomain::RefusalKind,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=6_u8`) for this family refusal kind.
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

    /// Admits a boundary `u8` wire code into [`FilesystemRefusalKind`].
    pub fn try_from_wire_code(wire_code: u8) -> FilesystemRefusalKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemErrorDomain::RefusalKind,
            wire_code,
        )
    }

    /// Returns `true` when `disposition` is structurally compatible with this family refusal kind.
    #[must_use]
    pub const fn admits_disposition(self, disposition: FilesystemDisposition) -> bool {
        match self {
            Self::ReceiptFormRefusal => match disposition {
                FilesystemDisposition::ValueRefusal => true,
                FilesystemDisposition::PreEffectFailure
                | FilesystemDisposition::SettledPostEffectFailure
                | FilesystemDisposition::AmbiguousInFlightFailure => false,
            },
            Self::UnselectedIdentifier | Self::LiveLeaseConflict | Self::KeyPayloadMismatch => {
                disposition.admits_pre_custody_recovery()
            }
            Self::ReplayedFailure | Self::AlreadyClaimedSingleUseOutput => match disposition {
                FilesystemDisposition::ValueRefusal
                | FilesystemDisposition::PreEffectFailure
                | FilesystemDisposition::SettledPostEffectFailure => true,
                FilesystemDisposition::AmbiguousInFlightFailure => false,
            },
        }
    }

    /// Returns `true` when unconsumed single-use or secret wrappers may accompany this refusal kind.
    #[must_use]
    pub const fn admits_recovered_inputs(self) -> bool {
        match self {
            Self::ReceiptFormRefusal
            | Self::UnselectedIdentifier
            | Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch => true,
            Self::ReplayedFailure | Self::AlreadyClaimedSingleUseOutput => false,
        }
    }
}

impl TryFrom<&str> for FilesystemRefusalKind {
    type Error = FilesystemErrorConstructionReason;

    fn try_from(value: &str) -> FilesystemRefusalKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemRefusalKind {
    type Error = FilesystemErrorConstructionReason;

    fn try_from(value: u8) -> FilesystemRefusalKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FilesystemRefusalDetail {
    /// Projects this refusal detail onto its closed [`FilesystemRefusalKind`] discriminant.
    #[must_use]
    pub const fn kind(&self) -> FilesystemRefusalKind {
        match self {
            Self::ReceiptFormRefusal { .. } => FilesystemRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => FilesystemRefusalKind::UnselectedIdentifier,
            Self::ReplayedFailure { .. } => FilesystemRefusalKind::ReplayedFailure,
            Self::LiveLeaseConflict => FilesystemRefusalKind::LiveLeaseConflict,
            Self::KeyPayloadMismatch => FilesystemRefusalKind::KeyPayloadMismatch,
            Self::AlreadyClaimedSingleUseOutput => {
                FilesystemRefusalKind::AlreadyClaimedSingleUseOutput
            }
        }
    }
}

pub(super) fn format_replayed_failure(
    kind_name: &str,
    outcome: &ObservedSettlementOutcome,
    f: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    write!(
        f,
        "{kind_name}(version={}, fact_kind={}, fencing_token={}, settled_at_unix_millis={})",
        outcome.record_version().name(),
        outcome.observation().fact_kind().name(),
        outcome.fencing_token(),
        outcome.settled_at_unix_millis()
    )
}

impl std::fmt::Display for FilesystemRefusalDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind_name = self.kind().name();
        match self {
            Self::ReceiptFormRefusal { expected_slot } => {
                write!(f, "{kind_name}(expected_slot={})", expected_slot.name())
            }
            Self::UnselectedIdentifier { identifier } => {
                write!(f, "{kind_name}(identifier={})", identifier.name())
            }
            Self::ReplayedFailure { outcome } => format_replayed_failure(kind_name, outcome, f),
            Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => f.write_str(kind_name),
        }
    }
}

impl FilesystemErrorCause {
    /// Projects this closed error cause onto [`FilesystemCauseKind::MemberSource`] or [`FilesystemCauseKind::RefusalDetail`].
    #[must_use]
    pub const fn kind(&self) -> FilesystemCauseKind {
        match self {
            Self::MemberSource(_) => FilesystemCauseKind::MemberSource,
            Self::RefusalDetail(_) => FilesystemCauseKind::RefusalDetail,
        }
    }
}
