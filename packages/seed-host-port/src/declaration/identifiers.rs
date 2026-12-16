//! Closed-set identifier projections, `Display`, boundary text and wire-code admissions, predicates, and Merkle object-role conversions for [`super`].

use std::fmt::{Display, Formatter};

use protocol_products::merkle_commitment::MerkleObjectRole;

use super::interface::{
    InternalAdmissionReturn, ObjectSeedingDirective, ObjectSeedingDirectiveAdmissionReturn,
    SeedHostCustodyAuditStatus, SeedHostCustodyAuditStatusAdmissionReturn, SeedHostCustodyState,
    SeedHostCustodyStateAdmissionReturn, SeedHostDeclarationError, SeedHostDomain,
    SeedHostDomainAdmissionReturn, SeedHostEvictionPolicy, SeedHostEvictionPolicyAdmissionReturn,
    SeedHostHoldingKind, SeedHostHoldingKindAdmissionReturn, SeedHostIdentifier,
    SeedHostIdentifierAdmissionReturn, SeedHostObjectRole, SeedHostObjectRoleAdmissionReturn,
    SeedHostObjectRoleFromMerkleReturn, SeedHostQuotaMode, SeedHostQuotaModeAdmissionReturn,
    VoluntaryHoldingPolicy, VoluntaryHoldingPolicyAdmissionReturn,
};

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: SeedHostDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if name_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(SeedHostDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: SeedHostDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if code_of(*variant) == wire_code {
            return Ok(*variant);
        }
    }
    Err(SeedHostDeclarationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_closed_identifier_admissions_and_display {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text into its owning closed variant by total comparison across `Self::ALL`.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary `u8` wire code into its owning closed variant by total comparison across `Self::ALL`.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl Display for $ty {
            fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.name())
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = SeedHostDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = SeedHostDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl SeedHostDomain {
    /// Complete ordered array of all sixteen closed [`SeedHostDomain`] variants (`1_u8..=16_u8`).
    pub const ALL: [Self; 16] = [
        Self::Domain,
        Self::Member,
        Self::HoldingKind,
        Self::VoluntaryPolicy,
        Self::SeedingDirective,
        Self::QuotaMode,
        Self::EvictionPolicy,
        Self::ObjectRole,
        Self::CustodyState,
        Self::CustodyAuditStatus,
        Self::OperationKind,
        Self::FinalityMode,
        Self::CrashRepetition,
        Self::InnerFamily,
        Self::InputSlot,
        Self::OutputSlot,
    ];

    /// Total canonical lowercase snake-case spelling for this identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Member => "member",
            Self::HoldingKind => "holding_kind",
            Self::VoluntaryPolicy => "voluntary_policy",
            Self::SeedingDirective => "seeding_directive",
            Self::QuotaMode => "quota_mode",
            Self::EvictionPolicy => "eviction_policy",
            Self::ObjectRole => "object_role",
            Self::CustodyState => "custody_state",
            Self::CustodyAuditStatus => "custody_audit_status",
            Self::OperationKind => "operation_kind",
            Self::FinalityMode => "finality_mode",
            Self::CrashRepetition => "crash_repetition",
            Self::InnerFamily => "inner_family",
            Self::InputSlot => "input_slot",
            Self::OutputSlot => "output_slot",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=16_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::Member => 2_u8,
            Self::HoldingKind => 3_u8,
            Self::VoluntaryPolicy => 4_u8,
            Self::SeedingDirective => 5_u8,
            Self::QuotaMode => 6_u8,
            Self::EvictionPolicy => 7_u8,
            Self::ObjectRole => 8_u8,
            Self::CustodyState => 9_u8,
            Self::CustodyAuditStatus => 10_u8,
            Self::OperationKind => 11_u8,
            Self::FinalityMode => 12_u8,
            Self::CrashRepetition => 13_u8,
            Self::InnerFamily => 14_u8,
            Self::InputSlot => 15_u8,
            Self::OutputSlot => 16_u8,
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    SeedHostDomain,
    SeedHostDomainAdmissionReturn,
    SeedHostDomain::Domain
);

impl SeedHostIdentifier {
    /// Complete ordered array of all two closed [`SeedHostIdentifier`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::Owned, Self::Rqbit];

    /// Total canonical lowercase snake-case spelling for this selectable seed-host member.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Owned => "owned",
            Self::Rqbit => "rqbit",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Owned => 1_u8,
            Self::Rqbit => 2_u8,
        }
    }

    /// Classifies whether this member delegates custody to an external daemon requiring streaming Merkle challenges (`false` on `Owned`, `true` on `Rqbit`).
    #[must_use]
    pub const fn is_delegated(self) -> bool {
        match self {
            Self::Owned => false,
            Self::Rqbit => true,
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    SeedHostIdentifier,
    SeedHostIdentifierAdmissionReturn,
    SeedHostDomain::Member
);

impl SeedHostHoldingKind {
    /// Complete ordered array of all two closed [`SeedHostHoldingKind`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::Obligated, Self::Voluntary];

    /// Total canonical lowercase snake-case spelling for this holding retention reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Obligated => "obligated",
            Self::Voluntary => "voluntary",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Obligated => 1_u8,
            Self::Voluntary => 2_u8,
        }
    }

    /// Returns `false` on `Obligated` and `true` on `Voluntary`.
    #[must_use]
    pub const fn admits_eviction(self) -> bool {
        match self {
            Self::Obligated => false,
            Self::Voluntary => true,
        }
    }

    /// Merges two retention reasons on the same `bytes64` root, returning `Obligated` whenever either is `Obligated`.
    #[must_use]
    pub const fn merge_retention(self, incoming: Self) -> Self {
        match (self, incoming) {
            (Self::Obligated, Self::Obligated | Self::Voluntary)
            | (Self::Voluntary, Self::Obligated) => Self::Obligated,
            (Self::Voluntary, Self::Voluntary) => Self::Voluntary,
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    SeedHostHoldingKind,
    SeedHostHoldingKindAdmissionReturn,
    SeedHostDomain::HoldingKind
);

impl VoluntaryHoldingPolicy {
    /// Complete ordered array of all three closed [`VoluntaryHoldingPolicy`] variants (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [
        Self::OwnClosure,
        Self::EverythingFetched,
        Self::NothingBeyondObligation,
    ];

    /// Total canonical lowercase snake-case spelling for this voluntary retention policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OwnClosure => "keep_own_closure",
            Self::EverythingFetched => "keep_everything_fetched",
            Self::NothingBeyondObligation => "keep_nothing_beyond_obligation",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::OwnClosure => 1_u8,
            Self::EverythingFetched => 2_u8,
            Self::NothingBeyondObligation => 3_u8,
        }
    }

    /// Returns `true` on `OwnClosure` and `EverythingFetched` and `false` on `NothingBeyondObligation`.
    #[must_use]
    pub const fn retains_voluntary_after_use(self) -> bool {
        match self {
            Self::OwnClosure | Self::EverythingFetched => true,
            Self::NothingBeyondObligation => false,
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    VoluntaryHoldingPolicy,
    VoluntaryHoldingPolicyAdmissionReturn,
    SeedHostDomain::VoluntaryPolicy
);

impl ObjectSeedingDirective {
    /// Complete ordered array of all two closed [`ObjectSeedingDirective`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::Seed, Self::DoNotSeed];

    /// Total canonical lowercase snake-case spelling for this seeding directive.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Seed => "seed",
            Self::DoNotSeed => "do_not_seed",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Seed => 1_u8,
            Self::DoNotSeed => 2_u8,
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    ObjectSeedingDirective,
    ObjectSeedingDirectiveAdmissionReturn,
    SeedHostDomain::SeedingDirective
);

impl SeedHostQuotaMode {
    /// Complete ordered array of all two closed [`SeedHostQuotaMode`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::Unbounded, Self::BoundedBytes];

    /// Total canonical lowercase snake-case spelling for this quota mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unbounded => "unbounded",
            Self::BoundedBytes => "bounded_bytes",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Unbounded => 1_u8,
            Self::BoundedBytes => 2_u8,
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    SeedHostQuotaMode,
    SeedHostQuotaModeAdmissionReturn,
    SeedHostDomain::QuotaMode
);

impl SeedHostEvictionPolicy {
    /// Complete ordered array of all two closed [`SeedHostEvictionPolicy`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::EvictVoluntaryLru, Self::RefuseOverQuota];

    /// Total canonical lowercase snake-case spelling for this eviction policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EvictVoluntaryLru => "evict_voluntary_lru",
            Self::RefuseOverQuota => "refuse_over_quota",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::EvictVoluntaryLru => 1_u8,
            Self::RefuseOverQuota => 2_u8,
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    SeedHostEvictionPolicy,
    SeedHostEvictionPolicyAdmissionReturn,
    SeedHostDomain::EvictionPolicy
);

impl SeedHostObjectRole {
    /// Complete ordered array of all two closed [`SeedHostObjectRole`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::Ciphertext, Self::Sidecar];

    /// Total canonical lowercase snake-case spelling for this ciphertext-store object role.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ciphertext => "ciphertext",
            Self::Sidecar => "sidecar",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Ciphertext => 1_u8,
            Self::Sidecar => 2_u8,
        }
    }

    /// Maps `Ciphertext` to [`MerkleObjectRole::Ciphertext`] and `Sidecar` to [`MerkleObjectRole::Sidecar`].
    #[must_use]
    pub const fn to_merkle_object_role(self) -> MerkleObjectRole {
        match self {
            Self::Ciphertext => MerkleObjectRole::Ciphertext,
            Self::Sidecar => MerkleObjectRole::Sidecar,
        }
    }

    /// Admits `Ciphertext` and `Sidecar` while refusing `Plaintext` and `ClaimSet` Merkle object roles.
    pub const fn try_from_merkle_object_role(
        role: MerkleObjectRole,
    ) -> SeedHostObjectRoleFromMerkleReturn {
        match role {
            MerkleObjectRole::Ciphertext => Ok(Self::Ciphertext),
            MerkleObjectRole::Sidecar => Ok(Self::Sidecar),
            MerkleObjectRole::Plaintext | MerkleObjectRole::ClaimSet => {
                Err(SeedHostDeclarationError::ForbiddenMerkleObjectRole { role })
            }
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    SeedHostObjectRole,
    SeedHostObjectRoleAdmissionReturn,
    SeedHostDomain::ObjectRole
);

impl SeedHostCustodyState {
    /// Complete ordered array of all four closed [`SeedHostCustodyState`] variants (`1_u8..=4_u8`).
    pub const ALL: [Self; 4] = [
        Self::Provisional,
        Self::ResumingTransfer,
        Self::VerifiedSeeding,
        Self::VerifiedPaused,
    ];

    /// Total canonical lowercase snake-case spelling for this custody state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Provisional => "provisional",
            Self::ResumingTransfer => "resuming_transfer",
            Self::VerifiedSeeding => "verified_seeding",
            Self::VerifiedPaused => "verified_paused",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Provisional => 1_u8,
            Self::ResumingTransfer => 2_u8,
            Self::VerifiedSeeding => 3_u8,
            Self::VerifiedPaused => 4_u8,
        }
    }

    /// Returns `true` solely on `VerifiedSeeding` and `VerifiedPaused`, hiding `Provisional` and `ResumingTransfer` holdings from visible archives.
    #[must_use]
    pub const fn is_visible_in_archive(self) -> bool {
        match self {
            Self::Provisional | Self::ResumingTransfer => false,
            Self::VerifiedSeeding | Self::VerifiedPaused => true,
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    SeedHostCustodyState,
    SeedHostCustodyStateAdmissionReturn,
    SeedHostDomain::CustodyState
);

impl SeedHostCustodyAuditStatus {
    /// Complete ordered array of all two closed [`SeedHostCustodyAuditStatus`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::LocalOutboard, Self::DelegatedChallenge];

    /// Total canonical lowercase snake-case spelling for this custody audit status.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LocalOutboard => "local_outboard_verified",
            Self::DelegatedChallenge => "delegated_challenge_verified",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::LocalOutboard => 1_u8,
            Self::DelegatedChallenge => 2_u8,
        }
    }
}

impl_closed_identifier_admissions_and_display!(
    SeedHostCustodyAuditStatus,
    SeedHostCustodyAuditStatusAdmissionReturn,
    SeedHostDomain::CustodyAuditStatus
);
