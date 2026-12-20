//! Implementations of boundary-admitted and helper unit closed sets, operation classification, and finality narrowing for [`super`].

use super::interface::{
    CasAdmittedFinalityMode, CasAdmittedFinalityModeAdmissionReturn, CasCiphertextIsolationForm,
    CasCiphertextIsolationFormAdmissionReturn, CasCrashRepetitionBehavior,
    CasCrashRepetitionBehaviorAdmissionReturn, CasDeclarationDomain,
    CasDeclarationDomainAdmissionReturn, CasDeclarationError, CasEvictionFormDescriptor,
    CasEvictionFormDescriptorAdmissionReturn, CasEvictionWarningKind,
    CasEvictionWarningKindAdmissionReturn, CasFinalityMode, CasFinalityModeAdmissionReturn,
    CasFinalityModeNarrowing, CasIdentifier, CasIdentifierAdmissionReturn, CasOperationKind,
    CasOperationKindAdmissionReturn, CasPinFormDescriptor, CasPinFormDescriptorAdmissionReturn,
    CasQuotaMode, CasQuotaModeAdmissionReturn, CasSymlinkPolicyForm,
    CasSymlinkPolicyFormAdmissionReturn,
};
use super::interface_error::InternalDeclarationReturn;

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: CasDeclarationDomain,
    candidate: &str,
) -> InternalDeclarationReturn<T> {
    for &variant in all {
        if name_of(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(CasDeclarationError::UnknownBoundarySpelling { domain })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: CasDeclarationDomain,
    wire_code: u8,
) -> InternalDeclarationReturn<T> {
    for &variant in all {
        if code_of(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(CasDeclarationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_boundary_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text into this closed set by matching [`Self::name`] across [`Self::ALL`].
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary nonzero `u8` wire code into this closed set across [`Self::ALL`].
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = CasDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = CasDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl CasDeclarationDomain {
    /// Complete ordered slice of all twenty closed [`CasDeclarationDomain`] variants.
    pub const ALL: [Self; 20] = [
        Self::Domain,
        Self::Identifier,
        Self::OperationKind,
        Self::FinalityMode,
        Self::AdmittedFinalityMode,
        Self::CrashRepetitionBehavior,
        Self::PinForm,
        Self::QuotaMode,
        Self::EvictionForm,
        Self::EvictionWarningKind,
        Self::SymlinkPolicy,
        Self::CiphertextIsolation,
        Self::HitAccessBoundary,
        Self::CommitProvenanceKind,
        Self::InputSlotName,
        Self::OutputSlotName,
        Self::InheritedProperty,
        Self::CrossSlotRelation,
        Self::InnerSelectionPolicy,
        Self::TarballLimitPreset,
    ];

    /// Total canonical lowercase snake-case spelling for this closed domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Identifier => "identifier",
            Self::OperationKind => "operation_kind",
            Self::FinalityMode => "finality_mode",
            Self::AdmittedFinalityMode => "admitted_finality_mode",
            Self::CrashRepetitionBehavior => "crash_repetition_behavior",
            Self::PinForm => "pin_form",
            Self::QuotaMode => "quota_mode",
            Self::EvictionForm => "eviction_form",
            Self::EvictionWarningKind => "eviction_warning_kind",
            Self::SymlinkPolicy => "symlink_policy",
            Self::CiphertextIsolation => "ciphertext_isolation",
            Self::HitAccessBoundary => "hit_access_boundary",
            Self::CommitProvenanceKind => "commit_provenance_kind",
            Self::InputSlotName => "input_slot_name",
            Self::OutputSlotName => "output_slot_name",
            Self::InheritedProperty => "inherited_property",
            Self::CrossSlotRelation => "cross_slot_relation",
            Self::InnerSelectionPolicy => "inner_selection_policy",
            Self::TarballLimitPreset => "tarball_limit_preset",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=20_u8`) for this closed domain identifier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::Identifier => 2,
            Self::OperationKind => 3,
            Self::FinalityMode => 4,
            Self::AdmittedFinalityMode => 5,
            Self::CrashRepetitionBehavior => 6,
            Self::PinForm => 7,
            Self::QuotaMode => 8,
            Self::EvictionForm => 9,
            Self::EvictionWarningKind => 10,
            Self::SymlinkPolicy => 11,
            Self::CiphertextIsolation => 12,
            Self::HitAccessBoundary => 13,
            Self::CommitProvenanceKind => 14,
            Self::InputSlotName => 15,
            Self::OutputSlotName => 16,
            Self::InheritedProperty => 17,
            Self::CrossSlotRelation => 18,
            Self::InnerSelectionPolicy => 19,
            Self::TarballLimitPreset => 20,
        }
    }
}
impl_boundary_admissions!(
    CasDeclarationDomain,
    CasDeclarationDomainAdmissionReturn,
    CasDeclarationDomain::Domain
);

impl CasIdentifier {
    /// Complete ordered slice of all closed [`CasIdentifier`] variants.
    pub const ALL: [Self; 1] = [Self::Filesystem];

    /// Total canonical lowercase snake-case spelling (`"filesystem"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Filesystem => "filesystem",
        }
    }

    /// Distinct nonzero wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Filesystem => 1,
        }
    }
}
impl_boundary_admissions!(
    CasIdentifier,
    CasIdentifierAdmissionReturn,
    CasDeclarationDomain::Identifier
);

impl CasOperationKind {
    /// Complete ordered slice of all eight closed [`CasOperationKind`] variants.
    pub const ALL: [Self; 8] = [
        Self::CommitArtifact,
        Self::FinalizeCommit,
        Self::CompensateCommit,
        Self::ServeHit,
        Self::PinProject,
        Self::UnpinProject,
        Self::EnforceQuotaEviction,
        Self::InspectCachePolicy,
    ];

    /// Total canonical lowercase snake-case spelling for this operation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CommitArtifact => "commit_artifact",
            Self::FinalizeCommit => "finalize_commit",
            Self::CompensateCommit => "compensate_commit",
            Self::ServeHit => "serve_hit",
            Self::PinProject => "pin_project",
            Self::UnpinProject => "unpin_project",
            Self::EnforceQuotaEviction => "enforce_quota_eviction",
            Self::InspectCachePolicy => "inspect_cache_policy",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=8_u8`) for this operation kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CommitArtifact => 1,
            Self::FinalizeCommit => 2,
            Self::CompensateCommit => 3,
            Self::ServeHit => 4,
            Self::PinProject => 5,
            Self::UnpinProject => 6,
            Self::EnforceQuotaEviction => 7,
            Self::InspectCachePolicy => 8,
        }
    }

    /// Classifies whether this CAS operation performs durable filesystem or index mutations (`false` on `ServeHit` and `InspectCachePolicy`).
    #[must_use]
    pub const fn performs_irreversible_effect(self) -> bool {
        match self {
            Self::CommitArtifact
            | Self::FinalizeCommit
            | Self::CompensateCommit
            | Self::PinProject
            | Self::UnpinProject
            | Self::EnforceQuotaEviction => true,
            Self::ServeHit | Self::InspectCachePolicy => false,
        }
    }
}
impl_boundary_admissions!(
    CasOperationKind,
    CasOperationKindAdmissionReturn,
    CasDeclarationDomain::OperationKind
);

impl CasFinalityMode {
    /// Complete ordered slice of all three closed [`CasFinalityMode`] variants.
    pub const ALL: [Self; 3] = [Self::Compensable, Self::Resumable, Self::Terminal];

    /// Total canonical lowercase snake-case spelling for this finality mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Compensable => "compensable",
            Self::Resumable => "resumable",
            Self::Terminal => "terminal",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=3_u8`) for this finality mode.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Compensable => 1,
            Self::Resumable => 2,
            Self::Terminal => 3,
        }
    }

    /// Consuming narrowing partitioning `Compensable` and `Resumable` into [`CasFinalityModeNarrowing::Admitted`] while preserving `Terminal`.
    #[must_use]
    pub const fn into_narrowing(self) -> CasFinalityModeNarrowing {
        match self {
            Self::Compensable => {
                CasFinalityModeNarrowing::Admitted(CasAdmittedFinalityMode::Compensable)
            }
            Self::Resumable => {
                CasFinalityModeNarrowing::Admitted(CasAdmittedFinalityMode::Resumable)
            }
            Self::Terminal => CasFinalityModeNarrowing::Terminal(Self::Terminal),
        }
    }
}
impl_boundary_admissions!(
    CasFinalityMode,
    CasFinalityModeAdmissionReturn,
    CasDeclarationDomain::FinalityMode
);

impl CasAdmittedFinalityMode {
    /// Complete ordered slice of both CAS-admitted [`CasAdmittedFinalityMode`] variants.
    pub const ALL: [Self; 2] = [Self::Compensable, Self::Resumable];

    /// Total canonical lowercase snake-case spelling for this admitted finality mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Compensable => "compensable",
            Self::Resumable => "resumable",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=2_u8`) for this admitted finality mode.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Compensable => 1,
            Self::Resumable => 2,
        }
    }

    /// Total infallible widening back into [`CasFinalityMode`].
    #[must_use]
    pub const fn into_finality_mode(self) -> CasFinalityMode {
        match self {
            Self::Compensable => CasFinalityMode::Compensable,
            Self::Resumable => CasFinalityMode::Resumable,
        }
    }
}
impl_boundary_admissions!(
    CasAdmittedFinalityMode,
    CasAdmittedFinalityModeAdmissionReturn,
    CasDeclarationDomain::AdmittedFinalityMode
);

impl CasCrashRepetitionBehavior {
    /// Complete ordered slice of both [`CasCrashRepetitionBehavior`] variants.
    pub const ALL: [Self; 2] = [
        Self::DeduplicatedByContentRootAndKey,
        Self::MayRepeatAfterCrash,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeduplicatedByContentRootAndKey => "deduplicated_by_content_root_and_key",
            Self::MayRepeatAfterCrash => "may_repeat_after_crash",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DeduplicatedByContentRootAndKey => 1,
            Self::MayRepeatAfterCrash => 2,
        }
    }
}
impl_boundary_admissions!(
    CasCrashRepetitionBehavior,
    CasCrashRepetitionBehaviorAdmissionReturn,
    CasDeclarationDomain::CrashRepetitionBehavior
);

impl CasPinFormDescriptor {
    /// Complete ordered slice of all three [`CasPinFormDescriptor`] variants.
    pub const ALL: [Self; 3] = [
        Self::Unpinned,
        Self::LiveProjectPinned,
        Self::LiveProjectUnpin,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unpinned => "unpinned",
            Self::LiveProjectPinned => "live_project_pinned",
            Self::LiveProjectUnpin => "live_project_unpin",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Unpinned => 1,
            Self::LiveProjectPinned => 2,
            Self::LiveProjectUnpin => 3,
        }
    }
}
impl_boundary_admissions!(
    CasPinFormDescriptor,
    CasPinFormDescriptorAdmissionReturn,
    CasDeclarationDomain::PinForm
);

impl CasQuotaMode {
    /// Complete ordered slice of both [`CasQuotaMode`] variants.
    pub const ALL: [Self; 2] = [Self::UnboundedRetention, Self::BoundedBytes];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnboundedRetention => "unbounded_retention",
            Self::BoundedBytes => "bounded_bytes",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::UnboundedRetention => 1,
            Self::BoundedBytes => 2,
        }
    }
}
impl_boundary_admissions!(
    CasQuotaMode,
    CasQuotaModeAdmissionReturn,
    CasDeclarationDomain::QuotaMode
);

impl CasEvictionFormDescriptor {
    /// Complete ordered slice of all three [`CasEvictionFormDescriptor`] variants.
    pub const ALL: [Self; 3] = [
        Self::RefuseOnQuotaExceeded,
        Self::EvictUnpinnedLeastRecentlyUsedWithWarning,
        Self::EvictReauthorizableUnpinnedOnly,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RefuseOnQuotaExceeded => "refuse_on_quota_exceeded",
            Self::EvictUnpinnedLeastRecentlyUsedWithWarning => {
                "evict_unpinned_least_recently_used_with_warning"
            }
            Self::EvictReauthorizableUnpinnedOnly => "evict_reauthorizable_unpinned_only",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RefuseOnQuotaExceeded => 1,
            Self::EvictUnpinnedLeastRecentlyUsedWithWarning => 2,
            Self::EvictReauthorizableUnpinnedOnly => 3,
        }
    }
}
impl_boundary_admissions!(
    CasEvictionFormDescriptor,
    CasEvictionFormDescriptorAdmissionReturn,
    CasDeclarationDomain::EvictionForm
);

impl CasEvictionWarningKind {
    /// Complete ordered slice of [`CasEvictionWarningKind`] variants.
    pub const ALL: [Self; 1] = [Self::NonReauthorizablePlaintextEvicted];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NonReauthorizablePlaintextEvicted => "non_reauthorizable_plaintext_evicted",
        }
    }

    /// Distinct nonzero wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::NonReauthorizablePlaintextEvicted => 1,
        }
    }
}
impl_boundary_admissions!(
    CasEvictionWarningKind,
    CasEvictionWarningKindAdmissionReturn,
    CasDeclarationDomain::EvictionWarningKind
);

impl CasSymlinkPolicyForm {
    /// Complete ordered slice of both [`CasSymlinkPolicyForm`] variants.
    pub const ALL: [Self; 2] = [Self::ZeroSymlinks, Self::SymlinksPermitted];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ZeroSymlinks => "zero_symlinks",
            Self::SymlinksPermitted => "symlinks_permitted",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ZeroSymlinks => 1,
            Self::SymlinksPermitted => 2,
        }
    }
}
impl_boundary_admissions!(
    CasSymlinkPolicyForm,
    CasSymlinkPolicyFormAdmissionReturn,
    CasDeclarationDomain::SymlinkPolicy
);

impl CasCiphertextIsolationForm {
    /// Complete ordered slice of both [`CasCiphertextIsolationForm`] variants.
    pub const ALL: [Self; 2] = [
        Self::IndependentFromSeedHostObligations,
        Self::SharedWithCiphertextStore,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IndependentFromSeedHostObligations => "independent_from_seed_host_obligations",
            Self::SharedWithCiphertextStore => "shared_with_ciphertext_store",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::IndependentFromSeedHostObligations => 1,
            Self::SharedWithCiphertextStore => 2,
        }
    }
}
impl_boundary_admissions!(
    CasCiphertextIsolationForm,
    CasCiphertextIsolationFormAdmissionReturn,
    CasDeclarationDomain::CiphertextIsolation
);
