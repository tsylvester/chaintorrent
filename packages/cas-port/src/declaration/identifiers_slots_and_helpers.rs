//! Implementations of slot/provenance/preset boundary-admitted closed sets and helper unit closed sets for [`super`].

use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    CasCommitProvenanceKind, CasCommitProvenanceKindAdmissionReturn, CasCompensableRefusalProfile,
    CasCrossSlotRelation, CasCrossSlotRelationAdmissionReturn, CasDeclarationDomain,
    CasDeclarationError, CasHitAccessBoundaryForm, CasHitAccessBoundaryFormAdmissionReturn,
    CasIndependentCiphertextGuarantee, CasInheritedProperty, CasInheritedPropertyAdmissionReturn,
    CasInnerSelectionPolicy, CasInnerSelectionPolicyAdmissionReturn, CasInputSlotName,
    CasInputSlotNameAdmissionReturn, CasLocalHitBoundaryGuarantee, CasOperationKind,
    CasOutputSlotName, CasOutputSlotNameAdmissionReturn, CasPinOperationKind,
    CasPolicyOperationKind, CasPrimaryExecutionScopeProfile, CasPrimaryIrreversibleOperationKind,
    CasPublicOutputCustodyGuarantee, CasReadOnlyOperationKind, CasTarballLimitPreset,
    CasTarballLimitPresetAdmissionReturn, CasZeroSymlinkGuarantee,
};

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

impl CasHitAccessBoundaryForm {
    /// Complete ordered slice of both [`CasHitAccessBoundaryForm`] variants.
    pub const ALL: [Self; 2] = [
        Self::LocalRetainedZeroRemoteZeroAuth,
        Self::RequiresRemoteOrAuthorization,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LocalRetainedZeroRemoteZeroAuth => "local_retained_zero_remote_zero_auth",
            Self::RequiresRemoteOrAuthorization => "requires_remote_or_authorization",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::LocalRetainedZeroRemoteZeroAuth => 1,
            Self::RequiresRemoteOrAuthorization => 2,
        }
    }
}
impl_boundary_admissions!(
    CasHitAccessBoundaryForm,
    CasHitAccessBoundaryFormAdmissionReturn,
    CasDeclarationDomain::HitAccessBoundary
);

impl CasCommitProvenanceKind {
    /// Complete ordered slice of both [`CasCommitProvenanceKind`] variants.
    pub const ALL: [Self; 2] = [
        Self::PublicUpstreamIngest,
        Self::AuthorizedCiphertextDecryption,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublicUpstreamIngest => "public_upstream_ingest",
            Self::AuthorizedCiphertextDecryption => "authorized_ciphertext_decryption",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PublicUpstreamIngest => 1,
            Self::AuthorizedCiphertextDecryption => 2,
        }
    }
}
impl_boundary_admissions!(
    CasCommitProvenanceKind,
    CasCommitProvenanceKindAdmissionReturn,
    CasDeclarationDomain::CommitProvenanceKind
);

impl CasInputSlotName {
    /// Complete ordered slice of all six [`CasInputSlotName`] variants.
    pub const ALL: [Self; 6] = [
        Self::TargetRoot,
        Self::TarballOutboard,
        Self::TarballVerifiedSlice,
        Self::CommitProvenance,
        Self::ProjectPin,
        Self::SingleUseTicket,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TargetRoot => "target_root",
            Self::TarballOutboard => "tarball_outboard",
            Self::TarballVerifiedSlice => "tarball_verified_slice",
            Self::CommitProvenance => "commit_provenance",
            Self::ProjectPin => "project_pin",
            Self::SingleUseTicket => "single_use_ticket",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::TargetRoot => 1,
            Self::TarballOutboard => 2,
            Self::TarballVerifiedSlice => 3,
            Self::CommitProvenance => 4,
            Self::ProjectPin => 5,
            Self::SingleUseTicket => 6,
        }
    }
}
impl_boundary_admissions!(
    CasInputSlotName,
    CasInputSlotNameAdmissionReturn,
    CasDeclarationDomain::InputSlotName
);

impl CasOutputSlotName {
    /// Complete ordered slice of all four [`CasOutputSlotName`] variants.
    pub const ALL: [Self; 4] = [
        Self::CommittedRoot,
        Self::ServedTarball,
        Self::PinState,
        Self::CachePolicyReport,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CommittedRoot => "committed_root",
            Self::ServedTarball => "served_tarball",
            Self::PinState => "pin_state",
            Self::CachePolicyReport => "cache_policy_report",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CommittedRoot => 1,
            Self::ServedTarball => 2,
            Self::PinState => 3,
            Self::CachePolicyReport => 4,
        }
    }
}
impl_boundary_admissions!(
    CasOutputSlotName,
    CasOutputSlotNameAdmissionReturn,
    CasDeclarationDomain::OutputSlotName
);

impl CasInheritedProperty {
    /// Complete ordered slice of all four [`CasInheritedProperty`] variants.
    pub const ALL: [Self; 4] = [
        Self::CommitmentSchemeAndCodec,
        Self::PlaintextPublicDisclosure,
        Self::PinDisposition,
        Self::ReauthorizationClass,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CommitmentSchemeAndCodec => "commitment_scheme_and_codec",
            Self::PlaintextPublicDisclosure => "plaintext_public_disclosure",
            Self::PinDisposition => "pin_disposition",
            Self::ReauthorizationClass => "reauthorization_class",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CommitmentSchemeAndCodec => 1,
            Self::PlaintextPublicDisclosure => 2,
            Self::PinDisposition => 3,
            Self::ReauthorizationClass => 4,
        }
    }
}
impl_boundary_admissions!(
    CasInheritedProperty,
    CasInheritedPropertyAdmissionReturn,
    CasDeclarationDomain::InheritedProperty
);

impl CasCrossSlotRelation {
    /// Complete ordered slice of all five [`CasCrossSlotRelation`] variants.
    pub const ALL: [Self; 5] = [
        Self::RootOutboardAndSliceShareCtMerkle512PublicCodec,
        Self::AuthorizedDecryptionCarriesAcceptedDeploymentIdForm,
        Self::LiveProjectPinCarriesNonZeroProjectId,
        Self::BoundedQuotaAdmitsDeclaredTarballCeiling,
        Self::SingleUseSlotRestrictsToPublicUnscoped,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RootOutboardAndSliceShareCtMerkle512PublicCodec => {
                "root_outboard_and_slice_share_ct_merkle_512_public_codec"
            }
            Self::AuthorizedDecryptionCarriesAcceptedDeploymentIdForm => {
                "authorized_decryption_carries_accepted_deployment_id_form"
            }
            Self::LiveProjectPinCarriesNonZeroProjectId => {
                "live_project_pin_carries_non_zero_project_id"
            }
            Self::BoundedQuotaAdmitsDeclaredTarballCeiling => {
                "bounded_quota_admits_declared_tarball_ceiling"
            }
            Self::SingleUseSlotRestrictsToPublicUnscoped => {
                "single_use_slot_restricts_to_public_unscoped"
            }
        }
    }

    /// Distinct nonzero wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RootOutboardAndSliceShareCtMerkle512PublicCodec => 1,
            Self::AuthorizedDecryptionCarriesAcceptedDeploymentIdForm => 2,
            Self::LiveProjectPinCarriesNonZeroProjectId => 3,
            Self::BoundedQuotaAdmitsDeclaredTarballCeiling => 4,
            Self::SingleUseSlotRestrictsToPublicUnscoped => 5,
        }
    }
}
impl_boundary_admissions!(
    CasCrossSlotRelation,
    CasCrossSlotRelationAdmissionReturn,
    CasDeclarationDomain::CrossSlotRelation
);

impl CasInnerSelectionPolicy {
    /// Complete ordered slice of [`CasInnerSelectionPolicy`] variants.
    pub const ALL: [Self; 1] = [Self::ProcessBoundaryLeafAdapter];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProcessBoundaryLeafAdapter => "process_boundary_leaf_adapter",
        }
    }

    /// Distinct nonzero wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ProcessBoundaryLeafAdapter => 1,
        }
    }
}
impl_boundary_admissions!(
    CasInnerSelectionPolicy,
    CasInnerSelectionPolicyAdmissionReturn,
    CasDeclarationDomain::InnerSelectionPolicy
);

impl CasTarballLimitPreset {
    /// Complete ordered slice of all three [`CasTarballLimitPreset`] variants.
    pub const ALL: [Self; 3] = [
        Self::StandardPackage64MiB,
        Self::LargeSdk256MiB,
        Self::Maximum1GiB,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StandardPackage64MiB => "standard_package_64_mib",
            Self::LargeSdk256MiB => "large_sdk_256_mib",
            Self::Maximum1GiB => "maximum_1_gib",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::StandardPackage64MiB => 1,
            Self::LargeSdk256MiB => 2,
            Self::Maximum1GiB => 3,
        }
    }
}
impl_boundary_admissions!(
    CasTarballLimitPreset,
    CasTarballLimitPresetAdmissionReturn,
    CasDeclarationDomain::TarballLimitPreset
);

impl CasPinOperationKind {
    /// Complete ordered slice of both [`CasPinOperationKind`] variants.
    pub const ALL: [Self; 2] = [Self::PinProject, Self::UnpinProject];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PinProject => "pin_project",
            Self::UnpinProject => "unpin_project",
        }
    }

    /// Total infallible widening into [`CasOperationKind`].
    #[must_use]
    pub const fn into_operation_kind(self) -> CasOperationKind {
        match self {
            Self::PinProject => CasOperationKind::PinProject,
            Self::UnpinProject => CasOperationKind::UnpinProject,
        }
    }
}

impl CasPolicyOperationKind {
    /// Complete ordered slice of both [`CasPolicyOperationKind`] variants.
    pub const ALL: [Self; 2] = [Self::EnforceQuotaEviction, Self::InspectCachePolicy];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EnforceQuotaEviction => "enforce_quota_eviction",
            Self::InspectCachePolicy => "inspect_cache_policy",
        }
    }

    /// Total infallible widening into [`CasOperationKind`].
    #[must_use]
    pub const fn into_operation_kind(self) -> CasOperationKind {
        match self {
            Self::EnforceQuotaEviction => CasOperationKind::EnforceQuotaEviction,
            Self::InspectCachePolicy => CasOperationKind::InspectCachePolicy,
        }
    }
}

impl CasReadOnlyOperationKind {
    /// Complete ordered slice of both [`CasReadOnlyOperationKind`] variants.
    pub const ALL: [Self; 2] = [Self::ServeHit, Self::InspectCachePolicy];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ServeHit => "serve_hit",
            Self::InspectCachePolicy => "inspect_cache_policy",
        }
    }

    /// Total infallible widening into [`CasOperationKind`].
    #[must_use]
    pub const fn into_operation_kind(self) -> CasOperationKind {
        match self {
            Self::ServeHit => CasOperationKind::ServeHit,
            Self::InspectCachePolicy => CasOperationKind::InspectCachePolicy,
        }
    }
}

impl CasPrimaryIrreversibleOperationKind {
    /// Complete ordered slice of all three [`CasPrimaryIrreversibleOperationKind`] variants.
    pub const ALL: [Self; 3] = [Self::CommitArtifact, Self::PinProject, Self::UnpinProject];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CommitArtifact => "commit_artifact",
            Self::PinProject => "pin_project",
            Self::UnpinProject => "unpin_project",
        }
    }

    /// Total infallible widening into [`CasOperationKind`].
    #[must_use]
    pub const fn into_operation_kind(self) -> CasOperationKind {
        match self {
            Self::CommitArtifact => CasOperationKind::CommitArtifact,
            Self::PinProject => CasOperationKind::PinProject,
            Self::UnpinProject => CasOperationKind::UnpinProject,
        }
    }
}

impl CasCompensableRefusalProfile {
    /// Complete ordered slice of all three [`CasCompensableRefusalProfile`] variants.
    pub const ALL: [Self; 3] = [
        Self::NoPostAdmissionRefusal,
        Self::PreEffectRefusalOnly,
        Self::MayRefuseAfterOwnEffect,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NoPostAdmissionRefusal => "no_post_admission_refusal",
            Self::PreEffectRefusalOnly => "pre_effect_refusal_only",
            Self::MayRefuseAfterOwnEffect => "may_refuse_after_own_effect",
        }
    }
}

impl CasPrimaryExecutionScopeProfile {
    /// Complete ordered slice of all three [`CasPrimaryExecutionScopeProfile`] variants.
    pub const ALL: [Self; 3] = [
        Self::StageExecutionOnly,
        Self::InnerFamilyCallOnly,
        Self::StageAndInnerFamilyCall,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StageExecutionOnly => "stage_execution_only",
            Self::InnerFamilyCallOnly => "inner_family_call_only",
            Self::StageAndInnerFamilyCall => "stage_and_inner_family_call",
        }
    }
}

impl CasZeroSymlinkGuarantee {
    /// Complete ordered slice of [`CasZeroSymlinkGuarantee`] variants.
    pub const ALL: [Self; 1] = [Self::ZeroSymlinks];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ZeroSymlinks => "zero_symlinks",
        }
    }
}

impl CasIndependentCiphertextGuarantee {
    /// Complete ordered slice of [`CasIndependentCiphertextGuarantee`] variants.
    pub const ALL: [Self; 1] = [Self::IndependentFromSeedHostObligations];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IndependentFromSeedHostObligations => "independent_from_seed_host_obligations",
        }
    }
}

impl CasLocalHitBoundaryGuarantee {
    /// Complete ordered slice of [`CasLocalHitBoundaryGuarantee`] variants.
    pub const ALL: [Self; 1] = [Self::LocalRetainedZeroRemoteZeroAuth];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LocalRetainedZeroRemoteZeroAuth => "local_retained_zero_remote_zero_auth",
        }
    }
}

impl CasPublicOutputCustodyGuarantee {
    /// Complete ordered slice of [`CasPublicOutputCustodyGuarantee`] variants.
    pub const ALL: [Self; 1] = [Self::PublicMultiUse];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublicMultiUse => "public_multi_use",
        }
    }
}
