//! Operation, capsule-geometry, reissue-hop-bound, supported-scope, collaborator-set, and collaborator-profile closed identifier implementations for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::compatibility_suite::{
    SuiteHashToScalarIdentifier, SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{IdentityScope, WitnessOrigin};
use protocol_products::delivery_statements::DeliveryPurpose;

use super::identifiers::{admit_by_name, admit_by_wire_code, impl_closed_identifier_admissions};
use super::interface::{
    KemCapsuleGeometry, KemCapsuleGeometryAdmissionReturn, KemCollaboratorProfile,
    KemCollaboratorSet, KemCollaboratorSetAdmissionReturn, KemDeclarationDomain,
    KemDeclarationError, KemOperation, KemOperationAdmissionReturn, KemReissueHopBound,
    KemReissueHopBoundAdmissionReturn, KemSupportedScopes, KemSupportedScopesAdmissionReturn,
};

impl KemOperation {
    /// Complete ordered array of all five closed [`KemOperation`] variants.
    pub const ALL: [Self; 5] = [
        Self::Setup,
        Self::Issue,
        Self::Reissue,
        Self::Encapsulate,
        Self::Decapsulate,
    ];

    /// Total canonical lowercase snake-case spelling for this `kem-port` transform.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Setup => "setup",
            Self::Issue => "issue",
            Self::Reissue => "reissue",
            Self::Encapsulate => "encapsulate",
            Self::Decapsulate => "decapsulate",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Setup => 1,
            Self::Issue => 2,
            Self::Reissue => 3,
            Self::Encapsulate => 4,
            Self::Decapsulate => 5,
        }
    }

    /// Reports whether this operation requires an explicit [`DeliveryPurpose`].
    #[must_use]
    pub const fn requires_delivery_purpose(self) -> bool {
        match self {
            Self::Issue | Self::Reissue => true,
            Self::Setup | Self::Encapsulate | Self::Decapsulate => false,
        }
    }

    /// Projects the [`WitnessOrigin`] emitted by this operation, if any.
    #[must_use]
    pub const fn expected_witness_origin(self) -> Option<WitnessOrigin> {
        match self {
            Self::Issue => Some(WitnessOrigin::MintIssuance),
            Self::Reissue => Some(WitnessOrigin::TransferReissue),
            Self::Setup | Self::Encapsulate | Self::Decapsulate => None,
        }
    }

    /// Reports whether `purpose` aligns with this operation's expected witness origin.
    #[must_use]
    pub const fn admits_delivery_purpose(self, purpose: DeliveryPurpose) -> bool {
        match (self.expected_witness_origin(), purpose.witness_origin()) {
            (Some(WitnessOrigin::MintIssuance), WitnessOrigin::MintIssuance)
            | (Some(WitnessOrigin::TransferReissue), WitnessOrigin::TransferReissue) => true,
            (Some(WitnessOrigin::MintIssuance), WitnessOrigin::TransferReissue)
            | (Some(WitnessOrigin::TransferReissue), WitnessOrigin::MintIssuance)
            | (None, WitnessOrigin::MintIssuance | WitnessOrigin::TransferReissue) => false,
        }
    }

    /// Reports whether this operation consumes a single-use upstream input wrapper.
    #[must_use]
    pub const fn consumes_single_use_input(self) -> bool {
        match self {
            Self::Issue | Self::Reissue => true,
            Self::Setup | Self::Encapsulate | Self::Decapsulate => false,
        }
    }

    /// Projects the [`SingleUseCommitMode`] required when committing single-use inputs for `(self, purpose)` (`CD-08`).
    #[must_use]
    pub const fn single_use_commit_mode_for_purpose(
        self,
        purpose: DeliveryPurpose,
    ) -> Option<SingleUseCommitMode> {
        match (self, purpose) {
            (Self::Issue, DeliveryPurpose::Mint | DeliveryPurpose::Replacement)
            | (Self::Reissue, DeliveryPurpose::Resale) => Some(SingleUseCommitMode::OutputEmission),
            (Self::Reissue, DeliveryPurpose::Grant) => {
                Some(SingleUseCommitMode::HolderAssistedGrantEmission)
            }
            (Self::Issue, DeliveryPurpose::Resale | DeliveryPurpose::Grant)
            | (Self::Reissue, DeliveryPurpose::Mint | DeliveryPurpose::Replacement)
            | (
                Self::Setup | Self::Encapsulate | Self::Decapsulate,
                DeliveryPurpose::Mint
                | DeliveryPurpose::Resale
                | DeliveryPurpose::Grant
                | DeliveryPurpose::Replacement,
            ) => None,
        }
    }
}

impl_closed_identifier_admissions!(
    KemOperation,
    KemOperationAdmissionReturn,
    KemDeclarationDomain::Operation
);

impl KemCapsuleGeometry {
    /// Complete ordered array of all closed [`KemCapsuleGeometry`] variants.
    pub const ALL: [Self; 1] = [Self::SupplyIndependentConstant];

    /// Total canonical lowercase snake-case spelling (`"o1_supply_independent_capsule"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SupplyIndependentConstant => "o1_supply_independent_capsule",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SupplyIndependentConstant => 1,
        }
    }
}

impl_closed_identifier_admissions!(
    KemCapsuleGeometry,
    KemCapsuleGeometryAdmissionReturn,
    KemDeclarationDomain::CapsuleGeometry
);

impl KemReissueHopBound {
    /// Complete ordered array of all closed [`KemReissueHopBound`] variants.
    pub const ALL: [Self; 1] = [Self::Unbounded];

    /// Total canonical lowercase snake-case spelling (`"unbounded_reissue_hops"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unbounded => "unbounded_reissue_hops",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Unbounded => 1,
        }
    }
}

impl_closed_identifier_admissions!(
    KemReissueHopBound,
    KemReissueHopBoundAdmissionReturn,
    KemDeclarationDomain::ReissueHopBound
);

impl KemSupportedScopes {
    /// Complete ordered array of all three closed [`KemSupportedScopes`] variants.
    pub const ALL: [Self; 3] = [
        Self::AssetOnly,
        Self::EntitlementOnly,
        Self::AssetAndEntitlement,
    ];

    /// Total canonical lowercase snake-case spelling for this scope profile.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AssetOnly => "asset_only",
            Self::EntitlementOnly => "entitlement_only",
            Self::AssetAndEntitlement => "asset_and_entitlement",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AssetOnly => 1,
            Self::EntitlementOnly => 2,
            Self::AssetAndEntitlement => 3,
        }
    }

    /// Returns the static ordered slice of [`IdentityScope`] variants supported by this profile.
    #[must_use]
    pub const fn as_slice(self) -> &'static [IdentityScope] {
        match self {
            Self::AssetOnly => &[IdentityScope::Asset],
            Self::EntitlementOnly => &[IdentityScope::Entitlement],
            Self::AssetAndEntitlement => &[IdentityScope::Asset, IdentityScope::Entitlement],
        }
    }

    /// Reports whether `scope` is supported by this profile.
    #[must_use]
    pub const fn admits_scope(self, scope: IdentityScope) -> bool {
        match (self, scope) {
            (Self::AssetOnly, IdentityScope::Asset)
            | (Self::EntitlementOnly, IdentityScope::Entitlement)
            | (Self::AssetAndEntitlement, IdentityScope::Asset | IdentityScope::Entitlement) => {
                true
            }
            (Self::AssetOnly, IdentityScope::Entitlement)
            | (Self::EntitlementOnly, IdentityScope::Asset) => false,
        }
    }

    /// Admits holder-assisted zero-price grant authorship solely when `scope` is supported and `scope.admits_holder_assisted_grant()` holds (`CD-08`).
    #[must_use]
    pub const fn admits_holder_assisted_grant_for_scope(self, scope: IdentityScope) -> bool {
        self.admits_scope(scope) && scope.admits_holder_assisted_grant()
    }
}

impl_closed_identifier_admissions!(
    KemSupportedScopes,
    KemSupportedScopesAdmissionReturn,
    KemDeclarationDomain::SupportedScopes
);

impl KemCollaboratorSet {
    /// Complete ordered array of all three closed [`KemCollaboratorSet`] variants.
    pub const ALL: [Self; 3] = [
        Self::LatticeXof,
        Self::PairingAndHashToScalar,
        Self::DualLatticeAndPairing,
    ];

    /// Total canonical lowercase snake-case spelling for this collaborator set.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LatticeXof => "lattice_xof",
            Self::PairingAndHashToScalar => "pairing_and_hash_to_scalar",
            Self::DualLatticeAndPairing => "dual_lattice_and_pairing",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::LatticeXof => 1,
            Self::PairingAndHashToScalar => 2,
            Self::DualLatticeAndPairing => 3,
        }
    }

    /// Reports whether this collaborator set incorporates a post-quantum lattice XOF leg.
    #[must_use]
    pub const fn uses_lattice_xof(self) -> bool {
        match self {
            Self::LatticeXof | Self::DualLatticeAndPairing => true,
            Self::PairingAndHashToScalar => false,
        }
    }

    /// Reports whether this collaborator set incorporates bilinear pairing and hash-to-scalar collaborators.
    #[must_use]
    pub const fn uses_pairing_and_hash_to_scalar(self) -> bool {
        match self {
            Self::PairingAndHashToScalar | Self::DualLatticeAndPairing => true,
            Self::LatticeXof => false,
        }
    }
}

impl_closed_identifier_admissions!(
    KemCollaboratorSet,
    KemCollaboratorSetAdmissionReturn,
    KemDeclarationDomain::CollaboratorSet
);

impl KemCollaboratorProfile {
    /// Projects the closed [`KemCollaboratorSet`] classification for this collaborator profile.
    #[must_use]
    pub const fn collaborator_set(self) -> KemCollaboratorSet {
        match self {
            Self::LatticeXofOnly => KemCollaboratorSet::LatticeXof,
            Self::ClassicalPairing { .. } => KemCollaboratorSet::PairingAndHashToScalar,
            Self::DualCombiner { .. } => KemCollaboratorSet::DualLatticeAndPairing,
        }
    }

    /// Projects the pairing [`SuiteHashToScalarIdentifier`] when present (`None` on pure-PQ [`Self::LatticeXofOnly`]).
    #[must_use]
    pub const fn hash_to_scalar(self) -> Option<SuiteHashToScalarIdentifier> {
        match self {
            Self::LatticeXofOnly => None,
            Self::ClassicalPairing { hash_to_scalar, .. }
            | Self::DualCombiner { hash_to_scalar, .. } => Some(hash_to_scalar),
        }
    }

    /// Projects the pairing [`SuiteTargetGroupEncodingIdentifier`] when present (`None` on pure-PQ [`Self::LatticeXofOnly`]).
    #[must_use]
    pub const fn target_group_encoding(self) -> Option<SuiteTargetGroupEncodingIdentifier> {
        match self {
            Self::LatticeXofOnly => None,
            Self::ClassicalPairing {
                target_group_encoding,
                ..
            }
            | Self::DualCombiner {
                target_group_encoding,
                ..
            } => Some(target_group_encoding),
        }
    }
}
