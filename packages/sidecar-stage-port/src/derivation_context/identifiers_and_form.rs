//! Closed identifier metadata accessors (`DerivationTranscriptVersion`, `DerivationScopeTier`, `DerivationRole`, `NonceDisjointnessClassification`, and `DeploymentInvariantField`).

use super::interface::{
    DeploymentInvariantField, DerivationRole, DerivationScopeTier, DerivationTranscriptVersion,
    NonceDisjointnessClassification,
};

impl DerivationTranscriptVersion {
    /// Complete ordered array of all closed [`DerivationTranscriptVersion`] variants.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Total canonical lowercase snake-case spelling (`"v1"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Distinct nonzero `u8` leading transcript framing discriminant (`1_u8`, reserving `0_u8`).
    #[must_use]
    pub const fn wire_tag(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }
}

impl DerivationScopeTier {
    /// Complete ordered array of all four closed [`DerivationScopeTier`] variants.
    pub const ALL: [Self; 4] = [
        Self::PublisherHierarchyRoot,
        Self::AssetSetup,
        Self::DeploymentGroupKey,
        Self::ParameterSetGroup,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublisherHierarchyRoot => "publisher_hierarchy_root",
            Self::AssetSetup => "asset_setup",
            Self::DeploymentGroupKey => "deployment_group_key",
            Self::ParameterSetGroup => "parameter_set_group",
        }
    }

    /// Distinct nonzero `u8` wire discriminant (`1_u8..=4_u8`, reserving `0_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PublisherHierarchyRoot => 1_u8,
            Self::AssetSetup => 2_u8,
            Self::DeploymentGroupKey => 3_u8,
            Self::ParameterSetGroup => 4_u8,
        }
    }
}

impl DerivationRole {
    /// Complete ordered array of all nine closed [`DerivationRole`] variants.
    pub const ALL: [Self; 9] = [
        Self::PublisherRoot,
        Self::AssetSeed,
        Self::IssuanceSecretSeed,
        Self::ParameterSetPublicCoins,
        Self::PublisherCapsuleCoins,
        Self::PublisherPieceGroupKey,
        Self::KemEncapsulation,
        Self::SidecarKeyWrap,
        Self::DualKemCombine,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublisherRoot => "publisher_root",
            Self::AssetSeed => "asset_seed",
            Self::IssuanceSecretSeed => "issuance_secret_seed",
            Self::ParameterSetPublicCoins => "parameter_set_public_coins",
            Self::PublisherCapsuleCoins => "publisher_capsule_coins",
            Self::PublisherPieceGroupKey => "publisher_piece_group_key",
            Self::KemEncapsulation => "kem_encapsulation",
            Self::SidecarKeyWrap => "sidecar_key_wrap",
            Self::DualKemCombine => "dual_kem_combine",
        }
    }

    /// Distinct nonzero `u8` wire discriminant (`1_u8..=9_u8`, reserving `0_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PublisherRoot => 1_u8,
            Self::AssetSeed => 2_u8,
            Self::IssuanceSecretSeed => 3_u8,
            Self::ParameterSetPublicCoins => 4_u8,
            Self::PublisherCapsuleCoins => 5_u8,
            Self::PublisherPieceGroupKey => 6_u8,
            Self::KemEncapsulation => 7_u8,
            Self::SidecarKeyWrap => 8_u8,
            Self::DualKemCombine => 9_u8,
        }
    }

    /// Frozen non-empty domain customization byte tag within `MAX_HASHING_DOMAIN_TAG_BYTES` (`256`).
    #[must_use]
    pub const fn domain_customization_tag(self) -> &'static [u8] {
        match self {
            Self::PublisherRoot => b"ct.publisher-root.v1",
            Self::AssetSeed => b"ct.asset-seed.v1",
            Self::IssuanceSecretSeed => b"ct.publisher-issuance-secret.v1",
            Self::ParameterSetPublicCoins => b"ct.publisher-parameter-set-public.v1",
            Self::PublisherCapsuleCoins => b"ct.publisher-capsule-coins.v1",
            Self::PublisherPieceGroupKey => b"ct.publisher-piece-group-key.v1",
            Self::KemEncapsulation => b"ct.kem.encaps.v1",
            Self::SidecarKeyWrap => b"ct.sidecar-wrap.v1",
            Self::DualKemCombine => b"ct.dual-kem.v1",
        }
    }

    /// Owning structural [`DerivationScopeTier`] required by this derivation role.
    #[must_use]
    pub const fn scope_tier(self) -> DerivationScopeTier {
        match self {
            Self::PublisherRoot => DerivationScopeTier::PublisherHierarchyRoot,
            Self::AssetSeed | Self::IssuanceSecretSeed | Self::ParameterSetPublicCoins => {
                DerivationScopeTier::AssetSetup
            }
            Self::PublisherPieceGroupKey => DerivationScopeTier::DeploymentGroupKey,
            Self::PublisherCapsuleCoins
            | Self::KemEncapsulation
            | Self::SidecarKeyWrap
            | Self::DualKemCombine => DerivationScopeTier::ParameterSetGroup,
        }
    }

    /// Reports whether this role belongs to the deterministic publisher hierarchy forbidden under First Finder escrow.
    #[must_use]
    pub const fn requires_explicit_publisher_posture(self) -> bool {
        match self {
            Self::PublisherRoot
            | Self::AssetSeed
            | Self::IssuanceSecretSeed
            | Self::ParameterSetPublicCoins
            | Self::PublisherCapsuleCoins
            | Self::PublisherPieceGroupKey => true,
            Self::KemEncapsulation | Self::SidecarKeyWrap | Self::DualKemCombine => false,
        }
    }

    /// Reports whether this role is restricted strictly to [`protocol_products::credential_forms::CredentialForm::AlternativeDDualEntitlement`].
    #[must_use]
    pub const fn requires_alternative_d_dual_form(self) -> bool {
        match self {
            Self::DualKemCombine => true,
            Self::PublisherRoot
            | Self::AssetSeed
            | Self::IssuanceSecretSeed
            | Self::ParameterSetPublicCoins
            | Self::PublisherCapsuleCoins
            | Self::PublisherPieceGroupKey
            | Self::KemEncapsulation
            | Self::SidecarKeyWrap => false,
        }
    }

    /// Reports whether this role binds a deployment `(IV, counter)` group counter span.
    #[must_use]
    pub const fn binds_group_counter_span(self) -> bool {
        match self {
            Self::PublisherCapsuleCoins
            | Self::PublisherPieceGroupKey
            | Self::KemEncapsulation
            | Self::SidecarKeyWrap
            | Self::DualKemCombine => true,
            Self::PublisherRoot
            | Self::AssetSeed
            | Self::IssuanceSecretSeed
            | Self::ParameterSetPublicCoins => false,
        }
    }
}

impl NonceDisjointnessClassification {
    /// Complete ordered array of all three closed [`NonceDisjointnessClassification`] variants.
    pub const ALL: [Self; 3] = [
        Self::DistinctDeployments,
        Self::DisjointGroupCounterSpans,
        Self::SeparatedRoleOrParameterSet,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DistinctDeployments => "distinct_deployments",
            Self::DisjointGroupCounterSpans => "disjoint_group_counter_spans",
            Self::SeparatedRoleOrParameterSet => "separated_role_or_parameter_set",
        }
    }

    /// Distinct nonzero `u8` wire discriminant (`1_u8..=3_u8`, reserving `0_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DistinctDeployments => 1_u8,
            Self::DisjointGroupCounterSpans => 2_u8,
            Self::SeparatedRoleOrParameterSet => 3_u8,
        }
    }
}

impl DeploymentInvariantField {
    /// Complete ordered array of all nine closed [`DeploymentInvariantField`] variants.
    pub const ALL: [Self; 9] = [
        Self::CompatibilitySuite,
        Self::AuthorityPosture,
        Self::CredentialForm,
        Self::CounterLayout,
        Self::InitializationVector,
        Self::Geometry,
        Self::CommitmentScheme,
        Self::CiphertextRoot,
        Self::PlaintextCommitment,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CompatibilitySuite => "compatibility_suite",
            Self::AuthorityPosture => "authority_posture",
            Self::CredentialForm => "credential_form",
            Self::CounterLayout => "counter_layout",
            Self::InitializationVector => "initialization_vector",
            Self::Geometry => "geometry",
            Self::CommitmentScheme => "commitment_scheme",
            Self::CiphertextRoot => "ciphertext_root",
            Self::PlaintextCommitment => "plaintext_commitment",
        }
    }

    /// Distinct nonzero `u8` wire discriminant (`1_u8..=9_u8`, reserving `0_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CompatibilitySuite => 1_u8,
            Self::AuthorityPosture => 2_u8,
            Self::CredentialForm => 3_u8,
            Self::CounterLayout => 4_u8,
            Self::InitializationVector => 5_u8,
            Self::Geometry => 6_u8,
            Self::CommitmentScheme => 7_u8,
            Self::CiphertextRoot => 8_u8,
            Self::PlaintextCommitment => 9_u8,
        }
    }
}
