//! Closed identifier `ALL` arrays, canonical lowercase snake-case spellings, nonzero `u8` wire discriminants, and boundary admissions for [`super`].

use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::derivation_context::DerivationRole;

use super::interface::{
    KeyCustodyLifecycleMode, SidecarBuildSourceMode, SidecarCapsuleDerivationMode,
    SidecarLocatorSetKind, SidecarObjectEncodingVersion,
    SidecarObjectEncodingVersionAdmissionReturn, SidecarStageDeclarationError,
    SidecarStageIdentifier, SidecarStageIdentifierAdmissionReturn, SidecarStageOperationKind,
    SidecarUnwrapSourceKind, SidecarValidationPhase, SidecarValidationTargetScope,
};

impl SidecarStageIdentifier {
    /// Complete ordered array of all closed [`SidecarStageIdentifier`] variants.
    pub const ALL: [Self; 1] = [Self::SidecarStage];

    /// Canonical lowercase snake-case member spelling (`"sidecar_stage"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SidecarStage => "sidecar_stage",
        }
    }

    /// Distinct nonzero `u8` wire discriminant (`1_u8`, reserving `0_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SidecarStage => 1_u8,
        }
    }

    /// Admits boundary text into [`SidecarStageIdentifier`] by scanning [`Self::ALL`].
    pub fn try_from_name(name: &str) -> SidecarStageIdentifierAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(SidecarStageDeclarationError::UnknownMemberIdentifierName {
            unrecognized_name: String::from(name),
        })
    }

    /// Admits a boundary `u8` wire discriminant into [`SidecarStageIdentifier`].
    pub const fn try_from_wire_code(wire_code: u8) -> SidecarStageIdentifierAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::SidecarStage),
            0_u8 | 2_u8..=u8::MAX => {
                Err(SidecarStageDeclarationError::UnknownMemberIdentifierWireCode { wire_code })
            }
        }
    }
}

impl TryFrom<&str> for SidecarStageIdentifier {
    type Error = SidecarStageDeclarationError;

    fn try_from(value: &str) -> SidecarStageIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SidecarStageIdentifier {
    type Error = SidecarStageDeclarationError;

    fn try_from(value: u8) -> SidecarStageIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SidecarObjectEncodingVersion {
    /// Complete ordered array of all closed [`SidecarObjectEncodingVersion`] variants.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Canonical lowercase snake-case encoding-version spelling (`"v1"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Distinct nonzero `u8` wire tag (`1_u8`, reserving `0_u8`).
    #[must_use]
    pub const fn wire_tag(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits boundary text into [`SidecarObjectEncodingVersion`] by scanning [`Self::ALL`].
    pub fn try_from_name(name: &str) -> SidecarObjectEncodingVersionAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(SidecarStageDeclarationError::UnknownEncodingVersionName {
            unrecognized_name: String::from(name),
        })
    }

    /// Admits a boundary `u8` wire tag into [`SidecarObjectEncodingVersion`].
    pub const fn try_from_wire_tag(wire_tag: u8) -> SidecarObjectEncodingVersionAdmissionReturn {
        match wire_tag {
            1_u8 => Ok(Self::V1),
            0_u8 | 2_u8..=u8::MAX => {
                Err(SidecarStageDeclarationError::UnsupportedEncodingVersion { wire_tag })
            }
        }
    }
}

impl TryFrom<&str> for SidecarObjectEncodingVersion {
    type Error = SidecarStageDeclarationError;

    fn try_from(value: &str) -> SidecarObjectEncodingVersionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SidecarObjectEncodingVersion {
    type Error = SidecarStageDeclarationError;

    fn try_from(value: u8) -> SidecarObjectEncodingVersionAdmissionReturn {
        Self::try_from_wire_tag(value)
    }
}

impl SidecarStageOperationKind {
    /// Complete ordered array of all four closed [`SidecarStageOperationKind`] variants.
    pub const ALL: [Self; 4] = [
        Self::WrapPieceGroupKey,
        Self::UnwrapPieceGroupKey,
        Self::BuildHeaderSidecar,
        Self::ValidateManifestAndSidecar,
    ];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::WrapPieceGroupKey => "wrap_piece_group_key",
            Self::UnwrapPieceGroupKey => "unwrap_piece_group_key",
            Self::BuildHeaderSidecar => "build_header_sidecar",
            Self::ValidateManifestAndSidecar => "validate_manifest_and_sidecar",
        }
    }

    /// Distinct nonzero `u8` wire discriminant (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::WrapPieceGroupKey => 1_u8,
            Self::UnwrapPieceGroupKey => 2_u8,
            Self::BuildHeaderSidecar => 3_u8,
            Self::ValidateManifestAndSidecar => 4_u8,
        }
    }
}

impl KeyCustodyLifecycleMode {
    /// Complete ordered array of all two closed [`KeyCustodyLifecycleMode`] variants.
    pub const ALL: [Self; 2] = [Self::MultiUseInMemory, Self::SingleUseMoveOnly];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MultiUseInMemory => "multi_use_in_memory",
            Self::SingleUseMoveOnly => "single_use_move_only",
        }
    }

    /// Distinct nonzero `u8` wire discriminant (`1_u8` / `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MultiUseInMemory => 1_u8,
            Self::SingleUseMoveOnly => 2_u8,
        }
    }
}

impl SidecarUnwrapSourceKind {
    /// Complete ordered array of all two closed [`SidecarUnwrapSourceKind`] variants.
    pub const ALL: [Self; 2] = [Self::SidecarEntry, Self::StandaloneWrappedKey];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SidecarEntry => "sidecar_entry",
            Self::StandaloneWrappedKey => "standalone_wrapped_key",
        }
    }

    /// Distinct nonzero `u8` wire discriminant (`1_u8` / `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SidecarEntry => 1_u8,
            Self::StandaloneWrappedKey => 2_u8,
        }
    }
}

impl SidecarBuildSourceMode {
    /// Complete ordered array of all two closed [`SidecarBuildSourceMode`] variants.
    pub const ALL: [Self; 2] = [Self::EncapsulateAndWrap, Self::PreWrappedEntries];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EncapsulateAndWrap => "encapsulate_and_wrap",
            Self::PreWrappedEntries => "pre_wrapped_entries",
        }
    }

    /// Distinct nonzero `u8` wire discriminant (`1_u8` / `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::EncapsulateAndWrap => 1_u8,
            Self::PreWrappedEntries => 2_u8,
        }
    }
}

impl SidecarCapsuleDerivationMode {
    /// Complete ordered array of all two closed [`SidecarCapsuleDerivationMode`] variants.
    pub const ALL: [Self; 2] = [Self::PublisherCapsuleCoins, Self::KemEncapsulation];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublisherCapsuleCoins => "publisher_capsule_coins",
            Self::KemEncapsulation => "kem_encapsulation",
        }
    }

    /// Distinct nonzero `u8` wire discriminant (`1_u8` / `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PublisherCapsuleCoins => 1_u8,
            Self::KemEncapsulation => 2_u8,
        }
    }

    /// Projects the corresponding [`DerivationRole`] from [`crate::derivation_context`].
    #[must_use]
    pub const fn derivation_role(self) -> DerivationRole {
        match self {
            Self::PublisherCapsuleCoins => DerivationRole::PublisherCapsuleCoins,
            Self::KemEncapsulation => DerivationRole::KemEncapsulation,
        }
    }
}

impl SidecarLocatorSetKind {
    /// Complete ordered array of all three closed [`SidecarLocatorSetKind`] variants.
    pub const ALL: [Self; 3] = [
        Self::BitTorrentV1Only,
        Self::MerkleStreamNativeOnly,
        Self::MultiHomedBitTorrentAndMerkleStream,
    ];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BitTorrentV1Only => "bittorrent_v1_only",
            Self::MerkleStreamNativeOnly => "merkle_stream_native_only",
            Self::MultiHomedBitTorrentAndMerkleStream => "multi_homed_bittorrent_and_merkle_stream",
        }
    }

    /// Distinct nonzero `u8` wire discriminant (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::BitTorrentV1Only => 1_u8,
            Self::MerkleStreamNativeOnly => 2_u8,
            Self::MultiHomedBitTorrentAndMerkleStream => 3_u8,
        }
    }

    /// Returns `true` when `kind` is admitted under this sidecar locator set classification.
    #[must_use]
    pub const fn admits_locator_kind(self, kind: SwarmLocatorKind) -> bool {
        match (self, kind) {
            (Self::BitTorrentV1Only, SwarmLocatorKind::BitTorrentV1)
            | (Self::MerkleStreamNativeOnly, SwarmLocatorKind::MerkleStreamNative)
            | (
                Self::MultiHomedBitTorrentAndMerkleStream,
                SwarmLocatorKind::BitTorrentV1 | SwarmLocatorKind::MerkleStreamNative,
            ) => true,
            (Self::BitTorrentV1Only, SwarmLocatorKind::MerkleStreamNative)
            | (Self::MerkleStreamNativeOnly, SwarmLocatorKind::BitTorrentV1) => false,
        }
    }
}

impl SidecarValidationTargetScope {
    /// Complete ordered array of all two closed [`SidecarValidationTargetScope`] variants.
    pub const ALL: [Self; 2] = [Self::FullSidecarBundle, Self::SingleGroupVerifiedSlice];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FullSidecarBundle => "full_sidecar_bundle",
            Self::SingleGroupVerifiedSlice => "single_group_verified_slice",
        }
    }

    /// Distinct nonzero `u8` wire discriminant (`1_u8` / `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::FullSidecarBundle => 1_u8,
            Self::SingleGroupVerifiedSlice => 2_u8,
        }
    }
}

impl SidecarValidationPhase {
    /// Complete ordered array of all four pre-decapsulation [`SidecarValidationPhase`] variants in strict fail-closed execution sequence.
    pub const ALL: [Self; 4] = [
        Self::ReleaseAndHashCardAdmission,
        Self::ManifestGeometryAndExtentBounds,
        Self::LiveParameterSetAndSidecarRoot,
        Self::EntryAndCapsuleWellFormedness,
    ];

    /// Canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReleaseAndHashCardAdmission => "release_and_hash_card_admission",
            Self::ManifestGeometryAndExtentBounds => "manifest_geometry_and_extent_bounds",
            Self::LiveParameterSetAndSidecarRoot => "live_parameter_set_and_sidecar_root",
            Self::EntryAndCapsuleWellFormedness => "entry_and_capsule_well_formedness",
        }
    }

    /// Distinct nonzero `u8` wire discriminant (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ReleaseAndHashCardAdmission => 1_u8,
            Self::ManifestGeometryAndExtentBounds => 2_u8,
            Self::LiveParameterSetAndSidecarRoot => 3_u8,
            Self::EntryAndCapsuleWellFormedness => 4_u8,
        }
    }
}
