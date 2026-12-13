//! Canonical-codec, extent-wire-width, chain-forms, pairing collaborator, authority-posture, upstream-attestation-presence, and advisory-backlink-presence identifier implementations for [`super`].

use crate::credential_forms::AlgebraicCapabilityChoice;
use crate::deployment_identity::{EntitlementIdFormDescriptor, PrincipalIdFormDescriptor};
use crate::piece_geometry::{ExtentWireWidth, PieceGeometryWireEncoding};
use crate::swarm_locators::SwarmCodecKind;

use super::identifiers::{admit_by_name, admit_by_u8_wire_code};
use super::interface::{
    AdvisoryBacklinkPresence, AdvisoryBacklinkPresenceAdmissionReturn,
    BLS12_381_FP12_TARGET_GROUP_BYTES, BN254_FP12_TARGET_GROUP_BYTES, CompatibilitySuiteDomain,
    DeploymentAuthorityPosture, DeploymentAuthorityPostureAdmissionReturn,
    SuiteCanonicalCodecIdentifier, SuiteCanonicalCodecIdentifierAdmissionReturn,
    SuiteChainFormsIdentifier, SuiteChainFormsIdentifierAdmissionReturn,
    SuiteExtentWireWidthIdentifier, SuiteExtentWireWidthIdentifierAdmissionReturn,
    SuiteHashToScalarIdentifier, SuiteHashToScalarIdentifierAdmissionReturn,
    SuiteTargetGroupEncodingIdentifier, SuiteTargetGroupEncodingIdentifierAdmissionReturn,
    UpstreamAttestationPresence, UpstreamAttestationPresenceAdmissionReturn,
};
use super::interface_error::CompatibilitySuiteError;

impl SuiteCanonicalCodecIdentifier {
    /// Complete ordered array of both closed [`SuiteCanonicalCodecIdentifier`] variants.
    pub const ALL: [Self; 2] = [Self::FieldFrame, Self::EvmAbi];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FieldFrame => "field_frame",
            Self::EvmAbi => "evm_abi",
        }
    }

    pub fn try_from_name(name: &str) -> SuiteCanonicalCodecIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CompatibilitySuiteDomain::CanonicalCodec,
            name,
        )
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::FieldFrame => 1,
            Self::EvmAbi => 2,
        }
    }

    pub fn try_from_wire_code(wire_code: u8) -> SuiteCanonicalCodecIdentifierAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            CompatibilitySuiteDomain::CanonicalCodec,
            wire_code,
        )
    }

    /// Projects onto [`PieceGeometryWireEncoding`].
    #[must_use]
    pub const fn to_piece_geometry_wire_encoding(self) -> PieceGeometryWireEncoding {
        match self {
            Self::FieldFrame => PieceGeometryWireEncoding::FieldFrame,
            Self::EvmAbi => PieceGeometryWireEncoding::EvmAbi,
        }
    }

    /// Converts from [`PieceGeometryWireEncoding`].
    #[must_use]
    pub const fn from_piece_geometry_wire_encoding(encoding: PieceGeometryWireEncoding) -> Self {
        match encoding {
            PieceGeometryWireEncoding::FieldFrame => Self::FieldFrame,
            PieceGeometryWireEncoding::EvmAbi => Self::EvmAbi,
        }
    }

    /// Projects onto [`SwarmCodecKind`].
    #[must_use]
    pub const fn to_swarm_codec_kind(self) -> SwarmCodecKind {
        match self {
            Self::FieldFrame => SwarmCodecKind::FieldFrame,
            Self::EvmAbi => SwarmCodecKind::EvmAbi,
        }
    }
}

impl TryFrom<&str> for SuiteCanonicalCodecIdentifier {
    type Error = CompatibilitySuiteError;
    fn try_from(value: &str) -> SuiteCanonicalCodecIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SuiteCanonicalCodecIdentifier {
    type Error = CompatibilitySuiteError;
    fn try_from(value: u8) -> SuiteCanonicalCodecIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SuiteExtentWireWidthIdentifier {
    /// Complete ordered array of both closed [`SuiteExtentWireWidthIdentifier`] variants.
    pub const ALL: [Self; 2] = [Self::Uint64, Self::Uint256];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Uint64 => "uint64",
            Self::Uint256 => "uint256",
        }
    }

    pub fn try_from_name(name: &str) -> SuiteExtentWireWidthIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CompatibilitySuiteDomain::ExtentWireWidth,
            name,
        )
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Uint64 => 1,
            Self::Uint256 => 2,
        }
    }

    pub fn try_from_wire_code(wire_code: u8) -> SuiteExtentWireWidthIdentifierAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            CompatibilitySuiteDomain::ExtentWireWidth,
            wire_code,
        )
    }

    /// Projects onto [`ExtentWireWidth`].
    #[must_use]
    pub const fn to_extent_wire_width(self) -> ExtentWireWidth {
        match self {
            Self::Uint64 => ExtentWireWidth::Uint64,
            Self::Uint256 => ExtentWireWidth::Uint256,
        }
    }

    /// Converts from [`ExtentWireWidth`].
    #[must_use]
    pub const fn from_extent_wire_width(width: ExtentWireWidth) -> Self {
        match width {
            ExtentWireWidth::Uint64 => Self::Uint64,
            ExtentWireWidth::Uint256 => Self::Uint256,
        }
    }
}

impl TryFrom<&str> for SuiteExtentWireWidthIdentifier {
    type Error = CompatibilitySuiteError;
    fn try_from(value: &str) -> SuiteExtentWireWidthIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SuiteExtentWireWidthIdentifier {
    type Error = CompatibilitySuiteError;
    fn try_from(value: u8) -> SuiteExtentWireWidthIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SuiteChainFormsIdentifier {
    /// Complete ordered array of both closed [`SuiteChainFormsIdentifier`] variants.
    pub const ALL: [Self; 2] = [Self::Evm, Self::ChainPq];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Evm => "evm",
            Self::ChainPq => "pq",
        }
    }

    pub fn try_from_name(name: &str) -> SuiteChainFormsIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CompatibilitySuiteDomain::ChainForms,
            name,
        )
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Evm => 1,
            Self::ChainPq => 2,
        }
    }

    pub fn try_from_wire_code(wire_code: u8) -> SuiteChainFormsIdentifierAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            CompatibilitySuiteDomain::ChainForms,
            wire_code,
        )
    }

    /// Projects the [`PrincipalIdFormDescriptor`] required by this chain-forms profile.
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        match self {
            Self::Evm => PrincipalIdFormDescriptor::EvmBytes20,
            Self::ChainPq => PrincipalIdFormDescriptor::ProtocolBytes64,
        }
    }

    /// Projects the [`EntitlementIdFormDescriptor`] required by this chain-forms profile.
    #[must_use]
    pub const fn entitlement_form(self) -> EntitlementIdFormDescriptor {
        match self {
            Self::Evm => EntitlementIdFormDescriptor::EvmUint256,
            Self::ChainPq => EntitlementIdFormDescriptor::ProtocolBytes64,
        }
    }

    /// Refuses purely classical `Bls12_381` and `Bn254` suites on [`SuiteChainFormsIdentifier::ChainPq`] (`IC-05`, `IC-09`).
    #[must_use]
    pub const fn admits_capability_choice(
        self,
        capability_choice: AlgebraicCapabilityChoice,
    ) -> bool {
        match self {
            Self::Evm => true,
            Self::ChainPq => capability_choice.uses_lattice_algebra(),
        }
    }
}

impl TryFrom<&str> for SuiteChainFormsIdentifier {
    type Error = CompatibilitySuiteError;
    fn try_from(value: &str) -> SuiteChainFormsIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SuiteChainFormsIdentifier {
    type Error = CompatibilitySuiteError;
    fn try_from(value: u8) -> SuiteChainFormsIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SuiteHashToScalarIdentifier {
    /// Complete ordered array of all closed [`SuiteHashToScalarIdentifier`] variants.
    pub const ALL: [Self; 1] = [Self::Keccak256];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Keccak256 => "keccak256",
        }
    }

    pub fn try_from_name(name: &str) -> SuiteHashToScalarIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CompatibilitySuiteDomain::HashToScalar,
            name,
        )
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Keccak256 => 1,
        }
    }

    pub fn try_from_wire_code(wire_code: u8) -> SuiteHashToScalarIdentifierAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            CompatibilitySuiteDomain::HashToScalar,
            wire_code,
        )
    }
}

impl TryFrom<&str> for SuiteHashToScalarIdentifier {
    type Error = CompatibilitySuiteError;
    fn try_from(value: &str) -> SuiteHashToScalarIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SuiteHashToScalarIdentifier {
    type Error = CompatibilitySuiteError;
    fn try_from(value: u8) -> SuiteHashToScalarIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl SuiteTargetGroupEncodingIdentifier {
    /// Complete ordered array of both closed [`SuiteTargetGroupEncodingIdentifier`] variants.
    pub const ALL: [Self; 2] = [Self::Bls12_381CfrgEip2537Fp12Be, Self::Bn254Eip197Fp12Be];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bls12_381CfrgEip2537Fp12Be => "bls12_381_cfrg_eip2537_fp12_be",
            Self::Bn254Eip197Fp12Be => "bn254_eip197_fp12_be",
        }
    }

    pub fn try_from_name(name: &str) -> SuiteTargetGroupEncodingIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CompatibilitySuiteDomain::TargetGroupEncoding,
            name,
        )
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Bls12_381CfrgEip2537Fp12Be => 1,
            Self::Bn254Eip197Fp12Be => 2,
        }
    }

    pub fn try_from_wire_code(wire_code: u8) -> SuiteTargetGroupEncodingIdentifierAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            CompatibilitySuiteDomain::TargetGroupEncoding,
            wire_code,
        )
    }

    /// Projects the pairing curve [`AlgebraicCapabilityChoice`] (`Bls12_381` vs `Bn254`).
    #[must_use]
    pub const fn capability_choice(self) -> AlgebraicCapabilityChoice {
        match self {
            Self::Bls12_381CfrgEip2537Fp12Be => AlgebraicCapabilityChoice::Bls12_381,
            Self::Bn254Eip197Fp12Be => AlgebraicCapabilityChoice::Bn254,
        }
    }

    /// Returns the canonical `Fp12` target-group element byte width (`576` on `BLS12-381`, `384` on `BN254`).
    #[must_use]
    pub const fn encoded_element_bytes(self) -> usize {
        match self {
            Self::Bls12_381CfrgEip2537Fp12Be => BLS12_381_FP12_TARGET_GROUP_BYTES,
            Self::Bn254Eip197Fp12Be => BN254_FP12_TARGET_GROUP_BYTES,
        }
    }
}

impl TryFrom<&str> for SuiteTargetGroupEncodingIdentifier {
    type Error = CompatibilitySuiteError;
    fn try_from(value: &str) -> SuiteTargetGroupEncodingIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for SuiteTargetGroupEncodingIdentifier {
    type Error = CompatibilitySuiteError;
    fn try_from(value: u8) -> SuiteTargetGroupEncodingIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl DeploymentAuthorityPosture {
    /// Complete ordered array of both closed [`DeploymentAuthorityPosture`] variants.
    pub const ALL: [Self; 2] = [Self::FirstFinderEscrow, Self::ExplicitPublisher];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FirstFinderEscrow => "first_finder_escrow",
            Self::ExplicitPublisher => "explicit_publisher",
        }
    }

    pub fn try_from_name(name: &str) -> DeploymentAuthorityPostureAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CompatibilitySuiteDomain::AuthorityPosture,
            name,
        )
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::FirstFinderEscrow => 1,
            Self::ExplicitPublisher => 2,
        }
    }

    pub fn try_from_wire_code(wire_code: u8) -> DeploymentAuthorityPostureAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            CompatibilitySuiteDomain::AuthorityPosture,
            wire_code,
        )
    }
}

impl TryFrom<&str> for DeploymentAuthorityPosture {
    type Error = CompatibilitySuiteError;
    fn try_from(value: &str) -> DeploymentAuthorityPostureAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DeploymentAuthorityPosture {
    type Error = CompatibilitySuiteError;
    fn try_from(value: u8) -> DeploymentAuthorityPostureAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl UpstreamAttestationPresence {
    /// Complete ordered array of both closed [`UpstreamAttestationPresence`] variants.
    pub const ALL: [Self; 2] = [Self::RecordedAbsence, Self::SignedSourceStatement];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RecordedAbsence => "recorded_absence",
            Self::SignedSourceStatement => "signed_source_statement",
        }
    }

    pub fn try_from_name(name: &str) -> UpstreamAttestationPresenceAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CompatibilitySuiteDomain::UpstreamAttestationPresence,
            name,
        )
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RecordedAbsence => 1,
            Self::SignedSourceStatement => 2,
        }
    }

    pub fn try_from_wire_code(wire_code: u8) -> UpstreamAttestationPresenceAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            CompatibilitySuiteDomain::UpstreamAttestationPresence,
            wire_code,
        )
    }
}

impl TryFrom<&str> for UpstreamAttestationPresence {
    type Error = CompatibilitySuiteError;
    fn try_from(value: &str) -> UpstreamAttestationPresenceAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for UpstreamAttestationPresence {
    type Error = CompatibilitySuiteError;
    fn try_from(value: u8) -> UpstreamAttestationPresenceAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl AdvisoryBacklinkPresence {
    /// Complete ordered array of both closed [`AdvisoryBacklinkPresence`] variants.
    pub const ALL: [Self; 2] = [Self::Unanchored, Self::Anchored];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unanchored => "unanchored",
            Self::Anchored => "anchored",
        }
    }

    pub fn try_from_name(name: &str) -> AdvisoryBacklinkPresenceAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            CompatibilitySuiteDomain::AdvisoryBacklinkPresence,
            name,
        )
    }

    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Unanchored => 1,
            Self::Anchored => 2,
        }
    }

    pub fn try_from_wire_code(wire_code: u8) -> AdvisoryBacklinkPresenceAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            CompatibilitySuiteDomain::AdvisoryBacklinkPresence,
            wire_code,
        )
    }
}

impl TryFrom<&str> for AdvisoryBacklinkPresence {
    type Error = CompatibilitySuiteError;
    fn try_from(value: &str) -> AdvisoryBacklinkPresenceAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for AdvisoryBacklinkPresence {
    type Error = CompatibilitySuiteError;
    fn try_from(value: u8) -> AdvisoryBacklinkPresenceAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
