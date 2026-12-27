//! Closed-set identifier tables for [`super::BasePairingPrecompileKind`] and [`super::BaseAbiProductErrorKind`].

use pairing_capability::pairing_trait::{
    BLS12_381_G1_EVM_BYTES, BLS12_381_G2_EVM_BYTES, BN254_G1_EVM_BYTES,
};
use protocol_products::deployment_identity::EVM_PRINCIPAL_ID_BYTES;

use super::identifiers::{admit_by_name, admit_by_wire_code, low_byte_precompile_address};
use super::interface::{
    BaseAbiBindingError, BaseAbiDomain, BaseAbiProductErrorKind,
    BaseAbiProductErrorKindAdmissionReturn, BasePairingPrecompileKind,
    BasePairingPrecompileKindAdmissionReturn, EVM_PAIRING_CHECK_OUTPUT_BYTES,
    RIP7212_P256_OUTPUT_BYTES, RIP7212_P256_PRECOMPILE_ADDRESS,
};

impl BasePairingPrecompileKind {
    /// Complete ordered slice of all nine closed [`BasePairingPrecompileKind`] variants.
    pub const ALL: [Self; 9] = [
        Self::Eip2537Bls12G1Add,
        Self::Eip2537Bls12G1Msm,
        Self::Eip2537Bls12G2Add,
        Self::Eip2537Bls12G2Msm,
        Self::Eip2537Bls12PairingCheck,
        Self::Eip196Bn254G1Add,
        Self::Eip196Bn254G1Mul,
        Self::Eip197Bn254PairingCheck,
        Self::Rip7212P256Verify,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Eip2537Bls12G1Add => "eip2537_bls12_g1_add",
            Self::Eip2537Bls12G1Msm => "eip2537_bls12_g1_msm",
            Self::Eip2537Bls12G2Add => "eip2537_bls12_g2_add",
            Self::Eip2537Bls12G2Msm => "eip2537_bls12_g2_msm",
            Self::Eip2537Bls12PairingCheck => "eip2537_bls12_pairing_check",
            Self::Eip196Bn254G1Add => "eip196_bn254_g1_add",
            Self::Eip196Bn254G1Mul => "eip196_bn254_g1_mul",
            Self::Eip197Bn254PairingCheck => "eip197_bn254_pairing_check",
            Self::Rip7212P256Verify => "rip7212_p256_verify",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=9_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Eip2537Bls12G1Add => 1,
            Self::Eip2537Bls12G1Msm => 2,
            Self::Eip2537Bls12G2Add => 3,
            Self::Eip2537Bls12G2Msm => 4,
            Self::Eip2537Bls12PairingCheck => 5,
            Self::Eip196Bn254G1Add => 6,
            Self::Eip196Bn254G1Mul => 7,
            Self::Eip197Bn254PairingCheck => 8,
            Self::Rip7212P256Verify => 9,
        }
    }

    /// Canonical `20`-byte EVM precompile address (`EIP-2537`, `EIP-196`/`197`, `RIP-7212`).
    #[must_use]
    pub const fn precompile_address(self) -> [u8; EVM_PRINCIPAL_ID_BYTES] {
        match self {
            Self::Eip2537Bls12G1Add => low_byte_precompile_address(0x0B),
            Self::Eip2537Bls12G1Msm => low_byte_precompile_address(0x0C),
            Self::Eip2537Bls12G2Add => low_byte_precompile_address(0x0D),
            Self::Eip2537Bls12G2Msm => low_byte_precompile_address(0x0E),
            Self::Eip2537Bls12PairingCheck => low_byte_precompile_address(0x0F),
            Self::Eip196Bn254G1Add => low_byte_precompile_address(0x06),
            Self::Eip196Bn254G1Mul => low_byte_precompile_address(0x07),
            Self::Eip197Bn254PairingCheck => low_byte_precompile_address(0x08),
            Self::Rip7212P256Verify => RIP7212_P256_PRECOMPILE_ADDRESS,
        }
    }

    /// Expected canonical return byte width for this precompile.
    #[must_use]
    pub const fn expected_output_bytes(self) -> usize {
        match self {
            Self::Eip2537Bls12G1Add | Self::Eip2537Bls12G1Msm => BLS12_381_G1_EVM_BYTES,
            Self::Eip2537Bls12G2Add | Self::Eip2537Bls12G2Msm => BLS12_381_G2_EVM_BYTES,
            Self::Eip196Bn254G1Add | Self::Eip196Bn254G1Mul => BN254_G1_EVM_BYTES,
            Self::Eip2537Bls12PairingCheck | Self::Eip197Bn254PairingCheck => {
                EVM_PAIRING_CHECK_OUTPUT_BYTES
            }
            Self::Rip7212P256Verify => RIP7212_P256_OUTPUT_BYTES,
        }
    }

    /// Admits boundary text into its owning [`BasePairingPrecompileKind`] variant.
    pub fn try_from_name(name: &str) -> BasePairingPrecompileKindAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, BaseAbiDomain::Precompile, name)
    }

    /// Admits a boundary `u8` wire code into its owning [`BasePairingPrecompileKind`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> BasePairingPrecompileKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            BaseAbiDomain::Precompile,
            wire_code,
        )
    }
}

impl TryFrom<&str> for BasePairingPrecompileKind {
    type Error = BaseAbiBindingError;

    fn try_from(value: &str) -> BasePairingPrecompileKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BasePairingPrecompileKind {
    type Error = BaseAbiBindingError;

    fn try_from(value: u8) -> BasePairingPrecompileKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl BaseAbiProductErrorKind {
    /// Complete ordered slice of all ten closed [`BaseAbiProductErrorKind`] variants.
    pub const ALL: [Self; 10] = [
        Self::DeploymentIdentity,
        Self::PieceGeometry,
        Self::MerkleCommitment,
        Self::KeyCommitment,
        Self::SwarmLocators,
        Self::CredentialForms,
        Self::EnvelopeForms,
        Self::DeliveryStatements,
        Self::IntentAndVoucher,
        Self::CompatibilitySuite,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeploymentIdentity => "deployment_identity",
            Self::PieceGeometry => "piece_geometry",
            Self::MerkleCommitment => "merkle_commitment",
            Self::KeyCommitment => "key_commitment",
            Self::SwarmLocators => "swarm_locators",
            Self::CredentialForms => "credential_forms",
            Self::EnvelopeForms => "envelope_forms",
            Self::DeliveryStatements => "delivery_statements",
            Self::IntentAndVoucher => "intent_and_voucher",
            Self::CompatibilitySuite => "compatibility_suite",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=10_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DeploymentIdentity => 1,
            Self::PieceGeometry => 2,
            Self::MerkleCommitment => 3,
            Self::KeyCommitment => 4,
            Self::SwarmLocators => 5,
            Self::CredentialForms => 6,
            Self::EnvelopeForms => 7,
            Self::DeliveryStatements => 8,
            Self::IntentAndVoucher => 9,
            Self::CompatibilitySuite => 10,
        }
    }

    /// Admits boundary text into its owning [`BaseAbiProductErrorKind`] variant.
    pub fn try_from_name(name: &str) -> BaseAbiProductErrorKindAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, BaseAbiDomain::ProductError, name)
    }

    /// Admits a boundary `u8` wire code into its owning [`BaseAbiProductErrorKind`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> BaseAbiProductErrorKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            BaseAbiDomain::ProductError,
            wire_code,
        )
    }
}

impl TryFrom<&str> for BaseAbiProductErrorKind {
    type Error = BaseAbiBindingError;

    fn try_from(value: &str) -> BaseAbiProductErrorKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for BaseAbiProductErrorKind {
    type Error = BaseAbiBindingError;

    fn try_from(value: u8) -> BaseAbiProductErrorKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
