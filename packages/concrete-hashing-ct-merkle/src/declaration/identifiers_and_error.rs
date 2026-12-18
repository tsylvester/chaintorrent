//! Closed declaration identifier projections, boundary spelling admissions, and secret-free `Display` /
//! `std::error::Error` implementations for [`super`].

use std::fmt;

use hashing_port::declaration::HashingCustomizationMode;

use super::interface::{
    CtMerkleDeclarationError, CtMerkleDeclarationIdentifierCategory, CtMerkleSpongeMode,
    CtMerkleSpongeModeAdmitReturn, CtMerkleTreeCompressionMode,
    CtMerkleTreeCompressionModeAdmitReturn,
};

impl CtMerkleDeclarationIdentifierCategory {
    /// Complete ordered list of all closed [`CtMerkleDeclarationIdentifierCategory`] variants in strictly ascending
    /// `Ord` order.
    pub const ALL: [Self; 2] = [Self::TreeCompressionMode, Self::SpongeMode];

    /// Returns the total canonical snake-case spelling for this declaration identifier category.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TreeCompressionMode => "tree_compression_mode",
            Self::SpongeMode => "sponge_mode",
        }
    }
}

impl CtMerkleTreeCompressionMode {
    /// Complete ordered list of all closed [`CtMerkleTreeCompressionMode`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::UnkeyedCshake256_512,
        Self::KeyedKmac256_512,
        Self::AbsentSentinel,
    ];

    /// Returns the total canonical snake-case spelling for this tree-compression mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnkeyedCshake256_512 => "unkeyed_cshake256_512",
            Self::KeyedKmac256_512 => "keyed_kmac256_512",
            Self::AbsentSentinel => "absent_sentinel",
        }
    }

    /// Returns `true` strictly when this tree-compression mode requires a `32`-byte Option H1 verification secret
    /// ([`Self::KeyedKmac256_512`]).
    #[must_use]
    pub const fn requires_verification_secret(self) -> bool {
        match self {
            Self::KeyedKmac256_512 => true,
            Self::UnkeyedCshake256_512 | Self::AbsentSentinel => false,
        }
    }

    /// Admits boundary text into [`CtMerkleTreeCompressionMode`] by comparing against [`Self::ALL`].
    pub fn try_from_name(name: &str) -> CtMerkleTreeCompressionModeAdmitReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(CtMerkleDeclarationError::UnrecognizedIdentifierName {
            category: CtMerkleDeclarationIdentifierCategory::TreeCompressionMode,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for CtMerkleTreeCompressionMode {
    type Error = CtMerkleDeclarationError;

    fn try_from(value: &str) -> CtMerkleTreeCompressionModeAdmitReturn {
        Self::try_from_name(value)
    }
}

impl CtMerkleSpongeMode {
    /// Complete ordered list of all closed [`CtMerkleSpongeMode`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::UncustomizedShake256, Self::DomainSeparatedCshake256];

    /// Returns the total canonical snake-case spelling for this sponge mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UncustomizedShake256 => "uncustomized_shake256",
            Self::DomainSeparatedCshake256 => "domain_separated_cshake256",
        }
    }

    /// Maps [`HashingCustomizationMode::Uncustomized`] onto `FIPS 202` `SHAKE256` and
    /// [`HashingCustomizationMode::DomainSeparated`] onto `NIST SP 800-185` `cSHAKE256`.
    #[must_use]
    pub const fn from_customization_mode(mode: HashingCustomizationMode) -> Self {
        match mode {
            HashingCustomizationMode::Uncustomized => Self::UncustomizedShake256,
            HashingCustomizationMode::DomainSeparated => Self::DomainSeparatedCshake256,
        }
    }

    /// Admits boundary text into [`CtMerkleSpongeMode`] by comparing against [`Self::ALL`].
    pub fn try_from_name(name: &str) -> CtMerkleSpongeModeAdmitReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(CtMerkleDeclarationError::UnrecognizedIdentifierName {
            category: CtMerkleDeclarationIdentifierCategory::SpongeMode,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for CtMerkleSpongeMode {
    type Error = CtMerkleDeclarationError;

    fn try_from(value: &str) -> CtMerkleSpongeModeAdmitReturn {
        Self::try_from_name(value)
    }
}

impl fmt::Display for CtMerkleDeclarationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HashingDeclaration(inner) => {
                write!(f, "CT-Merkle family declaration error: {inner}")
            }
            Self::UnrecognizedIdentifierName {
                category,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized CT-Merkle {} identifier spelling `{unrecognized_name}`",
                category.name()
            ),
            Self::MemberIdentifierMismatch { expected, actual } => write!(
                f,
                "CT-Merkle declaration member identifier mismatch: expected `{}`, got `{}`",
                expected.name(),
                actual.name()
            ),
            Self::CommitmentSchemeMismatch { expected, actual } => write!(
                f,
                "CT-Merkle declaration commitment scheme mismatch: expected `{}`, got `{}`",
                expected.name(),
                actual.name()
            ),
            Self::SecurityTierMismatch { expected, actual } => write!(
                f,
                "CT-Merkle declaration security tier mismatch: expected `{}`, got `{}`",
                expected.name(),
                actual.name()
            ),
            Self::IncompleteCapabilitySet {
                field,
                expected_count,
                actual_count,
            } => write!(
                f,
                "CT-Merkle declaration capability set `{}` is incomplete: expected {expected_count} variants, got {actual_count}",
                field.name()
            ),
            Self::CapacityCeilingMismatch {
                field,
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "CT-Merkle declaration capacity ceiling `{}` mismatch: expected {expected_bytes} bytes, got {actual_bytes} bytes",
                field.name()
            ),
            Self::PlaintextRoleMissingDisclosureMode => write!(
                f,
                "CT-Merkle `plaintext` object role requires an explicit Option C1 disclosure mode"
            ),
            Self::NonPlaintextRoleCarriesDisclosureMode {
                object_role,
                unexpected_disclosure_mode,
            } => write!(
                f,
                "CT-Merkle non-plaintext object role `{}` must not carry disclosure mode `{}`",
                object_role.name(),
                unexpected_disclosure_mode.name()
            ),
            Self::InvalidVerificationSecretForm { expected, actual } => write!(
                f,
                "CT-Merkle verification secret form mismatch: expected `{expected}`, got `{actual}`"
            ),
            Self::SecretInputBytesOutOfRange {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "CT-Merkle secret input declared byte length {actual_bytes} lies outside [{min_bytes}, {max_bytes}]"
            ),
            Self::SingleUseInputBytesOutOfRange {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "CT-Merkle single-use input declared byte length {actual_bytes} lies outside [{min_bytes}, {max_bytes}]"
            ),
            Self::UnsupportedSecretOutputOperation { operation_kind } => write!(
                f,
                "CT-Merkle operation `{}` does not emit a secret digest or XOF output product",
                operation_kind.name()
            ),
            Self::SecretOutputBytesOutOfRange {
                operation_kind,
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "CT-Merkle `{}` secret output declared byte length {actual_bytes} lies outside [{min_bytes}, {max_bytes}]",
                operation_kind.name()
            ),
        }
    }
}

impl std::error::Error for CtMerkleDeclarationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::HashingDeclaration(inner) => Some(inner),
            Self::UnrecognizedIdentifierName { .. }
            | Self::MemberIdentifierMismatch { .. }
            | Self::CommitmentSchemeMismatch { .. }
            | Self::SecurityTierMismatch { .. }
            | Self::IncompleteCapabilitySet { .. }
            | Self::CapacityCeilingMismatch { .. }
            | Self::PlaintextRoleMissingDisclosureMode
            | Self::NonPlaintextRoleCarriesDisclosureMode { .. }
            | Self::InvalidVerificationSecretForm { .. }
            | Self::SecretInputBytesOutOfRange { .. }
            | Self::SingleUseInputBytesOutOfRange { .. }
            | Self::UnsupportedSecretOutputOperation { .. }
            | Self::SecretOutputBytesOutOfRange { .. } => None,
        }
    }
}
