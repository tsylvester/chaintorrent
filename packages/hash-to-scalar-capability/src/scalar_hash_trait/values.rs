//! Implementations for `ScalarFieldModulusId`, `HashToScalarAlgorithmId`, `ScalarHashDomainTag`,
//! `ScalarFieldElement`, and `ScalarHashError`.

use std::error::Error;
use std::fmt::{Display, Formatter};

use canonical_codec::field_frame::CanonicalCodecError;

use super::interface::{
    BLS12_381_SCALAR_MODULUS_BE, BN254_SCALAR_MODULUS_BE, HashToScalarAlgorithmId,
    HashToScalarAlgorithmIdTryFromNameReturn, HashToScalarAlgorithmIdTryFromWireCodeReturn,
    MAX_SCALAR_HASH_DOMAIN_TAG_BYTES, SCALAR_FIELD_BYTE_LENGTH, ScalarFieldElement,
    ScalarFieldElementConstructorParams, ScalarFieldElementTryNewReturn, ScalarFieldModulusId,
    ScalarFieldModulusIdTryFromNameReturn, ScalarHashDomainTag,
    ScalarHashDomainTagConstructorParams, ScalarHashDomainTagTryNewReturn, ScalarHashError,
};

impl ScalarFieldModulusId {
    /// Returns the total canonical lowercase ASCII spelling for this scalar-field modulus identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bn254 => "bn254_scalar_field",
            Self::Bls12381 => "bls12_381_scalar_field",
        }
    }

    /// Admits boundary text matching one of the closed spellings in `ScalarFieldModulusId::ALL`.
    pub fn try_from_name(name: &str) -> ScalarFieldModulusIdTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(ScalarHashError::UnknownModulusName {
            unrecognized_name: String::from(name),
        })
    }

    /// Projects the canonical `32`-byte big-endian prime group order for this scalar field.
    #[must_use]
    pub const fn modulus_be_bytes(self) -> [u8; SCALAR_FIELD_BYTE_LENGTH] {
        match self {
            Self::Bn254 => BN254_SCALAR_MODULUS_BE,
            Self::Bls12381 => BLS12_381_SCALAR_MODULUS_BE,
        }
    }

    /// Projects the exact prime-order bit length (`254` for `Bn254`, `255` for `Bls12381`).
    #[must_use]
    pub const fn modulus_bit_length(self) -> u16 {
        match self {
            Self::Bn254 => 254_u16,
            Self::Bls12381 => 255_u16,
        }
    }
}

impl TryFrom<&str> for ScalarFieldModulusId {
    type Error = ScalarHashError;

    fn try_from(value: &str) -> ScalarFieldModulusIdTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl HashToScalarAlgorithmId {
    /// Returns the total canonical lowercase ASCII spelling for this scalar-hash algorithm identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Keccak256 => "keccak256_mod_order",
            Self::CShake256Wide => "cshake256_wide_mod_order",
        }
    }

    /// Returns the non-zero `uint8` wire tag (`0x01` or `0x02`) for this scalar-hash algorithm identifier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Keccak256 => 0x01_u8,
            Self::CShake256Wide => 0x02_u8,
        }
    }

    /// Admits boundary text matching one of the closed spellings in `HashToScalarAlgorithmId::ALL`.
    pub fn try_from_name(name: &str) -> HashToScalarAlgorithmIdTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(ScalarHashError::UnknownAlgorithmName {
            unrecognized_name: String::from(name),
        })
    }

    /// Admits a boundary `uint8` wire tag matching one of `HashToScalarAlgorithmId::ALL`.
    pub fn try_from_wire_code(wire_code: u8) -> HashToScalarAlgorithmIdTryFromWireCodeReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(ScalarHashError::UnknownAlgorithmWireCode { wire_code })
    }
}

impl TryFrom<&str> for HashToScalarAlgorithmId {
    type Error = ScalarHashError;

    fn try_from(value: &str) -> HashToScalarAlgorithmIdTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for HashToScalarAlgorithmId {
    type Error = ScalarHashError;

    fn try_from(value: u8) -> HashToScalarAlgorithmIdTryFromWireCodeReturn {
        Self::try_from_wire_code(value)
    }
}

impl ScalarHashDomainTag {
    /// Validates `params.tag` length (`1..=MAX_SCALAR_HASH_DOMAIN_TAG_BYTES`) and visible printable ASCII bytes
    /// (`0x21..=0x7E`), halting at the lowest offending byte index.
    pub fn try_new(
        params: ScalarHashDomainTagConstructorParams,
    ) -> ScalarHashDomainTagTryNewReturn {
        let actual_bytes = params.tag.len();
        if params.tag.is_empty() || actual_bytes > MAX_SCALAR_HASH_DOMAIN_TAG_BYTES {
            return Err(ScalarHashError::DomainTagLengthOutOfBounds {
                min_bytes: 1,
                max_bytes: MAX_SCALAR_HASH_DOMAIN_TAG_BYTES,
                actual_bytes,
            });
        }
        for (index, &invalid_byte) in params.tag.as_bytes().iter().enumerate() {
            if !(0x21_u8..=0x7E_u8).contains(&invalid_byte) {
                return Err(ScalarHashError::DomainTagInvalidAsciiByte {
                    index,
                    invalid_byte,
                });
            }
        }
        Ok(Self { tag: params.tag })
    }

    /// Borrows the validated visible-ASCII domain-separation tag string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.tag
    }

    /// Borrows the validated visible-ASCII domain-separation tag bytes (`0x21..=0x7E`).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.tag.as_bytes()
    }

    /// Returns the validated byte length in `1..=MAX_SCALAR_HASH_DOMAIN_TAG_BYTES`.
    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.tag.len()
    }
}

impl ScalarFieldElement {
    /// Validates strict unsigned big-endian reduction `params.canonical_be_bytes < params.modulus_id.modulus_be_bytes()`.
    pub fn try_new(params: ScalarFieldElementConstructorParams) -> ScalarFieldElementTryNewReturn {
        if params.canonical_be_bytes >= params.modulus_id.modulus_be_bytes() {
            return Err(ScalarHashError::ScalarBytesNotReduced {
                modulus_id: params.modulus_id,
            });
        }
        Ok(Self {
            modulus_id: params.modulus_id,
            canonical_be_bytes: params.canonical_be_bytes,
        })
    }

    /// Returns the `ScalarFieldModulusId` under which this scalar element is reduced.
    #[must_use]
    pub const fn modulus_id(&self) -> ScalarFieldModulusId {
        self.modulus_id
    }

    /// Borrows the canonical `32`-byte big-endian representation in `[0, r)`.
    #[must_use]
    pub const fn as_be_bytes(&self) -> &[u8; SCALAR_FIELD_BYTE_LENGTH] {
        &self.canonical_be_bytes
    }

    /// Returns `true` iff this element is the additive identity (`[0_u8; SCALAR_FIELD_BYTE_LENGTH]`).
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.canonical_be_bytes == [0_u8; SCALAR_FIELD_BYTE_LENGTH]
    }
}

impl Display for ScalarHashError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownModulusName { unrecognized_name } => {
                write!(
                    f,
                    "unknown scalar-field modulus name: {unrecognized_name:?}"
                )
            }
            Self::UnknownAlgorithmName { unrecognized_name } => {
                write!(
                    f,
                    "unknown hash-to-scalar algorithm name: {unrecognized_name:?}"
                )
            }
            Self::UnknownAlgorithmWireCode { wire_code } => {
                write!(
                    f,
                    "unknown hash-to-scalar algorithm wire code: 0x{wire_code:02x}"
                )
            }
            Self::DomainTagLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "domain tag byte length {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::DomainTagInvalidAsciiByte {
                index,
                invalid_byte,
            } => write!(
                f,
                "domain tag byte at index {index} (0x{invalid_byte:02x}) outside visible printable ASCII 0x21..=0x7E"
            ),
            Self::ScalarBytesNotReduced { modulus_id } => write!(
                f,
                "scalar 32-byte big-endian value is not reduced below {}",
                modulus_id.name()
            ),
            Self::PayloadBytesExceedMax {
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "scalar-hash payload byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::CanonicalCodec(err) => write!(f, "canonical frame codec error: {err}"),
        }
    }
}

impl Error for ScalarHashError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CanonicalCodec(err) => Some(err),
            Self::UnknownModulusName { .. }
            | Self::UnknownAlgorithmName { .. }
            | Self::UnknownAlgorithmWireCode { .. }
            | Self::DomainTagLengthOutOfBounds { .. }
            | Self::DomainTagInvalidAsciiByte { .. }
            | Self::ScalarBytesNotReduced { .. }
            | Self::PayloadBytesExceedMax { .. } => None,
        }
    }
}

impl From<CanonicalCodecError> for ScalarHashError {
    fn from(err: CanonicalCodecError) -> Self {
        Self::CanonicalCodec(err)
    }
}
