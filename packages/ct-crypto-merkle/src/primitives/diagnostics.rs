//! Secret-free `Debug`, `Display`, and `std::error::Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter, Result as FmtResult};

use super::interface::{CryptoPrimitivesError, DeriveKeyCommitmentPayload};
use super::interface_ops::{
    ConstantTimeComparePayload, Cshake256DigestOpPayload, Cshake256Payload, Cshake256Xof,
    Cshake256XofOpPayload, DeriveKeyCommitmentOpPayload, EvaluateCryptoPrimitivePayload,
    EvaluateCryptoPrimitiveSuccessReturn, Kmac256DualPrfKeyPayload, Kmac256DualPrfOpPayload,
    Kmac256KeyPayload, Kmac256KeySource, Kmac256Payload, Kmac256SingleKeyPayload, Kmac256State,
    Sha512DigestPayload, Sha512State, Shake256DigestPayload, Shake256Xof, Shake256XofPayload,
    SpongeChunkPayload, VerifyKeyCommitmentOpPayload,
};

impl Debug for DeriveKeyCommitmentPayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("DeriveKeyCommitmentPayload")
            .field("public_key_byte_length", &self.public_key_bytes.len())
            .finish()
    }
}

impl Debug for Sha512DigestPayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("Sha512DigestPayload")
            .field("input_byte_length", &self.input_bytes.len())
            .finish()
    }
}

impl Debug for Shake256DigestPayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("Shake256DigestPayload")
            .field("input_byte_length", &self.input_bytes.len())
            .finish()
    }
}

impl Debug for Cshake256Payload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("Cshake256Payload")
            .field("input_byte_length", &self.input_bytes.len())
            .finish()
    }
}

impl Debug for SpongeChunkPayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("SpongeChunkPayload")
            .field("chunk_byte_length", &self.chunk_bytes.len())
            .finish()
    }
}

impl Debug for Kmac256KeySource<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::WrappedSecret(secret) => f.debug_tuple("WrappedSecret").field(secret).finish(),
            Self::RawKeySlice(slice) => f
                .debug_struct("RawKeySlice")
                .field("key_byte_length", &slice.len())
                .finish(),
        }
    }
}

impl Debug for Kmac256KeyPayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("Kmac256KeyPayload")
            .field("key", &self.key)
            .finish()
    }
}

impl Debug for Kmac256DualPrfKeyPayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("Kmac256DualPrfKeyPayload")
            .field("primary_key", &self.primary_key)
            .field("secondary_key", &self.secondary_key)
            .finish()
    }
}

impl Debug for Kmac256Payload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("Kmac256Payload")
            .field("key", &self.key)
            .field("input_byte_length", &self.input_bytes.len())
            .finish()
    }
}

impl Debug for Sha512State {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("Sha512State")
            .field("absorbed_bytes", &self.absorbed_bytes)
            .finish()
    }
}

impl Debug for Shake256Xof {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("Shake256Xof")
            .field("absorbed_bytes", &self.absorbed_bytes)
            .finish()
    }
}

impl Debug for Cshake256Xof {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("Cshake256Xof")
            .field("absorbed_bytes", &self.absorbed_bytes)
            .finish()
    }
}

impl Debug for Kmac256State {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("Kmac256State")
            .field("absorbed_bytes", &self.absorbed_bytes)
            .finish()
    }
}

impl Debug for Shake256XofPayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("Shake256XofPayload")
            .field("input_byte_length", &self.input_bytes.len())
            .field("output_target", &self.output_target)
            .finish()
    }
}

impl Debug for Cshake256DigestOpPayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("Cshake256DigestOpPayload")
            .field(
                "function_name_bytes",
                &self.domain_params.function_name.len(),
            )
            .field(
                "customization_bytes",
                &self.domain_params.customization.len(),
            )
            .field("input_byte_length", &self.input_bytes.len())
            .finish()
    }
}

impl Debug for Cshake256XofOpPayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("Cshake256XofOpPayload")
            .field(
                "function_name_bytes",
                &self.domain_params.function_name.len(),
            )
            .field(
                "customization_bytes",
                &self.domain_params.customization.len(),
            )
            .field("input_byte_length", &self.input_bytes.len())
            .field("output_target", &self.output_target)
            .finish()
    }
}

impl Debug for Kmac256SingleKeyPayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("Kmac256SingleKeyPayload")
            .field("key", &self.key)
            .field("input_byte_length", &self.input_bytes.len())
            .field("output_target", &self.output_target)
            .finish()
    }
}

impl Debug for Kmac256DualPrfOpPayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("Kmac256DualPrfOpPayload")
            .field("keys", &self.keys)
            .field("input_byte_length", &self.input_bytes.len())
            .field("output_target", &self.output_target)
            .finish()
    }
}

impl Debug for DeriveKeyCommitmentOpPayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("DeriveKeyCommitmentOpPayload")
            .field("scheme_id", &self.scheme_id)
            .field("public_key_byte_length", &self.public_key_bytes.len())
            .finish()
    }
}

impl Debug for VerifyKeyCommitmentOpPayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("VerifyKeyCommitmentOpPayload")
            .field("expected_commitment", &self.expected_commitment)
            .field("public_key_byte_length", &self.public_key_bytes.len())
            .finish()
    }
}

impl Debug for ConstantTimeComparePayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.debug_struct("ConstantTimeComparePayload")
            .field("left_byte_length", &self.left_bytes.len())
            .field("right_byte_length", &self.right_bytes.len())
            .finish()
    }
}

impl Debug for EvaluateCryptoPrimitivePayload<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::Sha512(p) => f.debug_tuple("Sha512").field(p).finish(),
            Self::Shake256Digest(p) => f.debug_tuple("Shake256Digest").field(p).finish(),
            Self::Shake256Stream(p) => f.debug_tuple("Shake256Stream").field(p).finish(),
            Self::Cshake256Digest(p) => f.debug_tuple("Cshake256Digest").field(p).finish(),
            Self::Cshake256Stream(p) => f.debug_tuple("Cshake256Stream").field(p).finish(),
            Self::Kmac256SingleKey(p) => f.debug_tuple("Kmac256SingleKey").field(p).finish(),
            Self::Kmac256DualPrf(p) => f.debug_tuple("Kmac256DualPrf").field(p).finish(),
            Self::DeriveCommitment(p) => f.debug_tuple("DeriveCommitment").field(p).finish(),
            Self::VerifyCommitment(p) => f.debug_tuple("VerifyCommitment").field(p).finish(),
            Self::CompareConstantTime(p) => f.debug_tuple("CompareConstantTime").field(p).finish(),
        }
    }
}

impl Debug for EvaluateCryptoPrimitiveSuccessReturn {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::Digested64(d) => f.debug_tuple("Digested64").field(d).finish(),
            Self::ExpandedStream(bytes) => f
                .debug_struct("ExpandedStream")
                .field("output_byte_length", &bytes.len())
                .finish(),
            Self::WrappedSecretOutput(secret) => {
                f.debug_tuple("WrappedSecretOutput").field(secret).finish()
            }
            Self::DerivedCommitment(c) => f.debug_tuple("DerivedCommitment").field(c).finish(),
            Self::VerifiedCommitment => f.write_str("VerifiedCommitment"),
            Self::ComparedConstantTime(verdict) => f
                .debug_tuple("ComparedConstantTime")
                .field(verdict)
                .finish(),
        }
    }
}

impl Display for CryptoPrimitivesError {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::SecretWrapper(inner) => write!(f, "secret wrapper output refusal: {inner}"),
            Self::EmptyCshakeDomainSeparation => write!(
                f,
                "cSHAKE256 requires a non-empty function_name or customization domain tag"
            ),
            Self::CshakeFunctionNameTooLong {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "cSHAKE256 function_name byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::CustomizationTooLong {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "sponge customization byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::EmptyKmacCustomization => {
                write!(
                    f,
                    "domain-separated KMAC256 customization tag must not be empty"
                )
            }
            Self::KmacKeyLengthOutOfRange {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "KMAC256 key byte length {actual_bytes} lies outside [{min_bytes}, {max_bytes}]"
            ),
            Self::XofOutputLengthOutOfRange {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "XOF output byte length {actual_bytes} lies outside [{min_bytes}, {max_bytes}]"
            ),
            Self::KmacOutputLengthOutOfRange {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "KMAC256 output byte length {actual_bytes} lies outside [{min_bytes}, {max_bytes}]"
            ),
            Self::UnknownKeyCommitmentSchemeName { unrecognized_name } => write!(
                f,
                "unrecognized key-commitment signature scheme name '{unrecognized_name}'"
            ),
            Self::UnknownKeyCommitmentSchemeWireCode { wire_code } => write!(
                f,
                "unrecognized key-commitment signature scheme u16 wire code 0x{wire_code:04x}"
            ),
            Self::PublicKeyLengthOutOfBounds {
                scheme_id,
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "public key byte length {actual_bytes} for scheme {} lies outside [{min_bytes}, {max_bytes}]",
                scheme_id.name()
            ),
            Self::InvalidEllipticCurvePublicKeyWidth {
                scheme_id,
                actual_bytes,
            } => write!(
                f,
                "invalid interior elliptic-curve public key byte width {actual_bytes} for scheme {}",
                scheme_id.name()
            ),
            Self::PreimageLengthOverflow { public_key_bytes } => write!(
                f,
                "CT-KEY-COMMIT-V1 preimage framing overflowed for public key length {public_key_bytes}"
            ),
            Self::AllZeroKeyCommitment => {
                write!(
                    f,
                    "all-zero 64-byte CT-KEY-COMMIT-V1 commitment is forbidden"
                )
            }
            Self::KeyCommitmentMismatch { scheme_id } => write!(
                f,
                "CT-KEY-COMMIT-V1 commitment verification failed for scheme {}",
                scheme_id.name()
            ),
        }
    }
}

impl Error for CryptoPrimitivesError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(inner) => Some(inner),
            Self::EmptyCshakeDomainSeparation
            | Self::CshakeFunctionNameTooLong { .. }
            | Self::CustomizationTooLong { .. }
            | Self::EmptyKmacCustomization
            | Self::KmacKeyLengthOutOfRange { .. }
            | Self::XofOutputLengthOutOfRange { .. }
            | Self::KmacOutputLengthOutOfRange { .. }
            | Self::UnknownKeyCommitmentSchemeName { .. }
            | Self::UnknownKeyCommitmentSchemeWireCode { .. }
            | Self::PublicKeyLengthOutOfBounds { .. }
            | Self::InvalidEllipticCurvePublicKeyWidth { .. }
            | Self::PreimageLengthOverflow { .. }
            | Self::AllZeroKeyCommitment
            | Self::KeyCommitmentMismatch { .. } => None,
        }
    }
}
