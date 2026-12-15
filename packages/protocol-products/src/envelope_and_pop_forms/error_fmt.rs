//! Secret-free `std::fmt::Debug`, `std::fmt::Display`, and `std::error::Error` implementations across `EnvelopeSecretKeyProduct`, `WrapCoinsProduct`, `WrapCoinsCommitError`, and `EnvelopeFormsError`.

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface_envelope_and_error::{WrapCoinsCommitError, WrapCoinsProduct};
use super::interface_error::EnvelopeFormsError;
use super::interface_keys_and_pop::EnvelopeSecretKeyProduct;

impl Debug for EnvelopeSecretKeyProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvelopeSecretKeyProduct")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}

impl Display for EnvelopeSecretKeyProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "EnvelopeSecretKeyProduct({})",
            self.form_descriptor.name()
        )
    }
}

impl Debug for WrapCoinsProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WrapCoinsProduct")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}

impl Display for WrapCoinsProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "WrapCoinsProduct({})", self.form_descriptor.name())
    }
}

impl Debug for WrapCoinsCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WrapCoinsCommitError")
            .field("reason", &self.reason)
            .field("unconsumed", self.unconsumed.as_ref())
            .finish()
    }
}

impl Display for WrapCoinsCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "wrap-coins commit refused for {}: {}",
            self.unconsumed.form_descriptor().name(),
            self.reason
        )
    }
}

impl Error for WrapCoinsCommitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

impl Display for EnvelopeFormsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CanonicalCodec(err) => write!(f, "canonical codec refusal: {err}"),
            Self::SecretWrapper(err) => write!(f, "secret wrapper refusal: {err}"),
            Self::SingleUseWrapper(err) => write!(f, "single-use wrapper refusal: {err}"),
            Self::DeploymentIdentity(err) => write!(f, "deployment identity refusal: {err}"),
            Self::KeyCommitment(err) => write!(f, "key commitment refusal: {err}"),
            Self::CredentialForms(err) => write!(f, "credential forms refusal: {err}"),
            Self::EmptyProductEncoding => {
                write!(f, "empty envelope-forms product encoding refused")
            }
            Self::UnsupportedEncodingVersion { wire_code } => write!(
                f,
                "unsupported envelope-forms encoding version wire code {wire_code}"
            ),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling ({} bytes)",
                domain.name(),
                unrecognized_name.len()
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unrecognized {} wire code {wire_code}", domain.name())
            }
            Self::DigestContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "digest context length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::DigestTranscriptLengthOverflow {
                context_bytes,
                encoding_bytes,
            } => write!(
                f,
                "digest transcript sizing overflowed (context {context_bytes}B, encoding {encoding_bytes}B)"
            ),
            Self::EnvelopePublicKeyFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "envelope public-key form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::EnvelopeSecretKeyFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "envelope secret-key form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::PopStatementFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "PoP statement form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::EnvelopeProductFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "envelope product form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::WrapCoinsFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "wrap-coins form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::EnvelopeAlgebraMismatch {
                expected_algebra,
                actual_algebra,
            } => write!(
                f,
                "wire header envelope algebra mismatch (expected {}, actual {})",
                expected_algebra.name(),
                actual_algebra.name()
            ),
            Self::CredentialFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "credential form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::IncompatibleCredentialFormForAlgebra {
                envelope_algebra,
                credential_form,
            } => write!(
                f,
                "incompatible credential form {} for envelope algebra {}",
                credential_form.name(),
                envelope_algebra.name()
            ),
            Self::NonInitialPqAnchorForm { actual_form } => write!(
                f,
                "Q17g pairwise form requires initial ML-DSA-87 PQ anchor, got {}",
                actual_form.name()
            ),
            Self::InvalidPrincipalByteWidth {
                form_descriptor,
                actual_bytes,
            } => write!(
                f,
                "principal slice byte length {actual_bytes} invalid for {}",
                form_descriptor.name()
            ),
            Self::SelfPairingDeviceCommitmentRefused => {
                write!(
                    f,
                    "Q17g pairwise sync envelope refused identical root and reader PQ commitments"
                )
            }
            Self::ZeroPublicKeyComponent => {
                write!(f, "all-zero envelope public-key component refused")
            }
            Self::NonCanonicalEip2537CoordinatePadding => {
                write!(
                    f,
                    "non-zero leading byte in top 16 bytes of 64-byte EIP-2537 coordinate word"
                )
            }
            Self::InvalidFips203EncapsulationKeyLength {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "invalid FIPS 203 ML-KEM-1024 ek byte length (expected {expected_bytes}, actual {actual_bytes})"
            ),
            Self::NonCanonicalFips203EncapsulationKeyCoefficient {
                coefficient_index,
                coefficient_value,
            } => write!(
                f,
                "non-canonical FIPS 203 ek coefficient {coefficient_value} >= 3329 at index {coefficient_index}"
            ),
            Self::InvalidP384UncompressedPublicKey { actual_bytes } => write!(
                f,
                "invalid 97-byte SEC1 uncompressed P-384 public key ({actual_bytes} bytes)"
            ),
            Self::ZeroPopStatementComponent => {
                write!(
                    f,
                    "all-zero proof-of-possession statement component refused"
                )
            }
            Self::InvalidPairwisePopMlDsa87SignatureLength {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "invalid pairwise device-binding ML-DSA-87 signature length (expected {expected_bytes}, actual {actual_bytes})"
            ),
            Self::ZeroEnvelopeComponent => {
                write!(
                    f,
                    "all-zero envelope ciphertext or digest component refused"
                )
            }
            Self::EnvelopeSecretKeyMaterialMismatch {
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "envelope secret-key material kind mismatch (expected {}, actual {})",
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::EnvelopeSecretKeyByteLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "envelope secret-key byte length {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::ZeroEnvelopeSecretKeyComponent => {
                write!(f, "all-zero envelope secret-key component refused")
            }
            Self::DuplicateElGamalSecretScalars => {
                write!(f, "duplicate ElGamal G1/G2 secret scalars refused")
            }
            Self::WrapCoinsMaterialMismatch {
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "wrap-coins material kind mismatch (expected {}, actual {})",
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::WrapCoinsByteLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "wrap-coins byte length {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::ZeroWrapCoinsComponent => {
                write!(
                    f,
                    "all-zero wrap-coins digest or randomness component refused"
                )
            }
            Self::DuplicateElGamalWrapCoins => {
                write!(f, "duplicate ElGamal G1/G2 wrap coins refused")
            }
        }
    }
}

impl Error for EnvelopeFormsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CanonicalCodec(err) => Some(err),
            Self::SecretWrapper(err) => Some(err),
            Self::SingleUseWrapper(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::KeyCommitment(err) => Some(err),
            Self::CredentialForms(err) => Some(err),
            Self::EmptyProductEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. }
            | Self::EnvelopePublicKeyFormMismatch { .. }
            | Self::EnvelopeSecretKeyFormMismatch { .. }
            | Self::PopStatementFormMismatch { .. }
            | Self::EnvelopeProductFormMismatch { .. }
            | Self::WrapCoinsFormMismatch { .. }
            | Self::EnvelopeAlgebraMismatch { .. }
            | Self::CredentialFormMismatch { .. }
            | Self::IncompatibleCredentialFormForAlgebra { .. }
            | Self::NonInitialPqAnchorForm { .. }
            | Self::InvalidPrincipalByteWidth { .. }
            | Self::SelfPairingDeviceCommitmentRefused
            | Self::ZeroPublicKeyComponent
            | Self::NonCanonicalEip2537CoordinatePadding
            | Self::InvalidFips203EncapsulationKeyLength { .. }
            | Self::NonCanonicalFips203EncapsulationKeyCoefficient { .. }
            | Self::InvalidP384UncompressedPublicKey { .. }
            | Self::ZeroPopStatementComponent
            | Self::InvalidPairwisePopMlDsa87SignatureLength { .. }
            | Self::ZeroEnvelopeComponent
            | Self::EnvelopeSecretKeyMaterialMismatch { .. }
            | Self::EnvelopeSecretKeyByteLengthOutOfBounds { .. }
            | Self::ZeroEnvelopeSecretKeyComponent
            | Self::DuplicateElGamalSecretScalars
            | Self::WrapCoinsMaterialMismatch { .. }
            | Self::WrapCoinsByteLengthOutOfBounds { .. }
            | Self::ZeroWrapCoinsComponent
            | Self::DuplicateElGamalWrapCoins => None,
        }
    }
}
