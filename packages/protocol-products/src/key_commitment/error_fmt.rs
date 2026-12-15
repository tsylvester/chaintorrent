//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::interface_error::KeyCommitmentError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface_error::KeyCommitmentError;

impl Display for KeyCommitmentError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CanonicalCodec(err) => write!(f, "canonical codec refusal: {err}"),
            Self::SecretWrapper(err) => write!(f, "secret wrapper refusal: {err}"),
            Self::EmptyProductEncoding => {
                write!(f, "empty key-commitment product encoding refused")
            }
            Self::UnsupportedEncodingVersion { wire_code } => write!(
                f,
                "unsupported key-commitment encoding version wire code {wire_code}"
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
            Self::UnknownU8WireCode { domain, wire_code } => {
                write!(f, "unrecognized {} u8 wire code {wire_code}", domain.name())
            }
            Self::UnknownU16WireCode { domain, wire_code } => write!(
                f,
                "unrecognized {} u16 wire code 0x{wire_code:04X}",
                domain.name()
            ),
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
                "digest transcript length overflow (context {context_bytes} bytes, encoding {encoding_bytes} bytes)"
            ),
            Self::PreimageFrameLengthOverflow { public_key_bytes } => write!(
                f,
                "commitment preimage frame length overflow ({public_key_bytes} public-key bytes)"
            ),
            Self::PublicKeyLengthOutOfBounds {
                scheme_id,
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "public key length {actual_bytes} out of bounds {min_bytes}..={max_bytes} for {}",
                scheme_id.name()
            ),
            Self::InvalidEllipticCurvePublicKeyWidth {
                scheme_id,
                actual_bytes,
            } => write!(
                f,
                "invalid elliptic-curve public key width {actual_bytes} for {}",
                scheme_id.name()
            ),
            Self::HandshakeKeyCommitmentFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "handshake key commitment form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::SignatureSchemeDisallowedForHandshakeForm {
                form_descriptor,
                scheme_id,
            } => write!(
                f,
                "signature scheme {} disallowed under {}",
                scheme_id.name(),
                form_descriptor.name()
            ),
            Self::ZeroHandshakeKeyCommitment => {
                write!(f, "all-zero bytes64 handshake key commitment refused")
            }
            Self::PqKeyCommitmentFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "post-quantum key commitment form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::NonMlDsa87PqAnchorScheme { actual_scheme } => write!(
                f,
                "post-quantum anchor requires ml_dsa_87 authority (actual {})",
                actual_scheme.name()
            ),
            Self::ZeroPqKeyCommitment => {
                write!(f, "all-zero bytes64 post-quantum key commitment refused")
            }
            Self::ZeroPreviousPqKeyCommitment => {
                write!(
                    f,
                    "all-zero bytes64 previous post-quantum key commitment refused"
                )
            }
            Self::UnchangedRotatedPqKeyCommitment => {
                write!(
                    f,
                    "unchanged self-rotated post-quantum key commitment refused"
                )
            }
            Self::ZeroExplicitRotationNonce => {
                write!(f, "zero explicit post-quantum rotation nonce refused")
            }
            Self::InvalidRotationMlDsa87PublicKeyLength {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "invalid rotation ml_dsa_87 public key length (expected {expected_bytes}, actual {actual_bytes})"
            ),
            Self::ZeroRotationMlDsa87PublicKey => {
                write!(f, "all-zero rotation ml_dsa_87 public key refused")
            }
            Self::InvalidRotationMlDsa87SignatureLength {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "invalid rotation ml_dsa_87 signature length (expected {expected_bytes}, actual {actual_bytes})"
            ),
            Self::ZeroRotationMlDsa87Signature => {
                write!(f, "all-zero rotation ml_dsa_87 self-signature refused")
            }
            Self::DidDocumentAnchorFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "DID document anchor form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::ZeroDidDocumentAnchorDigest => {
                write!(f, "all-zero bytes64 DID document anchor digest refused")
            }
            Self::InvalidDidAuthenticationScheme { scheme_id } => write!(
                f,
                "DID authentication requires ml_dsa_87 or ml_dsa_65 (actual {})",
                scheme_id.name()
            ),
            Self::DidVerificationMethodEncodingMismatch {
                expected_encoding,
                actual_encoding,
            } => write!(
                f,
                "DID verification-method encoding mismatch (expected {}, actual {})",
                expected_encoding.name(),
                actual_encoding.name()
            ),
            Self::ZeroRfc9964AkpThumbprint => {
                write!(
                    f,
                    "all-zero bytes64 RFC 9964 AKP SHA-512 thumbprint refused"
                )
            }
            Self::InvalidMultikeyMulticodecPrefix {
                scheme_id,
                expected_prefix,
                actual_prefix,
            } => write!(
                f,
                "invalid Multikey multicodec prefix for {} (expected 0x{expected_prefix:04X}, actual 0x{actual_prefix:04X})",
                scheme_id.name()
            ),
            Self::UnsupportedDidKeyAgreementSuite { actual_suite } => write!(
                f,
                "unsupported DID key-agreement suite {}",
                actual_suite.name()
            ),
            Self::InvalidDidDocumentJcsUtf8 { byte_length } => write!(
                f,
                "DID document JCS payload is not valid UTF-8 ({byte_length} bytes)"
            ),
            Self::NonCanonicalDidDocumentJcs { byte_length } => write!(
                f,
                "non-canonical RFC 8785 JCS DID document ({byte_length} bytes)"
            ),
            Self::DidDocumentContainsPrivateKeyMaterial => {
                write!(f, "DID document contains forbidden private key material")
            }
            Self::DidVerificationMethodMixesRepresentations => write!(
                f,
                "DID verification method mixes publicKeyJwk and publicKeyMultibase"
            ),
            Self::DidDocumentMissingRequiredProfileClaims => {
                write!(
                    f,
                    "DID document omits required W3C CID / RFC 9964 profile claims"
                )
            }
            Self::TlsProfileDescriptorFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "TLS profile form mismatch (expected {}, actual {})",
                expected_form.name(),
                actual_form.name()
            ),
            Self::TlsPeerAuthenticationModeMismatch {
                expected_mode,
                actual_mode,
            } => write!(
                f,
                "TLS peer-authentication mode mismatch (expected {}, actual {})",
                expected_mode.name(),
                actual_mode.name()
            ),
            Self::NonCategory5PrimaryTlsGroup { actual_group } => write!(
                f,
                "primary TLS group must be secp384r1_mlkem1024 (actual {})",
                actual_group.name()
            ),
            Self::ClassicalOnlyEcdheEnabled => {
                write!(
                    f,
                    "classical-only ECDHE TLS groups are forbidden under XA-11"
                )
            }
            Self::KyberDraftEnabled => {
                write!(
                    f,
                    "obsoleted Kyber768Draft00 TLS groups are forbidden under XA-11"
                )
            }
            Self::Fips203EkValidationDisabled => {
                write!(
                    f,
                    "FIPS 203 encapsulation-key validation is mandatory under XA-11"
                )
            }
            Self::HedgedEncapsulationRngDisabled => {
                write!(
                    f,
                    "RFC 10024 hedged encapsulation randomness is mandatory under XA-11"
                )
            }
            Self::ZeroRttEarlyDataEnabled => {
                write!(
                    f,
                    "replayable TLS 1.3 0-RTT early data is forbidden under XA-11 and X33"
                )
            }
            Self::NonMlDsa87PinnedTlsPeerScheme { actual_scheme } => write!(
                f,
                "pinned TLS channel requires ml_dsa_87 peer scheme (actual {})",
                actual_scheme.name()
            ),
            Self::ZeroPinnedTlsPeerKeyCommitment => {
                write!(f, "all-zero bytes64 pinned TLS peer key commitment refused")
            }
        }
    }
}

impl Error for KeyCommitmentError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CanonicalCodec(err) => Some(err),
            Self::SecretWrapper(err) => Some(err),
            Self::EmptyProductEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownU8WireCode { .. }
            | Self::UnknownU16WireCode { .. }
            | Self::DigestContextExceedsMaximum { .. }
            | Self::DigestTranscriptLengthOverflow { .. }
            | Self::PreimageFrameLengthOverflow { .. }
            | Self::PublicKeyLengthOutOfBounds { .. }
            | Self::InvalidEllipticCurvePublicKeyWidth { .. }
            | Self::HandshakeKeyCommitmentFormMismatch { .. }
            | Self::SignatureSchemeDisallowedForHandshakeForm { .. }
            | Self::ZeroHandshakeKeyCommitment
            | Self::PqKeyCommitmentFormMismatch { .. }
            | Self::NonMlDsa87PqAnchorScheme { .. }
            | Self::ZeroPqKeyCommitment
            | Self::ZeroPreviousPqKeyCommitment
            | Self::UnchangedRotatedPqKeyCommitment
            | Self::ZeroExplicitRotationNonce
            | Self::InvalidRotationMlDsa87PublicKeyLength { .. }
            | Self::ZeroRotationMlDsa87PublicKey
            | Self::InvalidRotationMlDsa87SignatureLength { .. }
            | Self::ZeroRotationMlDsa87Signature
            | Self::DidDocumentAnchorFormMismatch { .. }
            | Self::ZeroDidDocumentAnchorDigest
            | Self::InvalidDidAuthenticationScheme { .. }
            | Self::DidVerificationMethodEncodingMismatch { .. }
            | Self::ZeroRfc9964AkpThumbprint
            | Self::InvalidMultikeyMulticodecPrefix { .. }
            | Self::UnsupportedDidKeyAgreementSuite { .. }
            | Self::InvalidDidDocumentJcsUtf8 { .. }
            | Self::NonCanonicalDidDocumentJcs { .. }
            | Self::DidDocumentContainsPrivateKeyMaterial
            | Self::DidVerificationMethodMixesRepresentations
            | Self::DidDocumentMissingRequiredProfileClaims
            | Self::TlsProfileDescriptorFormMismatch { .. }
            | Self::TlsPeerAuthenticationModeMismatch { .. }
            | Self::NonCategory5PrimaryTlsGroup { .. }
            | Self::ClassicalOnlyEcdheEnabled
            | Self::KyberDraftEnabled
            | Self::Fips203EkValidationDisabled
            | Self::HedgedEncapsulationRngDisabled
            | Self::ZeroRttEarlyDataEnabled
            | Self::NonMlDsa87PinnedTlsPeerScheme { .. }
            | Self::ZeroPinnedTlsPeerKeyCommitment => None,
        }
    }
}
