//! Validated [`HashingDomainTag`] construction and secret-free `Display` / `std::error::Error` implementations for
//! [`HashingDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{
    HashingCustomizationMode, HashingDeclarationError, HashingDomainTag,
    HashingDomainTagConstructorParams, HashingDomainTagTryNewReturn, MAX_HASHING_DOMAIN_TAG_BYTES,
};

impl HashingDomainTag {
    /// Validates mode agreement and [`MAX_HASHING_DOMAIN_TAG_BYTES`] bounds, constructing a [`HashingDomainTag`].
    pub fn try_new(params: HashingDomainTagConstructorParams) -> HashingDomainTagTryNewReturn {
        if params.tag_bytes.len() > MAX_HASHING_DOMAIN_TAG_BYTES {
            return Err(HashingDeclarationError::DomainTagExceedsMaximum {
                max_bytes: MAX_HASHING_DOMAIN_TAG_BYTES,
                actual_bytes: params.tag_bytes.len(),
            });
        }
        match params.customization_mode {
            HashingCustomizationMode::Uncustomized => {
                if !params.tag_bytes.is_empty() {
                    return Err(HashingDeclarationError::ViewDoesNotMatchForm);
                }
                Ok(Self {
                    customization_mode: HashingCustomizationMode::Uncustomized,
                    tag_bytes: Vec::new(),
                })
            }
            HashingCustomizationMode::DomainSeparated => {
                if params.tag_bytes.is_empty() {
                    return Err(HashingDeclarationError::EmptyDomainTagForSeparatedMode);
                }
                Ok(Self {
                    customization_mode: HashingCustomizationMode::DomainSeparated,
                    tag_bytes: params.tag_bytes,
                })
            }
        }
    }

    /// Returns the [`HashingCustomizationMode`] governing this domain tag.
    #[must_use]
    pub const fn customization_mode(&self) -> HashingCustomizationMode {
        self.customization_mode
    }

    /// Borrows the validated domain-separation customization byte slice (`&[]` when `Uncustomized`).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.tag_bytes
    }
}

impl Display for HashingDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(inner) => write!(f, "hashing secret wrapper error: {inner}"),
            Self::SingleUseWrapper(inner) => {
                write!(f, "hashing single-use wrapper error: {inner}")
            }
            Self::MerkleCommitment(inner) => {
                write!(f, "hashing merkle commitment error: {inner}")
            }
            Self::EmptyCanonicalEncoding => {
                write!(f, "hashing product canonical encoding must not be empty")
            }
            Self::UnsupportedEncodingVersion {
                unsupported_wire_tag,
            } => write!(
                f,
                "unsupported hashing encoding version wire tag {unsupported_wire_tag}"
            ),
            Self::EncodedFrameExceedsCeiling {
                max_encoded_bytes,
                actual_encoded_bytes,
            } => write!(
                f,
                "encoded hashing product frame length {actual_encoded_bytes} exceeds ceiling {max_encoded_bytes}"
            ),
            Self::TruncatedCanonicalFrame {
                minimum_bytes,
                actual_bytes,
            } => write!(
                f,
                "canonical hashing frame length {actual_bytes} is truncated below minimum {minimum_bytes}"
            ),
            Self::UnrecognizedIdentifierName {
                category,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling '{unrecognized_name}'",
                category.name()
            ),
            Self::UnrecognizedIdentifierWireCode {
                category,
                unrecognized_wire_code,
            } => write!(
                f,
                "unrecognized {} identifier wire code {unrecognized_wire_code}",
                category.name()
            ),
            Self::EmptyDomainTagForSeparatedMode => write!(
                f,
                "domain_separated customization mode requires a non-empty domain tag"
            ),
            Self::DomainTagExceedsMaximum {
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "hashing domain tag byte length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::FormBoundOutOfRange {
                field,
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "hashing bound {} value {actual_bytes} lies outside [{min_bytes}, {max_bytes}]",
                field.name()
            ),
            Self::PayloadExceedsFormBound {
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "hashing payload byte length {actual_bytes} exceeds form bound {max_bytes}"
            ),
            Self::PayloadByteLengthMismatch {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "hashing payload or frame byte length {actual_bytes} does not match expected {expected_bytes}"
            ),
            Self::FormDescriptorMismatch => {
                write!(
                    f,
                    "hashing product form descriptor does not match accepted form"
                )
            }
            Self::ViewDoesNotMatchForm => {
                write!(
                    f,
                    "hashing product typed view does not match form descriptor"
                )
            }
            Self::EncodedHeaderTagMismatch => {
                write!(
                    f,
                    "encoded hashing frame header tags do not match accepted form"
                )
            }
            Self::SliceOffsetOverflow {
                slice_start,
                slice_byte_length,
            } => write!(
                f,
                "hashing slice offset {slice_start} plus length {slice_byte_length} overflowed u64"
            ),
            Self::VerifiedSliceOutOfObjectBounds {
                total_byte_length,
                slice_start,
                slice_byte_length,
            } => write!(
                f,
                "verified slice [{slice_start}..+{slice_byte_length}] lies outside object of {total_byte_length} bytes"
            ),
            Self::PublicOrClaimSetRequiresCtMerkle512 { actual_scheme_id } => write!(
                f,
                "Option C1 public plaintext and claim_set targets require ct_merkle_512_4k_v1, got {}",
                actual_scheme_id.name()
            ),
            Self::AllZeroCustodyChallengeNonce => {
                write!(f, "custody-challenge 32-byte nonce must not be all zero")
            }
            Self::CustodyChallengeLeafOutOfBounds {
                total_leaf_count,
                challenged_leaf_index,
            } => write!(
                f,
                "challenged leaf index {challenged_leaf_index} is out of bounds for leaf count {total_leaf_count}"
            ),
            Self::CustodyChallengeLeafLengthMismatch {
                expected_leaf_bytes,
                actual_leaf_bytes,
            } => write!(
                f,
                "verified leaf byte length {actual_leaf_bytes} does not match expected {expected_leaf_bytes}"
            ),
            Self::EmptyMemberDeclarationSet { field } => write!(
                f,
                "hashing member declaration capability set {} must not be empty",
                field.name()
            ),
        }
    }
}

impl Error for HashingDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(inner) => Some(inner),
            Self::SingleUseWrapper(inner) => Some(inner),
            Self::MerkleCommitment(inner) => Some(inner),
            Self::EmptyCanonicalEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::EncodedFrameExceedsCeiling { .. }
            | Self::TruncatedCanonicalFrame { .. }
            | Self::UnrecognizedIdentifierName { .. }
            | Self::UnrecognizedIdentifierWireCode { .. }
            | Self::EmptyDomainTagForSeparatedMode
            | Self::DomainTagExceedsMaximum { .. }
            | Self::FormBoundOutOfRange { .. }
            | Self::PayloadExceedsFormBound { .. }
            | Self::PayloadByteLengthMismatch { .. }
            | Self::FormDescriptorMismatch
            | Self::ViewDoesNotMatchForm
            | Self::EncodedHeaderTagMismatch
            | Self::SliceOffsetOverflow { .. }
            | Self::VerifiedSliceOutOfObjectBounds { .. }
            | Self::PublicOrClaimSetRequiresCtMerkle512 { .. }
            | Self::AllZeroCustodyChallengeNonce
            | Self::CustodyChallengeLeafOutOfBounds { .. }
            | Self::CustodyChallengeLeafLengthMismatch { .. }
            | Self::EmptyMemberDeclarationSet { .. } => None,
        }
    }
}
