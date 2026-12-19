//! Secret-free `std::fmt::Display`, `std::error::Error`, and outer `PartialEq` / `Eq` implementations for [`super::Kmac256IdentifierAdmissionError`] and [`super::Kmac256Error`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{Kmac256Error, Kmac256ErrorOuterKey, Kmac256IdentifierAdmissionError};

impl Display for Kmac256IdentifierAdmissionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnrecognizedName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized kmac256 {} identifier spelling: {unrecognized_name}",
                domain.name()
            ),
            Self::InvalidWireCode { domain, wire_code } => {
                write!(
                    f,
                    "invalid kmac256 {} wire code: {wire_code}",
                    domain.name()
                )
            }
        }
    }
}

impl Error for Kmac256IdentifierAdmissionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnrecognizedName { .. } | Self::InvalidWireCode { .. } => None,
        }
    }
}

impl Kmac256Error {
    const fn outer_equality_key(&self) -> Kmac256ErrorOuterKey<'_> {
        match self {
            Self::EmptyCustomization { domain_profile } => {
                Kmac256ErrorOuterKey::EmptyCustomization {
                    domain_profile: *domain_profile,
                }
            }
            Self::CustomizationExceedsMaximum {
                domain_profile,
                actual_bytes,
                max_bytes,
            } => Kmac256ErrorOuterKey::CustomizationExceedsMaximum {
                domain_profile: *domain_profile,
                actual_bytes: *actual_bytes,
                max_bytes: *max_bytes,
            },
            Self::NonCanonicalCustomizationAscii { domain_profile } => {
                Kmac256ErrorOuterKey::NonCanonicalCustomizationAscii {
                    domain_profile: *domain_profile,
                }
            }
            Self::CustomizationPolicyMismatch { domain_profile } => {
                Kmac256ErrorOuterKey::CustomizationPolicyMismatch {
                    domain_profile: *domain_profile,
                }
            }
            Self::ReservedCustomizationLabel { domain_profile } => {
                Kmac256ErrorOuterKey::ReservedCustomizationLabel {
                    domain_profile: *domain_profile,
                }
            }
            Self::OutputWidthBelowMinimum {
                actual_bytes,
                min_bytes,
            } => Kmac256ErrorOuterKey::OutputWidthBelowMinimum {
                actual_bytes: *actual_bytes,
                min_bytes: *min_bytes,
            },
            Self::OutputWidthExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => Kmac256ErrorOuterKey::OutputWidthExceedsMaximum {
                actual_bytes: *actual_bytes,
                max_bytes: *max_bytes,
            },
            Self::OutputBitLengthOverflow {
                requested_bytes,
                max_bits,
            } => Kmac256ErrorOuterKey::OutputBitLengthOverflow {
                requested_bytes: *requested_bytes,
                max_bits: *max_bits,
            },
            Self::OutputWidthFormMismatch {
                domain_profile,
                requested_width,
                output_kind,
                declared_form_bytes,
            } => Kmac256ErrorOuterKey::OutputWidthFormMismatch {
                domain_profile: *domain_profile,
                requested_width: *requested_width,
                output_kind: *output_kind,
                declared_form_bytes: *declared_form_bytes,
            },
            Self::KeyLengthOutOfBounds {
                slot,
                key_kind,
                actual_bytes,
                min_bytes,
                max_bytes,
            } => Kmac256ErrorOuterKey::KeyLengthOutOfBounds {
                slot: *slot,
                key_kind: *key_kind,
                actual_bytes: *actual_bytes,
                min_bytes: *min_bytes,
                max_bytes: *max_bytes,
            },
            Self::KeyLengthFormMismatch {
                slot,
                key_kind,
                declared_form_bytes,
                actual_bytes,
            } => Kmac256ErrorOuterKey::KeyLengthFormMismatch {
                slot: *slot,
                key_kind: *key_kind,
                declared_form_bytes: *declared_form_bytes,
                actual_bytes: *actual_bytes,
            },
            Self::EmptyRequiredContext {
                domain_profile,
                context_kind,
            } => Kmac256ErrorOuterKey::EmptyRequiredContext {
                domain_profile: *domain_profile,
                context_kind: *context_kind,
            },
            Self::ContextLengthExceedsMaximum {
                context_kind,
                actual_bytes,
                max_bytes,
            } => Kmac256ErrorOuterKey::ContextLengthExceedsMaximum {
                context_kind: *context_kind,
                actual_bytes: *actual_bytes,
                max_bytes: *max_bytes,
            },
            Self::InputDecode { slot, source: _ } => {
                Kmac256ErrorOuterKey::InputDecode { slot: *slot }
            }
            Self::TranscriptFraming {
                domain_profile,
                source: _,
            } => Kmac256ErrorOuterKey::TranscriptFraming {
                domain_profile: *domain_profile,
            },
            Self::OutputEncode {
                output_kind,
                source: _,
            } => Kmac256ErrorOuterKey::OutputEncode {
                output_kind: *output_kind,
            },
            Self::Declaration(inner) => Kmac256ErrorOuterKey::Declaration(inner),
        }
    }
}

impl PartialEq for Kmac256Error {
    fn eq(&self, other: &Self) -> bool {
        self.outer_equality_key() == other.outer_equality_key()
    }
}

impl Eq for Kmac256Error {}

impl Display for Kmac256Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyCustomization { domain_profile } => write!(
                f,
                "kmac256 domain profile {} refused empty customization",
                domain_profile.name()
            ),
            Self::CustomizationExceedsMaximum {
                domain_profile,
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "kmac256 domain profile {} customization length {actual_bytes} bytes exceeds maximum {max_bytes} bytes",
                domain_profile.name()
            ),
            Self::NonCanonicalCustomizationAscii { domain_profile } => write!(
                f,
                "kmac256 domain profile {} refused non-canonical ascii customization",
                domain_profile.name()
            ),
            Self::CustomizationPolicyMismatch { domain_profile } => write!(
                f,
                "kmac256 domain profile {} refused mismatched customization policy",
                domain_profile.name()
            ),
            Self::ReservedCustomizationLabel { domain_profile } => write!(
                f,
                "kmac256 domain profile {} refused reserved protocol customization label",
                domain_profile.name()
            ),
            Self::OutputWidthBelowMinimum {
                actual_bytes,
                min_bytes,
            } => write!(
                f,
                "kmac256 output width {actual_bytes} bytes is below minimum {min_bytes} bytes"
            ),
            Self::OutputWidthExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "kmac256 output width {actual_bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::OutputBitLengthOverflow {
                requested_bytes,
                max_bits,
            } => write!(
                f,
                "kmac256 requested output width {requested_bytes} bytes overflowed right_encode bit-length ceiling {max_bits} bits"
            ),
            Self::OutputWidthFormMismatch {
                domain_profile,
                requested_width,
                output_kind,
                declared_form_bytes,
            } => write!(
                f,
                "kmac256 domain profile {} requested output width {} ({} bytes, {} bits) disagreed with {} form width {declared_form_bytes} bytes",
                domain_profile.name(),
                requested_width.kind().name(),
                requested_width.byte_length(),
                requested_width.bit_length(),
                output_kind.name()
            ),
            Self::KeyLengthOutOfBounds {
                slot,
                key_kind,
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "kmac256 slot {} ({}) key length {actual_bytes} bytes is outside {min_bytes}..={max_bytes} bytes",
                slot.name(),
                key_kind.name()
            ),
            Self::KeyLengthFormMismatch {
                slot,
                key_kind,
                declared_form_bytes,
                actual_bytes,
            } => write!(
                f,
                "kmac256 slot {} ({}) declared form length {declared_form_bytes} bytes disagreed with actual length {actual_bytes} bytes",
                slot.name(),
                key_kind.name()
            ),
            Self::EmptyRequiredContext {
                domain_profile,
                context_kind,
            } => write!(
                f,
                "kmac256 domain profile {} refused empty required context ({})",
                domain_profile.name(),
                context_kind.name()
            ),
            Self::ContextLengthExceedsMaximum {
                context_kind,
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "kmac256 context ({}) length {actual_bytes} bytes exceeds maximum {max_bytes} bytes",
                context_kind.name()
            ),
            Self::InputDecode { slot, source } => write!(
                f,
                "kmac256 input decode refusal on slot {}: {source}",
                slot.name()
            ),
            Self::TranscriptFraming {
                domain_profile,
                source,
            } => write!(
                f,
                "kmac256 transcript framing refusal under domain profile {}: {source}",
                domain_profile.name()
            ),
            Self::OutputEncode {
                output_kind,
                source,
            } => write!(
                f,
                "kmac256 output encode refusal for {}: {source}",
                output_kind.name()
            ),
            Self::Declaration(inner) => write!(f, "kmac256 declaration refusal: {inner}"),
        }
    }
}

impl Error for Kmac256Error {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InputDecode { source, .. }
            | Self::TranscriptFraming { source, .. }
            | Self::OutputEncode { source, .. } => Some(source.as_ref()),
            Self::Declaration(inner) => Some(inner),
            Self::EmptyCustomization { .. }
            | Self::CustomizationExceedsMaximum { .. }
            | Self::NonCanonicalCustomizationAscii { .. }
            | Self::CustomizationPolicyMismatch { .. }
            | Self::ReservedCustomizationLabel { .. }
            | Self::OutputWidthBelowMinimum { .. }
            | Self::OutputWidthExceedsMaximum { .. }
            | Self::OutputBitLengthOverflow { .. }
            | Self::OutputWidthFormMismatch { .. }
            | Self::KeyLengthOutOfBounds { .. }
            | Self::KeyLengthFormMismatch { .. }
            | Self::EmptyRequiredContext { .. }
            | Self::ContextLengthExceedsMaximum { .. } => None,
        }
    }
}
