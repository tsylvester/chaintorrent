//! Closed unit-variant error identifier `ALL`, `name`, `wire_code`, `try_from_name`, `try_from_wire_code`, `TryFrom<&str>`, and `TryFrom<u8>` implementations for [`super`].

use super::interface::{
    InternalIdentifierAdmissionReturn, Kmac256ErrorDomain, Kmac256ErrorDomainAdmissionReturn,
    Kmac256IdentifierAdmissionError, Kmac256RefusalKind, Kmac256RefusalKindAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: Kmac256ErrorDomain,
    candidate: &str,
) -> InternalIdentifierAdmissionReturn<T> {
    for &variant in all {
        if name_of(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(Kmac256IdentifierAdmissionError::UnrecognizedName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: Kmac256ErrorDomain,
    wire_code: u8,
) -> InternalIdentifierAdmissionReturn<T> {
    for &variant in all {
        if code_of(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(Kmac256IdentifierAdmissionError::InvalidWireCode { domain, wire_code })
}

macro_rules! impl_closed_identifier_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text into its owning closed variant by scanning `Self::ALL`.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary nonzero `u8` wire code into its owning closed variant by scanning `Self::ALL`.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = Kmac256IdentifierAdmissionError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = Kmac256IdentifierAdmissionError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl Kmac256ErrorDomain {
    /// Complete ordered array of both closed [`Kmac256ErrorDomain`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::Domain, Self::RefusalKind];

    /// Total canonical lowercase snake-case spelling for this error domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::RefusalKind => "refusal_kind",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`, with `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::RefusalKind => 2_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    Kmac256ErrorDomain,
    Kmac256ErrorDomainAdmissionReturn,
    Kmac256ErrorDomain::Domain
);

impl Kmac256RefusalKind {
    /// Complete ordered array of all seventeen closed [`Kmac256RefusalKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 17] = [
        Self::EmptyCustomization,
        Self::CustomizationExceedsMaximum,
        Self::NonCanonicalCustomizationAscii,
        Self::CustomizationPolicyMismatch,
        Self::ReservedCustomizationLabel,
        Self::OutputWidthBelowMinimum,
        Self::OutputWidthExceedsMaximum,
        Self::OutputBitLengthOverflow,
        Self::OutputWidthFormMismatch,
        Self::KeyLengthOutOfBounds,
        Self::KeyLengthFormMismatch,
        Self::EmptyRequiredContext,
        Self::ContextLengthExceedsMaximum,
        Self::InputDecode,
        Self::TranscriptFraming,
        Self::OutputEncode,
        Self::Declaration,
    ];

    /// Total canonical lowercase snake-case spelling for this refusal kind identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EmptyCustomization => "empty_customization",
            Self::CustomizationExceedsMaximum => "customization_exceeds_maximum",
            Self::NonCanonicalCustomizationAscii => "non_canonical_customization_ascii",
            Self::CustomizationPolicyMismatch => "customization_policy_mismatch",
            Self::ReservedCustomizationLabel => "reserved_customization_label",
            Self::OutputWidthBelowMinimum => "output_width_below_minimum",
            Self::OutputWidthExceedsMaximum => "output_width_exceeds_maximum",
            Self::OutputBitLengthOverflow => "output_bit_length_overflow",
            Self::OutputWidthFormMismatch => "output_width_form_mismatch",
            Self::KeyLengthOutOfBounds => "key_length_out_of_bounds",
            Self::KeyLengthFormMismatch => "key_length_form_mismatch",
            Self::EmptyRequiredContext => "empty_required_context",
            Self::ContextLengthExceedsMaximum => "context_length_exceeds_maximum",
            Self::InputDecode => "input_decode",
            Self::TranscriptFraming => "transcript_framing",
            Self::OutputEncode => "output_encode",
            Self::Declaration => "declaration",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=17_u8`, with `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::EmptyCustomization => 1_u8,
            Self::CustomizationExceedsMaximum => 2_u8,
            Self::NonCanonicalCustomizationAscii => 3_u8,
            Self::CustomizationPolicyMismatch => 4_u8,
            Self::ReservedCustomizationLabel => 5_u8,
            Self::OutputWidthBelowMinimum => 6_u8,
            Self::OutputWidthExceedsMaximum => 7_u8,
            Self::OutputBitLengthOverflow => 8_u8,
            Self::OutputWidthFormMismatch => 9_u8,
            Self::KeyLengthOutOfBounds => 10_u8,
            Self::KeyLengthFormMismatch => 11_u8,
            Self::EmptyRequiredContext => 12_u8,
            Self::ContextLengthExceedsMaximum => 13_u8,
            Self::InputDecode => 14_u8,
            Self::TranscriptFraming => 15_u8,
            Self::OutputEncode => 16_u8,
            Self::Declaration => 17_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    Kmac256RefusalKind,
    Kmac256RefusalKindAdmissionReturn,
    Kmac256ErrorDomain::RefusalKind
);
