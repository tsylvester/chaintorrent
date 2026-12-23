//! Canonical closed-set arrays, snake-case spellings, refusal-detail projections, and secret-free `Display` formatting for [`super`].

use std::fmt;

use envelope_port::declaration::{EnvelopeInputSlot, EnvelopeOutputSlot};

use super::interface::{
    ElgamalBls12_381ErrorKind, ElgamalBls12_381RefusalDetail, ElgamalBls12_381RefusalKind,
};

impl ElgamalBls12_381ErrorKind {
    /// Complete closed array of all five [`ElgamalBls12_381ErrorKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::Entropy,
        Self::EntropyDeclaration,
        Self::Hashing,
        Self::HashingDeclaration,
        Self::ConcreteRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this closed error kind without `Debug` formatting (`CR-04`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Entropy => "entropy",
            Self::EntropyDeclaration => "entropy_declaration",
            Self::Hashing => "hashing",
            Self::HashingDeclaration => "hashing_declaration",
            Self::ConcreteRefusal => "concrete_refusal",
        }
    }
}

impl ElgamalBls12_381RefusalKind {
    /// Complete closed array of all twelve [`ElgamalBls12_381RefusalKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 12] = [
        Self::InputReceiptDecode,
        Self::OutputProductEncode,
        Self::SeedWidthOutOfBounds,
        Self::DegenerateKeyMaterial,
        Self::MalformedGroupElement,
        Self::IdentityGroupElement,
        Self::InvalidSchnorrPop,
        Self::DegenerateWrapCoins,
        Self::TrivialTargetElement,
        Self::KeyPairMismatch,
        Self::MalformedCiphertext,
        Self::HashToScalarFailed,
    ];

    /// Total canonical lowercase snake-case spelling for this closed concrete refusal kind without `Debug` formatting (`CR-04`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InputReceiptDecode => "input_receipt_decode",
            Self::OutputProductEncode => "output_product_encode",
            Self::SeedWidthOutOfBounds => "seed_width_out_of_bounds",
            Self::DegenerateKeyMaterial => "degenerate_key_material",
            Self::MalformedGroupElement => "malformed_group_element",
            Self::IdentityGroupElement => "identity_group_element",
            Self::InvalidSchnorrPop => "invalid_schnorr_pop",
            Self::DegenerateWrapCoins => "degenerate_wrap_coins",
            Self::TrivialTargetElement => "trivial_target_element",
            Self::KeyPairMismatch => "key_pair_mismatch",
            Self::MalformedCiphertext => "malformed_ciphertext",
            Self::HashToScalarFailed => "hash_to_scalar_failed",
        }
    }
}

impl ElgamalBls12_381RefusalDetail {
    /// Projects this refusal detail onto its closed [`ElgamalBls12_381RefusalKind`] (`CR-04`).
    #[must_use]
    pub const fn kind(&self) -> ElgamalBls12_381RefusalKind {
        match self {
            Self::InputReceiptDecode { .. } => ElgamalBls12_381RefusalKind::InputReceiptDecode,
            Self::OutputProductEncode { .. } => ElgamalBls12_381RefusalKind::OutputProductEncode,
            Self::SeedWidthOutOfBounds { .. } => ElgamalBls12_381RefusalKind::SeedWidthOutOfBounds,
            Self::DegenerateKeyMaterial => ElgamalBls12_381RefusalKind::DegenerateKeyMaterial,
            Self::MalformedGroupElement { .. } => {
                ElgamalBls12_381RefusalKind::MalformedGroupElement
            }
            Self::IdentityGroupElement { .. } => ElgamalBls12_381RefusalKind::IdentityGroupElement,
            Self::InvalidSchnorrPop => ElgamalBls12_381RefusalKind::InvalidSchnorrPop,
            Self::DegenerateWrapCoins => ElgamalBls12_381RefusalKind::DegenerateWrapCoins,
            Self::TrivialTargetElement => ElgamalBls12_381RefusalKind::TrivialTargetElement,
            Self::KeyPairMismatch => ElgamalBls12_381RefusalKind::KeyPairMismatch,
            Self::MalformedCiphertext => ElgamalBls12_381RefusalKind::MalformedCiphertext,
            Self::HashToScalarFailed => ElgamalBls12_381RefusalKind::HashToScalarFailed,
        }
    }

    /// Projects the typed [`EnvelopeInputSlot`] for input-slot refusal variants, or `None` otherwise (`CR-04`).
    #[must_use]
    pub const fn input_slot(&self) -> Option<EnvelopeInputSlot> {
        match self {
            Self::InputReceiptDecode { slot }
            | Self::MalformedGroupElement { slot }
            | Self::IdentityGroupElement { slot } => Some(*slot),
            Self::OutputProductEncode { .. }
            | Self::SeedWidthOutOfBounds { .. }
            | Self::DegenerateKeyMaterial
            | Self::InvalidSchnorrPop
            | Self::DegenerateWrapCoins
            | Self::TrivialTargetElement
            | Self::KeyPairMismatch
            | Self::MalformedCiphertext
            | Self::HashToScalarFailed => None,
        }
    }

    /// Projects the typed [`EnvelopeOutputSlot`] for output-slot refusal variants, or `None` otherwise (`CR-04`).
    #[must_use]
    pub const fn output_slot(&self) -> Option<EnvelopeOutputSlot> {
        match self {
            Self::OutputProductEncode { slot } => Some(*slot),
            Self::InputReceiptDecode { .. }
            | Self::SeedWidthOutOfBounds { .. }
            | Self::DegenerateKeyMaterial
            | Self::MalformedGroupElement { .. }
            | Self::IdentityGroupElement { .. }
            | Self::InvalidSchnorrPop
            | Self::DegenerateWrapCoins
            | Self::TrivialTargetElement
            | Self::KeyPairMismatch
            | Self::MalformedCiphertext
            | Self::HashToScalarFailed => None,
        }
    }
}

impl fmt::Display for ElgamalBls12_381RefusalDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind_name = self.kind().name();
        match self {
            Self::InputReceiptDecode { slot }
            | Self::MalformedGroupElement { slot }
            | Self::IdentityGroupElement { slot } => {
                write!(f, "{kind_name}(slot={})", slot.name())
            }
            Self::OutputProductEncode { slot } => {
                write!(f, "{kind_name}(slot={})", slot.name())
            }
            Self::SeedWidthOutOfBounds {
                actual_byte_length,
                min_byte_length,
                max_byte_length,
            } => write!(
                f,
                "{kind_name}(actual_byte_length={actual_byte_length}, min_byte_length={min_byte_length}, max_byte_length={max_byte_length})"
            ),
            Self::DegenerateKeyMaterial
            | Self::InvalidSchnorrPop
            | Self::DegenerateWrapCoins
            | Self::TrivialTargetElement
            | Self::KeyPairMismatch
            | Self::MalformedCiphertext
            | Self::HashToScalarFailed => f.write_str(kind_name),
        }
    }
}
