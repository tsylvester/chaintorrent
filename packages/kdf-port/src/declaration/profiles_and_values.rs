//! `KdfOperationMode`, `KdfDomainProfile`, `CustomDomainLabel`, `BoundedStreamWidth`, and `KdfOutputWidthDescriptor` implementations for [`super`].

use super::interface::{
    ASSET_SEED_CUSTOMIZATION, BoundedStreamWidth, BoundedStreamWidthConstructorParams,
    BoundedStreamWidthTryNewReturn, CAPSULE_COINS_CUSTOMIZATION, CustomDomainLabel,
    CustomDomainLabelConstructorParams, CustomDomainLabelTryNewReturn,
    DUAL_KEM_COMBINER_CUSTOMIZATION, ENVELOPE_STREAM_MASK_CUSTOMIZATION,
    HOLDER_CUSTODY_CUSTOMIZATION, KDF_OUTPUT_256_BYTES, KDF_OUTPUT_384_BYTES, KDF_OUTPUT_512_BYTES,
    KEM_ENCAPS_CUSTOMIZATION, KdfContextKind, KdfDeclarationError, KdfDomainProfile,
    KdfOperationMode, KdfOutputWidthDescriptor, KdfOutputWidthKind, MAX_KDF_CUSTOMIZATION_BYTES,
    MAX_KDF_OUTPUT_BYTES, MIN_KDF_CUSTOMIZATION_BYTES, MIN_KDF_OUTPUT_BYTES,
    PAIRING_KEM_HEDGE_CUSTOMIZATION, PARAMETER_SET_ISSUANCE_CUSTOMIZATION,
    PARAMETER_SET_PUBLIC_CUSTOMIZATION, PIECE_GROUP_KEY_CUSTOMIZATION,
    PLAINTEXT_ROOT_KEY_CUSTOMIZATION, PUBLISHER_ROOT_CUSTOMIZATION,
    Q17G_ENVELOPE_WRAP_CUSTOMIZATION, Q17G_HYBRID_KEM_COMBINER_CUSTOMIZATION,
    RESERVED_PROTOCOL_DOMAIN_PREFIX, SIDECAR_WRAP_CUSTOMIZATION,
};

impl KdfOperationMode {
    /// Reports whether this invocation mode requires the `SecondaryKey` input slot.
    #[must_use]
    pub const fn requires_secondary_key(self) -> bool {
        match self {
            Self::DomainSeparatedDerivation => false,
            Self::DualPrfCombine => true,
        }
    }
}

impl KdfDomainProfile {
    /// Projects the mandatory [`KdfOperationMode`] governed by this domain profile.
    #[must_use]
    pub const fn operation_mode(self) -> KdfOperationMode {
        match self {
            Self::AlternativeDDualKem | Self::Q17gHybridKem | Self::CustomDualPrfLabel => {
                KdfOperationMode::DualPrfCombine
            }
            Self::PublisherRoot
            | Self::AssetSeed
            | Self::ParameterSetIssuanceSeed
            | Self::ParameterSetPublicCoins
            | Self::PieceGroupCapsuleCoins
            | Self::PublisherPieceGroupKey
            | Self::KemEncapsulatedKey
            | Self::SidecarWrappingMask
            | Self::PlaintextRootVerificationKey
            | Self::HolderCustodySubkey
            | Self::PairingKemHedgeSeed
            | Self::Q17gEnvelopeWrapKey
            | Self::EnvelopeStreamMask
            | Self::CustomDerivationLabel => KdfOperationMode::DomainSeparatedDerivation,
        }
    }

    /// Reports whether this profile requires an Option H1 post-quantum capable KDF member (`Kmac256`).
    #[must_use]
    pub const fn requires_post_quantum_kdf(self) -> bool {
        match self {
            Self::KemEncapsulatedKey
            | Self::AlternativeDDualKem
            | Self::HolderCustodySubkey
            | Self::PairingKemHedgeSeed
            | Self::Q17gHybridKem
            | Self::Q17gEnvelopeWrapKey
            | Self::EnvelopeStreamMask
            | Self::CustomDualPrfLabel => true,
            Self::PublisherRoot
            | Self::AssetSeed
            | Self::ParameterSetIssuanceSeed
            | Self::ParameterSetPublicCoins
            | Self::PieceGroupCapsuleCoins
            | Self::PublisherPieceGroupKey
            | Self::SidecarWrappingMask
            | Self::PlaintextRootVerificationKey
            | Self::CustomDerivationLabel => false,
        }
    }

    /// Returns the fixed protocol customization label for fixed protocol profiles, or `None` on custom profiles.
    #[must_use]
    pub const fn fixed_customization_label(self) -> Option<&'static str> {
        match self {
            Self::PublisherRoot => Some(PUBLISHER_ROOT_CUSTOMIZATION),
            Self::AssetSeed => Some(ASSET_SEED_CUSTOMIZATION),
            Self::ParameterSetIssuanceSeed => Some(PARAMETER_SET_ISSUANCE_CUSTOMIZATION),
            Self::ParameterSetPublicCoins => Some(PARAMETER_SET_PUBLIC_CUSTOMIZATION),
            Self::PieceGroupCapsuleCoins => Some(CAPSULE_COINS_CUSTOMIZATION),
            Self::PublisherPieceGroupKey => Some(PIECE_GROUP_KEY_CUSTOMIZATION),
            Self::KemEncapsulatedKey => Some(KEM_ENCAPS_CUSTOMIZATION),
            Self::AlternativeDDualKem => Some(DUAL_KEM_COMBINER_CUSTOMIZATION),
            Self::SidecarWrappingMask => Some(SIDECAR_WRAP_CUSTOMIZATION),
            Self::PlaintextRootVerificationKey => Some(PLAINTEXT_ROOT_KEY_CUSTOMIZATION),
            Self::HolderCustodySubkey => Some(HOLDER_CUSTODY_CUSTOMIZATION),
            Self::PairingKemHedgeSeed => Some(PAIRING_KEM_HEDGE_CUSTOMIZATION),
            Self::Q17gHybridKem => Some(Q17G_HYBRID_KEM_COMBINER_CUSTOMIZATION),
            Self::Q17gEnvelopeWrapKey => Some(Q17G_ENVELOPE_WRAP_CUSTOMIZATION),
            Self::EnvelopeStreamMask => Some(ENVELOPE_STREAM_MASK_CUSTOMIZATION),
            Self::CustomDerivationLabel | Self::CustomDualPrfLabel => None,
        }
    }

    /// Returns the mandatory [`KdfContextKind`] for profiles requiring structured or pairwise session transcripts.
    #[must_use]
    pub const fn required_context_kind(self) -> Option<KdfContextKind> {
        match self {
            Self::PieceGroupCapsuleCoins | Self::PublisherPieceGroupKey => {
                Some(KdfContextKind::DeploymentPieceGroup)
            }
            Self::SidecarWrappingMask => Some(KdfContextKind::SidecarParameterSetGroup),
            Self::AlternativeDDualKem => Some(KdfContextKind::DualKemCapsuleTranscript),
            Self::PairingKemHedgeSeed
            | Self::Q17gHybridKem
            | Self::Q17gEnvelopeWrapKey
            | Self::CustomDualPrfLabel => Some(KdfContextKind::PairwiseSessionTranscript),
            Self::PublisherRoot
            | Self::AssetSeed
            | Self::ParameterSetIssuanceSeed
            | Self::ParameterSetPublicCoins
            | Self::KemEncapsulatedKey
            | Self::PlaintextRootVerificationKey
            | Self::HolderCustodySubkey
            | Self::EnvelopeStreamMask
            | Self::CustomDerivationLabel => None,
        }
    }

    /// Returns the fixed output byte width required by this profile, or `None` where plan parameters govern output width.
    #[must_use]
    pub const fn required_fixed_output_bytes(self) -> Option<usize> {
        match self {
            Self::PublisherRoot
            | Self::AssetSeed
            | Self::ParameterSetIssuanceSeed
            | Self::ParameterSetPublicCoins
            | Self::PieceGroupCapsuleCoins
            | Self::KemEncapsulatedKey => Some(KDF_OUTPUT_512_BYTES),
            Self::PublisherPieceGroupKey
            | Self::SidecarWrappingMask
            | Self::PairingKemHedgeSeed
            | Self::Q17gEnvelopeWrapKey => Some(KDF_OUTPUT_256_BYTES),
            Self::AlternativeDDualKem
            | Self::PlaintextRootVerificationKey
            | Self::HolderCustodySubkey
            | Self::Q17gHybridKem
            | Self::EnvelopeStreamMask
            | Self::CustomDerivationLabel
            | Self::CustomDualPrfLabel => None,
        }
    }
}

impl CustomDomainLabel {
    /// Validates and constructs a [`CustomDomainLabel`] enforcing length bounds, non-padded printable ASCII, and reserved-domain non-collision.
    pub fn try_new(params: CustomDomainLabelConstructorParams) -> CustomDomainLabelTryNewReturn {
        let byte_len = params.label.len();
        if byte_len < MIN_KDF_CUSTOMIZATION_BYTES {
            return Err(KdfDeclarationError::EmptyCustomDomainLabel);
        }
        if byte_len > MAX_KDF_CUSTOMIZATION_BYTES {
            return Err(KdfDeclarationError::CustomDomainLabelExceedsMaximum {
                actual_bytes: byte_len,
                max_bytes: MAX_KDF_CUSTOMIZATION_BYTES,
            });
        }

        let bytes = params.label.as_bytes();
        let all_printable_ascii = bytes.iter().all(|&b| (0x20_u8..=0x7E_u8).contains(&b));
        let has_boundary_space = bytes.first() == Some(&b' ') || bytes.last() == Some(&b' ');
        if !all_printable_ascii || has_boundary_space {
            return Err(KdfDeclarationError::InvalidCustomDomainLabelAscii);
        }

        if params.label.starts_with(RESERVED_PROTOCOL_DOMAIN_PREFIX)
            || params.label == PLAINTEXT_ROOT_KEY_CUSTOMIZATION
        {
            return Err(KdfDeclarationError::ReservedProtocolDomainLabel {
                attempted_label: params.label,
            });
        }

        Ok(Self {
            label: params.label,
        })
    }

    /// Borrows this validated custom domain label as `&str`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.label.as_str()
    }

    /// Borrows this validated custom domain label as `&[u8]`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.label.as_bytes()
    }
}

impl BoundedStreamWidth {
    /// Validates and constructs a [`BoundedStreamWidth`] enforcing `MIN_KDF_OUTPUT_BYTES..=MAX_KDF_OUTPUT_BYTES` and `checked_mul(8)`.
    pub fn try_new(params: BoundedStreamWidthConstructorParams) -> BoundedStreamWidthTryNewReturn {
        if params.byte_length < MIN_KDF_OUTPUT_BYTES {
            return Err(KdfDeclarationError::OutputWidthBelowMinimum {
                actual_bytes: params.byte_length,
                min_bytes: MIN_KDF_OUTPUT_BYTES,
            });
        }
        let Some(bit_length) = params.byte_length.checked_mul(8_usize) else {
            return Err(KdfDeclarationError::OutputBitLengthOverflow {
                actual_bytes: params.byte_length,
            });
        };
        if params.byte_length > MAX_KDF_OUTPUT_BYTES {
            return Err(KdfDeclarationError::OutputWidthExceedsMaximum {
                actual_bytes: params.byte_length,
                max_bytes: MAX_KDF_OUTPUT_BYTES,
            });
        }
        Ok(Self {
            byte_length: params.byte_length,
            bit_length,
        })
    }

    /// Returns the validated output width in bytes.
    #[must_use]
    pub const fn byte_length(self) -> usize {
        self.byte_length
    }

    /// Returns the prechecked output width in bits (`byte_length * 8`).
    #[must_use]
    pub const fn bit_length(self) -> usize {
        self.bit_length
    }
}

impl KdfOutputWidthDescriptor {
    /// Classifies this output width descriptor onto [`KdfOutputWidthKind`].
    #[must_use]
    pub const fn kind(self) -> KdfOutputWidthKind {
        match self {
            Self::Bits256 => KdfOutputWidthKind::Bits256,
            Self::Bits384 => KdfOutputWidthKind::Bits384,
            Self::Bits512 => KdfOutputWidthKind::Bits512,
            Self::BoundedStream(_) => KdfOutputWidthKind::BoundedStream,
        }
    }

    /// Returns the output width in bytes (`32`, `48`, `64`, or `width.byte_length()`).
    #[must_use]
    pub const fn byte_length(self) -> usize {
        match self {
            Self::Bits256 => KDF_OUTPUT_256_BYTES,
            Self::Bits384 => KDF_OUTPUT_384_BYTES,
            Self::Bits512 => KDF_OUTPUT_512_BYTES,
            Self::BoundedStream(width) => width.byte_length(),
        }
    }

    /// Returns the output width in bits (`256`, `384`, `512`, or `width.bit_length()`).
    #[must_use]
    pub const fn bit_length(self) -> usize {
        match self {
            Self::Bits256 => 256_usize,
            Self::Bits384 => 384_usize,
            Self::Bits512 => 512_usize,
            Self::BoundedStream(width) => width.bit_length(),
        }
    }
}
