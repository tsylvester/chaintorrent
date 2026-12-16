//! Closed unit-variant identifier `ALL`, `name`, `wire_code`, `try_from_name`, `try_from_wire_code`, and `KdfIdentifier` suite/wrap/capability implementations for [`super`].

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};

use super::interface::{
    KdfDeclarationDomain, KdfDeclarationDomainAdmissionReturn, KdfDeclarationError,
    KdfDomainProfile, KdfDomainProfileAdmissionReturn, KdfIdentifier, KdfIdentifierAdmissionReturn,
    KdfInputSlot, KdfInputSlotAdmissionReturn, KdfOperationMode, KdfOperationModeAdmissionReturn,
};
use super::interface_forms_and_error::InternalAdmissionReturn;

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: KdfDeclarationDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for &variant in all {
        if name_of(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(KdfDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: KdfDeclarationDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for &variant in all {
        if code_of(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(KdfDeclarationError::UnknownWireCode { domain, wire_code })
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
            type Error = KdfDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = KdfDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

pub(super) use impl_closed_identifier_admissions;

impl KdfDeclarationDomain {
    /// Complete ordered array of all thirteen closed [`KdfDeclarationDomain`] variants.
    pub const ALL: [Self; 13] = [
        Self::Domain,
        Self::Member,
        Self::OperationMode,
        Self::InputSlot,
        Self::DomainProfile,
        Self::OutputWidthKind,
        Self::KeyInputKind,
        Self::ContextKind,
        Self::OutputKind,
        Self::Finality,
        Self::CrashRepetition,
        Self::CrossSlotRelation,
        Self::InheritedProperty,
    ];

    /// Total canonical lowercase snake-case spelling for this domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Member => "member",
            Self::OperationMode => "operation_mode",
            Self::InputSlot => "input_slot",
            Self::DomainProfile => "domain_profile",
            Self::OutputWidthKind => "output_width_kind",
            Self::KeyInputKind => "key_input_kind",
            Self::ContextKind => "context_kind",
            Self::OutputKind => "output_kind",
            Self::Finality => "finality",
            Self::CrashRepetition => "crash_repetition",
            Self::CrossSlotRelation => "cross_slot_relation",
            Self::InheritedProperty => "inherited_property",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=13_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::Member => 2_u8,
            Self::OperationMode => 3_u8,
            Self::InputSlot => 4_u8,
            Self::DomainProfile => 5_u8,
            Self::OutputWidthKind => 6_u8,
            Self::KeyInputKind => 7_u8,
            Self::ContextKind => 8_u8,
            Self::OutputKind => 9_u8,
            Self::Finality => 10_u8,
            Self::CrashRepetition => 11_u8,
            Self::CrossSlotRelation => 12_u8,
            Self::InheritedProperty => 13_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    KdfDeclarationDomain,
    KdfDeclarationDomainAdmissionReturn,
    KdfDeclarationDomain::Domain
);

impl KdfIdentifier {
    /// Complete ordered array of both closed [`KdfIdentifier`] variants.
    pub const ALL: [Self; 2] = [Self::Kmac256, Self::Blake3Keyed];

    /// Total canonical lowercase snake-case spelling for this KDF member.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Kmac256 => "kmac256",
            Self::Blake3Keyed => "blake3_keyed",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Kmac256 => 1_u8,
            Self::Blake3Keyed => 2_u8,
        }
    }

    /// Bijective projection onto [`SuiteKdfIdentifier`] from [`protocol_products::compatibility_suite`].
    #[must_use]
    pub const fn to_suite_kdf_identifier(self) -> SuiteKdfIdentifier {
        match self {
            Self::Kmac256 => SuiteKdfIdentifier::Kmac256,
            Self::Blake3Keyed => SuiteKdfIdentifier::Blake3Keyed,
        }
    }

    /// Bijective inverse conversion from [`SuiteKdfIdentifier`].
    #[must_use]
    pub const fn from_suite_kdf_identifier(suite_kdf: SuiteKdfIdentifier) -> Self {
        match suite_kdf {
            SuiteKdfIdentifier::Kmac256 => Self::Kmac256,
            SuiteKdfIdentifier::Blake3Keyed => Self::Blake3Keyed,
        }
    }

    /// Bijective projection onto [`SidecarWrapSuiteIdentifier`] from [`protocol_products::capsule_and_key_forms`].
    #[must_use]
    pub const fn to_sidecar_wrap_suite(self) -> SidecarWrapSuiteIdentifier {
        match self {
            Self::Kmac256 => SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            Self::Blake3Keyed => SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        }
    }

    /// Bijective inverse conversion from [`SidecarWrapSuiteIdentifier`].
    #[must_use]
    pub const fn from_sidecar_wrap_suite(wrap_suite: SidecarWrapSuiteIdentifier) -> Self {
        match wrap_suite {
            SidecarWrapSuiteIdentifier::Kmac256OptionH1 => Self::Kmac256,
            SidecarWrapSuiteIdentifier::Blake3KeyedClassical => Self::Blake3Keyed,
        }
    }

    /// Delegates Option H1 post-quantum capability classification to [`SuiteKdfIdentifier::is_option_h1_post_quantum_capable`].
    #[must_use]
    pub const fn is_post_quantum_capable(self) -> bool {
        self.to_suite_kdf_identifier()
            .is_option_h1_post_quantum_capable()
    }

    /// Admits both [`KdfOperationMode`] variants on `Kmac256` and confines `DualPrfCombine` strictly away from `Blake3Keyed`.
    #[must_use]
    pub const fn admits_operation_mode(self, mode: KdfOperationMode) -> bool {
        match self {
            Self::Kmac256 => match mode {
                KdfOperationMode::DomainSeparatedDerivation | KdfOperationMode::DualPrfCombine => {
                    true
                }
            },
            Self::Blake3Keyed => match mode {
                KdfOperationMode::DomainSeparatedDerivation => true,
                KdfOperationMode::DualPrfCombine => false,
            },
        }
    }

    /// Delegates algebraic-capability eligibility to [`SuiteKdfIdentifier::admits_capability_choice`].
    #[must_use]
    pub const fn admits_capability_choice(
        self,
        capability_choice: AlgebraicCapabilityChoice,
    ) -> bool {
        self.to_suite_kdf_identifier()
            .admits_capability_choice(capability_choice)
    }

    /// Delegates credential-form eligibility to [`SidecarWrapSuiteIdentifier::admits_credential_form`].
    #[must_use]
    pub const fn admits_credential_form(self, credential_form: CredentialForm) -> bool {
        self.to_sidecar_wrap_suite()
            .admits_credential_form(credential_form)
    }
}

impl_closed_identifier_admissions!(
    KdfIdentifier,
    KdfIdentifierAdmissionReturn,
    KdfDeclarationDomain::Member
);

impl KdfOperationMode {
    /// Complete ordered array of both closed [`KdfOperationMode`] variants.
    pub const ALL: [Self; 2] = [Self::DomainSeparatedDerivation, Self::DualPrfCombine];

    /// Total canonical lowercase snake-case spelling for this operation mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DomainSeparatedDerivation => "domain_separated_derivation",
            Self::DualPrfCombine => "dual_prf_combine",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DomainSeparatedDerivation => 1_u8,
            Self::DualPrfCombine => 2_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    KdfOperationMode,
    KdfOperationModeAdmissionReturn,
    KdfDeclarationDomain::OperationMode
);

impl KdfInputSlot {
    /// Complete ordered array of all three closed [`KdfInputSlot`] variants.
    pub const ALL: [Self; 3] = [
        Self::PrimaryKey,
        Self::SecondaryKey,
        Self::DerivationContext,
    ];

    /// Total canonical lowercase snake-case spelling for this input slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PrimaryKey => "primary_key",
            Self::SecondaryKey => "secondary_key",
            Self::DerivationContext => "derivation_context",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PrimaryKey => 1_u8,
            Self::SecondaryKey => 2_u8,
            Self::DerivationContext => 3_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    KdfInputSlot,
    KdfInputSlotAdmissionReturn,
    KdfDeclarationDomain::InputSlot
);

impl KdfDomainProfile {
    /// Complete ordered array of all seventeen closed [`KdfDomainProfile`] variants.
    pub const ALL: [Self; 17] = [
        Self::PublisherRoot,
        Self::AssetSeed,
        Self::ParameterSetIssuanceSeed,
        Self::ParameterSetPublicCoins,
        Self::PieceGroupCapsuleCoins,
        Self::PublisherPieceGroupKey,
        Self::KemEncapsulatedKey,
        Self::AlternativeDDualKem,
        Self::SidecarWrappingMask,
        Self::PlaintextRootVerificationKey,
        Self::HolderCustodySubkey,
        Self::PairingKemHedgeSeed,
        Self::Q17gHybridKem,
        Self::Q17gEnvelopeWrapKey,
        Self::EnvelopeStreamMask,
        Self::CustomDerivationLabel,
        Self::CustomDualPrfLabel,
    ];

    /// Total canonical lowercase snake-case spelling for this domain profile.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublisherRoot => "publisher_root",
            Self::AssetSeed => "asset_seed",
            Self::ParameterSetIssuanceSeed => "parameter_set_issuance_seed",
            Self::ParameterSetPublicCoins => "parameter_set_public_coins",
            Self::PieceGroupCapsuleCoins => "piece_group_capsule_coins",
            Self::PublisherPieceGroupKey => "publisher_piece_group_key",
            Self::KemEncapsulatedKey => "kem_encapsulated_key",
            Self::AlternativeDDualKem => "alternative_d_dual_kem",
            Self::SidecarWrappingMask => "sidecar_wrapping_mask",
            Self::PlaintextRootVerificationKey => "plaintext_root_verification_key",
            Self::HolderCustodySubkey => "holder_custody_subkey",
            Self::PairingKemHedgeSeed => "pairing_kem_hedge_seed",
            Self::Q17gHybridKem => "q17g_hybrid_kem",
            Self::Q17gEnvelopeWrapKey => "q17g_envelope_wrap_key",
            Self::EnvelopeStreamMask => "envelope_stream_mask",
            Self::CustomDerivationLabel => "custom_derivation_label",
            Self::CustomDualPrfLabel => "custom_dual_prf_label",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=17_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PublisherRoot => 1_u8,
            Self::AssetSeed => 2_u8,
            Self::ParameterSetIssuanceSeed => 3_u8,
            Self::ParameterSetPublicCoins => 4_u8,
            Self::PieceGroupCapsuleCoins => 5_u8,
            Self::PublisherPieceGroupKey => 6_u8,
            Self::KemEncapsulatedKey => 7_u8,
            Self::AlternativeDDualKem => 8_u8,
            Self::SidecarWrappingMask => 9_u8,
            Self::PlaintextRootVerificationKey => 10_u8,
            Self::HolderCustodySubkey => 11_u8,
            Self::PairingKemHedgeSeed => 12_u8,
            Self::Q17gHybridKem => 13_u8,
            Self::Q17gEnvelopeWrapKey => 14_u8,
            Self::EnvelopeStreamMask => 15_u8,
            Self::CustomDerivationLabel => 16_u8,
            Self::CustomDualPrfLabel => 17_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    KdfDomainProfile,
    KdfDomainProfileAdmissionReturn,
    KdfDeclarationDomain::DomainProfile
);
