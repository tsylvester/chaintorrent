//! Closed domain and envelope-algebra identifier implementations (`EnvelopeFormsDomain` and `EnvelopeAlgebraIdentifier`) for [`super`].

use boundary_wrappers::secret_wrapper::SecretMaterialKind;

use crate::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use crate::key_commitment::DidKeyAgreementSuiteIdentifier;

use super::interface::{
    EnvelopeAlgebraIdentifier, EnvelopeAlgebraIdentifierAdmissionReturn, EnvelopeFormsDomain,
    EnvelopeFormsDomainAdmissionReturn, HPKE_KEM_ID_ML_KEM_1024, HPKE_KEM_ID_MLKEM1024_P384,
    InternalAdmissionReturn,
};
use super::interface_error::EnvelopeFormsError;

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: EnvelopeFormsDomain,
    name: &str,
) -> InternalAdmissionReturn<T> {
    for candidate in all {
        if name_fn(*candidate) == name {
            return Ok(*candidate);
        }
    }
    Err(EnvelopeFormsError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: EnvelopeFormsDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for candidate in all {
        if code_fn(*candidate) == wire_code {
            return Ok(*candidate);
        }
    }
    Err(EnvelopeFormsError::UnknownWireCode { domain, wire_code })
}

impl EnvelopeFormsDomain {
    /// Complete ordered array of all seven closed [`EnvelopeFormsDomain`] variants.
    pub const ALL: [Self; 7] = [
        Self::Domain,
        Self::EnvelopeAlgebra,
        Self::EnvelopePublicKeyForm,
        Self::EnvelopeSecretKeyForm,
        Self::PopStatementForm,
        Self::EnvelopeProductForm,
        Self::WrapCoinsForm,
    ];

    /// Total canonical lowercase snake-case spelling for this closed domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::EnvelopeAlgebra => "envelope_algebra",
            Self::EnvelopePublicKeyForm => "envelope_public_key_form",
            Self::EnvelopeSecretKeyForm => "envelope_secret_key_form",
            Self::PopStatementForm => "pop_statement_form",
            Self::EnvelopeProductForm => "envelope_product_form",
            Self::WrapCoinsForm => "wrap_coins_form",
        }
    }

    /// Admits boundary text into its owning [`EnvelopeFormsDomain`] variant.
    pub fn try_from_name(name: &str) -> EnvelopeFormsDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`) for this domain identifier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::EnvelopeAlgebra => 2,
            Self::EnvelopePublicKeyForm => 3,
            Self::EnvelopeSecretKeyForm => 4,
            Self::PopStatementForm => 5,
            Self::EnvelopeProductForm => 6,
            Self::WrapCoinsForm => 7,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`EnvelopeFormsDomain`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> EnvelopeFormsDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for EnvelopeFormsDomain {
    type Error = EnvelopeFormsError;

    fn try_from(value: &str) -> EnvelopeFormsDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for EnvelopeFormsDomain {
    type Error = EnvelopeFormsError;

    fn try_from(value: u8) -> EnvelopeFormsDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl EnvelopeAlgebraIdentifier {
    /// Complete ordered array of all six closed [`EnvelopeAlgebraIdentifier`] variants.
    pub const ALL: [Self; 6] = [
        Self::ModuleLwe,
        Self::ElGamalBls12_381,
        Self::ElGamalBn254,
        Self::DualModuleLweBls12_381,
        Self::MlKem1024Pairwise,
        Self::MlKem1024P384Pairwise,
    ];

    /// Total canonical lowercase snake-case spelling for this envelope algebra.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ModuleLwe => "module_lwe",
            Self::ElGamalBls12_381 => "elgamal_bls12_381",
            Self::ElGamalBn254 => "elgamal_bn254",
            Self::DualModuleLweBls12_381 => "dual_module_lwe_bls12_381",
            Self::MlKem1024Pairwise => "ml_kem_1024_pairwise",
            Self::MlKem1024P384Pairwise => "ml_kem_1024_p384_pairwise",
        }
    }

    /// Admits boundary text into its owning [`EnvelopeAlgebraIdentifier`] variant.
    pub fn try_from_name(name: &str) -> EnvelopeAlgebraIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            EnvelopeFormsDomain::EnvelopeAlgebra,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ModuleLwe => 1,
            Self::ElGamalBls12_381 => 2,
            Self::ElGamalBn254 => 3,
            Self::DualModuleLweBls12_381 => 4,
            Self::MlKem1024Pairwise => 5,
            Self::MlKem1024P384Pairwise => 6,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`EnvelopeAlgebraIdentifier`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> EnvelopeAlgebraIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            EnvelopeFormsDomain::EnvelopeAlgebra,
            wire_code,
        )
    }

    /// Reports whether this algebra incorporates post-quantum `Module-LWE` or `ML-KEM-1024` lattice algebra.
    #[must_use]
    pub const fn uses_lattice_algebra(self) -> bool {
        match self {
            Self::ModuleLwe
            | Self::DualModuleLweBls12_381
            | Self::MlKem1024Pairwise
            | Self::MlKem1024P384Pairwise => true,
            Self::ElGamalBls12_381 | Self::ElGamalBn254 => false,
        }
    }

    /// Reports whether this algebra incorporates bilinear pairing-curve `ElGamal` algebra.
    #[must_use]
    pub const fn uses_pairing_algebra(self) -> bool {
        match self {
            Self::ElGamalBls12_381 | Self::ElGamalBn254 | Self::DualModuleLweBls12_381 => true,
            Self::ModuleLwe | Self::MlKem1024Pairwise | Self::MlKem1024P384Pairwise => false,
        }
    }

    /// Reports whether this algebra serves recipient credential delivery (`CustodyProtected` secret key).
    #[must_use]
    pub const fn is_recipient_delivery_algebra(self) -> bool {
        match self {
            Self::ModuleLwe
            | Self::ElGamalBls12_381
            | Self::ElGamalBn254
            | Self::DualModuleLweBls12_381 => true,
            Self::MlKem1024Pairwise | Self::MlKem1024P384Pairwise => false,
        }
    }

    /// Reports whether this algebra serves `Q17g` pairwise device-pairing secret sync (`MemoryOnly` `dk_pair` per `IW-05`).
    #[must_use]
    pub const fn is_pairwise_device_pairing_algebra(self) -> bool {
        match self {
            Self::MlKem1024Pairwise | Self::MlKem1024P384Pairwise => true,
            Self::ModuleLwe
            | Self::ElGamalBls12_381
            | Self::ElGamalBn254
            | Self::DualModuleLweBls12_381 => false,
        }
    }

    /// Projects the [`SecretMaterialKind`] required for secret keys of this algebra (`RecipientEnvelopeSecret` vs `IW-05` `EphemeralPairingSecret`).
    #[must_use]
    pub const fn secret_key_material_kind(self) -> SecretMaterialKind {
        match self {
            Self::ModuleLwe
            | Self::ElGamalBls12_381
            | Self::ElGamalBn254
            | Self::DualModuleLweBls12_381 => SecretMaterialKind::RecipientEnvelopeSecret,
            Self::MlKem1024Pairwise | Self::MlKem1024P384Pairwise => {
                SecretMaterialKind::EphemeralPairingSecret
            }
        }
    }

    /// Projects the underlying recipient [`AlgebraicCapabilityChoice`], or `None` for `Q17g` pairwise channels.
    #[must_use]
    pub const fn capability_choice(self) -> Option<AlgebraicCapabilityChoice> {
        match self {
            Self::ModuleLwe => Some(AlgebraicCapabilityChoice::ModuleLweCat5),
            Self::ElGamalBls12_381 => Some(AlgebraicCapabilityChoice::Bls12_381),
            Self::ElGamalBn254 => Some(AlgebraicCapabilityChoice::Bn254),
            Self::DualModuleLweBls12_381 => Some(AlgebraicCapabilityChoice::DualModuleLweBls12_381),
            Self::MlKem1024Pairwise | Self::MlKem1024P384Pairwise => None,
        }
    }

    /// Projects the `W3C Controlled Identifiers v1.0` `keyAgreement` suite representation, or `None` for classical `ElGamal`.
    #[must_use]
    pub const fn did_key_agreement_suite(self) -> Option<DidKeyAgreementSuiteIdentifier> {
        match self {
            Self::ModuleLwe | Self::DualModuleLweBls12_381 => {
                Some(DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026)
            }
            Self::MlKem1024Pairwise | Self::MlKem1024P384Pairwise => {
                Some(DidKeyAgreementSuiteIdentifier::MultikeyMlKem1024)
            }
            Self::ElGamalBls12_381 | Self::ElGamalBn254 => None,
        }
    }

    /// Projects the `draft-ietf-hpke-pq-05` `HPKE` KEM code point for `Q17g` pairwise channels (`0x0042` or `0x0051`), or `None` for recipient delivery algebras.
    #[must_use]
    pub const fn hpke_kem_id(self) -> Option<u16> {
        match self {
            Self::MlKem1024Pairwise => Some(HPKE_KEM_ID_ML_KEM_1024),
            Self::MlKem1024P384Pairwise => Some(HPKE_KEM_ID_MLKEM1024_P384),
            Self::ModuleLwe
            | Self::ElGamalBls12_381
            | Self::ElGamalBn254
            | Self::DualModuleLweBls12_381 => None,
        }
    }

    /// Checks whether `self` is compatible with wrapping `credential_form` (`CR-04`, `IW-05`, `S32`).
    #[must_use]
    pub const fn admits_credential_form(self, credential_form: CredentialForm) -> bool {
        matches!(
            (self, credential_form),
            (Self::ModuleLwe, CredentialForm::C12MpAsset)
                | (
                    Self::ElGamalBls12_381,
                    CredentialForm::BonehBoyenBls12_381Asset
                        | CredentialForm::BonehBoyenBls12_381Entitlement
                )
                | (
                    Self::ElGamalBn254,
                    CredentialForm::BonehBoyenBn254Asset
                        | CredentialForm::BonehBoyenBn254Entitlement
                )
                | (
                    Self::DualModuleLweBls12_381,
                    CredentialForm::AlternativeDDualEntitlement
                )
        )
    }

    /// Maps a [`CredentialForm`] to its unique compatible recipient [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn for_credential_form(credential_form: CredentialForm) -> Self {
        match credential_form {
            CredentialForm::C12MpAsset => Self::ModuleLwe,
            CredentialForm::BonehBoyenBls12_381Asset
            | CredentialForm::BonehBoyenBls12_381Entitlement => Self::ElGamalBls12_381,
            CredentialForm::BonehBoyenBn254Asset | CredentialForm::BonehBoyenBn254Entitlement => {
                Self::ElGamalBn254
            }
            CredentialForm::AlternativeDDualEntitlement => Self::DualModuleLweBls12_381,
        }
    }
}

impl TryFrom<&str> for EnvelopeAlgebraIdentifier {
    type Error = EnvelopeFormsError;

    fn try_from(value: &str) -> EnvelopeAlgebraIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for EnvelopeAlgebraIdentifier {
    type Error = EnvelopeFormsError;

    fn try_from(value: u8) -> EnvelopeAlgebraIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
