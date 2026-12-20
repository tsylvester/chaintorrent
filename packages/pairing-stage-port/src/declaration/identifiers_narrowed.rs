//! `ALL`, canonical spellings, boundary admission, and narrowing/widening methods for [`RecipientDeliverySecretForm`] and [`VerifiedAdmissionSettlementTier`] in [`super`].

use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;

use super::identifiers::admit_closed_name;
use super::interface::{
    PairingDeclarationDomain, PairingStageDeclarationError, RecipientDeliverySecretForm,
    RecipientDeliverySecretFormAdmissionReturn, RecipientDeliverySecretFormReturn,
    VerifiedAdmissionSettlementTier, VerifiedAdmissionSettlementTierAdmissionReturn,
    VerifiedAdmissionSettlementTierReturn,
};

impl RecipientDeliverySecretForm {
    /// All closed [`RecipientDeliverySecretForm`] variants in strictly ascending [`Ord`] and wire-code order (`1, 2, 3, 4, 7`).
    pub const ALL: [Self; 5] = [
        Self::ModuleLweCat5,
        Self::ElGamalBls12_381,
        Self::ElGamalBn254,
        Self::AlternativeDDual,
        Self::ModuleLweCat3,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ModuleLweCat5 => "recipient_secret_module_lwe_cat5",
            Self::ElGamalBls12_381 => "recipient_secret_elgamal_bls12_381",
            Self::ElGamalBn254 => "recipient_secret_elgamal_bn254",
            Self::AlternativeDDual => "recipient_secret_alternative_d_dual",
            Self::ModuleLweCat3 => "recipient_secret_module_lwe_cat3",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingDeclarationDomain::RecipientSecretForm`].
    pub fn try_from_name(name: &str) -> RecipientDeliverySecretFormAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingDeclarationDomain::RecipientSecretForm,
            name,
        )
    }

    /// Widens `self` infallibly onto its `CustodyProtected` [`EnvelopeSecretKeyFormDescriptor`].
    #[must_use]
    pub const fn into_envelope_secret_key_form(self) -> EnvelopeSecretKeyFormDescriptor {
        match self {
            Self::ModuleLweCat5 => EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
            Self::ElGamalBls12_381 => EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
            Self::ElGamalBn254 => EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient,
            Self::AlternativeDDual => EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient,
            Self::ModuleLweCat3 => EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient,
        }
    }

    /// Projects the corresponding [`AlgebraicCapabilityChoice`].
    #[must_use]
    pub const fn capability_choice(self) -> AlgebraicCapabilityChoice {
        match self {
            Self::ModuleLweCat5 => AlgebraicCapabilityChoice::ModuleLweCat5,
            Self::ElGamalBls12_381 => AlgebraicCapabilityChoice::Bls12_381,
            Self::ElGamalBn254 => AlgebraicCapabilityChoice::Bn254,
            Self::AlternativeDDual => AlgebraicCapabilityChoice::DualModuleLweBls12_381,
            Self::ModuleLweCat3 => AlgebraicCapabilityChoice::ModuleLweCat3,
        }
    }

    /// Returns `true` when `credential_form.capability_choice()` matches `self.capability_choice()`.
    #[must_use]
    pub const fn admits_credential_form(self, credential_form: CredentialForm) -> bool {
        match (
            self.capability_choice(),
            credential_form.capability_choice(),
        ) {
            (
                AlgebraicCapabilityChoice::ModuleLweCat5,
                AlgebraicCapabilityChoice::ModuleLweCat5,
            )
            | (AlgebraicCapabilityChoice::Bls12_381, AlgebraicCapabilityChoice::Bls12_381)
            | (AlgebraicCapabilityChoice::Bn254, AlgebraicCapabilityChoice::Bn254)
            | (
                AlgebraicCapabilityChoice::DualModuleLweBls12_381,
                AlgebraicCapabilityChoice::DualModuleLweBls12_381,
            )
            | (
                AlgebraicCapabilityChoice::ModuleLweCat3,
                AlgebraicCapabilityChoice::ModuleLweCat3,
            ) => true,
            (
                AlgebraicCapabilityChoice::ModuleLweCat5,
                AlgebraicCapabilityChoice::Bls12_381
                | AlgebraicCapabilityChoice::Bn254
                | AlgebraicCapabilityChoice::DualModuleLweBls12_381
                | AlgebraicCapabilityChoice::ModuleLweCat3,
            )
            | (
                AlgebraicCapabilityChoice::Bls12_381,
                AlgebraicCapabilityChoice::ModuleLweCat5
                | AlgebraicCapabilityChoice::Bn254
                | AlgebraicCapabilityChoice::DualModuleLweBls12_381
                | AlgebraicCapabilityChoice::ModuleLweCat3,
            )
            | (
                AlgebraicCapabilityChoice::Bn254,
                AlgebraicCapabilityChoice::ModuleLweCat5
                | AlgebraicCapabilityChoice::Bls12_381
                | AlgebraicCapabilityChoice::DualModuleLweBls12_381
                | AlgebraicCapabilityChoice::ModuleLweCat3,
            )
            | (
                AlgebraicCapabilityChoice::DualModuleLweBls12_381,
                AlgebraicCapabilityChoice::ModuleLweCat5
                | AlgebraicCapabilityChoice::Bls12_381
                | AlgebraicCapabilityChoice::Bn254
                | AlgebraicCapabilityChoice::ModuleLweCat3,
            )
            | (
                AlgebraicCapabilityChoice::ModuleLweCat3,
                AlgebraicCapabilityChoice::ModuleLweCat5
                | AlgebraicCapabilityChoice::Bls12_381
                | AlgebraicCapabilityChoice::Bn254
                | AlgebraicCapabilityChoice::DualModuleLweBls12_381,
            ) => false,
        }
    }

    /// Narrows a `CustodyProtected` recipient [`EnvelopeSecretKeyFormDescriptor`], refusing `MemoryOnly` pairwise `dk_pair` forms.
    pub fn try_from_envelope_secret_key_form(
        form: EnvelopeSecretKeyFormDescriptor,
    ) -> RecipientDeliverySecretFormReturn {
        match form {
            EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient => Ok(Self::ModuleLweCat5),
            EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient => {
                Ok(Self::ElGamalBls12_381)
            }
            EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient => Ok(Self::ElGamalBn254),
            EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient => {
                Ok(Self::AlternativeDDual)
            }
            EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient => Ok(Self::ModuleLweCat3),
            EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral
            | EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => Err(
                PairingStageDeclarationError::PairwiseEphemeralKeyForbiddenInSyncBundle {
                    actual_form: form,
                },
            ),
        }
    }
}

impl TryFrom<&str> for RecipientDeliverySecretForm {
    type Error = PairingStageDeclarationError;

    fn try_from(value: &str) -> RecipientDeliverySecretFormAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl VerifiedAdmissionSettlementTier {
    /// All closed [`VerifiedAdmissionSettlementTier`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 3] = [Self::Soft, Self::Hard, Self::Settled];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Soft => "soft",
            Self::Hard => "hard",
            Self::Settled => "settled",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingDeclarationDomain::SettlementTier`].
    pub fn try_from_name(name: &str) -> VerifiedAdmissionSettlementTierAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingDeclarationDomain::SettlementTier,
            name,
        )
    }

    /// Widens `self` infallibly onto [`SettlementTierIdentifier`].
    #[must_use]
    pub const fn into_settlement_tier(self) -> SettlementTierIdentifier {
        match self {
            Self::Soft => SettlementTierIdentifier::Soft,
            Self::Hard => SettlementTierIdentifier::Hard,
            Self::Settled => SettlementTierIdentifier::Settled,
        }
    }

    /// Narrows a confirmed [`SettlementTierIdentifier`], refusing unconfirmed `Included`.
    pub fn try_from_settlement_tier(
        tier: SettlementTierIdentifier,
    ) -> VerifiedAdmissionSettlementTierReturn {
        match tier {
            SettlementTierIdentifier::Soft => Ok(Self::Soft),
            SettlementTierIdentifier::Hard => Ok(Self::Hard),
            SettlementTierIdentifier::Settled => Ok(Self::Settled),
            SettlementTierIdentifier::Included => Err(
                PairingStageDeclarationError::UnverifiedAdmissionSettlementTier {
                    actual_tier: SettlementTierIdentifier::Included,
                },
            ),
        }
    }
}

impl TryFrom<&str> for VerifiedAdmissionSettlementTier {
    type Error = PairingStageDeclarationError;

    fn try_from(value: &str) -> VerifiedAdmissionSettlementTierAdmissionReturn {
        Self::try_from_name(value)
    }
}
