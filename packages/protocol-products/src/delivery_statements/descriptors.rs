//! Closed bounded [`DeliveryStatementFormDescriptor`] projections, purpose gating, form resolution, and `EvmAbiCodec` `FieldFrameSchema` construction.

use canonical_codec::field_frame::{
    ByteLengthBounds, FieldDescriptor, FieldFrameSchema, FieldFrameSchemaConstructorParams,
};

use crate::credential_forms::{AlgebraicCapabilityChoice, CredentialForm, IdentityScope};

use super::identifiers::{admit_by_name, admit_by_u8_wire_code};
use super::interface::{
    DeliveryFormSchemaReturn, DeliveryProofFormDescriptor, DeliveryPurpose,
    DeliveryStatementFormDescriptor, DeliveryStatementFormDescriptorAdmissionReturn,
    DeliveryStatementFormResolveReturn, DeliveryStatementVersion, DeliveryStatementsDomain,
    VerifierForm,
};
use super::interface_error::DeliveryStatementsError;

use crate::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
};

pub(super) fn build_schema(
    descriptors: Vec<FieldDescriptor>,
    max_encoded_bytes: usize,
) -> DeliveryFormSchemaReturn {
    FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors,
        max_encoded_bytes,
    })
    .map_err(DeliveryStatementsError::CanonicalCodec)
}

pub(super) const fn fixed_bytes_descriptor(exact_bytes: usize) -> FieldDescriptor {
    FieldDescriptor::Bytes(ByteLengthBounds {
        min_bytes: exact_bytes,
        max_bytes: exact_bytes,
    })
}

pub(super) const fn bounded_bytes_descriptor(
    min_bytes: usize,
    max_bytes: usize,
) -> FieldDescriptor {
    FieldDescriptor::Bytes(ByteLengthBounds {
        min_bytes,
        max_bytes,
    })
}

impl DeliveryStatementFormDescriptor {
    /// Complete ordered array of all `16` closed [`DeliveryStatementFormDescriptor`] variants.
    pub const ALL: [Self; 16] = [
        Self::ChainedSchnorrBls12_381AssetMint,
        Self::ChainedSchnorrBls12_381AssetTransfer,
        Self::ChainedSchnorrBls12_381EntitlementMint,
        Self::ChainedSchnorrBls12_381EntitlementTransfer,
        Self::ChainedSchnorrBn254AssetMint,
        Self::ChainedSchnorrBn254AssetTransfer,
        Self::ChainedSchnorrBn254EntitlementMint,
        Self::ChainedSchnorrBn254EntitlementTransfer,
        Self::UnchainedLnp22Cat5RegimeBAsset,
        Self::UnchainedLnp22Cat5RegimeAAsset,
        Self::AlternativeDConjunctiveRegimeBMint,
        Self::AlternativeDConjunctiveRegimeBTransfer,
        Self::AlternativeDConjunctiveRegimeAMint,
        Self::AlternativeDConjunctiveRegimeATransfer,
        Self::UnchainedLnp22Cat3RegimeBAsset,
        Self::UnchainedLnp22Cat3RegimeAAsset,
    ];

    /// Total canonical lowercase snake-case spelling (`"delivery_statement_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ChainedSchnorrBls12_381AssetMint => {
                "delivery_statement_chained_schnorr_bls12_381_asset_mint"
            }
            Self::ChainedSchnorrBls12_381AssetTransfer => {
                "delivery_statement_chained_schnorr_bls12_381_asset_transfer"
            }
            Self::ChainedSchnorrBls12_381EntitlementMint => {
                "delivery_statement_chained_schnorr_bls12_381_entitlement_mint"
            }
            Self::ChainedSchnorrBls12_381EntitlementTransfer => {
                "delivery_statement_chained_schnorr_bls12_381_entitlement_transfer"
            }
            Self::ChainedSchnorrBn254AssetMint => {
                "delivery_statement_chained_schnorr_bn254_asset_mint"
            }
            Self::ChainedSchnorrBn254AssetTransfer => {
                "delivery_statement_chained_schnorr_bn254_asset_transfer"
            }
            Self::ChainedSchnorrBn254EntitlementMint => {
                "delivery_statement_chained_schnorr_bn254_entitlement_mint"
            }
            Self::ChainedSchnorrBn254EntitlementTransfer => {
                "delivery_statement_chained_schnorr_bn254_entitlement_transfer"
            }
            Self::UnchainedLnp22Cat5RegimeBAsset => {
                "delivery_statement_unchained_lnp22_cat5_regime_b_asset"
            }
            Self::UnchainedLnp22Cat5RegimeAAsset => {
                "delivery_statement_unchained_lnp22_cat5_regime_a_asset"
            }
            Self::AlternativeDConjunctiveRegimeBMint => {
                "delivery_statement_alternative_d_conjunctive_regime_b_mint"
            }
            Self::AlternativeDConjunctiveRegimeBTransfer => {
                "delivery_statement_alternative_d_conjunctive_regime_b_transfer"
            }
            Self::AlternativeDConjunctiveRegimeAMint => {
                "delivery_statement_alternative_d_conjunctive_regime_a_mint"
            }
            Self::AlternativeDConjunctiveRegimeATransfer => {
                "delivery_statement_alternative_d_conjunctive_regime_a_transfer"
            }
            Self::UnchainedLnp22Cat3RegimeBAsset => {
                "delivery_statement_unchained_lnp22_cat3_regime_b_asset"
            }
            Self::UnchainedLnp22Cat3RegimeAAsset => {
                "delivery_statement_unchained_lnp22_cat3_regime_a_asset"
            }
        }
    }

    /// Admits boundary text into [`DeliveryStatementFormDescriptor`].
    pub fn try_from_name(name: &str) -> DeliveryStatementFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStatementsDomain::DeliveryStatementForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=16_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ChainedSchnorrBls12_381AssetMint => 1,
            Self::ChainedSchnorrBls12_381AssetTransfer => 2,
            Self::ChainedSchnorrBls12_381EntitlementMint => 3,
            Self::ChainedSchnorrBls12_381EntitlementTransfer => 4,
            Self::ChainedSchnorrBn254AssetMint => 5,
            Self::ChainedSchnorrBn254AssetTransfer => 6,
            Self::ChainedSchnorrBn254EntitlementMint => 7,
            Self::ChainedSchnorrBn254EntitlementTransfer => 8,
            Self::UnchainedLnp22Cat5RegimeBAsset => 9,
            Self::UnchainedLnp22Cat5RegimeAAsset => 10,
            Self::AlternativeDConjunctiveRegimeBMint => 11,
            Self::AlternativeDConjunctiveRegimeBTransfer => 12,
            Self::AlternativeDConjunctiveRegimeAMint => 13,
            Self::AlternativeDConjunctiveRegimeATransfer => 14,
            Self::UnchainedLnp22Cat3RegimeBAsset => 15,
            Self::UnchainedLnp22Cat3RegimeAAsset => 16,
        }
    }

    /// Admits a boundary `u8` wire code into [`DeliveryStatementFormDescriptor`].
    pub fn try_from_wire_code(wire_code: u8) -> DeliveryStatementFormDescriptorAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeliveryStatementsDomain::DeliveryStatementForm,
            wire_code,
        )
    }

    /// Projects [`DeliveryStatementVersion`].
    #[must_use]
    pub const fn statement_version(self) -> DeliveryStatementVersion {
        self.verifier_form().statement_version()
    }

    /// Projects [`VerifierForm`].
    #[must_use]
    pub const fn verifier_form(self) -> VerifierForm {
        match self {
            Self::ChainedSchnorrBls12_381AssetMint
            | Self::ChainedSchnorrBls12_381AssetTransfer
            | Self::ChainedSchnorrBls12_381EntitlementMint
            | Self::ChainedSchnorrBls12_381EntitlementTransfer => VerifierForm::SchnorrG2Direct,
            Self::ChainedSchnorrBn254AssetMint
            | Self::ChainedSchnorrBn254AssetTransfer
            | Self::ChainedSchnorrBn254EntitlementMint
            | Self::ChainedSchnorrBn254EntitlementTransfer => {
                VerifierForm::SchnorrBn254G2FirstMessage
            }
            Self::UnchainedLnp22Cat5RegimeBAsset => VerifierForm::Lnp22VeCat5RegimeB,
            Self::UnchainedLnp22Cat5RegimeAAsset => VerifierForm::Lnp22VeCat5RegimeA,
            Self::UnchainedLnp22Cat3RegimeBAsset => VerifierForm::Lnp22VeCat3RegimeB,
            Self::UnchainedLnp22Cat3RegimeAAsset => VerifierForm::Lnp22VeCat3RegimeA,
            Self::AlternativeDConjunctiveRegimeBMint
            | Self::AlternativeDConjunctiveRegimeBTransfer => {
                VerifierForm::AlternativeDConjunctiveRegimeB
            }
            Self::AlternativeDConjunctiveRegimeAMint
            | Self::AlternativeDConjunctiveRegimeATransfer => {
                VerifierForm::AlternativeDConjunctiveRegimeA
            }
        }
    }

    /// Projects [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(self) -> CredentialForm {
        match self {
            Self::ChainedSchnorrBls12_381AssetMint | Self::ChainedSchnorrBls12_381AssetTransfer => {
                CredentialForm::BonehBoyenBls12_381Asset
            }
            Self::ChainedSchnorrBls12_381EntitlementMint
            | Self::ChainedSchnorrBls12_381EntitlementTransfer => {
                CredentialForm::BonehBoyenBls12_381Entitlement
            }
            Self::ChainedSchnorrBn254AssetMint | Self::ChainedSchnorrBn254AssetTransfer => {
                CredentialForm::BonehBoyenBn254Asset
            }
            Self::ChainedSchnorrBn254EntitlementMint
            | Self::ChainedSchnorrBn254EntitlementTransfer => {
                CredentialForm::BonehBoyenBn254Entitlement
            }
            Self::UnchainedLnp22Cat5RegimeBAsset | Self::UnchainedLnp22Cat5RegimeAAsset => {
                CredentialForm::C12MpCat5Asset
            }
            Self::UnchainedLnp22Cat3RegimeBAsset | Self::UnchainedLnp22Cat3RegimeAAsset => {
                CredentialForm::C12MpCat3Asset
            }
            Self::AlternativeDConjunctiveRegimeBMint
            | Self::AlternativeDConjunctiveRegimeBTransfer
            | Self::AlternativeDConjunctiveRegimeAMint
            | Self::AlternativeDConjunctiveRegimeATransfer => {
                CredentialForm::AlternativeDDualEntitlement
            }
        }
    }

    /// Projects [`AlgebraicCapabilityChoice`].
    #[must_use]
    pub const fn capability_choice(self) -> AlgebraicCapabilityChoice {
        self.credential_form().capability_choice()
    }

    /// Projects [`IdentityScope`].
    #[must_use]
    pub const fn identity_scope(self) -> IdentityScope {
        self.credential_form().identity_scope()
    }

    /// Projects [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(self) -> EnvelopeAlgebraIdentifier {
        self.verifier_form().envelope_algebra()
    }

    /// Projects the embedded recipient/author [`EnvelopePublicKeyFormDescriptor`].
    #[must_use]
    pub const fn recipient_public_key_form(self) -> EnvelopePublicKeyFormDescriptor {
        EnvelopePublicKeyFormDescriptor::from_algebra(self.envelope_algebra())
    }

    /// Projects the embedded wrapped-credential [`EnvelopeProductFormDescriptor`].
    #[must_use]
    pub const fn envelope_form(self) -> EnvelopeProductFormDescriptor {
        EnvelopeProductFormDescriptor::from_credential_form(self.credential_form())
    }

    /// Returns `true` when this statement form embeds `author_pk`, `previous_envelope_digest`, and `previous_envelope` (`E_o`).
    #[must_use]
    pub const fn chains_previous_envelope(self) -> bool {
        match self {
            Self::ChainedSchnorrBls12_381AssetTransfer
            | Self::ChainedSchnorrBls12_381EntitlementTransfer
            | Self::ChainedSchnorrBn254AssetTransfer
            | Self::ChainedSchnorrBn254EntitlementTransfer
            | Self::AlternativeDConjunctiveRegimeBTransfer
            | Self::AlternativeDConjunctiveRegimeATransfer => true,
            Self::ChainedSchnorrBls12_381AssetMint
            | Self::ChainedSchnorrBls12_381EntitlementMint
            | Self::ChainedSchnorrBn254AssetMint
            | Self::ChainedSchnorrBn254EntitlementMint
            | Self::UnchainedLnp22Cat5RegimeBAsset
            | Self::UnchainedLnp22Cat5RegimeAAsset
            | Self::UnchainedLnp22Cat3RegimeBAsset
            | Self::UnchainedLnp22Cat3RegimeAAsset
            | Self::AlternativeDConjunctiveRegimeBMint
            | Self::AlternativeDConjunctiveRegimeAMint => false,
        }
    }

    /// Returns `true` when this statement form carries `Bytes64(shared_t3_context_digest)` (`S32@v2`).
    #[must_use]
    pub const fn carries_shared_t3_context_digest(self) -> bool {
        match self {
            Self::AlternativeDConjunctiveRegimeBMint
            | Self::AlternativeDConjunctiveRegimeBTransfer
            | Self::AlternativeDConjunctiveRegimeAMint
            | Self::AlternativeDConjunctiveRegimeATransfer => true,
            Self::ChainedSchnorrBls12_381AssetMint
            | Self::ChainedSchnorrBls12_381AssetTransfer
            | Self::ChainedSchnorrBls12_381EntitlementMint
            | Self::ChainedSchnorrBls12_381EntitlementTransfer
            | Self::ChainedSchnorrBn254AssetMint
            | Self::ChainedSchnorrBn254AssetTransfer
            | Self::ChainedSchnorrBn254EntitlementMint
            | Self::ChainedSchnorrBn254EntitlementTransfer
            | Self::UnchainedLnp22Cat5RegimeBAsset
            | Self::UnchainedLnp22Cat5RegimeAAsset
            | Self::UnchainedLnp22Cat3RegimeBAsset
            | Self::UnchainedLnp22Cat3RegimeAAsset => false,
        }
    }

    /// Projects the unique companion [`DeliveryProofFormDescriptor`] required by relational verification.
    #[must_use]
    pub const fn expected_proof_form(self) -> DeliveryProofFormDescriptor {
        match self {
            Self::ChainedSchnorrBls12_381AssetMint
            | Self::ChainedSchnorrBls12_381EntitlementMint => {
                DeliveryProofFormDescriptor::SchnorrG2DirectMint
            }
            Self::ChainedSchnorrBls12_381AssetTransfer
            | Self::ChainedSchnorrBls12_381EntitlementTransfer => {
                DeliveryProofFormDescriptor::SchnorrG2DirectTransfer
            }
            Self::ChainedSchnorrBn254AssetMint | Self::ChainedSchnorrBn254EntitlementMint => {
                DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint
            }
            Self::ChainedSchnorrBn254AssetTransfer
            | Self::ChainedSchnorrBn254EntitlementTransfer => {
                DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer
            }
            Self::UnchainedLnp22Cat5RegimeBAsset => DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
            Self::UnchainedLnp22Cat5RegimeAAsset => DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA,
            Self::UnchainedLnp22Cat3RegimeBAsset => DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB,
            Self::UnchainedLnp22Cat3RegimeAAsset => DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA,
            Self::AlternativeDConjunctiveRegimeBMint => {
                DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint
            }
            Self::AlternativeDConjunctiveRegimeBTransfer => {
                DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
            }
            Self::AlternativeDConjunctiveRegimeAMint => {
                DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint
            }
            Self::AlternativeDConjunctiveRegimeATransfer => {
                DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer
            }
        }
    }

    /// Checks whether `purpose` is admitted by this statement form's relation mode and [`IdentityScope`].
    #[must_use]
    pub const fn admits_purpose(self, purpose: DeliveryPurpose) -> bool {
        match self {
            Self::ChainedSchnorrBls12_381AssetMint
            | Self::ChainedSchnorrBls12_381EntitlementMint
            | Self::ChainedSchnorrBn254AssetMint
            | Self::ChainedSchnorrBn254EntitlementMint
            | Self::AlternativeDConjunctiveRegimeBMint
            | Self::AlternativeDConjunctiveRegimeAMint => match purpose {
                DeliveryPurpose::Mint | DeliveryPurpose::Replacement => true,
                DeliveryPurpose::Resale | DeliveryPurpose::Grant => false,
            },
            Self::ChainedSchnorrBls12_381AssetTransfer | Self::ChainedSchnorrBn254AssetTransfer => {
                match purpose {
                    DeliveryPurpose::Resale | DeliveryPurpose::Grant => true,
                    DeliveryPurpose::Mint | DeliveryPurpose::Replacement => false,
                }
            }
            Self::ChainedSchnorrBls12_381EntitlementTransfer
            | Self::ChainedSchnorrBn254EntitlementTransfer
            | Self::AlternativeDConjunctiveRegimeBTransfer
            | Self::AlternativeDConjunctiveRegimeATransfer => match purpose {
                DeliveryPurpose::Resale => true,
                DeliveryPurpose::Mint | DeliveryPurpose::Grant | DeliveryPurpose::Replacement => {
                    false
                }
            },
            Self::UnchainedLnp22Cat5RegimeBAsset
            | Self::UnchainedLnp22Cat5RegimeAAsset
            | Self::UnchainedLnp22Cat3RegimeBAsset
            | Self::UnchainedLnp22Cat3RegimeAAsset => match purpose {
                DeliveryPurpose::Mint
                | DeliveryPurpose::Resale
                | DeliveryPurpose::Grant
                | DeliveryPurpose::Replacement => true,
            },
        }
    }

    /// Resolves `(verifier_form, credential_form, purpose)` into its unique [`DeliveryStatementFormDescriptor`].
    pub fn resolve(
        verifier_form: VerifierForm,
        credential_form: CredentialForm,
        purpose: DeliveryPurpose,
    ) -> DeliveryStatementFormResolveReturn {
        if !verifier_form.admits_credential_form(credential_form) {
            return Err(
                DeliveryStatementsError::IncompatibleCredentialFormForVerifier {
                    verifier_form,
                    credential_form,
                },
            );
        }
        if purpose == DeliveryPurpose::Grant && !credential_form.admits_holder_assisted_grant() {
            return Err(
                DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope {
                    credential_form,
                    identity_scope: credential_form.identity_scope(),
                },
            );
        }
        let chains = purpose.chains_previous_envelope_in_schnorr();
        match (verifier_form, credential_form, chains) {
            (VerifierForm::SchnorrG2Direct, CredentialForm::BonehBoyenBls12_381Asset, false) => {
                Ok(Self::ChainedSchnorrBls12_381AssetMint)
            }
            (VerifierForm::SchnorrG2Direct, CredentialForm::BonehBoyenBls12_381Asset, true) => {
                Ok(Self::ChainedSchnorrBls12_381AssetTransfer)
            }
            (
                VerifierForm::SchnorrG2Direct,
                CredentialForm::BonehBoyenBls12_381Entitlement,
                false,
            ) => Ok(Self::ChainedSchnorrBls12_381EntitlementMint),
            (
                VerifierForm::SchnorrG2Direct,
                CredentialForm::BonehBoyenBls12_381Entitlement,
                true,
            ) => Ok(Self::ChainedSchnorrBls12_381EntitlementTransfer),
            (
                VerifierForm::SchnorrBn254G2FirstMessage,
                CredentialForm::BonehBoyenBn254Asset,
                false,
            ) => Ok(Self::ChainedSchnorrBn254AssetMint),
            (
                VerifierForm::SchnorrBn254G2FirstMessage,
                CredentialForm::BonehBoyenBn254Asset,
                true,
            ) => Ok(Self::ChainedSchnorrBn254AssetTransfer),
            (
                VerifierForm::SchnorrBn254G2FirstMessage,
                CredentialForm::BonehBoyenBn254Entitlement,
                false,
            ) => Ok(Self::ChainedSchnorrBn254EntitlementMint),
            (
                VerifierForm::SchnorrBn254G2FirstMessage,
                CredentialForm::BonehBoyenBn254Entitlement,
                true,
            ) => Ok(Self::ChainedSchnorrBn254EntitlementTransfer),
            (VerifierForm::Lnp22VeCat5RegimeB, CredentialForm::C12MpCat5Asset, false | true) => {
                Ok(Self::UnchainedLnp22Cat5RegimeBAsset)
            }
            (VerifierForm::Lnp22VeCat5RegimeA, CredentialForm::C12MpCat5Asset, false | true) => {
                Ok(Self::UnchainedLnp22Cat5RegimeAAsset)
            }
            (VerifierForm::Lnp22VeCat3RegimeB, CredentialForm::C12MpCat3Asset, false | true) => {
                Ok(Self::UnchainedLnp22Cat3RegimeBAsset)
            }
            (VerifierForm::Lnp22VeCat3RegimeA, CredentialForm::C12MpCat3Asset, false | true) => {
                Ok(Self::UnchainedLnp22Cat3RegimeAAsset)
            }
            (
                VerifierForm::AlternativeDConjunctiveRegimeB,
                CredentialForm::AlternativeDDualEntitlement,
                false,
            ) => Ok(Self::AlternativeDConjunctiveRegimeBMint),
            (
                VerifierForm::AlternativeDConjunctiveRegimeB,
                CredentialForm::AlternativeDDualEntitlement,
                true,
            ) => Ok(Self::AlternativeDConjunctiveRegimeBTransfer),
            (
                VerifierForm::AlternativeDConjunctiveRegimeA,
                CredentialForm::AlternativeDDualEntitlement,
                false,
            ) => Ok(Self::AlternativeDConjunctiveRegimeAMint),
            (
                VerifierForm::AlternativeDConjunctiveRegimeA,
                CredentialForm::AlternativeDDualEntitlement,
                true,
            ) => Ok(Self::AlternativeDConjunctiveRegimeATransfer),
            (
                VerifierForm::SchnorrG2Direct,
                CredentialForm::C12MpCat5Asset
                | CredentialForm::C12MpCat3Asset
                | CredentialForm::BonehBoyenBn254Asset
                | CredentialForm::BonehBoyenBn254Entitlement
                | CredentialForm::AlternativeDDualEntitlement,
                false | true,
            )
            | (
                VerifierForm::SchnorrBn254G2FirstMessage,
                CredentialForm::C12MpCat5Asset
                | CredentialForm::C12MpCat3Asset
                | CredentialForm::BonehBoyenBls12_381Asset
                | CredentialForm::BonehBoyenBls12_381Entitlement
                | CredentialForm::AlternativeDDualEntitlement,
                false | true,
            )
            | (
                VerifierForm::Lnp22VeCat5RegimeB | VerifierForm::Lnp22VeCat5RegimeA,
                CredentialForm::C12MpCat3Asset
                | CredentialForm::BonehBoyenBls12_381Asset
                | CredentialForm::BonehBoyenBls12_381Entitlement
                | CredentialForm::BonehBoyenBn254Asset
                | CredentialForm::BonehBoyenBn254Entitlement
                | CredentialForm::AlternativeDDualEntitlement,
                false | true,
            )
            | (
                VerifierForm::Lnp22VeCat3RegimeB | VerifierForm::Lnp22VeCat3RegimeA,
                CredentialForm::C12MpCat5Asset
                | CredentialForm::BonehBoyenBls12_381Asset
                | CredentialForm::BonehBoyenBls12_381Entitlement
                | CredentialForm::BonehBoyenBn254Asset
                | CredentialForm::BonehBoyenBn254Entitlement
                | CredentialForm::AlternativeDDualEntitlement,
                false | true,
            )
            | (
                VerifierForm::AlternativeDConjunctiveRegimeB
                | VerifierForm::AlternativeDConjunctiveRegimeA,
                CredentialForm::C12MpCat5Asset
                | CredentialForm::C12MpCat3Asset
                | CredentialForm::BonehBoyenBls12_381Asset
                | CredentialForm::BonehBoyenBls12_381Entitlement
                | CredentialForm::BonehBoyenBn254Asset
                | CredentialForm::BonehBoyenBn254Entitlement,
                false | true,
            ) => Err(
                DeliveryStatementsError::IncompatibleCredentialFormForVerifier {
                    verifier_form,
                    credential_form,
                },
            ),
        }
    }
}

impl TryFrom<&str> for DeliveryStatementFormDescriptor {
    type Error = DeliveryStatementsError;

    fn try_from(value: &str) -> DeliveryStatementFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DeliveryStatementFormDescriptor {
    type Error = DeliveryStatementsError;

    fn try_from(value: u8) -> DeliveryStatementFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
