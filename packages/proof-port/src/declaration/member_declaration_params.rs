//! Canonical member-declaration parameter assembly and upstream encoded byte-ceiling projections for [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    BONEH_BOYEN_MINT_WITNESS_ENCODED_BYTES, BONEH_BOYEN_TRANSFER_WITNESS_ENCODED_BYTES,
    CredentialForm, MAX_ALTERNATIVE_D_MINT_WITNESS_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_TRANSFER_WITNESS_ENCODED_BYTES, MAX_C12_MP_MINT_WITNESS_ENCODED_BYTES,
    MAX_C12_MP_TRANSFER_WITNESS_ENCODED_BYTES, ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::{
    ELGAMAL_SECRET_KEY_ENCODED_BYTES, ELGAMAL_WRAP_COINS_ENCODED_BYTES,
    EnvelopeSecretKeyFormDescriptor, MAX_ALTERNATIVE_D_SECRET_KEY_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_WRAP_COINS_ENCODED_BYTES, MAX_MLWE_SECRET_KEY_ENCODED_BYTES,
    MAX_MLWE_WRAP_COINS_ENCODED_BYTES, ML_KEM_1024_P384_PAIRWISE_SECRET_KEY_ENCODED_BYTES,
    ML_KEM_1024_P384_PAIRWISE_WRAP_COINS_ENCODED_BYTES,
    ML_KEM_1024_PAIRWISE_SECRET_KEY_ENCODED_BYTES, ML_KEM_1024_PAIRWISE_WRAP_COINS_ENCODED_BYTES,
    WrapCoinsFormDescriptor,
};

use super::interface::{
    CANONICAL_LNP22_QROM_SOUNDNESS_PROFILE_PARAMS, DeliveryProofIdentifier,
    Lnp22QromSoundnessProfile,
};
use super::interface_declarations::{
    DeliveryProofMemberDeclarationParams, DeliveryProofMemberDeclarationParamsReturn,
};

pub(super) const fn witness_max_encoded_bytes(witness_form: ReissueWitnessFormDescriptor) -> usize {
    match witness_form {
        ReissueWitnessFormDescriptor::C12MpCat5AssetMint
        | ReissueWitnessFormDescriptor::C12MpCat3AssetMint => MAX_C12_MP_MINT_WITNESS_ENCODED_BYTES,
        ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer
        | ReissueWitnessFormDescriptor::C12MpCat3AssetTransfer => {
            MAX_C12_MP_TRANSFER_WITNESS_ENCODED_BYTES
        }
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint
        | ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementMint
        | ReissueWitnessFormDescriptor::BonehBoyenBn254AssetMint
        | ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementMint => {
            BONEH_BOYEN_MINT_WITNESS_ENCODED_BYTES
        }
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer
        | ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer
        | ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer
        | ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer => {
            BONEH_BOYEN_TRANSFER_WITNESS_ENCODED_BYTES
        }
        ReissueWitnessFormDescriptor::AlternativeDDualEntitlementMint => {
            MAX_ALTERNATIVE_D_MINT_WITNESS_ENCODED_BYTES
        }
        ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer => {
            MAX_ALTERNATIVE_D_TRANSFER_WITNESS_ENCODED_BYTES
        }
    }
}

pub(super) const fn wrap_coins_max_encoded_bytes(
    wrap_coins_form: WrapCoinsFormDescriptor,
) -> usize {
    match wrap_coins_form {
        WrapCoinsFormDescriptor::C12MpCat5AssetMlwe
        | WrapCoinsFormDescriptor::C12MpCat3AssetMlwe => MAX_MLWE_WRAP_COINS_ENCODED_BYTES,
        WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal
        | WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal
        | WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal
        | WrapCoinsFormDescriptor::BonehBoyenBn254EntitlementElGamal => {
            ELGAMAL_WRAP_COINS_ENCODED_BYTES
        }
        WrapCoinsFormDescriptor::AlternativeDDualEntitlement => {
            MAX_ALTERNATIVE_D_WRAP_COINS_ENCODED_BYTES
        }
        WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync => {
            ML_KEM_1024_PAIRWISE_WRAP_COINS_ENCODED_BYTES
        }
        WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync => {
            ML_KEM_1024_P384_PAIRWISE_WRAP_COINS_ENCODED_BYTES
        }
    }
}

pub(super) const fn secret_key_max_encoded_bytes(
    secret_key_form: EnvelopeSecretKeyFormDescriptor,
) -> usize {
    match secret_key_form {
        EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient
        | EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient => {
            MAX_MLWE_SECRET_KEY_ENCODED_BYTES
        }
        EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient
        | EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient => {
            ELGAMAL_SECRET_KEY_ENCODED_BYTES
        }
        EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient => {
            MAX_ALTERNATIVE_D_SECRET_KEY_ENCODED_BYTES
        }
        EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral => {
            ML_KEM_1024_PAIRWISE_SECRET_KEY_ENCODED_BYTES
        }
        EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {
            ML_KEM_1024_P384_PAIRWISE_SECRET_KEY_ENCODED_BYTES
        }
    }
}

impl DeliveryProofIdentifier {
    /// Assembles the canonical [`DeliveryProofMemberDeclarationParams`] for this selectable member (`CD-01`, `CD-02`, `CR-09`, `S32`, `X31`).
    pub fn declaration_params(self) -> DeliveryProofMemberDeclarationParamsReturn {
        let lnp22_soundness_profile = if self.uses_lattice_prover() {
            Some(Lnp22QromSoundnessProfile::try_new(
                CANONICAL_LNP22_QROM_SOUNDNESS_PROFILE_PARAMS,
            )?)
        } else {
            None
        };

        let (
            admitted_verifier_forms,
            admitted_credential_forms,
            admitted_statement_forms,
            admitted_proof_forms,
            admitted_mint_witness_forms,
            admitted_transfer_witness_forms,
            admitted_wrap_coins_forms,
            admitted_chain_forms,
        ) = match self {
            Self::Lnp22VeCat5 => (
                BTreeSet::from([
                    VerifierForm::Lnp22VeCat5RegimeB,
                    VerifierForm::Lnp22VeCat5RegimeA,
                ]),
                BTreeSet::from([CredentialForm::C12MpCat5Asset]),
                BTreeSet::from([
                    DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                    DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset,
                ]),
                BTreeSet::from([
                    DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                    DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA,
                ]),
                BTreeSet::from([ReissueWitnessFormDescriptor::C12MpCat5AssetMint]),
                BTreeSet::from([ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer]),
                BTreeSet::from([WrapCoinsFormDescriptor::C12MpCat5AssetMlwe]),
                BTreeSet::from([
                    SuiteChainFormsIdentifier::Evm,
                    SuiteChainFormsIdentifier::ChainPq,
                ]),
            ),
            Self::Lnp22VeCat3 => (
                BTreeSet::from([
                    VerifierForm::Lnp22VeCat3RegimeB,
                    VerifierForm::Lnp22VeCat3RegimeA,
                ]),
                BTreeSet::from([CredentialForm::C12MpCat3Asset]),
                BTreeSet::from([
                    DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset,
                    DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset,
                ]),
                BTreeSet::from([
                    DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB,
                    DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA,
                ]),
                BTreeSet::from([ReissueWitnessFormDescriptor::C12MpCat3AssetMint]),
                BTreeSet::from([ReissueWitnessFormDescriptor::C12MpCat3AssetTransfer]),
                BTreeSet::from([WrapCoinsFormDescriptor::C12MpCat3AssetMlwe]),
                BTreeSet::from([
                    SuiteChainFormsIdentifier::Evm,
                    SuiteChainFormsIdentifier::ChainPq,
                ]),
            ),
            Self::DualLnp22SchnorrBls12_381 => (
                BTreeSet::from([
                    VerifierForm::AlternativeDConjunctiveRegimeB,
                    VerifierForm::AlternativeDConjunctiveRegimeA,
                ]),
                BTreeSet::from([CredentialForm::AlternativeDDualEntitlement]),
                BTreeSet::from([
                    DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint,
                    DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
                    DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint,
                    DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer,
                ]),
                BTreeSet::from([
                    DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint,
                    DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer,
                    DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint,
                    DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer,
                ]),
                BTreeSet::from([ReissueWitnessFormDescriptor::AlternativeDDualEntitlementMint]),
                BTreeSet::from([ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer]),
                BTreeSet::from([WrapCoinsFormDescriptor::AlternativeDDualEntitlement]),
                BTreeSet::from([
                    SuiteChainFormsIdentifier::Evm,
                    SuiteChainFormsIdentifier::ChainPq,
                ]),
            ),
            Self::SchnorrBls12_381Arkworks | Self::SchnorrBls12_381Halo2curves => (
                BTreeSet::from([VerifierForm::SchnorrG2Direct]),
                BTreeSet::from([
                    CredentialForm::BonehBoyenBls12_381Asset,
                    CredentialForm::BonehBoyenBls12_381Entitlement,
                ]),
                BTreeSet::from([
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint,
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer,
                ]),
                BTreeSet::from([
                    DeliveryProofFormDescriptor::SchnorrG2DirectMint,
                    DeliveryProofFormDescriptor::SchnorrG2DirectTransfer,
                ]),
                BTreeSet::from([
                    ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint,
                    ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementMint,
                ]),
                BTreeSet::from([
                    ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer,
                    ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer,
                ]),
                BTreeSet::from([
                    WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                    WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
                ]),
                BTreeSet::from([SuiteChainFormsIdentifier::Evm]),
            ),
            Self::SchnorrBn254Arkworks | Self::SchnorrBn254Halo2curves => (
                BTreeSet::from([VerifierForm::SchnorrBn254G2FirstMessage]),
                BTreeSet::from([
                    CredentialForm::BonehBoyenBn254Asset,
                    CredentialForm::BonehBoyenBn254Entitlement,
                ]),
                BTreeSet::from([
                    DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint,
                    DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer,
                    DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementMint,
                    DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementTransfer,
                ]),
                BTreeSet::from([
                    DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint,
                    DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer,
                ]),
                BTreeSet::from([
                    ReissueWitnessFormDescriptor::BonehBoyenBn254AssetMint,
                    ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementMint,
                ]),
                BTreeSet::from([
                    ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer,
                    ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer,
                ]),
                BTreeSet::from([
                    WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal,
                    WrapCoinsFormDescriptor::BonehBoyenBn254EntitlementElGamal,
                ]),
                BTreeSet::from([SuiteChainFormsIdentifier::Evm]),
            ),
        };

        Ok(DeliveryProofMemberDeclarationParams {
            identifier: self,
            capability_choice: self.capability_choice(),
            envelope_algebra: self.envelope_algebra(),
            statement_version: self.statement_version(),
            kem_construction: self.kem_construction(),
            envelope_construction: self.envelope_construction(),
            proof_construction: self.proof_construction(),
            compatibility_statement_form: self.compatibility_statement_form(),
            chaining_mode: self.chaining_mode(),
            soundness_mode: self.soundness_mode(),
            lnp22_soundness_profile,
            hash_to_scalar: self.hash_to_scalar(),
            target_group_encoding: self.target_group_encoding(),
            admitted_verifier_forms,
            admitted_credential_forms,
            admitted_statement_forms,
            admitted_proof_forms,
            admitted_mint_witness_forms,
            admitted_transfer_witness_forms,
            admitted_wrap_coins_forms,
            author_secret_key_form_on_transfer: self.author_secret_key_form_on_transfer(),
            admitted_chain_forms,
        })
    }
}
