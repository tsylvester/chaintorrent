//! Validated constructors and projections for [`MintDeliveryForm`] and [`ResaleTransferForm`] in [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, IdentityScope, IssuanceSecretFormDescriptor,
    ParameterSetFormDescriptor, ReissueWitnessFormDescriptor, WitnessOrigin,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, VerifierForm,
};
use protocol_products::deployment_identity::{
    IntervalIndexFormDescriptor, PaymentAssetIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use super::interface::DeliveryStageOperationKind;
use super::interface_error::DeliveryStageDeclarationError;
use super::interface_forms::{
    MintDeliveryForm, MintDeliveryFormConstructorParams, MintDeliveryFormTryNewReturn,
    ResaleTransferForm, ResaleTransferFormConstructorParams, ResaleTransferFormTryNewReturn,
};

pub(super) fn validate_chain_and_signed_intent(
    statement_form: DeliveryStatementFormDescriptor,
    chain_forms: SuiteChainFormsIdentifier,
    signed_intent_form: SignedIntentFormDescriptor,
) -> Result<(), DeliveryStageDeclarationError> {
    let capability_choice = statement_form.capability_choice();
    if !chain_forms.admits_capability_choice(capability_choice) {
        return Err(
            DeliveryStageDeclarationError::IncompatibleChainFormsForCapability {
                chain_forms,
                capability_choice,
            },
        );
    }
    let expected_principal_form = chain_forms.principal_form();
    if signed_intent_form.principal_form() != expected_principal_form {
        return Err(DeliveryStageDeclarationError::SignedIntentFormMismatch {
            chain_forms,
            expected_principal_form,
            signed_intent_form,
        });
    }
    Ok(())
}

pub(super) fn validate_hash_card_compatibility(
    hash_card_form: DeploymentHashCardFormDescriptor,
    statement_form: DeliveryStatementFormDescriptor,
    chain_forms: SuiteChainFormsIdentifier,
    is_priced: bool,
) -> Result<(), DeliveryStageDeclarationError> {
    let identity_scope = statement_form.identity_scope();
    let incompatible = match hash_card_form {
        DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic => {
            identity_scope != IdentityScope::Asset || is_priced
        }
        DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => {
            chain_forms != SuiteChainFormsIdentifier::ChainPq
                || !statement_form.capability_choice().uses_lattice_algebra()
        }
        DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
        | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage => false,
    };
    if incompatible {
        return Err(DeliveryStageDeclarationError::IncompatibleHashCardForm {
            hash_card_form,
            identity_scope,
            chain_forms,
            is_priced,
        });
    }
    Ok(())
}

impl MintDeliveryForm {
    /// Validates mint purpose, chain forms, signed intent, hash-card compatibility, and settlement-tier pricing (`CD-01`, `CD-03`, `LC-11`).
    pub fn try_new(params: MintDeliveryFormConstructorParams) -> MintDeliveryFormTryNewReturn {
        if !params.statement_form.admits_purpose(DeliveryPurpose::Mint) {
            return Err(
                DeliveryStageDeclarationError::PurposeDisallowedForStatementForm {
                    operation_kind: DeliveryStageOperationKind::Mint,
                    expected_purpose: DeliveryPurpose::Mint,
                    statement_form: params.statement_form,
                },
            );
        }
        validate_chain_and_signed_intent(
            params.statement_form,
            params.chain_forms,
            params.signed_intent_form,
        )?;
        validate_hash_card_compatibility(
            params.hash_card_form,
            params.statement_form,
            params.chain_forms,
            params.is_priced,
        )?;
        params
            .minimum_settlement_tier
            .validate_for_deployment_pricing(params.is_priced)
            .map_err(DeliveryStageDeclarationError::DeploymentIdentity)?;
        Ok(Self {
            statement_form: params.statement_form,
            chain_forms: params.chain_forms,
            signed_intent_form: params.signed_intent_form,
            hash_card_form: params.hash_card_form,
            minimum_settlement_tier: params.minimum_settlement_tier,
            is_priced: params.is_priced,
        })
    }

    /// Returns the validated delivery-statement form descriptor.
    #[must_use]
    pub const fn statement_form(&self) -> DeliveryStatementFormDescriptor {
        self.statement_form
    }

    /// Projects the paired delivery-proof form descriptor.
    #[must_use]
    pub const fn proof_form(&self) -> DeliveryProofFormDescriptor {
        self.statement_form.expected_proof_form()
    }

    /// Projects the verifier form.
    #[must_use]
    pub const fn verifier_form(&self) -> VerifierForm {
        self.statement_form.verifier_form()
    }

    /// Projects the statement version.
    #[must_use]
    pub const fn statement_version(&self) -> DeliveryStatementVersion {
        self.statement_form.statement_version()
    }

    /// Projects the credential form.
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.statement_form.credential_form()
    }

    /// Projects the identity scope.
    #[must_use]
    pub const fn identity_scope(&self) -> IdentityScope {
        self.statement_form.identity_scope()
    }

    /// Projects the parameter-set form descriptor.
    #[must_use]
    pub const fn parameter_set_form(&self) -> ParameterSetFormDescriptor {
        ParameterSetFormDescriptor::from_credential_form(self.credential_form())
    }

    /// Projects the issuance-secret form descriptor.
    #[must_use]
    pub const fn issuance_secret_form(&self) -> IssuanceSecretFormDescriptor {
        IssuanceSecretFormDescriptor::from_credential_form(self.credential_form())
    }

    /// Projects the mint reissue-witness form descriptor (`WitnessOrigin::MintIssuance`).
    #[must_use]
    pub const fn reissue_witness_form(&self) -> ReissueWitnessFormDescriptor {
        ReissueWitnessFormDescriptor::resolve(self.credential_form(), WitnessOrigin::MintIssuance)
    }

    /// Projects the recipient credential-envelope form descriptor.
    #[must_use]
    pub const fn envelope_form(&self) -> EnvelopeProductFormDescriptor {
        self.statement_form.envelope_form()
    }

    /// Projects the single-use wrap-coins form descriptor.
    #[must_use]
    pub const fn wrap_coins_form(&self) -> WrapCoinsFormDescriptor {
        WrapCoinsFormDescriptor::from_envelope_form(self.envelope_form())
    }

    /// Projects the interval-index form descriptor (`IntervalIndexFormDescriptor::GenesisZero`).
    #[must_use]
    pub const fn interval_form(&self) -> IntervalIndexFormDescriptor {
        IntervalIndexFormDescriptor::GenesisZero
    }

    /// Returns the settlement chain-forms profile.
    #[must_use]
    pub const fn chain_forms(&self) -> SuiteChainFormsIdentifier {
        self.chain_forms
    }

    /// Returns the signed-intent form descriptor.
    #[must_use]
    pub const fn signed_intent_form(&self) -> SignedIntentFormDescriptor {
        self.signed_intent_form
    }

    /// Returns the deployment hash-card form descriptor.
    #[must_use]
    pub const fn hash_card_form(&self) -> DeploymentHashCardFormDescriptor {
        self.hash_card_form
    }

    /// Returns the minimum settlement finality tier.
    #[must_use]
    pub const fn minimum_settlement_tier(&self) -> SettlementTierIdentifier {
        self.minimum_settlement_tier
    }

    /// Returns whether this mint deployment is priced.
    #[must_use]
    pub const fn is_priced(&self) -> bool {
        self.is_priced
    }

    /// Projects the post-quantum anchor commitment form (`InitialMlDsa87Anchor`).
    #[must_use]
    pub const fn pq_anchor_form(&self) -> PqKeyCommitmentFormDescriptor {
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
    }

    /// Projects the signed-intent replay-keying mode (`IntentCounter`).
    #[must_use]
    pub const fn replay_keying_mode(&self) -> ReplayKeyingModeIdentifier {
        ReplayKeyingModeIdentifier::IntentCounter
    }

    /// Projects the single-use commit mode (`DurableStoreCustody`).
    #[must_use]
    pub const fn single_use_commit_mode(&self) -> SingleUseCommitMode {
        SingleUseCommitMode::DurableStoreCustody
    }
}

impl ResaleTransferForm {
    /// Validates resale purpose, chain forms, signed intent, `CAIP-19` payment asset on priced resales, and settlement-tier pricing (`CD-02`, `CD-03`, `LC-05`, `LC-11`).
    pub fn try_new(params: ResaleTransferFormConstructorParams) -> ResaleTransferFormTryNewReturn {
        if !params
            .statement_form
            .admits_purpose(DeliveryPurpose::Resale)
        {
            return Err(
                DeliveryStageDeclarationError::PurposeDisallowedForStatementForm {
                    operation_kind: DeliveryStageOperationKind::ResaleTransfer,
                    expected_purpose: DeliveryPurpose::Resale,
                    statement_form: params.statement_form,
                },
            );
        }
        validate_chain_and_signed_intent(
            params.statement_form,
            params.chain_forms,
            params.signed_intent_form,
        )?;
        if params.is_priced && params.payment_asset_form.asset_kind().is_none() {
            return Err(
                DeliveryStageDeclarationError::PricedSettlementRequiresCaip19PaymentAsset {
                    payment_asset_form: params.payment_asset_form,
                },
            );
        }
        params
            .minimum_settlement_tier
            .validate_for_deployment_pricing(params.is_priced)
            .map_err(DeliveryStageDeclarationError::DeploymentIdentity)?;
        Ok(Self {
            statement_form: params.statement_form,
            chain_forms: params.chain_forms,
            signed_intent_form: params.signed_intent_form,
            payment_asset_form: params.payment_asset_form,
            minimum_settlement_tier: params.minimum_settlement_tier,
            is_priced: params.is_priced,
        })
    }

    /// Returns the validated delivery-statement form descriptor.
    #[must_use]
    pub const fn statement_form(&self) -> DeliveryStatementFormDescriptor {
        self.statement_form
    }

    /// Projects the paired delivery-proof form descriptor.
    #[must_use]
    pub const fn proof_form(&self) -> DeliveryProofFormDescriptor {
        self.statement_form.expected_proof_form()
    }

    /// Projects the verifier form.
    #[must_use]
    pub const fn verifier_form(&self) -> VerifierForm {
        self.statement_form.verifier_form()
    }

    /// Projects the statement version.
    #[must_use]
    pub const fn statement_version(&self) -> DeliveryStatementVersion {
        self.statement_form.statement_version()
    }

    /// Projects the credential form.
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.statement_form.credential_form()
    }

    /// Projects the identity scope.
    #[must_use]
    pub const fn identity_scope(&self) -> IdentityScope {
        self.statement_form.identity_scope()
    }

    /// Projects the parameter-set form descriptor.
    #[must_use]
    pub const fn parameter_set_form(&self) -> ParameterSetFormDescriptor {
        ParameterSetFormDescriptor::from_credential_form(self.credential_form())
    }

    /// Projects the holder credential-product form descriptor.
    #[must_use]
    pub const fn credential_product_form(&self) -> CredentialProductFormDescriptor {
        CredentialProductFormDescriptor::from_credential_form(self.credential_form())
    }

    /// Projects the transfer reissue-witness form descriptor (`WitnessOrigin::TransferReissue`).
    #[must_use]
    pub const fn reissue_witness_form(&self) -> ReissueWitnessFormDescriptor {
        ReissueWitnessFormDescriptor::resolve(
            self.credential_form(),
            WitnessOrigin::TransferReissue,
        )
    }

    /// Projects the recipient credential-envelope form descriptor.
    #[must_use]
    pub const fn envelope_form(&self) -> EnvelopeProductFormDescriptor {
        self.statement_form.envelope_form()
    }

    /// Projects the single-use wrap-coins form descriptor.
    #[must_use]
    pub const fn wrap_coins_form(&self) -> WrapCoinsFormDescriptor {
        WrapCoinsFormDescriptor::from_envelope_form(self.envelope_form())
    }

    /// Returns whether this resale proof chains the seller's previous credential envelope (`CD-02`).
    #[must_use]
    pub const fn chains_previous_envelope(&self) -> bool {
        self.statement_form.chains_previous_envelope()
    }

    /// Projects the interval-index form descriptor (`IntervalIndexFormDescriptor::PostGenesisPositive`).
    #[must_use]
    pub const fn interval_form(&self) -> IntervalIndexFormDescriptor {
        IntervalIndexFormDescriptor::PostGenesisPositive
    }

    /// Returns the settlement chain-forms profile.
    #[must_use]
    pub const fn chain_forms(&self) -> SuiteChainFormsIdentifier {
        self.chain_forms
    }

    /// Returns the signed-intent form descriptor.
    #[must_use]
    pub const fn signed_intent_form(&self) -> SignedIntentFormDescriptor {
        self.signed_intent_form
    }

    /// Returns the payment-asset form descriptor.
    #[must_use]
    pub const fn payment_asset_form(&self) -> PaymentAssetIdFormDescriptor {
        self.payment_asset_form
    }

    /// Returns the minimum settlement finality tier.
    #[must_use]
    pub const fn minimum_settlement_tier(&self) -> SettlementTierIdentifier {
        self.minimum_settlement_tier
    }

    /// Returns whether this resale settlement is priced.
    #[must_use]
    pub const fn is_priced(&self) -> bool {
        self.is_priced
    }

    /// Projects the post-quantum anchor commitment form (`InitialMlDsa87Anchor`).
    #[must_use]
    pub const fn pq_anchor_form(&self) -> PqKeyCommitmentFormDescriptor {
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
    }

    /// Projects the signed-intent replay-keying mode (`IntentCounter`).
    #[must_use]
    pub const fn replay_keying_mode(&self) -> ReplayKeyingModeIdentifier {
        ReplayKeyingModeIdentifier::IntentCounter
    }

    /// Projects the single-use commit mode (`DurableStoreCustody`).
    #[must_use]
    pub const fn single_use_commit_mode(&self) -> SingleUseCommitMode {
        SingleUseCommitMode::DurableStoreCustody
    }
}
