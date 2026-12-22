//! Validated constructor and projections for [`AssetScopeGrantForm`] in [`super`].

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, IdentityScope, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor, WitnessOrigin,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, VerifierForm,
};
use protocol_products::deployment_identity::{
    IntervalIndexFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use super::forms::{validate_chain_and_signed_intent, validate_hash_card_compatibility};
use super::interface::DeliveryStageOperationKind;
use super::interface_error::DeliveryStageDeclarationError;
use super::interface_forms::{
    AssetScopeGrantForm, AssetScopeGrantFormConstructorParams, AssetScopeGrantFormTryNewReturn,
};

impl AssetScopeGrantForm {
    /// Refuses `IdentityScope::Entitlement` ahead of all other checks (`CD-08`), then validates grant purpose, chain forms, signed intent, and hash-card compatibility (`CD-03`, `CD-05`, `LC-11`).
    pub fn try_new(
        params: AssetScopeGrantFormConstructorParams,
    ) -> AssetScopeGrantFormTryNewReturn {
        let identity_scope = params.statement_form.identity_scope();
        if identity_scope != IdentityScope::Asset {
            return Err(
                DeliveryStageDeclarationError::HolderAssistedGrantRefusedForEntitlementScope {
                    statement_form: params.statement_form,
                    credential_form: params.statement_form.credential_form(),
                    identity_scope,
                },
            );
        }
        if !params.statement_form.admits_purpose(DeliveryPurpose::Grant) {
            return Err(
                DeliveryStageDeclarationError::PurposeDisallowedForStatementForm {
                    operation_kind: DeliveryStageOperationKind::AssetScopeGrant,
                    expected_purpose: DeliveryPurpose::Grant,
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
            false,
        )?;
        Ok(Self {
            statement_form: params.statement_form,
            chain_forms: params.chain_forms,
            signed_intent_form: params.signed_intent_form,
            hash_card_form: params.hash_card_form,
            minimum_settlement_tier: params.minimum_settlement_tier,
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

    /// Projects [`IdentityScope::Asset`] (`CD-08`).
    #[must_use]
    pub const fn identity_scope(&self) -> IdentityScope {
        IdentityScope::Asset
    }

    /// Projects [`SingleUseScope::AssetScope`].
    #[must_use]
    pub const fn single_use_scope(&self) -> SingleUseScope {
        SingleUseScope::AssetScope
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

    /// Returns whether this grant proof chains the holder's previous envelope.
    #[must_use]
    pub const fn chains_previous_envelope(&self) -> bool {
        self.statement_form.chains_previous_envelope()
    }

    /// Projects [`IntervalIndexFormDescriptor::GenesisZero`].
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

    /// Projects [`SingleUseCommitMode::HolderAssistedGrantEmission`].
    #[must_use]
    pub const fn single_use_commit_mode(&self) -> SingleUseCommitMode {
        SingleUseCommitMode::HolderAssistedGrantEmission
    }

    /// Returns `false` (`CD-05`: holder-assisted grant requires zero First Finder presence).
    #[must_use]
    pub const fn requires_first_finder_presence(&self) -> bool {
        false
    }
}
