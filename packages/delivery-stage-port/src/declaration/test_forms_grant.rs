//! Unit tests for [`AssetScopeGrantForm`] constructor validation and projections in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, CredentialProductFormDescriptor, IdentityScope,
    ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, VerifierForm,
};
use protocol_products::deployment_identity::{
    IntervalIndexFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use super::interface::{
    AssetScopeGrantForm, DeliveryStageDeclarationError, DeliveryStageOperationKind,
};
use super::mock::{
    AssetScopeGrantFormConstructorParamsOverrides, build_asset_scope_grant_form_constructor_params,
};

/// Covers: CD-05, CD-08, BRANCH-GRANT-FORM-ENTITLEMENT-SCOPE-REFUSED
/// Contract: AssetScopeGrantForm::try_new refuses IdentityScope::Entitlement ahead of purpose and chain checks with HolderAssistedGrantRefusedForEntitlementScope.
/// Arrange: AssetScopeGrantFormConstructorParams with ChainedSchnorrBls12_381EntitlementMint (entitlement scope AND mint-only AND classical on ChainPq).
/// Act: call AssetScopeGrantForm::try_new.
/// Assert: returns Err(HolderAssistedGrantRefusedForEntitlementScope) ahead of all subsequent checks.
#[test]
fn grant_form_refuses_entitlement_scope_ahead_of_other_checks() {
    // Arrange
    let params = build_asset_scope_grant_form_constructor_params(
        AssetScopeGrantFormConstructorParamsOverrides {
            statement_form: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint,
            ),
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            ..Default::default()
        },
    );

    // Act
    let result = AssetScopeGrantForm::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            DeliveryStageDeclarationError::HolderAssistedGrantRefusedForEntitlementScope {
                statement_form:
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint,
                credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
                identity_scope: IdentityScope::Entitlement,
            }
        )
    );
} // grant_form_refuses_entitlement_scope_ahead_of_other_checks

/// Covers: CD-05, BRANCH-GRANT-FORM-PURPOSE-DISALLOWED
/// Contract: AssetScopeGrantForm::try_new refuses asset-scoped mint-only statements that disallow DeliveryPurpose::Grant.
/// Arrange: AssetScopeGrantFormConstructorParams with ChainedSchnorrBls12_381AssetMint on Evm.
/// Act: call AssetScopeGrantForm::try_new.
/// Assert: returns Err(PurposeDisallowedForStatementForm) for AssetScopeGrant.
#[test]
fn grant_form_refuses_mint_only_asset_statement() {
    // Arrange
    let params = build_asset_scope_grant_form_constructor_params(
        AssetScopeGrantFormConstructorParamsOverrides {
            statement_form: Some(DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint),
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            ..Default::default()
        },
    );

    // Act
    let result = AssetScopeGrantForm::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            DeliveryStageDeclarationError::PurposeDisallowedForStatementForm {
                operation_kind: DeliveryStageOperationKind::AssetScopeGrant,
                expected_purpose: DeliveryPurpose::Grant,
                statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            }
        )
    );
} // grant_form_refuses_mint_only_asset_statement

/// Covers: CD-05, BRANCH-GRANT-FORM-INCOMPATIBLE-CHAIN-FORMS
/// Contract: AssetScopeGrantForm::try_new refuses classical pairing asset grant statements on ChainPq.
/// Arrange: AssetScopeGrantFormConstructorParams with ChainedSchnorrBls12_381AssetTransfer on ChainPq.
/// Act: call AssetScopeGrantForm::try_new.
/// Assert: returns Err(IncompatibleChainFormsForCapability).
#[test]
fn grant_form_refuses_classical_capability_on_chain_pq() {
    // Arrange
    let params = build_asset_scope_grant_form_constructor_params(
        AssetScopeGrantFormConstructorParamsOverrides {
            statement_form: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            ),
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            ..Default::default()
        },
    );

    // Act
    let result = AssetScopeGrantForm::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            DeliveryStageDeclarationError::IncompatibleChainFormsForCapability {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                capability_choice: AlgebraicCapabilityChoice::Bls12_381,
            }
        )
    );
} // grant_form_refuses_classical_capability_on_chain_pq

/// Covers: CD-05, LC-11, BRANCH-GRANT-FORM-SIGNED-INTENT-MISMATCH
/// Contract: AssetScopeGrantForm::try_new refuses signed-intent forms whose principal form disagrees with chain_forms.
/// Arrange: ChainPq AssetScopeGrantFormConstructorParams with EvmEip712 signed intent.
/// Act: call AssetScopeGrantForm::try_new.
/// Assert: returns Err(SignedIntentFormMismatch).
#[test]
fn grant_form_refuses_mismatched_signed_intent() {
    // Arrange
    let params = build_asset_scope_grant_form_constructor_params(
        AssetScopeGrantFormConstructorParamsOverrides {
            signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            ..Default::default()
        },
    );

    // Act
    let result = AssetScopeGrantForm::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageDeclarationError::SignedIntentFormMismatch {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        })
    );
} // grant_form_refuses_mismatched_signed_intent

/// Covers: CD-05, BRANCH-GRANT-FORM-INCOMPATIBLE-HASH-CARD
/// Contract: AssetScopeGrantForm::try_new refuses ExplicitPublisherConfidential outside ChainPq lattice suites.
/// Arrange: Evm AssetScopeGrantFormConstructorParams with ExplicitPublisherConfidential hash card.
/// Act: call AssetScopeGrantForm::try_new.
/// Assert: returns Err(IncompatibleHashCardForm { is_priced: false, .. }).
#[test]
fn grant_form_refuses_confidential_hash_card_outside_chain_pq_lattice() {
    // Arrange
    let params = build_asset_scope_grant_form_constructor_params(
        AssetScopeGrantFormConstructorParamsOverrides {
            statement_form: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            ),
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            hash_card_form: Some(DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential),
            ..Default::default()
        },
    );

    // Act
    let result = AssetScopeGrantForm::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageDeclarationError::IncompatibleHashCardForm {
            hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
            identity_scope: IdentityScope::Asset,
            chain_forms: SuiteChainFormsIdentifier::Evm,
            is_priced: false,
        })
    );
} // grant_form_refuses_confidential_hash_card_outside_chain_pq_lattice

/// Covers: CD-03, CD-05, CD-08, LC-11, BRANCH-GRANT-FORM-VALID
/// Contract: AssetScopeGrantForm::try_new constructs validated zero-price asset-scope grants projecting AssetScope, GenesisZero, HolderAssistedGrantEmission, and requires_first_finder_presence == false.
/// Arrange: valid EVM chained asset-scope grant parameters.
/// Act: call AssetScopeGrantForm::try_new and inspect all accessors.
/// Assert: every accessor matches the declared EVM asset-scope grant projection.
#[test]
fn grant_form_valid_projects_asset_scope_and_commit_mode() {
    // Arrange
    let params = build_asset_scope_grant_form_constructor_params(
        AssetScopeGrantFormConstructorParamsOverrides {
            statement_form: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            ),
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            hash_card_form: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
            minimum_settlement_tier: Some(SettlementTierIdentifier::Soft),
        },
    );

    // Act
    let form = AssetScopeGrantForm::try_new(params).expect("valid EVM asset-scope grant");

    // Assert
    assert_eq!(
        form.statement_form(),
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer
    );
    assert_eq!(
        form.proof_form(),
        DeliveryProofFormDescriptor::SchnorrG2DirectTransfer
    );
    assert_eq!(form.verifier_form(), VerifierForm::SchnorrG2Direct);
    assert_eq!(
        form.statement_version(),
        DeliveryStatementVersion::ChainedSchnorr
    );
    assert_eq!(
        form.credential_form(),
        CredentialForm::BonehBoyenBls12_381Asset
    );
    assert_eq!(form.identity_scope(), IdentityScope::Asset);
    assert_eq!(form.single_use_scope(), SingleUseScope::AssetScope);
    assert_eq!(
        form.parameter_set_form(),
        ParameterSetFormDescriptor::BonehBoyenBls12_381Asset
    );
    assert_eq!(
        form.credential_product_form(),
        CredentialProductFormDescriptor::BonehBoyenBls12_381Asset
    );
    assert_eq!(
        form.reissue_witness_form(),
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer
    );
    assert_eq!(
        form.envelope_form(),
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal
    );
    assert_eq!(
        form.wrap_coins_form(),
        WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal
    );
    assert!(form.chains_previous_envelope());
    assert_eq!(
        form.interval_form(),
        IntervalIndexFormDescriptor::GenesisZero
    );
    assert_eq!(form.chain_forms(), SuiteChainFormsIdentifier::Evm);
    assert_eq!(
        form.signed_intent_form(),
        SignedIntentFormDescriptor::EvmEip712
    );
    assert_eq!(
        form.hash_card_form(),
        DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
    );
    assert_eq!(
        form.minimum_settlement_tier(),
        SettlementTierIdentifier::Soft
    );
    assert_eq!(
        form.single_use_commit_mode(),
        SingleUseCommitMode::HolderAssistedGrantEmission
    );
    assert!(!form.requires_first_finder_presence());
} // grant_form_valid_projects_asset_scope_and_commit_mode
