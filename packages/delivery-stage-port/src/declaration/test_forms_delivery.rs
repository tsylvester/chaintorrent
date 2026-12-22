//! Unit tests for [`MintDeliveryForm`] constructor validation and projections in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope, IssuanceSecretFormDescriptor,
    ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, VerifierForm,
};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use super::interface::{
    DeliveryStageDeclarationError, DeliveryStageOperationKind, MintDeliveryForm,
};
use super::mock::{
    MintDeliveryFormConstructorParamsOverrides, build_mint_delivery_form_constructor_params,
};

/// Covers: CD-01, CD-03, BRANCH-MINT-FORM-PURPOSE-DISALLOWED
/// Contract: MintDeliveryForm::try_new refuses statement forms that disallow DeliveryPurpose::Mint.
/// Arrange: MintDeliveryFormConstructorParams using ChainedSchnorrBls12_381AssetTransfer.
/// Act: call MintDeliveryForm::try_new.
/// Assert: returns Err(PurposeDisallowedForStatementForm) for Mint.
#[test]
fn mint_form_refuses_transfer_only_statement() {
    // Arrange
    let params =
        build_mint_delivery_form_constructor_params(MintDeliveryFormConstructorParamsOverrides {
            statement_form: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            ),
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            ..Default::default()
        });

    // Act
    let result = MintDeliveryForm::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            DeliveryStageDeclarationError::PurposeDisallowedForStatementForm {
                operation_kind: DeliveryStageOperationKind::Mint,
                expected_purpose: DeliveryPurpose::Mint,
                statement_form:
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            }
        )
    );
} // mint_form_refuses_transfer_only_statement

/// Covers: CD-01, CD-03, BRANCH-MINT-FORM-INCOMPATIBLE-CHAIN-FORMS
/// Contract: MintDeliveryForm::try_new refuses classical pairing statement forms on ChainPq.
/// Arrange: MintDeliveryFormConstructorParams pairing ChainedSchnorrBls12_381AssetMint with ChainPq.
/// Act: call MintDeliveryForm::try_new.
/// Assert: returns Err(IncompatibleChainFormsForCapability { chain_forms: ChainPq, capability_choice: Bls12_381 }).
#[test]
fn mint_form_refuses_classical_capability_on_chain_pq() {
    // Arrange
    let params =
        build_mint_delivery_form_constructor_params(MintDeliveryFormConstructorParamsOverrides {
            statement_form: Some(DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint),
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            ..Default::default()
        });

    // Act
    let result = MintDeliveryForm::try_new(params);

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
} // mint_form_refuses_classical_capability_on_chain_pq

/// Covers: CD-01, LC-11, BRANCH-MINT-FORM-SIGNED-INTENT-MISMATCH
/// Contract: MintDeliveryForm::try_new refuses signed-intent forms whose principal width disagrees with chain_forms.
/// Arrange: ChainPq MintDeliveryFormConstructorParams with SignedIntentFormDescriptor::EvmEip712.
/// Act: call MintDeliveryForm::try_new.
/// Assert: returns Err(SignedIntentFormMismatch) expecting ProtocolBytes64.
#[test]
fn mint_form_refuses_mismatched_signed_intent_principal_form() {
    // Arrange
    let params =
        build_mint_delivery_form_constructor_params(MintDeliveryFormConstructorParamsOverrides {
            signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            ..Default::default()
        });

    // Act
    let result = MintDeliveryForm::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageDeclarationError::SignedIntentFormMismatch {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        })
    );
} // mint_form_refuses_mismatched_signed_intent_principal_form

/// Covers: CD-01, CD-03, BRANCH-MINT-FORM-INCOMPATIBLE-HASH-CARD
/// Contract: MintDeliveryForm::try_new refuses FirstFinderEscrowPublic under entitlement scope or pricing, and refuses ExplicitPublisherConfidential outside ChainPq lattice suites.
/// Arrange: three incompatible MintDeliveryFormConstructorParams cases (priced escrow, entitlement escrow, and EVM confidential).
/// Act: invoke MintDeliveryForm::try_new on all three cases.
/// Assert: every case returns its exact IncompatibleHashCardForm error.
#[test]
fn mint_form_refuses_incompatible_hash_card_forms() {
    // Arrange
    let priced_escrow =
        build_mint_delivery_form_constructor_params(MintDeliveryFormConstructorParamsOverrides {
            hash_card_form: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
            is_priced: Some(true),
            ..Default::default()
        });
    let entitlement_escrow =
        build_mint_delivery_form_constructor_params(MintDeliveryFormConstructorParamsOverrides {
            statement_form: Some(
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint,
            ),
            hash_card_form: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
            is_priced: Some(false),
            ..Default::default()
        });
    let evm_confidential =
        build_mint_delivery_form_constructor_params(MintDeliveryFormConstructorParamsOverrides {
            statement_form: Some(DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint),
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            hash_card_form: Some(DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential),
            is_priced: Some(false),
            ..Default::default()
        });

    // Act
    let priced_res = MintDeliveryForm::try_new(priced_escrow);
    let ent_res = MintDeliveryForm::try_new(entitlement_escrow);
    let conf_res = MintDeliveryForm::try_new(evm_confidential);

    // Assert
    assert_eq!(
        priced_res,
        Err(DeliveryStageDeclarationError::IncompatibleHashCardForm {
            hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            identity_scope: IdentityScope::Asset,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            is_priced: true,
        })
    );
    assert_eq!(
        ent_res,
        Err(DeliveryStageDeclarationError::IncompatibleHashCardForm {
            hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            identity_scope: IdentityScope::Entitlement,
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            is_priced: false,
        })
    );
    assert_eq!(
        conf_res,
        Err(DeliveryStageDeclarationError::IncompatibleHashCardForm {
            hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
            identity_scope: IdentityScope::Asset,
            chain_forms: SuiteChainFormsIdentifier::Evm,
            is_priced: false,
        })
    );
} // mint_form_refuses_incompatible_hash_card_forms

/// Covers: CD-01, LC-05, BRANCH-MINT-FORM-SETTLEMENT-TIER-REFUSED
/// Contract: MintDeliveryForm::try_new propagates DeploymentIdentityError when minimum_settlement_tier is Included on a priced deployment.
/// Arrange: priced MintDeliveryFormConstructorParams with SettlementTierIdentifier::Included.
/// Act: call MintDeliveryForm::try_new.
/// Assert: returns Err(DeploymentIdentity(PricedDeploymentRequiresSoftOrHigherTier { attempted_tier: Included })).
#[test]
fn mint_form_refuses_included_tier_for_priced_deployment() {
    // Arrange
    let params =
        build_mint_delivery_form_constructor_params(MintDeliveryFormConstructorParamsOverrides {
            minimum_settlement_tier: Some(SettlementTierIdentifier::Included),
            is_priced: Some(true),
            ..Default::default()
        });

    // Act
    let result = MintDeliveryForm::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
                attempted_tier: SettlementTierIdentifier::Included,
            }
        ))
    );
} // mint_form_refuses_included_tier_for_priced_deployment

/// Covers: CD-01, CD-03, LC-11, BRANCH-MINT-FORM-VALID
/// Contract: MintDeliveryForm::try_new constructs a validated form projecting all exact derived credential, envelope, proof, interval, anchor, replay, and commit-mode descriptors.
/// Arrange: valid ChainPq confidential zero-price MintDeliveryFormConstructorParams.
/// Act: call MintDeliveryForm::try_new and read every accessor.
/// Assert: every accessor matches the exact plan-derived value.
#[test]
fn mint_form_valid_projects_exact_plan_derived_descriptors() {
    // Arrange
    let params =
        build_mint_delivery_form_constructor_params(MintDeliveryFormConstructorParamsOverrides {
            statement_form: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            hash_card_form: Some(DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential),
            minimum_settlement_tier: Some(SettlementTierIdentifier::Included),
            is_priced: Some(false),
        });

    // Act
    let form = MintDeliveryForm::try_new(params).expect("valid confidential PQ mint form");

    // Assert
    assert_eq!(
        form.statement_form(),
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset
    );
    assert_eq!(
        form.proof_form(),
        DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB
    );
    assert_eq!(form.verifier_form(), VerifierForm::Lnp22VeCat5RegimeB);
    assert_eq!(
        form.statement_version(),
        DeliveryStatementVersion::UnchainedLnp22
    );
    assert_eq!(form.credential_form(), CredentialForm::C12MpCat5Asset);
    assert_eq!(form.identity_scope(), IdentityScope::Asset);
    assert_eq!(
        form.parameter_set_form(),
        ParameterSetFormDescriptor::C12MpCat5Asset
    );
    assert_eq!(
        form.issuance_secret_form(),
        IssuanceSecretFormDescriptor::C12MpCat5Asset
    );
    assert_eq!(
        form.reissue_witness_form(),
        ReissueWitnessFormDescriptor::C12MpCat5AssetMint
    );
    assert_eq!(
        form.envelope_form(),
        EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe
    );
    assert_eq!(
        form.wrap_coins_form(),
        WrapCoinsFormDescriptor::C12MpCat5AssetMlwe
    );
    assert_eq!(
        form.interval_form(),
        IntervalIndexFormDescriptor::GenesisZero
    );
    assert_eq!(form.chain_forms(), SuiteChainFormsIdentifier::ChainPq);
    assert_eq!(
        form.signed_intent_form(),
        SignedIntentFormDescriptor::PqNativeMlDsa87
    );
    assert_eq!(
        form.hash_card_form(),
        DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential
    );
    assert_eq!(
        form.minimum_settlement_tier(),
        SettlementTierIdentifier::Included
    );
    assert!(!form.is_priced());
    assert_eq!(
        form.pq_anchor_form(),
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
    );
    assert_eq!(
        form.replay_keying_mode(),
        ReplayKeyingModeIdentifier::IntentCounter
    );
    assert_eq!(
        form.single_use_commit_mode(),
        SingleUseCommitMode::DurableStoreCustody
    );
} // mint_form_valid_projects_exact_plan_derived_descriptors
