//! Unit tests for [`ResaleTransferForm`] constructor validation and projections in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, CredentialProductFormDescriptor, IdentityScope,
    ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, VerifierForm,
};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, IntervalIndexFormDescriptor, PaymentAssetIdFormDescriptor,
    PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use super::interface::{
    DeliveryStageDeclarationError, DeliveryStageOperationKind, ResaleTransferForm,
};
use super::mock::{
    ResaleTransferFormConstructorParamsOverrides, build_resale_transfer_form_constructor_params,
};

/// Covers: CD-02, CD-03, BRANCH-RESALE-FORM-PURPOSE-DISALLOWED
/// Contract: ResaleTransferForm::try_new refuses mint-only statement forms that disallow DeliveryPurpose::Resale.
/// Arrange: ResaleTransferFormConstructorParams using ChainedSchnorrBls12_381EntitlementMint.
/// Act: call ResaleTransferForm::try_new.
/// Assert: returns Err(PurposeDisallowedForStatementForm) for ResaleTransfer.
#[test]
fn resale_form_refuses_mint_only_statement() {
    // Arrange
    let params = build_resale_transfer_form_constructor_params(
        ResaleTransferFormConstructorParamsOverrides {
            statement_form: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint,
            ),
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
            ..Default::default()
        },
    );

    // Act
    let result = ResaleTransferForm::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            DeliveryStageDeclarationError::PurposeDisallowedForStatementForm {
                operation_kind: DeliveryStageOperationKind::ResaleTransfer,
                expected_purpose: DeliveryPurpose::Resale,
                statement_form:
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint,
            }
        )
    );
} // resale_form_refuses_mint_only_statement

/// Covers: CD-02, CD-03, BRANCH-RESALE-FORM-INCOMPATIBLE-CHAIN-FORMS
/// Contract: ResaleTransferForm::try_new refuses classical pairing resale statement forms on ChainPq.
/// Arrange: ResaleTransferFormConstructorParams pairing ChainedSchnorrBn254AssetTransfer with ChainPq.
/// Act: call ResaleTransferForm::try_new.
/// Assert: returns Err(IncompatibleChainFormsForCapability { chain_forms: ChainPq, capability_choice: Bn254 }).
#[test]
fn resale_form_refuses_classical_capability_on_chain_pq() {
    // Arrange
    let params = build_resale_transfer_form_constructor_params(
        ResaleTransferFormConstructorParamsOverrides {
            statement_form: Some(DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer),
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            ..Default::default()
        },
    );

    // Act
    let result = ResaleTransferForm::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            DeliveryStageDeclarationError::IncompatibleChainFormsForCapability {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                capability_choice: AlgebraicCapabilityChoice::Bn254,
            }
        )
    );
} // resale_form_refuses_classical_capability_on_chain_pq

/// Covers: CD-02, LC-11, BRANCH-RESALE-FORM-SIGNED-INTENT-MISMATCH
/// Contract: ResaleTransferForm::try_new refuses cross-chain signed-intent forms.
/// Arrange: Evm ResaleTransferFormConstructorParams with PqNativeMlDsa87 signed intent.
/// Act: call ResaleTransferForm::try_new.
/// Assert: returns Err(SignedIntentFormMismatch) expecting EvmBytes20.
#[test]
fn resale_form_refuses_mismatched_signed_intent() {
    // Arrange
    let params = build_resale_transfer_form_constructor_params(
        ResaleTransferFormConstructorParamsOverrides {
            statement_form: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            ),
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            ..Default::default()
        },
    );

    // Act
    let result = ResaleTransferForm::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageDeclarationError::SignedIntentFormMismatch {
            chain_forms: SuiteChainFormsIdentifier::Evm,
            expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        })
    );
} // resale_form_refuses_mismatched_signed_intent

/// Covers: CD-02, LC-05, BRANCH-RESALE-FORM-PRICED-PAYMENT-ASSET-REFUSED
/// Contract: ResaleTransferForm::try_new refuses PaymentAssetIdFormDescriptor::Digest when is_priced is true.
/// Arrange: priced ResaleTransferFormConstructorParams with PaymentAssetIdFormDescriptor::Digest.
/// Act: call ResaleTransferForm::try_new.
/// Assert: returns Err(PricedSettlementRequiresCaip19PaymentAsset { payment_asset_form: Digest }).
#[test]
fn resale_form_refuses_non_caip19_payment_asset_when_priced() {
    // Arrange
    let params = build_resale_transfer_form_constructor_params(
        ResaleTransferFormConstructorParamsOverrides {
            payment_asset_form: Some(PaymentAssetIdFormDescriptor::Digest),
            is_priced: Some(true),
            ..Default::default()
        },
    );

    // Act
    let result = ResaleTransferForm::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            DeliveryStageDeclarationError::PricedSettlementRequiresCaip19PaymentAsset {
                payment_asset_form: PaymentAssetIdFormDescriptor::Digest,
            }
        )
    );
} // resale_form_refuses_non_caip19_payment_asset_when_priced

/// Covers: CD-02, LC-05, BRANCH-RESALE-FORM-SETTLEMENT-TIER-REFUSED
/// Contract: ResaleTransferForm::try_new propagates DeploymentIdentityError when minimum_settlement_tier is Included on a priced resale.
/// Arrange: priced ResaleTransferFormConstructorParams with Caip19ContractAsset and SettlementTierIdentifier::Included.
/// Act: call ResaleTransferForm::try_new.
/// Assert: returns Err(DeploymentIdentity(PricedDeploymentRequiresSoftOrHigherTier { attempted_tier: Included })).
#[test]
fn resale_form_refuses_included_tier_when_priced() {
    // Arrange
    let params = build_resale_transfer_form_constructor_params(
        ResaleTransferFormConstructorParamsOverrides {
            payment_asset_form: Some(PaymentAssetIdFormDescriptor::Caip19ContractAsset),
            minimum_settlement_tier: Some(SettlementTierIdentifier::Included),
            is_priced: Some(true),
            ..Default::default()
        },
    );

    // Act
    let result = ResaleTransferForm::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
                attempted_tier: SettlementTierIdentifier::Included,
            }
        ))
    );
} // resale_form_refuses_included_tier_when_priced

/// Covers: CD-02, CD-03, LC-05, LC-11, BRANCH-RESALE-FORM-VALID
/// Contract: ResaleTransferForm::try_new constructs validated forms distinguishing unchained Lnp22Ve from chained AlternativeDConjunctive/ChainedSchnorr and projecting PostGenesisPositive and TransferReissue.
/// Arrange: one unchained ChainPq resale and one chained AlternativeDConjunctive resale on ChainPq.
/// Act: construct both via ResaleTransferForm::try_new and read all accessors.
/// Assert: unchained reports chains_previous_envelope() == false while chained reports true, and all other projected descriptors match.
#[test]
fn resale_form_valid_projects_unchained_and_chained_descriptors() {
    // Arrange
    let unchained_params = build_resale_transfer_form_constructor_params(
        ResaleTransferFormConstructorParamsOverrides {
            payment_asset_form: Some(PaymentAssetIdFormDescriptor::Digest),
            minimum_settlement_tier: Some(SettlementTierIdentifier::Included),
            is_priced: Some(false),
            ..Default::default()
        },
    );
    let chained_params = build_resale_transfer_form_constructor_params(
        ResaleTransferFormConstructorParamsOverrides {
            statement_form: Some(
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer,
            ),
            payment_asset_form: Some(PaymentAssetIdFormDescriptor::Caip19ContractAsset),
            minimum_settlement_tier: Some(SettlementTierIdentifier::Settled),
            is_priced: Some(true),
            ..Default::default()
        },
    );

    // Act
    let unchained = ResaleTransferForm::try_new(unchained_params).expect("valid unchained resale");
    let chained = ResaleTransferForm::try_new(chained_params).expect("valid chained resale");

    // Assert
    assert!(!unchained.chains_previous_envelope());
    assert!(!unchained.is_priced());
    assert_eq!(
        unchained.payment_asset_form(),
        PaymentAssetIdFormDescriptor::Digest
    );
    assert!(chained.chains_previous_envelope());
    assert_eq!(
        chained.statement_form(),
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer
    );
    assert_eq!(
        chained.proof_form(),
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer
    );
    assert_eq!(
        chained.verifier_form(),
        VerifierForm::AlternativeDConjunctiveRegimeA
    );
    assert_eq!(
        chained.statement_version(),
        DeliveryStatementVersion::AlternativeDConjunctive
    );
    assert_eq!(
        chained.credential_form(),
        CredentialForm::AlternativeDDualEntitlement
    );
    assert_eq!(chained.identity_scope(), IdentityScope::Entitlement);
    assert_eq!(
        chained.parameter_set_form(),
        ParameterSetFormDescriptor::AlternativeDDualEntitlement
    );
    assert_eq!(
        chained.credential_product_form(),
        CredentialProductFormDescriptor::AlternativeDDualEntitlement
    );
    assert_eq!(
        chained.reissue_witness_form(),
        ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer
    );
    assert_eq!(
        chained.envelope_form(),
        EnvelopeProductFormDescriptor::AlternativeDDualEntitlement
    );
    assert_eq!(
        chained.wrap_coins_form(),
        WrapCoinsFormDescriptor::AlternativeDDualEntitlement
    );
    assert_eq!(
        chained.interval_form(),
        IntervalIndexFormDescriptor::PostGenesisPositive
    );
    assert_eq!(chained.chain_forms(), SuiteChainFormsIdentifier::ChainPq);
    assert_eq!(
        chained.signed_intent_form(),
        SignedIntentFormDescriptor::PqNativeMlDsa87
    );
    assert_eq!(
        chained.payment_asset_form(),
        PaymentAssetIdFormDescriptor::Caip19ContractAsset
    );
    assert_eq!(
        chained.minimum_settlement_tier(),
        SettlementTierIdentifier::Settled
    );
    assert!(chained.is_priced());
    assert_eq!(
        chained.pq_anchor_form(),
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
    );
    assert_eq!(
        chained.replay_keying_mode(),
        ReplayKeyingModeIdentifier::IntentCounter
    );
    assert_eq!(
        chained.single_use_commit_mode(),
        SingleUseCommitMode::DurableStoreCustody
    );
} // resale_form_valid_projects_unchained_and_chained_descriptors
