//! Unit tests for identifier semantic policy projections (`PaymentIdentifier`, `PaymentOperationKind`, `PaymentFinalityMode`, `PaymentFundingMode`, `ExpiryRefundTrigger`, and `PaymentLockLifecycleState`) in [`super`].

#![allow(clippy::expect_used)]

use protocol_products::deployment_identity::{
    PaymentAssetIdFormDescriptor, PaymentAssetKindIdentifier,
};
use protocol_products::intent_and_voucher_forms::{Caip2ChainNamespace, IntentActionKind};

use super::{
    ExpiryRefundTrigger, PaymentDeclarationError, PaymentFinalityMode, PaymentFundingMode,
    PaymentIdentifier, PaymentLockLifecycleState, PaymentOperationKind,
};

/// Covers: LC-10, RO-02, BS28, BRANCH-PAYMENT-IDENTIFIER-NATIVE-PROJECTION, BRANCH-PAYMENT-IDENTIFIER-CONTRACT-ASSET-PROJECTION
/// Contract: PaymentIdentifier bijects with PaymentAssetKindIdentifier and maps Native to Caip19Native and ContractAsset to Caip19ContractAsset.
/// Arrange: Native and ContractAsset PaymentIdentifier variants and their PaymentAssetKindIdentifier counterparts.
/// Act: evaluate asset_kind, from_asset_kind, and expected_payment_asset_form on both variants.
/// Assert: Native maps to (Native, Native, Caip19Native) and ContractAsset maps to (ContractAsset, ContractAsset, Caip19ContractAsset).
#[test]
fn payment_identifier_bijects_asset_kind_and_projects_caip19_form() {
    // Arrange
    let native = PaymentIdentifier::Native;
    let contract = PaymentIdentifier::ContractAsset;

    // Act
    let native_kind = native.asset_kind();
    let native_back = PaymentIdentifier::from_asset_kind(PaymentAssetKindIdentifier::Native);
    let native_form = native.expected_payment_asset_form();
    let contract_kind = contract.asset_kind();
    let contract_back =
        PaymentIdentifier::from_asset_kind(PaymentAssetKindIdentifier::ContractAsset);
    let contract_form = contract.expected_payment_asset_form();

    // Assert
    assert_eq!(native_kind, PaymentAssetKindIdentifier::Native);
    assert_eq!(native_back, PaymentIdentifier::Native);
    assert_eq!(native_form, PaymentAssetIdFormDescriptor::Caip19Native);
    assert_eq!(contract_kind, PaymentAssetKindIdentifier::ContractAsset);
    assert_eq!(contract_back, PaymentIdentifier::ContractAsset);
    assert_eq!(
        contract_form,
        PaymentAssetIdFormDescriptor::Caip19ContractAsset
    );
} // payment_identifier_bijects_asset_kind_and_projects_caip19_form

/// Covers: LC-05, LC-10, RO-02, BRANCH-OPERATION-CREATE-LOCK-PROPERTIES, BRANCH-OPERATION-RELEASE-ON-DELIVERY-PROPERTIES, BRANCH-OPERATION-REFUND-ON-EXPIRY-PROPERTIES, BRANCH-OPERATION-INTENT-ACTION-REFUSED
/// Contract: PaymentOperationKind assigns exact finality modes, proof/trigger requirements, and admits solely Lock for CreateLock, Deliver/Mint for ReleaseOnDelivery, and WithdrawLapsedLock for RefundOnExpiry.
/// Arrange: all three PaymentOperationKind variants and every IntentActionKind variant.
/// Act: inspect finality_mode, requires_delivery_proof, requires_expiry_trigger, and admits_intent_action across all combinations.
/// Assert: CreateLock is Compensable and admits only Lock; ReleaseOnDelivery is Terminal, requires delivery proof, and admits only Deliver and Mint; RefundOnExpiry is Terminal, requires expiry trigger, and admits only WithdrawLapsedLock.
#[test]
fn payment_operation_kind_projects_finality_requirements_and_admitted_intent_actions() {
    // Arrange
    let create = PaymentOperationKind::CreateLock;
    let release = PaymentOperationKind::ReleaseOnDelivery;
    let refund = PaymentOperationKind::RefundOnExpiry;

    // Act
    let create_actions: Vec<IntentActionKind> = IntentActionKind::ALL
        .into_iter()
        .filter(|&action| create.admits_intent_action(action))
        .collect();
    let release_actions: Vec<IntentActionKind> = IntentActionKind::ALL
        .into_iter()
        .filter(|&action| release.admits_intent_action(action))
        .collect();
    let refund_actions: Vec<IntentActionKind> = IntentActionKind::ALL
        .into_iter()
        .filter(|&action| refund.admits_intent_action(action))
        .collect();

    // Assert
    assert_eq!(create.finality_mode(), PaymentFinalityMode::Compensable);
    assert!(!create.requires_delivery_proof());
    assert!(!create.requires_expiry_trigger());
    assert_eq!(create_actions, vec![IntentActionKind::Lock]);
    assert!(!create.admits_intent_action(IntentActionKind::Grant));

    assert_eq!(release.finality_mode(), PaymentFinalityMode::Terminal);
    assert!(release.requires_delivery_proof());
    assert!(!release.requires_expiry_trigger());
    assert_eq!(
        release_actions,
        vec![IntentActionKind::Mint, IntentActionKind::Deliver]
    );
    assert!(!release.admits_intent_action(IntentActionKind::Lock));

    assert_eq!(refund.finality_mode(), PaymentFinalityMode::Terminal);
    assert!(!refund.requires_delivery_proof());
    assert!(refund.requires_expiry_trigger());
    assert_eq!(refund_actions, vec![IntentActionKind::WithdrawLapsedLock]);
    assert!(!refund.admits_intent_action(IntentActionKind::Deliver));
} // payment_operation_kind_projects_finality_requirements_and_admitted_intent_actions

/// Covers: LC-05, LC-10, BRANCH-FINALITY-COMPENSABLE, BRANCH-FINALITY-TERMINAL
/// Contract: PaymentFinalityMode::Compensable requires finalizer and compensation and is non-terminal; Terminal does not require compensation and is terminal.
/// Arrange: Compensable and Terminal variants of PaymentFinalityMode.
/// Act: query requires_finalizer_and_compensation and is_terminal_settlement on both variants.
/// Assert: Compensable yields (true, false) and Terminal yields (false, true).
#[test]
fn payment_finality_mode_classifies_compensable_and_terminal_settlements() {
    // Arrange
    let compensable = PaymentFinalityMode::Compensable;
    let terminal = PaymentFinalityMode::Terminal;

    // Act
    let compensable_pair = (
        compensable.requires_finalizer_and_compensation(),
        compensable.is_terminal_settlement(),
    );
    let terminal_pair = (
        terminal.requires_finalizer_and_compensation(),
        terminal.is_terminal_settlement(),
    );

    // Assert
    assert_eq!(compensable_pair, (true, false));
    assert_eq!(terminal_pair, (false, true));
} // payment_finality_mode_classifies_compensable_and_terminal_settlements

/// Covers: LC-10, RO-02, BRANCH-FUNDING-ZERO-AMOUNT-REFUSED, BRANCH-FUNDING-SPONSORED-PAID-REFUSED, BRANCH-FUNDING-BUYER-SELF-FUNDED-ADMITTED
/// Contract: PaymentFundingMode refuses zero amounts under either mode, refuses SponsoredSubsidy on nonzero amounts, and admits BuyerSelfFunded on nonzero amounts.
/// Arrange: BuyerSelfFunded and SponsoredSubsidy modes with zero (0) and positive (500) minor-unit amounts.
/// Act: evaluate is_admitted_for_nonzero_payment and validate_for_amount on all four combinations.
/// Assert: zero returns ZeroPaymentAmount for both modes, SponsoredSubsidy returns false / SponsoredPaidAcquisitionRefused, and BuyerSelfFunded returns true / CheckedPaymentAmount(500).
#[test]
fn payment_funding_mode_enforces_nonzero_buyer_self_funded_settlement() {
    // Arrange
    let buyer = PaymentFundingMode::BuyerSelfFunded;
    let sponsored = PaymentFundingMode::SponsoredSubsidy;

    // Act
    let buyer_zero = buyer.validate_for_amount(0);
    let sponsored_zero = sponsored.validate_for_amount(0);
    let sponsored_paid = sponsored.validate_for_amount(500);
    let buyer_paid = buyer.validate_for_amount(500);

    // Assert
    assert!(buyer.is_admitted_for_nonzero_payment());
    assert!(!sponsored.is_admitted_for_nonzero_payment());
    assert_eq!(buyer_zero, Err(PaymentDeclarationError::ZeroPaymentAmount));
    assert_eq!(
        sponsored_zero,
        Err(PaymentDeclarationError::ZeroPaymentAmount)
    );
    assert_eq!(
        sponsored_paid,
        Err(PaymentDeclarationError::SponsoredPaidAcquisitionRefused {
            funding_mode: PaymentFundingMode::SponsoredSubsidy,
        })
    );
    let admitted = buyer_paid.expect("BuyerSelfFunded nonzero amount succeeds");
    assert_eq!(admitted.minor_units(), 500);
} // payment_funding_mode_enforces_nonzero_buyer_self_funded_settlement

/// Covers: LC-05, LC-10, BRANCH-EXPIRY-TRIGGER-DEADLINE-LAPSED, BRANCH-EXPIRY-TRIGGER-FREEZE-CUTOVER-EIP155, BRANCH-EXPIRY-TRIGGER-FREEZE-CUTOVER-CHAIN-PQ-REFUSED, BRANCH-LIFECYCLE-STATE-TERMINAL-CLASSIFICATION
/// Contract: DeadlineLapsed is supported on Eip155 and ChainPq, FreezeCutover is supported solely on Eip155, and PaymentLockLifecycleState classifies ReleasedToSeller and RefundedToBuyer as terminal.
/// Arrange: both ExpiryRefundTrigger variants across both Caip2ChainNamespace variants, plus all four PaymentLockLifecycleState variants.
/// Act: query is_supported_on_namespace and is_terminal across every closed variant.
/// Assert: only (FreezeCutover, ChainPq) returns false for trigger support, and terminal lifecycle classification matches [false, false, true, true].
#[test]
fn expiry_refund_trigger_and_lifecycle_state_classify_namespaces_and_terminality() {
    // Arrange
    let deadline = ExpiryRefundTrigger::DeadlineLapsed;
    let freeze = ExpiryRefundTrigger::FreezeCutover;

    // Act
    let deadline_eip155 = deadline.is_supported_on_namespace(Caip2ChainNamespace::Eip155);
    let deadline_pq = deadline.is_supported_on_namespace(Caip2ChainNamespace::ChainPq);
    let freeze_eip155 = freeze.is_supported_on_namespace(Caip2ChainNamespace::Eip155);
    let freeze_pq = freeze.is_supported_on_namespace(Caip2ChainNamespace::ChainPq);
    let terminal_flags = PaymentLockLifecycleState::ALL.map(PaymentLockLifecycleState::is_terminal);

    // Assert
    assert!(deadline_eip155);
    assert!(deadline_pq);
    assert!(freeze_eip155);
    assert!(!freeze_pq);
    assert_eq!(terminal_flags, [false, false, true, true]);
} // expiry_refund_trigger_and_lifecycle_state_classify_namespaces_and_terminality
