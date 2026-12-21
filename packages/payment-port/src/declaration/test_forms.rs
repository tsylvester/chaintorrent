//! Unit tests for `PaymentInputFormDescriptor` and `PaymentOutputFormDescriptor` projections, validations, and output derivation in [`super`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, EntitlementIdFormDescriptor, PaymentAssetIdFormDescriptor,
    PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};

use super::{
    ExpiryRefundTrigger, PaymentDeclarationError, PaymentFinalityMode, PaymentIdentifier,
    PaymentInputFormDescriptor, PaymentLockLifecycleState, PaymentOperationKind,
    PaymentOutputFormDescriptor,
};

fn valid_eip155_lock_input() -> PaymentInputFormDescriptor {
    PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    }
}

fn valid_chain_pq_release_input() -> PaymentInputFormDescriptor {
    PaymentInputFormDescriptor::DeliveryRelease {
        payment_identifier: PaymentIdentifier::ContractAsset,
        chain_namespace: Caip2ChainNamespace::ChainPq,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
        signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        delivery_statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
        delivery_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
        minimum_settlement_tier: SettlementTierIdentifier::Hard,
    }
}

fn valid_eip155_freeze_refund_input() -> PaymentInputFormDescriptor {
    PaymentInputFormDescriptor::ExpiryRefund {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        refund_trigger: ExpiryRefundTrigger::FreezeCutover,
        minimum_settlement_tier: SettlementTierIdentifier::Settled,
    }
}

/// Covers: LC-05, LC-10, RO-02, BS28, BRANCH-INPUT-FORM-PROJECTIONS, BRANCH-INPUT-FORM-VALIDATE-VALID, BRANCH-INPUT-FORM-EXPECTED-OUTPUT-FORM, BRANCH-OUTPUT-FORM-PROJECTIONS, BRANCH-OUTPUT-FORM-VALIDATE-VALID
/// Contract: valid LockCreation, DeliveryRelease, and ExpiryRefund input form descriptors project exact fields, pass validate_form, derive exact expected_output_form descriptors with inherited fields, and those output descriptors project exact fields and pass validate_form.
/// Arrange: valid Eip155 LockCreation, ChainPq DeliveryRelease, and Eip155 FreezeCutover ExpiryRefund input descriptors.
/// Act: inspect projections, run validate_form, derive expected_output_form(V1), inspect output projections, and validate each output form.
/// Assert: all projections match exact declared values, single_use_material_kind is SignedIntent, expected_output_form inherits every field with exact lifecycle state and finality, and all six validate_form calls return Ok(()).
#[test]
fn valid_input_and_output_form_descriptors_project_derive_and_validate() {
    // Arrange
    let lock_in = valid_eip155_lock_input();
    let release_in = valid_chain_pq_release_input();
    let refund_in = valid_eip155_freeze_refund_input();

    // Act
    let lock_out = lock_in.expected_output_form(SettlementOutcomeRecordVersion::V1);
    let release_out = release_in.expected_output_form(SettlementOutcomeRecordVersion::V1);
    let refund_out = refund_in.expected_output_form(SettlementOutcomeRecordVersion::V1);

    // Assert
    assert_eq!(lock_in.operation_kind(), PaymentOperationKind::CreateLock);
    assert_eq!(lock_in.payment_identifier(), PaymentIdentifier::Native);
    assert_eq!(lock_in.finality_mode(), PaymentFinalityMode::Compensable);
    assert_eq!(lock_in.chain_namespace(), Caip2ChainNamespace::Eip155);
    assert_eq!(
        lock_in.principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        lock_in.entitlement_form(),
        EntitlementIdFormDescriptor::EvmUint256
    );
    assert_eq!(
        lock_in.payment_asset_form(),
        PaymentAssetIdFormDescriptor::Caip19Native
    );
    assert_eq!(
        lock_in.signed_intent_form(),
        SignedIntentFormDescriptor::EvmEip712
    );
    assert_eq!(
        lock_in.minimum_settlement_tier(),
        SettlementTierIdentifier::Soft
    );
    assert_eq!(
        lock_in.single_use_material_kind(),
        PublicSingleUseMaterialKind::SignedIntent
    );
    assert_eq!(lock_in.validate_form(), Ok(()));

    assert_eq!(
        release_in.operation_kind(),
        PaymentOperationKind::ReleaseOnDelivery
    );
    assert_eq!(
        release_in.payment_identifier(),
        PaymentIdentifier::ContractAsset
    );
    assert_eq!(release_in.finality_mode(), PaymentFinalityMode::Terminal);
    assert_eq!(release_in.chain_namespace(), Caip2ChainNamespace::ChainPq);
    assert_eq!(
        release_in.principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        release_in.entitlement_form(),
        EntitlementIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        release_in.payment_asset_form(),
        PaymentAssetIdFormDescriptor::Caip19ContractAsset
    );
    assert_eq!(
        release_in.signed_intent_form(),
        SignedIntentFormDescriptor::PqNativeMlDsa87
    );
    assert_eq!(
        release_in.minimum_settlement_tier(),
        SettlementTierIdentifier::Hard
    );
    assert_eq!(
        release_in.single_use_material_kind(),
        PublicSingleUseMaterialKind::SignedIntent
    );
    assert_eq!(release_in.validate_form(), Ok(()));

    assert_eq!(
        refund_in.operation_kind(),
        PaymentOperationKind::RefundOnExpiry
    );
    assert_eq!(refund_in.finality_mode(), PaymentFinalityMode::Terminal);
    assert_eq!(
        refund_in.single_use_material_kind(),
        PublicSingleUseMaterialKind::SignedIntent
    );
    assert_eq!(refund_in.validate_form(), Ok(()));

    assert_eq!(lock_out.operation_kind(), PaymentOperationKind::CreateLock);
    assert_eq!(lock_out.payment_identifier(), PaymentIdentifier::Native);
    assert_eq!(lock_out.chain_namespace(), Caip2ChainNamespace::Eip155);
    assert_eq!(
        lock_out.resulting_state(),
        PaymentLockLifecycleState::ProvisionalLocked
    );
    assert_eq!(lock_out.finality_mode(), PaymentFinalityMode::Compensable);
    assert_eq!(
        lock_out.outcome_record_version(),
        SettlementOutcomeRecordVersion::V1
    );
    assert_eq!(lock_out.validate_form(), Ok(()));

    assert_eq!(
        release_out.operation_kind(),
        PaymentOperationKind::ReleaseOnDelivery
    );
    assert_eq!(
        release_out.payment_identifier(),
        PaymentIdentifier::ContractAsset
    );
    assert_eq!(release_out.chain_namespace(), Caip2ChainNamespace::ChainPq);
    assert_eq!(
        release_out.resulting_state(),
        PaymentLockLifecycleState::ReleasedToSeller
    );
    assert_eq!(release_out.finality_mode(), PaymentFinalityMode::Terminal);
    assert_eq!(
        release_out.outcome_record_version(),
        SettlementOutcomeRecordVersion::V1
    );
    assert_eq!(release_out.validate_form(), Ok(()));

    assert_eq!(
        refund_out.operation_kind(),
        PaymentOperationKind::RefundOnExpiry
    );
    assert_eq!(
        refund_out.resulting_state(),
        PaymentLockLifecycleState::RefundedToBuyer
    );
    assert_eq!(refund_out.finality_mode(), PaymentFinalityMode::Terminal);
    assert_eq!(refund_out.validate_form(), Ok(()));
} // valid_input_and_output_form_descriptors_project_derive_and_validate

/// Covers: LC-05, LC-10, RO-02, BS28, BRANCH-INPUT-FORM-VALIDATE-ASSET-MISMATCH, BRANCH-INPUT-FORM-VALIDATE-CHAIN-GEOMETRY-MISMATCH, BRANCH-INPUT-FORM-VALIDATE-TIER-BELOW-SOFT, BRANCH-INPUT-FORM-VALIDATE-DELIVERY-PROOF-MISMATCH, BRANCH-INPUT-FORM-VALIDATE-FREEZE-TRIGGER-UNSUPPORTED
/// Contract: PaymentInputFormDescriptor::validate_form refuses raw/cross-kind payment assets, mismatched chain geometry, Included settlement tier, mismatched delivery proof form, and FreezeCutover on ChainPq.
/// Arrange: five malformed PaymentInputFormDescriptor variants isolating each refusal rule.
/// Act: invoke validate_form() on each malformed descriptor.
/// Assert: each returns its exact typed PaymentDeclarationError including propagated DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier.
#[test]
fn input_form_descriptor_validate_form_refuses_every_malformed_combination() {
    // Arrange
    let raw_digest_asset = PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Digest,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let bad_geometry = PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let included_tier = PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        minimum_settlement_tier: SettlementTierIdentifier::Included,
    };
    let mismatched_proof = PaymentInputFormDescriptor::DeliveryRelease {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        delivery_statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        delivery_proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectTransfer,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let freeze_on_pq = PaymentInputFormDescriptor::ExpiryRefund {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::ChainPq,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        refund_trigger: ExpiryRefundTrigger::FreezeCutover,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };

    // Act
    let asset_res = raw_digest_asset.validate_form();
    let geometry_res = bad_geometry.validate_form();
    let tier_res = included_tier.validate_form();
    let proof_res = mismatched_proof.validate_form();
    let freeze_res = freeze_on_pq.validate_form();

    // Assert
    assert_eq!(
        asset_res,
        Err(PaymentDeclarationError::PaymentAssetFormMismatch {
            payment_identifier: PaymentIdentifier::Native,
            expected_form: PaymentAssetIdFormDescriptor::Caip19Native,
            actual_form: PaymentAssetIdFormDescriptor::Digest,
        })
    );
    assert_eq!(
        geometry_res,
        Err(PaymentDeclarationError::ChainGeometryMismatch {
            chain_namespace: Caip2ChainNamespace::Eip155,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        })
    );
    assert_eq!(
        tier_res,
        Err(PaymentDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
                attempted_tier: SettlementTierIdentifier::Included,
            },
        ))
    );
    assert_eq!(
        proof_res,
        Err(PaymentDeclarationError::DeliveryProofFormMismatch {
            statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            expected_proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
            actual_proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectTransfer,
        })
    );
    assert_eq!(
        freeze_res,
        Err(
            PaymentDeclarationError::FreezeCutoverUnsupportedOnNamespace {
                chain_namespace: Caip2ChainNamespace::ChainPq,
            }
        )
    );
} // input_form_descriptor_validate_form_refuses_every_malformed_combination

/// Covers: LC-05, LC-10, RO-02, BS28, BRANCH-OUTPUT-FORM-VALIDATE-ASSET-MISMATCH, BRANCH-OUTPUT-FORM-VALIDATE-CHAIN-GEOMETRY-MISMATCH, BRANCH-OUTPUT-FORM-VALIDATE-TIER-BELOW-SOFT, BRANCH-OUTPUT-FORM-VALIDATE-LIFECYCLE-STATE-MISMATCH, BRANCH-OUTPUT-FORM-VALIDATE-FINALITY-MISMATCH, BRANCH-OUTPUT-FORM-VALIDATE-DELIVERY-PROOF-MISMATCH, BRANCH-OUTPUT-FORM-VALIDATE-FREEZE-TRIGGER-UNSUPPORTED
/// Contract: PaymentOutputFormDescriptor::validate_form refuses mismatched payment assets, mismatched chain geometry, Included tier, wrong lifecycle state, wrong finality mode, mismatched delivery proof form, and FreezeCutover on ChainPq.
/// Arrange: seven malformed PaymentOutputFormDescriptor variants isolating each refusal rule.
/// Act: call validate_form() on each malformed output descriptor.
/// Assert: each returns its exact typed PaymentDeclarationError.
#[test]
fn output_form_descriptor_validate_form_refuses_every_malformed_combination() {
    // Arrange
    let bad_asset = PaymentOutputFormDescriptor::LockedFunds {
        payment_identifier: PaymentIdentifier::ContractAsset,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
        resulting_state: PaymentLockLifecycleState::ProvisionalLocked,
        finality_mode: PaymentFinalityMode::Compensable,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
    };
    let bad_geometry = PaymentOutputFormDescriptor::LockedFunds {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::ChainPq,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
        resulting_state: PaymentLockLifecycleState::ProvisionalLocked,
        finality_mode: PaymentFinalityMode::Compensable,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
    };
    let included_tier = PaymentOutputFormDescriptor::LockedFunds {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        minimum_settlement_tier: SettlementTierIdentifier::Included,
        resulting_state: PaymentLockLifecycleState::ProvisionalLocked,
        finality_mode: PaymentFinalityMode::Compensable,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
    };
    let bad_state = PaymentOutputFormDescriptor::LockedFunds {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
        resulting_state: PaymentLockLifecycleState::ReleasedToSeller,
        finality_mode: PaymentFinalityMode::Compensable,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
    };
    let bad_finality = PaymentOutputFormDescriptor::LockedFunds {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
        resulting_state: PaymentLockLifecycleState::ProvisionalLocked,
        finality_mode: PaymentFinalityMode::Terminal,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
    };
    let bad_proof = PaymentOutputFormDescriptor::ReleasedSettlement {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        delivery_statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        delivery_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
        resulting_state: PaymentLockLifecycleState::ReleasedToSeller,
        finality_mode: PaymentFinalityMode::Terminal,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
    };
    let freeze_on_pq = PaymentOutputFormDescriptor::RefundedLock {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::ChainPq,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        refund_trigger: ExpiryRefundTrigger::FreezeCutover,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
        resulting_state: PaymentLockLifecycleState::RefundedToBuyer,
        finality_mode: PaymentFinalityMode::Terminal,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
    };

    // Act
    let asset_res = bad_asset.validate_form();
    let geometry_res = bad_geometry.validate_form();
    let tier_res = included_tier.validate_form();
    let state_res = bad_state.validate_form();
    let finality_res = bad_finality.validate_form();
    let proof_res = bad_proof.validate_form();
    let freeze_res = freeze_on_pq.validate_form();

    // Assert
    assert_eq!(
        asset_res,
        Err(PaymentDeclarationError::PaymentAssetFormMismatch {
            payment_identifier: PaymentIdentifier::ContractAsset,
            expected_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
            actual_form: PaymentAssetIdFormDescriptor::Caip19Native,
        })
    );
    assert_eq!(
        geometry_res,
        Err(PaymentDeclarationError::ChainGeometryMismatch {
            chain_namespace: Caip2ChainNamespace::ChainPq,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        })
    );
    assert_eq!(
        tier_res,
        Err(PaymentDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
                attempted_tier: SettlementTierIdentifier::Included,
            },
        ))
    );
    assert_eq!(
        state_res,
        Err(PaymentDeclarationError::OutputLifecycleStateMismatch {
            operation_kind: PaymentOperationKind::CreateLock,
            expected_state: PaymentLockLifecycleState::ProvisionalLocked,
            actual_state: PaymentLockLifecycleState::ReleasedToSeller,
        })
    );
    assert_eq!(
        finality_res,
        Err(PaymentDeclarationError::FinalityModeMismatch {
            operation_kind: PaymentOperationKind::CreateLock,
            expected_mode: PaymentFinalityMode::Compensable,
            actual_mode: PaymentFinalityMode::Terminal,
        })
    );
    assert_eq!(
        proof_res,
        Err(PaymentDeclarationError::DeliveryProofFormMismatch {
            statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            expected_proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
            actual_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
        })
    );
    assert_eq!(
        freeze_res,
        Err(
            PaymentDeclarationError::FreezeCutoverUnsupportedOnNamespace {
                chain_namespace: Caip2ChainNamespace::ChainPq,
            }
        )
    );
} // output_form_descriptor_validate_form_refuses_every_malformed_combination
