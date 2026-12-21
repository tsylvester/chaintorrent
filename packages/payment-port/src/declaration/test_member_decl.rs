//! Unit tests for `PaymentMemberDeclaration::validate` admitted-asset, form-coverage, finality-pairing, and crash-policy rules in [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetViewOverrides, DeploymentIdentityError,
    EntitlementIdFormDescriptor, PaymentAssetId, PaymentAssetIdConstructorParamsOverrides,
    PaymentAssetIdFormDescriptor, PaymentAssetIdReceiptParams, PaymentAssetIdView,
    PaymentAssetKindIdentifier, PrincipalIdFormDescriptor, SettlementTierIdentifier,
    arb_malformed_payment_asset_id, build_caip19_payment_asset_view, build_payment_asset_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};

use super::{
    ExpiryRefundTrigger, MAX_ADMITTED_PAYMENT_ASSETS_PER_MEMBER, PaymentCrashRepetitionPolicy,
    PaymentDeclarationError, PaymentFinalityMode, PaymentIdentifier, PaymentInputFormDescriptor,
    PaymentLockLifecycleState, PaymentMemberDeclarationOverrides, PaymentOperationKind,
    PaymentOutputFormDescriptor, build_payment_member_declaration,
};

fn deterministic_malformed_caip19_native_asset() -> (PaymentAssetId, DeploymentIdentityError) {
    let mut runner = TestRunner::deterministic();
    let strategy = arb_malformed_payment_asset_id(PaymentAssetIdFormDescriptor::Caip19Native);
    let malformed = strategy
        .new_tree(&mut runner)
        .expect("malformed payment asset strategy generates a deterministic sample")
        .current();
    let expected_err = malformed
        .decode_receipt(PaymentAssetIdReceiptParams {
            accepted_form: PaymentAssetIdFormDescriptor::Caip19Native,
        })
        .expect_err("malformed sample fails decode_receipt");
    (malformed, expected_err)
}

/// Covers: LC-10, BS28, BRANCH-MEMBER-DECL-ADMITTED-ASSETS-INVALID
/// Contract: PaymentMemberDeclaration::validate refuses admitted payment asset maps exceeding 64 entries, zero keys, wrong form descriptors, decode failures, and key/asset_id mismatches.
/// Arrange: five member declarations isolating count overflow (65 assets), zero key, Digest form, malformed CAIP-19 receipt, and mismatched map key.
/// Act: invoke validate() on each declaration.
/// Assert: each returns its exact expected PaymentDeclarationError.
#[test]
fn member_declaration_validate_refuses_invalid_admitted_payment_assets() {
    // Arrange
    let mut too_many = BTreeMap::new();
    for idx in 1_u8..=65_u8 {
        let key = [idx; BYTES64_IDENTIFIER_BYTES];
        let asset = build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
            form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
            view: Some(PaymentAssetIdView::Caip19Native(
                build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                    asset_kind: Some(PaymentAssetKindIdentifier::Native),
                    asset_id: Some(key),
                    caip19_asset_type: Some("eip155:8453/slip44:60".to_owned()),
                }),
            )),
        });
        let _ = too_many.insert(key, asset);
    }
    let over_max = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        admitted_payment_assets: Some(too_many),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let valid_native_asset = build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
        form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
        view: Some(PaymentAssetIdView::Caip19Native(
            build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                asset_kind: Some(PaymentAssetKindIdentifier::Native),
                asset_id: Some([0x33_u8; BYTES64_IDENTIFIER_BYTES]),
                caip19_asset_type: Some("eip155:8453/slip44:60".to_owned()),
            }),
        )),
    });
    let zero_key = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        admitted_payment_assets: Some(BTreeMap::from([(
            [0_u8; BYTES64_IDENTIFIER_BYTES],
            valid_native_asset.clone(),
        )])),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let wrong_form = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        admitted_payment_assets: Some(BTreeMap::from([(
            [0x33_u8; BYTES64_IDENTIFIER_BYTES],
            build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
                form_descriptor: Some(PaymentAssetIdFormDescriptor::Digest),
                view: None,
            }),
        )])),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let (malformed_asset, expected_decode_err) = deterministic_malformed_caip19_native_asset();
    let bad_decode = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        admitted_payment_assets: Some(BTreeMap::from([(
            [0x33_u8; BYTES64_IDENTIFIER_BYTES],
            malformed_asset,
        )])),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let key_mismatch = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        admitted_payment_assets: Some(BTreeMap::from([(
            [0x44_u8; BYTES64_IDENTIFIER_BYTES],
            valid_native_asset,
        )])),
        ..PaymentMemberDeclarationOverrides::default()
    });

    // Act
    let over_max_res = over_max.validate();
    let zero_key_res = zero_key.validate();
    let wrong_form_res = wrong_form.validate();
    let bad_decode_res = bad_decode.validate();
    let key_mismatch_res = key_mismatch.validate();

    // Assert
    assert_eq!(
        over_max_res,
        Err(
            PaymentDeclarationError::AdmittedPaymentAssetCountExceedsMaximum {
                actual_count: 65,
                max_count: MAX_ADMITTED_PAYMENT_ASSETS_PER_MEMBER,
            }
        )
    );
    assert_eq!(
        zero_key_res,
        Err(PaymentDeclarationError::ZeroAdmittedPaymentAssetKey)
    );
    assert_eq!(
        wrong_form_res,
        Err(PaymentDeclarationError::PaymentAssetFormMismatch {
            payment_identifier: PaymentIdentifier::Native,
            expected_form: PaymentAssetIdFormDescriptor::Caip19Native,
            actual_form: PaymentAssetIdFormDescriptor::Digest,
        })
    );
    assert_eq!(
        bad_decode_res,
        Err(PaymentDeclarationError::DeploymentIdentity(
            expected_decode_err
        ))
    );
    assert_eq!(
        key_mismatch_res,
        Err(PaymentDeclarationError::AdmittedPaymentAssetKeyMismatch)
    );
} // member_declaration_validate_refuses_invalid_admitted_payment_assets

/// Covers: LC-05, LC-10, RO-02, BS28, BRANCH-MEMBER-DECL-INPUT-FORM-INVALID, BRANCH-MEMBER-DECL-OUTPUT-FORM-INVALID-OR-MISSING, BRANCH-MEMBER-DECL-FINALITY-AND-CRASH-POLICY-INVALID
/// Contract: PaymentMemberDeclaration::validate refuses invalid/cross-member/unsupported-namespace input and output forms, missing expected output forms, mismatched or incomplete finality declarations, missing compensable lifecycle pairing, and incomplete crash-repetition policies.
/// Arrange: fixtures isolating invalid input form, cross-member input form, unsupported-namespace input form, invalid/cross-member/unsupported-namespace output form, missing expected output form, wrong finality mode, missing finality entry, missing crash-repetition entry, and CreateLock paired without ReleaseOnDelivery, without RefundOnExpiry, or without either.
/// Act: invoke validate() on each declaration fixture.
/// Assert: each returns its exact typed PaymentDeclarationError.
#[test]
fn member_declaration_validate_checks_forms_finality_and_crash_policies() {
    // Arrange
    let only_lock_input = PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let only_refund_output = PaymentInputFormDescriptor::ExpiryRefund {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        refund_trigger: ExpiryRefundTrigger::DeadlineLapsed,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    }
    .expected_output_form(SettlementOutcomeRecordVersion::V1);
    let expected_missing_output = PaymentOutputFormDescriptor::LockedFunds {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
        resulting_state: PaymentLockLifecycleState::ProvisionalLocked,
        finality_mode: PaymentFinalityMode::Compensable,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
    };

    let bad_input_tier = PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        minimum_settlement_tier: SettlementTierIdentifier::Included,
    };
    let decl_bad_input = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        accepted_input_forms: Some(BTreeSet::from([bad_input_tier])),
        ..PaymentMemberDeclarationOverrides::default()
    });

    let cross_member_input = PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::ContractAsset,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let decl_cross_input = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        accepted_input_forms: Some(BTreeSet::from([cross_member_input])),
        ..PaymentMemberDeclarationOverrides::default()
    });

    let decl_unsupported_ns_input =
        build_payment_member_declaration(PaymentMemberDeclarationOverrides {
            supported_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::ChainPq])),
            ..PaymentMemberDeclarationOverrides::default()
        });

    let decl_cross_output = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        emitted_output_forms: Some(BTreeSet::from([
            cross_member_input.expected_output_form(SettlementOutcomeRecordVersion::V1)
        ])),
        ..PaymentMemberDeclarationOverrides::default()
    });

    let bad_output_state = PaymentOutputFormDescriptor::LockedFunds {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
        resulting_state: PaymentLockLifecycleState::Absent,
        finality_mode: PaymentFinalityMode::Compensable,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
    };
    let decl_bad_output = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        emitted_output_forms: Some(BTreeSet::from([bad_output_state])),
        ..PaymentMemberDeclarationOverrides::default()
    });

    let pq_lock_input = PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::ChainPq,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let decl_unsupported_ns_output =
        build_payment_member_declaration(PaymentMemberDeclarationOverrides {
            supported_chain_namespaces: Some(BTreeSet::from([Caip2ChainNamespace::Eip155])),
            emitted_output_forms: Some(BTreeSet::from([
                pq_lock_input.expected_output_form(SettlementOutcomeRecordVersion::V1)
            ])),
            ..PaymentMemberDeclarationOverrides::default()
        });

    let decl_missing_output = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        accepted_input_forms: Some(BTreeSet::from([only_lock_input])),
        emitted_output_forms: Some(BTreeSet::from([only_refund_output])),
        ..PaymentMemberDeclarationOverrides::default()
    });

    let decl_wrong_finality = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        finality_by_operation: Some(BTreeMap::from([(
            PaymentOperationKind::CreateLock,
            PaymentFinalityMode::Terminal,
        )])),
        ..PaymentMemberDeclarationOverrides::default()
    });

    let decl_missing_finality =
        build_payment_member_declaration(PaymentMemberDeclarationOverrides {
            finality_by_operation: Some(BTreeMap::from([
                (
                    PaymentOperationKind::ReleaseOnDelivery,
                    PaymentFinalityMode::Terminal,
                ),
                (
                    PaymentOperationKind::RefundOnExpiry,
                    PaymentFinalityMode::Terminal,
                ),
            ])),
            ..PaymentMemberDeclarationOverrides::default()
        });

    let decl_missing_crash = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        crash_repetition_by_operation: Some(BTreeMap::from([
            (
                PaymentOperationKind::ReleaseOnDelivery,
                PaymentCrashRepetitionPolicy::ReconcileByKey,
            ),
            (
                PaymentOperationKind::RefundOnExpiry,
                PaymentCrashRepetitionPolicy::ReconcileByKey,
            ),
        ])),
        ..PaymentMemberDeclarationOverrides::default()
    });

    let decl_unpaired_compensable =
        build_payment_member_declaration(PaymentMemberDeclarationOverrides {
            accepted_input_forms: Some(BTreeSet::from([only_lock_input])),
            finality_by_operation: Some(BTreeMap::from([(
                PaymentOperationKind::CreateLock,
                PaymentFinalityMode::Compensable,
            )])),
            ..PaymentMemberDeclarationOverrides::default()
        });
    let decl_lock_missing_refund =
        build_payment_member_declaration(PaymentMemberDeclarationOverrides {
            accepted_input_forms: Some(BTreeSet::from([only_lock_input])),
            finality_by_operation: Some(BTreeMap::from([
                (
                    PaymentOperationKind::CreateLock,
                    PaymentFinalityMode::Compensable,
                ),
                (
                    PaymentOperationKind::ReleaseOnDelivery,
                    PaymentFinalityMode::Terminal,
                ),
            ])),
            ..PaymentMemberDeclarationOverrides::default()
        });
    let decl_lock_missing_release =
        build_payment_member_declaration(PaymentMemberDeclarationOverrides {
            accepted_input_forms: Some(BTreeSet::from([only_lock_input])),
            finality_by_operation: Some(BTreeMap::from([
                (
                    PaymentOperationKind::CreateLock,
                    PaymentFinalityMode::Compensable,
                ),
                (
                    PaymentOperationKind::RefundOnExpiry,
                    PaymentFinalityMode::Terminal,
                ),
            ])),
            ..PaymentMemberDeclarationOverrides::default()
        });

    // Act
    let bad_input_res = decl_bad_input.validate();
    let cross_input_res = decl_cross_input.validate();
    let unsupported_ns_input_res = decl_unsupported_ns_input.validate();
    let bad_output_res = decl_bad_output.validate();
    let cross_output_res = decl_cross_output.validate();
    let unsupported_ns_output_res = decl_unsupported_ns_output.validate();
    let missing_output_res = decl_missing_output.validate();
    let wrong_finality_res = decl_wrong_finality.validate();
    let missing_finality_res = decl_missing_finality.validate();
    let missing_crash_res = decl_missing_crash.validate();
    let unpaired_res = decl_unpaired_compensable.validate();
    let missing_refund_res = decl_lock_missing_refund.validate();
    let missing_release_res = decl_lock_missing_release.validate();

    // Assert
    assert_eq!(
        bad_input_res,
        Err(PaymentDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
                attempted_tier: SettlementTierIdentifier::Included,
            },
        ))
    );
    assert_eq!(
        cross_input_res,
        Err(PaymentDeclarationError::MemberIdentifierMismatch {
            expected_member: PaymentIdentifier::Native,
            actual_member: PaymentIdentifier::ContractAsset,
        })
    );
    assert_eq!(
        unsupported_ns_input_res,
        Err(PaymentDeclarationError::UnsupportedChainNamespace {
            chain_namespace: Caip2ChainNamespace::Eip155,
        })
    );
    assert_eq!(
        bad_output_res,
        Err(PaymentDeclarationError::OutputLifecycleStateMismatch {
            operation_kind: PaymentOperationKind::CreateLock,
            expected_state: PaymentLockLifecycleState::ProvisionalLocked,
            actual_state: PaymentLockLifecycleState::Absent,
        })
    );
    assert_eq!(
        cross_output_res,
        Err(PaymentDeclarationError::MemberIdentifierMismatch {
            expected_member: PaymentIdentifier::Native,
            actual_member: PaymentIdentifier::ContractAsset,
        })
    );
    assert_eq!(
        unsupported_ns_output_res,
        Err(PaymentDeclarationError::UnsupportedChainNamespace {
            chain_namespace: Caip2ChainNamespace::ChainPq,
        })
    );
    assert_eq!(
        missing_output_res,
        Err(PaymentDeclarationError::MissingExpectedOutputForm {
            expected_output_form: expected_missing_output,
        })
    );
    assert_eq!(
        wrong_finality_res,
        Err(PaymentDeclarationError::FinalityModeMismatch {
            operation_kind: PaymentOperationKind::CreateLock,
            expected_mode: PaymentFinalityMode::Compensable,
            actual_mode: PaymentFinalityMode::Terminal,
        })
    );
    assert_eq!(
        missing_finality_res,
        Err(PaymentDeclarationError::IncompleteFinalityDeclaration {
            operation_kind: PaymentOperationKind::CreateLock,
        })
    );
    assert_eq!(
        missing_crash_res,
        Err(
            PaymentDeclarationError::IncompleteCrashRepetitionDeclaration {
                operation_kind: PaymentOperationKind::CreateLock,
            }
        )
    );
    assert_eq!(
        unpaired_res,
        Err(PaymentDeclarationError::MissingCompensableLifecyclePairing)
    );
    assert_eq!(
        missing_refund_res,
        Err(PaymentDeclarationError::MissingCompensableLifecyclePairing)
    );
    assert_eq!(
        missing_release_res,
        Err(PaymentDeclarationError::MissingCompensableLifecyclePairing)
    );
} // member_declaration_validate_checks_forms_finality_and_crash_policies
