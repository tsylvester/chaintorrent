//! Unit tests for `Compensable` lock admission, `Terminal` settlement admission, and secret-free `Display` / `std::error::Error::source` across all [`PaymentCompositionRefusal`] variants in [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ChainPqCaip2ChainIdConstructorParamsOverrides, SignedIntentFormDescriptor,
    build_chain_pq_caip2_chain_id,
};

use crate::declaration::{
    CheckedPaymentAmountConstructorParamsOverrides, ExpiryRefundTrigger,
    PaymentCrashRepetitionPolicy, PaymentDeclarationError, PaymentFinalityMode, PaymentIdentifier,
    PaymentInputFormDescriptor, PaymentLockLifecycleState, PaymentMemberDeclarationOverrides,
    PaymentOperationKind, PaymentOutputFormDescriptor, PaymentPlanParamsOverrides,
    build_checked_payment_amount, build_payment_member_declaration, build_payment_plan_params,
};

use super::{
    DownstreamRefusalPosture, PaymentAcceptanceDepsOverrides, PaymentAcceptanceParamsOverrides,
    PaymentAcceptancePayloadOverrides, PaymentAcceptedForms, PaymentCompositionRefusal,
    PaymentStageFinalityWiringOverrides, admit_payment_composition, build_payment_acceptance_deps,
    build_payment_acceptance_params, build_payment_acceptance_payload,
    build_payment_stage_finality_wiring,
};

/// Covers: IC-05, LC-05, LC-10, RO-02, BS28, BRANCH-ACCEPT-COMPENSABLE-LOCK-ADMITTED
/// Contract: admit_payment_composition admits valid Compensable CreateLock compositions across Native and ContractAsset members, Isolated and UpstreamOfRefusal postures, and None or in-bounds Some(declared_amount), computing LockedFunds output form invariant to declared_amount and surfacing PublicSingleUseMaterialKind::SignedIntent.
/// Arrange: valid Native (Isolated) and ContractAsset (UpstreamOfRefusal, IdempotentReplayOnly crash policy, plan expiry cap 1_800 and deadline 2_500 below the declared caps) CreateLock params with bounds [1_000, 10_000], probed with declared_amount None, Some(1_000), Some(5_000), and Some(10_000).
/// Act: invoke admit_payment_composition across both member configurations and all four declared_amount variants.
/// Assert: every call returns Ok(PaymentAcceptedForms) with Compensable finality, LockedFunds output form carrying SettlementOutcomeRecordVersion::V1, PublicSingleUseMaterialKind::SignedIntent, exact member crash policy, the plan's expiry cap and deadline, and identical output_form regardless of declared_amount.
#[test]
fn admit_accepts_compensable_lock_across_members_postures_and_in_bounds_amounts() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let min_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(1_000),
    });
    let mid_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(5_000),
    });
    let max_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(10_000),
    });
    let contract_decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        member_id: Some(PaymentIdentifier::ContractAsset),
        crash_repetition_by_operation: Some(BTreeMap::from([
            (
                PaymentOperationKind::CreateLock,
                PaymentCrashRepetitionPolicy::IdempotentReplayOnly,
            ),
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
    let contract_plan = build_payment_plan_params(PaymentPlanParamsOverrides {
        member_id: Some(PaymentIdentifier::ContractAsset),
        max_lock_expiry_window_seconds: Some(1_800),
        call_deadline_millis: Some(2_500),
        ..PaymentPlanParamsOverrides::default()
    });
    let contract_lock_input = PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::ContractAsset,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let native_params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides {
        min_payment_amount: Some(min_amount),
        max_payment_amount: Some(max_amount),
        ..PaymentAcceptanceParamsOverrides::default()
    });
    let contract_params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides {
        declaration: Some(contract_decl),
        plan_params: Some(contract_plan.clone()),
        min_payment_amount: Some(min_amount),
        max_payment_amount: Some(max_amount),
        finality_wiring: Some(build_payment_stage_finality_wiring(
            PaymentStageFinalityWiringOverrides {
                downstream_refusal_posture: Some(DownstreamRefusalPosture::UpstreamOfRefusal),
                ..PaymentStageFinalityWiringOverrides::default()
            },
        )),
    });
    let declared_amounts = [None, Some(min_amount), Some(mid_amount), Some(max_amount)];
    let native_payload_base =
        build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides::default());

    // Act
    let native_results: Vec<_> = declared_amounts
        .iter()
        .map(|&amount| {
            let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides {
                declared_amount: Some(amount),
                ..PaymentAcceptancePayloadOverrides::default()
            });
            admit_payment_composition(&deps, native_params.clone(), payload)
        })
        .collect();
    let contract_results: Vec<_> = declared_amounts
        .iter()
        .map(|&amount| {
            let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides {
                input_form: Some(contract_lock_input),
                declared_amount: Some(amount),
            });
            admit_payment_composition(&deps, contract_params.clone(), payload)
        })
        .collect();

    // Assert
    let expected_native = PaymentAcceptedForms {
        member_id: PaymentIdentifier::Native,
        operation_kind: PaymentOperationKind::CreateLock,
        finality_mode: PaymentFinalityMode::Compensable,
        crash_repetition_policy: PaymentCrashRepetitionPolicy::ReconcileByKey,
        chain_id: native_params.plan_params.chain_id.clone(),
        payment_asset_id: native_params.plan_params.payment_asset_id.clone(),
        min_payment_amount: min_amount,
        max_payment_amount: max_amount,
        input_form: native_payload_base.input_form,
        output_form: PaymentOutputFormDescriptor::LockedFunds {
            payment_identifier: PaymentIdentifier::Native,
            chain_namespace: Caip2ChainNamespace::Eip155,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
            minimum_settlement_tier: SettlementTierIdentifier::Soft,
            resulting_state: PaymentLockLifecycleState::ProvisionalLocked,
            finality_mode: PaymentFinalityMode::Compensable,
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
        },
        single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
        max_lock_expiry_window_seconds: native_params.plan_params.max_lock_expiry_window_seconds,
        call_deadline_millis: native_params.plan_params.call_deadline_millis,
    };
    let expected_contract = PaymentAcceptedForms {
        member_id: PaymentIdentifier::ContractAsset,
        operation_kind: PaymentOperationKind::CreateLock,
        finality_mode: PaymentFinalityMode::Compensable,
        crash_repetition_policy: PaymentCrashRepetitionPolicy::IdempotentReplayOnly,
        chain_id: contract_plan.chain_id,
        payment_asset_id: contract_plan.payment_asset_id,
        min_payment_amount: min_amount,
        max_payment_amount: max_amount,
        input_form: contract_lock_input,
        output_form: PaymentOutputFormDescriptor::LockedFunds {
            payment_identifier: PaymentIdentifier::ContractAsset,
            chain_namespace: Caip2ChainNamespace::Eip155,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            payment_asset_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
            minimum_settlement_tier: SettlementTierIdentifier::Soft,
            resulting_state: PaymentLockLifecycleState::ProvisionalLocked,
            finality_mode: PaymentFinalityMode::Compensable,
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
        },
        single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
        max_lock_expiry_window_seconds: 1_800,
        call_deadline_millis: 2_500,
    };
    for (amount, result) in declared_amounts.iter().zip(native_results.iter()) {
        assert_eq!(result, &Ok(expected_native.clone()), "native {amount:?}");
    }
    for (amount, result) in declared_amounts.iter().zip(contract_results.iter()) {
        assert_eq!(
            result,
            &Ok(expected_contract.clone()),
            "contract {amount:?}"
        );
    }
} // admit_accepts_compensable_lock_across_members_postures_and_in_bounds_amounts

/// Covers: IC-05, LC-05, LC-10, RO-02, BS28, BRANCH-ACCEPT-TERMINAL-SETTLEMENT-ADMITTED
/// Contract: admit_payment_composition admits valid Terminal ReleaseOnDelivery and ExpiryRefund stages (with None finalizer, None compensation, and Isolated posture) across Eip155 and ChainPq, computing ReleasedSettlement and RefundedLock output forms carrying PublicSingleUseMaterialKind::SignedIntent.
/// Arrange: valid ChainPq ContractAsset DeliveryRelease stage (declared_amount Some(2_500)) and valid Eip155 Native FreezeCutover ExpiryRefund stage (declared_amount None) with Isolated empty terminal wiring.
/// Act: invoke admit_payment_composition on both terminal settlement compositions.
/// Assert: DeliveryRelease admits Terminal ReleasedSettlement and ExpiryRefund admits Terminal RefundedLock, both carrying PublicSingleUseMaterialKind::SignedIntent and exact stage bounds.
#[test]
fn admit_accepts_terminal_delivery_release_and_expiry_refund() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let pq_release_input = PaymentInputFormDescriptor::DeliveryRelease {
        payment_identifier: PaymentIdentifier::ContractAsset,
        chain_namespace: Caip2ChainNamespace::ChainPq,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
        signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        delivery_statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
        delivery_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
        minimum_settlement_tier: SettlementTierIdentifier::Hard,
    };
    let pq_decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        member_id: Some(PaymentIdentifier::ContractAsset),
        accepted_input_forms: Some(BTreeSet::from([pq_release_input])),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let pq_chain_id =
        build_chain_pq_caip2_chain_id(ChainPqCaip2ChainIdConstructorParamsOverrides::default())
            .into_caip2_chain_id();
    let pq_plan = build_payment_plan_params(PaymentPlanParamsOverrides {
        member_id: Some(PaymentIdentifier::ContractAsset),
        operation_kind: Some(PaymentOperationKind::ReleaseOnDelivery),
        chain_id: Some(pq_chain_id.clone()),
        minimum_settlement_tier: Some(SettlementTierIdentifier::Soft),
        ..PaymentPlanParamsOverrides::default()
    });
    let pq_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(2_500),
    });
    let pq_params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides {
        declaration: Some(pq_decl),
        plan_params: Some(pq_plan.clone()),
        ..PaymentAcceptanceParamsOverrides::default()
    });
    let pq_payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides {
        input_form: Some(pq_release_input),
        declared_amount: Some(Some(pq_amount)),
    });

    let freeze_refund_input = PaymentInputFormDescriptor::ExpiryRefund {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        refund_trigger: ExpiryRefundTrigger::FreezeCutover,
        minimum_settlement_tier: SettlementTierIdentifier::Settled,
    };
    let refund_decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        accepted_input_forms: Some(BTreeSet::from([freeze_refund_input])),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let refund_plan = build_payment_plan_params(PaymentPlanParamsOverrides {
        operation_kind: Some(PaymentOperationKind::RefundOnExpiry),
        minimum_settlement_tier: Some(SettlementTierIdentifier::Hard),
        ..PaymentPlanParamsOverrides::default()
    });
    let refund_params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides {
        declaration: Some(refund_decl),
        plan_params: Some(refund_plan.clone()),
        ..PaymentAcceptanceParamsOverrides::default()
    });
    let refund_payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides {
        input_form: Some(freeze_refund_input),
        declared_amount: Some(None),
    });

    // Act
    let pq_outcome = admit_payment_composition(&deps, pq_params.clone(), pq_payload);
    let refund_outcome = admit_payment_composition(&deps, refund_params.clone(), refund_payload);

    // Assert
    assert_eq!(
        pq_outcome,
        Ok(PaymentAcceptedForms {
            member_id: PaymentIdentifier::ContractAsset,
            operation_kind: PaymentOperationKind::ReleaseOnDelivery,
            finality_mode: PaymentFinalityMode::Terminal,
            crash_repetition_policy: PaymentCrashRepetitionPolicy::ReconcileByKey,
            chain_id: pq_chain_id,
            payment_asset_id: pq_plan.payment_asset_id,
            min_payment_amount: pq_params.min_payment_amount,
            max_payment_amount: pq_params.max_payment_amount,
            input_form: pq_release_input,
            output_form: PaymentOutputFormDescriptor::ReleasedSettlement {
                payment_identifier: PaymentIdentifier::ContractAsset,
                chain_namespace: Caip2ChainNamespace::ChainPq,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                payment_asset_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
                delivery_statement_form:
                    DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                delivery_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                minimum_settlement_tier: SettlementTierIdentifier::Hard,
                resulting_state: PaymentLockLifecycleState::ReleasedToSeller,
                finality_mode: PaymentFinalityMode::Terminal,
                outcome_record_version: SettlementOutcomeRecordVersion::V1,
            },
            single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
            max_lock_expiry_window_seconds: pq_plan.max_lock_expiry_window_seconds,
            call_deadline_millis: pq_plan.call_deadline_millis,
        })
    );
    assert_eq!(
        refund_outcome,
        Ok(PaymentAcceptedForms {
            member_id: PaymentIdentifier::Native,
            operation_kind: PaymentOperationKind::RefundOnExpiry,
            finality_mode: PaymentFinalityMode::Terminal,
            crash_repetition_policy: PaymentCrashRepetitionPolicy::ReconcileByKey,
            chain_id: refund_plan.chain_id,
            payment_asset_id: refund_plan.payment_asset_id,
            min_payment_amount: refund_params.min_payment_amount,
            max_payment_amount: refund_params.max_payment_amount,
            input_form: freeze_refund_input,
            output_form: PaymentOutputFormDescriptor::RefundedLock {
                payment_identifier: PaymentIdentifier::Native,
                chain_namespace: Caip2ChainNamespace::Eip155,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
                payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
                refund_trigger: ExpiryRefundTrigger::FreezeCutover,
                minimum_settlement_tier: SettlementTierIdentifier::Settled,
                resulting_state: PaymentLockLifecycleState::RefundedToBuyer,
                finality_mode: PaymentFinalityMode::Terminal,
                outcome_record_version: SettlementOutcomeRecordVersion::V1,
            },
            single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
            max_lock_expiry_window_seconds: refund_plan.max_lock_expiry_window_seconds,
            call_deadline_millis: refund_plan.call_deadline_millis,
        })
    );
} // admit_accepts_terminal_delivery_release_and_expiry_refund

/// Covers: IC-05, LC-05, LC-10, RO-02, BS28, BRANCH-REFUSAL-DISPLAY-AND-SOURCE-SECRET-FREE
/// Contract: every PaymentCompositionRefusal variant implements Send + Sync + 'static, formats secret-free diagnostics citing closed identifiers/descriptors/bounds via Display, and delegates Error::source solely on Declaration while returning None on all other variants.
/// Arrange: all twenty PaymentCompositionRefusal variants paired with a unique case name, an expected diagnostic token, and an expected source presence flag.
/// Act: assert Send + Sync + 'static at compile time, format each variant via Display, and inspect Error::source downcasting across all twenty variants.
/// Assert: every Display string is non-empty and contains its expected closed identifier/descriptor/bound token, Declaration::source downcasts to the exact inner PaymentDeclarationError, and the remaining nineteen variants return source() == None.
#[test]
fn refusal_display_and_error_source_cover_all_variants_secret_free() {
    // Arrange
    const fn assert_error_bounds<E: Error + Send + Sync + 'static>() {}
    assert_error_bounds::<PaymentCompositionRefusal>();

    let inner_decl_err = PaymentDeclarationError::ZeroPaymentAmount;
    let plan = build_payment_plan_params(PaymentPlanParamsOverrides::default());
    let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides::default());
    let low = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(100),
    });
    let mid = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(500),
    });
    let high = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(900),
    });
    let cases: Vec<(&str, PaymentCompositionRefusal, &str, bool)> = vec![
        (
            "Declaration",
            PaymentCompositionRefusal::Declaration(inner_decl_err.clone()),
            "declaration",
            true,
        ),
        (
            "UnknownPostureName",
            PaymentCompositionRefusal::UnknownPostureName {
                unrecognized_name: "bogus_posture".to_owned(),
            },
            "bogus_posture",
            false,
        ),
        (
            "UnknownPostureWireCode",
            PaymentCompositionRefusal::UnknownPostureWireCode { wire_code: 0 },
            "0",
            false,
        ),
        (
            "PlanMemberMismatch",
            PaymentCompositionRefusal::PlanMemberMismatch {
                declaration_member: PaymentIdentifier::Native,
                plan_member: PaymentIdentifier::ContractAsset,
            },
            "contract_asset",
            false,
        ),
        (
            "UnsupportedChainNamespace",
            PaymentCompositionRefusal::UnsupportedChainNamespace {
                member_id: PaymentIdentifier::Native,
                chain_namespace: Caip2ChainNamespace::ChainPq,
            },
            "chainpq",
            false,
        ),
        (
            "UnadmittedPaymentAsset",
            PaymentCompositionRefusal::UnadmittedPaymentAsset {
                member_id: PaymentIdentifier::Native,
                payment_asset_id: plan.payment_asset_id,
            },
            "native",
            false,
        ),
        (
            "ExpiryWindowExceedsDeclarationCap",
            PaymentCompositionRefusal::ExpiryWindowExceedsDeclarationCap {
                plan_max_seconds: 7_200,
                declaration_max_seconds: 3_600,
            },
            "7200",
            false,
        ),
        (
            "CallDeadlineExceedsDeclarationCap",
            PaymentCompositionRefusal::CallDeadlineExceedsDeclarationCap {
                plan_deadline_millis: 10_000,
                declaration_max_millis: 5_000,
            },
            "10000",
            false,
        ),
        (
            "InvertedAmountBounds",
            PaymentCompositionRefusal::InvertedAmountBounds {
                min_payment_amount: high,
                max_payment_amount: low,
            },
            "900",
            false,
        ),
        (
            "DeclaredAmountBelowMinimum",
            PaymentCompositionRefusal::DeclaredAmountBelowMinimum {
                declared_amount: low,
                min_payment_amount: mid,
            },
            "500",
            false,
        ),
        (
            "DeclaredAmountExceedsMaximum",
            PaymentCompositionRefusal::DeclaredAmountExceedsMaximum {
                declared_amount: high,
                max_payment_amount: mid,
            },
            "900",
            false,
        ),
        (
            "InputFormMemberMismatch",
            PaymentCompositionRefusal::InputFormMemberMismatch {
                declaration_member: PaymentIdentifier::Native,
                input_member: PaymentIdentifier::ContractAsset,
            },
            "contract_asset",
            false,
        ),
        (
            "InputFormOperationMismatch",
            PaymentCompositionRefusal::InputFormOperationMismatch {
                plan_operation: PaymentOperationKind::CreateLock,
                input_operation: PaymentOperationKind::ReleaseOnDelivery,
            },
            "release_on_delivery",
            false,
        ),
        (
            "InputFormChainNamespaceMismatch",
            PaymentCompositionRefusal::InputFormChainNamespaceMismatch {
                plan_namespace: Caip2ChainNamespace::Eip155,
                input_namespace: Caip2ChainNamespace::ChainPq,
            },
            "chainpq",
            false,
        ),
        (
            "InputFormTierBelowPlanMinimum",
            PaymentCompositionRefusal::InputFormTierBelowPlanMinimum {
                plan_minimum_tier: SettlementTierIdentifier::Hard,
                input_tier: SettlementTierIdentifier::Soft,
            },
            "soft",
            false,
        ),
        (
            "UnacceptedInputForm",
            PaymentCompositionRefusal::UnacceptedInputForm {
                member_id: PaymentIdentifier::Native,
                input_form: payload.input_form,
            },
            "create_lock",
            false,
        ),
        (
            "InvalidCompensableFinalizer",
            PaymentCompositionRefusal::InvalidCompensableFinalizer {
                operation_kind: PaymentOperationKind::CreateLock,
                wired_finalizer: None,
            },
            "create_lock",
            false,
        ),
        (
            "InvalidCompensableCompensation",
            PaymentCompositionRefusal::InvalidCompensableCompensation {
                operation_kind: PaymentOperationKind::CreateLock,
                wired_compensation: Some(PaymentOperationKind::ReleaseOnDelivery),
            },
            "release_on_delivery",
            false,
        ),
        (
            "TerminalWiringDisallowed",
            PaymentCompositionRefusal::TerminalWiringDisallowed {
                operation_kind: PaymentOperationKind::ReleaseOnDelivery,
                wired_finalizer: Some(PaymentOperationKind::ReleaseOnDelivery),
                wired_compensation: None,
            },
            "release_on_delivery",
            false,
        ),
        (
            "TerminalPrecedesRefusalCapableStage",
            PaymentCompositionRefusal::TerminalPrecedesRefusalCapableStage {
                operation_kind: PaymentOperationKind::RefundOnExpiry,
            },
            "refund_on_expiry",
            false,
        ),
    ];

    // Act
    let inspected: Vec<_> = cases
        .iter()
        .map(|(case, refusal, expected_token, expects_source)| {
            let rendered = refusal.to_string();
            let downcast = refusal
                .source()
                .and_then(|src| src.downcast_ref::<PaymentDeclarationError>())
                .cloned();
            let has_source = refusal.source().is_some();
            (
                *case,
                rendered,
                *expected_token,
                *expects_source,
                has_source,
                downcast,
            )
        })
        .collect();

    // Assert
    assert_eq!(inspected.len(), 20);
    for (case, rendered, expected_token, expects_source, has_source, downcast) in inspected {
        assert!(!rendered.is_empty(), "{case}");
        assert!(
            rendered.contains(expected_token),
            "{case}: expected Display output `{rendered}` to contain `{expected_token}`"
        );
        assert_eq!(has_source, expects_source, "{case}");
        if expects_source {
            assert_eq!(downcast, Some(inner_decl_err.clone()), "{case}");
        } else {
            assert_eq!(downcast, None, "{case}");
        }
    }
} // refusal_display_and_error_source_cover_all_variants_secret_free
