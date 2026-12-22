//! Unit tests for input-form validation, alignment, membership, and `Compensable`/`Terminal` finality-wiring refusals in [`super::admit_payment_composition`].

#![allow(clippy::expect_used)]

use std::error::Error;

use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};

use crate::declaration::{
    ExpiryRefundTrigger, PaymentDeclarationError, PaymentIdentifier, PaymentInputFormDescriptor,
    PaymentOperationKind, PaymentPlanParamsOverrides, build_payment_plan_params,
};

use super::{
    DownstreamRefusalPosture, PaymentAcceptanceDepsOverrides, PaymentAcceptanceParamsOverrides,
    PaymentAcceptancePayloadOverrides, PaymentCompositionRefusal,
    PaymentStageFinalityWiringOverrides, admit_payment_composition, build_payment_acceptance_deps,
    build_payment_acceptance_params, build_payment_acceptance_payload,
    build_payment_stage_finality_wiring,
};

/// Covers: IC-05, LC-05, LC-10, RO-02, BS28, BRANCH-ACCEPT-INVALID-INPUT-FORM
/// Contract: admit_payment_composition refuses malformed or internally inconsistent PaymentInputFormDescriptor (such as PaymentAssetFormMismatch, ChainGeometryMismatch, DeliveryProofFormMismatch, or FreezeCutoverUnsupportedOnNamespace) and preserves PaymentDeclarationError as Error::source.
/// Arrange: four malformed input form descriptors covering asset-form mismatch, chain-geometry mismatch, delivery-proof mismatch, and ChainPq FreezeCutover refusal.
/// Act: invoke admit_payment_composition across all four malformed input forms and downcast Error::source.
/// Assert: each returns Err(Declaration(expected_error)) naming its mismatched or unsupported fields, with downcastable Error::source.
#[test]
fn admit_refuses_invalid_input_forms_and_preserves_declaration_source() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides::default());
    let cases = [
        (
            "digest asset form",
            PaymentInputFormDescriptor::LockCreation {
                payment_identifier: PaymentIdentifier::Native,
                chain_namespace: Caip2ChainNamespace::Eip155,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
                payment_asset_form: PaymentAssetIdFormDescriptor::Digest,
                signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
                minimum_settlement_tier: SettlementTierIdentifier::Soft,
            },
            PaymentDeclarationError::PaymentAssetFormMismatch {
                payment_identifier: PaymentIdentifier::Native,
                expected_form: PaymentAssetIdFormDescriptor::Caip19Native,
                actual_form: PaymentAssetIdFormDescriptor::Digest,
            },
        ),
        (
            "mixed chain geometry",
            PaymentInputFormDescriptor::LockCreation {
                payment_identifier: PaymentIdentifier::Native,
                chain_namespace: Caip2ChainNamespace::Eip155,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
                payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
                signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
                minimum_settlement_tier: SettlementTierIdentifier::Soft,
            },
            PaymentDeclarationError::ChainGeometryMismatch {
                chain_namespace: Caip2ChainNamespace::Eip155,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
                signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
            },
        ),
        (
            "mismatched delivery proof",
            PaymentInputFormDescriptor::DeliveryRelease {
                payment_identifier: PaymentIdentifier::Native,
                chain_namespace: Caip2ChainNamespace::Eip155,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
                payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
                signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
                delivery_statement_form:
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
                delivery_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                minimum_settlement_tier: SettlementTierIdentifier::Soft,
            },
            PaymentDeclarationError::DeliveryProofFormMismatch {
                statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
                expected_proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
                actual_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
            },
        ),
        (
            "freeze cutover on chainpq",
            PaymentInputFormDescriptor::ExpiryRefund {
                payment_identifier: PaymentIdentifier::Native,
                chain_namespace: Caip2ChainNamespace::ChainPq,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
                signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
                refund_trigger: ExpiryRefundTrigger::FreezeCutover,
                minimum_settlement_tier: SettlementTierIdentifier::Soft,
            },
            PaymentDeclarationError::FreezeCutoverUnsupportedOnNamespace {
                chain_namespace: Caip2ChainNamespace::ChainPq,
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .iter()
        .map(|&(_, form, _)| {
            let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides {
                input_form: Some(form),
                ..PaymentAcceptancePayloadOverrides::default()
            });
            admit_payment_composition(&deps, params.clone(), payload)
        })
        .collect();

    // Assert
    for ((case, _, expected_inner), outcome) in cases.iter().zip(outcomes.iter()) {
        let err = outcome.as_ref().expect_err(case);
        assert_eq!(
            err,
            &PaymentCompositionRefusal::Declaration(expected_inner.clone()),
            "{case}"
        );
        let source_inner = err
            .source()
            .and_then(|src| src.downcast_ref::<PaymentDeclarationError>());
        assert_eq!(source_inner, Some(expected_inner), "{case}");
    }
} // admit_refuses_invalid_input_forms_and_preserves_declaration_source

/// Covers: IC-05, BS28, BRANCH-ACCEPT-INPUT-FORM-MEMBER-MISMATCH
/// Contract: admit_payment_composition refuses a valid input form whose PaymentIdentifier disagrees with declaration.member_id.
/// Arrange: Native acceptance params paired with a valid ContractAsset LockCreation input form.
/// Act: invoke admit_payment_composition.
/// Assert: returns Err(InputFormMemberMismatch { declaration_member: Native, input_member: ContractAsset }).
#[test]
fn admit_refuses_input_form_member_mismatch() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides::default());
    let contract_input = PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::ContractAsset,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides {
        input_form: Some(contract_input),
        ..PaymentAcceptancePayloadOverrides::default()
    });

    // Act
    let outcome = admit_payment_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(PaymentCompositionRefusal::InputFormMemberMismatch {
            declaration_member: PaymentIdentifier::Native,
            input_member: PaymentIdentifier::ContractAsset,
        })
    );
} // admit_refuses_input_form_member_mismatch

/// Covers: IC-05, LC-05, BRANCH-ACCEPT-INPUT-FORM-OPERATION-MISMATCH
/// Contract: admit_payment_composition refuses a valid input form whose PaymentOperationKind disagrees with plan_params.operation_kind.
/// Arrange: CreateLock plan paired with a valid Native Eip155 DeliveryRelease input form.
/// Act: invoke admit_payment_composition.
/// Assert: returns Err(InputFormOperationMismatch { plan_operation: CreateLock, input_operation: ReleaseOnDelivery }).
#[test]
fn admit_refuses_input_form_operation_mismatch() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides::default());
    let release_input = PaymentInputFormDescriptor::DeliveryRelease {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        delivery_statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        delivery_proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides {
        input_form: Some(release_input),
        ..PaymentAcceptancePayloadOverrides::default()
    });

    // Act
    let outcome = admit_payment_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(PaymentCompositionRefusal::InputFormOperationMismatch {
            plan_operation: PaymentOperationKind::CreateLock,
            input_operation: PaymentOperationKind::ReleaseOnDelivery,
        })
    );
} // admit_refuses_input_form_operation_mismatch

/// Covers: IC-05, LC-05, BS28, BRANCH-ACCEPT-INPUT-FORM-NAMESPACE-MISMATCH
/// Contract: admit_payment_composition refuses a valid input form whose Caip2ChainNamespace disagrees with plan_params.chain_id.namespace().
/// Arrange: Eip155 CreateLock plan paired with a valid ChainPq LockCreation input form.
/// Act: invoke admit_payment_composition.
/// Assert: returns Err(InputFormChainNamespaceMismatch { plan_namespace: Eip155, input_namespace: ChainPq }).
#[test]
fn admit_refuses_input_form_chain_namespace_mismatch() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides::default());
    let pq_lock_input = PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::ChainPq,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides {
        input_form: Some(pq_lock_input),
        ..PaymentAcceptancePayloadOverrides::default()
    });

    // Act
    let outcome = admit_payment_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(PaymentCompositionRefusal::InputFormChainNamespaceMismatch {
            plan_namespace: Caip2ChainNamespace::Eip155,
            input_namespace: Caip2ChainNamespace::ChainPq,
        })
    );
} // admit_refuses_input_form_chain_namespace_mismatch

/// Covers: IC-05, LC-05, RO-02, BRANCH-ACCEPT-INPUT-FORM-TIER-INSUFFICIENT
/// Contract: admit_payment_composition refuses an input form declaring a weaker SettlementTierIdentifier than plan_params.minimum_settlement_tier.
/// Arrange: Hard-tier CreateLock plan paired with a Soft-tier LockCreation input form.
/// Act: invoke admit_payment_composition.
/// Assert: returns Err(InputFormTierBelowPlanMinimum { plan_minimum_tier: Hard, input_tier: Soft }).
#[test]
fn admit_refuses_input_form_tier_below_plan_minimum() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let hard_plan = build_payment_plan_params(PaymentPlanParamsOverrides {
        minimum_settlement_tier: Some(SettlementTierIdentifier::Hard),
        ..PaymentPlanParamsOverrides::default()
    });
    let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides {
        plan_params: Some(hard_plan),
        ..PaymentAcceptanceParamsOverrides::default()
    });
    let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides::default());

    // Act
    let outcome = admit_payment_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(PaymentCompositionRefusal::InputFormTierBelowPlanMinimum {
            plan_minimum_tier: SettlementTierIdentifier::Hard,
            input_tier: SettlementTierIdentifier::Soft,
        })
    );
} // admit_refuses_input_form_tier_below_plan_minimum

/// Covers: IC-05, BRANCH-ACCEPT-UNACCEPTED-INPUT-FORM
/// Contract: admit_payment_composition refuses a well-formed, aligned input form descriptor absent from declaration.accepted_input_forms.
/// Arrange: default Soft-only Native member declaration paired with a valid Settled-tier LockCreation input form that satisfies the Soft plan minimum but is absent from accepted_input_forms.
/// Act: invoke admit_payment_composition.
/// Assert: returns Err(UnacceptedInputForm { member_id: Native, input_form }).
#[test]
fn admit_refuses_unaccepted_input_form_absent_from_declaration() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides::default());
    let settled_lock_input = PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        minimum_settlement_tier: SettlementTierIdentifier::Settled,
    };
    let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides {
        input_form: Some(settled_lock_input),
        ..PaymentAcceptancePayloadOverrides::default()
    });

    // Act
    let outcome = admit_payment_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(PaymentCompositionRefusal::UnacceptedInputForm {
            member_id: PaymentIdentifier::Native,
            input_form: settled_lock_input,
        })
    );
} // admit_refuses_unaccepted_input_form_absent_from_declaration

/// Covers: IC-05, LC-05, LC-10, BRANCH-ACCEPT-COMPENSABLE-FINALIZER-INVALID
/// Contract: admit_payment_composition refuses a Compensable CreateLock stage whose finalizer_operation is None or anything other than Some(ReleaseOnDelivery).
/// Arrange: Compensable CreateLock acceptance params across three invalid finalizer slots (None, Some(CreateLock), Some(RefundOnExpiry)).
/// Act: invoke admit_payment_composition for each invalid finalizer wiring.
/// Assert: each returns Err(InvalidCompensableFinalizer { operation_kind: CreateLock, wired_finalizer }).
#[test]
fn admit_refuses_invalid_compensable_finalizer_wiring() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides::default());
    let bad_finalizers = [
        ("absent", None),
        ("create_lock", Some(PaymentOperationKind::CreateLock)),
        (
            "refund_on_expiry",
            Some(PaymentOperationKind::RefundOnExpiry),
        ),
    ];

    // Act
    let outcomes: Vec<_> = bad_finalizers
        .iter()
        .map(|&(_, wired_finalizer)| {
            let wiring = build_payment_stage_finality_wiring(PaymentStageFinalityWiringOverrides {
                finalizer_operation: Some(wired_finalizer),
                ..PaymentStageFinalityWiringOverrides::default()
            });
            let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides {
                finality_wiring: Some(wiring),
                ..PaymentAcceptanceParamsOverrides::default()
            });
            admit_payment_composition(&deps, params, payload)
        })
        .collect();

    // Assert
    for (&(case, wired_finalizer), outcome) in bad_finalizers.iter().zip(outcomes.iter()) {
        assert_eq!(
            outcome,
            &Err(PaymentCompositionRefusal::InvalidCompensableFinalizer {
                operation_kind: PaymentOperationKind::CreateLock,
                wired_finalizer,
            }),
            "{case}"
        );
    }
} // admit_refuses_invalid_compensable_finalizer_wiring

/// Covers: IC-05, LC-05, LC-10, BRANCH-ACCEPT-COMPENSABLE-COMPENSATION-INVALID
/// Contract: admit_payment_composition refuses a Compensable CreateLock stage with valid ReleaseOnDelivery finalizer whose compensation_operation is None or anything other than Some(RefundOnExpiry).
/// Arrange: Compensable CreateLock acceptance params with Some(ReleaseOnDelivery) finalizer across three invalid compensation slots (None, Some(CreateLock), Some(ReleaseOnDelivery)).
/// Act: invoke admit_payment_composition for each invalid compensation wiring.
/// Assert: each returns Err(InvalidCompensableCompensation { operation_kind: CreateLock, wired_compensation }).
#[test]
fn admit_refuses_invalid_compensable_compensation_wiring() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides::default());
    let bad_compensations = [
        ("absent", None),
        ("create_lock", Some(PaymentOperationKind::CreateLock)),
        (
            "release_on_delivery",
            Some(PaymentOperationKind::ReleaseOnDelivery),
        ),
    ];

    // Act
    let outcomes: Vec<_> = bad_compensations
        .iter()
        .map(|&(_, wired_compensation)| {
            let wiring = build_payment_stage_finality_wiring(PaymentStageFinalityWiringOverrides {
                compensation_operation: Some(wired_compensation),
                ..PaymentStageFinalityWiringOverrides::default()
            });
            let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides {
                finality_wiring: Some(wiring),
                ..PaymentAcceptanceParamsOverrides::default()
            });
            admit_payment_composition(&deps, params, payload)
        })
        .collect();

    // Assert
    for (&(case, wired_compensation), outcome) in bad_compensations.iter().zip(outcomes.iter()) {
        assert_eq!(
            outcome,
            &Err(PaymentCompositionRefusal::InvalidCompensableCompensation {
                operation_kind: PaymentOperationKind::CreateLock,
                wired_compensation,
            }),
            "{case}"
        );
    }
} // admit_refuses_invalid_compensable_compensation_wiring

/// Covers: IC-05, LC-05, LC-10, BRANCH-ACCEPT-TERMINAL-WIRING-FORBIDDEN
/// Contract: admit_payment_composition refuses any Terminal stage (ReleaseOnDelivery or RefundOnExpiry) declaring a finalizer or compensation operation.
/// Arrange: Terminal ReleaseOnDelivery and RefundOnExpiry plans paired with three disallowed wiring combinations (finalizer only, compensation only, and both).
/// Act: invoke admit_payment_composition across all six terminal-wiring combinations.
/// Assert: each returns Err(TerminalWiringDisallowed) naming the operation_kind, wired_finalizer, and wired_compensation.
#[test]
fn admit_refuses_terminal_stage_with_finalizer_or_compensation_wiring() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let release_input = PaymentInputFormDescriptor::DeliveryRelease {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        delivery_statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        delivery_proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let refund_input = PaymentInputFormDescriptor::ExpiryRefund {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        refund_trigger: ExpiryRefundTrigger::DeadlineLapsed,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let operations = [
        (
            "release",
            PaymentOperationKind::ReleaseOnDelivery,
            release_input,
        ),
        ("refund", PaymentOperationKind::RefundOnExpiry, refund_input),
    ];
    let bad_wirings = [
        (
            "finalizer only",
            Some(PaymentOperationKind::ReleaseOnDelivery),
            None,
        ),
        (
            "compensation only",
            None,
            Some(PaymentOperationKind::RefundOnExpiry),
        ),
        (
            "finalizer and compensation",
            Some(PaymentOperationKind::ReleaseOnDelivery),
            Some(PaymentOperationKind::RefundOnExpiry),
        ),
    ];

    // Act
    let mut results = Vec::new();
    for &(operation_case, op, input_form) in &operations {
        for &(wiring_case, wired_finalizer, wired_compensation) in &bad_wirings {
            let plan = build_payment_plan_params(PaymentPlanParamsOverrides {
                operation_kind: Some(op),
                ..PaymentPlanParamsOverrides::default()
            });
            let wiring = build_payment_stage_finality_wiring(PaymentStageFinalityWiringOverrides {
                finalizer_operation: Some(wired_finalizer),
                compensation_operation: Some(wired_compensation),
                downstream_refusal_posture: Some(DownstreamRefusalPosture::Isolated),
            });
            let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides {
                plan_params: Some(plan),
                finality_wiring: Some(wiring),
                ..PaymentAcceptanceParamsOverrides::default()
            });
            let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides {
                input_form: Some(input_form),
                ..PaymentAcceptancePayloadOverrides::default()
            });
            results.push((
                (operation_case, wiring_case),
                op,
                wired_finalizer,
                wired_compensation,
                admit_payment_composition(&deps, params, payload),
            ));
        }
    }

    // Assert
    for (case, op, wired_finalizer, wired_compensation, outcome) in results {
        assert_eq!(
            outcome,
            Err(PaymentCompositionRefusal::TerminalWiringDisallowed {
                operation_kind: op,
                wired_finalizer,
                wired_compensation,
            }),
            "{case:?}"
        );
    }
} // admit_refuses_terminal_stage_with_finalizer_or_compensation_wiring

/// Covers: IC-05, LC-05, LC-10, BRANCH-ACCEPT-TERMINAL-PRECEDES-REFUSAL
/// Contract: admit_payment_composition refuses a Terminal stage with empty wiring when downstream_refusal_posture is UpstreamOfRefusal.
/// Arrange: Terminal ReleaseOnDelivery and RefundOnExpiry stages with None finalizer, None compensation, and DownstreamRefusalPosture::UpstreamOfRefusal.
/// Act: invoke admit_payment_composition on both terminal operations.
/// Assert: both return Err(TerminalPrecedesRefusalCapableStage { operation_kind }).
#[test]
fn admit_refuses_terminal_stage_upstream_of_refusal_capable_stage() {
    // Arrange
    let deps = build_payment_acceptance_deps(PaymentAcceptanceDepsOverrides::default());
    let release_input = PaymentInputFormDescriptor::DeliveryRelease {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        delivery_statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        delivery_proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let refund_input = PaymentInputFormDescriptor::ExpiryRefund {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        refund_trigger: ExpiryRefundTrigger::DeadlineLapsed,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let cases = [
        (
            "release",
            PaymentOperationKind::ReleaseOnDelivery,
            release_input,
        ),
        ("refund", PaymentOperationKind::RefundOnExpiry, refund_input),
    ];
    let upstream_terminal_wiring =
        build_payment_stage_finality_wiring(PaymentStageFinalityWiringOverrides {
            finalizer_operation: Some(None),
            compensation_operation: Some(None),
            downstream_refusal_posture: Some(DownstreamRefusalPosture::UpstreamOfRefusal),
        });

    // Act
    let outcomes: Vec<_> = cases
        .iter()
        .map(|&(_, op, input_form)| {
            let plan = build_payment_plan_params(PaymentPlanParamsOverrides {
                operation_kind: Some(op),
                ..PaymentPlanParamsOverrides::default()
            });
            let params = build_payment_acceptance_params(PaymentAcceptanceParamsOverrides {
                plan_params: Some(plan),
                finality_wiring: Some(upstream_terminal_wiring),
                ..PaymentAcceptanceParamsOverrides::default()
            });
            let payload = build_payment_acceptance_payload(PaymentAcceptancePayloadOverrides {
                input_form: Some(input_form),
                ..PaymentAcceptancePayloadOverrides::default()
            });
            admit_payment_composition(&deps, params, payload)
        })
        .collect();

    // Assert
    for ((case, op, _), outcome) in cases.iter().zip(outcomes.iter()) {
        assert_eq!(
            outcome,
            &Err(
                PaymentCompositionRefusal::TerminalPrecedesRefusalCapableStage {
                    operation_kind: *op,
                }
            ),
            "{case}"
        );
    }
} // admit_refuses_terminal_stage_upstream_of_refusal_capable_stage
