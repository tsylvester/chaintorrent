//! Unit tests covering pre-dispatch member selection, start timestamp, admitted-form consistency, ownership guard, and execution-scope validation branches of [`super::reconcile_delivery_stage`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, build_idempotency_call_execution_context,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteChainFormsIdentifier,
};
use protocol_products::delivery_statements::{DeliveryStatementFormDescriptor, VerifierForm};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use crate::acceptance::{DeliveryStageOutputFormsOverrides, build_delivery_stage_output_forms};
use crate::declaration::{
    ClaimLineageFormOverrides, ClaimLineageMode, DeliveryStageCrashRepetitionBehavior,
    DeliveryStageFinalityDeclarationOverrides, DeliveryStageFinalityMode,
    DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageOperationKind,
    DeliveryStageRefusalCapability, MintDeliveryFormOverrides, build_claim_lineage_form,
    build_delivery_stage_finality_declaration, build_mint_delivery_form,
};
use crate::port::IDeliveryStagePort;
use crate::reconcile::reconcile_delivery_stage;

use super::interface::DeliveryStageReconcileError;
use super::mock::{
    DeliveryStageReconcileDepsOverrides, DeliveryStageReconcileParamsOverrides,
    DeliveryStageReconcilePayloadOverrides, build_delivery_stage_reconcile_deps,
    build_delivery_stage_reconcile_params, build_delivery_stage_reconcile_payload,
};
use super::test_harness::{
    ScriptedDeliveryPort, StoreFixture, poll_ready, with_captured_telemetry,
};

// Covers: XA-03, BRANCH-RECONCILE-UNSELECTED-DELIVERY-MEMBER
// Contract: Missing delivery member refuses ahead of store or port calls inside the delivery_stage_reconcile span with error_kind = "unselected_delivery_member".
// Arrange: empty DeliveryStageReconcileDeps::delivery_members and valid params/payload.
// Act: invoke reconcile_delivery_stage inside captured tracing subscriber.
// Assert: resolves to Err(UnselectedDeliveryMember { identifier: SettlementDelivery }) and emits delivery_stage_reconcile span plus unselected_delivery_member error event.
#[test]
fn pre_dispatch_refuses_unselected_delivery_member_and_emits_telemetry() {
    // Arrange
    let deps = build_delivery_stage_reconcile_deps(Default::default());
    let params = build_delivery_stage_reconcile_params(Default::default());
    let payload = build_delivery_stage_reconcile_payload(Default::default());

    // Act
    let (result, telemetry) =
        with_captured_telemetry(|| poll_ready(reconcile_delivery_stage(&deps, params, payload)));

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageReconcileError::UnselectedDeliveryMember {
            identifier: DeliveryStageIdentifier::SettlementDelivery,
        })
    );
    let data = telemetry.lock().expect("telemetry lock");
    assert_eq!(data.active_entered_spans, 0);
    assert!(
        data.spans
            .iter()
            .any(|(name, fields)| name == "delivery_stage_reconcile"
                && fields.get("delivery_member_id").map(String::as_str)
                    == Some("settlement_delivery")
                && fields.get("store_member_id").map(String::as_str) == Some("redb"))
    );
    assert!(data.events.iter().any(|ev| {
        ev.get("error_kind").map(String::as_str) == Some("unselected_delivery_member")
            && ev.contains_key("duration_micros")
    }));
} // pre_dispatch_refuses_unselected_delivery_member_and_emits_telemetry

// Covers: XA-03, BRANCH-RECONCILE-ZERO-START-TIMESTAMP
// Contract: Zero call_started_at_unix_millis fails closed ahead of any store or delivery port call.
// Arrange: registered delivery member, valid params, and payload with call_started_at_unix_millis == 0.
// Act: invoke reconcile_delivery_stage.
// Assert: resolves to Err(ZeroReconcileStartTimestamp) with zero port calls.
#[test]
fn pre_dispatch_refuses_zero_start_timestamp() {
    // Arrange
    let store = StoreFixture::new();
    let (port, port_state) = ScriptedDeliveryPort::new();
    let mut delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port));
    let deps = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members),
        idempotency_store: Some(store.store_deps.clone()),
    });
    let params = build_delivery_stage_reconcile_params(Default::default());
    let payload = build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(0_u64),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let result = poll_ready(reconcile_delivery_stage(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(DeliveryStageReconcileError::ZeroReconcileStartTimestamp)
    );
    let guard = port_state.lock().expect("port state");
    assert!(guard.inspect_calls.is_empty());
    assert!(guard.invoke_calls.is_empty());
} // pre_dispatch_refuses_zero_start_timestamp

// Covers: XA-03, CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, BRANCH-RECONCILE-INCONSISTENT-ADMITTED-FORMS
// Contract: Every internal inconsistency on admitted_output_forms (operation_kind mismatch, verifier_form mismatch, statement/release incompatibility, Evm paired with PostQuantumOnly, or Handover missing HandedOverIssuanceSecret slot) refuses with AdmittedOutputFormsInconsistent.
// Arrange: five mutated DeliveryStageOutputForms covering each consistency check.
// Act: invoke reconcile_delivery_stage for each mutated forms value.
// Assert: every case resolves to Err(AdmittedOutputFormsInconsistent).
#[test]
fn pre_dispatch_refuses_all_inconsistent_admitted_output_forms() {
    // Arrange
    let store = StoreFixture::new();
    let (port, _) = ScriptedDeliveryPort::new();
    let mut delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port));
    let deps = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members),
        idempotency_store: Some(store.store_deps.clone()),
    });

    let evm_mint = build_mint_delivery_form(MintDeliveryFormOverrides {
        statement_form: Some(DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint),
        chain_forms: Some(SuiteChainFormsIdentifier::Evm),
        signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
        ..Default::default()
    });
    let handover_form = build_claim_lineage_form(ClaimLineageFormOverrides {
        lineage_mode: Some(ClaimLineageMode::IssuanceSecretHandover),
        replacement_statement_form: Some(None),
        ..Default::default()
    });

    let bad_forms = [
        (
            "BRANCH-RECONCILE-INCONSISTENT-ADMITTED-FORMS: operation_kind_mismatch",
            build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
                operation_kind: Some(DeliveryStageOperationKind::ResaleTransfer),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-RECONCILE-INCONSISTENT-ADMITTED-FORMS: verifier_form_mismatch",
            build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
                verified_verifier_form: Some(Some(VerifierForm::Lnp22VeCat3RegimeA)),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-RECONCILE-INCONSISTENT-ADMITTED-FORMS: release_statement_incompatibility",
            build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
                release_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                ),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-RECONCILE-INCONSISTENT-ADMITTED-FORMS: evm_without_dual_stage",
            build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
                admitted_form: Some(DeliveryStageFormDescriptor::Mint(evm_mint)),
                operation_kind: Some(DeliveryStageOperationKind::Mint),
                verified_verifier_form: Some(Some(evm_mint.verifier_form())),
                release_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                compatibility_statement_form: Some(
                    CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                ),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-RECONCILE-INCONSISTENT-ADMITTED-FORMS: handover_missing_secret_slot",
            build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
                admitted_form: Some(DeliveryStageFormDescriptor::ClaimLineage(handover_form)),
                operation_kind: Some(DeliveryStageOperationKind::ClaimLineage),
                verified_verifier_form: Some(None),
                output_slots: Some(BTreeMap::new()),
                ..Default::default()
            }),
        ),
    ];

    // Act & Assert
    for (case_name, forms) in bad_forms {
        let params = build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
            admitted_output_forms: Some(forms),
            ..Default::default()
        });
        let payload = build_delivery_stage_reconcile_payload(Default::default());
        let res = poll_ready(reconcile_delivery_stage(&deps, params, payload));
        assert_eq!(
            res,
            Err(DeliveryStageReconcileError::AdmittedOutputFormsInconsistent),
            "{case_name}"
        );
    }
} // pre_dispatch_refuses_all_inconsistent_admitted_output_forms

// Covers: XA-03, CD-01, CD-02, CD-03, CD-05, CD-06, BRANCH-RECONCILE-OWNERSHIP-GUARD-MISSING
// Contract: Ownership-mutating forms with enforces_delivery_only_ownership_guard == false refuse with DeliveryOnlyOwnershipGuardMissing.
// Arrange: consistent Mint forms with enforces_delivery_only_ownership_guard = false.
// Act: invoke reconcile_delivery_stage.
// Assert: resolves to Err(DeliveryOnlyOwnershipGuardMissing { operation_kind: Mint }).
#[test]
fn pre_dispatch_refuses_missing_delivery_only_ownership_guard() {
    // Arrange
    let store = StoreFixture::new();
    let (port, _) = ScriptedDeliveryPort::new();
    let mut delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port));
    let deps = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members),
        idempotency_store: Some(store.store_deps.clone()),
    });
    let params = build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
        enforces_delivery_only_ownership_guard: Some(false),
        ..Default::default()
    });
    let payload = build_delivery_stage_reconcile_payload(Default::default());

    // Act
    let res = poll_ready(reconcile_delivery_stage(&deps, params, payload));

    // Assert
    assert_eq!(
        res,
        Err(
            DeliveryStageReconcileError::DeliveryOnlyOwnershipGuardMissing {
                operation_kind: DeliveryStageOperationKind::Mint,
            }
        )
    );
} // pre_dispatch_refuses_missing_delivery_only_ownership_guard

// Covers: XA-03, BRANCH-RECONCILE-EXECUTION-SCOPE-DISALLOWED
// Contract: Disallowed primary or child-hook execution scopes (e.g., SagaFinalizer on Terminal, or InnerFamilyCall when StageExecution is declared) fail closed with ExecutionScopeDisallowed.
// Arrange: Terminal Mint declaration paired with SagaFinalizer key, and Compensable Mint declaration paired with InnerFamilyCall key.
// Act: invoke reconcile_delivery_stage on both mismatched scopes.
// Assert: resolves to exact ExecutionScopeDisallowed errors naming operation_kind, finality_mode, declared_scope, and actual_scope.
#[test]
fn pre_dispatch_refuses_disallowed_execution_scopes() {
    // Arrange
    let store = StoreFixture::new();
    let (port, _) = ScriptedDeliveryPort::new();
    let mut delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port));
    let deps = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members),
        idempotency_store: Some(store.store_deps.clone()),
    });

    // Case 1: SagaFinalizer on Terminal finality.
    let terminal_params = build_delivery_stage_reconcile_params(Default::default());
    let finalizer_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            ..Default::default()
        },
    );
    let payload = build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
        idempotency_key: Some(finalizer_key),
        ..Default::default()
    });

    // Act (case 1)
    let res1 = poll_ready(reconcile_delivery_stage(&deps, terminal_params, payload));

    // Assert (case 1)
    assert_eq!(
        res1,
        Err(DeliveryStageReconcileError::ExecutionScopeDisallowed {
            operation_kind: DeliveryStageOperationKind::Mint,
            finality_mode: DeliveryStageFinalityMode::Terminal,
            declared_scope: ExecutionIdempotencyScopeKind::StageExecution,
            actual_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
        })
    );

    // Arrange (case 2: InnerFamilyCall on Compensable declaration declaring StageExecution)
    let compensable_finality =
        build_delivery_stage_finality_declaration(DeliveryStageFinalityDeclarationOverrides {
            finality_mode: Some(DeliveryStageFinalityMode::Compensable),
            crash_repetition: Some(DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey),
            refusal_capability: Some(DeliveryStageRefusalCapability::MayFollowOwnEffect),
            declares_idempotent_finalizer: Some(true),
            declares_idempotent_compensation: Some(true),
            ..Default::default()
        });
    let compensable_forms = build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
        finality: Some(compensable_finality),
        ..Default::default()
    });
    let compensable_params =
        build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
            admitted_output_forms: Some(compensable_forms),
            ..Default::default()
        });
    let inner_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            ..Default::default()
        },
    );
    let inner_payload =
        build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
            idempotency_key: Some(inner_key),
            ..Default::default()
        });

    // Act (case 2)
    let res2 = poll_ready(reconcile_delivery_stage(
        &deps,
        compensable_params,
        inner_payload,
    ));

    // Assert (case 2)
    assert_eq!(
        res2,
        Err(DeliveryStageReconcileError::ExecutionScopeDisallowed {
            operation_kind: DeliveryStageOperationKind::Mint,
            finality_mode: DeliveryStageFinalityMode::Compensable,
            declared_scope: ExecutionIdempotencyScopeKind::StageExecution,
            actual_scope: ExecutionIdempotencyScopeKind::InnerFamilyCall,
        })
    );
} // pre_dispatch_refuses_disallowed_execution_scopes
