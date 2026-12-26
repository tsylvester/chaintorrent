//! Unit tests covering pre-dispatch `expected_outcome_form` and store-plan operation validation branches of [`super::reconcile_delivery_stage`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    ObservedSettlementFactKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
    build_execution_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallParamsOverrides, build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParamsOverrides, IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordForm,
    IdempotencyOutcomeRecordFormOverrides, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, ObservedSettlementOutcomeFormParams,
    OutcomeOutputSlotDeclarationOverrides, SingleUseCustodySlotForm,
    build_derived_table_plan_params, build_idempotency_outcome_record_form,
    build_outcome_output_slot_declaration,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;

use crate::acceptance::{
    DeliveryStageOutputFormsOverrides, DeliveryStageOutputSlotForm,
    build_delivery_stage_output_forms,
};
use crate::declaration::{
    ClaimLineageFormOverrides, ClaimLineageMode, DeliveryStageCrashRepetitionBehavior,
    DeliveryStageFinalityDeclarationOverrides, DeliveryStageFinalityMode,
    DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageOperationKind,
    DeliveryStageOutputSlot, DeliveryStageRefusalCapability, build_claim_lineage_form,
    build_delivery_stage_finality_declaration,
};
use crate::port::IDeliveryStagePort;
use crate::reconcile::reconcile_delivery_stage;

use super::interface::DeliveryStageReconcileError;
use super::mock::{
    DeliveryStageReconcileDepsOverrides, DeliveryStageReconcileParamsOverrides,
    DeliveryStageReconcilePayloadOverrides, build_delivery_stage_reconcile_deps,
    build_delivery_stage_reconcile_params, build_delivery_stage_reconcile_payload,
};
use super::test_harness::{ScriptedDeliveryPort, StoreFixture, poll_ready};

// Covers: XA-03@v3, CD-06@v3, BRANCH-RECONCILE-EXPECTED-OUTCOME-FORM-INVALID@v3
// Contract: Non-OutputProducts expected_outcome_form, non-handover with single-use slot, handover without matching single-use slot, and SagaFinalizer on handover with single-use slot all refuse with ExpectedOutcomeFormInvalid.
// Arrange: four invalid expected_outcome_form cases across Mint and ClaimLineage(IssuanceSecretHandover).
// Act: invoke reconcile_delivery_stage on each case.
// Assert: every case resolves to Err(ExpectedOutcomeFormInvalid { operation_kind }).
#[test]
fn pre_dispatch_refuses_invalid_expected_outcome_forms() {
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

    // Act & Assert
    // 1. ObservedSettlement arm_form instead of OutputProducts.
    let obs_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        },
    );
    let params = build_delivery_stage_reconcile_params(Default::default());
    let payload = build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
        expected_outcome_form: Some(obs_form),
        ..Default::default()
    });
    assert_eq!(
        poll_ready(reconcile_delivery_stage(&deps, params.clone(), payload)),
        Err(DeliveryStageReconcileError::ExpectedOutcomeFormInvalid {
            operation_kind: DeliveryStageOperationKind::Mint,
        })
    );

    // 2. Non-handover (Mint) declaring a single-use claim-once slot.
    let su_form = build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides {
        arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
            output_slots: vec![build_outcome_output_slot_declaration(
                OutcomeOutputSlotDeclarationOverrides {
                    custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
                    single_use_custody_form: Some(Some(SingleUseCustodySlotForm::IssuanceSecret(
                        IssuanceSecretFormDescriptor::C12MpCat5Asset,
                    ))),
                    ..Default::default()
                },
            )],
        }),
        ..Default::default()
    });
    let payload_su =
        build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
            expected_outcome_form: Some(su_form.clone()),
            ..Default::default()
        });
    assert_eq!(
        poll_ready(reconcile_delivery_stage(&deps, params, payload_su)),
        Err(DeliveryStageReconcileError::ExpectedOutcomeFormInvalid {
            operation_kind: DeliveryStageOperationKind::Mint,
        })
    );

    // 3. Handover primary scope missing single-use claim-once slot or mismatched descriptor.
    let handover_claim = build_claim_lineage_form(ClaimLineageFormOverrides {
        lineage_mode: Some(ClaimLineageMode::IssuanceSecretHandover),
        replacement_statement_form: Some(None),
        ..Default::default()
    });
    let compensable_finality =
        build_delivery_stage_finality_declaration(DeliveryStageFinalityDeclarationOverrides {
            finality_mode: Some(DeliveryStageFinalityMode::Compensable),
            crash_repetition: Some(DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey),
            refusal_capability: Some(DeliveryStageRefusalCapability::MayFollowOwnEffect),
            declares_idempotent_finalizer: Some(true),
            declares_idempotent_compensation: Some(true),
            ..Default::default()
        });
    let handover_forms = build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
        admitted_form: Some(DeliveryStageFormDescriptor::ClaimLineage(handover_claim)),
        operation_kind: Some(DeliveryStageOperationKind::ClaimLineage),
        verified_verifier_form: Some(None),
        finality: Some(compensable_finality),
        output_slots: Some(BTreeMap::from([(
            DeliveryStageOutputSlot::HandedOverIssuanceSecret,
            DeliveryStageOutputSlotForm::HandedOverIssuanceSecret {
                form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                single_use_scope: boundary_wrappers::single_use_wrapper::SingleUseScope::AssetScope,
            },
        )])),
        ..Default::default()
    });
    let handover_params =
        build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
            admitted_output_forms: Some(handover_forms),
            ..Default::default()
        });
    // 3a: multi-use only on handover primary scope
    let payload_multi = build_delivery_stage_reconcile_payload(Default::default());
    assert_eq!(
        poll_ready(reconcile_delivery_stage(
            &deps,
            handover_params.clone(),
            payload_multi
        )),
        Err(DeliveryStageReconcileError::ExpectedOutcomeFormInvalid {
            operation_kind: DeliveryStageOperationKind::ClaimLineage,
        })
    );
    // 3b: mismatched IssuanceSecretFormDescriptor
    let wrong_su_form =
        build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides {
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![build_outcome_output_slot_declaration(
                    OutcomeOutputSlotDeclarationOverrides {
                        custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
                        single_use_custody_form: Some(Some(
                            SingleUseCustodySlotForm::IssuanceSecret(
                                IssuanceSecretFormDescriptor::C12MpCat3Asset,
                            ),
                        )),
                        ..Default::default()
                    },
                )],
            }),
            ..Default::default()
        });
    let payload_wrong_su =
        build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
            expected_outcome_form: Some(wrong_su_form),
            ..Default::default()
        });
    assert_eq!(
        poll_ready(reconcile_delivery_stage(
            &deps,
            handover_params.clone(),
            payload_wrong_su
        )),
        Err(DeliveryStageReconcileError::ExpectedOutcomeFormInvalid {
            operation_kind: DeliveryStageOperationKind::ClaimLineage,
        })
    );
    // 3c: two single-use slots on handover primary scope
    let two_su_slots =
        build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides {
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![
                    build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
                        slot_index: Some(0),
                        custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
                        single_use_custody_form: Some(Some(
                            SingleUseCustodySlotForm::IssuanceSecret(
                                IssuanceSecretFormDescriptor::C12MpCat5Asset,
                            ),
                        )),
                    }),
                    build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
                        slot_index: Some(1),
                        custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
                        single_use_custody_form: Some(Some(
                            SingleUseCustodySlotForm::IssuanceSecret(
                                IssuanceSecretFormDescriptor::C12MpCat5Asset,
                            ),
                        )),
                    }),
                ],
            }),
            ..Default::default()
        });
    let payload_two_su =
        build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
            expected_outcome_form: Some(two_su_slots),
            ..Default::default()
        });
    assert_eq!(
        poll_ready(reconcile_delivery_stage(
            &deps,
            handover_params.clone(),
            payload_two_su
        )),
        Err(DeliveryStageReconcileError::ExpectedOutcomeFormInvalid {
            operation_kind: DeliveryStageOperationKind::ClaimLineage,
        })
    );

    // 4. SagaFinalizer hook on handover declaring a single-use slot must fail.
    let finalizer_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            ..Default::default()
        },
    );
    let payload_finalizer_su =
        build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
            idempotency_key: Some(finalizer_key),
            expected_outcome_form: Some(su_form),
            ..Default::default()
        });
    assert_eq!(
        poll_ready(reconcile_delivery_stage(
            &deps,
            handover_params,
            payload_finalizer_su
        )),
        Err(DeliveryStageReconcileError::ExpectedOutcomeFormInvalid {
            operation_kind: DeliveryStageOperationKind::ClaimLineage,
        })
    );
} // pre_dispatch_refuses_invalid_expected_outcome_forms

// Covers: XA-03@v3, BRANCH-RECONCILE-STORE-PLAN-OPERATION-MISSING@v3
// Contract: Missing ResumeStageByKey, RenewStageLease, or SettleStageOutcome in store_call_params.plan_params fails closed in ascending order.
// Arrange: three store plan configs each omitting one required operation in ascending order.
// Act: invoke reconcile_delivery_stage for each deficient store plan.
// Assert: returns StorePlanMissingRequiredOperation naming the lowest missing required operation.
#[test]
fn pre_dispatch_refuses_store_plan_missing_required_operations_in_ascending_order() {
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

    let cases = [
        (
            "BRANCH-RECONCILE-STORE-PLAN-OPERATION-MISSING: missing_resume_stage_by_key",
            IdempotencyStoreOperationKind::AcquireStageLease,
            BTreeSet::from([
                IdempotencyStoreOperationKind::RenewStageLease,
                IdempotencyStoreOperationKind::SettleStageOutcome,
            ]),
            IdempotencyStoreOperationKind::ResumeStageByKey,
        ),
        (
            "BRANCH-RECONCILE-STORE-PLAN-OPERATION-MISSING: missing_renew_stage_lease",
            IdempotencyStoreOperationKind::ResumeStageByKey,
            BTreeSet::from([IdempotencyStoreOperationKind::SettleStageOutcome]),
            IdempotencyStoreOperationKind::RenewStageLease,
        ),
        (
            "BRANCH-RECONCILE-STORE-PLAN-OPERATION-MISSING: missing_settle_stage_outcome",
            IdempotencyStoreOperationKind::ResumeStageByKey,
            BTreeSet::from([IdempotencyStoreOperationKind::RenewStageLease]),
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ),
    ];

    // Act & Assert
    for (case_name, primary, additional, expected_missing) in cases {
        let plan = IdempotencyStorePlanParams::from_operations(build_derived_table_plan_params(
            DerivedTablePlanParamsOverrides {
                primary_operation: Some(primary),
                additional_operations: Some(additional),
                ..Default::default()
            },
        ));
        let params = build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
            store_call_params: Some(build_idempotency_store_call_params(
                IdempotencyStoreCallParamsOverrides {
                    identifier: Some(IdempotencyStoreIdentifier::Redb),
                    plan_params: Some(plan),
                },
            )),
            ..Default::default()
        });
        let payload = build_delivery_stage_reconcile_payload(Default::default());
        assert_eq!(
            poll_ready(reconcile_delivery_stage(&deps, params, payload)),
            Err(
                DeliveryStageReconcileError::StorePlanMissingRequiredOperation {
                    operation_kind: expected_missing,
                }
            ),
            "{case_name}"
        );
    }
} // pre_dispatch_refuses_store_plan_missing_required_operations_in_ascending_order
