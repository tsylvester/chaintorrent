//! Unit tests covering conformant key-only rerun settlement across all four `ClaimLineage` modes (including `IssuanceSecretHandover` single-use claim-once custody) for [`super::reconcile_delivery_stage`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, OutputSlotCustodyMode,
    SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    build_execution_stage_idempotency_key, build_settled_output_slot,
    build_settlement_outcome_envelope,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, build_idempotency_call_execution_context,
};
use idempotency_store_port::declaration::{
    CustodyEligibleProtocolProduct, IdempotencyOutcomeArmForm,
    IdempotencyOutcomeRecordFormOverrides, OutcomeOutputSlotDeclarationOverrides,
    ProtocolProductCustodySlotParams, SingleUseCustodySlot, SingleUseCustodySlotForm,
    build_idempotency_outcome_record_form, build_outcome_output_slot_declaration,
};
use idempotency_store_port::error::RecoveredSingleUseInputs;
use idempotency_store_port::port::{
    ClaimSingleUseOutputsRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    build_issuance_secret_product,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::acceptance::{
    DeliveryStageOutputForms, DeliveryStageOutputFormsOverrides, DeliveryStageOutputSlotForm,
    build_delivery_stage_output_forms,
};
use crate::declaration::{
    ClaimLineageFormOverrides, ClaimLineageMode, DeliveryStageCrashRepetitionBehavior,
    DeliveryStageFinalityDeclarationOverrides, DeliveryStageFinalityMode,
    DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageOperationKind,
    DeliveryStageOutputSlot, DeliveryStageRefusalCapability, build_claim_lineage_form,
    build_delivery_stage_finality_declaration,
};
use crate::port::{
    ClaimLineageOutput, DeliveryStageAbsentStatusOverrides, DeliveryStageOutput,
    DeliveryStageSettlementSnapshot, IDeliveryStagePort, IssuanceSecretHandoverOutputOverrides,
    ParameterSetRetirementOutputOverrides, SidecarAdditionOutputOverrides,
    VoluntaryReplacementOutputOverrides, build_delivery_stage_absent_status,
    build_issuance_secret_handover_output, build_parameter_set_retirement_output,
    build_sidecar_addition_output, build_voluntary_replacement_output,
};

use super::mock::{
    DeliveryStageReconcileDepsOverrides, DeliveryStageReconcileParamsOverrides,
    DeliveryStageReconcilePayloadOverrides, build_delivery_stage_reconcile_deps,
    build_delivery_stage_reconcile_params, build_delivery_stage_reconcile_payload,
};
use super::test_harness::{
    INITIAL_UNIX_MILLIS, LAPSE_ADVANCE_MILLIS, ScriptedDeliveryPort, StoreFixture, nonzero_ts,
    poll_ready,
};
use super::test_rerun_settled_and_store::assert_rerun_settled_case;

// Covers: XA-03@v3, CD-06@v3, BRANCH-RECONCILE-RERUN-SETTLED@v3
// Contract: Conformant key-only rerun settles durably across multi-use ClaimLineage modes (SidecarAddition, VoluntaryReplacement, ParameterSetRetirement).
// Arrange: three lapsed-lease cases spanning SidecarAddition, VoluntaryReplacement, and ParameterSetRetirement.
// Act: invoke reconcile_delivery_stage for each case with directly built deps, params, and payload.
// Assert: every case resolves to SettledAfterRerun carrying the reclaimed FencingToken(2), ClaimLineage operation kind, and Hard observed_tier.
#[test]
fn rerun_settles_across_multi_use_claim_lineage_modes() {
    // Arrange
    let rerun_now = INITIAL_UNIX_MILLIS + LAPSE_ADVANCE_MILLIS;
    let sidecar_form = build_claim_lineage_form(ClaimLineageFormOverrides {
        lineage_mode: Some(ClaimLineageMode::SidecarAddition),
        replacement_statement_form: Some(None),
        ..Default::default()
    });
    let replace_form = build_claim_lineage_form(Default::default());
    let retire_form = build_claim_lineage_form(ClaimLineageFormOverrides {
        lineage_mode: Some(ClaimLineageMode::ParameterSetRetirement),
        replacement_statement_form: Some(None),
        ..Default::default()
    });

    let cases: Vec<(
        &'static str,
        DeliveryStageOutputForms,
        ExecutionStageIdempotencyKey,
        DeliveryStageOutput,
        Option<SettlementTierIdentifier>,
    )> = vec![
        (
            "BRANCH-RECONCILE-RERUN-SETTLED: claim_lineage_sidecar_addition",
            build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
                admitted_form: Some(DeliveryStageFormDescriptor::ClaimLineage(sidecar_form)),
                operation_kind: Some(DeliveryStageOperationKind::ClaimLineage),
                verified_verifier_form: Some(None),
                finality: Some(build_delivery_stage_finality_declaration(
                    DeliveryStageFinalityDeclarationOverrides {
                        finality_mode: Some(DeliveryStageFinalityMode::Resumable),
                        crash_repetition: Some(
                            DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey,
                        ),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_execution_stage_idempotency_key(Default::default()),
            DeliveryStageOutput::ClaimLineage(Box::new(ClaimLineageOutput::SidecarAddition(
                build_sidecar_addition_output(SidecarAdditionOutputOverrides {
                    observed_tier: Some(SettlementTierIdentifier::Hard),
                    outcome_envelope: Some(build_settlement_outcome_envelope(
                        SettlementOutcomeEnvelopeConstructorParamsOverrides {
                            settled_at_unix_millis: Some(rerun_now),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                }),
            ))),
            Some(SettlementTierIdentifier::Hard),
        ),
        (
            "BRANCH-RECONCILE-RERUN-SETTLED: claim_lineage_voluntary_replacement",
            build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
                admitted_form: Some(DeliveryStageFormDescriptor::ClaimLineage(replace_form)),
                operation_kind: Some(DeliveryStageOperationKind::ClaimLineage),
                verified_verifier_form: Some(
                    DeliveryStageFormDescriptor::ClaimLineage(replace_form).verifier_form(),
                ),
                finality: Some(build_delivery_stage_finality_declaration(
                    DeliveryStageFinalityDeclarationOverrides {
                        finality_mode: Some(DeliveryStageFinalityMode::Compensable),
                        crash_repetition: Some(
                            DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey,
                        ),
                        refusal_capability: Some(
                            DeliveryStageRefusalCapability::MayFollowOwnEffect,
                        ),
                        declares_idempotent_finalizer: Some(true),
                        declares_idempotent_compensation: Some(true),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_execution_stage_idempotency_key(Default::default()),
            DeliveryStageOutput::ClaimLineage(Box::new(ClaimLineageOutput::VoluntaryReplacement(
                build_voluntary_replacement_output(VoluntaryReplacementOutputOverrides {
                    observed_tier: Some(SettlementTierIdentifier::Hard),
                    outcome_envelope: Some(build_settlement_outcome_envelope(
                        SettlementOutcomeEnvelopeConstructorParamsOverrides {
                            settled_at_unix_millis: Some(rerun_now),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                }),
            ))),
            Some(SettlementTierIdentifier::Hard),
        ),
        (
            "BRANCH-RECONCILE-RERUN-SETTLED: claim_lineage_parameter_set_retirement",
            build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
                admitted_form: Some(DeliveryStageFormDescriptor::ClaimLineage(retire_form)),
                operation_kind: Some(DeliveryStageOperationKind::ClaimLineage),
                verified_verifier_form: Some(None),
                finality: Some(build_delivery_stage_finality_declaration(
                    DeliveryStageFinalityDeclarationOverrides {
                        finality_mode: Some(DeliveryStageFinalityMode::Resumable),
                        crash_repetition: Some(
                            DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey,
                        ),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            build_execution_stage_idempotency_key(Default::default()),
            DeliveryStageOutput::ClaimLineage(Box::new(
                ClaimLineageOutput::ParameterSetRetirement(build_parameter_set_retirement_output(
                    ParameterSetRetirementOutputOverrides {
                        observed_tier: Some(SettlementTierIdentifier::Hard),
                        outcome_envelope: Some(build_settlement_outcome_envelope(
                            SettlementOutcomeEnvelopeConstructorParamsOverrides {
                                settled_at_unix_millis: Some(rerun_now),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                )),
            )),
            Some(SettlementTierIdentifier::Hard),
        ),
    ];

    // Act & Assert
    for (case_name, forms, stage_key, rerun_output, expected_tier) in cases {
        let store = StoreFixture::new();
        let _ = store.acquire_lease(
            stage_key,
            build_idempotency_outcome_record_form(Default::default()),
            Vec::new(),
            true,
        );
        let now = store.advance_clock(LAPSE_ADVANCE_MILLIS);
        let op_kind = forms.operation_kind;
        let (port, port_state) = ScriptedDeliveryPort::new();
        {
            let mut guard = port_state.lock().expect("port state");
            guard
                .inspect_responses
                .push_back(Ok(DeliveryStageSettlementSnapshot::Absent(
                    build_delivery_stage_absent_status(DeliveryStageAbsentStatusOverrides {
                        operation_kind: Some(op_kind),
                        observed_at_unix_millis: Some(nonzero_ts(now)),
                    }),
                )));
            guard.invoke_responses.push_back(Ok(rerun_output));
        }
        let mut delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
            BTreeMap::new();
        delivery_members.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port));
        let deps = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
            delivery_members: Some(delivery_members),
            idempotency_store: Some(store.store_deps.clone()),
        });
        let params = build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
            admitted_output_forms: Some(forms),
            admit_crash_repetition_rerun: Some(true),
            ..Default::default()
        });
        let payload =
            build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
                execution_context: Some(build_idempotency_call_execution_context(
                    IdempotencyCallExecutionContextOverrides {
                        call_started_at_unix_millis: Some(now),
                        ..Default::default()
                    },
                )),
                idempotency_key: Some(stage_key),
                ..Default::default()
            });
        let _ = assert_rerun_settled_case(
            case_name,
            &deps,
            params,
            payload,
            stage_key,
            op_kind,
            expected_tier,
        );
    }
} // rerun_settles_across_multi_use_claim_lineage_modes

// Covers: XA-03@v3, CD-06@v3, BRANCH-RECONCILE-RERUN-SETTLED@v3
// Contract: Conformant key-only rerun for ClaimLineage(IssuanceSecretHandover) persists claim-once encrypted single-use output custody claimable once via ClaimSingleUseOutputs.
// Arrange: lapsed ClaimLineage(IssuanceSecretHandover) lease paired with a conformant handover rerun output carrying a C12MpCat5Asset IssuanceSecretProduct.
// Act: invoke reconcile_delivery_stage, then claim the persisted single-use output via ClaimSingleUseOutputs on the store substitute.
// Assert: resolves to SettledAfterRerun with encrypted_at_rest custody confirmation and ClaimSingleUseOutputs returns the exact handed-over IssuanceSecretProduct.
#[test]
fn rerun_settles_issuance_secret_handover_and_persists_claim_once_custody() {
    // Arrange
    let store = StoreFixture::new();
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let handover_claim = build_claim_lineage_form(ClaimLineageFormOverrides {
        lineage_mode: Some(ClaimLineageMode::IssuanceSecretHandover),
        replacement_statement_form: Some(None),
        ..Default::default()
    });
    let handover_forms = build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
        admitted_form: Some(DeliveryStageFormDescriptor::ClaimLineage(handover_claim)),
        operation_kind: Some(DeliveryStageOperationKind::ClaimLineage),
        verified_verifier_form: Some(None),
        finality: Some(build_delivery_stage_finality_declaration(
            DeliveryStageFinalityDeclarationOverrides {
                finality_mode: Some(DeliveryStageFinalityMode::Compensable),
                crash_repetition: Some(
                    DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey,
                ),
                refusal_capability: Some(DeliveryStageRefusalCapability::MayFollowOwnEffect),
                declares_idempotent_finalizer: Some(true),
                declares_idempotent_compensation: Some(true),
                ..Default::default()
            },
        )),
        output_slots: Some(BTreeMap::from([(
            DeliveryStageOutputSlot::HandedOverIssuanceSecret,
            DeliveryStageOutputSlotForm::HandedOverIssuanceSecret {
                form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                single_use_scope: boundary_wrappers::single_use_wrapper::SingleUseScope::AssetScope,
            },
        )])),
        ..Default::default()
    });
    let handover_slot_decl =
        build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
            custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
            single_use_custody_form: Some(Some(SingleUseCustodySlotForm::IssuanceSecret(
                IssuanceSecretFormDescriptor::C12MpCat5Asset,
            ))),
            ..Default::default()
        });
    let handover_expected =
        build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides {
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![handover_slot_decl],
            }),
            ..Default::default()
        });
    let _ = store.acquire_lease(stage_key, handover_expected.clone(), Vec::new(), true);
    let now = store.advance_clock(LAPSE_ADVANCE_MILLIS);

    let (port, port_state) = ScriptedDeliveryPort::new();
    let secret = build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
        form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
        ..Default::default()
    });
    {
        let mut guard = port_state.lock().expect("port state");
        guard
            .inspect_responses
            .push_back(Ok(DeliveryStageSettlementSnapshot::Absent(
                build_delivery_stage_absent_status(DeliveryStageAbsentStatusOverrides {
                    operation_kind: Some(DeliveryStageOperationKind::ClaimLineage),
                    observed_at_unix_millis: Some(nonzero_ts(now)),
                }),
            )));
        guard
            .invoke_responses
            .push_back(Ok(DeliveryStageOutput::ClaimLineage(Box::new(
                ClaimLineageOutput::IssuanceSecretHandover(build_issuance_secret_handover_output(
                    IssuanceSecretHandoverOutputOverrides {
                        handed_over_issuance_secret: Some(secret),
                        observed_tier: Some(SettlementTierIdentifier::Hard),
                        outcome_envelope: Some(build_settlement_outcome_envelope(
                            SettlementOutcomeEnvelopeConstructorParamsOverrides {
                                settled_at_unix_millis: Some(now),
                                payload: Some(SettlementOutcomePayload::OutputProducts {
                                    slots: vec![build_settled_output_slot(
                                        SettledOutputSlotConstructorParamsOverrides {
                                            custody_mode: Some(
                                                OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
                                            ),
                                            ..Default::default()
                                        },
                                    )],
                                }),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                )),
            ))));
    }
    let mut delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port));
    let deps = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members),
        idempotency_store: Some(store.store_deps.clone()),
    });
    let params = build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
        admitted_output_forms: Some(handover_forms),
        admit_crash_repetition_rerun: Some(true),
        ..Default::default()
    });
    let payload = build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(now),
                ..Default::default()
            },
        )),
        idempotency_key: Some(stage_key),
        expected_outcome_form: Some(handover_expected),
        ..Default::default()
    });
    let expected_claimed = RecoveredSingleUseInputs::from_custody_slots(vec![
        SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
            slot_index: 0,
            product: CustodyEligibleProtocolProduct::IssuanceSecret(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
                    ..Default::default()
                },
            )),
        }),
    ]);

    // Act
    let ho_settled = assert_rerun_settled_case(
        "BRANCH-RECONCILE-RERUN-SETTLED: claim_lineage_issuance_secret_handover",
        &deps,
        params,
        payload,
        stage_key,
        DeliveryStageOperationKind::ClaimLineage,
        Some(SettlementTierIdentifier::Hard),
    );
    let claim_slots =
        idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms::ClaimSingleUseOutputs {
            scope_kind: stage_key.scope_kind(),
            claimed_output_slots: vec![SingleUseCustodySlotForm::IssuanceSecret(
                IssuanceSecretFormDescriptor::C12MpCat5Asset,
            )],
        };
    let claim_input_form = claim_slots.to_input_form();
    let claim_out = poll_ready(idempotency_store_port::call::call_idempotency_store(
        &store.store_deps,
        store.all_ops_call_params.clone(),
        idempotency_store_port::call::IdempotencyStoreCallPayload {
            execution_context: build_idempotency_call_execution_context(Default::default()),
            operation_slots: claim_slots,
            store_payload: IdempotencyStorePayload {
                input_form: claim_input_form,
                input: IdempotencyStoreInput::ClaimSingleUseOutputs(Box::new(
                    ClaimSingleUseOutputsRequest {
                        stage_key: stage_key.into_stage_idempotency_key(),
                        requested_slots: vec![handover_slot_decl],
                    },
                )),
            },
        },
    ))
    .expect("claim handed-over issuance secret");

    // Assert
    assert_eq!(
        ho_settled
            .settled_response
            .output_custody_confirmations
            .len(),
        1
    );
    assert!(ho_settled.settled_response.output_custody_confirmations[0].encrypted_at_rest);
    let IdempotencyStoreOutput::SingleUseOutputsClaimed(claimed) = claim_out else {
        panic!("expected SingleUseOutputsClaimed");
    };
    assert_eq!(claimed.claimed_outputs, expected_claimed);
} // rerun_settles_issuance_secret_handover_and_persists_claim_once_custody
