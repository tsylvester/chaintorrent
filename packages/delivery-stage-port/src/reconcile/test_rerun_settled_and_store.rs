//! Unit tests covering conformant key-only rerun settlement across primary delivery operations (`Mint`, `ResaleTransfer`, `AssetScopeGrant`, `ArchiveEnvelopePickup`) and saga hooks (`Finalized`, `Compensated`) for [`super::reconcile_delivery_stage`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingToken,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_settlement_outcome_envelope,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, build_idempotency_call_execution_context,
};
use idempotency_store_port::declaration::build_idempotency_outcome_record_form;
use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::acceptance::{
    DeliveryStageOutputForms, DeliveryStageOutputFormsOverrides, build_delivery_stage_output_forms,
};
use crate::declaration::{
    ArchiveRecoveryChannel, DeliveryStageCrashRepetitionBehavior,
    DeliveryStageFinalityDeclarationOverrides, DeliveryStageFinalityMode,
    DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageOperationKind,
    DeliveryStageRefusalCapability, build_archive_envelope_pickup_form,
    build_asset_scope_grant_form, build_delivery_stage_finality_declaration,
    build_resale_transfer_form,
};
use crate::port::{
    ArchiveEnvelopePickupOutputOverrides, AssetScopeGrantOutputOverrides,
    DeliveryStageAbsentStatusOverrides, DeliveryStageOutput, DeliveryStageSagaHookReceiptOverrides,
    DeliveryStageSettlementSnapshot, IDeliveryStagePort, MintDeliveryOutputOverrides,
    ResaleTransferOutputOverrides, build_archive_envelope_pickup_output,
    build_asset_scope_grant_output, build_delivery_stage_absent_status,
    build_delivery_stage_saga_hook_receipt, build_mint_delivery_output,
    build_resale_transfer_output,
};
use crate::reconcile::reconcile_delivery_stage;

use super::interface::{
    DeliveryStageReconcileDeps, DeliveryStageReconcileOutcome, DeliveryStageReconcileParams,
    DeliveryStageReconcilePayload, ReconciledRerunSettlement,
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

pub(super) fn assert_rerun_settled_case(
    case_name: &str,
    deps: &DeliveryStageReconcileDeps,
    params: DeliveryStageReconcileParams,
    payload: DeliveryStageReconcilePayload,
    expected_stage_key: ExecutionStageIdempotencyKey,
    expected_operation_kind: DeliveryStageOperationKind,
    expected_tier: Option<SettlementTierIdentifier>,
) -> ReconciledRerunSettlement {
    let token2 = FencingToken::initial().advance().expect("token 2");
    let DeliveryStageReconcileOutcome::SettledAfterRerun(settled_box) =
        poll_ready(reconcile_delivery_stage(deps, params, payload))
            .unwrap_or_else(|err| panic!("{case_name}: expected SettledAfterRerun, got {err:?}"))
    else {
        panic!("{case_name}: expected SettledAfterRerun");
    };
    let settled = *settled_box;
    assert_eq!(
        settled.stage_key, expected_stage_key,
        "{case_name}: stage_key"
    );
    assert_eq!(
        settled.operation_kind, expected_operation_kind,
        "{case_name}: operation_kind"
    );
    assert_eq!(
        settled.settled_fencing_token, token2,
        "{case_name}: settled_fencing_token"
    );
    assert_eq!(
        settled.previous_lapsed_token,
        FencingToken::initial(),
        "{case_name}: previous_lapsed_token"
    );
    assert_eq!(
        settled.observed_tier, expected_tier,
        "{case_name}: observed_tier"
    );
    assert_eq!(
        settled.settled_response.settled_fencing_token, token2,
        "{case_name}: settled_response.settled_fencing_token"
    );
    settled
}

// Covers: XA-03@v3, CD-01@v3, CD-02@v3, CD-03@v3, CD-04@v3, CD-05@v3, BRANCH-RECONCILE-RERUN-SETTLED@v3
// Contract: Conformant key-only rerun settles durably across Mint, ResaleTransfer, AssetScopeGrant, ArchiveEnvelopePickup, Finalized, and Compensated.
// Arrange: six lapsed-lease cases spanning primary delivery operations and Compensable saga hooks.
// Act: invoke reconcile_delivery_stage for each case with directly built deps, params, and payload.
// Assert: every case resolves to SettledAfterRerun carrying the reclaimed FencingToken(2), operation_kind, and observed_tier.
#[test]
fn rerun_settles_across_primary_delivery_operations_and_saga_hooks() {
    // Arrange
    let rerun_now = INITIAL_UNIX_MILLIS + LAPSE_ADVANCE_MILLIS;
    let resale_form = build_resale_transfer_form(Default::default());
    let grant_form = build_asset_scope_grant_form(Default::default());
    let archive_form = build_archive_envelope_pickup_form(Default::default());

    let cases: Vec<(
        &'static str,
        DeliveryStageOutputForms,
        ExecutionStageIdempotencyKey,
        DeliveryStageOutput,
        Option<SettlementTierIdentifier>,
    )> = vec![
        (
            "BRANCH-RECONCILE-RERUN-SETTLED: mint",
            build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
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
            DeliveryStageOutput::Mint(Box::new(build_mint_delivery_output(
                MintDeliveryOutputOverrides {
                    observed_tier: Some(SettlementTierIdentifier::Hard),
                    outcome_envelope: Some(build_settlement_outcome_envelope(
                        SettlementOutcomeEnvelopeConstructorParamsOverrides {
                            settled_at_unix_millis: Some(rerun_now),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ))),
            Some(SettlementTierIdentifier::Hard),
        ),
        (
            "BRANCH-RECONCILE-RERUN-SETTLED: resale_transfer",
            build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
                admitted_form: Some(DeliveryStageFormDescriptor::ResaleTransfer(resale_form)),
                operation_kind: Some(DeliveryStageOperationKind::ResaleTransfer),
                verified_verifier_form: Some(Some(resale_form.verifier_form())),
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
            DeliveryStageOutput::ResaleTransfer(Box::new(build_resale_transfer_output(
                ResaleTransferOutputOverrides {
                    observed_tier: Some(SettlementTierIdentifier::Hard),
                    outcome_envelope: Some(build_settlement_outcome_envelope(
                        SettlementOutcomeEnvelopeConstructorParamsOverrides {
                            settled_at_unix_millis: Some(rerun_now),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ))),
            Some(SettlementTierIdentifier::Hard),
        ),
        (
            "BRANCH-RECONCILE-RERUN-SETTLED: asset_scope_grant",
            build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
                admitted_form: Some(DeliveryStageFormDescriptor::AssetScopeGrant(grant_form)),
                operation_kind: Some(DeliveryStageOperationKind::AssetScopeGrant),
                verified_verifier_form: Some(Some(grant_form.verifier_form())),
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
            DeliveryStageOutput::AssetScopeGrant(Box::new(build_asset_scope_grant_output(
                AssetScopeGrantOutputOverrides {
                    observed_tier: Some(SettlementTierIdentifier::Soft),
                    outcome_envelope: Some(build_settlement_outcome_envelope(
                        SettlementOutcomeEnvelopeConstructorParamsOverrides {
                            settled_at_unix_millis: Some(rerun_now),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ))),
            Some(SettlementTierIdentifier::Soft),
        ),
        (
            "BRANCH-RECONCILE-RERUN-SETTLED: archive_envelope_pickup",
            build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
                admitted_form: Some(DeliveryStageFormDescriptor::ArchiveEnvelopePickup(
                    archive_form,
                )),
                operation_kind: Some(DeliveryStageOperationKind::ArchiveEnvelopePickup),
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
            DeliveryStageOutput::ArchiveEnvelopePickup(Box::new(
                build_archive_envelope_pickup_output(ArchiveEnvelopePickupOutputOverrides {
                    recovery_channel: Some(ArchiveRecoveryChannel::ChainPqEnvelopeRoot),
                    observed_tier: Some(SettlementTierIdentifier::Hard),
                    outcome_envelope: Some(build_settlement_outcome_envelope(
                        SettlementOutcomeEnvelopeConstructorParamsOverrides {
                            settled_at_unix_millis: Some(rerun_now),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                }),
            )),
            Some(SettlementTierIdentifier::Hard),
        ),
        (
            "BRANCH-RECONCILE-RERUN-SETTLED: saga_finalizer_finalized",
            build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
                admitted_form: Some(DeliveryStageFormDescriptor::ResaleTransfer(resale_form)),
                operation_kind: Some(DeliveryStageOperationKind::ResaleTransfer),
                verified_verifier_form: Some(Some(resale_form.verifier_form())),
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
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                    ..Default::default()
                },
            ),
            DeliveryStageOutput::Finalized(Box::new(build_delivery_stage_saga_hook_receipt(
                DeliveryStageSagaHookReceiptOverrides {
                    operation_kind: Some(DeliveryStageOperationKind::ResaleTransfer),
                    observed_tier: Some(Some(SettlementTierIdentifier::Hard)),
                    settled_at_unix_millis: Some(nonzero_ts(rerun_now)),
                    outcome_envelope: Some(build_settlement_outcome_envelope(
                        SettlementOutcomeEnvelopeConstructorParamsOverrides {
                            settled_at_unix_millis: Some(rerun_now),
                            ..Default::default()
                        },
                    )),
                },
            ))),
            Some(SettlementTierIdentifier::Hard),
        ),
        (
            "BRANCH-RECONCILE-RERUN-SETTLED: saga_compensation_compensated",
            build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
                admitted_form: Some(DeliveryStageFormDescriptor::ResaleTransfer(resale_form)),
                operation_kind: Some(DeliveryStageOperationKind::ResaleTransfer),
                verified_verifier_form: Some(Some(resale_form.verifier_form())),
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
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                    ..Default::default()
                },
            ),
            DeliveryStageOutput::Compensated(Box::new(build_delivery_stage_saga_hook_receipt(
                DeliveryStageSagaHookReceiptOverrides {
                    operation_kind: Some(DeliveryStageOperationKind::ResaleTransfer),
                    observed_tier: Some(None),
                    settled_at_unix_millis: Some(nonzero_ts(rerun_now)),
                    outcome_envelope: Some(build_settlement_outcome_envelope(
                        SettlementOutcomeEnvelopeConstructorParamsOverrides {
                            settled_at_unix_millis: Some(rerun_now),
                            ..Default::default()
                        },
                    )),
                },
            ))),
            None,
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
} // rerun_settles_across_primary_delivery_operations_and_saga_hooks
