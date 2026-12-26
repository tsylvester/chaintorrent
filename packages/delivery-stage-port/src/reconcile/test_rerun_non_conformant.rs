//! Unit tests covering all non-conformant key-only rerun output defects for [`super::reconcile_delivery_stage`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcomeConstructorParamsOverrides, OutputSlotCustodyMode,
    SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    build_execution_stage_idempotency_key, build_observed_service_settlement,
    build_observed_settlement_outcome, build_settled_output_slot,
    build_settlement_outcome_envelope,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, build_idempotency_call_execution_context,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordFormOverrides,
    OutcomeOutputSlotDeclarationOverrides, SingleUseCustodySlotForm,
    build_idempotency_outcome_record_form, build_outcome_output_slot_declaration,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    build_issuance_secret_product,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::acceptance::{
    DeliveryStageOutputFormsOverrides, DeliveryStageOutputSlotForm,
    build_delivery_stage_output_forms,
};
use crate::declaration::{
    ArchiveRecoveryChannel, ClaimLineageFormOverrides, ClaimLineageMode,
    DeliveryStageCrashRepetitionBehavior, DeliveryStageFinalityDeclarationOverrides,
    DeliveryStageFinalityMode, DeliveryStageFormDescriptor, DeliveryStageIdentifier,
    DeliveryStageOperationKind, DeliveryStageOutputSlot, DeliveryStageRefusalCapability,
    build_archive_envelope_pickup_form, build_claim_lineage_form,
    build_delivery_stage_finality_declaration,
};
use crate::error::{
    DeliveryStageError, ReplayedFailureErrorParamsOverrides, build_replayed_failure_error_params,
};
use crate::port::{
    ArchiveEnvelopePickupOutputOverrides, ClaimLineageOutput, DeliveryStageAbsentStatusOverrides,
    DeliveryStageOutput, DeliveryStagePortReturn, DeliveryStageSettlementSnapshot,
    IDeliveryStagePort, IssuanceSecretHandoverOutputOverrides, MintDeliveryOutputOverrides,
    build_archive_envelope_pickup_output, build_delivery_stage_absent_status,
    build_issuance_secret_handover_output, build_mint_delivery_output,
    build_resale_transfer_output,
};
use crate::reconcile::reconcile_delivery_stage;

use super::interface::{DeliveryStageReconcileError, DeliveryStageReconcilePortDefect};
use super::mock::{
    DeliveryStageReconcileDepsOverrides, DeliveryStageReconcileParamsOverrides,
    DeliveryStageReconcilePayloadOverrides, build_delivery_stage_reconcile_deps,
    build_delivery_stage_reconcile_params, build_delivery_stage_reconcile_payload,
};
use super::test_harness::{
    INITIAL_UNIX_MILLIS, LAPSE_ADVANCE_MILLIS, ScriptedDeliveryPort, StoreFixture, nonzero_ts,
    poll_ready,
};

// Covers: XA-03@v3, CD-01@v3, CD-02@v3, CD-03@v3, CD-04@v3, CD-05@v3, CD-06@v3, BRANCH-RECONCILE-RERUN-OUTPUT-NON-CONFORMANT@v3
// Contract: Non-conformant rerun results fail closed with exact DeliveryStageReconcilePortDefect across ReplayedFailure pre-issue timestamp, arm mismatch, archive channel mismatch, tier below minimum, handover secret form mismatch, observed refusal inside Ok output, pre-issue settled timestamp, and outcome envelope form disagreement.
// Arrange: lapsed leases paired with each of the defective rerun responses.
// Act: invoke reconcile_delivery_stage for each defective rerun case.
// Assert: every case resolves to Err(NonConformantPortOutput { defect, active_fencing_token }).
#[test]
fn rerun_non_conformant_outputs_fail_closed_across_all_defect_kinds() {
    // Arrange
    let stage_key = build_execution_stage_idempotency_key(Default::default());
    let expected_form = build_idempotency_outcome_record_form(Default::default());
    let rerun_now = INITIAL_UNIX_MILLIS + LAPSE_ADVANCE_MILLIS;
    let forms = build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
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
        ..Default::default()
    });
    let token2 = FencingToken::initial().advance().expect("token 2");

    let pre_issue_obs =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            observed_at_unix_millis: Some(INITIAL_UNIX_MILLIS - 1),
            observed_fact_bytes: Some(Vec::new()),
        });
    let pre_issue_outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            settled_at_unix_millis: Some(INITIAL_UNIX_MILLIS - 1),
            observation: Some(pre_issue_obs),
            ..Default::default()
        });
    let ok_obs =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            observed_at_unix_millis: Some(rerun_now),
            observed_fact_bytes: Some(Vec::new()),
        });
    let ok_obs_env =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            settled_at_unix_millis: Some(rerun_now),
            payload: Some(SettlementOutcomePayload::ObservedSettlement(ok_obs)),
            ..Default::default()
        });

    let mint_cases: Vec<(
        &'static str,
        DeliveryStagePortReturn,
        DeliveryStageReconcilePortDefect,
    )> = vec![
        (
            "BRANCH-RECONCILE-RERUN-OUTPUT-NON-CONFORMANT: replayed_failure_pre_issue_ts",
            Err(DeliveryStageError::from_replayed_failure(
                build_replayed_failure_error_params(ReplayedFailureErrorParamsOverrides {
                    outcome: Some(pre_issue_outcome),
                    ..Default::default()
                }),
            )),
            DeliveryStageReconcilePortDefect::SettlementTimestampPrecedesKeyIssue,
        ),
        (
            "BRANCH-RECONCILE-RERUN-OUTPUT-NON-CONFORMANT: arm_mismatch_resale_for_mint",
            Ok(DeliveryStageOutput::ResaleTransfer(Box::new(
                build_resale_transfer_output(Default::default()),
            ))),
            DeliveryStageReconcilePortDefect::RerunOutputArmMismatch,
        ),
        (
            "BRANCH-RECONCILE-RERUN-OUTPUT-NON-CONFORMANT: tier_below_minimum",
            Ok(DeliveryStageOutput::Mint(Box::new(
                build_mint_delivery_output(MintDeliveryOutputOverrides {
                    observed_tier: Some(SettlementTierIdentifier::Soft),
                    outcome_envelope: Some(build_settlement_outcome_envelope(
                        SettlementOutcomeEnvelopeConstructorParamsOverrides {
                            settled_at_unix_millis: Some(rerun_now),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                }),
            ))),
            DeliveryStageReconcilePortDefect::RerunTierBelowMinimum,
        ),
        (
            "BRANCH-RECONCILE-RERUN-OUTPUT-NON-CONFORMANT: ok_carries_observed_refusal",
            Ok(DeliveryStageOutput::Mint(Box::new(
                build_mint_delivery_output(MintDeliveryOutputOverrides {
                    observed_tier: Some(SettlementTierIdentifier::Hard),
                    outcome_envelope: Some(ok_obs_env),
                    ..Default::default()
                }),
            ))),
            DeliveryStageReconcilePortDefect::RerunOutputCarriesObservedRefusal,
        ),
        (
            "BRANCH-RECONCILE-RERUN-OUTPUT-NON-CONFORMANT: ok_pre_issue_settled_ts",
            Ok(DeliveryStageOutput::Mint(Box::new(
                build_mint_delivery_output(MintDeliveryOutputOverrides {
                    observed_tier: Some(SettlementTierIdentifier::Hard),
                    outcome_envelope: Some(build_settlement_outcome_envelope(
                        SettlementOutcomeEnvelopeConstructorParamsOverrides {
                            settled_at_unix_millis: Some(INITIAL_UNIX_MILLIS - 1),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                }),
            ))),
            DeliveryStageReconcilePortDefect::SettlementTimestampPrecedesKeyIssue,
        ),
        (
            "BRANCH-RECONCILE-RERUN-OUTPUT-NON-CONFORMANT: custody_mode_disagrees_with_form",
            Ok(DeliveryStageOutput::Mint(Box::new(
                build_mint_delivery_output(MintDeliveryOutputOverrides {
                    observed_tier: Some(SettlementTierIdentifier::Hard),
                    outcome_envelope: Some(build_settlement_outcome_envelope(
                        SettlementOutcomeEnvelopeConstructorParamsOverrides {
                            settled_at_unix_millis: Some(rerun_now),
                            payload: Some(SettlementOutcomePayload::OutputProducts {
                                slots: vec![build_settled_output_slot(
                                    SettledOutputSlotConstructorParamsOverrides {
                                        custody_mode: Some(
                                            OutputSlotCustodyMode::EncryptedMultiUse,
                                        ),
                                        ..Default::default()
                                    },
                                )],
                            }),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                }),
            ))),
            DeliveryStageReconcilePortDefect::OutcomeEnvelopeDisagreesWithForm,
        ),
    ];

    // Act & Assert (cases 1..=6: Mint rerun defects)
    for (case_name, invoke_res, expected_defect) in mint_cases {
        let store = StoreFixture::new();
        let _ = store.acquire_lease(stage_key, expected_form.clone(), Vec::new(), true);
        let now = store.advance_clock(LAPSE_ADVANCE_MILLIS);
        let (port, port_state) = ScriptedDeliveryPort::new();
        {
            let mut guard = port_state.lock().expect("port state");
            guard
                .inspect_responses
                .push_back(Ok(DeliveryStageSettlementSnapshot::Absent(
                    build_delivery_stage_absent_status(DeliveryStageAbsentStatusOverrides {
                        operation_kind: Some(DeliveryStageOperationKind::Mint),
                        observed_at_unix_millis: Some(nonzero_ts(now)),
                    }),
                )));
            guard.invoke_responses.push_back(invoke_res);
        }
        let mut delivery_members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
            BTreeMap::new();
        delivery_members.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port));
        let deps = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
            delivery_members: Some(delivery_members),
            idempotency_store: Some(store.store_deps.clone()),
        });
        let params = build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
            admitted_output_forms: Some(forms.clone()),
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
        assert_eq!(
            poll_ready(reconcile_delivery_stage(&deps, params, payload)),
            Err(DeliveryStageReconcileError::NonConformantPortOutput {
                defect: expected_defect,
                active_fencing_token: token2,
            }),
            "{case_name}"
        );
    }

    // 7. Archive recovery channel mismatch -> RerunOutputArmMismatch
    let archive_form = build_archive_envelope_pickup_form(Default::default());
    let resumable_finality =
        build_delivery_stage_finality_declaration(DeliveryStageFinalityDeclarationOverrides {
            finality_mode: Some(DeliveryStageFinalityMode::Resumable),
            crash_repetition: Some(DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey),
            ..Default::default()
        });
    let archive_forms = build_delivery_stage_output_forms(DeliveryStageOutputFormsOverrides {
        admitted_form: Some(DeliveryStageFormDescriptor::ArchiveEnvelopePickup(
            archive_form,
        )),
        operation_kind: Some(DeliveryStageOperationKind::ArchiveEnvelopePickup),
        verified_verifier_form: Some(None),
        finality: Some(resumable_finality),
        ..Default::default()
    });
    let store_arch = StoreFixture::new();
    let _ = store_arch.acquire_lease(stage_key, expected_form, Vec::new(), false);
    let now_arch = store_arch.advance_clock(LAPSE_ADVANCE_MILLIS);
    let (port_arch_impl, port_arch) = ScriptedDeliveryPort::new();
    let mut delivery_members_arch: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members_arch.insert(
        DeliveryStageIdentifier::SettlementDelivery,
        Box::new(port_arch_impl),
    );
    let deps_arch = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members_arch),
        idempotency_store: Some(store_arch.store_deps.clone()),
    });
    {
        let mut guard = port_arch.lock().expect("port state");
        guard
            .inspect_responses
            .push_back(Ok(DeliveryStageSettlementSnapshot::Absent(
                build_delivery_stage_absent_status(DeliveryStageAbsentStatusOverrides {
                    operation_kind: Some(DeliveryStageOperationKind::ArchiveEnvelopePickup),
                    observed_at_unix_millis: Some(nonzero_ts(now_arch)),
                }),
            )));
        guard
            .invoke_responses
            .push_back(Ok(DeliveryStageOutput::ArchiveEnvelopePickup(Box::new(
                build_archive_envelope_pickup_output(ArchiveEnvelopePickupOutputOverrides {
                    recovery_channel: Some(ArchiveRecoveryChannel::BaseCalldataLogs),
                    observed_tier: Some(SettlementTierIdentifier::Hard),
                    outcome_envelope: Some(build_settlement_outcome_envelope(
                        SettlementOutcomeEnvelopeConstructorParamsOverrides {
                            settled_at_unix_millis: Some(now_arch),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                }),
            ))));
    }
    let params_arch =
        build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
            admitted_output_forms: Some(archive_forms),
            admit_crash_repetition_rerun: Some(true),
            ..Default::default()
        });
    let payload_arch =
        build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(now_arch),
                    ..Default::default()
                },
            )),
            idempotency_key: Some(stage_key),
            ..Default::default()
        });
    assert_eq!(
        poll_ready(reconcile_delivery_stage(
            &deps_arch,
            params_arch,
            payload_arch
        )),
        Err(DeliveryStageReconcileError::NonConformantPortOutput {
            defect: DeliveryStageReconcilePortDefect::RerunOutputArmMismatch,
            active_fencing_token: token2,
        }),
        "BRANCH-RECONCILE-RERUN-OUTPUT-NON-CONFORMANT: archive_channel_mismatch"
    );

    // 8. Handover issuance secret form mismatch -> HandoverSecretFormMismatch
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
    let handover_expected =
        build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormOverrides {
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![build_outcome_output_slot_declaration(
                    OutcomeOutputSlotDeclarationOverrides {
                        custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
                        single_use_custody_form: Some(Some(
                            SingleUseCustodySlotForm::IssuanceSecret(
                                IssuanceSecretFormDescriptor::C12MpCat5Asset,
                            ),
                        )),
                        ..Default::default()
                    },
                )],
            }),
            ..Default::default()
        });
    let store_ho = StoreFixture::new();
    let _ = store_ho.acquire_lease(stage_key, handover_expected.clone(), Vec::new(), false);
    let now_ho = store_ho.advance_clock(LAPSE_ADVANCE_MILLIS);
    let (port_ho_impl, port_ho) = ScriptedDeliveryPort::new();
    let mut delivery_members_ho: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    delivery_members_ho.insert(
        DeliveryStageIdentifier::SettlementDelivery,
        Box::new(port_ho_impl),
    );
    let deps_ho = build_delivery_stage_reconcile_deps(DeliveryStageReconcileDepsOverrides {
        delivery_members: Some(delivery_members_ho),
        idempotency_store: Some(store_ho.store_deps.clone()),
    });
    let wrong_secret =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat3Asset),
            ..Default::default()
        });
    {
        let mut guard = port_ho.lock().expect("port state");
        guard
            .inspect_responses
            .push_back(Ok(DeliveryStageSettlementSnapshot::Absent(
                build_delivery_stage_absent_status(DeliveryStageAbsentStatusOverrides {
                    operation_kind: Some(DeliveryStageOperationKind::ClaimLineage),
                    observed_at_unix_millis: Some(nonzero_ts(now_ho)),
                }),
            )));
        guard
            .invoke_responses
            .push_back(Ok(DeliveryStageOutput::ClaimLineage(Box::new(
                ClaimLineageOutput::IssuanceSecretHandover(build_issuance_secret_handover_output(
                    IssuanceSecretHandoverOutputOverrides {
                        handed_over_issuance_secret: Some(wrong_secret),
                        outcome_envelope: Some(build_settlement_outcome_envelope(
                            SettlementOutcomeEnvelopeConstructorParamsOverrides {
                                settled_at_unix_millis: Some(now_ho),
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
    let params_ho = build_delivery_stage_reconcile_params(DeliveryStageReconcileParamsOverrides {
        admitted_output_forms: Some(handover_forms),
        admit_crash_repetition_rerun: Some(true),
        ..Default::default()
    });
    let payload_ho =
        build_delivery_stage_reconcile_payload(DeliveryStageReconcilePayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(now_ho),
                    ..Default::default()
                },
            )),
            idempotency_key: Some(stage_key),
            expected_outcome_form: Some(handover_expected),
            ..Default::default()
        });
    assert_eq!(
        poll_ready(reconcile_delivery_stage(&deps_ho, params_ho, payload_ho)),
        Err(DeliveryStageReconcileError::NonConformantPortOutput {
            defect: DeliveryStageReconcilePortDefect::HandoverSecretFormMismatch,
            active_fencing_token: token2,
        }),
        "BRANCH-RECONCILE-RERUN-OUTPUT-NON-CONFORMANT: handover_secret_form_mismatch"
    );
} // rerun_non_conformant_outputs_fail_closed_across_all_defect_kinds
