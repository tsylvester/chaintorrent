//! Unit tests for `OutputProducts`-leased `ObservedSettlement` settlement compatibility, `ReplayedFailure` replay under `OutputProducts` expected forms, and refusal preservation on incompatible arm/fact forms in [`super::IdempotencyStorePortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    OutputSlotCustodyMode, SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomeKind,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion,
    StageIdempotencyKeyConstructorParamsOverrides, build_observed_service_settlement,
    build_settled_output_slot, build_settlement_outcome_envelope, build_stage_idempotency_key,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;

use crate::declaration::{
    ClassifiedOutcomeRecord, IdempotencyOutcomeArmForm,
    IdempotencyOutcomeRecordConstructorParamsOverrides,
    IdempotencyOutcomeRecordFormConstructorParamsOverrides, IdempotencyStoreInputForm,
    IdempotencyStoreOperationKind, ObservedSettlementOutcomeFormParams,
    ObservedSettlementOutcomeRecord, OutcomeOutputSlotDeclarationOverrides,
    SingleUseCustodySlotForm, SingleUseCustodySlotOverrides, build_idempotency_outcome_record,
    build_idempotency_outcome_record_form, build_outcome_output_slot_declaration,
    build_single_use_custody_slot,
};
use crate::error::{
    IdempotencyStoreCause, IdempotencyStoreErrorOverrides, IdempotencyStoreRefusalDetail,
    IdempotencyStoreStageOperationKind, IdempotencyStoreStageSlotKind, OperationScopedReceiptSlot,
    ReceiptFormRefusalContext, RecoveredSingleUseInputs, ScopedReceiptFormRefusalParams,
    build_idempotency_store_error,
};
use crate::port::{
    AcquireStageLeaseRequestOverrides, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayloadOverrides, ResumeStageByKeyRequestOverrides,
    SettleStageOutcomeRequestOverrides, build_acquire_stage_lease_request,
    build_idempotency_store_payload, build_idempotency_store_port_params,
    build_resume_stage_by_key_request, build_settle_stage_outcome_request,
};

use super::test::invoke_substitute;
use super::{
    InspectSubstituteSnapshotPayloadOverrides, build_idempotency_store_port_substitute,
    build_inspect_substitute_snapshot_params, build_inspect_substitute_snapshot_payload,
};

/// Covers: XA-03@v2, BRANCH-INVOKE-SETTLE-OBSERVED-SERVICE-SETTLEMENT@v2, BRANCH-INVOKE-SETTLED-STAGE-REPLAY-OR-FAILURE@v2
/// Contract: an active stage lease acquired with an OutputProducts expected_outcome_form admits SettleStageOutcome under all four ObservedSettlementFactKind variants (releasing in-flight single-use inputs only on NoEffectObserved while erasing ciphertext across all four), and subsequent zero-custody AcquireStageLease and ResumeStageByKey calls presenting that OutputProducts expected_outcome_form (including omitted request expected_outcome_form on ResumeStageByKey) return ValueRefusal ReplayedFailure.
/// Arrange: four stages each acquired under an OutputProducts expected_outcome_form carrying one encrypted single-use input slot, paired with all four ObservedSettlementFactKind variants.
/// Act: settle each OutputProducts-leased stage with its ObservedSettlement record, then invoke zero-custody AcquireStageLease, explicit-form ResumeStageByKey, and omitted-form ResumeStageByKey carrying the OutputProducts form, and inspect the store snapshot.
/// Assert: each settlement succeeds with ObservedServiceSettlement, releases the exact single-use slot only on NoEffectObserved, erases all four encrypted input slots, and every subsequent AcquireStageLease and ResumeStageByKey equals its whole expected ValueRefusal ReplayedFailure error.
#[test]
fn output_products_leased_stage_admits_all_four_observed_settlements_and_replays_failure()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let substitute = build_idempotency_store_port_substitute(Default::default());
    let params = build_idempotency_store_port_params(Default::default());
    let slot0_decl = build_outcome_output_slot_declaration(Default::default());
    let output_products_form = build_idempotency_outcome_record_form(
        IdempotencyOutcomeRecordFormConstructorParamsOverrides {
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![slot0_decl],
            }),
            ..Default::default()
        },
    );

    for (idx, fact_kind) in ObservedSettlementFactKind::ALL.into_iter().enumerate() {
        let corr_byte = u8::try_from(idx.saturating_add(0x41)).unwrap_or(0x41);
        let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([corr_byte; CORRELATION_ID_BYTE_LENGTH]),
            ..Default::default()
        });
        let acq_req = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
            stage_key: Some(key),
            single_use_custody_inputs: Some(vec![
                build_single_use_custody_slot(Default::default()),
            ]),
            expected_outcome_form: Some(output_products_form.clone()),
            ..Default::default()
        });
        let fp = acq_req.input_fingerprint.composite_fingerprint();
        let _ = invoke_substitute(
            &substitute,
            params.clone(),
            build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                input_form: None,
                input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(acq_req))),
            }),
        )?;

        let record =
            build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
                stage_key: Some(key),
                envelope: Some(build_settlement_outcome_envelope(
                    SettlementOutcomeEnvelopeConstructorParamsOverrides {
                        payload: Some(SettlementOutcomePayload::ObservedSettlement(
                            build_observed_service_settlement(
                                ObservedServiceSettlementConstructorParamsOverrides {
                                    fact_kind: Some(fact_kind),
                                    ..Default::default()
                                },
                            ),
                        )),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            });
        let ClassifiedOutcomeRecord::ObservedSettlement(obs) =
            ObservedSettlementOutcomeRecord::classify(record.clone())
        else {
            return Err("expected ObservedSettlement classification".into());
        };
        let expected_released = match fact_kind {
            ObservedSettlementFactKind::NoEffectObserved => {
                RecoveredSingleUseInputs::from_custody_slots(vec![build_single_use_custody_slot(
                    Default::default(),
                )])
            }
            ObservedSettlementFactKind::CounterpartyStateOccupied
            | ObservedSettlementFactKind::DeadlineElapsedUnfulfilled
            | ObservedSettlementFactKind::RevertedOnServiceState => {
                RecoveredSingleUseInputs::from_custody_slots(Vec::new())
            }
        };
        let expected_acquire_replay_err =
            build_idempotency_store_error(IdempotencyStoreErrorOverrides {
                operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
                cause: Some(IdempotencyStoreCause::RefusalDetail(
                    IdempotencyStoreRefusalDetail::ReplayedFailure(Box::new((*obs).clone())),
                )),
                ..Default::default()
            });
        let expected_resume_replay_err =
            build_idempotency_store_error(IdempotencyStoreErrorOverrides {
                operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
                cause: Some(IdempotencyStoreCause::RefusalDetail(
                    IdempotencyStoreRefusalDetail::ReplayedFailure(obs),
                )),
                ..Default::default()
            });

        // Act
        let settle_out = invoke_substitute(
            &substitute,
            params.clone(),
            build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                input_form: None,
                input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
                        outcome_record: Some(record),
                        ..Default::default()
                    }),
                ))),
            }),
        )?;
        let Err(acquire_replay_err) = invoke_substitute(
            &substitute,
            params.clone(),
            build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                input_form: None,
                input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                    build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                        stage_key: Some(key),
                        expected_outcome_form: Some(output_products_form.clone()),
                        ..Default::default()
                    }),
                ))),
            }),
        ) else {
            return Err("expected ReplayedFailure on AcquireStageLease with OutputProducts".into());
        };
        let Err(resume_explicit_err) = invoke_substitute(
            &substitute,
            params.clone(),
            build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                input_form: Some(IdempotencyStoreInputForm::ResumeStageByKey {
                    scope_kind: IdempotencyScopeKind::StageExecution,
                    custodied_input_slots: Vec::new(),
                    expected_outcome_form: output_products_form.clone(),
                }),
                input: Some(IdempotencyStoreInput::ResumeStageByKey(Box::new(
                    build_resume_stage_by_key_request(ResumeStageByKeyRequestOverrides {
                        stage_key: Some(key),
                        expected_fingerprint: Some(Some(fp)),
                        expected_outcome_form: Some(Some(output_products_form.clone())),
                    }),
                ))),
            }),
        ) else {
            return Err("expected ReplayedFailure on explicit ResumeStageByKey".into());
        };
        let Err(resume_omitted_err) = invoke_substitute(
            &substitute,
            params.clone(),
            build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                input_form: Some(IdempotencyStoreInputForm::ResumeStageByKey {
                    scope_kind: IdempotencyScopeKind::StageExecution,
                    custodied_input_slots: Vec::new(),
                    expected_outcome_form: output_products_form.clone(),
                }),
                input: Some(IdempotencyStoreInput::ResumeStageByKey(Box::new(
                    build_resume_stage_by_key_request(ResumeStageByKeyRequestOverrides {
                        stage_key: Some(key),
                        expected_fingerprint: Some(Some(fp)),
                        expected_outcome_form: Some(None),
                    }),
                ))),
            }),
        ) else {
            return Err("expected ReplayedFailure on omitted-form ResumeStageByKey".into());
        };

        // Assert
        let IdempotencyStoreOutput::StageOutcomeSettled(settled) = settle_out else {
            return Err("expected StageOutcomeSettled".into());
        };
        assert_eq!(
            settled.outcome_kind,
            SettlementOutcomeKind::ObservedServiceSettlement
        );
        assert_eq!(settled.observed_fact_kind, Some(fact_kind));
        assert_eq!(settled.released_unconsumed_inputs, expected_released);
        assert_eq!(acquire_replay_err, expected_acquire_replay_err);
        assert_eq!(resume_explicit_err, expected_resume_replay_err);
        assert_eq!(resume_omitted_err, expected_resume_replay_err);
    }

    let snap = substitute.inspect_snapshot(
        build_inspect_substitute_snapshot_params(Default::default()),
        build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides),
    );
    assert_eq!(snap.active_encrypted_custody_slot_count, 0);
    assert_eq!(snap.erased_encrypted_custody_slot_count, 4);
    Ok(())
} // output_products_leased_stage_admits_all_four_observed_settlements_and_replays_failure

/// Covers: XA-03@v2, BRANCH-INVOKE-RECEIPT-ACCEPTANCE-OR-CONFINEMENT-REFUSAL@v2
/// Contract: an ObservedSettlement-leased stage still refuses SettleStageOutcome carrying OutputProducts (recovering single-use output custody slots by move) and still refuses disallowed ObservedSettlementFactKind variants with ReceiptFormRefusal(OutcomeRecordEnvelope); settled OutputProducts and ObservedSettlement records still refuse incompatible ObservedSettlement replay forms with ReceiptFormRefusal(OutcomeRecordEnvelope).
/// Arrange: an ObservedSettlement(NoEffectObserved)-leased stage, an OutputProducts-settled stage, and an ObservedSettlement(NoEffectObserved)-settled stage.
/// Act: attempt OutputProducts settlement and disallowed CounterpartyStateOccupied settlement on the ObservedSettlement lease, and attempt incompatible ObservedSettlement AcquireStageLease and ResumeStageByKey replays on both settled stages.
/// Assert: every incompatible settlement and replay equals its whole expected ValueRefusal ReceiptFormRefusal(OutcomeRecordEnvelope) error and the refused OutputProducts settlement recovers its single-use output custody slot in constant time.
#[test]
fn incompatible_settlement_and_replay_forms_continue_to_refuse_with_receipt_form_refusal()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let substitute = build_idempotency_store_port_substitute(Default::default());
    let params = build_idempotency_store_port_params(Default::default());
    let issuance_slot_form = SingleUseCustodySlotForm::IssuanceSecret(
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
    );
    let encrypted_slot_decl =
        build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
            custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
            single_use_custody_form: Some(Some(issuance_slot_form)),
            ..Default::default()
        });
    let no_effect_form =
        crate::declaration::IdempotencyOutcomeRecordForm::from_observed_settlement_form(
            ObservedSettlementOutcomeFormParams {
                minimum_record_version: SettlementOutcomeRecordVersion::V1,
                allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            },
        );
    let occupied_form =
        crate::declaration::IdempotencyOutcomeRecordForm::from_observed_settlement_form(
            ObservedSettlementOutcomeFormParams {
                minimum_record_version: SettlementOutcomeRecordVersion::V1,
                allowed_fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
            },
        );
    let any_observed_form =
        crate::declaration::IdempotencyOutcomeRecordForm::from_observed_settlement_form(
            ObservedSettlementOutcomeFormParams {
                minimum_record_version: SettlementOutcomeRecordVersion::V1,
                allowed_fact_kind: None,
            },
        );

    let obs_lease_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([0x51_u8; CORRELATION_ID_BYTE_LENGTH]),
            ..Default::default()
        });
    let settled_out_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([0x52_u8; CORRELATION_ID_BYTE_LENGTH]),
            ..Default::default()
        });
    let _ = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                    stage_key: Some(obs_lease_key),
                    expected_outcome_form: Some(no_effect_form.clone()),
                    ..Default::default()
                }),
            ))),
        }),
    )?;
    let _ = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                    stage_key: Some(settled_out_key),
                    ..Default::default()
                }),
            ))),
        }),
    )?;
    let _ = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
                build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
                    outcome_record: Some(build_idempotency_outcome_record(
                        IdempotencyOutcomeRecordConstructorParamsOverrides {
                            stage_key: Some(settled_out_key),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                }),
            ))),
        }),
    )?;

    let output_products_record =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            stage_key: Some(obs_lease_key),
            envelope: Some(build_settlement_outcome_envelope(
                SettlementOutcomeEnvelopeConstructorParamsOverrides {
                    payload: Some(SettlementOutcomePayload::OutputProducts {
                        slots: vec![build_settled_output_slot(
                            SettledOutputSlotConstructorParamsOverrides {
                                custody_mode: Some(
                                    OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
                                ),
                                encoded_bytes: Some(vec![0xAB; 32]),
                                ..Default::default()
                            },
                        )],
                    }),
                    ..Default::default()
                },
            )),
            output_slot_declarations: Some(vec![encrypted_slot_decl]),
            ..Default::default()
        });
    let disallowed_fact_record =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            stage_key: Some(obs_lease_key),
            envelope: Some(build_settlement_outcome_envelope(
                SettlementOutcomeEnvelopeConstructorParamsOverrides {
                    payload: Some(SettlementOutcomePayload::ObservedSettlement(
                        build_observed_service_settlement(
                            ObservedServiceSettlementConstructorParamsOverrides {
                                fact_kind: Some(
                                    ObservedSettlementFactKind::CounterpartyStateOccupied,
                                ),
                                ..Default::default()
                            },
                        ),
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let valid_no_effect_record =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            stage_key: Some(obs_lease_key),
            envelope: Some(build_settlement_outcome_envelope(
                SettlementOutcomeEnvelopeConstructorParamsOverrides {
                    payload: Some(SettlementOutcomePayload::ObservedSettlement(
                        build_observed_service_settlement(
                            ObservedServiceSettlementConstructorParamsOverrides {
                                fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
                                ..Default::default()
                            },
                        ),
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    let expected_settle_refusal = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
        cause: Some(IdempotencyStoreCause::RefusalDetail(
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(Box::new(
                ReceiptFormRefusalContext::from_scoped_slot(ScopedReceiptFormRefusalParams {
                    target: OperationScopedReceiptSlot::StageTable {
                        stage_operation: IdempotencyStoreStageOperationKind::SettleStageOutcome,
                        rejected_slot: IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
                    },
                    declaration_error: None,
                }),
            )),
        )),
        ..Default::default()
    });
    let expected_acquire_refusal = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
        cause: Some(IdempotencyStoreCause::RefusalDetail(
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(Box::new(
                ReceiptFormRefusalContext::from_scoped_slot(ScopedReceiptFormRefusalParams {
                    target: OperationScopedReceiptSlot::StageTable {
                        stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
                        rejected_slot: IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
                    },
                    declaration_error: None,
                }),
            )),
        )),
        ..Default::default()
    });
    let expected_resume_refusal = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
        cause: Some(IdempotencyStoreCause::RefusalDetail(
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(Box::new(
                ReceiptFormRefusalContext::from_scoped_slot(ScopedReceiptFormRefusalParams {
                    target: OperationScopedReceiptSlot::StageTable {
                        stage_operation: IdempotencyStoreStageOperationKind::ResumeStageByKey,
                        rejected_slot: IdempotencyStoreStageSlotKind::OutcomeRecordEnvelope,
                    },
                    declaration_error: None,
                }),
            )),
        )),
        ..Default::default()
    });
    let expected_recovered =
        RecoveredSingleUseInputs::from_custody_slots(vec![build_single_use_custody_slot(
            SingleUseCustodySlotOverrides {
                slot_form: Some(issuance_slot_form),
                ..Default::default()
            },
        )]);

    // Act
    let Err(output_on_obs_err) = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
                build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
                    outcome_record: Some(output_products_record),
                    single_use_output_custody: Some(vec![build_single_use_custody_slot(
                        SingleUseCustodySlotOverrides {
                            slot_form: Some(issuance_slot_form),
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                }),
            ))),
        }),
    ) else {
        return Err(
            "expected ReceiptFormRefusal settling OutputProducts on ObservedSettlement lease"
                .into(),
        );
    };
    let output_on_obs_split = output_on_obs_err.split_unconsumed_single_use_inputs();
    let Err(disallowed_fact_err) = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
                build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
                    outcome_record: Some(disallowed_fact_record),
                    ..Default::default()
                }),
            ))),
        }),
    ) else {
        return Err("expected ReceiptFormRefusal on disallowed ObservedSettlementFactKind".into());
    };
    let _ = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
                build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
                    outcome_record: Some(valid_no_effect_record),
                    ..Default::default()
                }),
            ))),
        }),
    )?;

    let replay_refusal_cases = [
        (
            "acquire_output_as_observed",
            build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                input_form: None,
                input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                    build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                        stage_key: Some(settled_out_key),
                        expected_outcome_form: Some(any_observed_form.clone()),
                        ..Default::default()
                    }),
                ))),
            }),
            &expected_acquire_refusal,
        ),
        (
            "resume_output_as_observed",
            build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                input_form: None,
                input: Some(IdempotencyStoreInput::ResumeStageByKey(Box::new(
                    build_resume_stage_by_key_request(ResumeStageByKeyRequestOverrides {
                        stage_key: Some(settled_out_key),
                        expected_fingerprint: Some(None),
                        expected_outcome_form: Some(Some(any_observed_form)),
                    }),
                ))),
            }),
            &expected_resume_refusal,
        ),
        (
            "acquire_wrong_observed_fact",
            build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                input_form: None,
                input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                    build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                        stage_key: Some(obs_lease_key),
                        expected_outcome_form: Some(occupied_form.clone()),
                        ..Default::default()
                    }),
                ))),
            }),
            &expected_acquire_refusal,
        ),
        (
            "resume_wrong_observed_fact",
            build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                input_form: None,
                input: Some(IdempotencyStoreInput::ResumeStageByKey(Box::new(
                    build_resume_stage_by_key_request(ResumeStageByKeyRequestOverrides {
                        stage_key: Some(obs_lease_key),
                        expected_fingerprint: Some(None),
                        expected_outcome_form: Some(Some(occupied_form)),
                    }),
                ))),
            }),
            &expected_resume_refusal,
        ),
    ];
    let mut observed_replay_refusals = Vec::with_capacity(replay_refusal_cases.len());
    for (label, payload, expected_err) in replay_refusal_cases {
        let Err(err) = invoke_substitute(&substitute, params.clone(), payload) else {
            return Err(format!("expected ReceiptFormRefusal for {label}").into());
        };
        observed_replay_refusals.push((label, err, expected_err));
    }

    // Assert
    assert_eq!(
        output_on_obs_split.error_without_inputs,
        expected_settle_refusal
    );
    assert_eq!(output_on_obs_split.recovered_inputs, expected_recovered);
    assert_eq!(disallowed_fact_err, expected_settle_refusal);
    for (label, actual_err, expected_err) in observed_replay_refusals {
        assert_eq!(&actual_err, expected_err, "{label}");
    }
    Ok(())
} // incompatible_settlement_and_replay_forms_continue_to_refuse_with_receipt_form_refusal
