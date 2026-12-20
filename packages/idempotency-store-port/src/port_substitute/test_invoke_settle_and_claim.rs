//! Unit tests for `SettleStageOutcome` (`OutputProducts` and `ObservedServiceSettlement`), `ClaimSingleUseOutputs`, and settled stage replays on [`super::IdempotencyStorePortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyScopeKind,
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
    AlreadyClaimedOutputContextOverrides, IdempotencyStoreCause, IdempotencyStoreError,
    IdempotencyStoreErrorOverrides, IdempotencyStoreRefusalDetail, RecordAlreadySettledContext,
    RecordAlreadySettledFromRecordParamsOverrides, RecordNotSettledContextOverrides,
    RecoveredSingleUseInputs, SettledRecordConflictSource, SupersededFencingTokenContextOverrides,
    build_already_claimed_output_context, build_idempotency_store_error,
    build_record_already_settled_from_record_params, build_record_not_settled_context,
    build_superseded_fencing_token_context,
};
use crate::port::{
    AcquireStageLeaseRequestOverrides, ClaimSingleUseOutputsRequestOverrides,
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayloadOverrides,
    ResumeStageByKeyRequestOverrides, SettleStageOutcomeRequestOverrides, SettledOutputSlotStatus,
    StageLeaseAcquisitionDecision, build_acquire_stage_lease_request,
    build_claim_single_use_outputs_request, build_idempotency_store_payload,
    build_idempotency_store_port_params, build_resume_stage_by_key_request,
    build_settle_stage_outcome_request,
};

use super::test::invoke_substitute;
use super::{
    AdvanceSubstituteClockParamsOverrides, AdvanceSubstituteClockPayloadOverrides,
    InspectSubstituteSnapshotPayloadOverrides, build_advance_substitute_clock_params,
    build_advance_substitute_clock_payload, build_idempotency_store_port_substitute,
    build_inspect_substitute_snapshot_params, build_inspect_substitute_snapshot_payload,
};

fn assert_invoke_refusal_eq(
    substitute: &super::IdempotencyStorePortSubstitute,
    params: crate::port::IdempotencyStorePortParams,
    payload: crate::port::IdempotencyStorePayload,
    expected_err: &IdempotencyStoreError,
) -> Result<(), Box<dyn std::error::Error>> {
    let Err(err) = invoke_substitute(substitute, params, payload) else {
        return Err("expected refusal error".into());
    };
    assert_eq!(&err, expected_err);
    Ok(())
}

/// Covers: XA-03@v2, BRANCH-INVOKE-SETTLE-FENCING-OR-LIFECYCLE-REFUSAL, BRANCH-INVOKE-SETTLE-OUTPUT-PRODUCTS-COMMIT, BRANCH-INVOKE-CLAIM-SINGLE-USE-OUTPUTS, BRANCH-INVOKE-SETTLED-STAGE-REPLAY-OR-FAILURE@v2
/// Contract: SettleStageOutcome refuses superseded tokens recovering output custody slots, commits OutputProducts erasing input custody and storing claim-once outputs, ClaimSingleUseOutputs delivers once and erases ciphertext while refusing duplicate claims with AlreadyClaimedSingleUseOutput, and settled AcquireStageLease replays current claim statuses.
/// Arrange: stage holding 1 encrypted input slot, reclaimed to token 2, settling 1 multi-use + 1 encrypted claim-once output slot.
/// Act: attempt ClaimSingleUseOutputs while unsettled, reclaim to token 2, attempt SettleStageOutcome with superseded token 1, settle with token 2, attempt duplicate settle, claim slot 1 once, attempt second claim, and replay via AcquireStageLease.
/// Assert: unsettled claim, superseded settle, duplicate settle, and duplicate claim equal their whole expected outer errors, recovered and claimed IssuanceSecret slots match in constant time, ciphertexts erase on settle and claim, and final replay reports SingleUseAlreadyClaimed.
#[test]
fn settle_output_products_claim_once_and_replay_enforce_fencing_and_erasure()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let substitute = build_idempotency_store_port_substitute(Default::default());
    let params = build_idempotency_store_port_params(Default::default());
    let key = build_stage_idempotency_key(Default::default());
    let slot0_decl = build_outcome_output_slot_declaration(Default::default());
    let issuance_slot_form = SingleUseCustodySlotForm::IssuanceSecret(
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
    );
    let slot1_decl = build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
        slot_index: Some(1),
        custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
        single_use_custody_form: Some(Some(issuance_slot_form)),
    });
    let outcome_form = build_idempotency_outcome_record_form(
        IdempotencyOutcomeRecordFormConstructorParamsOverrides {
            arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
                output_slots: vec![slot0_decl, slot1_decl],
            }),
            ..Default::default()
        },
    );
    let acq_req = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
        single_use_custody_inputs: Some(vec![build_single_use_custody_slot(
            SingleUseCustodySlotOverrides {
                slot_form: Some(issuance_slot_form),
                ..Default::default()
            },
        )]),
        expected_outcome_form: Some(outcome_form.clone()),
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
    let token_two = FencingToken::initial().advance()?;
    let output_slots = vec![
        build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
            encoded_bytes: Some(vec![0x11, 0x22]),
            ..Default::default()
        }),
        build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
            slot_index: Some(1),
            custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
            encoded_bytes: Some(vec![0x33; 32]),
        }),
    ];
    let stale_record =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            stage_key: Some(key),
            envelope: Some(build_settlement_outcome_envelope(
                SettlementOutcomeEnvelopeConstructorParamsOverrides {
                    settled_at_unix_millis: Some(1_700_000_005_500),
                    payload: Some(SettlementOutcomePayload::OutputProducts {
                        slots: output_slots.clone(),
                    }),
                    ..Default::default()
                },
            )),
            output_slot_declarations: Some(vec![slot0_decl, slot1_decl]),
            ..Default::default()
        });
    let settled_record =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            envelope: Some(build_settlement_outcome_envelope(
                SettlementOutcomeEnvelopeConstructorParamsOverrides {
                    fencing_token: Some(token_two),
                    settled_at_unix_millis: Some(1_700_000_005_500),
                    payload: Some(SettlementOutcomePayload::OutputProducts {
                        slots: output_slots,
                    }),
                    ..Default::default()
                },
            )),
            output_slot_declarations: Some(vec![slot0_decl, slot1_decl]),
            ..Default::default()
        });
    let expected_unsettled_claim_err =
        build_idempotency_store_error(IdempotencyStoreErrorOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::ClaimSingleUseOutputs),
            cause: Some(IdempotencyStoreCause::RefusalDetail(
                IdempotencyStoreRefusalDetail::RecordNotSettled(Box::new(
                    build_record_not_settled_context(RecordNotSettledContextOverrides {
                        lease_expires_at_unix_millis: Some(1_700_000_005_000),
                        ..Default::default()
                    }),
                )),
            )),
            ..Default::default()
        });
    let expected_superseded_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
        cause: Some(IdempotencyStoreCause::RefusalDetail(
            IdempotencyStoreRefusalDetail::SupersededFencingToken(Box::new(
                build_superseded_fencing_token_context(SupersededFencingTokenContextOverrides {
                    presented_token: Some(FencingToken::initial()),
                    current_grant: Some(token_two),
                    ..Default::default()
                }),
            )),
        )),
        ..Default::default()
    });
    let expected_already_settled_err =
        build_idempotency_store_error(IdempotencyStoreErrorOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
            cause: Some(IdempotencyStoreCause::RefusalDetail(
                IdempotencyStoreRefusalDetail::RecordAlreadySettled(Box::new(
                    RecordAlreadySettledContext::from_settled_record(
                        build_record_already_settled_from_record_params(
                            RecordAlreadySettledFromRecordParamsOverrides {
                                source: Some(SettledRecordConflictSource::StageOutcome(Box::new(
                                    settled_record.clone(),
                                ))),
                            },
                        ),
                    ),
                )),
            )),
            unconsumed_single_use_slots: Some(vec![build_single_use_custody_slot(
                SingleUseCustodySlotOverrides {
                    slot_index: Some(1),
                    slot_form: Some(issuance_slot_form),
                    value: None,
                },
            )]),
            ..Default::default()
        });
    let expected_dup_claim_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        operation_kind: Some(IdempotencyStoreOperationKind::ClaimSingleUseOutputs),
        cause: Some(IdempotencyStoreCause::RefusalDetail(
            IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(Box::new(
                build_already_claimed_output_context(AlreadyClaimedOutputContextOverrides {
                    slot_index: Some(1),
                    custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
                    ..Default::default()
                }),
            )),
        )),
        ..Default::default()
    });
    let expected_slot1_recovered =
        RecoveredSingleUseInputs::from_custody_slots(vec![build_single_use_custody_slot(
            SingleUseCustodySlotOverrides {
                slot_index: Some(1),
                slot_form: Some(issuance_slot_form),
                value: None,
            },
        )]);

    // Act
    assert_invoke_refusal_eq(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::ClaimSingleUseOutputs(Box::new(
                build_claim_single_use_outputs_request(ClaimSingleUseOutputsRequestOverrides {
                    stage_key: Some(key),
                    requested_slots: Some(vec![slot1_decl]),
                }),
            ))),
        }),
        &expected_unsettled_claim_err,
    )?;
    let _ = substitute.advance_virtual_clock(
        build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
            delta_millis: Some(5_000),
        }),
        build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
    )?;
    let _ = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: Some(IdempotencyStoreInputForm::ResumeStageByKey {
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: vec![issuance_slot_form],
                expected_outcome_form: outcome_form.clone(),
            }),
            input: Some(IdempotencyStoreInput::ResumeStageByKey(Box::new(
                build_resume_stage_by_key_request(ResumeStageByKeyRequestOverrides {
                    stage_key: Some(key),
                    expected_fingerprint: Some(Some(fp)),
                    expected_outcome_form: Some(Some(outcome_form.clone())),
                }),
            ))),
        }),
    )?;
    let Err(superseded_err) = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
                build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
                    fencing_token: Some(FencingToken::initial()),
                    outcome_record: Some(stale_record),
                    single_use_output_custody: Some(vec![build_single_use_custody_slot(
                        SingleUseCustodySlotOverrides {
                            slot_index: Some(1),
                            slot_form: Some(issuance_slot_form),
                            value: None,
                        },
                    )]),
                }),
            ))),
        }),
    ) else {
        return Err("expected SupersededFencingToken on stale settle".into());
    };
    let superseded_split = superseded_err.split_unconsumed_single_use_inputs();
    let settled_out = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
                build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
                    outcome_record: Some(settled_record.clone()),
                    single_use_output_custody: Some(vec![build_single_use_custody_slot(
                        SingleUseCustodySlotOverrides {
                            slot_index: Some(1),
                            slot_form: Some(issuance_slot_form),
                            value: None,
                        },
                    )]),
                    ..Default::default()
                }),
            ))),
        }),
    )?;
    let claim_req = build_claim_single_use_outputs_request(ClaimSingleUseOutputsRequestOverrides {
        stage_key: Some(key),
        requested_slots: Some(vec![slot1_decl]),
    });
    assert_invoke_refusal_eq(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(
                build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
                    outcome_record: Some(settled_record),
                    single_use_output_custody: Some(vec![build_single_use_custody_slot(
                        SingleUseCustodySlotOverrides {
                            slot_index: Some(1),
                            slot_form: Some(issuance_slot_form),
                            value: None,
                        },
                    )]),
                    ..Default::default()
                }),
            ))),
        }),
        &expected_already_settled_err,
    )?;
    let snap_before_claim = substitute.inspect_snapshot(
        build_inspect_substitute_snapshot_params(Default::default()),
        build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides),
    );
    let claimed_out = invoke_substitute(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::ClaimSingleUseOutputs(Box::new(
                claim_req.clone(),
            ))),
        }),
    )?;
    assert_invoke_refusal_eq(
        &substitute,
        params.clone(),
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::ClaimSingleUseOutputs(Box::new(
                claim_req,
            ))),
        }),
        &expected_dup_claim_err,
    )?;
    let snap_after_claim = substitute.inspect_snapshot(
        build_inspect_substitute_snapshot_params(Default::default()),
        build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides),
    );
    let replay_out = invoke_substitute(
        &substitute,
        params,
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                    stage_key: Some(key),
                    expected_outcome_form: Some(outcome_form),
                    ..Default::default()
                }),
            ))),
        }),
    )?;

    // Assert
    assert_eq!(
        superseded_split.error_without_inputs,
        expected_superseded_err
    );
    assert_eq!(superseded_split.recovered_inputs, expected_slot1_recovered);
    let IdempotencyStoreOutput::StageOutcomeSettled(settled) = settled_out else {
        return Err("expected StageOutcomeSettled".into());
    };
    assert_eq!(settled.outcome_kind, SettlementOutcomeKind::OutputProducts);
    assert_eq!(settled.output_custody_confirmations.len(), 1);
    assert_eq!(settled.released_unconsumed_inputs.total_slot_count(), 0);
    assert_eq!(snap_before_claim.active_encrypted_custody_slot_count, 1);
    assert_eq!(snap_before_claim.erased_encrypted_custody_slot_count, 1);

    let IdempotencyStoreOutput::SingleUseOutputsClaimed(claimed) = claimed_out else {
        return Err("expected SingleUseOutputsClaimed".into());
    };
    assert_eq!(claimed.claimed_outputs, expected_slot1_recovered);
    assert_eq!(snap_after_claim.active_encrypted_custody_slot_count, 0);
    assert_eq!(snap_after_claim.erased_encrypted_custody_slot_count, 2);

    let IdempotencyStoreOutput::StageLeaseOrReplay(replay_resp) = replay_out else {
        return Err("expected StageLeaseOrReplay".into());
    };
    let StageLeaseAcquisitionDecision::SettledReplay(replay) = replay_resp.decision else {
        return Err("expected SettledReplay".into());
    };
    assert_eq!(
        replay.output_slot_statuses[0].status,
        SettledOutputSlotStatus::MultiUseAvailable
    );
    assert_eq!(
        replay.output_slot_statuses[1].status,
        SettledOutputSlotStatus::SingleUseAlreadyClaimed
    );
    Ok(())
} // settle_output_products_claim_once_and_replay_enforce_fencing_and_erasure

/// Covers: XA-03@v2, BRANCH-INVOKE-SETTLE-OBSERVED-SERVICE-SETTLEMENT@v2, BRANCH-INVOKE-SETTLED-STAGE-REPLAY-OR-FAILURE@v2, BRANCH-INVOKE-CLAIM-SINGLE-USE-OUTPUTS
/// Contract: SettleStageOutcome under ObservedSettlement releases persisted single-use inputs only for NoEffectObserved, erases custody across all four fact kinds, and subsequent AcquireStageLease/ResumeStageByKey/ClaimSingleUseOutputs return ValueRefusal ReplayedFailure.
/// Arrange: two acquired stages holding 1 secret slot each, settling under NoEffectObserved and CounterpartyStateOccupied respectively.
/// Act: settle both stages, then invoke AcquireStageLease, ResumeStageByKey, and ClaimSingleUseOutputs against the settled ObservedSettlement records.
/// Assert: NoEffectObserved releases the exact single-use input in constant time while CounterpartyStateOccupied releases empty inputs; all replays and claim attempts equal their whole expected ValueRefusal ReplayedFailure errors.
#[test]
fn observed_settlement_releases_only_on_no_effect_and_replays_as_replayed_failure()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let substitute = build_idempotency_store_port_substitute(Default::default());
    let params = build_idempotency_store_port_params(Default::default());
    let no_effect_key = build_stage_idempotency_key(Default::default());
    let occupied_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x28_u8; CORRELATION_ID_BYTE_LENGTH]),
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
    let dummy_slot = build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
        custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
        single_use_custody_form: Some(Some(SingleUseCustodySlotForm::IssuanceSecret(
            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        ))),
        ..Default::default()
    });
    let mut fp = None;
    let mut classified_records = Vec::new();

    for (key, fact_kind, form, expected_released) in [
        (
            no_effect_key,
            ObservedSettlementFactKind::NoEffectObserved,
            no_effect_form.clone(),
            RecoveredSingleUseInputs::from_custody_slots(vec![build_single_use_custody_slot(
                Default::default(),
            )]),
        ),
        (
            occupied_key,
            ObservedSettlementFactKind::CounterpartyStateOccupied,
            occupied_form.clone(),
            RecoveredSingleUseInputs::from_custody_slots(Vec::new()),
        ),
    ] {
        let acq = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
            stage_key: Some(key),
            single_use_custody_inputs: Some(vec![
                build_single_use_custody_slot(Default::default()),
            ]),
            expected_outcome_form: Some(form.clone()),
            ..Default::default()
        });
        fp = Some(acq.input_fingerprint.composite_fingerprint());
        let _ = invoke_substitute(
            &substitute,
            params.clone(),
            build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                input_form: None,
                input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(acq))),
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
        classified_records.push(*obs);

        // Act
        let settled_out = invoke_substitute(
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

        // Assert
        let IdempotencyStoreOutput::StageOutcomeSettled(settled) = settled_out else {
            return Err("expected StageOutcomeSettled".into());
        };
        assert_eq!(settled.released_unconsumed_inputs, expected_released);
        assert_eq!(settled.observed_fact_kind, Some(fact_kind));
    }

    for (operation_kind, obs, payload) in [
        (
            IdempotencyStoreOperationKind::AcquireStageLease,
            classified_records[0].clone(),
            build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                input_form: None,
                input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                    build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                        stage_key: Some(no_effect_key),
                        expected_outcome_form: Some(no_effect_form),
                        ..Default::default()
                    }),
                ))),
            }),
        ),
        (
            IdempotencyStoreOperationKind::ResumeStageByKey,
            classified_records[1].clone(),
            build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                input_form: None,
                input: Some(IdempotencyStoreInput::ResumeStageByKey(Box::new(
                    build_resume_stage_by_key_request(ResumeStageByKeyRequestOverrides {
                        stage_key: Some(occupied_key),
                        expected_fingerprint: Some(fp),
                        expected_outcome_form: Some(Some(occupied_form)),
                    }),
                ))),
            }),
        ),
        (
            IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
            classified_records[1].clone(),
            build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
                input_form: None,
                input: Some(IdempotencyStoreInput::ClaimSingleUseOutputs(Box::new(
                    build_claim_single_use_outputs_request(ClaimSingleUseOutputsRequestOverrides {
                        stage_key: Some(occupied_key),
                        requested_slots: Some(vec![dummy_slot]),
                    }),
                ))),
            }),
        ),
    ] {
        let expected_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
            operation_kind: Some(operation_kind),
            cause: Some(IdempotencyStoreCause::RefusalDetail(
                IdempotencyStoreRefusalDetail::ReplayedFailure(Box::new(obs)),
            )),
            ..Default::default()
        });
        assert_invoke_refusal_eq(&substitute, params.clone(), payload, &expected_err)?;
    }

    let snap = substitute.inspect_snapshot(
        build_inspect_substitute_snapshot_params(Default::default()),
        build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides),
    );
    assert_eq!(snap.active_encrypted_custody_slot_count, 0);
    assert_eq!(snap.erased_encrypted_custody_slot_count, 2);
    Ok(())
} // observed_settlement_releases_only_on_no_effect_and_replays_as_replayed_failure
