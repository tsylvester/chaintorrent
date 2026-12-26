//! Unit tests proving `AcquireStageLease`, `ResumeStageByKey`, `RenewStageLease`, `SettleStageOutcome`, `ClaimSingleUseOutputs`, reopen durability, and `telemetry_capture::capture::arm` instrumentation for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind, OutputSlotCustodyMode,
    SettledOutputSlot, SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomeKind, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyStoreInputForm, ObservedSettlementOutcomeFormParams,
    OutcomeOutputSlotDeclaration, SingleOutputOutcomeFormParams, SingleUseCustodySlotForm,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::error::{IdempotencyStoreDisposition, IdempotencyStoreRefusalKind};
use idempotency_store_port::port::{
    ClaimSingleUseOutputsRequest, IIdempotencyStorePort, IdempotencyStoreInput,
    IdempotencyStoreOutput, IdempotencyStorePayload, IdempotencyStorePortParams,
    RenewStageLeaseRequest, ResumeStageByKeyRequest, SettleStageOutcomeRequest,
    SettledOutputSlotStatus, StageLeaseAcquisitionDecision, StageResumeDecision,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::settings::DEFAULT_CALL_DEADLINE_MILLIS;

use super::test_harness::{
    TEST_INITIAL_WALL_MILLIS, TestAdapterHarness, arm_adapter_telemetry,
    assert_invoke_span_recorded, assert_outcome_events_omit_duration_millis,
    block_on_current_thread, make_acquire_payload, make_fingerprint, make_issuance_secret_slot,
    make_public_custody_slot, make_public_outcome_form, make_secret_custody_slot,
    make_settle_public_payload, make_stage_key,
};

/// Covers: XA-03@v2, CR-07@v3, XA-10@v3, BRANCH-ACQUIRE-FRESH-OR-LAPSED-ZERO-CUSTODY-GRANTED@v2, BRANCH-ACQUIRE-CONFLICT-MISMATCH-OR-LAPSED-CUSTODY@v2
/// Contract: AcquireStageLease grants FencingToken::initial() on fresh keys, refuses live leases and mismatched fingerprints while recovering all unconsumed slots intact, reclaims zero-custody lapsed leases monotonically with previous_lapsed_token, and refuses lapsed custody-holding leases with LeaseLapsed and a "lease_duration_millis" event.
/// Arrange: TestAdapterHarness (ProtocolBytes64 principal exercising PQ cipher context), fresh keys with and without custody slots, and armed telemetry capture.
/// Act: acquire fresh zero-custody key, test live conflict and fingerprint mismatch, advance wall clock past lease expiry, re-acquire zero-custody lapsed key, and test lapsed key holding encrypted custody.
/// Assert: fresh grant issues token 1, conflicts/mismatches recover slots intact, zero-custody lapsed acquire advances to token 2 with previous_lapsed_token == Some(1), and custody-holding lapsed acquire refuses with LeaseLapsed and emits "lease_duration_millis".
#[test]
fn acquire_grants_fresh_reclaims_zero_custody_lapsed_and_refuses_conflicts_or_lapsed_custody() {
    // Arrange
    let harness = TestAdapterHarness::with_options(
        "stage.acquire.pq",
        DEFAULT_CALL_DEADLINE_MILLIS,
        0_u64,
        PrincipalIdFormDescriptor::ProtocolBytes64,
    );
    let lease_ms = harness.plan_params.timing_policy().lease_duration_millis();
    let k_zero = make_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x11,
        TEST_INITIAL_WALL_MILLIS,
    );
    let fp = make_fingerprint(0x22);
    let form = make_public_outcome_form();

    // Act: fresh zero-custody acquire
    let out1 = harness.invoke_ok(make_acquire_payload(
        k_zero,
        fp.clone(),
        Vec::new(),
        None,
        form.clone(),
    ));
    let IdempotencyStoreOutput::StageLeaseOrReplay(resp1) = out1 else {
        panic!("expected StageLeaseOrReplay");
    };
    let StageLeaseAcquisitionDecision::LeaseGranted(grant1) = resp1.decision else {
        panic!("expected LeaseGranted");
    };
    assert_eq!(grant1.active_fencing_token, FencingToken::initial());
    assert_eq!(grant1.previous_lapsed_token, None);

    // Live lease conflict recovers unconsumed slots
    let live_err = harness
        .invoke(make_acquire_payload(
            k_zero,
            fp.clone(),
            vec![make_secret_custody_slot(0, 0xA1)],
            None,
            form.clone(),
        ))
        .expect_err("live lease conflict must refuse");
    assert_eq!(
        live_err.refusal_kind(),
        Some(IdempotencyStoreRefusalKind::LiveLeaseConflict)
    );
    assert_eq!(live_err.into_unconsumed_single_use_slots().len(), 1);

    // Fingerprint mismatch recovers unconsumed slots
    let mismatch_err = harness
        .invoke(make_acquire_payload(
            k_zero,
            make_fingerprint(0x99),
            vec![make_public_custody_slot(0, 0xB1)],
            None,
            form.clone(),
        ))
        .expect_err("fingerprint mismatch must refuse");
    assert_eq!(
        mismatch_err.refusal_kind(),
        Some(IdempotencyStoreRefusalKind::KeyPayloadMismatch)
    );
    assert_eq!(mismatch_err.into_unconsumed_single_use_slots().len(), 1);

    // Advance past lease expiry -> zero-custody lapsed acquire advances token monotonically
    harness.advance_wall(lease_ms.saturating_add(1));
    let out2 = harness.invoke_ok(make_acquire_payload(
        k_zero,
        fp.clone(),
        Vec::new(),
        None,
        form.clone(),
    ));
    let IdempotencyStoreOutput::StageLeaseOrReplay(resp2) = out2 else {
        panic!("expected StageLeaseOrReplay");
    };
    let StageLeaseAcquisitionDecision::LeaseGranted(grant2) = resp2.decision else {
        panic!("expected LeaseGranted on zero-custody lapsed acquire");
    };
    assert_eq!(
        grant2.active_fencing_token,
        FencingToken::initial().advance().expect("token 2")
    );
    assert_eq!(grant2.previous_lapsed_token, Some(FencingToken::initial()));

    // Custody-holding lapsed key refuses AcquireStageLease with LeaseLapsed and emits setting event
    let k_custody = make_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x12,
        TEST_INITIAL_WALL_MILLIS,
    );
    let _ = harness.invoke_ok(make_acquire_payload(
        k_custody,
        fp.clone(),
        vec![make_secret_custody_slot(0, 0xC1)],
        None,
        form.clone(),
    ));
    harness.advance_wall(lease_ms.saturating_add(1));

    let guard = arm_adapter_telemetry(64);
    let lapsed_err = harness
        .invoke(make_acquire_payload(k_custody, fp, Vec::new(), None, form))
        .expect_err("lapsed custody-holding acquire must refuse with LeaseLapsed");
    let captured = guard.finish();

    // Assert
    assert_eq!(
        lapsed_err.refusal_kind(),
        Some(IdempotencyStoreRefusalKind::LeaseLapsed)
    );
    assert!(
        captured
            .events
            .iter()
            .any(|event| event.field("setting") == Some("lease_duration_millis")),
        "expected lease_duration_millis setting event, got {:?}",
        captured.events
    );
    assert_outcome_events_omit_duration_millis(&captured);
}

/// Covers: XA-03@v2, CR-07@v3, XA-10@v3, BRANCH-RESUME-RECLAIMED-SETTLED-OR-REFUSED@v2, BRANCH-RENEW-LEASE-GRANTED-OR-REFUSED@v2
/// Contract: RenewStageLease extends live current leases and refuses absent/superseded/lapsed/settled records; ResumeStageByKey reclaims lapsed encrypted+public custody across a store reopen cycle with an advanced FencingToken and replays settled OutputProducts.
/// Arrange: TestAdapterHarness acquiring a stage with both encrypted secret (slot 0) and public (slot 1) custody slots.
/// Act: renew live lease, verify superseded token refusal, let lease lapse, reopen a fresh RedbIdempotencyStoreAdapter over the shared FilesystemPortSubstitute, call ResumeStageByKey, settle, and call ResumeStageByKey again.
/// Assert: renewal extends deadline, reopened ResumeStageByKey advances FencingToken from 1 to 2 and returns both custody slots intact, and post-settlement ResumeStageByKey returns SettledReplay.
#[test]
fn renew_extends_live_lease_and_resume_reclaims_custody_across_reopen_cycle() {
    // Arrange
    let harness = TestAdapterHarness::new("stage.resume.reopen");
    let lease_ms = harness.plan_params.timing_policy().lease_duration_millis();
    let key = make_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x31,
        TEST_INITIAL_WALL_MILLIS,
    );
    let fp = make_fingerprint(0x31);
    let form = make_public_outcome_form();
    let secret_slot = make_secret_custody_slot(0, 0x7E);
    let public_slot = make_public_custody_slot(1, 0x8F);
    let custody_forms = vec![secret_slot.slot_form(), public_slot.slot_form()];

    let _ = harness.invoke_ok(make_acquire_payload(
        key,
        fp.clone(),
        vec![secret_slot, public_slot],
        None,
        form.clone(),
    ));

    // Act
    harness.advance_wall(lease_ms / 2);
    let renewed_out = harness.invoke_ok(IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::RenewStageLease {
            scope_kind: IdempotencyScopeKind::StageExecution,
        },
        input: IdempotencyStoreInput::RenewStageLease(RenewStageLeaseRequest {
            stage_key: key,
            fencing_token: FencingToken::initial(),
        }),
    });
    let IdempotencyStoreOutput::StageLeaseRenewed(renewed) = renewed_out else {
        panic!("expected StageLeaseRenewed");
    };
    assert_eq!(renewed.active_fencing_token, FencingToken::initial());

    // Superseded/ahead token on RenewStageLease refused
    let ahead_token = FencingToken::initial().advance().expect("token 2");
    let ahead_err = harness
        .invoke(IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::RenewStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
            },
            input: IdempotencyStoreInput::RenewStageLease(RenewStageLeaseRequest {
                stage_key: key,
                fencing_token: ahead_token,
            }),
        })
        .expect_err("ahead fencing token must be refused");
    assert_eq!(
        ahead_err.refusal_kind(),
        Some(IdempotencyStoreRefusalKind::SupersededFencingToken)
    );

    // Advance past renewed lease expiry, reopen a brand new adapter over the same FilesystemPortSubstitute, and reclaim!
    harness.advance_wall(lease_ms.saturating_add(1));
    let reopened = harness.reopen();
    let resume_payload = IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::ResumeStageByKey {
            scope_kind: IdempotencyScopeKind::StageExecution,
            custodied_input_slots: custody_forms,
            expected_outcome_form: form.clone(),
        },
        input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
            stage_key: key,
            expected_fingerprint: Some(fp.composite_fingerprint()),
            expected_outcome_form: Some(form.clone()),
        })),
    };
    let resumed_out = block_on_current_thread(reopened.invoke(
        IdempotencyStorePortParams {
            plan_params: harness.plan_params.clone(),
        },
        resume_payload,
    ))
    .expect("reopened adapter must reclaim lapsed stage lease from redb snapshot");
    let IdempotencyStoreOutput::StageResumedOrReplay(resumed_resp) = resumed_out else {
        panic!("expected StageResumedOrReplay");
    };
    let StageResumeDecision::ReclaimedInFlight(reclaimed) = resumed_resp.decision else {
        panic!("expected ReclaimedInFlight");
    };
    assert_eq!(reclaimed.active_fencing_token, ahead_token);
    assert_eq!(reclaimed.previous_lapsed_token, FencingToken::initial());
    assert_eq!(reclaimed.in_flight_custody_slots.len(), 2);
    assert_eq!(reclaimed.in_flight_custody_slots[0].slot_index(), 0);
    assert_eq!(reclaimed.in_flight_custody_slots[1].slot_index(), 1);

    // Stale token 1 is now superseded on SettleStageOutcome
    let stale_settle = block_on_current_thread(reopened.invoke(
        IdempotencyStorePortParams {
            plan_params: harness.plan_params.clone(),
        },
        make_settle_public_payload(
            harness.plan_params.namespace().clone(),
            key,
            fp.composite_fingerprint(),
            FencingToken::initial(),
            TEST_INITIAL_WALL_MILLIS.saturating_add(lease_ms.saturating_mul(2)),
            vec![0xCA, 0xFE],
        ),
    ))
    .expect_err("stale fencing token must be rejected on settle");
    assert_eq!(
        stale_settle.refusal_kind(),
        Some(IdempotencyStoreRefusalKind::SupersededFencingToken)
    );

    // Authoritative token 2 settles cleanly, then ResumeStageByKey replays settled record
    let _ = block_on_current_thread(reopened.invoke(
        IdempotencyStorePortParams {
            plan_params: harness.plan_params.clone(),
        },
        make_settle_public_payload(
            harness.plan_params.namespace().clone(),
            key,
            fp.composite_fingerprint(),
            ahead_token,
            TEST_INITIAL_WALL_MILLIS.saturating_add(lease_ms.saturating_mul(2)),
            vec![0xCA, 0xFE],
        ),
    ))
    .expect("authoritative token 2 settles stage");

    let replay_out = block_on_current_thread(reopened.invoke(
        IdempotencyStorePortParams {
            plan_params: harness.plan_params.clone(),
        },
        IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::ResumeStageByKey {
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: Vec::new(),
                expected_outcome_form: form,
            },
            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                stage_key: key,
                expected_fingerprint: None,
                expected_outcome_form: None,
            })),
        },
    ))
    .expect("settled replay succeeds");

    // Assert
    assert!(matches!(
        replay_out,
        IdempotencyStoreOutput::StageResumedOrReplay(resp)
            if matches!(resp.decision, StageResumeDecision::SettledReplay(_))
    ));
}

/// Covers: XA-03@v2, CR-07@v3, XA-10@v3, BRANCH-ACQUIRE-SETTLED-REPLAY-OR-REPLAYED-FAILURE@v2, BRANCH-SETTLE-OUTPUT-PRODUCTS-OR-OBSERVED-SETTLEMENT@v2, BRANCH-CLAIM-SINGLE-USE-OUTPUTS-GRANTED-OR-REFUSED@v2
/// Contract: OutputProducts settles claim-once encrypted outputs delivered once via ClaimSingleUseOutputs and refused on repeat claim; ObservedServiceSettlement(NoEffectObserved) releases unconsumed in-flight inputs once and replays as ValueRefusal(ReplayedFailure) with zero stored errors.
/// Arrange: TestAdapterHarness with one OutputProducts stage (carrying IssuanceSecret output) and one ObservedServiceSettlement(NoEffectObserved) stage (carrying in-flight secret input), under armed telemetry capture.
/// Act: acquire, settle, claim once, repeat claim, and replay settled OutputProducts; acquire, settle NoEffectObserved, and replay via AcquireStageLease.
/// Assert: first claim returns 1 IssuanceSecret and flips status to SingleUseAlreadyClaimed, second claim returns AlreadyClaimedSingleUseOutput, NoEffectObserved releases 1 raw wrapper input and replays as ReplayedFailure, and telemetry records invoke spans and outcome events.
#[test]
fn settle_claim_once_and_observed_settlement_replay_enforce_custody_and_data_only_invariants() {
    // Arrange
    let harness = TestAdapterHarness::new("stage.settle.claim");
    let ns = harness.plan_params.namespace().clone();
    let fp = make_fingerprint(0x44);

    // Part 1: OutputProducts with claim-once encrypted IssuanceSecret output
    let k_out = make_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x44,
        TEST_INITIAL_WALL_MILLIS,
    );
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::IssuanceSecret(
            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        ),
    });
    let out_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: slot_decl,
        });
    let _ = harness.invoke_ok(make_acquire_payload(
        k_out,
        fp.clone(),
        Vec::new(),
        None,
        out_form.clone(),
    ));
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: ns.clone(),
            stage_key: k_out,
            input_fingerprint: fp.composite_fingerprint(),
            deduplication_identity: None,
            envelope: SettlementOutcomeEnvelope::try_new(
                SettlementOutcomeEnvelopeConstructorParams {
                    record_version: SettlementOutcomeRecordVersion::V1,
                    fencing_token: FencingToken::initial(),
                    settled_at_unix_millis: TEST_INITIAL_WALL_MILLIS.saturating_add(50),
                    payload: SettlementOutcomePayload::OutputProducts {
                        slots: vec![
                            SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
                                slot_index: 0,
                                custody_mode: OutputSlotCustodyMode::EncryptedSingleUseClaimOnce,
                                encoded_bytes: vec![0xAB; 32],
                            })
                            .expect("slot valid"),
                        ],
                    },
                },
            )
            .expect("envelope valid"),
            output_slot_declarations: vec![slot_decl],
        })
        .expect("record valid");

    // Act
    let guard = arm_adapter_telemetry(128);
    let settled_out = harness.invoke_ok(IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::SettleStageOutcome {
            scope_kind: IdempotencyScopeKind::StageExecution,
            record_version: SettlementOutcomeRecordVersion::V1,
            outcome_form: out_form.clone(),
            observed_fact_kind: None,
        },
        input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
            fencing_token: FencingToken::initial(),
            outcome_record,
            single_use_output_custody: vec![make_issuance_secret_slot(0)],
        })),
    });
    let IdempotencyStoreOutput::StageOutcomeSettled(settled) = settled_out else {
        panic!("expected StageOutcomeSettled");
    };
    assert_eq!(settled.outcome_kind, SettlementOutcomeKind::OutputProducts);
    assert_eq!(settled.output_custody_confirmations.len(), 1);
    assert!(settled.output_custody_confirmations[0].encrypted_at_rest);
    assert_eq!(settled.released_unconsumed_inputs.total_slot_count(), 0);

    // First claim delivers the IssuanceSecret once
    let make_claim = || IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::ClaimSingleUseOutputs {
            scope_kind: IdempotencyScopeKind::StageExecution,
            claimed_output_slots: vec![SingleUseCustodySlotForm::IssuanceSecret(
                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
            )],
        },
        input: IdempotencyStoreInput::ClaimSingleUseOutputs(Box::new(
            ClaimSingleUseOutputsRequest {
                stage_key: k_out,
                requested_slots: vec![slot_decl],
            },
        )),
    };
    let claimed_out = harness.invoke_ok(make_claim());
    let IdempotencyStoreOutput::SingleUseOutputsClaimed(claimed) = claimed_out else {
        panic!("expected SingleUseOutputsClaimed");
    };
    assert_eq!(claimed.claimed_outputs.issuance_secrets.len(), 1);

    // Second claim is refused with AlreadyClaimedSingleUseOutput
    let repeat_claim_err = harness
        .invoke(make_claim())
        .expect_err("second claim must be refused");
    assert_eq!(
        repeat_claim_err.refusal_kind(),
        Some(IdempotencyStoreRefusalKind::AlreadyClaimedSingleUseOutput)
    );

    // AcquireStageLease replay shows SingleUseAlreadyClaimed status, and non-empty custody refuses with RecordAlreadySettled
    let replay_out = harness.invoke_ok(make_acquire_payload(
        k_out,
        fp.clone(),
        Vec::new(),
        None,
        out_form.clone(),
    ));
    let IdempotencyStoreOutput::StageLeaseOrReplay(replay_resp) = replay_out else {
        panic!("expected StageLeaseOrReplay");
    };
    let StageLeaseAcquisitionDecision::SettledReplay(replay) = replay_resp.decision else {
        panic!("expected SettledReplay");
    };
    assert_eq!(
        replay.output_slot_statuses[0].status,
        SettledOutputSlotStatus::SingleUseAlreadyClaimed
    );
    let already_settled_err = harness
        .invoke(make_acquire_payload(
            k_out,
            fp.clone(),
            vec![make_public_custody_slot(0, 0x11)],
            None,
            out_form,
        ))
        .expect_err("non-empty custody on settled key must refuse");
    assert_eq!(
        already_settled_err.refusal_kind(),
        Some(IdempotencyStoreRefusalKind::RecordAlreadySettled)
    );
    assert_eq!(
        already_settled_err.into_unconsumed_single_use_slots().len(),
        1
    );

    // Part 2: ObservedServiceSettlement(NoEffectObserved) releases in-flight inputs once and replays as ReplayedFailure
    let k_obs = make_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x45,
        TEST_INITIAL_WALL_MILLIS,
    );
    let public_form = make_public_outcome_form();
    let _ = harness.invoke_ok(make_acquire_payload(
        k_obs,
        fp.clone(),
        vec![make_secret_custody_slot(0, 0x6E)],
        None,
        public_form.clone(),
    ));
    let obs_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        },
    );
    let obs_record = IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
        namespace: ns,
        stage_key: k_obs,
        input_fingerprint: fp.composite_fingerprint(),
        deduplication_identity: None,
        envelope: SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token: FencingToken::initial(),
            settled_at_unix_millis: TEST_INITIAL_WALL_MILLIS.saturating_add(75),
            payload: SettlementOutcomePayload::ObservedSettlement(
                ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
                    fact_kind: ObservedSettlementFactKind::NoEffectObserved,
                    observed_at_unix_millis: TEST_INITIAL_WALL_MILLIS.saturating_add(75),
                    observed_fact_bytes: b"no_effect_nonce_unused".to_vec(),
                })
                .expect("observed settlement valid"),
            ),
        })
        .expect("observed envelope valid"),
        output_slot_declarations: Vec::new(),
    })
    .expect("observed outcome record valid");
    let obs_settled_out = harness.invoke_ok(IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::SettleStageOutcome {
            scope_kind: IdempotencyScopeKind::StageExecution,
            record_version: SettlementOutcomeRecordVersion::V1,
            outcome_form: obs_form,
            observed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        },
        input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
            fencing_token: FencingToken::initial(),
            outcome_record: obs_record,
            single_use_output_custody: Vec::new(),
        })),
    });
    let IdempotencyStoreOutput::StageOutcomeSettled(obs_settled) = obs_settled_out else {
        panic!("expected StageOutcomeSettled");
    };
    assert_eq!(
        obs_settled.outcome_kind,
        SettlementOutcomeKind::ObservedServiceSettlement
    );
    assert_eq!(
        obs_settled.observed_fact_kind,
        Some(ObservedSettlementFactKind::NoEffectObserved)
    );
    assert_eq!(obs_settled.released_unconsumed_inputs.raw_wrappers.len(), 1);

    let replayed_failure = harness
        .invoke(make_acquire_payload(
            k_obs,
            fp,
            Vec::new(),
            None,
            public_form,
        ))
        .expect_err("replaying ObservedServiceSettlement must return ReplayedFailure");
    let captured = guard.finish();

    // Assert
    assert_eq!(
        replayed_failure.disposition(),
        IdempotencyStoreDisposition::ValueRefusal
    );
    assert_eq!(
        replayed_failure.refusal_kind(),
        Some(IdempotencyStoreRefusalKind::ReplayedFailure)
    );
    assert_invoke_span_recorded(&captured, "settle_stage_outcome", "stage.settle.claim");
    assert_invoke_span_recorded(&captured, "claim_single_use_outputs", "stage.settle.claim");
    assert_outcome_events_omit_duration_millis(&captured);
}
