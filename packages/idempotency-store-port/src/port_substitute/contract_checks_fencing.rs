//! Port-contract verification checks for namespace confinement, monotonic fencing, superseded/ahead token rejection, lapsed-custody crash-retry reclamation, and key-payload-mismatch single-use recovery in [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, IdempotencyScopeKind,
    InputFingerprintConstructorParamsOverrides, OutputSlotCustodyMode,
    SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, build_fencing_token, build_input_fingerprint,
    build_settled_output_slot, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};

use crate::acceptance::IdempotencyStoreOperationSlotForms;
use crate::declaration::{
    IdempotencyOutcomeRecordConstructorParamsOverrides, IdempotencyStoreInputForm,
    IdempotencyStoreOperationKind, InitialSagaRunProgressParams, InputFingerprintRecord,
    InputFingerprintSlotConstructorParamsOverrides, MultiUseOutputCustodyMode,
    NamespacedSagaRunKeyOverrides, OutcomeOutputSlotDeclaration, SagaEscalationState,
    SagaRunProgressRecord, SingleSlotInputFingerprintParams, SingleUseCustodySlotForm,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams, ValidSagaLifecycleAndEscalation,
    build_idempotency_outcome_record, build_input_fingerprint_slot, build_namespaced_saga_run_key,
};
use crate::error::IdempotencyStoreRefusalKind;
use crate::port::{
    CheckpointSagaRunRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, RenewStageLeaseRequest, ResumeStageByKeyRequest,
    SagaCheckpointTransition, SettleStageOutcomeRequest, StageLeaseAcquisitionDecision,
    StageResumeDecision,
};

use super::contract_helpers::{
    advance_clock, contract_default_fingerprint, contract_default_output_form, contract_namespace,
    contract_plan_params, contract_stage_key, invoke_port_expect_refusal, invoke_port_ok,
    invoke_via_family_call_ok, make_acquire_payload, make_seeded_runner, prepare_subject,
    sample_seeded_custody_slot, verify_recovered_slots_receipts,
};
use super::interface::{
    IdempotencyStorePortContractCheck, IdempotencyStorePortContractRunnerDeps,
    IdempotencyStorePortContractRunnerParams, IdempotencyStorePortContractViolation,
};
use super::interface_contract::InternalPortCheckReturn;

pub(super) fn check_holder_namespace_isolation_and_confinement(
    deps: &IdempotencyStorePortContractRunnerDeps,
    params: IdempotencyStorePortContractRunnerParams,
) -> InternalPortCheckReturn {
    let check = IdempotencyStorePortContractCheck::HolderNamespaceIsolationAndConfinement;
    let ns_a = contract_namespace("contract.holder.alpha");
    let ns_b = contract_namespace("contract.holder.beta");
    let confined = prepare_subject(deps, check, params.initial_unix_millis, Some(ns_a.clone()))?;
    let plan_a = contract_plan_params(&confined.registered_member.declaration, ns_a);
    let plan_b = contract_plan_params(&confined.registered_member.declaration, ns_b);
    let mut runner = make_seeded_runner(params.seed);

    let key = contract_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x61,
        params.initial_unix_millis,
    );
    let slot = sample_seeded_custody_slot(&mut runner, 0, 0);
    let cross_payload = make_acquire_payload(
        key,
        contract_default_fingerprint(),
        vec![slot],
        None,
        contract_default_output_form(),
    );
    let refused = invoke_port_expect_refusal(
        &confined,
        check,
        plan_b.clone(),
        cross_payload,
        IdempotencyStoreRefusalKind::ReceiptFormRefusal,
    )?;
    let recovered = refused.into_unconsumed_single_use_slots();
    verify_recovered_slots_receipts(
        check,
        IdempotencyStoreOperationKind::AcquireStageLease,
        1,
        &recovered,
    )?;

    // Unconfined subject isolates identical StageIdempotencyKey across distinct namespaces.
    let unconfined = prepare_subject(deps, check, params.initial_unix_millis, None)?;
    let _ = invoke_port_ok(
        &unconfined,
        check,
        plan_a,
        make_acquire_payload(
            key,
            contract_default_fingerprint(),
            Vec::new(),
            None,
            contract_default_output_form(),
        ),
    )?;
    let out_b = invoke_port_ok(
        &unconfined,
        check,
        plan_b,
        make_acquire_payload(
            key,
            contract_default_fingerprint(),
            Vec::new(),
            None,
            contract_default_output_form(),
        ),
    )?;
    let IdempotencyStoreOutput::StageLeaseOrReplay(resp_b) = out_b else {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            },
        );
    };
    if !matches!(
        resp_b.decision,
        StageLeaseAcquisitionDecision::LeaseGranted(_)
    ) {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            },
        );
    }
    Ok(2)
}

pub(super) fn check_monotonic_fencing_and_live_lease_conflict(
    deps: &IdempotencyStorePortContractRunnerDeps,
    params: IdempotencyStorePortContractRunnerParams,
) -> InternalPortCheckReturn {
    let check = IdempotencyStorePortContractCheck::MonotonicFencingAndLiveLeaseConflict;
    let subject = prepare_subject(deps, check, params.initial_unix_millis, None)?;
    let ns = contract_namespace("contract.fencing");
    let plan = contract_plan_params(&subject.registered_member.declaration, ns);
    let lease_ms = plan.timing_policy().lease_duration_millis();
    let key = contract_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x62,
        params.initial_unix_millis,
    );
    let fp = contract_default_fingerprint();
    let form = contract_default_output_form();

    let first_payload = make_acquire_payload(key, fp.clone(), Vec::new(), None, form.clone());
    let first_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: IdempotencyScopeKind::StageExecution,
        fingerprint_slots: fp.slot_forms(),
        custody_slots: Vec::new(),
        deduplication_form: None,
        expected_outcome_form: form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let out1 = invoke_via_family_call_ok(
        &subject,
        check,
        plan.clone(),
        key,
        params.initial_unix_millis,
        first_slots,
        first_payload,
    )?;
    let IdempotencyStoreOutput::StageLeaseOrReplay(resp1) = out1 else {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            },
        );
    };
    let StageLeaseAcquisitionDecision::LeaseGranted(g1) = resp1.decision else {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            },
        );
    };
    if g1.active_fencing_token != FencingToken::initial() || g1.previous_lapsed_token.is_some() {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            },
        );
    }

    let _ = invoke_port_expect_refusal(
        &subject,
        check,
        plan.clone(),
        make_acquire_payload(key, fp.clone(), Vec::new(), None, form.clone()),
        IdempotencyStoreRefusalKind::LiveLeaseConflict,
    )?;

    let _ = advance_clock(&subject, check, lease_ms)?;
    let out2 = invoke_port_ok(
        &subject,
        check,
        plan,
        make_acquire_payload(key, fp, Vec::new(), None, form),
    )?;
    let IdempotencyStoreOutput::StageLeaseOrReplay(resp2) = out2 else {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            },
        );
    };
    let StageLeaseAcquisitionDecision::LeaseGranted(g2) = resp2.decision else {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            },
        );
    };
    if g2.active_fencing_token <= g1.active_fencing_token
        || g2.previous_lapsed_token != Some(g1.active_fencing_token)
    {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            },
        );
    }
    Ok(3)
}

pub(super) fn check_superseded_and_ahead_fencing_rejection(
    deps: &IdempotencyStorePortContractRunnerDeps,
    params: IdempotencyStorePortContractRunnerParams,
) -> InternalPortCheckReturn {
    let check = IdempotencyStorePortContractCheck::SupersededAndAheadFencingTokenRejection;
    let subject = prepare_subject(deps, check, params.initial_unix_millis, None)?;
    let ns = contract_namespace("contract.superseded");
    let plan = contract_plan_params(&subject.registered_member.declaration, ns.clone());
    let lease_ms = plan.timing_policy().lease_duration_millis();
    let key = contract_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x63,
        params.initial_unix_millis,
    );
    let fp = contract_default_fingerprint();
    let form = contract_default_output_form();

    let _ = invoke_port_ok(
        &subject,
        check,
        plan.clone(),
        make_acquire_payload(key, fp.clone(), Vec::new(), None, form.clone()),
    )?;
    let ahead_token =
        build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(5) });
    let _ = invoke_port_expect_refusal(
        &subject,
        check,
        plan.clone(),
        IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::RenewStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
            },
            input: IdempotencyStoreInput::RenewStageLease(RenewStageLeaseRequest {
                stage_key: key,
                fencing_token: ahead_token,
            }),
        },
        IdempotencyStoreRefusalKind::SupersededFencingToken,
    )?;

    let _ = advance_clock(&subject, check, lease_ms)?;
    let _ = invoke_port_ok(
        &subject,
        check,
        plan.clone(),
        make_acquire_payload(key, fp.clone(), Vec::new(), None, form.clone()),
    )?;

    // Stale token 1 must be refused on SettleStageOutcome.
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            fencing_token: Some(FencingToken::initial()),
            settled_at_unix_millis: Some(params.initial_unix_millis.saturating_add(lease_ms)),
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![build_settled_output_slot(
                    SettledOutputSlotConstructorParamsOverrides {
                        slot_index: Some(0),
                        custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
                        encoded_bytes: Some(vec![0x12, 0x34]),
                    },
                )],
            }),
            ..Default::default()
        });
    let stale_record =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            namespace: Some(ns.clone()),
            stage_key: Some(key),
            input_fingerprint: Some(fp.composite_fingerprint()),
            deduplication_identity: Some(None),
            envelope: Some(envelope),
            output_slot_declarations: Some(vec![slot_decl]),
        });
    let _ = invoke_port_expect_refusal(
        &subject,
        check,
        plan.clone(),
        IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                scope_kind: IdempotencyScopeKind::StageExecution,
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: form,
                observed_fact_kind: None,
            },
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: FencingToken::initial(),
                outcome_record: stale_record,
                single_use_output_custody: Vec::new(),
            })),
        },
        IdempotencyStoreRefusalKind::SupersededFencingToken,
    )?;

    // Saga CheckpointSagaRun also refuses AheadOfGrant on FencedUpdate.
    let run_key = contract_stage_key(
        IdempotencyScopeKind::SagaRun,
        0x64,
        params.initial_unix_millis,
    );
    let ns_run = build_namespaced_saga_run_key(NamespacedSagaRunKeyOverrides {
        namespace: Some(ns),
        run_key: Some(run_key),
    });
    let initial_saga = SagaRunProgressRecord::from_initial_run(InitialSagaRunProgressParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        run_key: ns_run.clone(),
        fencing_token: FencingToken::initial(),
        lifecycle_and_escalation: ValidSagaLifecycleAndEscalation::ExecutingForward {
            escalation_state: SagaEscalationState::Clear,
        },
    });
    let _ = invoke_port_ok(
        &subject,
        check,
        plan.clone(),
        IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::CheckpointSagaRun {
                scope_kind: IdempotencyScopeKind::SagaRun,
                record_version: SettlementOutcomeRecordVersion::V1,
                compensable_stage_count: 0,
            },
            input: IdempotencyStoreInput::CheckpointSagaRun(Box::new(CheckpointSagaRunRequest {
                transition: SagaCheckpointTransition::InitialGrant(Box::new(initial_saga)),
            })),
        },
    )?;
    let ahead_saga = SagaRunProgressRecord::from_initial_run(InitialSagaRunProgressParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        run_key: ns_run,
        fencing_token: ahead_token,
        lifecycle_and_escalation: ValidSagaLifecycleAndEscalation::Finalizing {
            escalation_state: SagaEscalationState::Clear,
        },
    });
    let _ = invoke_port_expect_refusal(
        &subject,
        check,
        plan,
        IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::CheckpointSagaRun {
                scope_kind: IdempotencyScopeKind::SagaRun,
                record_version: SettlementOutcomeRecordVersion::V1,
                compensable_stage_count: 0,
            },
            input: IdempotencyStoreInput::CheckpointSagaRun(Box::new(CheckpointSagaRunRequest {
                transition: SagaCheckpointTransition::FencedUpdate(Box::new(ahead_saga)),
            })),
        },
        IdempotencyStoreRefusalKind::SupersededFencingToken,
    )?;
    Ok(4)
}

pub(super) fn check_lapsed_custody_reclamation_and_crash_retry(
    deps: &IdempotencyStorePortContractRunnerDeps,
    params: IdempotencyStorePortContractRunnerParams,
) -> InternalPortCheckReturn {
    let check = IdempotencyStorePortContractCheck::LapsedCustodyReclamationAndCrashRetryDurability;
    let mut runner = make_seeded_runner(params.seed);
    let mut cases: u32 = 0;

    for sample_idx in 0..usize::from(params.generated_cases_per_operation) {
        let subject = prepare_subject(deps, check, params.initial_unix_millis, None)?;
        let ns = contract_namespace("contract.reclaim");
        let plan = contract_plan_params(&subject.registered_member.declaration, ns);
        let lease_ms = plan.timing_policy().lease_duration_millis();
        let tag = u8::try_from(sample_idx.rem_euclid(200).saturating_add(1)).unwrap_or(1);
        let key = contract_stage_key(
            IdempotencyScopeKind::StageExecution,
            tag,
            params.initial_unix_millis,
        );
        let fp = contract_default_fingerprint();
        let form = contract_default_output_form();
        let slot = sample_seeded_custody_slot(&mut runner, sample_idx, 0);
        let slot_forms: Vec<SingleUseCustodySlotForm> = vec![slot.slot_form()];

        let _ = invoke_port_ok(
            &subject,
            check,
            plan.clone(),
            make_acquire_payload(key, fp.clone(), vec![slot], None, form.clone()),
        )?;
        let _ = advance_clock(&subject, check, lease_ms)?;
        let reclaimed_out = invoke_port_ok(
            &subject,
            check,
            plan,
            IdempotencyStorePayload {
                input_form: IdempotencyStoreInputForm::ResumeStageByKey {
                    scope_kind: IdempotencyScopeKind::StageExecution,
                    custodied_input_slots: slot_forms,
                    expected_outcome_form: form.clone(),
                },
                input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                    stage_key: key,
                    expected_fingerprint: Some(fp.composite_fingerprint()),
                    expected_outcome_form: Some(form),
                })),
            },
        )?;
        let IdempotencyStoreOutput::StageResumedOrReplay(res_resp) = reclaimed_out else {
            return Err(
                IdempotencyStorePortContractViolation::StateInvariantMismatch {
                    check,
                    operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                },
            );
        };
        let StageResumeDecision::ReclaimedInFlight(reclaimed) = res_resp.decision else {
            return Err(
                IdempotencyStorePortContractViolation::StateInvariantMismatch {
                    check,
                    operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                },
            );
        };
        if reclaimed.active_fencing_token <= reclaimed.previous_lapsed_token {
            return Err(
                IdempotencyStorePortContractViolation::StateInvariantMismatch {
                    check,
                    operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                },
            );
        }
        verify_recovered_slots_receipts(
            check,
            IdempotencyStoreOperationKind::ResumeStageByKey,
            1,
            &reclaimed.in_flight_custody_slots,
        )?;
        cases = cases.saturating_add(1);
    }
    Ok(cases)
}

pub(super) fn check_key_payload_mismatch_and_single_use_recovery(
    deps: &IdempotencyStorePortContractRunnerDeps,
    params: IdempotencyStorePortContractRunnerParams,
) -> InternalPortCheckReturn {
    let check =
        IdempotencyStorePortContractCheck::KeyPayloadMismatchAndPreCustodySingleUseMoveRecovery;
    let subject = prepare_subject(deps, check, params.initial_unix_millis, None)?;
    let ns = contract_namespace("contract.mismatch");
    let plan = contract_plan_params(&subject.registered_member.declaration, ns);
    let key = contract_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x66,
        params.initial_unix_millis,
    );
    let fp1 = contract_default_fingerprint();
    let alt_digest = KeyedDigest {
        bytes: [0xCC_u8; KEYED_DIGEST_BYTE_LENGTH],
    };
    let fp2 = InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
        composite_fingerprint: build_input_fingerprint(
            InputFingerprintConstructorParamsOverrides {
                digest: Some(alt_digest),
            },
        ),
        slot: build_input_fingerprint_slot(InputFingerprintSlotConstructorParamsOverrides {
            slot_digest: Some(alt_digest),
            ..Default::default()
        }),
    });
    let form = contract_default_output_form();
    let _ = invoke_port_ok(
        &subject,
        check,
        plan.clone(),
        make_acquire_payload(key, fp1, Vec::new(), None, form.clone()),
    )?;

    let mut runner = make_seeded_runner(params.seed);
    let slot = sample_seeded_custody_slot(&mut runner, 1, 0);
    let err = invoke_port_expect_refusal(
        &subject,
        check,
        plan,
        make_acquire_payload(key, fp2, vec![slot], None, form),
        IdempotencyStoreRefusalKind::KeyPayloadMismatch,
    )?;
    let recovered = err.into_unconsumed_single_use_slots();
    verify_recovered_slots_receipts(
        check,
        IdempotencyStoreOperationKind::AcquireStageLease,
        1,
        &recovered,
    )?;
    Ok(1)
}
