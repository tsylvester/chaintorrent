//! Test-local [`IdempotencyStorePortSubstitute`] state-seeding drivers and future polling utilities for [`super`].

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    OutputSlotCustodyMode, SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey, build_observed_service_settlement,
    build_settled_output_slot, build_settlement_outcome_envelope,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayloadOverrides, build_idempotency_call_execution_context,
    build_idempotency_store_call_payload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordConstructorParamsOverrides, IdempotencyOutcomeRecordForm,
    InputFingerprintRecord, InputFingerprintSlotConstructorParamsOverrides,
    InputFingerprintSlotForm, MultiUseOutputCustodyMode, ObservedSettlementOutcomeFormParams,
    OutcomeOutputSlotDeclaration, SingleOutputOutcomeFormParams, SingleSlotInputFingerprintParams,
    SingleUseCustodySlot, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
    build_idempotency_outcome_record, build_input_fingerprint_slot,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequestOverrides, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayloadOverrides, SettleStageOutcomeRequestOverrides,
    StageLeaseAcquisitionDecision, build_acquire_stage_lease_request,
    build_idempotency_store_payload, build_settle_stage_outcome_request,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
};

pub(super) const BASE_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;
pub(super) const LEASE_DURATION_MILLIS: u64 = 5_000_u64;

pub(super) fn poll_ready<T, F>(mut future: Pin<Box<F>>) -> T
where
    F: Future<Output = T> + ?Sized,
{
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("in-memory future unexpectedly returned Poll::Pending"),
    }
}

pub(super) fn advance_store_clock(substitute: &IdempotencyStorePortSubstitute, delta_millis: u64) {
    substitute
        .advance_virtual_clock(
            AdvanceSubstituteClockParams { delta_millis },
            AdvanceSubstituteClockPayload,
        )
        .expect("virtual clock advance must succeed");
}

pub(super) fn seed_in_flight_stage_lease(
    store_deps: &IdempotencyStoreCallDeps,
    store_params: &IdempotencyStoreCallParams,
    run_key: StageIdempotencyKey,
    stage_key: ExecutionStageIdempotencyKey,
    fingerprint: InputFingerprint,
    custody_slot: Option<SingleUseCustodySlot>,
    started_at_unix_millis: u64,
) -> FencingToken {
    let slot_form = InputFingerprintSlotForm::PublicProductEncoding {
        declared_max_encoded_bytes: 512,
    };
    let fp_slot = build_input_fingerprint_slot(InputFingerprintSlotConstructorParamsOverrides {
        slot_index: Some(0_u16),
        slot_form: Some(slot_form),
        slot_digest: Some(fingerprint.keyed_digest()),
    });
    let fp_record = InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
        composite_fingerprint: fingerprint,
        slot: fp_slot,
    });
    let mut custody_slots = Vec::new();
    let mut custody_slot_forms = Vec::new();
    if let Some(slot) = custody_slot {
        custody_slot_forms.push(slot.slot_form());
        custody_slots.push(slot);
    }
    let output_slot_decl =
        OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
            slot_index: 0_u16,
            slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                MultiUseOutputCustodyMode::PublicCanonical,
            ),
        });
    let expected_outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: output_slot_decl,
        });
    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots: vec![slot_form],
        custody_slots: custody_slot_forms,
        deduplication_form: None,
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = operation_slots.to_input_form();
    let request = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
        stage_key: Some(stage_key.into_stage_idempotency_key()),
        input_fingerprint: Some(fp_record),
        single_use_custody_inputs: Some(custody_slots),
        deduplication_identity: Some(None),
        expected_outcome_form: Some(expected_outcome_form),
    });
    let payload = build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                run_key: Some(run_key),
                call_started_at_unix_millis: Some(started_at_unix_millis),
            },
        )),
        operation_slots: Some(operation_slots),
        store_payload: Some(build_idempotency_store_payload(
            IdempotencyStorePayloadOverrides {
                input_form: Some(input_form),
                input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(request))),
            },
        )),
    });
    let output = poll_ready(call_idempotency_store(
        store_deps,
        store_params.clone(),
        payload,
    ))
    .expect("seeding in-flight stage lease must succeed");
    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => grant.active_fencing_token,
            StageLeaseAcquisitionDecision::SettledReplay(_) => {
                panic!("expected fresh LeaseGranted while seeding")
            }
        },
        other @ (IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            panic!("unexpected store output while seeding lease: {other:?}")
        }
    }
}

pub(super) struct SeedSettledOutputParams {
    pub(super) run_key: StageIdempotencyKey,
    pub(super) stage_key: ExecutionStageIdempotencyKey,
    pub(super) fingerprint: InputFingerprint,
    pub(super) fencing_token: FencingToken,
    pub(super) settled_at_unix_millis: u64,
    pub(super) encoded_slot_bytes: Vec<u8>,
}

pub(super) fn seed_settled_stage_output(
    store_deps: &IdempotencyStoreCallDeps,
    store_params: &IdempotencyStoreCallParams,
    params: SeedSettledOutputParams,
) {
    let SeedSettledOutputParams {
        run_key,
        stage_key,
        fingerprint,
        fencing_token,
        settled_at_unix_millis,
        encoded_slot_bytes,
    } = params;
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0_u16,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: slot_decl,
        });
    let slot = build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
        slot_index: Some(0_u16),
        custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
        encoded_bytes: Some(encoded_slot_bytes),
    });
    let envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(fencing_token),
            settled_at_unix_millis: Some(settled_at_unix_millis),
            payload: Some(SettlementOutcomePayload::OutputProducts { slots: vec![slot] }),
        });
    let outcome_record =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            namespace: Some(store_params.plan_params.namespace().clone()),
            stage_key: Some(stage_key.into_stage_idempotency_key()),
            input_fingerprint: Some(fingerprint),
            deduplication_identity: Some(None),
            envelope: Some(envelope),
            output_slot_declarations: Some(vec![slot_decl]),
        });
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form,
        observed_fact_kind: None,
    };
    let input_form = operation_slots.to_input_form();
    let request = build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
        fencing_token: Some(fencing_token),
        outcome_record: Some(outcome_record),
        single_use_output_custody: Some(Vec::new()),
    });
    let payload = build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                run_key: Some(run_key),
                call_started_at_unix_millis: Some(settled_at_unix_millis),
            },
        )),
        operation_slots: Some(operation_slots),
        store_payload: Some(build_idempotency_store_payload(
            IdempotencyStorePayloadOverrides {
                input_form: Some(input_form),
                input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(request))),
            },
        )),
    });
    let _settled = poll_ready(call_idempotency_store(
        store_deps,
        store_params.clone(),
        payload,
    ))
    .expect("seeding settled stage output must succeed");
}

pub(super) struct SeedObservedFailureParams {
    pub(super) run_key: StageIdempotencyKey,
    pub(super) stage_key: ExecutionStageIdempotencyKey,
    pub(super) fingerprint: InputFingerprint,
    pub(super) fencing_token: FencingToken,
    pub(super) settled_at_unix_millis: u64,
    pub(super) fact_kind: ObservedSettlementFactKind,
}

pub(super) fn seed_observed_failure(
    store_deps: &IdempotencyStoreCallDeps,
    store_params: &IdempotencyStoreCallParams,
    params: SeedObservedFailureParams,
) {
    let SeedObservedFailureParams {
        run_key,
        stage_key,
        fingerprint,
        fencing_token,
        settled_at_unix_millis,
        fact_kind,
    } = params;
    let observed =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(fact_kind),
            observed_at_unix_millis: Some(settled_at_unix_millis),
            observed_fact_bytes: Some(vec![1_u8; 13]),
        });
    let envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(fencing_token),
            settled_at_unix_millis: Some(settled_at_unix_millis),
            payload: Some(SettlementOutcomePayload::ObservedSettlement(observed)),
        });
    let outcome_record =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            namespace: Some(store_params.plan_params.namespace().clone()),
            stage_key: Some(stage_key.into_stage_idempotency_key()),
            input_fingerprint: Some(fingerprint),
            deduplication_identity: Some(None),
            envelope: Some(envelope),
            output_slot_declarations: Some(Vec::new()),
        });
    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(fact_kind),
        },
    );
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form,
        observed_fact_kind: Some(fact_kind),
    };
    let input_form = operation_slots.to_input_form();
    let request = build_settle_stage_outcome_request(SettleStageOutcomeRequestOverrides {
        fencing_token: Some(fencing_token),
        outcome_record: Some(outcome_record),
        single_use_output_custody: Some(Vec::new()),
    });
    let payload = build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                run_key: Some(run_key),
                call_started_at_unix_millis: Some(settled_at_unix_millis),
            },
        )),
        operation_slots: Some(operation_slots),
        store_payload: Some(build_idempotency_store_payload(
            IdempotencyStorePayloadOverrides {
                input_form: Some(input_form),
                input: Some(IdempotencyStoreInput::SettleStageOutcome(Box::new(request))),
            },
        )),
    });
    let _settled = poll_ready(call_idempotency_store(
        store_deps,
        store_params.clone(),
        payload,
    ))
    .expect("seeding observed failure must succeed");
}
