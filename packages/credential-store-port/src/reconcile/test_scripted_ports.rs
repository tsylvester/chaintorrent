//! Deterministic scripted `ICredentialStorePort` double, stateful `IdempotencyStorePortSubstitute` seeding helpers, and minimal corrupted-response `IIdempotencyStorePort` fault probe for [`super`] unit tests.
//!
//! Normal idempotency-store interactions run against stateful [`IdempotencyStorePortSubstitute`].
//! [`CorruptedIdempotencyStoreFaultProbe`] exists solely to inject non-conforming store outputs (`UnexpectedIdempotencyStoreOutput`, `IncompatibleSettledOutcomeRecord`, `InvalidCustodiedInputs`, `CustodiedWrapperConformance`) that a conforming substitute structurally refuses to emit.

use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    SettledOutputSlot, SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey, build_input_fingerprint,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    InputFingerprintSlotForm,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    IdempotencyStorePortParams, ResumeStageByKeyRequest, SettleStageOutcomeRequest,
    StageLeaseAcquisitionDecision,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParamsOverrides, IdempotencyStoreSubstituteSnapshot,
    IdempotencyStoreSubstituteState, InspectSubstituteSnapshotParams,
    InspectSubstituteSnapshotPayload, TransitionSubstituteStateParams,
    TransitionSubstituteStatePayload, build_idempotency_store_port_substitute,
};

use crate::declaration::CredentialStoreOperationKind;
use crate::error::{
    CredentialStoreError, CredentialStoreUnconsumedInputs, PreEffectCredentialStoreDisposition,
    PreEffectCredentialStoreRefusalDetail, PreEffectRefusalErrorParams,
};
use crate::port::{
    CredentialStoreCallFuture, CredentialStoreLeaseAuthority, CredentialStorePortParams,
    CredentialStorePortPayload, CredentialStorePortReturn, CredentialStoreSlotInspectFuture,
    CredentialStoreSlotInspectParams, CredentialStoreSlotInspectPayload,
    CredentialStoreSlotInspectReturn, ICredentialStorePort,
};

use super::interface::{
    ClockAdvanceSetupReturn, CredentialStoreReconcileParams, InvokeHook, PolledStorePortReturn,
    SeededFencingTokenSetupReturn, SeededLapsedStage, SeededLapsedStageSetupReturn,
    SeededSettledStage, SeededSettledStageSetupReturn,
};
use super::test_harness::{
    custodied_input_slots_for, expected_public_outcome_form, make_fingerprint_record,
    make_raw_custody_slot, poll_ready, public_multi_use_slot_decl,
};

pub(super) struct RecordedInvokeCall {
    pub(super) lease_authority: CredentialStoreLeaseAuthority,
    pub(super) operation_kind: CredentialStoreOperationKind,
    pub(super) has_single_use_wrapping_key: bool,
}

pub(super) struct RecordedInspectCall {
    pub(super) params: CredentialStoreSlotInspectParams,
    pub(super) payload: CredentialStoreSlotInspectPayload,
}

pub(super) struct ScriptedCredentialStorePort {
    inspect_results: Mutex<VecDeque<CredentialStoreSlotInspectReturn>>,
    invoke_results: Mutex<VecDeque<CredentialStorePortReturn>>,
    on_invoke_hooks: Mutex<VecDeque<Option<InvokeHook>>>,
    pub(super) inspect_calls: Mutex<Vec<RecordedInspectCall>>,
    pub(super) invoke_calls: Mutex<Vec<RecordedInvokeCall>>,
    pub(super) private_sentinel: &'static str,
}

impl ScriptedCredentialStorePort {
    pub(super) fn new(
        inspect_results: Vec<CredentialStoreSlotInspectReturn>,
        invoke_results: Vec<CredentialStorePortReturn>,
    ) -> Self {
        Self {
            inspect_results: Mutex::new(inspect_results.into()),
            invoke_results: Mutex::new(invoke_results.into()),
            on_invoke_hooks: Mutex::new(VecDeque::new()),
            inspect_calls: Mutex::new(Vec::new()),
            invoke_calls: Mutex::new(Vec::new()),
            private_sentinel: "PRIVATE_KEYSTORE_ADAPTER_SENTINEL_9C4B",
        }
    }

    pub(super) fn push_invoke_hook(&self, hook: Option<InvokeHook>) {
        if let Ok(mut hooks) = self.on_invoke_hooks.lock() {
            hooks.push_back(hook);
        }
    }
}

impl ICredentialStorePort for ScriptedCredentialStorePort {
    fn invoke<'a>(
        &'a self,
        params: CredentialStorePortParams,
        payload: CredentialStorePortPayload,
    ) -> CredentialStoreCallFuture<'a> {
        let _ = self.private_sentinel;
        let has_single_use = payload
            .envelope
            .fresh_input()
            .and_then(|input| input.single_use_wrapping_key())
            .is_some();
        if let Ok(mut calls) = self.invoke_calls.lock() {
            calls.push(RecordedInvokeCall {
                lease_authority: payload.lease_authority,
                operation_kind: params.stage_plan_params.operation_kind(),
                has_single_use_wrapping_key: has_single_use,
            });
        }
        let hook = self
            .on_invoke_hooks
            .lock()
            .ok()
            .and_then(|mut queue| queue.pop_front())
            .flatten();
        if let Some(run_hook) = hook {
            run_hook();
        }
        let next = self
            .invoke_results
            .lock()
            .ok()
            .and_then(|mut queue| queue.pop_front());
        let outcome = match next {
            Some(result) => result,
            None => Err(CredentialStoreError::new_pre_effect_refusal(
                PreEffectRefusalErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind: params.stage_plan_params.operation_kind(),
                    detail: PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                },
            )),
        };
        Box::pin(std::future::ready(outcome))
    }

    fn inspect_slot<'a>(
        &'a self,
        params: CredentialStoreSlotInspectParams,
        payload: CredentialStoreSlotInspectPayload,
    ) -> CredentialStoreSlotInspectFuture<'a> {
        let _ = self.private_sentinel;
        if let Ok(mut calls) = self.inspect_calls.lock() {
            calls.push(RecordedInspectCall { params, payload });
        }
        let next = self
            .inspect_results
            .lock()
            .ok()
            .and_then(|mut queue| queue.pop_front());
        let outcome = match next {
            Some(result) => result,
            None => Err(CredentialStoreError::new_pre_effect_refusal(
                PreEffectRefusalErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                    operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                    detail: PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                },
            )),
        };
        Box::pin(std::future::ready(outcome))
    }
}

pub(super) struct CorruptedIdempotencyStoreFaultProbe {
    delegate: Option<Arc<IdempotencyStorePortSubstitute>>,
    fault_operation: IdempotencyStoreOperationKind,
    corrupted_outputs: Mutex<VecDeque<IdempotencyStoreOutput>>,
}

impl CorruptedIdempotencyStoreFaultProbe {
    pub(super) fn new_fault_only(
        fault_operation: IdempotencyStoreOperationKind,
        corrupted_outputs: Vec<IdempotencyStoreOutput>,
    ) -> Self {
        Self {
            delegate: None,
            fault_operation,
            corrupted_outputs: Mutex::new(corrupted_outputs.into()),
        }
    }

    pub(super) fn new_with_delegate(
        delegate: Arc<IdempotencyStorePortSubstitute>,
        fault_operation: IdempotencyStoreOperationKind,
        corrupted_outputs: Vec<IdempotencyStoreOutput>,
    ) -> Self {
        Self {
            delegate: Some(delegate),
            fault_operation,
            corrupted_outputs: Mutex::new(corrupted_outputs.into()),
        }
    }
}

impl IIdempotencyStorePort for CorruptedIdempotencyStoreFaultProbe {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        if payload.input_form.operation_kind() == self.fault_operation
            && let Some(corrupted) = self
                .corrupted_outputs
                .lock()
                .ok()
                .and_then(|mut queue| queue.pop_front())
        {
            return Box::pin(std::future::ready(Ok(corrupted)));
        }
        if let Some(delegate) = &self.delegate {
            return delegate.invoke(params, payload);
        }
        Box::pin(std::future::ready(Err(
            idempotency_store_port::error::build_idempotency_store_error(Default::default()),
        )))
    }
}

pub(super) fn make_substitute(initial_unix_millis: u64) -> Arc<IdempotencyStorePortSubstitute> {
    Arc::new(build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(initial_unix_millis),
            ..Default::default()
        },
    ))
}

pub(super) fn make_offline_substitute(
    initial_unix_millis: u64,
) -> Arc<IdempotencyStorePortSubstitute> {
    let store = make_substitute(initial_unix_millis);
    transition_substitute_state(
        &store,
        IdempotencyStoreSubstituteState::PreCustodyUnavailable,
    );
    store
}

pub(super) fn advance_substitute_clock(
    store: &IdempotencyStorePortSubstitute,
    delta_millis: u64,
) -> ClockAdvanceSetupReturn {
    let advanced = store.advance_virtual_clock(
        AdvanceSubstituteClockParams { delta_millis },
        AdvanceSubstituteClockPayload,
    )?;
    Ok(advanced.current_unix_millis)
}

pub(super) fn transition_substitute_state(
    store: &IdempotencyStorePortSubstitute,
    target_state: IdempotencyStoreSubstituteState,
) {
    let _ = store.transition_service_state(
        TransitionSubstituteStateParams { target_state },
        TransitionSubstituteStatePayload,
    );
}

pub(super) fn inspect_substitute_snapshot(
    store: &IdempotencyStorePortSubstitute,
) -> IdempotencyStoreSubstituteSnapshot {
    store.inspect_snapshot(
        InspectSubstituteSnapshotParams {
            namespace_filter: None,
        },
        InspectSubstituteSnapshotPayload,
    )
}

fn seed_plan_params(params: &CredentialStoreReconcileParams) -> IdempotencyStorePlanParams {
    IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: params
            .idempotency_store_params
            .plan_params
            .namespace()
            .clone(),
        timing_policy: params.idempotency_store_params.plan_params.timing_policy(),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        additional_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::ResumeStageByKey,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ]),
    })
}

pub(super) fn seed_in_flight_stage(
    store: &IdempotencyStorePortSubstitute,
    params: &CredentialStoreReconcileParams,
    stage_key: StageIdempotencyKey,
    custody_fill_byte: Option<u8>,
) -> SeededFencingTokenSetupReturn {
    let custodied_input_slots = custodied_input_slots_for(params);
    let single_use_custody_inputs = match custody_fill_byte {
        Some(fill) => vec![make_raw_custody_slot(
            0,
            params.stage_plan_params.expected_width(),
            fill,
        )?],
        None => Vec::new(),
    };
    let expected_outcome_form = expected_public_outcome_form();
    let input_form = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots: vec![InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 64,
        }],
        custody_slots: custodied_input_slots,
        deduplication_form: None,
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    }
    .to_input_form();
    let output = poll_ready(store.invoke(
        IdempotencyStorePortParams {
            plan_params: seed_plan_params(params),
        },
        IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key,
                input_fingerprint: make_fingerprint_record()?,
                single_use_custody_inputs,
                deduplication_identity: None,
                expected_outcome_form,
            })),
        },
    ))??;
    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => Ok(grant.active_fencing_token),
            StageLeaseAcquisitionDecision::SettledReplay(_) => {
                Err("expected LeaseGranted while seeding in-flight stage".into())
            }
        },
        IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            Err("expected StageLeaseOrReplay while seeding in-flight stage".into())
        }
    }
}

pub(super) fn seed_lapsed_stage(
    store: &IdempotencyStorePortSubstitute,
    params: &CredentialStoreReconcileParams,
    stage_key: StageIdempotencyKey,
    custody_fill_byte: Option<u8>,
    extra_millis_past_expiry: u64,
) -> SeededLapsedStageSetupReturn {
    let lapsed_token = seed_in_flight_stage(store, params, stage_key, custody_fill_byte)?;
    let lease_millis = params
        .idempotency_store_params
        .plan_params
        .timing_policy()
        .lease_duration_millis();
    let granted_at_unix_millis =
        advance_substitute_clock(store, lease_millis.saturating_add(extra_millis_past_expiry))?;
    Ok(SeededLapsedStage {
        lapsed_token,
        active_fencing_token: lapsed_token.advance()?,
        granted_at_unix_millis,
    })
}

pub(super) fn seed_settled_output_products_stage(
    store: &IdempotencyStorePortSubstitute,
    params: &CredentialStoreReconcileParams,
    stage_key: StageIdempotencyKey,
    custody_fill_byte: Option<u8>,
    encoded_bytes: Vec<u8>,
) -> SeededSettledStageSetupReturn {
    let fencing_token = seed_in_flight_stage(store, params, stage_key, custody_fill_byte)?;
    let settled_at_unix_millis = inspect_substitute_snapshot(store).current_unix_millis;
    let output_slot = public_multi_use_slot_decl();
    let envelope =
        SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token,
            settled_at_unix_millis,
            payload: SettlementOutcomePayload::OutputProducts {
                slots: vec![SettledOutputSlot::try_new(
                    SettledOutputSlotConstructorParams {
                        slot_index: output_slot.slot_index(),
                        custody_mode: output_slot.custody_mode(),
                        encoded_bytes,
                    },
                )?],
            },
        })?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: params
                .idempotency_store_params
                .plan_params
                .namespace()
                .clone(),
            stage_key,
            input_fingerprint: build_input_fingerprint(Default::default()),
            deduplication_identity: None,
            envelope,
            output_slot_declarations: vec![output_slot],
        })?;
    let input_form = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: expected_public_outcome_form(),
        observed_fact_kind: None,
    }
    .to_input_form();
    let output = poll_ready(store.invoke(
        IdempotencyStorePortParams {
            plan_params: seed_plan_params(params),
        },
        IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token,
                outcome_record,
                single_use_output_custody: Vec::new(),
            })),
        },
    ))??;
    match output {
        IdempotencyStoreOutput::StageOutcomeSettled(settled) => Ok(SeededSettledStage {
            settled_fencing_token: settled.settled_fencing_token,
            retention_expires_at_unix_millis: settled.retention_expires_at_unix_millis,
        }),
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            Err("expected StageOutcomeSettled while seeding settled stage".into())
        }
    }
}

pub(super) fn invoke_resume_on_substitute(
    store: &IdempotencyStorePortSubstitute,
    params: &CredentialStoreReconcileParams,
    stage_key: StageIdempotencyKey,
) -> PolledStorePortReturn {
    let expected_outcome_form = expected_public_outcome_form();
    let input_form = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: stage_key.scope_kind(),
        custodied_input_slots: custodied_input_slots_for(params),
        expected_outcome_form: expected_outcome_form.clone(),
    }
    .to_input_form();
    poll_ready(store.invoke(
        IdempotencyStorePortParams {
            plan_params: seed_plan_params(params),
        },
        IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                stage_key,
                expected_fingerprint: None,
                expected_outcome_form: Some(expected_outcome_form),
            })),
        },
    ))
}
