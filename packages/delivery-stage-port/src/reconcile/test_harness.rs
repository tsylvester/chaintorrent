//! Test-only [`IdempotencyStorePortSubstitute`] lease fixture harness for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind, OutputSlotCustodyMode,
    SettledOutputSlot, SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallParamsOverrides, IdempotencyStoreCallPayload,
    IdempotencyStoreRegisteredMember, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyOutcomeArmForm, IdempotencyOutcomeRecord,
    IdempotencyOutcomeRecordConstructorParams, IdempotencyOutcomeRecordForm,
    IdempotencyRecordTableKind, IdempotencyStoreDeclaration, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, InputFingerprintRecord,
    ObservedSettlementOutcomeFormParams, ServiceDeduplicationIdentity, SingleUseCustodySlot,
    SingleUseCustodySlotForm, build_idempotency_namespace, build_idempotency_store_declaration,
    build_input_fingerprint_record, build_retention_and_lease_policy,
    build_service_deduplication_identity,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, SettleStageOutcomeRequest, StageLeaseAcquisitionDecision,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParamsOverrides, IdempotencyStoreSubstituteState,
    TransitionSubstituteStateParams, TransitionSubstituteStatePayload,
    build_idempotency_store_port_substitute,
};

pub(super) use super::test_ports_and_telemetry::{
    DummyDeliveryMemberError, DummyStoreMemberError, ScriptedDeliveryPort, nonzero_ts, poll_ready,
    with_captured_telemetry,
};

pub(super) const INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;
pub(super) const LEASE_DURATION_MILLIS: u64 = 5_000_u64;
pub(super) const LAPSE_ADVANCE_MILLIS: u64 = 6_000_u64;

pub(super) struct StoreFixture {
    pub(super) substitute: IdempotencyStorePortSubstitute,
    pub(super) declaration: IdempotencyStoreDeclaration,
    pub(super) all_ops_call_params: IdempotencyStoreCallParams,
    pub(super) reconcile_call_params: IdempotencyStoreCallParams,
    pub(super) store_deps: IdempotencyStoreCallDeps,
}

impl StoreFixture {
    pub(super) fn new() -> Self {
        let declaration = build_idempotency_store_declaration(Default::default());
        let substitute = build_idempotency_store_port_substitute(
            IdempotencyStorePortSubstituteConstructorParamsOverrides {
                declaration: Some(declaration.clone()),
                initial_state: Some(IdempotencyStoreSubstituteState::Healthy),
                initial_unix_millis: Some(INITIAL_UNIX_MILLIS),
                ..Default::default()
            },
        );
        let namespace = build_idempotency_namespace(Default::default());
        let timing_policy = build_retention_and_lease_policy(Default::default());
        let all_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
            namespace: namespace.clone(),
            timing_policy,
            primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            additional_tables: BTreeSet::new(),
            primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
            additional_operations: BTreeSet::from([
                IdempotencyStoreOperationKind::ResumeStageByKey,
                IdempotencyStoreOperationKind::RenewStageLease,
                IdempotencyStoreOperationKind::SettleStageOutcome,
                IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
            ]),
        });
        let reconcile_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
            namespace,
            timing_policy,
            primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            additional_tables: BTreeSet::new(),
            primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
            additional_operations: BTreeSet::from([
                IdempotencyStoreOperationKind::RenewStageLease,
                IdempotencyStoreOperationKind::SettleStageOutcome,
            ]),
        });
        let mut members = BTreeMap::new();
        members.insert(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember {
                declaration: declaration.clone(),
                port: Arc::new(substitute.clone()),
            },
        );
        let store_deps = IdempotencyStoreCallDeps { members };
        let all_ops_call_params = idempotency_store_port::call::build_idempotency_store_call_params(
            IdempotencyStoreCallParamsOverrides {
                identifier: Some(IdempotencyStoreIdentifier::Redb),
                plan_params: Some(all_plan),
            },
        );
        let reconcile_call_params =
            idempotency_store_port::call::build_idempotency_store_call_params(
                IdempotencyStoreCallParamsOverrides {
                    identifier: Some(IdempotencyStoreIdentifier::Redb),
                    plan_params: Some(reconcile_plan),
                },
            );
        Self {
            substitute,
            declaration,
            all_ops_call_params,
            reconcile_call_params,
            store_deps,
        }
    }

    pub(super) fn advance_clock(&self, delta_millis: u64) -> u64 {
        self.substitute
            .advance_virtual_clock(
                AdvanceSubstituteClockParams { delta_millis },
                AdvanceSubstituteClockPayload,
            )
            .expect("advance virtual clock")
            .current_unix_millis
    }

    pub(super) fn set_state(&self, target_state: IdempotencyStoreSubstituteState) {
        let _ = self.substitute.transition_service_state(
            TransitionSubstituteStateParams { target_state },
            TransitionSubstituteStatePayload,
        );
    }

    pub(super) fn acquire_lease(
        &self,
        stage_key: ExecutionStageIdempotencyKey,
        expected_outcome_form: IdempotencyOutcomeRecordForm,
        custody_inputs: Vec<SingleUseCustodySlot>,
        with_deduplication: bool,
    ) -> (
        FencingToken,
        InputFingerprintRecord,
        Option<ServiceDeduplicationIdentity>,
    ) {
        let fingerprint = build_input_fingerprint_record(Default::default());
        let dedup =
            with_deduplication.then(|| build_service_deduplication_identity(Default::default()));
        let custody_forms: Vec<SingleUseCustodySlotForm> = custody_inputs
            .iter()
            .map(SingleUseCustodySlot::slot_form)
            .collect();
        let fp_forms = fingerprint
            .slots()
            .iter()
            .map(|slot| slot.slot_form())
            .collect();
        let slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: stage_key.scope_kind(),
            fingerprint_slots: fp_forms,
            custody_slots: custody_forms,
            deduplication_form: dedup
                .as_ref()
                .map(ServiceDeduplicationIdentity::form_descriptor),
            expected_outcome_form: expected_outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: None,
        };
        let input_form = slots.to_input_form();
        let exec_ctx = idempotency_store_port::call::build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(INITIAL_UNIX_MILLIS),
                ..Default::default()
            },
        );
        let out = poll_ready(call_idempotency_store(
            &self.store_deps,
            self.all_ops_call_params.clone(),
            IdempotencyStoreCallPayload {
                execution_context: exec_ctx,
                operation_slots: slots,
                store_payload: IdempotencyStorePayload {
                    input_form,
                    input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                        AcquireStageLeaseRequest {
                            stage_key: stage_key.into_stage_idempotency_key(),
                            input_fingerprint: fingerprint.clone(),
                            single_use_custody_inputs: custody_inputs,
                            deduplication_identity: dedup.clone(),
                            expected_outcome_form,
                        },
                    )),
                },
            },
        ))
        .expect("acquire initial lease");
        match out {
            IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
                StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
                    (grant.active_fencing_token, fingerprint, dedup)
                }
                StageLeaseAcquisitionDecision::SettledReplay(_) => {
                    panic!("expected fresh lease grant")
                }
            },
            other @ (IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::StageOutcomeSettled(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
                panic!("unexpected acquire output: {other:?}")
            }
        }
    }

    pub(super) fn settle_output_products(
        &self,
        stage_key: ExecutionStageIdempotencyKey,
        fencing_token: FencingToken,
        fingerprint: InputFingerprint,
        dedup: Option<ServiceDeduplicationIdentity>,
        expected_outcome_form: IdempotencyOutcomeRecordForm,
        settled_at: u64,
    ) {
        let slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
            slot_index: 0,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            encoded_bytes: b"pre-settled-output".to_vec(),
        })
        .expect("output slot");
        let envelope =
            SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
                record_version: SettlementOutcomeRecordVersion::V1,
                fencing_token,
                settled_at_unix_millis: settled_at,
                payload: SettlementOutcomePayload::OutputProducts { slots: vec![slot] },
            })
            .expect("envelope");
        let output_slots = match expected_outcome_form.arm_form() {
            IdempotencyOutcomeArmForm::OutputProducts { output_slots } => output_slots.clone(),
            IdempotencyOutcomeArmForm::ObservedSettlement { .. } => Vec::new(),
        };
        let record = IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: self.all_ops_call_params.plan_params.namespace().clone(),
            stage_key: stage_key.into_stage_idempotency_key(),
            input_fingerprint: fingerprint,
            deduplication_identity: dedup,
            envelope,
            output_slot_declarations: output_slots,
        })
        .expect("outcome record");
        let slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
            scope_kind: stage_key.scope_kind(),
            record_version: SettlementOutcomeRecordVersion::V1,
            outcome_form: expected_outcome_form,
            observed_fact_kind: None,
        };
        let input_form = slots.to_input_form();
        let exec_ctx = idempotency_store_port::call::build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(settled_at),
                ..Default::default()
            },
        );
        let _ = poll_ready(call_idempotency_store(
            &self.store_deps,
            self.all_ops_call_params.clone(),
            IdempotencyStoreCallPayload {
                execution_context: exec_ctx,
                operation_slots: slots,
                store_payload: IdempotencyStorePayload {
                    input_form,
                    input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                        SettleStageOutcomeRequest {
                            fencing_token,
                            outcome_record: record,
                            single_use_output_custody: Vec::new(),
                        },
                    )),
                },
            },
        ))
        .expect("settle output products");
    }

    pub(super) fn settle_observed_refusal(
        &self,
        stage_key: ExecutionStageIdempotencyKey,
        fencing_token: FencingToken,
        fingerprint: InputFingerprint,
        dedup: Option<ServiceDeduplicationIdentity>,
        fact_kind: ObservedSettlementFactKind,
        observed_at: u64,
    ) {
        let observation =
            ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
                fact_kind,
                observed_at_unix_millis: observed_at,
                observed_fact_bytes: b"pre-settled-refusal".to_vec(),
            })
            .expect("observation");
        let envelope =
            SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
                record_version: SettlementOutcomeRecordVersion::V1,
                fencing_token,
                settled_at_unix_millis: observed_at,
                payload: SettlementOutcomePayload::ObservedSettlement(observation),
            })
            .expect("envelope");
        let record = IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: self.all_ops_call_params.plan_params.namespace().clone(),
            stage_key: stage_key.into_stage_idempotency_key(),
            input_fingerprint: fingerprint,
            deduplication_identity: dedup,
            envelope,
            output_slot_declarations: Vec::new(),
        })
        .expect("outcome record");
        let obs_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
            ObservedSettlementOutcomeFormParams {
                minimum_record_version: SettlementOutcomeRecordVersion::V1,
                allowed_fact_kind: Some(fact_kind),
            },
        );
        let slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
            scope_kind: stage_key.scope_kind(),
            record_version: SettlementOutcomeRecordVersion::V1,
            outcome_form: obs_form,
            observed_fact_kind: Some(fact_kind),
        };
        let input_form = slots.to_input_form();
        let exec_ctx = idempotency_store_port::call::build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(observed_at),
                ..Default::default()
            },
        );
        let _ = poll_ready(call_idempotency_store(
            &self.store_deps,
            self.all_ops_call_params.clone(),
            IdempotencyStoreCallPayload {
                execution_context: exec_ctx,
                operation_slots: slots,
                store_payload: IdempotencyStorePayload {
                    input_form,
                    input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                        SettleStageOutcomeRequest {
                            fencing_token,
                            outcome_record: record,
                            single_use_output_custody: Vec::new(),
                        },
                    )),
                },
            },
        ))
        .expect("settle observed refusal");
    }
}
