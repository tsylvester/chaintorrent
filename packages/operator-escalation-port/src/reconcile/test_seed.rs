//! Substitute seeding and canonical `V1` receipt-slot encoding helpers for [`super`] unit tests.

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind, OutputSlotCustodyMode,
    SettledOutputSlot, SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides,
    IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    IdempotencyStoreRegisteredMemberOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    ClassifiedOutcomeRecord, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyStoreIdentifier, IdempotencyStorePlanParams,
    InputFingerprintRecord, InputFingerprintRecordOverrides, MultiUseOutputCustodyMode,
    ObservedSettlementOutcomeFormParams, ObservedSettlementOutcomeRecord,
    OutcomeOutputSlotDeclaration, ServiceDeduplicationIdentity, SingleOutputOutcomeFormParams,
    SingleUseCustodySlot, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
    build_idempotency_store_declaration, build_input_fingerprint_record,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IIdempotencyStorePort, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, SettleStageOutcomeRequest,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};

use crate::declaration::{
    OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES, OperatorEscalationEncodingVersion,
    OperatorEscalationIdentifier, OperatorEscalationMemberDeclaration,
    OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptView,
};

use super::interface::{
    OperatorEscalationReconcileDeps, OperatorEscalationReconcileMemberMap,
    SharedOperatorEscalationPort,
};
use super::interface_outcomes::SubstituteStoreAndDeps;
use super::mock::{
    OperatorEscalationReconcileDepsOverrides, OperatorEscalationReconcileMemberOverrides,
    build_operator_escalation_reconcile_deps, build_operator_escalation_reconcile_member,
};
use super::test_harness::poll_ready_future;

pub(super) fn make_store_call_deps_for_port(
    port: Arc<dyn IIdempotencyStorePort>,
) -> IdempotencyStoreCallDeps {
    let store_declaration = build_idempotency_store_declaration(Default::default());
    let registered = build_idempotency_store_registered_member(
        port,
        IdempotencyStoreRegisteredMemberOverrides {
            declaration: Some(store_declaration),
        },
    );
    build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            registered,
        )])),
    })
}

pub(super) fn make_deps(
    store_deps: IdempotencyStoreCallDeps,
    port: SharedOperatorEscalationPort,
    declaration: Option<OperatorEscalationMemberDeclaration>,
) -> OperatorEscalationReconcileDeps {
    let member = build_operator_escalation_reconcile_member(
        port,
        OperatorEscalationReconcileMemberOverrides { declaration },
    );
    let mut escalation_members = OperatorEscalationReconcileMemberMap::new();
    let _ = escalation_members.insert(OperatorEscalationIdentifier::Ipc, member);
    build_operator_escalation_reconcile_deps(OperatorEscalationReconcileDepsOverrides {
        idempotency_store: Some(store_deps),
        escalation_members: Some(escalation_members),
    })
}

pub(super) fn new_substitute_and_deps(initial_unix_millis: u64) -> SubstituteStoreAndDeps {
    let store_declaration = build_idempotency_store_declaration(Default::default());
    let substitute = Arc::new(build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(store_declaration),
            initial_unix_millis: Some(initial_unix_millis),
            ..Default::default()
        },
    ));
    let cloned: Arc<IdempotencyStorePortSubstitute> = Arc::clone(&substitute);
    let port: Arc<dyn IIdempotencyStorePort> = cloned;
    let store_deps = make_store_call_deps_for_port(port);
    SubstituteStoreAndDeps {
        substitute,
        store_deps,
    }
}

pub(super) fn encode_v1_receipt_slot_bytes(
    form: OperatorEscalationReceiptFormDescriptor,
    view: &OperatorEscalationReceiptView,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES);
    bytes.push(OperatorEscalationEncodingVersion::V1.wire_code());
    bytes.push(form.wire_code());
    bytes.push(view.idempotency_key.scope_kind().tag());
    bytes.extend_from_slice(view.idempotency_key.correlation_id());
    bytes.extend_from_slice(view.idempotency_key.stage_identity_digest());
    bytes.extend_from_slice(&view.idempotency_key.issued_at_unix_millis().to_le_bytes());
    bytes.extend_from_slice(&view.fencing_token.sequence().to_le_bytes());
    bytes.extend_from_slice(view.alert_fingerprint.as_bytes());
    bytes.push(view.failed_capability.wire_code());
    bytes.push(view.degraded_dependency.wire_code());
    bytes.push(view.compatibility_status.wire_code());
    bytes.push(view.durable_job_state.wire_code());
    bytes.push(view.recovery_action.wire_code());
    bytes.push(view.record_disposition.wire_code());
    bytes.extend_from_slice(&view.recorded_at_unix_millis.to_le_bytes());
    assert_eq!(bytes.len(), OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES);
    bytes
}

pub(super) fn output_products_slot0_form() -> IdempotencyOutcomeRecordForm {
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0_u16,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version: SettlementOutcomeRecordVersion::V1,
        output_slot: slot_decl,
    })
}

pub(super) fn no_effect_observed_outcome_form() -> IdempotencyOutcomeRecordForm {
    IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        },
    )
}

pub(super) struct SeedStageLeaseParams<'a> {
    pub(super) store_deps: &'a IdempotencyStoreCallDeps,
    pub(super) store_plan_params: &'a IdempotencyStorePlanParams,
    pub(super) run_key: StageIdempotencyKey,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) fingerprint: InputFingerprint,
    pub(super) expected_outcome_form: IdempotencyOutcomeRecordForm,
    pub(super) deduplication_identity: Option<ServiceDeduplicationIdentity>,
    pub(super) single_use_custody_inputs: Vec<SingleUseCustodySlot>,
}

pub(super) fn seed_stage_lease(params: SeedStageLeaseParams<'_>) -> FencingToken {
    let SeedStageLeaseParams {
        store_deps,
        store_plan_params,
        run_key,
        stage_key,
        fingerprint,
        expected_outcome_form,
        deduplication_identity,
        single_use_custody_inputs,
    } = params;
    let fingerprint_record: InputFingerprintRecord =
        build_input_fingerprint_record(InputFingerprintRecordOverrides {
            composite_fingerprint: Some(fingerprint),
            ..Default::default()
        });
    let fingerprint_slots = fingerprint_record
        .slots()
        .iter()
        .map(|slot| slot.slot_form())
        .collect();
    let custody_slots = single_use_custody_inputs
        .iter()
        .map(SingleUseCustodySlot::slot_form)
        .collect();
    let deduplication_form = deduplication_identity
        .as_ref()
        .map(ServiceDeduplicationIdentity::form_descriptor);
    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots,
        custody_slots,
        deduplication_form,
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = operation_slots.to_input_form();
    let res = poll_ready_future(call_idempotency_store(
        store_deps,
        IdempotencyStoreCallParams {
            identifier: IdempotencyStoreIdentifier::Redb,
            plan_params: store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis: stage_key.issued_at_unix_millis(),
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key,
                        input_fingerprint: fingerprint_record,
                        single_use_custody_inputs,
                        deduplication_identity,
                        expected_outcome_form,
                    },
                )),
            },
        },
    ))
    .expect("seed AcquireStageLease succeeds");
    match res {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
            idempotency_store_port::port::StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
                grant.active_fencing_token
            }
            idempotency_store_port::port::StageLeaseAcquisitionDecision::SettledReplay(_) => {
                panic!("seed expected LeaseGranted")
            }
        },
        other @ (IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            panic!("unexpected seed output: {other:?}")
        }
    }
}

pub(super) fn advance_substitute_past_lease(
    substitute: &IdempotencyStorePortSubstitute,
    store_plan_params: &IdempotencyStorePlanParams,
) {
    let delta_millis = store_plan_params
        .timing_policy()
        .lease_duration_millis()
        .saturating_add(1_000_u64);
    let _ = substitute
        .advance_virtual_clock(
            AdvanceSubstituteClockParams { delta_millis },
            AdvanceSubstituteClockPayload,
        )
        .expect("virtual clock advance succeeds");
}

pub(super) struct SeedSettledOutputParams<'a> {
    pub(super) store_deps: &'a IdempotencyStoreCallDeps,
    pub(super) store_plan_params: &'a IdempotencyStorePlanParams,
    pub(super) run_key: StageIdempotencyKey,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) fencing_token: FencingToken,
    pub(super) fingerprint: InputFingerprint,
    pub(super) settled_at_unix_millis: u64,
    pub(super) encoded_bytes: Vec<u8>,
}

pub(super) fn seed_settled_output_slot(params: SeedSettledOutputParams<'_>) {
    let SeedSettledOutputParams {
        store_deps,
        store_plan_params,
        run_key,
        stage_key,
        fencing_token,
        fingerprint,
        settled_at_unix_millis,
        encoded_bytes,
    } = params;
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0_u16,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
        slot_index: 0_u16,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        encoded_bytes,
    })
    .expect("valid settled slot");
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::OutputProducts { slots: vec![slot] },
    })
    .expect("valid settlement envelope");
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: store_plan_params.namespace().clone(),
            stage_key,
            input_fingerprint: fingerprint,
            deduplication_identity: None,
            envelope,
            output_slot_declarations: vec![slot_decl],
        })
        .expect("valid outcome record");
    let outcome_form = output_products_slot0_form();
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form,
        observed_fact_kind: None,
    };
    let input_form = operation_slots.to_input_form();
    let _ = poll_ready_future(call_idempotency_store(
        store_deps,
        IdempotencyStoreCallParams {
            identifier: IdempotencyStoreIdentifier::Redb,
            plan_params: store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis: settled_at_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    ))
    .expect("seed SettleStageOutcome succeeds");
}

pub(super) struct SeedSettledObservedParams<'a> {
    pub(super) store_deps: &'a IdempotencyStoreCallDeps,
    pub(super) store_plan_params: &'a IdempotencyStorePlanParams,
    pub(super) run_key: StageIdempotencyKey,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) fencing_token: FencingToken,
    pub(super) fingerprint: InputFingerprint,
    pub(super) settled_at_unix_millis: u64,
    pub(super) fact_kind: ObservedSettlementFactKind,
}

pub(super) fn seed_settled_observed_failure(
    params: SeedSettledObservedParams<'_>,
) -> ObservedSettlementOutcomeRecord {
    let SeedSettledObservedParams {
        store_deps,
        store_plan_params,
        run_key,
        stage_key,
        fencing_token,
        fingerprint,
        settled_at_unix_millis,
        fact_kind,
    } = params;
    let observed = ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
        fact_kind,
        observed_at_unix_millis: settled_at_unix_millis,
        observed_fact_bytes: vec![0xAB_u8],
    })
    .expect("valid observed settlement");
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::ObservedSettlement(observed),
    })
    .expect("valid observed envelope");
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: store_plan_params.namespace().clone(),
            stage_key,
            input_fingerprint: fingerprint,
            deduplication_identity: None,
            envelope,
            output_slot_declarations: Vec::new(),
        })
        .expect("valid observed outcome record");
    let observed_outcome = match ObservedSettlementOutcomeRecord::classify(outcome_record.clone()) {
        ClassifiedOutcomeRecord::ObservedSettlement(observed_record) => *observed_record,
        ClassifiedOutcomeRecord::OutputProducts(_) => {
            panic!("seeded observed failure must classify as ObservedSettlement")
        }
    };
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
    let _ = poll_ready_future(call_idempotency_store(
        store_deps,
        IdempotencyStoreCallParams {
            identifier: IdempotencyStoreIdentifier::Redb,
            plan_params: store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis: settled_at_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    ))
    .expect("seed observed SettleStageOutcome succeeds");
    observed_outcome
}
