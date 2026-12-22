//! Local test-only `ISubmissionPort` / `IIdempotencyStorePort` stubs, `IdempotencyStorePortSubstitute` lapsed-lease fixture builders, and single-poll future executor for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, InputFingerprint, ObservedServiceSettlement,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, IdempotencyStoreCallDeps,
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    build_idempotency_call_execution_context, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    CustodyEligibleProtocolProduct, IdempotencyOutcomeRecord,
    IdempotencyOutcomeRecordConstructorParams, IdempotencyOutcomeRecordForm,
    IdempotencyStoreDeclarationOverrides, IdempotencyStoreIdentifier, InputFingerprintRecord,
    MultiUseOutputCustodyMode, ObservedSettlementOutcomeFormParams, OutcomeOutputSlotDeclaration,
    ProtocolProductCustodySlotParams, ServiceDeduplicationIdentity,
    ServiceDeduplicationIdentityConstructorParams, SingleOutputOutcomeFormParams,
    SingleUseCustodySlot, SingleUseCustodySlotForm, ValidOutcomeOutputSlotKind,
    ValidOutcomeOutputSlotParams, build_idempotency_store_declaration,
    build_input_fingerprint_record,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    IdempotencyStorePortParams, IdempotencyStorePortReturn, SettleStageOutcomeRequest,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParamsOverrides, AdvanceSubstituteClockPayloadOverrides,
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_advance_substitute_clock_params, build_advance_substitute_clock_payload,
    build_idempotency_store_port_substitute_constructor_params,
};
use protocol_products::intent_and_voucher_forms::{
    EvmSignedIntentViewOverrides, SignedIntentConstructorParams, SignedIntentFormDescriptor,
    SignedIntentProduct, SignedIntentView, build_evm_signed_intent_view,
};

use crate::declaration::{
    ReceiptOutputSlotParams, SubmissionDeduplicationKey, SubmissionFinalityMode,
    SubmissionIdentifier, SubmissionMemberDeclaration,
    SubmissionMemberDeclarationConstructorParamsOverrides, SubmissionOperationKind,
    SubmissionPlanParameters, SubmissionReceipt, build_submission_member_declaration,
};
use crate::port::{
    ISubmissionPort, SubmissionPortFuture, SubmissionPortParams, SubmissionPortPayload,
    SubmissionPortReturn,
};

use super::super::{
    SubmissionReconcileDeps, SubmissionReconcileDepsOverrides, SubmissionReconcileParams,
    SubmissionReconcileParamsOverrides, SubmissionReconcilePayload,
    SubmissionReconcilePayloadOverrides, SubmissionReconcileRegisteredMemberOverrides,
    build_submission_reconcile_deps, build_submission_reconcile_params,
    build_submission_reconcile_payload, build_submission_reconcile_registered_member,
};

pub(super) const INITIAL_STORE_TIME_MILLIS: u64 = 1_700_000_000_000;
pub(super) const LEASE_LAPSE_ADVANCE_MILLIS: u64 = 6_000;

pub(super) fn block_on_future<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("in-memory test future unexpectedly returned Poll::Pending"),
    }
}

pub(super) struct RecordedSubmissionCall {
    pub(super) operation_kind: SubmissionOperationKind,
    pub(super) had_fencing_token: bool,
    pub(super) had_input_fingerprint: bool,
    pub(super) is_fresh: bool,
}

pub(super) struct ScriptedSubmissionPort {
    responses: Mutex<VecDeque<SubmissionPortReturn>>,
    calls: Mutex<Vec<RecordedSubmissionCall>>,
}

impl ScriptedSubmissionPort {
    pub(super) fn new(responses: Vec<SubmissionPortReturn>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(VecDeque::from(responses)),
            calls: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn recorded_calls(&self) -> Vec<RecordedSubmissionCall> {
        let guard = self.calls.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .iter()
            .map(|c| RecordedSubmissionCall {
                operation_kind: c.operation_kind,
                had_fencing_token: c.had_fencing_token,
                had_input_fingerprint: c.had_input_fingerprint,
                is_fresh: c.is_fresh,
            })
            .collect()
    }
}

impl ISubmissionPort for ScriptedSubmissionPort {
    fn invoke<'a>(
        &'a self,
        params: SubmissionPortParams,
        payload: SubmissionPortPayload,
    ) -> SubmissionPortFuture<'a> {
        let is_fresh = matches!(
            payload.envelope,
            crate::port::SubmissionInvocationEnvelope::Fresh(_)
        );
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(RecordedSubmissionCall {
                operation_kind: params.plan_params.operation_kind(),
                had_fencing_token: payload.fencing_token.is_some(),
                had_input_fingerprint: payload.input_fingerprint.is_some(),
                is_fresh,
            });
        let next = self
            .responses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
            .expect("scripted submission port had no remaining queued response");
        Box::pin(std::future::ready(next))
    }
}

pub(super) struct ScriptedStorePort {
    responses: Mutex<VecDeque<IdempotencyStorePortReturn>>,
}

impl ScriptedStorePort {
    pub(super) fn new(responses: Vec<IdempotencyStorePortReturn>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(VecDeque::from(responses)),
        })
    }
}

impl IIdempotencyStorePort for ScriptedStorePort {
    fn invoke<'a>(
        &'a self,
        _params: IdempotencyStorePortParams,
        _payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let next = self
            .responses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
            .expect("scripted store port had no remaining queued response");
        Box::pin(std::future::ready(next))
    }
}

pub(super) fn build_aligned_base_signed_intent_and_dedup(
    action_kind: protocol_products::intent_and_voucher_forms::IntentActionKind,
    nonce_counter: u64,
) -> (SignedIntentProduct, SubmissionDeduplicationKey) {
    let nonce = protocol_products::intent_and_voucher_forms::build_intent_nonce(
        protocol_products::intent_and_voucher_forms::IntentNonceConstructorParamsOverrides {
            counter: Some(nonce_counter),
            ..Default::default()
        },
    );
    let view =
        SignedIntentView::EvmEip712(build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
            chain_id: Some(8_453),
            action_kind: Some(action_kind),
            intent_nonce: Some(nonce),
            ..Default::default()
        }));
    let dedup = SubmissionDeduplicationKey::from_signed_intent_view(&view)
        .expect("valid EVM signed intent view derives dedup key");
    let product = SignedIntentProduct::try_new(SignedIntentConstructorParams {
        form_descriptor: SignedIntentFormDescriptor::EvmEip712,
        view,
    })
    .expect("valid EVM signed intent product");
    (product, dedup)
}

pub(super) fn chain_intent_dedup_identity(
    dedup: &SubmissionDeduplicationKey,
) -> ServiceDeduplicationIdentity {
    ServiceDeduplicationIdentity::try_new(
        ServiceDeduplicationIdentityConstructorParams::ChainIntent {
            chain_id: dedup.chain_id().clone(),
            acting_principal: dedup.acting_identity().clone(),
            action_kind: dedup.action_kind(),
            intent_nonce: dedup.intent_nonce(),
        },
    )
    .expect("valid ChainIntent ServiceDeduplicationIdentity")
}

pub(super) fn build_store_substitute_and_deps(
    initial_unix_millis: u64,
) -> (IdempotencyStorePortSubstitute, IdempotencyStoreCallDeps) {
    let store_decl =
        build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides::default());
    let sub = IdempotencyStorePortSubstitute::try_new(
        build_idempotency_store_port_substitute_constructor_params(
            IdempotencyStorePortSubstituteConstructorParamsOverrides {
                declaration: Some(store_decl.clone()),
                initial_unix_millis: Some(initial_unix_millis),
                ..Default::default()
            },
        ),
    )
    .expect("valid IdempotencyStorePortSubstitute");
    let store_deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            build_idempotency_store_registered_member(
                Arc::new(sub.clone()),
                idempotency_store_port::call::IdempotencyStoreRegisteredMemberOverrides {
                    declaration: Some(store_decl),
                },
            ),
        )])),
    });
    (sub, store_deps)
}

pub(super) fn advance_store_clock(sub: &IdempotencyStorePortSubstitute, delta_millis: u64) {
    let _ = sub
        .advance_virtual_clock(
            build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
                delta_millis: Some(delta_millis),
            }),
            build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
        )
        .expect("advance_virtual_clock succeeds");
}

pub(super) fn expected_single_output_outcome_form(
    version: SettlementOutcomeRecordVersion,
) -> IdempotencyOutcomeRecordForm {
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version: version,
        output_slot: OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
            slot_index: 0,
            slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                MultiUseOutputCustodyMode::PublicCanonical,
            ),
        }),
    })
}

pub(super) fn seed_in_flight_stage(
    store_deps: &IdempotencyStoreCallDeps,
    store_call_params: &IdempotencyStoreCallParams,
    stage_key: ExecutionStageIdempotencyKey,
    dedup: Option<ServiceDeduplicationIdentity>,
    signed_intent: Option<SignedIntentProduct>,
    outcome_record_version: SettlementOutcomeRecordVersion,
) -> InputFingerprint {
    let fp_record: InputFingerprintRecord = build_input_fingerprint_record(Default::default());
    let composite = fp_record.composite_fingerprint();
    let expected_outcome_form = expected_single_output_outcome_form(outcome_record_version);
    let mut custody_slots = Vec::new();
    let mut custody_forms = Vec::new();
    if let Some(intent) = signed_intent {
        let form = SingleUseCustodySlotForm::SignedIntent(intent.form_descriptor());
        custody_forms.push(form);
        custody_slots.push(SingleUseCustodySlot::from_protocol_product(
            ProtocolProductCustodySlotParams {
                slot_index: 0,
                product: CustodyEligibleProtocolProduct::SignedIntent(intent),
            },
        ));
    }
    let fp_forms = fp_record.slots().iter().map(|s| s.slot_form()).collect();
    let dedup_form = dedup
        .as_ref()
        .map(ServiceDeduplicationIdentity::form_descriptor);
    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots: fp_forms,
        custody_slots: custody_forms,
        deduplication_form: dedup_form,
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = operation_slots.to_input_form();
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(INITIAL_STORE_TIME_MILLIS),
                ..Default::default()
            },
        ),
        operation_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key: stage_key.into_stage_idempotency_key(),
                input_fingerprint: fp_record,
                single_use_custody_inputs: custody_slots,
                deduplication_identity: dedup,
                expected_outcome_form,
            })),
        },
    };
    let out = block_on_future(call_idempotency_store(
        store_deps,
        store_call_params.clone(),
        call_payload,
    ))
    .expect("seeding AcquireStageLease succeeds");
    assert!(matches!(out, IdempotencyStoreOutput::StageLeaseOrReplay(_)));
    composite
}

pub(super) struct SeedStageSettlementBase {
    pub(super) stage_key: ExecutionStageIdempotencyKey,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) dedup: Option<ServiceDeduplicationIdentity>,
    pub(super) outcome_record_version: SettlementOutcomeRecordVersion,
    pub(super) settled_at_unix_millis: u64,
}

pub(super) fn settle_stage_with_receipt(
    store_deps: &IdempotencyStoreCallDeps,
    store_call_params: &IdempotencyStoreCallParams,
    base: SeedStageSettlementBase,
    receipt: &SubmissionReceipt,
) {
    let slot = receipt
        .to_settled_output_slot(ReceiptOutputSlotParams { slot_index: 0 })
        .expect("receipt converts to settled output slot");
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let envelope = SettlementOutcomeEnvelope::try_new(
        boundary_wrappers::idempotency_primitives::SettlementOutcomeEnvelopeConstructorParams {
            record_version: base.outcome_record_version,
            fencing_token: boundary_wrappers::idempotency_primitives::FencingToken::initial(),
            settled_at_unix_millis: base.settled_at_unix_millis,
            payload: SettlementOutcomePayload::OutputProducts { slots: vec![slot] },
        },
    )
    .expect("valid receipt outcome envelope");
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: store_call_params.plan_params.namespace().clone(),
            stage_key: base.stage_key.into_stage_idempotency_key(),
            input_fingerprint: base.input_fingerprint,
            deduplication_identity: base.dedup,
            envelope,
            output_slot_declarations: vec![slot_decl],
        })
        .expect("valid store outcome record");
    let outcome_form = expected_single_output_outcome_form(base.outcome_record_version);
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: base.stage_key.scope_kind(),
        record_version: base.outcome_record_version,
        outcome_form,
        observed_fact_kind: None,
    };
    let input_form = operation_slots.to_input_form();
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(base.settled_at_unix_millis),
                ..Default::default()
            },
        ),
        operation_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: boundary_wrappers::idempotency_primitives::FencingToken::initial(),
                outcome_record,
                single_use_output_custody: Vec::new(),
            })),
        },
    };
    let _ = block_on_future(call_idempotency_store(
        store_deps,
        store_call_params.clone(),
        call_payload,
    ))
    .expect("seeding SettleStageOutcome receipt succeeds");
}

pub(super) fn settle_stage_with_observation(
    store_deps: &IdempotencyStoreCallDeps,
    store_call_params: &IdempotencyStoreCallParams,
    base: SeedStageSettlementBase,
    observation: ObservedServiceSettlement,
) {
    let fact_kind = observation.fact_kind();
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: base.outcome_record_version,
        fencing_token: boundary_wrappers::idempotency_primitives::FencingToken::initial(),
        settled_at_unix_millis: base.settled_at_unix_millis,
        payload: SettlementOutcomePayload::ObservedSettlement(observation),
    })
    .expect("valid observed outcome envelope");
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: store_call_params.plan_params.namespace().clone(),
            stage_key: base.stage_key.into_stage_idempotency_key(),
            input_fingerprint: base.input_fingerprint,
            deduplication_identity: base.dedup,
            envelope,
            output_slot_declarations: Vec::new(),
        })
        .expect("valid observed store outcome record");
    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: base.outcome_record_version,
            allowed_fact_kind: Some(fact_kind),
        },
    );
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: base.stage_key.scope_kind(),
        record_version: base.outcome_record_version,
        outcome_form,
        observed_fact_kind: Some(fact_kind),
    };
    let input_form = operation_slots.to_input_form();
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(base.settled_at_unix_millis),
                ..Default::default()
            },
        ),
        operation_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: boundary_wrappers::idempotency_primitives::FencingToken::initial(),
                outcome_record,
                single_use_output_custody: Vec::new(),
            })),
        },
    };
    let _ = block_on_future(call_idempotency_store(
        store_deps,
        store_call_params.clone(),
        call_payload,
    ))
    .expect("seeding SettleStageOutcome observation succeeds");
}

pub(super) fn build_default_reconcile_deps(
    port: Arc<dyn ISubmissionPort>,
    declaration: SubmissionMemberDeclaration,
    store_deps: IdempotencyStoreCallDeps,
) -> SubmissionReconcileDeps {
    let identifier = declaration.identifier();
    build_submission_reconcile_deps(SubmissionReconcileDepsOverrides {
        submission_members: Some(BTreeMap::from([(
            identifier,
            build_submission_reconcile_registered_member(
                port,
                SubmissionReconcileRegisteredMemberOverrides {
                    declaration: Some(declaration),
                },
            ),
        )])),
        idempotency_store_deps: Some(store_deps),
    })
}

pub(super) fn build_compensable_member_declaration(
    identifier: SubmissionIdentifier,
) -> SubmissionMemberDeclaration {
    build_submission_member_declaration(SubmissionMemberDeclarationConstructorParamsOverrides {
        identifier: Some(identifier),
        supported_operations: Some(BTreeSet::from(SubmissionOperationKind::ALL)),
        finality_mode: Some(SubmissionFinalityMode::Compensable),
        supports_idempotent_finalizer: Some(true),
        supports_idempotent_compensation: Some(true),
        ..Default::default()
    })
}

pub(super) fn build_reconcile_fixture_params_and_payload(
    plan: SubmissionPlanParameters,
    dedup: SubmissionDeduplicationKey,
    call_started_at_unix_millis: u64,
) -> (SubmissionReconcileParams, SubmissionReconcilePayload) {
    let params = build_submission_reconcile_params(SubmissionReconcileParamsOverrides {
        submission_plan_params: Some(plan),
        ..Default::default()
    });
    let payload = build_submission_reconcile_payload(SubmissionReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(call_started_at_unix_millis),
                ..Default::default()
            },
        )),
        deduplication_key: Some(dedup),
        ..Default::default()
    });
    (params, payload)
}
