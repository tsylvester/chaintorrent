//! Test-only future poller, opaque member error, scripted [`IPaymentPort`] and [`IIdempotencyStorePort`] harnesses, and real [`IdempotencyStorePortSubstitute`] lapsed-lease setup helpers for [`super`].

use std::collections::{BTreeMap, VecDeque};
use std::fmt::{Display, Formatter};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, OutputSlotCustodyMode, SettledOutputSlot,
    SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallPayload,
    IdempotencyStoreRegisteredMemberOverrides, build_idempotency_store_registered_member,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, InputFingerprintRecordOverrides,
    MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration, SingleUseCustodySlot,
    SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm, SingleUseCustodyValue,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams, build_idempotency_store_declaration,
    build_input_fingerprint_record,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStorePayload, IdempotencyStorePortParams,
    IdempotencyStorePortReturn, SettleStageOutcomeRequest, StageLeaseAcquisitionDecision,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use protocol_products::intent_and_voucher_forms::{
    EvmSignedIntentViewOverrides, PqSignedIntentViewOverrides,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, SignedIntentProduct,
    SignedIntentView, build_evm_signed_intent_view, build_pq_signed_intent_view,
    build_signed_intent_product,
};

use crate::declaration::{
    PaymentCallEnvelope, PaymentCallPayload, PaymentIdentifier, PaymentLockStatusQuery,
    PaymentMemberDeclaration, PaymentResumeByKeyRequest,
};
use crate::port::{
    IPaymentPort, PaymentPortInvokeFuture, PaymentPortInvokeReturn, PaymentPortLockStatusFuture,
    PaymentPortLockStatusReturn, PaymentPortParams,
};

use super::{
    PaymentReconcileDeps, PaymentReconcileParams, PaymentReconcilePayload,
    PaymentReconcileRegisteredMemberOverrides, SharedPaymentPort,
    build_payment_reconcile_registered_member,
};

/// Opaque thread-safe member error for asserting opaque-source downcasting across [`PaymentError`] and [`IdempotencyStoreError`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TestOpaqueMemberError {
    pub(super) label: &'static str,
}

impl Display for TestOpaqueMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "test-opaque-member-error({})", self.label)
    }
}

impl std::error::Error for TestOpaqueMemberError {}

/// Coerces a concrete `Arc<P>` into [`SharedPaymentPort`] without `as` casts.
pub(super) fn into_shared_payment_port<P: IPaymentPort + 'static>(
    port: Arc<P>,
) -> SharedPaymentPort {
    port
}

/// Coerces a concrete `Arc<P>` into `Arc<dyn IIdempotencyStorePort>` without `as` casts.
pub(super) fn into_shared_store_port<P: IIdempotencyStorePort + 'static>(
    port: Arc<P>,
) -> Arc<dyn IIdempotencyStorePort> {
    port
}

/// Polls a ready future synchronously without any wall-clock wait or async runtime.
pub(super) fn poll_ready_future<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    match Pin::as_mut(&mut pinned).poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("payment reconcile test future unexpectedly returned Pending"),
    }
}

/// Scripted [`IPaymentPort`] test harness counting `inspect_lock_status` / `invoke` calls and recording the last `ResumeByKey` request.
pub(super) struct ScriptedPaymentPort {
    inspect_outcomes: Mutex<VecDeque<PaymentPortLockStatusReturn>>,
    invoke_outcomes: Mutex<VecDeque<PaymentPortInvokeReturn>>,
    inspect_calls: AtomicUsize,
    invoke_calls: AtomicUsize,
    last_resume_request: Mutex<Option<PaymentResumeByKeyRequest>>,
    last_fencing_token: Mutex<Option<FencingToken>>,
    last_fingerprint: Mutex<Option<InputFingerprint>>,
    private_sentinel: &'static str,
}

impl ScriptedPaymentPort {
    pub(super) fn new(
        inspect_outcomes: Vec<PaymentPortLockStatusReturn>,
        invoke_outcomes: Vec<PaymentPortInvokeReturn>,
    ) -> Arc<Self> {
        Arc::new(Self {
            inspect_outcomes: Mutex::new(VecDeque::from(inspect_outcomes)),
            invoke_outcomes: Mutex::new(VecDeque::from(invoke_outcomes)),
            inspect_calls: AtomicUsize::new(0),
            invoke_calls: AtomicUsize::new(0),
            last_resume_request: Mutex::new(None),
            last_fencing_token: Mutex::new(None),
            last_fingerprint: Mutex::new(None),
            private_sentinel: "SCRIPTED_PAYMENT_PORT_PRIVATE_SENTINEL_7E1B",
        })
    }

    pub(super) fn inspect_calls(&self) -> usize {
        self.inspect_calls.load(Ordering::SeqCst)
    }

    pub(super) fn invoke_calls(&self) -> usize {
        self.invoke_calls.load(Ordering::SeqCst)
    }

    pub(super) fn last_resume_request(&self) -> Option<PaymentResumeByKeyRequest> {
        *self
            .last_resume_request
            .lock()
            .expect("scripted payment port resume lock poisoned")
    }

    pub(super) fn last_fencing_token(&self) -> Option<FencingToken> {
        *self
            .last_fencing_token
            .lock()
            .expect("scripted payment port fencing lock poisoned")
    }

    pub(super) fn last_fingerprint(&self) -> Option<InputFingerprint> {
        *self
            .last_fingerprint
            .lock()
            .expect("scripted payment port fingerprint lock poisoned")
    }
}

impl IPaymentPort for ScriptedPaymentPort {
    fn invoke<'a>(
        &'a self,
        _params: PaymentPortParams,
        payload: PaymentCallPayload,
    ) -> PaymentPortInvokeFuture<'a> {
        let _ = self.private_sentinel;
        self.invoke_calls.fetch_add(1, Ordering::SeqCst);
        *self
            .last_fencing_token
            .lock()
            .expect("scripted payment port fencing lock poisoned") =
            Some(payload.context.fencing_token);
        *self
            .last_fingerprint
            .lock()
            .expect("scripted payment port fingerprint lock poisoned") =
            Some(payload.context.input_fingerprint);
        match payload.envelope {
            PaymentCallEnvelope::ResumeByKey(req) => {
                *self
                    .last_resume_request
                    .lock()
                    .expect("scripted payment port resume lock poisoned") = Some(req);
            }
            PaymentCallEnvelope::Fresh(_) => {
                panic!("reconcile_payment_lease must invoke IPaymentPort only via ResumeByKey");
            }
        }
        let next = self
            .invoke_outcomes
            .lock()
            .expect("scripted payment port invoke lock poisoned")
            .pop_front()
            .expect("scripted payment port had no invoke outcome remaining");
        Box::pin(std::future::ready(next))
    }

    fn inspect_lock_status<'a>(
        &'a self,
        _params: PaymentPortParams,
        _payload: PaymentLockStatusQuery,
    ) -> PaymentPortLockStatusFuture<'a> {
        let _ = self.private_sentinel;
        self.inspect_calls.fetch_add(1, Ordering::SeqCst);
        let next = self
            .inspect_outcomes
            .lock()
            .expect("scripted payment port inspect lock poisoned")
            .pop_front()
            .expect("scripted payment port had no inspect outcome remaining");
        Box::pin(std::future::ready(next))
    }
}

/// [`IIdempotencyStorePort`] test harness delegating non-overridden operations to a real [`IdempotencyStorePortSubstitute`] while injecting scripted responses for `SettleStageOutcome` or `ResumeStageByKey` edge cases.
pub(super) struct OverrideStorePort {
    inner: Arc<IdempotencyStorePortSubstitute>,
    override_op: IdempotencyStoreOperationKind,
    override_outcomes: Mutex<VecDeque<IdempotencyStorePortReturn>>,
}

impl OverrideStorePort {
    pub(super) fn new(
        inner: Arc<IdempotencyStorePortSubstitute>,
        override_op: IdempotencyStoreOperationKind,
        override_outcomes: Vec<IdempotencyStorePortReturn>,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner,
            override_op,
            override_outcomes: Mutex::new(VecDeque::from(override_outcomes)),
        })
    }
}

impl IIdempotencyStorePort for OverrideStorePort {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        if payload.input_form.operation_kind() == self.override_op {
            let next = self
                .override_outcomes
                .lock()
                .expect("override store port lock poisoned")
                .pop_front()
                .expect("override store port had no scripted outcome remaining");
            return Box::pin(std::future::ready(next));
        }
        self.inner.invoke(params, payload)
    }
}

/// Builds a valid [`SignedIntentProduct`] aligned to `form` for deterministic custody and recovery assertions.
pub(super) fn build_signed_intent_for_form(
    form: SignedIntentFormDescriptor,
) -> SignedIntentProduct {
    match form {
        SignedIntentFormDescriptor::EvmEip712 => {
            build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                    EvmSignedIntentViewOverrides::default(),
                ))),
            })
        }
        SignedIntentFormDescriptor::PqNativeMlDsa87 => {
            build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                view: Some(SignedIntentView::PqNativeMlDsa87(
                    build_pq_signed_intent_view(PqSignedIntentViewOverrides::default()),
                )),
            })
        }
    }
}

/// Builds a conformant single-slot `PublicMultiUse` [`SettlementOutcomeEnvelope`] fenced by `fencing_token`.
pub(super) fn build_conformant_output_envelope(
    record_version: SettlementOutcomeRecordVersion,
    fencing_token: FencingToken,
    settled_at_unix_millis: u64,
) -> SettlementOutcomeEnvelope {
    let slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
        slot_index: 0,
        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
        encoded_bytes: vec![0xCA, 0xFE, 0xBA, 0xBE],
    })
    .expect("valid public multi-use settled output slot");
    SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version,
        fencing_token,
        settled_at_unix_millis,
        payload: SettlementOutcomePayload::OutputProducts { slots: vec![slot] },
    })
    .expect("valid output products settlement envelope")
}

/// Builds an [`IdempotencyStoreCallDeps`] holding `store_port` under [`IdempotencyStoreIdentifier::Redb`].
pub(super) fn build_store_deps(
    store_port: Arc<dyn IIdempotencyStorePort>,
) -> IdempotencyStoreCallDeps {
    let registered = build_idempotency_store_registered_member(
        store_port,
        IdempotencyStoreRegisteredMemberOverrides {
            declaration: Some(build_idempotency_store_declaration(Default::default())),
        },
    );
    IdempotencyStoreCallDeps {
        members: BTreeMap::from([(IdempotencyStoreIdentifier::Redb, registered)]),
    }
}

/// Builds [`PaymentReconcileDeps`] wiring `payment_port` (under `member_id`) and `store_port` (under `Redb`).
pub(super) fn build_reconcile_deps(
    member_id: PaymentIdentifier,
    declaration: PaymentMemberDeclaration,
    payment_port: SharedPaymentPort,
    store_port: Arc<dyn IIdempotencyStorePort>,
) -> PaymentReconcileDeps {
    let member = build_payment_reconcile_registered_member(
        payment_port,
        PaymentReconcileRegisteredMemberOverrides {
            declaration: Some(declaration),
        },
    );
    PaymentReconcileDeps {
        payment_members: BTreeMap::from([(member_id, member)]),
        idempotency_store: build_store_deps(store_port),
    }
}

/// Real stateful [`IdempotencyStorePortSubstitute`] fixture holding one acquired stage lease (lapsed by advancing virtual clock).
pub(super) struct LapsedStageFixture {
    pub(super) substitute: Arc<IdempotencyStorePortSubstitute>,
    pub(super) initial_token: FencingToken,
    pub(super) reclaimed_token: FencingToken,
    pub(super) fingerprint: InputFingerprint,
}

/// Acquires a stage lease in a real [`IdempotencyStorePortSubstitute`] with one custodied [`SignedIntentProduct`] matching `payload.input_form.signed_intent_form()`, then optionally advances the virtual clock past lease expiry so `ResumeStageByKey` reclaims the lapsed lease.
pub(super) fn setup_stage_in_substitute(
    params: &PaymentReconcileParams,
    payload: &PaymentReconcilePayload,
    lapse_lease: bool,
) -> LapsedStageFixture {
    let stage_key = payload.execution_key.into_stage_idempotency_key();
    let initial_clock = stage_key.issued_at_unix_millis();
    let substitute = Arc::new(build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(initial_clock),
            ..Default::default()
        },
    ));
    let store_deps = build_store_deps(into_shared_store_port(Arc::clone(&substitute)));
    let intent_form = payload.input_form.signed_intent_form();
    let intent_product = build_signed_intent_for_form(intent_form);
    let custody_slot = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
        slot_index: 0,
        slot_form: SingleUseCustodySlotForm::SignedIntent(intent_form),
        value: SingleUseCustodyValue::SignedIntent(intent_product),
    })
    .expect("valid signed intent custody slot");
    let fp_record = build_input_fingerprint_record(InputFingerprintRecordOverrides::default());
    let fingerprint = fp_record.composite_fingerprint();
    let fp_slot_forms = fp_record.slot_forms();
    let acquire_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots: fp_slot_forms,
        custody_slots: vec![SingleUseCustodySlotForm::SignedIntent(intent_form)],
        deduplication_form: None,
        expected_outcome_form: params.expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let acquire_input_form = acquire_slots.to_input_form();
    let acquire_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: payload.run_key,
            call_started_at_unix_millis: initial_clock,
        },
        operation_slots: acquire_slots,
        store_payload: IdempotencyStorePayload {
            input_form: acquire_input_form,
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key,
                input_fingerprint: fp_record,
                single_use_custody_inputs: vec![custody_slot],
                deduplication_identity: None,
                expected_outcome_form: params.expected_outcome_form.clone(),
            })),
        },
    };
    let out = poll_ready_future(call_idempotency_store(
        &store_deps,
        params.idempotency_store_params.clone(),
        acquire_payload,
    ))
    .expect("initial AcquireStageLease succeeds on fresh substitute");
    let initial_token = match out {
        idempotency_store_port::port::IdempotencyStoreOutput::StageLeaseOrReplay(resp) => {
            match resp.decision {
                StageLeaseAcquisitionDecision::LeaseGranted(grant) => grant.active_fencing_token,
                StageLeaseAcquisitionDecision::SettledReplay(_) => {
                    panic!("fresh substitute unexpectedly returned SettledReplay")
                }
            }
        }
        other @ (idempotency_store_port::port::IdempotencyStoreOutput::StageResumedOrReplay(_)
        | idempotency_store_port::port::IdempotencyStoreOutput::StageLeaseRenewed(_)
        | idempotency_store_port::port::IdempotencyStoreOutput::StageOutcomeSettled(_)
        | idempotency_store_port::port::IdempotencyStoreOutput::SingleUseOutputsClaimed(
            _,
        )
        | idempotency_store_port::port::IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | idempotency_store_port::port::IdempotencyStoreOutput::LapsedRecordsListed(_)
        | idempotency_store_port::port::IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            panic!("unexpected output from AcquireStageLease: {other:?}")
        }
    };
    let lease_duration = params
        .idempotency_store_params
        .plan_params
        .timing_policy()
        .lease_duration_millis();
    if lapse_lease {
        let _ = substitute
            .advance_virtual_clock(
                AdvanceSubstituteClockParams {
                    delta_millis: lease_duration.saturating_add(1_000),
                },
                AdvanceSubstituteClockPayload {},
            )
            .expect("virtual clock advance succeeds");
    }
    let reclaimed_token = initial_token
        .advance()
        .expect("reclaimed fencing token advances cleanly");
    LapsedStageFixture {
        substitute,
        initial_token,
        reclaimed_token,
        fingerprint,
    }
}

/// Acquires and immediately settles an `OutputProducts` stage record in a real [`IdempotencyStorePortSubstitute`] so `ResumeStageByKey` returns `SettledReplay`.
pub(super) fn setup_settled_stage_in_substitute(
    params: &PaymentReconcileParams,
    payload: &PaymentReconcilePayload,
) -> (
    Arc<IdempotencyStorePortSubstitute>,
    IdempotencyOutcomeRecord,
) {
    let fixture = setup_stage_in_substitute(params, payload, false);
    let stage_key = payload.execution_key.into_stage_idempotency_key();
    let store_deps = build_store_deps(into_shared_store_port(Arc::clone(&fixture.substitute)));
    let settled_at = stage_key.issued_at_unix_millis().saturating_add(500);
    let envelope = build_conformant_output_envelope(
        params.payment_plan_params.outcome_record_version,
        fixture.initial_token,
        settled_at,
    );
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: params
                .idempotency_store_params
                .plan_params
                .namespace()
                .clone(),
            stage_key,
            input_fingerprint: fixture.fingerprint,
            deduplication_identity: None,
            envelope,
            output_slot_declarations: vec![slot_decl],
        })
        .expect("valid settled OutputProducts IdempotencyOutcomeRecord");
    let settle_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: stage_key.scope_kind(),
        record_version: params.payment_plan_params.outcome_record_version,
        outcome_form: params.expected_outcome_form.clone(),
        observed_fact_kind: None,
    };
    let settle_input_form = settle_slots.to_input_form();
    let settle_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: payload.run_key,
            call_started_at_unix_millis: settled_at,
        },
        operation_slots: settle_slots,
        store_payload: IdempotencyStorePayload {
            input_form: settle_input_form,
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: fixture.initial_token,
                outcome_record: outcome_record.clone(),
                single_use_output_custody: Vec::new(),
            })),
        },
    };
    let _ = poll_ready_future(call_idempotency_store(
        &store_deps,
        params.idempotency_store_params.clone(),
        settle_payload,
    ))
    .expect("initial SettleStageOutcome succeeds");
    (fixture.substitute, outcome_record)
}
