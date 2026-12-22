//! Shared ready-future poller, `tracing` telemetry capture subscriber, scripted port doubles, and real `IdempotencyStorePortSubstitute` seeding helpers for [`super`] unit tests.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread::{self, ThreadId};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, IdempotencyScopeKind, InputFingerprint,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion, StageIdempotencyKey,
    build_execution_stage_idempotency_key,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, IdempotencyStoreRegisteredMember, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    CustodyEligibleProtocolProduct, DerivedTablePlanParams, IdempotencyNamespaceOverrides,
    IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, IdempotencyStoreDeclarationOverrides,
    IdempotencyStoreIdentifier, IdempotencyStoreInputForm, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, InputFingerprintRecordOverrides, MultiUseOutputCustodyMode,
    OutcomeOutputSlotDeclaration, ProtocolProductCustodySlotParams,
    RetentionAndLeasePolicyOverrides, SingleOutputOutcomeFormParams, SingleUseCustodySlot,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams, build_idempotency_namespace,
    build_idempotency_store_declaration, build_input_fingerprint_record,
    build_retention_and_lease_policy,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStorePayload, IdempotencyStorePortParams,
    IdempotencyStorePortReturn,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute_constructor_params,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, SignedIntentProduct,
    build_signed_intent_product,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::SwarmLocatorKind;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::DefaultGuard;
use tracing::{Event, Metadata, Subscriber};

use crate::declaration::{
    ResolutionStageFinalityMode, ResolutionStageIdentifier, ResolutionStageInputForm,
    ResolutionStageMemberDeclaration, ResolutionStageOperationKind, ResolutionStagePayload,
    ResolutionStagePlanParametersConstructorParamsOverrides, ResolutionStagePortParams,
    build_resolution_stage_plan_parameters,
};
use crate::port::{IResolutionStagePort, ResolutionStageCallFuture, ResolutionStageCallReturn};

use super::interface::{
    ResolutionStageReconcileDeps, ResolutionStageReconcileMember, ResolutionStageReconcileParams,
    SharedResolutionStagePort, SharedTestTelemetry, TestTelemetryEventMap,
};
use super::mock::{
    ResolutionStageReconcileParamsOverrides, build_resolution_stage_reconcile_params,
};

pub(super) const TEST_BASE_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;
pub(super) const TEST_LEASE_DURATION_MILLIS: u64 = 5_000_u64;
pub(super) const TEST_RETENTION_DURATION_MILLIS: u64 = 60_000_u64;
pub(super) const TEST_LAPSED_UNIX_MILLIS: u64 = 1_700_000_010_000_u64;

pub(super) fn poll_ready<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = pin!(future);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("in-memory reconciliation test future returned Poll::Pending"),
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct RecordedTelemetry {
    pub(super) span_names: Vec<String>,
    pub(super) span_fields: TestTelemetryEventMap,
    pub(super) events: Vec<TestTelemetryEventMap>,
}

impl RecordedTelemetry {
    pub(super) fn has_setting_event(&self, setting: &str) -> bool {
        self.events
            .iter()
            .any(|event| event.get("setting").map(String::as_str) == Some(setting))
    }

    pub(super) fn has_span(&self, name: &str) -> bool {
        self.span_names.iter().any(|span| span == name)
    }

    pub(super) fn rendered_all(&self) -> String {
        format!(
            "spans={:?} span_fields={:?} events={:?}",
            self.span_names, self.span_fields, self.events
        )
    }
}

struct MapVisitor<'a> {
    target: &'a mut TestTelemetryEventMap,
}

impl Visit for MapVisitor<'_> {
    fn record_u64(&mut self, field: &Field, value: u64) {
        let _ = self
            .target
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        let _ = self
            .target
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        let _ = self
            .target
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let _ = self
            .target
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

struct CaptureSubscriber {
    owner_thread: ThreadId,
    state: SharedTestTelemetry,
    next_id: AtomicUsize,
}

impl Subscriber for CaptureSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let raw_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let non_zero = u64::try_from(raw_id.max(1)).unwrap_or(1_u64);
        if thread::current().id() == self.owner_thread {
            let mut guard = match self.state.lock() {
                Ok(locked) => locked,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.span_names.push(span.metadata().name().to_owned());
            let mut visitor = MapVisitor {
                target: &mut guard.span_fields,
            };
            span.record(&mut visitor);
        }
        Id::from_u64(non_zero)
    }

    fn record(&self, _span: &Id, values: &Record<'_>) {
        if thread::current().id() == self.owner_thread {
            let mut guard = match self.state.lock() {
                Ok(locked) => locked,
                Err(poisoned) => poisoned.into_inner(),
            };
            let mut visitor = MapVisitor {
                target: &mut guard.span_fields,
            };
            values.record(&mut visitor);
        }
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        if thread::current().id() == self.owner_thread {
            let mut guard = match self.state.lock() {
                Ok(locked) => locked,
                Err(poisoned) => poisoned.into_inner(),
            };
            let mut fields = TestTelemetryEventMap::new();
            let mut visitor = MapVisitor {
                target: &mut fields,
            };
            event.record(&mut visitor);
            guard.events.push(fields);
        }
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

pub(super) struct TelemetryCapture {
    _guard: DefaultGuard,
    state: SharedTestTelemetry,
}

impl TelemetryCapture {
    pub(super) fn install() -> Self {
        let state = Arc::new(Mutex::new(RecordedTelemetry::default()));
        let subscriber = CaptureSubscriber {
            owner_thread: thread::current().id(),
            state: Arc::clone(&state),
            next_id: AtomicUsize::new(1),
        };
        let guard = tracing::subscriber::set_default(subscriber);
        Self {
            _guard: guard,
            state,
        }
    }

    pub(super) fn snapshot(&self) -> RecordedTelemetry {
        match self.state.lock() {
            Ok(locked) => locked.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SentinelMemberError {
    pub(super) code: u32,
}

impl Display for SentinelMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "sentinel_member_error({})", self.code)
    }
}

impl Error for SentinelMemberError {}

pub(super) struct RecordedStageCall {
    pub(super) params: ResolutionStagePortParams,
    pub(super) payload: ResolutionStagePayload,
}

pub(super) struct ScriptedStagePort {
    responses: Mutex<VecDeque<ResolutionStageCallReturn>>,
    recorded_calls: Mutex<Vec<RecordedStageCall>>,
}

impl ScriptedStagePort {
    pub(super) fn new(responses: Vec<ResolutionStageCallReturn>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(VecDeque::from(responses)),
            recorded_calls: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn call_count(&self) -> usize {
        match self.recorded_calls.lock() {
            Ok(locked) => locked.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    pub(super) fn take_calls(&self) -> Vec<RecordedStageCall> {
        let mut guard = match self.recorded_calls.lock() {
            Ok(locked) => locked,
            Err(poisoned) => poisoned.into_inner(),
        };
        std::mem::take(&mut *guard)
    }
}

impl IResolutionStagePort for ScriptedStagePort {
    fn invoke<'a>(
        &'a self,
        params: ResolutionStagePortParams,
        payload: ResolutionStagePayload,
    ) -> ResolutionStageCallFuture<'a> {
        {
            let mut guard = match self.recorded_calls.lock() {
                Ok(locked) => locked,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.push(RecordedStageCall { params, payload });
        }
        let next = {
            let mut guard = match self.responses.lock() {
                Ok(locked) => locked,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.pop_front()
        };
        let outcome = next.expect("ScriptedStagePort exhausted scripted responses");
        Box::pin(std::future::ready(outcome))
    }
}

pub(super) struct ScriptedStorePort {
    responses: Mutex<VecDeque<IdempotencyStorePortReturn>>,
    recorded_ops: Mutex<Vec<IdempotencyStoreOperationKind>>,
}

impl ScriptedStorePort {
    pub(super) fn new(responses: Vec<IdempotencyStorePortReturn>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(VecDeque::from(responses)),
            recorded_ops: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn recorded_ops(&self) -> Vec<IdempotencyStoreOperationKind> {
        match self.recorded_ops.lock() {
            Ok(locked) => locked.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }
}

impl IIdempotencyStorePort for ScriptedStorePort {
    fn invoke<'a>(
        &'a self,
        _params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        {
            let mut guard = match self.recorded_ops.lock() {
                Ok(locked) => locked,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.push(payload.input_form.operation_kind());
        }
        let next = {
            let mut guard = match self.responses.lock() {
                Ok(locked) => locked,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.pop_front()
        };
        let outcome = next.expect("ScriptedStorePort exhausted scripted responses");
        Box::pin(std::future::ready(outcome))
    }
}

pub(super) fn canonical_outcome_form() -> IdempotencyOutcomeRecordForm {
    let slot_zero = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0_u16,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version: SettlementOutcomeRecordVersion::V1,
        output_slot: slot_zero,
    })
}

pub(super) fn make_exec_key(seed: u8, issued_at_unix_millis: u64) -> ExecutionStageIdempotencyKey {
    build_execution_stage_idempotency_key(ExecutionStageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
        correlation_id: Some([seed; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([seed; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(issued_at_unix_millis),
    })
}

pub(super) fn make_store_substitute(initial_unix_millis: u64) -> IdempotencyStorePortSubstitute {
    let params = build_idempotency_store_port_substitute_constructor_params(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(initial_unix_millis),
            ..Default::default()
        },
    );
    IdempotencyStorePortSubstitute::try_new(params)
        .expect("valid IdempotencyStorePortSubstitute initializes")
}

pub(super) fn make_store_call_params(
    namespace: &str,
    include_acquire: bool,
) -> IdempotencyStoreCallParams {
    let mut additional = BTreeSet::from([
        IdempotencyStoreOperationKind::ResumeStageByKey,
        IdempotencyStoreOperationKind::SettleStageOutcome,
    ]);
    if include_acquire {
        let _ = additional.insert(IdempotencyStoreOperationKind::AcquireStageLease);
    }
    let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(IdempotencyNamespaceOverrides {
            namespace: Some(namespace.to_owned()),
        }),
        timing_policy: build_retention_and_lease_policy(RetentionAndLeasePolicyOverrides {
            lease_duration_millis: Some(TEST_LEASE_DURATION_MILLIS),
            retention_duration_millis: Some(TEST_RETENTION_DURATION_MILLIS),
        }),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::ListLapsedRecords,
        additional_operations: additional,
    });
    IdempotencyStoreCallParams {
        identifier: IdempotencyStoreIdentifier::Redb,
        plan_params,
    }
}

pub(super) fn make_deps_with_ports(
    store_port: Arc<dyn IIdempotencyStorePort>,
    stage_port: SharedResolutionStagePort,
) -> ResolutionStageReconcileDeps {
    let store_decl =
        build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides::default());
    let store_members = BTreeMap::from([(
        IdempotencyStoreIdentifier::Redb,
        IdempotencyStoreRegisteredMember {
            declaration: store_decl,
            port: store_port,
        },
    )]);
    let stage_members = BTreeMap::from([(
        ResolutionStageIdentifier::HedgedResolution,
        ResolutionStageReconcileMember {
            declaration: ResolutionStageMemberDeclaration::for_member(
                ResolutionStageIdentifier::HedgedResolution,
            ),
            port: stage_port,
        },
    )]);
    ResolutionStageReconcileDeps {
        idempotency_store_deps: IdempotencyStoreCallDeps {
            members: store_members,
        },
        resolution_stage_members: stage_members,
    }
}

pub(super) fn make_grant_batch_params(namespace: &str) -> ResolutionStageReconcileParams {
    build_resolution_stage_reconcile_params(ResolutionStageReconcileParamsOverrides {
        idempotency_store_params: Some(make_store_call_params(namespace, false)),
        ..Default::default()
    })
}

pub(super) fn make_prefetch_params(namespace: &str) -> ResolutionStageReconcileParams {
    let plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::PrefetchSetMatch),
            finality_mode: Some(ResolutionStageFinalityMode::Compensable),
            ..Default::default()
        },
    );
    build_resolution_stage_reconcile_params(ResolutionStageReconcileParamsOverrides {
        plan_parameters: Some(plan),
        accepted_input_form: Some(ResolutionStageInputForm::PrefetchSetMatch {
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            credential_form: CredentialForm::C12MpCat5Asset,
            finality_mode: ResolutionStageFinalityMode::Compensable,
        }),
        idempotency_store_params: Some(make_store_call_params(namespace, false)),
        ..Default::default()
    })
}

pub(super) fn seed_in_flight_stage(
    substitute: &IdempotencyStorePortSubstitute,
    namespace: &str,
    run_key: StageIdempotencyKey,
    stage_key: ExecutionStageIdempotencyKey,
    signed_intents: Vec<SignedIntentProduct>,
) -> InputFingerprint {
    let store_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember {
                declaration: build_idempotency_store_declaration(
                    IdempotencyStoreDeclarationOverrides::default(),
                ),
                port: Arc::new(substitute.clone()),
            },
        )]),
    };
    let call_params = make_store_call_params(namespace, true);
    let fingerprint_record =
        build_input_fingerprint_record(InputFingerprintRecordOverrides::default());
    let composite = fingerprint_record.composite_fingerprint();
    let fingerprint_slots = fingerprint_record.slot_forms();
    let mut custody_slots = Vec::with_capacity(signed_intents.len());
    let mut custody_slot_forms = Vec::with_capacity(signed_intents.len());
    for (idx, product) in signed_intents.into_iter().enumerate() {
        let slot_index = u16::try_from(idx).expect("test slot index fits in u16");
        let slot = SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
            slot_index,
            product: CustodyEligibleProtocolProduct::SignedIntent(product),
        });
        custody_slot_forms.push(slot.slot_form());
        custody_slots.push(slot);
    }
    let expected_outcome_form = canonical_outcome_form();
    let scope_kind = stage_key.scope_kind();
    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind,
        fingerprint_slots: fingerprint_slots.clone(),
        custody_slots: custody_slot_forms.clone(),
        deduplication_form: None,
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = IdempotencyStoreInputForm::AcquireStageLease {
        scope_kind,
        fingerprint_slots,
        custody_slots: custody_slot_forms,
        deduplication_form: None,
        expected_outcome_form: expected_outcome_form.clone(),
    };
    let payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key,
            call_started_at_unix_millis: stage_key.issued_at_unix_millis(),
        },
        operation_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key: stage_key.into_stage_idempotency_key(),
                input_fingerprint: fingerprint_record,
                single_use_custody_inputs: custody_slots,
                deduplication_identity: None,
                expected_outcome_form,
            })),
        },
    };
    let result = poll_ready(call_idempotency_store(&store_deps, call_params, payload));
    assert!(
        result.is_ok(),
        "seeding AcquireStageLease must succeed, got: {result:?}"
    );
    composite
}

pub(super) fn advance_store_past_lease(substitute: &IdempotencyStorePortSubstitute) {
    let _ = substitute
        .advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: TEST_LEASE_DURATION_MILLIS + 5_000_u64,
            },
            AdvanceSubstituteClockPayload,
        )
        .expect("virtual clock advance succeeds");
}

pub(super) fn make_evm_signed_intent() -> SignedIntentProduct {
    build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
        ..Default::default()
    })
}

pub(super) fn make_saga_run_key() -> StageIdempotencyKey {
    boundary_wrappers::idempotency_primitives::build_stage_idempotency_key(
        boundary_wrappers::idempotency_primitives::StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            issued_at_unix_millis: Some(TEST_BASE_UNIX_MILLIS),
            ..Default::default()
        },
    )
}
