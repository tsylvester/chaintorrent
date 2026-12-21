//! Test-local scripted [`ILifecyclePort`] and `tracing::Subscriber` recorder for [`super`].

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_registered_member,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyStoreIdentifier, MultiUseOutputCustodyMode,
    OutcomeOutputSlotDeclaration, SingleOutputOutcomeFormParams, SingleUseCustodySlotForm,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
};
use idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute;
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};

use crate::declaration::{
    LifecycleAuthorizationSlotForm, LifecycleFamilyOutput, LifecycleOperationKind,
    LifecycleOutcomeProduct,
};
use crate::error::LifecycleError;
use crate::port::{ILifecyclePort, LifecycleCallFuture, LifecyclePayload, LifecyclePortParams};

use super::test_harness::{SeedSettledOutputParams, poll_ready, seed_settled_stage_output};

pub(super) struct SettleInStoreAction {
    pub(super) substitute: IdempotencyStorePortSubstitute,
    pub(super) store_params: IdempotencyStoreCallParams,
    pub(super) run_key: StageIdempotencyKey,
    pub(super) fingerprint: InputFingerprint,
    pub(super) settled_at_unix_millis: u64,
    pub(super) outcome: LifecycleOutcomeProduct,
}

pub(super) enum PortAction {
    ReturnOutcome(LifecycleOutcomeProduct),
    ReturnError(LifecycleError),
    SettleInStoreAndReturn(Box<SettleInStoreAction>),
}

pub(super) struct ScriptedLifecyclePort {
    actions: Mutex<VecDeque<PortAction>>,
    call_count: AtomicUsize,
    recorded_operations: Mutex<Vec<LifecycleOperationKind>>,
}

impl ScriptedLifecyclePort {
    pub(super) fn new(actions: Vec<PortAction>) -> Self {
        Self {
            actions: Mutex::new(VecDeque::from(actions)),
            call_count: AtomicUsize::new(0),
            recorded_operations: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn call_count(&self) -> usize {
        self.call_count.load(Ordering::SeqCst)
    }

    pub(super) fn recorded_operations(&self) -> Vec<LifecycleOperationKind> {
        self.recorded_operations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl ILifecyclePort for ScriptedLifecyclePort {
    fn invoke<'a>(
        &'a self,
        params: LifecyclePortParams,
        payload: LifecyclePayload,
    ) -> LifecycleCallFuture<'a> {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        self.recorded_operations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(params.plan_params.operation());
        let action = self
            .actions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front()
            .expect("scripted lifecycle port ran out of actions");
        match action {
            PortAction::ReturnOutcome(outcome) => {
                Box::pin(std::future::ready(Ok(LifecycleFamilyOutput { outcome })))
            }
            PortAction::ReturnError(err) => Box::pin(std::future::ready(Err(err))),
            PortAction::SettleInStoreAndReturn(boxed) => {
                let SettleInStoreAction {
                    substitute,
                    store_params,
                    run_key,
                    fingerprint,
                    settled_at_unix_millis,
                    outcome,
                } = *boxed;
                let store_deps =
                    build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
                        members: Some(BTreeMap::from([(
                            IdempotencyStoreIdentifier::Redb,
                            build_idempotency_store_registered_member(
                                Arc::new(substitute),
                                IdempotencyStoreRegisteredMemberOverrides::default(),
                            ),
                        )])),
                    });
                let output_slot = outcome
                    .to_settled_output_slot(
                        crate::declaration::LifecycleOutcomeToSettledSlotParams {
                            slot_index: 0_u16,
                        },
                    )
                    .expect("settled slot packaging must succeed");
                let custodied_input_slots = match params.plan_params.authorization_slot() {
                    LifecycleAuthorizationSlotForm::Absent => Vec::new(),
                    LifecycleAuthorizationSlotForm::Required(auth) => {
                        vec![SingleUseCustodySlotForm::RawWrapper(
                            auth.single_use_form_descriptor(),
                        )]
                    }
                };
                let slot_decl =
                    OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
                        slot_index: 0_u16,
                        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                            MultiUseOutputCustodyMode::PublicCanonical,
                        ),
                    });
                let expected_outcome_form = IdempotencyOutcomeRecordForm::from_single_output_slot(
                    SingleOutputOutcomeFormParams {
                        minimum_record_version: SettlementOutcomeRecordVersion::V1,
                        output_slot: slot_decl,
                    },
                );
                let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
                    scope_kind: payload.idempotency_key.scope_kind(),
                    custodied_input_slots,
                    expected_outcome_form: expected_outcome_form.clone(),
                };
                let resume_input_form = resume_slots.to_input_form();
                let resumed = poll_ready(call_idempotency_store(
                    &store_deps,
                    store_params.clone(),
                    IdempotencyStoreCallPayload {
                        execution_context: IdempotencyCallExecutionContext {
                            run_key,
                            call_started_at_unix_millis: settled_at_unix_millis,
                        },
                        operation_slots: resume_slots,
                        store_payload: IdempotencyStorePayload {
                            input_form: resume_input_form,
                            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(
                                idempotency_store_port::port::ResumeStageByKeyRequest {
                                    stage_key: payload.idempotency_key.into_stage_idempotency_key(),
                                    expected_fingerprint: None,
                                    expected_outcome_form: Some(expected_outcome_form),
                                },
                            )),
                        },
                    },
                ))
                .expect("port resume before settling must succeed");
                let active_token = match resumed {
                    IdempotencyStoreOutput::StageResumedOrReplay(resp) => match resp.decision {
                        idempotency_store_port::port::StageResumeDecision::ReclaimedInFlight(
                            reclaimed,
                        ) => reclaimed.active_fencing_token,
                        idempotency_store_port::port::StageResumeDecision::SettledReplay(_) => {
                            panic!("expected ReclaimedInFlight inside scripted port")
                        }
                    },
                    other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
                    | IdempotencyStoreOutput::StageLeaseRenewed(_)
                    | IdempotencyStoreOutput::StageOutcomeSettled(_)
                    | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
                    | IdempotencyStoreOutput::SagaRunCheckpointed(_)
                    | IdempotencyStoreOutput::LapsedRecordsListed(_)
                    | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
                        panic!("unexpected store output inside scripted port: {other:?}")
                    }
                };
                seed_settled_stage_output(
                    &store_deps,
                    &store_params,
                    SeedSettledOutputParams {
                        run_key,
                        stage_key: payload.idempotency_key,
                        fingerprint,
                        fencing_token: active_token,
                        settled_at_unix_millis,
                        encoded_slot_bytes: output_slot.encoded_bytes().to_vec(),
                    },
                );
                Box::pin(std::future::ready(Ok(LifecycleFamilyOutput { outcome })))
            }
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct CapturedRecord {
    pub(super) name: String,
    pub(super) fields: BTreeMap<String, String>,
}

#[derive(Default)]
struct FieldCollector {
    fields: BTreeMap<String, String>,
}

impl Visit for FieldCollector {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.fields
            .insert(field.name().to_owned(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }
}

struct IdleInterestSubscriber;

impl Subscriber for IdleInterestSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        false
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, _event: &Event<'_>) {}

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

static IDLE_INTEREST_ANCHOR: Once = Once::new();

fn ensure_idle_interest_anchor() {
    IDLE_INTEREST_ANCHOR.call_once(|| {
        let _ = tracing::subscriber::set_global_default(IdleInterestSubscriber);
    });
}

pub(super) struct RecordingSubscriber {
    next_id: AtomicU64,
    spans: Arc<Mutex<Vec<CapturedRecord>>>,
    events: Arc<Mutex<Vec<CapturedRecord>>>,
}

pub(super) struct CapturedTrace {
    pub(super) subscriber: RecordingSubscriber,
    pub(super) spans: Arc<Mutex<Vec<CapturedRecord>>>,
    pub(super) events: Arc<Mutex<Vec<CapturedRecord>>>,
}

impl RecordingSubscriber {
    pub(super) fn new_capture() -> CapturedTrace {
        ensure_idle_interest_anchor();
        let spans = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::new(Mutex::new(Vec::new()));
        CapturedTrace {
            subscriber: Self {
                next_id: AtomicU64::new(1),
                spans: Arc::clone(&spans),
                events: Arc::clone(&events),
            },
            spans,
            events,
        }
    }
}

impl Subscriber for RecordingSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut collector = FieldCollector::default();
        span.record(&mut collector);
        self.spans
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(CapturedRecord {
                name: span.metadata().name().to_owned(),
                fields: collector.fields,
            });
        let raw = self.next_id.fetch_add(1, Ordering::SeqCst);
        Id::from_u64(raw.max(1))
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut collector = FieldCollector::default();
        event.record(&mut collector);
        let message = collector
            .fields
            .get("message")
            .cloned()
            .unwrap_or_else(|| event.metadata().name().to_owned());
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(CapturedRecord {
                name: message,
                fields: collector.fields,
            });
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}
