//! Deterministic ready-future poller, fixture builders, and `tracing` span/event capture harness for [`super`] unit tests.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, SettledOutputSlot, SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey, build_execution_stage_idempotency_key,
    build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapper, SecretWrapperConstructorParams, build_keyed_digest,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use idempotency_store_port::call::{
    IdempotencyStoreRegisteredMember, SharedIdempotencyStorePort, build_idempotency_store_call_deps,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyStoreDeclaration, IdempotencyStoreIdentifier,
    IdempotencyStoreOutputForm, InputFingerprintRecord, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm, MultiUseOutputCustodyMode,
    OutcomeOutputSlotDeclaration, SingleOutputOutcomeFormParams, SingleSlotInputFingerprintParams,
    SingleUseCustodySlot, SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm,
    SingleUseCustodyValue, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
    build_idempotency_store_declaration,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, ResumedInFlightStage, SettledOutputSlotClaimEntry,
    SettledOutputSlotStatus, SettledStageReplay, StageLeaseRenewedResponse, StageResumeDecision,
    StageResumedOrReplayResponse,
};
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};

use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreIdentifier, CredentialStoreStagePlanParams,
    SingleSlotOperationPlan, SingleSlotStagePlanParamsOverrides, WrappingKeySlotId,
    WrappingKeyWidthClass, build_credential_store_declaration, build_single_slot_stage_plan_params,
};
use crate::port::{
    CredentialStoreSlotInspectReturn, CredentialStoreSlotInspection,
    CredentialStoreSlotInspectionParams, CredentialStoreSlotObservation,
};

use super::interface::{
    CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX, CredentialStoreReconcileDeps,
    CredentialStoreReconcileParams, FingerprintRecordSetupReturn, PolledReadyReturn,
    SharedCredentialStorePort, SingleUseCustodySlotSetupReturn, SingleUseWrapperSetupReturn,
    StoreOutputSetupReturn,
};
pub(super) use super::interface::{FinalizeParamsAndKey, ReconcileUnitTestReturn};
use super::mock::{
    CredentialStoreReconcileDepsOverrides, CredentialStoreReconcileMemberOverrides,
    CredentialStoreReconcileParamsOverrides, build_credential_store_reconcile_deps,
    build_credential_store_reconcile_member, build_credential_store_reconcile_params,
};
pub(super) use super::test_scripted_ports::{
    CorruptedIdempotencyStoreFaultProbe, ScriptedCredentialStorePort, advance_substitute_clock,
    inspect_substitute_snapshot, invoke_resume_on_substitute, make_offline_substitute,
    make_substitute, seed_in_flight_stage, seed_lapsed_stage, seed_settled_output_products_stage,
    transition_substitute_state,
};

pub(super) fn poll_ready<F: Future>(future: F) -> PolledReadyReturn<F::Output> {
    let mut pinned = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(value) => Ok(value),
        Poll::Pending => Err(String::from(
            "expected deterministic future to resolve immediately",
        )),
    }
}

pub(super) fn make_deps(
    credential_member_id: CredentialStoreIdentifier,
    credential_declaration: CredentialStoreDeclaration,
    credential_port: SharedCredentialStorePort,
    store_identifier: IdempotencyStoreIdentifier,
    store_declaration: IdempotencyStoreDeclaration,
    store_port: SharedIdempotencyStorePort,
) -> CredentialStoreReconcileDeps {
    let mut credential_store_members = BTreeMap::new();
    credential_store_members.insert(
        credential_member_id,
        build_credential_store_reconcile_member(
            credential_port,
            CredentialStoreReconcileMemberOverrides {
                declaration: Some(credential_declaration),
            },
        ),
    );
    let mut store_members = BTreeMap::new();
    store_members.insert(
        store_identifier,
        IdempotencyStoreRegisteredMember {
            declaration: store_declaration,
            port: store_port,
        },
    );
    build_credential_store_reconcile_deps(CredentialStoreReconcileDepsOverrides {
        credential_store_members: Some(credential_store_members),
        idempotency_store_deps: Some(build_idempotency_store_call_deps(
            idempotency_store_port::call::IdempotencyStoreCallDepsOverrides {
                members: Some(store_members),
            },
        )),
    })
}

pub(super) fn make_default_deps(
    credential_port: SharedCredentialStorePort,
    store_port: SharedIdempotencyStorePort,
) -> CredentialStoreReconcileDeps {
    make_deps(
        CredentialStoreIdentifier::MacosKeychain,
        build_credential_store_declaration(Default::default()),
        credential_port,
        IdempotencyStoreIdentifier::Redb,
        build_idempotency_store_declaration(Default::default()),
        store_port,
    )
}

pub(super) fn make_absent_inspections(
    params: &CredentialStoreReconcileParams,
    fencing_token: FencingToken,
    count: usize,
) -> Vec<CredentialStoreSlotInspectReturn> {
    let mut results = Vec::with_capacity(count);
    for _ in 0..count {
        results.push(Ok(CredentialStoreSlotInspection::new(
            CredentialStoreSlotInspectionParams {
                member_identifier: CredentialStoreIdentifier::MacosKeychain,
                holder_principal: params.stage_plan_params.holder_principal().clone(),
                target_slot_id: params.stage_plan_params.primary_target_slot_id(),
                fencing_token,
                observation: CredentialStoreSlotObservation::Absent,
            },
        )));
    }
    results
}

pub(super) fn make_finalize_params_and_key(
    target_slot_id: WrappingKeySlotId,
) -> FinalizeParamsAndKey {
    let stage_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
            ..Default::default()
        },
    );
    let params = build_credential_store_reconcile_params(CredentialStoreReconcileParamsOverrides {
        stage_plan_params: Some(CredentialStoreStagePlanParams::new_single_slot(
            build_single_slot_stage_plan_params(SingleSlotStagePlanParamsOverrides {
                execution_scope: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                operation: Some(SingleSlotOperationPlan::FinalizeWrappingKey {
                    target_slot_id,
                    expected_width: WrappingKeyWidthClass::Bits256,
                }),
                admits_crash_repetition: Some(true),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    FinalizeParamsAndKey { params, stage_key }
}

pub(super) fn make_wrapping_key_single_use(
    width: WrappingKeyWidthClass,
    fill_byte: u8,
) -> SingleUseWrapperSetupReturn {
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: width.secret_form_descriptor(),
        secret_bytes: vec![fill_byte; width.declared_byte_length()],
    })?;
    let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: width.single_use_form_descriptor(),
        material: SingleUseMaterial::Secret(secret),
    })?;
    Ok(wrapper)
}

pub(super) fn make_raw_custody_slot(
    slot_index: u16,
    width: WrappingKeyWidthClass,
    fill_byte: u8,
) -> SingleUseCustodySlotSetupReturn {
    let wrapper = make_wrapping_key_single_use(width, fill_byte)?;
    let slot = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
        slot_index,
        slot_form: SingleUseCustodySlotForm::RawWrapper(width.single_use_form_descriptor()),
        value: SingleUseCustodyValue::RawWrapper(wrapper),
    })
    .map_err(|rejected| rejected.reason().clone())?;
    Ok(slot)
}

pub(super) fn make_fingerprint_record() -> FingerprintRecordSetupReturn {
    let slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0,
        slot_form: InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 64,
        },
        slot_digest: build_keyed_digest(Default::default()),
    })?;
    Ok(InputFingerprintRecord::from_single_slot(
        SingleSlotInputFingerprintParams {
            composite_fingerprint: build_input_fingerprint(Default::default()),
            slot,
        },
    ))
}

pub(super) fn expected_public_outcome_form() -> IdempotencyOutcomeRecordForm {
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version: SettlementOutcomeRecordVersion::V1,
        output_slot: public_multi_use_slot_decl(),
    })
}

pub(super) fn custodied_input_slots_for(
    params: &CredentialStoreReconcileParams,
) -> Vec<SingleUseCustodySlotForm> {
    if params
        .stage_plan_params
        .operation_kind()
        .consumes_single_use_wrapping_key()
    {
        vec![SingleUseCustodySlotForm::RawWrapper(
            params
                .stage_plan_params
                .expected_width()
                .single_use_form_descriptor(),
        )]
    } else {
        Vec::new()
    }
}

pub(super) fn public_multi_use_slot_decl() -> OutcomeOutputSlotDeclaration {
    OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    })
}

pub(super) fn make_corrupted_renewed_output(
    namespace: &IdempotencyNamespace,
    stage_key: StageIdempotencyKey,
    active_fencing_token: FencingToken,
    renewed_at_unix_millis: u64,
) -> IdempotencyStoreOutput {
    IdempotencyStoreOutput::StageLeaseRenewed(Box::new(StageLeaseRenewedResponse {
        output_form: IdempotencyStoreOutputForm::StageLeaseRenewed {
            namespace: namespace.clone(),
            scope_kind: stage_key.scope_kind(),
        },
        stage_key,
        active_fencing_token,
        renewed_at_unix_millis,
        lease_expires_at_unix_millis: renewed_at_unix_millis.saturating_add(5_000),
    }))
}

pub(super) fn make_corrupted_resumed_response(
    params: &CredentialStoreReconcileParams,
    stage_key: StageIdempotencyKey,
    previous_lapsed_token: FencingToken,
    active_fencing_token: FencingToken,
    granted_at_unix_millis: u64,
    in_flight_custody_slots: Vec<SingleUseCustodySlot>,
) -> StoreOutputSetupReturn {
    let output_form = IdempotencyStoreOutputForm::StageResumedOrReplay {
        namespace: params
            .idempotency_store_params
            .plan_params
            .namespace()
            .clone(),
        scope_kind: stage_key.scope_kind(),
        custodied_input_slots: custodied_input_slots_for(params),
        expected_outcome_form: expected_public_outcome_form(),
    };
    Ok(IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
        StageResumedOrReplayResponse {
            output_form,
            decision: StageResumeDecision::ReclaimedInFlight(Box::new(ResumedInFlightStage {
                stage_key,
                active_fencing_token,
                previous_lapsed_token,
                granted_at_unix_millis,
                lease_expires_at_unix_millis: granted_at_unix_millis.saturating_add(5_000),
                recorded_fingerprint: make_fingerprint_record()?,
                recorded_deduplication: None,
                in_flight_custody_slots,
            })),
        },
    )))
}

pub(super) fn make_corrupted_settled_replay_response(
    params: &CredentialStoreReconcileParams,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    settled_at_unix_millis: u64,
    retention_expires_at_unix_millis: u64,
    output_slot: OutcomeOutputSlotDeclaration,
    encoded_bytes: Vec<u8>,
) -> StoreOutputSetupReturn {
    let namespace = params.idempotency_store_params.plan_params.namespace();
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
            namespace: namespace.clone(),
            stage_key,
            input_fingerprint: build_input_fingerprint(Default::default()),
            deduplication_identity: None,
            envelope,
            output_slot_declarations: vec![output_slot],
        })?;
    let output_form = IdempotencyStoreOutputForm::StageResumedOrReplay {
        namespace: namespace.clone(),
        scope_kind: stage_key.scope_kind(),
        custodied_input_slots: custodied_input_slots_for(params),
        expected_outcome_form: expected_public_outcome_form(),
    };
    Ok(IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
        StageResumedOrReplayResponse {
            output_form,
            decision: StageResumeDecision::SettledReplay(Box::new(SettledStageReplay {
                outcome_record,
                retention_expires_at_unix_millis,
                output_slot_statuses: vec![SettledOutputSlotClaimEntry {
                    declaration: output_slot,
                    status: SettledOutputSlotStatus::MultiUseAvailable,
                }],
            })),
        },
    )))
}

#[derive(Clone, Debug, Default)]
pub(super) struct CapturedTraceRecord {
    pub(super) name: String,
    pub(super) fields: BTreeMap<String, String>,
}

#[derive(Clone, Default)]
pub(super) struct TraceCapture {
    pub(super) spans: Arc<Mutex<Vec<CapturedTraceRecord>>>,
    pub(super) events: Arc<Mutex<Vec<CapturedTraceRecord>>>,
    next_id: Arc<AtomicU64>,
}

struct FieldRecorder {
    fields: BTreeMap<String, String>,
}

impl Visit for FieldRecorder {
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

fn ensure_idle_interest_subscriber() {
    static IDLE_SUBSCRIBER: OnceLock<()> = OnceLock::new();
    IDLE_SUBSCRIBER.get_or_init(|| {
        let _ = tracing::subscriber::set_global_default(IdleInterestSubscriber);
        tracing::callsite::rebuild_interest_cache();
    });
}

pub(super) fn with_trace_capture(run: impl FnOnce()) -> TraceCapture {
    ensure_idle_interest_subscriber();
    let capture = TraceCapture::default();
    tracing::subscriber::with_default(capture.clone(), || {
        tracing::callsite::rebuild_interest_cache();
        run();
    });
    capture
}

impl Subscriber for TraceCapture {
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
        let mut recorder = FieldRecorder {
            fields: BTreeMap::new(),
        };
        span.record(&mut recorder);
        if let Ok(mut spans) = self.spans.lock() {
            spans.push(CapturedTraceRecord {
                name: span.metadata().name().to_owned(),
                fields: recorder.fields,
            });
        }
        let raw = self
            .next_id
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        Id::from_u64(raw)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut recorder = FieldRecorder {
            fields: BTreeMap::new(),
        };
        event.record(&mut recorder);
        if let Ok(mut events) = self.events.lock() {
            events.push(CapturedTraceRecord {
                name: event.metadata().name().to_owned(),
                fields: recorder.fields,
            });
        }
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}
