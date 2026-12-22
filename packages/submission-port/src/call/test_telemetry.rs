//! Unit tests and thread-scoped `tracing` subscriber proving span and secret-free outcome telemetry emitted by [`call_submission`] (`LC-13@v2`, `RO-01@v2`, `RO-02`, `XA-11`, `X33@v2`).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    build_execution_stage_idempotency_key,
};
use protocol_products::intent_and_voucher_forms::{
    EvmSignedIntentViewOverrides, MAX_SECP256K1_SIGNATURE_BYTES,
    SignedIntentConstructorParamsOverrides, SignedIntentView, build_evm_signed_intent_view,
    build_signed_intent_product,
};
use tracing::field::{Field, Visit};
use tracing::metadata::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};

use crate::declaration::{
    SponsorshipEnvelopeConstructorParamsOverrides, SponsorshipEnvelopeFormDescriptor,
    SubmissionFinalityMode, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionMemberDeclarationConstructorParamsOverrides, SubmissionOperationKind,
    SubmissionPaymentClassForm, SubmissionPlanParametersConstructorParamsOverrides,
    build_sponsorship_envelope, build_submission_member_declaration,
    build_submission_plan_parameters,
};
use crate::error::{
    PreEffectSubmissionDisposition, SampleSubmissionMemberError,
    SampleSubmissionMemberErrorOverrides, SubmissionError, SubmissionMemberErrorOutcome,
    TypedSubmissionMemberErrorParams, TypedSubmissionRefusal, TypedSubmissionRefusalErrorParams,
    UnselectedIdentifierAttribution, ValueRefusalRecoveryAction,
    build_sample_submission_member_error,
};
use crate::port::{
    ISubmissionPort, SubmissionFreshInputOverrides, SubmissionInvocationEnvelope,
    SubmissionKeyedRequestOverrides, SubmissionOutput, SubmissionPortPayloadOverrides,
    build_submission_fresh_input, build_submission_keyed_request, build_submission_port_payload,
};

use super::test_harness::{TestAdapterBehavior, TestSubmissionAdapter, poll_ready};
use super::{
    SubmissionCallDepsOverrides, SubmissionCallParamsOverrides, build_submission_call_deps,
    build_submission_call_params, call_submission,
};

const MAX_CAPTURED_RECORDS: usize = 256;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct CapturedFields {
    strings: BTreeMap<String, String>,
    u64s: BTreeMap<String, u64>,
    debugs: BTreeMap<String, String>,
}

impl Visit for CapturedFields {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.strings
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.u64s.insert(field.name().to_owned(), value);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.debugs
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

#[derive(Clone, Debug)]
struct CapturedSpan {
    name: String,
    fields: CapturedFields,
}

#[derive(Clone, Debug)]
struct CapturedEvent {
    level: Level,
    enclosing_spans: Vec<String>,
    fields: CapturedFields,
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

#[derive(Clone, Default)]
struct CapturingTracingSubscriber {
    next_id: Arc<AtomicU64>,
    span_names: Arc<Mutex<BTreeMap<u64, String>>>,
    active_spans: Arc<Mutex<Vec<String>>>,
    spans: Arc<Mutex<Vec<CapturedSpan>>>,
    events: Arc<Mutex<Vec<CapturedEvent>>>,
}

impl Subscriber for CapturingTracingSubscriber {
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
        let raw_id = self
            .next_id
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let name = span.metadata().name().to_owned();
        let mut fields = CapturedFields::default();
        span.record(&mut fields);
        let mut names = self
            .span_names
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if names.len() < MAX_CAPTURED_RECORDS {
            names.insert(raw_id, name.clone());
        }
        drop(names);
        let mut spans = self.spans.lock().unwrap_or_else(PoisonError::into_inner);
        if spans.len() < MAX_CAPTURED_RECORDS {
            spans.push(CapturedSpan { name, fields });
        }
        Id::from_u64(raw_id)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut fields = CapturedFields::default();
        event.record(&mut fields);
        let enclosing_spans = self
            .active_spans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        if events.len() < MAX_CAPTURED_RECORDS {
            events.push(CapturedEvent {
                level: *event.metadata().level(),
                enclosing_spans,
                fields,
            });
        }
    }

    fn enter(&self, span: &Id) {
        let name = self
            .span_names
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&span.into_u64())
            .cloned()
            .unwrap_or_default();
        let mut active = self
            .active_spans
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if active.len() < MAX_CAPTURED_RECORDS {
            active.push(name);
        }
    }

    fn exit(&self, _span: &Id) {
        let mut active = self
            .active_spans
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _ = active.pop();
    }
}

static TELEMETRY_CAPTURE_LOCK: Mutex<()> = Mutex::new(());

fn with_captured_telemetry<T>(
    subscriber: &CapturingTracingSubscriber,
    run: impl FnOnce() -> T,
) -> T {
    static TELEMETRY_ANCHOR: OnceLock<()> = OnceLock::new();
    let _guard = TELEMETRY_CAPTURE_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let _ = TELEMETRY_ANCHOR.get_or_init(|| {
        let _ = tracing::subscriber::set_global_default(IdleInterestSubscriber);
        tracing::callsite::rebuild_interest_cache();
    });
    let output = tracing::subscriber::with_default(subscriber.clone(), || {
        tracing::callsite::rebuild_interest_cache();
        run()
    });
    tracing::callsite::rebuild_interest_cache();
    output
}

/// Covers: LC-13@v2, RO-02, XA-11, X33@v2, BRANCH-CALL-DISPATCH-FRESH, BRANCH-CALL-DISPATCH-RESUME-BY-KEY
/// Contract: call_submission wraps synchronous setup and SubmissionPortFuture polling inside a secret-free tracing::info_span! carrying run key, stage identifier, and member identifier as native &str fields without Debug formatting, and emits a structured ok outcome event with monotonic duration_micros inside that span.
/// Arrange: a conforming SelfFunded adapter, an ExecutionStageIdempotencyKey with InnerFamilyCall scope and distinct correlation_id/stage_identity_digest bytes, a Fresh payload with sentinel signature bytes 0x5E, a ResumeByKey QueryReceipt payload, and a scoped CapturingTracingSubscriber.
/// Act: invoke call_submission for Fresh and ResumeByKey under with_captured_telemetry.
/// Assert: both invocations succeed, two submission_port.call spans record native &str run_key, execution_scope, stage_id, operation_kind, and member with zero Debug fields, two ok outcome events emit inside submission_port.call with duration_micros and output_kind/receipt_form, and sentinel signature bytes never appear in telemetry.
#[test]
fn call_submission_records_span_and_success_outcome_telemetry() {
    // Arrange
    let decl = build_submission_member_declaration(Default::default());
    let adapter = TestSubmissionAdapter::new(decl, TestAdapterBehavior::Conforming);
    let port: &dyn ISubmissionPort = &adapter;
    let deps = build_submission_call_deps(
        BTreeMap::from([(SubmissionIdentifier::SelfFunded, port)]),
        SubmissionCallDepsOverrides,
    );
    let key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            correlation_id: Some([0xAB_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0xCD_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            ..Default::default()
        },
    );
    let fresh_params = build_submission_call_params(SubmissionCallParamsOverrides::default());
    let fresh_payload = build_submission_port_payload(SubmissionPortPayloadOverrides {
        idempotency_key: Some(key),
        envelope: Some(SubmissionInvocationEnvelope::Fresh(
            build_submission_fresh_input(SubmissionFreshInputOverrides {
                signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides {
                        view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                            EvmSignedIntentViewOverrides {
                                signature_bytes: Some(vec![0x5E_u8; MAX_SECP256K1_SIGNATURE_BYTES]),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let resume_params = build_submission_call_params(SubmissionCallParamsOverrides {
        plan_params: Some(build_submission_plan_parameters(
            SubmissionPlanParametersConstructorParamsOverrides {
                operation_kind: Some(SubmissionOperationKind::QueryReceipt),
                finality_mode: Some(SubmissionFinalityMode::Resumable),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let resume_payload = build_submission_port_payload(SubmissionPortPayloadOverrides {
        idempotency_key: Some(key),
        fencing_token: Some(None),
        envelope: Some(SubmissionInvocationEnvelope::ResumeByKey(
            build_submission_keyed_request(SubmissionKeyedRequestOverrides::default()),
        )),
        ..Default::default()
    });
    let subscriber = CapturingTracingSubscriber::default();

    // Act
    let (fresh_res, resume_res) = with_captured_telemetry(&subscriber, || {
        let fresh = poll_ready(call_submission(&deps, fresh_params, fresh_payload));
        let resume = poll_ready(call_submission(&deps, resume_params, resume_payload));
        (fresh, resume)
    });

    // Assert
    assert!(matches!(fresh_res, Ok(SubmissionOutput::Receipt(_))));
    assert!(matches!(resume_res, Ok(SubmissionOutput::Receipt(_))));

    let expected_run_key = "ab".repeat(CORRELATION_ID_BYTE_LENGTH);
    let expected_stage_id = "cd".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH);
    let spans = subscriber.spans.lock().expect("spans lock");
    assert_eq!(spans.len(), 2);
    for (span, expected_op, expected_env) in [
        (&spans[0], "submit_intent", "fresh"),
        (&spans[1], "query_receipt", "resume_by_key"),
    ] {
        assert_eq!(span.name, "submission_port.call");
        assert!(span.fields.debugs.is_empty());
        assert_eq!(
            span.fields.strings.get("run_key").map(String::as_str),
            Some(expected_run_key.as_str())
        );
        assert_eq!(
            span.fields
                .strings
                .get("execution_scope")
                .map(String::as_str),
            Some("inner_family_call")
        );
        assert_eq!(
            span.fields.strings.get("stage_id").map(String::as_str),
            Some(expected_stage_id.as_str())
        );
        assert_eq!(
            span.fields
                .strings
                .get("operation_kind")
                .map(String::as_str),
            Some(expected_op)
        );
        assert_eq!(
            span.fields.strings.get("member").map(String::as_str),
            Some("self_funded")
        );
        assert_eq!(
            span.fields.strings.get("envelope_kind").map(String::as_str),
            Some(expected_env)
        );
    }

    let events = subscriber.events.lock().expect("events lock");
    let outcome_events: Vec<_> = events
        .iter()
        .filter(|ev| ev.fields.strings.get("outcome").map(String::as_str) == Some("ok"))
        .collect();
    assert_eq!(outcome_events.len(), 2);
    for (ev, expected_receipt_form) in [
        (outcome_events[0], "submission_receipt_on_chain_commit"),
        (outcome_events[1], "submission_receipt_confirmed_settlement"),
    ] {
        assert_eq!(ev.level, Level::INFO);
        assert!(
            ev.enclosing_spans
                .iter()
                .any(|name| name == "submission_port.call")
        );
        assert!(ev.fields.u64s.contains_key("duration_micros"));
        assert_eq!(
            ev.fields.strings.get("output_kind").map(String::as_str),
            Some("receipt")
        );
        assert_eq!(
            ev.fields.strings.get("receipt_form").map(String::as_str),
            Some(expected_receipt_form)
        );
        assert_eq!(
            ev.fields
                .debugs
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec!["message"]
        );
    }

    let telemetry_dump = format!("{spans:?}{events:?}").to_lowercase();
    assert!(!telemetry_dump.contains("5e5e5e5e"));
} // call_submission_records_span_and_success_outcome_telemetry

/// Covers: LC-13@v2, RO-01@v2, RO-02, XA-11, X33@v2, BRANCH-CALL-UNSELECTED-IDENTIFIER, BRANCH-CALL-DISPATCH-FRESH
/// Contract: call_submission emits secret-free structured err outcome events carrying duration_micros, disposition, recovery_action, cause_kind, and refusal_detail inside submission_port.call for both pre-dispatch and post-dispatch SubmissionError outcomes without leaking opaque member source strings.
/// Arrange: empty SubmissionCallDeps for pre-dispatch UnselectedIdentifier refusal and Relayer bound to AlwaysMemberError for post-dispatch opaque member error, plus a scoped CapturingTracingSubscriber.
/// Act: invoke call_submission for both pre-dispatch and post-dispatch error paths under with_captured_telemetry.
/// Assert: both errors match whole expected SubmissionError values (including downcast SampleSubmissionMemberError and by-value SignedIntentProduct recovery), both calls emit submission_port.call spans with zero Debug fields and err outcome events inside the span carrying exact disposition/recovery_action/cause_kind/refusal_detail and duration_micros, and opaque member label text never appears in telemetry.
#[test]
fn call_submission_records_span_and_error_outcome_telemetry_for_pre_and_post_dispatch_errors() {
    // Arrange
    let empty_deps = build_submission_call_deps(BTreeMap::new(), SubmissionCallDepsOverrides);
    let rel_decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            identifier: Some(SubmissionIdentifier::Relayer),
            funding_mode: Some(SubmissionFundingMode::Sponsored),
            ..Default::default()
        },
    );
    let rel_adapter = TestSubmissionAdapter::new(rel_decl, TestAdapterBehavior::AlwaysMemberError);
    let rel_port: &dyn ISubmissionPort = &rel_adapter;
    let rel_deps = build_submission_call_deps(
        BTreeMap::from([(SubmissionIdentifier::Relayer, rel_port)]),
        SubmissionCallDepsOverrides,
    );
    let pre_params = build_submission_call_params(SubmissionCallParamsOverrides {
        identifier: Some(SubmissionIdentifier::Paymaster),
        ..Default::default()
    });
    let pre_payload = build_submission_port_payload(SubmissionPortPayloadOverrides::default());
    let post_params = build_submission_call_params(SubmissionCallParamsOverrides {
        identifier: Some(SubmissionIdentifier::Relayer),
        plan_params: Some(build_submission_plan_parameters(
            SubmissionPlanParametersConstructorParamsOverrides {
                funding_mode: Some(SubmissionFundingMode::Sponsored),
                payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
                sponsorship_envelope_form: Some(Some(
                    SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                )),
                ..Default::default()
            },
        )),
    });
    let post_payload = build_submission_port_payload(SubmissionPortPayloadOverrides {
        envelope: Some(SubmissionInvocationEnvelope::Fresh(
            build_submission_fresh_input(SubmissionFreshInputOverrides {
                sponsorship_envelope: Some(Some(build_sponsorship_envelope(
                    SponsorshipEnvelopeConstructorParamsOverrides {
                        form_descriptor: Some(
                            SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
                        ),
                        view: None,
                    },
                ))),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let expected_pre_err = SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
        refusal: TypedSubmissionRefusal::UnselectedIdentifier {
            disposition: PreEffectSubmissionDisposition::ValueRefusal,
            identifier: SubmissionIdentifier::Paymaster,
            attribution: UnselectedIdentifierAttribution::Matched,
            unconsumed_signed_intent: Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            )),
        },
    });
    let expected_post_err =
        SubmissionError::from_typed_member_source(TypedSubmissionMemberErrorParams {
            identifier: SubmissionIdentifier::Relayer,
            member_source: Box::new(build_sample_submission_member_error(
                SampleSubmissionMemberErrorOverrides {
                    label: Some("injected-member-failure".to_owned()),
                },
            )),
            outcome: SubmissionMemberErrorOutcome::ValueRefusal {
                recovery_action: ValueRefusalRecoveryAction::InspectMemberDiagnostics,
                unconsumed_signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                )),
            },
        });
    let subscriber = CapturingTracingSubscriber::default();

    // Act
    let (pre_err, post_err) = with_captured_telemetry(&subscriber, || {
        let pre = poll_ready(call_submission(&empty_deps, pre_params, pre_payload))
            .expect_err("unselected identifier must fail");
        let post = poll_ready(call_submission(&rel_deps, post_params, post_payload))
            .expect_err("member error must propagate");
        (pre, post)
    });

    // Assert
    assert_eq!(pre_err, expected_pre_err);
    assert_eq!(
        pre_err.into_unconsumed_signed_intent(),
        Some(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides::default(),
        ))
    );
    assert_eq!(post_err, expected_post_err);
    assert_eq!(
        post_err.downcast_member_source::<SampleSubmissionMemberError>(),
        Some(&build_sample_submission_member_error(
            SampleSubmissionMemberErrorOverrides {
                label: Some("injected-member-failure".to_owned()),
            },
        ))
    );
    assert_eq!(
        post_err.into_unconsumed_signed_intent(),
        Some(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides::default(),
        ))
    );

    let spans = subscriber.spans.lock().expect("spans lock");
    assert_eq!(spans.len(), 2);
    assert_eq!(
        spans[0].fields.strings.get("member").map(String::as_str),
        Some("paymaster")
    );
    assert_eq!(
        spans[1].fields.strings.get("member").map(String::as_str),
        Some("relayer")
    );
    assert!(spans.iter().all(|s| s.fields.debugs.is_empty()));

    let events = subscriber.events.lock().expect("events lock");
    let err_events: Vec<_> = events
        .iter()
        .filter(|ev| ev.fields.strings.get("outcome").map(String::as_str) == Some("err"))
        .collect();
    assert_eq!(err_events.len(), 2);

    let expected_error_fields = [
        (
            err_events[0],
            "value_refusal",
            "correct_input_and_retry",
            "refusal_detail",
            "unselected_identifier",
        ),
        (
            err_events[1],
            "value_refusal",
            "inspect_member_diagnostics",
            "member_source",
            "none",
        ),
    ];
    for (ev, disp, rec, cause, detail) in expected_error_fields {
        assert_eq!(ev.level, Level::WARN);
        assert!(
            ev.enclosing_spans
                .iter()
                .any(|name| name == "submission_port.call")
        );
        assert!(ev.fields.u64s.contains_key("duration_micros"));
        assert_eq!(
            ev.fields.strings.get("disposition").map(String::as_str),
            Some(disp)
        );
        assert_eq!(
            ev.fields.strings.get("recovery_action").map(String::as_str),
            Some(rec)
        );
        assert_eq!(
            ev.fields.strings.get("cause_kind").map(String::as_str),
            Some(cause)
        );
        assert_eq!(
            ev.fields.strings.get("refusal_detail").map(String::as_str),
            Some(detail)
        );
        assert_eq!(
            ev.fields
                .debugs
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec!["message"]
        );
    }

    let telemetry_dump = format!("{spans:?}{events:?}");
    assert!(!telemetry_dump.contains("injected-member-failure"));
} // call_submission_records_span_and_error_outcome_telemetry_for_pre_and_post_dispatch_errors
