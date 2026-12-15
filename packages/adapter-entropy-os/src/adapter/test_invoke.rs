//! Unit tests proving `<OsEntropyAdapter as IEntropyPort>::invoke` receipt-form acceptance (`BRANCH-INVOKE-RECEIPT-FORM-REFUSAL`), malformed-receipt refusal (`BRANCH-INVOKE-MALFORMED-REQUEST-RECEIPT`), and scoped `tracing` telemetry subscriber fixtures.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use entropy_port::declaration::{
    ENTROPY_REQUEST_ENCODING_TAG, EntropyDeclarationError, EntropyInputOverrides,
    EntropyPlanParamsOverrides, EntropyRequestFormDescriptor,
    EntropyRequestFormDescriptorOverrides, build_entropy_input, build_entropy_plan_params,
    build_entropy_request_form_descriptor, wrap_malformed_entropy_request_product,
};
use entropy_port::error::{
    EntropyCauseKind, EntropyDisposition, EntropyError, EntropyMemberSourceParamsOverrides,
    EntropyRefusalDetail, EntropyRefusalParamsOverrides, EntropySlot,
    build_entropy_member_source_params, build_entropy_refusal_params,
};
use entropy_port::port::{
    EntropyInvocationEnvelope, EntropyPortParams, EntropyPortParamsOverrides, EntropyPortPayload,
    EntropyPortPayloadOverrides, IEntropyPort, build_entropy_port_params,
    build_entropy_port_payload,
};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

use crate::declaration::{
    OsEntropyDeclarationConstructorParamsOverrides, build_os_entropy_declaration,
};
use crate::error::OsEntropyError;

use super::interface::{OS_ENTROPY_INVOKE_SPAN_NAME, OsEntropyAdapter};
use super::test::poll_future_to_completion;

#[derive(Clone, Debug, Default)]
pub(super) struct TelemetryFieldVisitor {
    pub(super) str_fields: BTreeMap<String, String>,
    pub(super) u64_fields: BTreeMap<String, u64>,
    pub(super) formatted_fields: BTreeMap<String, String>,
}

impl Visit for TelemetryFieldVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.str_fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.u64_fields.insert(field.name().to_owned(), value);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.formatted_fields
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

#[derive(Clone, Debug)]
pub(super) struct RecordedSpan {
    pub(super) name: String,
    pub(super) level: Level,
    pub(super) fields: TelemetryFieldVisitor,
    pub(super) enter_count: usize,
    pub(super) exit_count: usize,
}

#[derive(Clone, Debug)]
pub(super) struct RecordedEvent {
    pub(super) level: Level,
    pub(super) parent_span_id: Option<u64>,
    pub(super) fields: TelemetryFieldVisitor,
}

#[derive(Default)]
pub(super) struct AdapterTelemetrySubscriber {
    next_id: AtomicU64,
    pub(super) spans: Mutex<BTreeMap<u64, RecordedSpan>>,
    pub(super) active_stack: Mutex<Vec<u64>>,
    pub(super) events: Mutex<Vec<RecordedEvent>>,
}

impl AdapterTelemetrySubscriber {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            spans: Mutex::new(BTreeMap::new()),
            active_stack: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
        })
    }
}

impl Subscriber for AdapterTelemetrySubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let mut visitor = TelemetryFieldVisitor::default();
        span.record(&mut visitor);
        self.spans.lock().expect("spans mutex not poisoned").insert(
            id,
            RecordedSpan {
                name: span.metadata().name().to_owned(),
                level: *span.metadata().level(),
                fields: visitor,
                enter_count: 0,
                exit_count: 0,
            },
        );
        Id::from_u64(id)
    }

    fn record(&self, span: &Id, values: &Record<'_>) {
        if let Some(entry) = self
            .spans
            .lock()
            .expect("spans mutex not poisoned")
            .get_mut(&span.into_u64())
        {
            values.record(&mut entry.fields);
        }
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let parent_span_id = if let Some(explicit) = event.parent() {
            Some(explicit.into_u64())
        } else if event.is_contextual() {
            self.active_stack
                .lock()
                .expect("active_stack mutex not poisoned")
                .last()
                .copied()
        } else {
            None
        };
        let mut visitor = TelemetryFieldVisitor::default();
        event.record(&mut visitor);
        self.events
            .lock()
            .expect("events mutex not poisoned")
            .push(RecordedEvent {
                level: *event.metadata().level(),
                parent_span_id,
                fields: visitor,
            });
    }

    fn enter(&self, span: &Id) {
        let raw_id = span.into_u64();
        if let Some(entry) = self
            .spans
            .lock()
            .expect("spans mutex not poisoned")
            .get_mut(&raw_id)
        {
            entry.enter_count = entry.enter_count.saturating_add(1);
        }
        self.active_stack
            .lock()
            .expect("active_stack mutex not poisoned")
            .push(raw_id);
    }

    fn exit(&self, span: &Id) {
        let raw_id = span.into_u64();
        if let Some(entry) = self
            .spans
            .lock()
            .expect("spans mutex not poisoned")
            .get_mut(&raw_id)
        {
            entry.exit_count = entry.exit_count.saturating_add(1);
        }
        let popped = self
            .active_stack
            .lock()
            .expect("active_stack mutex not poisoned")
            .pop();
        assert_eq!(popped, Some(raw_id));
    }
}

/// Covers: CR-05, BRANCH-INVOKE-RECEIPT-FORM-REFUSAL
/// Contract: <OsEntropyAdapter as IEntropyPort>::invoke checks accept_entropy first inside the "entropy_port.os.invoke" span before decode_receipt or any OS CSPRNG read, returning ValueRefusal ReceiptFormRefusal(Request), emitting structured refusal and handle_scope.allowed_draw_bounds bound-reached WARN events, and dropping the span guard before returning the ready future.
/// Arrange: 32..=64 InjectedFailure OsEntropyAdapter, StageExecution StageIdempotencyKey (0xAA correlation_id, 0xBB stage_identity_digest), and table cases covering out-of-scope 16-byte width, zero plan width, 4097 plan width, and in-scope 32-vs-48 cross-slot mismatch (each carrying a corrupt tag byte to prove decode_receipt is not reached).
/// Act: invoke the adapter inside AdapterTelemetrySubscriber, verify the active span stack is already empty before polling, and poll the returned EntropyCallFuture to completion.
/// Assert: every case resolves to whole ValueRefusal ReceiptFormRefusal { expected_slot: Request } with None member source, records one "entropy_port.os.invoke" INFO span with lowercase-hex (run_key, stage_id) and member_id "os" entered and exited once synchronously, emits the structured WARN refusal event, and emits the setting="handle_scope.allowed_draw_bounds" bound-violation WARN event strictly when plan or request width lies outside 32..=64.
#[test]
fn invoke_refuses_unaccepted_receipt_forms_before_decode_or_csprng_and_emits_bound_telemetry() {
    // Arrange
    let declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides::default());
    let adapter = OsEntropyAdapter::new_injected_failure_for_test(declaration, 99);
    let port_handle: &dyn IEntropyPort = &adapter;
    let idempotency_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            correlation_id: Some([0xAA_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0xBB_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            ..Default::default()
        });
    let expected_error = EntropyError::from_refusal_detail(build_entropy_refusal_params(
        EntropyRefusalParamsOverrides {
            disposition: Some(EntropyDisposition::ValueRefusal),
            detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
                expected_slot: EntropySlot::Request,
            }),
        },
    ));
    let cases = [
        (
            "BRANCH-INVOKE-RECEIPT-FORM-REFUSAL:outside-handle-scope-16",
            16_usize,
            EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: 16,
            },
            true,
        ),
        (
            "BRANCH-INVOKE-RECEIPT-FORM-REFUSAL:zero-plan-width",
            0_usize,
            EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: 32,
            },
            true,
        ),
        (
            "BRANCH-INVOKE-RECEIPT-FORM-REFUSAL:exceeds-ceiling-4097",
            4097_usize,
            EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: 32,
            },
            true,
        ),
        (
            "BRANCH-INVOKE-RECEIPT-FORM-REFUSAL:in-scope-cross-slot-mismatch",
            32_usize,
            EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: 48,
            },
            false,
        ),
    ];

    for (case_name, plan_width, request_form, expects_bound_event) in cases {
        let params = build_entropy_port_params(EntropyPortParamsOverrides {
            plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
                draw_byte_length: Some(plan_width),
            })),
        });
        let corrupt_unreached_request =
            wrap_malformed_entropy_request_product(request_form, vec![0xFF_u8, 1, 0, 0, 0, 0]);
        let payload = build_entropy_port_payload(EntropyPortPayloadOverrides {
            idempotency_key: Some(idempotency_key),
            envelope: Some(EntropyInvocationEnvelope::Fresh(build_entropy_input(
                EntropyInputOverrides {
                    request: Some(corrupt_unreached_request),
                },
            ))),
        });
        let subscriber = AdapterTelemetrySubscriber::new();

        // Act
        let (stack_empty_before_poll, outcome) =
            tracing::subscriber::with_default(subscriber.clone(), || {
                let future = port_handle.invoke(params, payload);
                let stack_empty = subscriber
                    .active_stack
                    .lock()
                    .expect("active_stack mutex not poisoned")
                    .is_empty();
                let polled = poll_future_to_completion(future);
                (stack_empty, polled)
            });

        // Assert
        assert!(stack_empty_before_poll, "{case_name}");
        let actual_error = outcome.expect_err(case_name);
        assert_eq!(actual_error, expected_error, "{case_name}");
        assert_eq!(
            OsEntropyError::recover_from_entropy_error(&actual_error),
            None,
            "{case_name}"
        );

        let spans = subscriber.spans.lock().expect("spans mutex not poisoned");
        assert_eq!(spans.len(), 1, "{case_name}");
        let (&span_id, span) = spans.iter().next().expect("recorded invoke span");
        assert_eq!(span.name, OS_ENTROPY_INVOKE_SPAN_NAME, "{case_name}");
        assert_eq!(span.level, Level::INFO, "{case_name}");
        assert_eq!(span.enter_count, 1, "{case_name}");
        assert_eq!(span.exit_count, 1, "{case_name}");
        let expected_run_key = "aa".repeat(CORRELATION_ID_BYTE_LENGTH);
        let expected_stage_id = format!(
            "stage_execution:{}",
            "bb".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH)
        );
        assert_eq!(
            span.fields.str_fields.get("run_key").map(String::as_str),
            Some(expected_run_key.as_str()),
            "{case_name}"
        );
        assert_eq!(
            span.fields.str_fields.get("stage_id").map(String::as_str),
            Some(expected_stage_id.as_str()),
            "{case_name}"
        );
        assert_eq!(
            span.fields.str_fields.get("member_id").map(String::as_str),
            Some("os"),
            "{case_name}"
        );

        let events = subscriber.events.lock().expect("events mutex not poisoned");
        let expected_event_count = if expects_bound_event { 2 } else { 1 };
        assert_eq!(events.len(), expected_event_count, "{case_name}");
        for event in events.iter() {
            assert_eq!(event.level, Level::WARN, "{case_name}");
            assert_eq!(event.parent_span_id, Some(span_id), "{case_name}");
            assert!(
                event.fields.u64_fields.contains_key("duration_micros"),
                "{case_name}"
            );
        }
        if expects_bound_event {
            assert_eq!(
                events[0]
                    .fields
                    .str_fields
                    .get("setting")
                    .map(String::as_str),
                Some("handle_scope.allowed_draw_bounds"),
                "{case_name}"
            );
        }
        let refusal_event = events.last().expect("refusal warn event");
        assert_eq!(
            refusal_event
                .fields
                .str_fields
                .get("disposition")
                .map(String::as_str),
            Some("value_refusal"),
            "{case_name}"
        );
        assert_eq!(
            refusal_event
                .fields
                .str_fields
                .get("cause_kind")
                .map(String::as_str),
            Some("refusal_detail"),
            "{case_name}"
        );
        assert_eq!(
            refusal_event
                .fields
                .str_fields
                .get("refusal_detail")
                .map(String::as_str),
            Some("receipt_form_refusal"),
            "{case_name}"
        );
        assert_eq!(
            refusal_event
                .fields
                .str_fields
                .get("expected_slot")
                .map(String::as_str),
            Some("request"),
            "{case_name}"
        );
        assert_eq!(
            refusal_event
                .fields
                .formatted_fields
                .get("request_form")
                .map(String::as_str),
            Some(request_form.to_string().as_str()),
            "{case_name}"
        );
    }
} // invoke_refuses_unaccepted_receipt_forms_before_decode_or_csprng_and_emits_bound_telemetry

pub(super) struct ExpectedMemberWarnCase {
    pub(super) expected_outer: EntropyError,
    pub(super) expected_member: OsEntropyError,
    pub(super) disposition: &'static str,
    pub(super) member_error_kind: &'static str,
    pub(super) request_form: EntropyRequestFormDescriptor,
}

pub(super) fn invoke_and_assert_member_error_warn(
    adapter: &OsEntropyAdapter,
    params: EntropyPortParams,
    payload: EntropyPortPayload,
    expected: &ExpectedMemberWarnCase,
) {
    let subscriber = AdapterTelemetrySubscriber::new();
    let (stack_empty_before_poll, outcome) =
        tracing::subscriber::with_default(subscriber.clone(), || {
            let future = adapter.invoke(params, payload);
            let stack_empty = subscriber
                .active_stack
                .lock()
                .expect("active_stack mutex not poisoned")
                .is_empty();
            (stack_empty, poll_future_to_completion(future))
        });

    assert!(stack_empty_before_poll);
    let actual_error = outcome.expect_err("member-error invoke path must return Err");
    assert_eq!(actual_error, expected.expected_outer);
    assert_eq!(actual_error.cause_kind(), EntropyCauseKind::MemberSource);
    assert_eq!(
        OsEntropyError::recover_from_entropy_error(&actual_error),
        Some(&expected.expected_member)
    );

    let spans = subscriber.spans.lock().expect("spans mutex not poisoned");
    assert_eq!(spans.len(), 1);
    let (&span_id, span) = spans.iter().next().expect("recorded invoke span");
    assert_eq!(span.name, OS_ENTROPY_INVOKE_SPAN_NAME);
    assert_eq!(span.level, Level::INFO);
    assert_eq!(span.enter_count, 1);
    assert_eq!(span.exit_count, 1);

    let events = subscriber.events.lock().expect("events mutex not poisoned");
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.level, Level::WARN);
    assert_eq!(event.parent_span_id, Some(span_id));
    assert!(event.fields.u64_fields.contains_key("duration_micros"));
    assert_eq!(
        event
            .fields
            .str_fields
            .get("disposition")
            .map(String::as_str),
        Some(expected.disposition)
    );
    assert_eq!(
        event
            .fields
            .str_fields
            .get("cause_kind")
            .map(String::as_str),
        Some("member_source")
    );
    assert_eq!(
        event
            .fields
            .str_fields
            .get("member_error_kind")
            .map(String::as_str),
        Some(expected.member_error_kind)
    );
    assert_eq!(
        event
            .fields
            .formatted_fields
            .get("request_form")
            .map(String::as_str),
        Some(expected.request_form.to_string().as_str())
    );
}

/// Covers: CR-05, BRANCH-INVOKE-MALFORMED-REQUEST-RECEIPT
/// Contract: when accept_entropy admits the slot descriptors and EntropyRequestProduct::decode_receipt rejects a malformed canonical frame, <OsEntropyAdapter as IEntropyPort>::invoke packages OsEntropyError::RequestReceipt under ValueRefusal prior to any OS CSPRNG read, emits a structured WARN event, and drops the span guard synchronously.
/// Arrange: 32..=64 InjectedFailure OsEntropyAdapter, accepted 32-byte EntropyPortParams, and a malformed 32-byte FreshDraw EntropyRequestProduct carrying invalid leading tag 0xFF.
/// Act: invoke the adapter inside AdapterTelemetrySubscriber and poll the returned EntropyCallFuture.
/// Assert: resolves to ValueRefusal EntropyError recovering OsEntropyError::RequestReceipt(InvalidRequestEncodingTag { expected_tag: 0xE0, actual_tag: 0xFF }), with one "entropy_port.os.invoke" span exited before polling and one child WARN event carrying duration_micros, disposition="value_refusal", cause_kind="member_source", member_error_kind="request_receipt", and request_form="entropy_request:fresh_draw:32B".
#[test]
fn invoke_refuses_malformed_request_receipt_before_csprng_with_recoverable_member_error() {
    // Arrange
    let declaration =
        build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides::default());
    let adapter = OsEntropyAdapter::new_injected_failure_for_test(declaration, 73);
    let params = build_entropy_port_params(EntropyPortParamsOverrides::default());
    let request_form =
        build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides::default());
    let malformed_request =
        wrap_malformed_entropy_request_product(request_form, vec![0xFF_u8, 1, 32, 0, 0, 0]);
    let payload = build_entropy_port_payload(EntropyPortPayloadOverrides {
        envelope: Some(EntropyInvocationEnvelope::Fresh(build_entropy_input(
            EntropyInputOverrides {
                request: Some(malformed_request),
            },
        ))),
        ..Default::default()
    });
    let expected_member =
        OsEntropyError::RequestReceipt(EntropyDeclarationError::InvalidRequestEncodingTag {
            expected_tag: ENTROPY_REQUEST_ENCODING_TAG,
            actual_tag: 0xFF_u8,
        });
    let expected_case = ExpectedMemberWarnCase {
        expected_outer: EntropyError::from_member_source(build_entropy_member_source_params(
            expected_member,
            EntropyMemberSourceParamsOverrides {
                disposition: Some(EntropyDisposition::ValueRefusal),
            },
        )),
        expected_member,
        disposition: "value_refusal",
        member_error_kind: "request_receipt",
        request_form,
    };

    // Act
    invoke_and_assert_member_error_warn(&adapter, params, payload, &expected_case);

    // Assert
    assert_eq!(expected_case.expected_member.kind_name(), "request_receipt");
} // invoke_refuses_malformed_request_receipt_before_csprng_with_recoverable_member_error
