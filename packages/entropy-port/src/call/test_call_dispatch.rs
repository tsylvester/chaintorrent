//! Unit tests proving [`super::call_entropy`] dispatch, error fidelity, and scoped `tracing` span and outcome-event telemetry across `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`, `BRANCH-CALL-DISPATCH-MEMBER-SUCCESS@v2`, and `BRANCH-CALL-DISPATCH-MEMBER-ERROR@v2`.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use tracing::Level;

use crate::declaration::{
    EncodeEntropyDrawParamsOverrides, EncodeEntropyRequestParamsOverrides,
    EntropyDeclarationConstructorParamsOverrides, EntropyDrawFormDescriptorOverrides,
    EntropyDrawViewOverrides, EntropyIdentifier, EntropyInputOverrides,
    EntropyOutputFormsOverrides, EntropyOutputOverrides, EntropyPlanParamsOverrides,
    EntropyRequestFormDescriptorOverrides, build_entropy_declaration,
    build_entropy_draw_form_descriptor, build_entropy_draw_product, build_entropy_draw_view,
    build_entropy_input, build_entropy_output, build_entropy_output_forms,
    build_entropy_plan_params, build_entropy_request_form_descriptor,
    build_entropy_request_product,
};
use crate::error::{
    EntropyCauseKind, EntropyDisposition, EntropyError, EntropyMemberSourceParamsOverrides,
    EntropyRefusalDetail, EntropyRefusalParamsOverrides, EntropySlot,
    build_entropy_member_source_params, build_entropy_refusal_params,
};
use crate::port::{
    EntropyInvocationEnvelope, EntropyPortParamsOverrides, EntropyPortPayload,
    EntropyPortPayloadOverrides, build_entropy_port_params, build_entropy_port_payload,
};

use super::call_entropy;
use super::interface::{
    ENTROPY_CALL_SPAN_NAME, EntropyCallDeps, EntropyCallFn, EntropyCallParams, EntropyMemberMap,
};
use super::mock::{
    EntropyCallDepsOverrides, EntropyCallParamsOverrides, build_entropy_call_deps,
    build_entropy_call_params,
};
use super::test::{
    CallTelemetrySubscriber, TestEntropyMemberPort, TestMemberFault, TestMemberRngError,
    poll_future_to_completion,
};

struct ExpectedWarnCallTelemetry {
    label: &'static str,
    error: EntropyError,
    cause_kind: EntropyCauseKind,
    member_source: Option<TestMemberRngError>,
    span_transitions: usize,
    request_draw_byte_length: u64,
    disposition: &'static str,
    refusal_detail: &'static str,
    expected_slot: Option<&'static str>,
}

fn invoke_and_assert_warn_call_telemetry(
    deps: &EntropyCallDeps,
    params: EntropyCallParams,
    payload: EntropyPortPayload,
    subscriber: &Arc<CallTelemetrySubscriber>,
    expected: &ExpectedWarnCallTelemetry,
) {
    // Act
    let outcome = tracing::subscriber::with_default(subscriber.clone(), || {
        poll_future_to_completion(call_entropy(deps, params, payload))
    });

    // Assert
    let label = expected.label;
    let actual_error = outcome.expect_err(label);
    assert_eq!(actual_error, expected.error, "{label}");
    assert_eq!(actual_error.cause_kind(), expected.cause_kind, "{label}");
    assert_eq!(
        actual_error.downcast_member_source::<TestMemberRngError>(),
        expected.member_source.as_ref(),
        "{label}"
    );

    let spans = subscriber.spans.lock().expect("spans mutex not poisoned");
    assert_eq!(spans.len(), 1, "{label}");
    let (&span_id, span) = spans.iter().next().expect("recorded call span");
    assert_eq!(span.name, ENTROPY_CALL_SPAN_NAME, "{label}");
    assert_eq!(span.level, Level::INFO, "{label}");
    assert_eq!(span.enter_count, expected.span_transitions, "{label}");
    assert_eq!(span.exit_count, expected.span_transitions, "{label}");
    let stack_empty = subscriber
        .active_stack
        .lock()
        .expect("active_stack mutex not poisoned")
        .is_empty();
    assert!(stack_empty, "{label}");
    assert!(span.fields.debug_fields.is_empty(), "{label}");

    let events = subscriber.events.lock().expect("events mutex not poisoned");
    assert_eq!(events.len(), 1, "{label}");
    let event = &events[0];
    let event_strs = &event.fields.str_fields;
    let event_u64s = &event.fields.u64_fields;
    assert_eq!(event.level, Level::WARN, "{label}");
    assert_eq!(event.parent_span_id, Some(span_id), "{label}");
    assert!(event_u64s.contains_key("duration_micros"), "{label}");
    assert_eq!(
        event_u64s.get("request_draw_byte_length").copied(),
        Some(expected.request_draw_byte_length),
        "{label}"
    );
    for (field, expected_val) in [
        ("outcome", Some("err")),
        ("request_form", Some("fresh_draw")),
        ("disposition", Some(expected.disposition)),
        ("refusal_detail", Some(expected.refusal_detail)),
        ("expected_slot", expected.expected_slot),
    ] {
        assert_eq!(
            event_strs.get(field).map(String::as_str),
            expected_val,
            "{label}: {field}"
        );
    }
    assert!(event.fields.debug_fields.is_empty(), "{label}");
}

/// Covers: CR-05, BRANCH-CALL-UNSELECTED-IDENTIFIER@v2
/// Contract: when params.identifier is absent from deps.members, call_entropy enters the "entropy_port.call" info span carrying secret-free (run_key, stage_id, member_id) correlation fields, refuses dispatch before any port call with PreEffectFailure UnselectedIdentifier, and emits a secret-free structured warn event carrying duration_micros, closed request form descriptor fields, and canonical disposition/refusal_detail spellings.
/// Arrange: empty EntropyCallDeps, 48-byte Os EntropyCallParams, 48-byte StageExecution EntropyPortPayload with 0xAB correlation_id and 0xCD stage_identity_digest, a scoped CallTelemetrySubscriber, and ExpectedWarnCallTelemetry for PreEffectFailure UnselectedIdentifier { identifier: Os }.
/// Act: evaluate call_entropy inside tracing::subscriber::with_default and poll the returned EntropyCallFuture to completion (dropping the instrumented future inside the subscriber scope).
/// Assert: outcome equals Err(PreEffectFailure, UnselectedIdentifier { identifier: Os }) with RefusalDetail cause_kind and None downcast_member_source, one "entropy_port.call" INFO span is entered and exited twice across single poll and Instrumented drop with empty active span stack, lowercase-hex (run_key, stage_id), member_id "os", and zero Debug fields, and one child WARN event carries outcome "err", duration_micros, request_form "fresh_draw", request_draw_byte_length 48, disposition "pre_effect_failure", refusal_detail "unselected_identifier", no expected_slot, and zero Debug fields.
#[test]
fn call_entropy_refuses_unselected_identifier_and_emits_warn_telemetry_in_span() {
    // Arrange
    let empty_deps =
        build_entropy_call_deps(EntropyMemberMap::new(), EntropyCallDepsOverrides::default());
    let params = build_entropy_call_params(EntropyCallParamsOverrides {
        identifier: Some(EntropyIdentifier::Os),
        plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
            draw_byte_length: Some(48),
        })),
    });
    let idempotency_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            correlation_id: Some([0xAB_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0xCD_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            ..Default::default()
        });
    let payload = build_entropy_port_payload(EntropyPortPayloadOverrides {
        idempotency_key: Some(idempotency_key),
        envelope: Some(EntropyInvocationEnvelope::Fresh(build_entropy_input(
            EntropyInputOverrides {
                request: Some(build_entropy_request_product(
                    EncodeEntropyRequestParamsOverrides {
                        form_descriptor: Some(build_entropy_request_form_descriptor(
                            EntropyRequestFormDescriptorOverrides {
                                draw_byte_length: Some(48),
                            },
                        )),
                        ..Default::default()
                    },
                )),
            },
        ))),
    });
    let subscriber = CallTelemetrySubscriber::new();
    let expected = ExpectedWarnCallTelemetry {
        label: "BRANCH-CALL-UNSELECTED-IDENTIFIER@v2:unselected-os",
        error: EntropyError::from_refusal_detail(build_entropy_refusal_params(
            EntropyRefusalParamsOverrides {
                disposition: Some(EntropyDisposition::PreEffectFailure),
                detail: Some(EntropyRefusalDetail::UnselectedIdentifier {
                    identifier: EntropyIdentifier::Os,
                }),
            },
        )),
        cause_kind: EntropyCauseKind::RefusalDetail,
        member_source: None,
        span_transitions: 2,
        request_draw_byte_length: 48,
        disposition: "pre_effect_failure",
        refusal_detail: "unselected_identifier",
        expected_slot: None,
    };

    // Act
    invoke_and_assert_warn_call_telemetry(&empty_deps, params, payload, &subscriber, &expected);

    // Assert
    let spans = subscriber.spans.lock().expect("spans mutex not poisoned");
    let span = spans.values().next().expect("recorded call span");
    let span_strs = &span.fields.str_fields;
    let expected_run_key = "ab".repeat(CORRELATION_ID_BYTE_LENGTH);
    let expected_stage_id = format!(
        "stage_execution:{}",
        "cd".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH)
    );
    assert_eq!(
        span_strs.get("run_key").map(String::as_str),
        Some(expected_run_key.as_str())
    );
    assert_eq!(
        span_strs.get("stage_id").map(String::as_str),
        Some(expected_stage_id.as_str())
    );
    assert_eq!(span_strs.get("member_id").map(String::as_str), Some("os"));
} // call_entropy_refuses_unselected_identifier_and_emits_warn_telemetry_in_span

/// Covers: CR-05, BRANCH-CALL-DISPATCH-MEMBER-SUCCESS@v2
/// Contract: when params.identifier resolves a registered IEntropyPort member whose invoke returns Ok(output), call_entropy attaches the "entropy_port.call" info span across .await via tracing::Instrument::instrument with zero span guard held across suspension, projects params.plan_params into EntropyPortParams, emits a secret-free structured info event carrying duration_micros and closed request/output form descriptors, and forwards EntropyOutput intact.
/// Arrange: EntropyCallFn bound to call_entropy, a suspending TestEntropyMemberPort (fill_byte 0x7E) registered under Os, 24-byte Os EntropyCallParams, 24-byte InnerFamilyCall EntropyPortPayload with 0x12 correlation_id and 0x34 stage_identity_digest, and a scoped CallTelemetrySubscriber.
/// Act: inside tracing::subscriber::with_default, poll call_entropy once to Poll::Pending (recording span enter/exit counts and active span stack at suspension), poll a second time to Poll::Ready, and drop the instrumented future.
/// Assert: first poll yields Pending with enter_count 1, exit_count 1, and empty active span stack; second poll yields Ready(Ok(expected_output)) with 24-byte EntropyOutputForms and projected 24-byte EntropyPortParams recorded once on the member; one "entropy_port.call" INFO span finishes with enter_count 3, exit_count 3, and empty active span stack across two polls and Instrumented drop, carrying lowercase-hex (run_key, stage_id), member_id "os", and zero Debug fields; and one child INFO event carries outcome "ok", duration_micros, request_form "fresh_draw", request_draw_byte_length 24, output_form "secret_random_bytes", output_draw_byte_length 24, zero Debug fields, and zero raw secret bytes.
#[test]
fn call_entropy_dispatches_selected_member_across_await_and_emits_info_telemetry_in_span() {
    // Arrange
    let call_fn: EntropyCallFn = call_entropy;
    let member_port = Arc::new(TestEntropyMemberPort::new(
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default()),
        0x7E_u8,
        true,
        TestMemberFault::None,
    ));
    let mut members = EntropyMemberMap::new();
    let port_dyn: Arc<dyn crate::port::IEntropyPort> = member_port.clone();
    members.insert(EntropyIdentifier::Os, port_dyn);
    let deps = build_entropy_call_deps(members, EntropyCallDepsOverrides::default());
    let plan_params = build_entropy_plan_params(EntropyPlanParamsOverrides {
        draw_byte_length: Some(24),
    });
    let params = build_entropy_call_params(EntropyCallParamsOverrides {
        identifier: Some(EntropyIdentifier::Os),
        plan_params: Some(plan_params),
    });
    let idempotency_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
            correlation_id: Some([0x12_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x34_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            ..Default::default()
        });
    let payload = build_entropy_port_payload(EntropyPortPayloadOverrides {
        idempotency_key: Some(idempotency_key),
        envelope: Some(EntropyInvocationEnvelope::Fresh(build_entropy_input(
            EntropyInputOverrides {
                request: Some(build_entropy_request_product(
                    EncodeEntropyRequestParamsOverrides {
                        form_descriptor: Some(build_entropy_request_form_descriptor(
                            EntropyRequestFormDescriptorOverrides {
                                draw_byte_length: Some(24),
                            },
                        )),
                        ..Default::default()
                    },
                )),
            },
        ))),
    });
    let subscriber = CallTelemetrySubscriber::new();

    struct SuspensionPollObservation {
        first_was_pending: bool,
        enter_count_at_yield: usize,
        exit_count_at_yield: usize,
        stack_empty_at_yield: bool,
        second_poll: Poll<crate::port::EntropyPortReturn>,
    }

    // Act
    let observation = tracing::subscriber::with_default(subscriber.clone(), || {
        let mut cx = Context::from_waker(Waker::noop());
        let mut future = call_fn(&deps, params, payload);
        let first_was_pending = matches!(future.as_mut().poll(&mut cx), Poll::Pending);
        let (enter_count_at_yield, exit_count_at_yield) = {
            let spans = subscriber.spans.lock().expect("spans mutex not poisoned");
            let span = spans.values().next().expect("recorded call span at yield");
            (span.enter_count, span.exit_count)
        };
        let stack_empty_at_yield = subscriber
            .active_stack
            .lock()
            .expect("active_stack mutex not poisoned")
            .is_empty();
        let second_poll = future.as_mut().poll(&mut cx);
        SuspensionPollObservation {
            first_was_pending,
            enter_count_at_yield,
            exit_count_at_yield,
            stack_empty_at_yield,
            second_poll,
        }
    });

    // Assert
    assert!(observation.first_was_pending);
    assert_eq!(observation.enter_count_at_yield, 1);
    assert_eq!(observation.exit_count_at_yield, 1);
    assert!(observation.stack_empty_at_yield);
    let second_poll = observation.second_poll;
    let expected_draw_form =
        build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
            draw_byte_length: Some(24),
        });
    let expected_output = build_entropy_output(EntropyOutputOverrides {
        random_bytes: Some(build_entropy_draw_product(
            EncodeEntropyDrawParamsOverrides {
                form_descriptor: Some(expected_draw_form),
                view: Some(build_entropy_draw_view(EntropyDrawViewOverrides {
                    random_bytes: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                                declared_byte_length: 24,
                            }),
                            secret_bytes: Some(vec![0x7E_u8; 24]),
                        },
                    )),
                })),
            },
        )),
    });
    assert_eq!(second_poll, Poll::Ready(Ok(expected_output)));
    if let Poll::Ready(Ok(ref actual_output)) = second_poll {
        assert_eq!(
            actual_output.output_forms(),
            build_entropy_output_forms(EntropyOutputFormsOverrides {
                random_bytes: Some(expected_draw_form),
            })
        );
    }
    assert_eq!(member_port.invocation_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        *member_port
            .last_port_params
            .lock()
            .expect("last_port_params mutex not poisoned"),
        Some(build_entropy_port_params(EntropyPortParamsOverrides {
            plan_params: Some(plan_params),
        }))
    );

    let spans = subscriber.spans.lock().expect("spans mutex not poisoned");
    assert_eq!(spans.len(), 1);
    let (&span_id, span) = spans.iter().next().expect("recorded call span");
    assert_eq!(span.name, ENTROPY_CALL_SPAN_NAME);
    assert_eq!(span.level, Level::INFO);
    assert_eq!(span.enter_count, 3);
    assert_eq!(span.exit_count, 3);
    assert!(
        subscriber
            .active_stack
            .lock()
            .expect("active_stack mutex not poisoned")
            .is_empty()
    );
    let span_strs = &span.fields.str_fields;
    let expected_run_key = "12".repeat(CORRELATION_ID_BYTE_LENGTH);
    let expected_stage_id = format!(
        "inner_family_call:{}",
        "34".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH)
    );
    assert_eq!(
        span_strs.get("run_key").map(String::as_str),
        Some(expected_run_key.as_str())
    );
    assert_eq!(
        span_strs.get("stage_id").map(String::as_str),
        Some(expected_stage_id.as_str())
    );
    assert_eq!(span_strs.get("member_id").map(String::as_str), Some("os"));
    assert!(span.fields.debug_fields.is_empty());

    let events = subscriber.events.lock().expect("events mutex not poisoned");
    assert_eq!(events.len(), 1);
    let event = &events[0];
    let event_strs = &event.fields.str_fields;
    let event_u64s = &event.fields.u64_fields;
    assert_eq!(event.level, Level::INFO);
    assert_eq!(event.parent_span_id, Some(span_id));
    assert!(event_u64s.contains_key("duration_micros"));
    for (field, val) in [
        ("outcome", "ok"),
        ("request_form", "fresh_draw"),
        ("output_form", "secret_random_bytes"),
    ] {
        assert_eq!(event_strs.get(field).map(String::as_str), Some(val));
    }
    for (field, expected_len) in [
        ("request_draw_byte_length", 24_u64),
        ("output_draw_byte_length", 24_u64),
    ] {
        assert_eq!(event_u64s.get(field).copied(), Some(expected_len));
    }
    assert!(event.fields.debug_fields.is_empty());
    for recorded_value in event_strs.values() {
        assert!(!recorded_value.contains("~~~~"));
    }
} // call_entropy_dispatches_selected_member_across_await_and_emits_info_telemetry_in_span

struct MemberErrorTelemetryCase {
    fault: TestMemberFault,
    expected: ExpectedWarnCallTelemetry,
}

/// Covers: CR-05, BRANCH-CALL-DISPATCH-MEMBER-ERROR@v2
/// Contract: when the selected IEntropyPort member resolves to Err(error), call_entropy emits a secret-free structured warn event inside the "entropy_port.call" info span carrying duration_micros, closed request form descriptor fields, EntropyDisposition::name, EntropyRefusalDetail::kind_name (or "member_source"), and EntropySlot::name where applicable (never Debug/Display text), and forwards EntropyError intact preserving opaque member-source recovery.
/// Arrange: three-row MemberErrorTelemetryCase table covering PreEffectFailure with opaque TestMemberRngError::OsPoolNotSeeded, ValueRefusal with ReceiptFormRefusal { expected_slot: Request }, and PreEffectFailure with LiveLeaseConflict, paired per row with a suspending TestEntropyMemberPort, 32-byte built EntropyCallParams and EntropyPortPayload, and a fresh scoped CallTelemetrySubscriber.
/// Act: for each row, evaluate call_entropy inside tracing::subscriber::with_default and poll the returned EntropyCallFuture to completion (dropping the instrumented future inside the subscriber scope).
/// Assert: each row resolves to Err equal to expected.error with matching cause_kind and downcast_member_source recovery, records one "entropy_port.call" INFO span (entered and exited 3 times across two polls and Instrumented drop with empty active span stack and zero Debug fields), and records one child WARN event carrying outcome "err", duration_micros, request_form "fresh_draw", request_draw_byte_length 32, expected disposition/refusal_detail/expected_slot spellings, zero Debug fields, and zero member-error Display/Debug text.
#[test]
fn call_entropy_surfaces_member_errors_intact_and_emits_structured_warn_telemetry_in_span() {
    // Arrange
    let cases = [
        MemberErrorTelemetryCase {
            fault: TestMemberFault::FailOnWidthWithSource {
                trigger_width: 32,
                source: TestMemberRngError::OsPoolNotSeeded,
            },
            expected: ExpectedWarnCallTelemetry {
                label: "BRANCH-CALL-DISPATCH-MEMBER-ERROR@v2:opaque-member-source",
                error: EntropyError::from_member_source(build_entropy_member_source_params(
                    TestMemberRngError::OsPoolNotSeeded,
                    EntropyMemberSourceParamsOverrides {
                        disposition: Some(EntropyDisposition::PreEffectFailure),
                    },
                )),
                cause_kind: EntropyCauseKind::MemberSource,
                member_source: Some(TestMemberRngError::OsPoolNotSeeded),
                span_transitions: 3,
                request_draw_byte_length: 32,
                disposition: "pre_effect_failure",
                refusal_detail: "member_source",
                expected_slot: None,
            },
        },
        MemberErrorTelemetryCase {
            fault: TestMemberFault::AlwaysFailWithRefusal {
                disposition: EntropyDisposition::ValueRefusal,
                detail: EntropyRefusalDetail::ReceiptFormRefusal {
                    expected_slot: EntropySlot::Request,
                },
            },
            expected: ExpectedWarnCallTelemetry {
                label: "BRANCH-CALL-DISPATCH-MEMBER-ERROR@v2:receipt-form-refusal-request-slot",
                error: EntropyError::from_refusal_detail(build_entropy_refusal_params(
                    EntropyRefusalParamsOverrides {
                        disposition: Some(EntropyDisposition::ValueRefusal),
                        detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
                            expected_slot: EntropySlot::Request,
                        }),
                    },
                )),
                cause_kind: EntropyCauseKind::RefusalDetail,
                member_source: None,
                span_transitions: 3,
                request_draw_byte_length: 32,
                disposition: "value_refusal",
                refusal_detail: "receipt_form_refusal",
                expected_slot: Some("request"),
            },
        },
        MemberErrorTelemetryCase {
            fault: TestMemberFault::AlwaysFailWithRefusal {
                disposition: EntropyDisposition::PreEffectFailure,
                detail: EntropyRefusalDetail::LiveLeaseConflict,
            },
            expected: ExpectedWarnCallTelemetry {
                label: "BRANCH-CALL-DISPATCH-MEMBER-ERROR@v2:live-lease-conflict-no-slot",
                error: EntropyError::from_refusal_detail(build_entropy_refusal_params(
                    EntropyRefusalParamsOverrides {
                        disposition: Some(EntropyDisposition::PreEffectFailure),
                        detail: Some(EntropyRefusalDetail::LiveLeaseConflict),
                    },
                )),
                cause_kind: EntropyCauseKind::RefusalDetail,
                member_source: None,
                span_transitions: 3,
                request_draw_byte_length: 32,
                disposition: "pre_effect_failure",
                refusal_detail: "live_lease_conflict",
                expected_slot: None,
            },
        },
    ];

    for case in cases {
        let member_port = Arc::new(TestEntropyMemberPort::new(
            build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default()),
            0x44_u8,
            true,
            case.fault,
        ));
        let mut members = EntropyMemberMap::new();
        let port_dyn: Arc<dyn crate::port::IEntropyPort> = member_port.clone();
        members.insert(EntropyIdentifier::Os, port_dyn);
        let deps = build_entropy_call_deps(members, EntropyCallDepsOverrides::default());
        let params = build_entropy_call_params(EntropyCallParamsOverrides::default());
        let payload = build_entropy_port_payload(EntropyPortPayloadOverrides::default());
        let subscriber = CallTelemetrySubscriber::new();

        // Act
        invoke_and_assert_warn_call_telemetry(&deps, params, payload, &subscriber, &case.expected);

        // Assert
        let label = case.expected.label;
        let events = subscriber.events.lock().expect("events mutex not poisoned");
        for value in events[0].fields.str_fields.values() {
            assert!(!value.contains("os entropy pool"), "{label}");
            assert!(!value.contains("OsPoolNotSeeded"), "{label}");
        }
    }
} // call_entropy_surfaces_member_errors_intact_and_emits_structured_warn_telemetry_in_span
