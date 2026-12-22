//! Process-global thread-routing `RecordingSubscriber` unit tests proving structured `WARN` outcome events inside `CLOCK_CALL_SPAN_NAME` across every `call_clock` refusal and error branch.

use std::collections::BTreeMap;

use tracing::Level;

use crate::declaration::{
    ClockDeclarationOverrides, ClockIdentifier, ClockOperationKind, ClockRequestForm,
    ClockTimestampForm, ClockTimestampProductOverrides, ClockTimestampView,
    build_clock_declaration, build_clock_timestamp_product,
    wrap_raw_clock_request_encoding_for_test,
};
use crate::error::{
    ClockDisposition, ClockErrorCause, ClockErrorConstructorParamsOverrides, ClockProductSlot,
    ClockRefusalDetail, SyntheticClockMemberError, SyntheticClockMemberErrorOverrides,
    build_clock_error, build_synthetic_clock_member_error,
};
use crate::port::ClockInvocationEnvelope;

use super::call_clock;
use super::interface::CLOCK_CALL_SPAN_NAME;
use super::mock::{
    CallClockDepsOverrides, CallClockParamsOverrides, CallClockPayloadOverrides,
    WiredClockMemberOverrides, build_call_clock_deps, build_call_clock_params,
    build_call_clock_payload, build_wired_clock_member,
};
use super::test::{ScriptedOutcomeClockPort, TestCohesiveClockPort, poll_future_ready};
use super::test_telemetry::{RecordingSubscriber, with_recording_subscriber};

/// Covers: XA-06, XA-10, BRANCH-CALL-CLOCK-UNSELECTED-IDENTIFIER, BRANCH-CALL-CLOCK-RESUME-BY-KEY-REFUSED, BRANCH-CALL-CLOCK-INPUT-FORM-REFUSED, BRANCH-CALL-CLOCK-PORT-ERROR-PROPAGATED, BRANCH-CALL-CLOCK-OUTPUT-FORM-REFUSED
/// Contract: call_clock emits a secret-free structured WARN event inside CLOCK_CALL_SPAN_NAME across every refusal and port-error branch carrying u64 duration_micros, canonical form descriptors, ClockDisposition::name, ClockRefusalKind::name (or "member_source"), and ClockProductSlot::name.
/// Arrange: six failure scenarios executed under process-global thread-routing RecordingSubscriber capture covering unwired OsClock, ResumeByKey, input-form refusal, propagated MemberSource PreEffectFailure, propagated RefusalDetail LiveLeaseConflict, and divergent output-form refusal on TimestampOutput.
/// Act: execute call_clock inside with_recording_subscriber for each scenario and capture both the returned Err(ClockError) and RecordedTelemetry snapshot.
/// Assert: every scenario returns its exact whole-error ClockError (with opaque SyntheticClockMemberError downcast equality on the member-sourced scenario) and emits exactly one WARN event parented to "clock_port.call" carrying u64 duration_micros, canonical requested_form and output_form descriptors, and exact canonical disposition, refusal_kind, and product_slot spellings without Debug or member Display text.
#[test]
fn call_clock_emits_warn_outcomes_inside_span_for_every_refusal_and_error_branch() {
    // Arrange
    let default_declaration = build_clock_declaration(ClockDeclarationOverrides::default());
    let wired_cohesive_deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(TestCohesiveClockPort::new(
                    default_declaration.clone(),
                    1_700_000_020_000_u64,
                    50_000_u64,
                    5_000_u64,
                    None,
                )),
                WiredClockMemberOverrides {
                    declaration: Some(default_declaration),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    );
    let empty_deps = build_call_clock_deps(BTreeMap::new(), CallClockDepsOverrides::default());
    let scripted_deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(ScriptedOutcomeClockPort::queue([
                    Err(build_clock_error(ClockErrorConstructorParamsOverrides {
                        disposition: Some(ClockDisposition::PreEffectFailure),
                        cause: Some(ClockErrorCause::from_member_error(
                            build_synthetic_clock_member_error(
                                SyntheticClockMemberErrorOverrides {
                                    operation: Some(ClockOperationKind::WallClockSample),
                                    diagnostic_code: Some(909_u32),
                                },
                            ),
                        )),
                    })),
                    Err(build_clock_error(ClockErrorConstructorParamsOverrides {
                        disposition: Some(ClockDisposition::AmbiguousInFlightFailure),
                        cause: Some(ClockErrorCause::RefusalDetail(
                            ClockRefusalDetail::LiveLeaseConflict,
                        )),
                    })),
                    Ok(build_clock_timestamp_product(
                        ClockTimestampProductOverrides {
                            form: Some(ClockTimestampForm::Monotonic),
                            view: Some(ClockTimestampView::Monotonic {
                                monotonic_millis: 33_000_u64,
                            }),
                        },
                    )),
                ])),
                WiredClockMemberOverrides::default(),
            ),
        )]),
        CallClockDepsOverrides::default(),
    );
    let default_params = build_call_clock_params(CallClockParamsOverrides::default());

    let scenarios = [
        (
            "BRANCH-CALL-CLOCK-UNSELECTED-IDENTIFIER",
            &empty_deps,
            default_params,
            build_call_clock_payload(CallClockPayloadOverrides::default()),
            ClockDisposition::ValueRefusal,
            Some(ClockRefusalDetail::UnselectedIdentifier {
                identifier: ClockIdentifier::OsClock,
            }),
            "wall_clock_sample",
            "wall_clock",
            "value_refusal",
            "unselected_identifier",
            "clock_request",
        ),
        (
            "BRANCH-CALL-CLOCK-RESUME-BY-KEY-REFUSED",
            &wired_cohesive_deps,
            default_params,
            build_call_clock_payload(CallClockPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::ResumeByKey),
            }),
            ClockDisposition::ValueRefusal,
            Some(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            }),
            "wall_clock_sample",
            "wall_clock",
            "value_refusal",
            "receipt_form_refusal",
            "clock_request",
        ),
        (
            "BRANCH-CALL-CLOCK-INPUT-FORM-REFUSED",
            &wired_cohesive_deps,
            default_params,
            build_call_clock_payload(CallClockPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(
                    wrap_raw_clock_request_encoding_for_test(
                        ClockRequestForm::MonotonicSample,
                        b"BAD".to_vec(),
                    ),
                )),
            }),
            ClockDisposition::ValueRefusal,
            Some(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::RequestInput,
            }),
            "wall_clock_sample",
            "wall_clock",
            "value_refusal",
            "receipt_form_refusal",
            "clock_request",
        ),
        (
            "BRANCH-CALL-CLOCK-PORT-ERROR-PROPAGATED (MemberSource)",
            &scripted_deps,
            default_params,
            build_call_clock_payload(CallClockPayloadOverrides::default()),
            ClockDisposition::PreEffectFailure,
            None,
            "wall_clock_sample",
            "wall_clock",
            "pre_effect_failure",
            "member_source",
            "clock_request",
        ),
        (
            "BRANCH-CALL-CLOCK-PORT-ERROR-PROPAGATED (RefusalDetail)",
            &scripted_deps,
            default_params,
            build_call_clock_payload(CallClockPayloadOverrides::default()),
            ClockDisposition::AmbiguousInFlightFailure,
            Some(ClockRefusalDetail::LiveLeaseConflict),
            "wall_clock_sample",
            "wall_clock",
            "ambiguous_in_flight_failure",
            "live_lease_conflict",
            "clock_request",
        ),
        (
            "BRANCH-CALL-CLOCK-OUTPUT-FORM-REFUSED",
            &scripted_deps,
            default_params,
            build_call_clock_payload(CallClockPayloadOverrides::default()),
            ClockDisposition::ValueRefusal,
            Some(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot: ClockProductSlot::TimestampOutput,
            }),
            "wall_clock_sample",
            "monotonic",
            "value_refusal",
            "receipt_form_refusal",
            "clock_timestamp",
        ),
    ];

    for (
        case_name,
        deps_ref,
        params,
        payload,
        expected_disp,
        expected_refusal_opt,
        expected_requested_form,
        expected_output_form,
        expected_disposition,
        expected_refusal_kind,
        expected_product_slot,
    ) in scenarios
    {
        let is_member_sourced = expected_refusal_opt.is_none();
        let expected_cause = match expected_refusal_opt {
            Some(detail) => ClockErrorCause::RefusalDetail(detail),
            None => ClockErrorCause::from_member_error(build_synthetic_clock_member_error(
                SyntheticClockMemberErrorOverrides::default(),
            )),
        };
        let expected_error = build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(expected_disp),
            cause: Some(expected_cause),
        });
        // Act
        let (outcome, snap) = with_recording_subscriber(|| {
            let res = poll_future_ready(call_clock(deps_ref, params, payload));
            (res, RecordingSubscriber::current_snapshot())
        });

        // Assert
        let actual_error = outcome.expect_err("failure branch must return Err");
        assert_eq!(actual_error, expected_error, "{case_name}");
        if is_member_sourced {
            assert_eq!(
                actual_error.downcast_member_source::<SyntheticClockMemberError>(),
                Some(&build_synthetic_clock_member_error(
                    SyntheticClockMemberErrorOverrides {
                        operation: Some(ClockOperationKind::WallClockSample),
                        diagnostic_code: Some(909_u32),
                    }
                )),
                "{case_name}"
            );
        }
        let span = snap.spans.get(&1_u64).expect("call_clock span recorded");
        assert_eq!(span.name, CLOCK_CALL_SPAN_NAME, "{case_name}");
        assert_eq!(snap.events.len(), 1_usize, "{case_name}");
        let event = &snap.events[0];
        assert_eq!(event.level, Level::WARN, "{case_name}");
        assert_eq!(event.parent_span_id, Some(1_u64), "{case_name}");
        assert!(
            event.u64_fields.contains_key("duration_micros"),
            "{case_name}"
        );
        assert_eq!(
            event.str_fields.get("requested_form").map(String::as_str),
            Some(expected_requested_form),
            "{case_name}"
        );
        assert_eq!(
            event.str_fields.get("output_form").map(String::as_str),
            Some(expected_output_form),
            "{case_name}"
        );
        assert_eq!(
            event.str_fields.get("disposition").map(String::as_str),
            Some(expected_disposition),
            "{case_name}"
        );
        assert_eq!(
            event.str_fields.get("refusal_kind").map(String::as_str),
            Some(expected_refusal_kind),
            "{case_name}"
        );
        assert_eq!(
            event.str_fields.get("product_slot").map(String::as_str),
            Some(expected_product_slot),
            "{case_name}"
        );
        for value in event.str_fields.values() {
            assert!(!value.contains("909"), "{case_name}");
            assert!(!value.contains("OsClock"), "{case_name}");
        }
    }
} // call_clock_emits_warn_outcomes_inside_span_for_every_refusal_and_error_branch
