//! Unit tests proving `<OsEntropyAdapter as IEntropyPort>::invoke` receipt-form acceptance (`BRANCH-INVOKE-RECEIPT-FORM-REFUSAL@v2`) and shared `telemetry_capture::capture::arm` telemetry verification.

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use entropy_port::declaration::{
    EntropyInputOverrides, EntropyPlanParamsOverrides, EntropyRequestFormDescriptor,
    build_entropy_input, build_entropy_plan_params, wrap_malformed_entropy_request_product,
};
use entropy_port::error::{
    EntropyCauseKind, EntropyDisposition, EntropyError, EntropyRefusalDetail,
    EntropyRefusalParamsOverrides, EntropySlot, build_entropy_refusal_params,
};
use entropy_port::port::{
    EntropyInvocationEnvelope, EntropyPortParams, EntropyPortParamsOverrides, EntropyPortPayload,
    EntropyPortPayloadOverrides, IEntropyPort, build_entropy_port_params,
    build_entropy_port_payload,
};
use telemetry_capture::capture::{ArmCaptureParams, arm};
use tracing::Level;

use crate::declaration::{
    OsEntropyDeclarationConstructorParamsOverrides, build_os_entropy_declaration,
};
use crate::error::OsEntropyError;

use super::interface::{OS_ENTROPY_INVOKE_SPAN_NAME, OsEntropyAdapter};
use super::test::poll_future_to_completion;

pub(super) const ADAPTER_TELEMETRY_TARGET: &str = "adapter_entropy_os::adapter";
pub(super) const ADAPTER_TELEMETRY_MAX_RECORDS: usize = 8;

/// Covers: CR-05@v2, BRANCH-INVOKE-RECEIPT-FORM-REFUSAL@v2
/// Contract: <OsEntropyAdapter as IEntropyPort>::invoke checks accept_entropy first inside the "entropy_port.os.invoke" span before decode_receipt or any OS CSPRNG read, returning ValueRefusal ReceiptFormRefusal(Request), emitting structured refusal and handle_scope.allowed_draw_bounds bound-reached WARN events without duration_micros, and dropping the span guard before returning the ready future.
/// Arrange: 32..=64 InjectedFailure OsEntropyAdapter, StageExecution StageIdempotencyKey (0xAA correlation_id, 0xBB stage_identity_digest), and table cases covering out-of-scope 16-byte width, zero plan width, 4097 plan width, and in-scope 32-vs-48 cross-slot mismatch (each carrying a corrupt tag byte to prove decode_receipt is not reached).
/// Act: arm telemetry_capture::capture::arm against "adapter_entropy_os::adapter", invoke the adapter, snapshot span enter/exit counts before polling, poll the returned EntropyCallFuture to completion, and finish the capture guard.
/// Assert: every case resolves to whole ValueRefusal ReceiptFormRefusal { expected_slot: Request } with None member source, records one "entropy_port.os.invoke" INFO span with lowercase-hex (run_key, stage_id) and member_id "os" entered and exited once synchronously before polling, emits the structured WARN refusal event omitting duration_micros, and emits the setting="handle_scope.allowed_draw_bounds" bound-violation WARN event strictly when plan or request width lies outside 32..=64.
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
            "BRANCH-INVOKE-RECEIPT-FORM-REFUSAL@v2:outside-handle-scope-16",
            16_usize,
            EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: 16,
            },
            true,
        ),
        (
            "BRANCH-INVOKE-RECEIPT-FORM-REFUSAL@v2:zero-plan-width",
            0_usize,
            EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: 32,
            },
            true,
        ),
        (
            "BRANCH-INVOKE-RECEIPT-FORM-REFUSAL@v2:exceeds-ceiling-4097",
            4097_usize,
            EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: 32,
            },
            true,
        ),
        (
            "BRANCH-INVOKE-RECEIPT-FORM-REFUSAL@v2:in-scope-cross-slot-mismatch",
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

        // Act
        let guard = arm(ArmCaptureParams {
            targets: vec![ADAPTER_TELEMETRY_TARGET.to_owned()],
            max_records: ADAPTER_TELEMETRY_MAX_RECORDS,
        });
        let future = port_handle.invoke(params, payload);
        let spans_before_poll = guard.spans();
        let outcome = poll_future_to_completion(future);
        let captured = guard.finish();

        // Assert
        assert_eq!(spans_before_poll.len(), 1, "{case_name}");
        assert_eq!(spans_before_poll[0].enter_count, 1, "{case_name}");
        assert_eq!(spans_before_poll[0].exit_count, 1, "{case_name}");
        let actual_error = outcome.expect_err(case_name);
        assert_eq!(actual_error, expected_error, "{case_name}");
        assert_eq!(
            OsEntropyError::recover_from_entropy_error(&actual_error),
            None,
            "{case_name}"
        );

        assert_eq!(captured.spans.len(), 1, "{case_name}");
        let span = &captured.spans[0];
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
            span.field("run_key"),
            Some(expected_run_key.as_str()),
            "{case_name}"
        );
        assert_eq!(
            span.field("stage_id"),
            Some(expected_stage_id.as_str()),
            "{case_name}"
        );
        assert_eq!(span.field("member_id"), Some("os"), "{case_name}");

        let expected_event_count = if expects_bound_event { 2 } else { 1 };
        assert_eq!(captured.events.len(), expected_event_count, "{case_name}");
        for event in &captured.events {
            assert_eq!(event.level, Level::WARN, "{case_name}");
            assert_eq!(event.parent_span_id, Some(span.id), "{case_name}");
            assert_eq!(event.field("duration_micros"), None, "{case_name}");
        }
        if expects_bound_event {
            assert_eq!(
                captured.events[0].field("setting"),
                Some("handle_scope.allowed_draw_bounds"),
                "{case_name}"
            );
        }
        let refusal_event = captured.events.last().expect("refusal warn event");
        assert_eq!(
            refusal_event.field("disposition"),
            Some("value_refusal"),
            "{case_name}"
        );
        assert_eq!(
            refusal_event.field("cause_kind"),
            Some("refusal_detail"),
            "{case_name}"
        );
        assert_eq!(
            refusal_event.field("refusal_detail"),
            Some("receipt_form_refusal"),
            "{case_name}"
        );
        assert_eq!(
            refusal_event.field("expected_slot"),
            Some("request"),
            "{case_name}"
        );
        assert_eq!(
            refusal_event.field("request_form"),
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
) -> EntropyError {
    let guard = arm(ArmCaptureParams {
        targets: vec![ADAPTER_TELEMETRY_TARGET.to_owned()],
        max_records: ADAPTER_TELEMETRY_MAX_RECORDS,
    });
    let future = adapter.invoke(params, payload);
    let spans_before_poll = guard.spans();
    let outcome = poll_future_to_completion(future);
    let captured = guard.finish();

    assert_eq!(spans_before_poll.len(), 1);
    assert_eq!(spans_before_poll[0].enter_count, 1);
    assert_eq!(spans_before_poll[0].exit_count, 1);
    let actual_error = outcome.expect_err("member-error invoke path must return Err");
    assert_eq!(actual_error, expected.expected_outer);
    assert_eq!(actual_error.cause_kind(), EntropyCauseKind::MemberSource);
    assert_eq!(
        OsEntropyError::recover_from_entropy_error(&actual_error),
        Some(&expected.expected_member)
    );

    assert_eq!(captured.spans.len(), 1);
    let span = &captured.spans[0];
    assert_eq!(span.name, OS_ENTROPY_INVOKE_SPAN_NAME);
    assert_eq!(span.level, Level::INFO);
    assert_eq!(span.enter_count, 1);
    assert_eq!(span.exit_count, 1);

    assert_eq!(captured.events.len(), 1);
    let event = &captured.events[0];
    assert_eq!(event.level, Level::WARN);
    assert_eq!(event.parent_span_id, Some(span.id));
    assert_eq!(event.field("duration_micros"), None);
    assert_eq!(event.field("disposition"), Some(expected.disposition));
    assert_eq!(event.field("cause_kind"), Some("member_source"));
    assert_eq!(
        event.field("member_error_kind"),
        Some(expected.member_error_kind)
    );
    assert_eq!(
        event.field("request_form"),
        Some(expected.request_form.to_string().as_str())
    );
    actual_error
}
