//! Direct secret-free zero-duration `tracing` span/event helpers and safe `Send` span-attaching future wrapper for [`super`].

use std::fmt::Write as _;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH;
use ipc_port::error::{IpcError, IpcRefusalDetail};
use tracing::Span;

use crate::error::UnixSocketIpcError;

use super::interface::UNIX_SOCKET_ADAPTER_TRACING_TARGET;

/// Safe `Unpin` future wrapper entering `span` on every `poll` without holding `Entered` across `.await` and with zero `unsafe`.
pub(super) struct SpanFuture<'a, T> {
    span: Span,
    future: Pin<Box<dyn Future<Output = T> + Send + 'a>>,
}

impl<'a, T> SpanFuture<'a, T> {
    pub(super) fn new(span: Span, future: Pin<Box<dyn Future<Output = T> + Send + 'a>>) -> Self {
        Self { span, future }
    }
}

impl<T> Future for SpanFuture<'_, T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let entered = this.span.enter();
        let poll = this.future.as_mut().poll(cx);
        drop(entered);
        poll
    }
}

pub(super) fn format_run_key(correlation_id: &[u8; CORRELATION_ID_BYTE_LENGTH]) -> String {
    let mut out = String::with_capacity(CORRELATION_ID_BYTE_LENGTH.saturating_mul(2));
    for byte in correlation_id {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub(super) fn adapter_operation_span(
    run_key: &str,
    stage_id: &str,
    member_id: &str,
    endpoint_label: &str,
) -> Span {
    tracing::info_span!(
        target: UNIX_SOCKET_ADAPTER_TRACING_TARGET,
        "unix_socket_ipc_operation",
        run_key = %run_key,
        stage_id = %stage_id,
        member_id = %member_id,
        endpoint_label = %endpoint_label,
    )
}

pub(super) fn inner_entropy_call_span(
    run_key: &str,
    stage_id: &str,
    member_id: &str,
    endpoint_label: &str,
) -> Span {
    tracing::info_span!(
        target: UNIX_SOCKET_ADAPTER_TRACING_TARGET,
        "unix_socket_inner_entropy_call",
        run_key = %run_key,
        stage_id = %stage_id,
        member_id = %member_id,
        endpoint_label = %endpoint_label,
    )
}

pub(super) fn emit_setting_event(setting: &'static str) {
    tracing::warn!(
        target: UNIX_SOCKET_ADAPTER_TRACING_TARGET,
        setting = setting,
        "unix socket adapter configured bound or deadline reached",
    );
}

pub(super) fn emit_adapter_error_event(error: &UnixSocketIpcError) {
    let disposition = error.disposition().name();
    let refusal_detail = error.cause_kind().name();
    let failed_capability = error.failed_capability().name();
    let recovery_action = error.recovery_action().name();
    let countered_threat = error.countered_threat().map_or("none", |t| t.name());
    tracing::warn!(
        target: UNIX_SOCKET_ADAPTER_TRACING_TARGET,
        outcome = "err",
        disposition = disposition,
        refusal_detail = refusal_detail,
        failed_capability = failed_capability,
        recovery_action = recovery_action,
        countered_threat = countered_threat,
        "unix socket adapter operation failed",
    );
}

fn refusal_detail_label(detail: &IpcRefusalDetail) -> &'static str {
    match detail {
        IpcRefusalDetail::ReceiptFormRefusal { .. } => "receipt_form_refusal",
        IpcRefusalDetail::UnselectedIdentifier { .. } => "unselected_identifier",
        IpcRefusalDetail::LiveLeaseConflict => "live_lease_conflict",
        IpcRefusalDetail::KeyPayloadMismatch => "key_payload_mismatch",
        IpcRefusalDetail::AlreadyClaimedSingleUseOutput => "already_claimed_single_use_output",
        IpcRefusalDetail::PreParseFrameBoundExceeded { .. } => "pre_parse_frame_bound_exceeded",
        IpcRefusalDetail::InboundQueueSaturated { .. } => "inbound_queue_saturated",
        IpcRefusalDetail::DeadlineExceeded { .. } => "deadline_exceeded",
        IpcRefusalDetail::OperationNotPermitted { .. } => "operation_not_permitted",
        IpcRefusalDetail::InsufficientCallerAuthority { .. } => "insufficient_caller_authority",
        IpcRefusalDetail::ControlPrincipalAuthenticationFailed { .. } => {
            "control_principal_authentication_failed"
        }
        IpcRefusalDetail::ControlTokenFormMismatch { .. } => "control_token_form_mismatch",
        IpcRefusalDetail::PrincipalIdentityMismatch { .. } => "principal_identity_mismatch",
        IpcRefusalDetail::PrincipalFormMismatch { .. } => "principal_form_mismatch",
        IpcRefusalDetail::PresenceNonceFormMismatch { .. } => "presence_nonce_form_mismatch",
        IpcRefusalDetail::PresenceConfirmationRequired { .. } => "presence_confirmation_required",
        IpcRefusalDetail::PresenceConfirmationRejected { .. } => "presence_confirmation_rejected",
        IpcRefusalDetail::PresenceConfirmationExpired { .. } => "presence_confirmation_expired",
        IpcRefusalDetail::PresenceBindingMismatch { .. } => "presence_binding_mismatch",
        IpcRefusalDetail::BoundaryDeclaration(_) => "boundary_declaration",
        IpcRefusalDetail::ReplayedFailure { .. } => "replayed_failure",
    }
}

pub(super) fn emit_ipc_error_event(error: &IpcError) {
    let disposition = error.disposition().name();
    let refusal_detail = error
        .refusal_detail()
        .map_or("member_source", refusal_detail_label);
    let failed_capability = error.failed_capability().name();
    let recovery_action = error.recovery_action().name();
    let countered_threat = error.countered_threat().map_or("none", |t| t.name());
    tracing::warn!(
        target: UNIX_SOCKET_ADAPTER_TRACING_TARGET,
        outcome = "err",
        disposition = disposition,
        refusal_detail = refusal_detail,
        failed_capability = failed_capability,
        recovery_action = recovery_action,
        countered_threat = countered_threat,
        "unix socket ipc invoke failed",
    );
}

pub(super) fn emit_invoke_success_event(presence_outcome: &'static str) {
    tracing::info!(
        target: UNIX_SOCKET_ADAPTER_TRACING_TARGET,
        outcome = "ok",
        presence_outcome = presence_outcome,
        "unix socket ipc invoke succeeded",
    );
}

pub(super) fn emit_issue_nonce_success_event() {
    tracing::info!(
        target: UNIX_SOCKET_ADAPTER_TRACING_TARGET,
        outcome = "ok",
        "unix socket presence nonce issued",
    );
}
