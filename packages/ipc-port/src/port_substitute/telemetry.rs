//! Secret-free workspace `tracing` spans and structured outcome events for [`super::IpcPortSubstitute`] [`crate::port::IIpcPort::invoke`].

use boundary_wrappers::idempotency_primitives::{MIN_ISSUED_AT_UNIX_MILLIS, StageIdempotencyKey};

use crate::declaration::{
    IpcControlPrincipalFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeFormDescriptor,
    IpcIdentifier, IpcPresenceNonceFormDescriptor, IpcSupplyChainThreatKind,
};
use crate::error::{IpcError, IpcRefusalDetail};
use crate::port::{IpcOutput, IpcPresenceConfirmationOutcome};

use super::interface::IpcSubstituteServiceState;

const LOWER_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

pub(super) struct InvokeSpanMetadata<'a> {
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) member_id: IpcIdentifier,
    pub(super) service_state: IpcSubstituteServiceState,
    pub(super) endpoint_label: &'a str,
    pub(super) request_deadline_millis: u64,
    pub(super) inbound_frame_form: IpcFrameEnvelopeFormDescriptor,
    pub(super) caller_principal_form: IpcControlPrincipalFormDescriptor,
    pub(super) presence_nonce_form: Option<IpcPresenceNonceFormDescriptor>,
}

struct InvokeRefusalSummary {
    detail_label: String,
    max_inbound_frame_bytes: Option<u32>,
    max_outbound_frame_bytes: Option<u32>,
    max_inbound_queue_depth: Option<u16>,
    request_deadline_millis: Option<u64>,
    expired_nonce_at_unix_millis: Option<u64>,
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let high = LOWER_HEX_DIGITS
            .get(usize::from(byte >> 4_u8))
            .copied()
            .unwrap_or(b'0');
        let low = LOWER_HEX_DIGITS
            .get(usize::from(byte & 0x0F_u8))
            .copied()
            .unwrap_or(b'0');
        out.push(char::from(high));
        out.push(char::from(low));
    }
    out
}

pub(super) const fn compute_duration_millis(
    issued_at_unix_millis: u64,
    observed_at_unix_millis: u64,
) -> u64 {
    if observed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS {
        observed_at_unix_millis.saturating_sub(issued_at_unix_millis)
    } else {
        0_u64
    }
}

pub(super) fn build_invoke_span(meta: InvokeSpanMetadata<'_>) -> tracing::Span {
    let correlation_id = encode_lower_hex(meta.idempotency_key.correlation_id());
    let stage_identity_digest = encode_lower_hex(meta.idempotency_key.stage_identity_digest());
    let idempotency_scope = meta.idempotency_key.scope_kind().name();
    let member_id = meta.member_id.name();
    let service_state = meta.service_state.name();
    let inbound_frame_form = meta.inbound_frame_form.name();
    let caller_principal_form = meta.caller_principal_form.name();
    let presence_nonce_form = meta
        .presence_nonce_form
        .map_or("none", IpcPresenceNonceFormDescriptor::name);

    tracing::info_span!(
        "ipc_port.port_substitute.invoke",
        correlation_id = %correlation_id,
        stage_identity_digest = %stage_identity_digest,
        idempotency_scope = idempotency_scope,
        member_id = member_id,
        service_state = service_state,
        endpoint_label = meta.endpoint_label,
        request_deadline_millis = meta.request_deadline_millis,
        inbound_frame_form = inbound_frame_form,
        caller_principal_form = caller_principal_form,
        presence_nonce_form = presence_nonce_form,
    )
}

fn summarize_refusal(detail: Option<&IpcRefusalDetail>) -> InvokeRefusalSummary {
    let Some(detail) = detail else {
        return InvokeRefusalSummary {
            detail_label: "member_source".to_owned(),
            max_inbound_frame_bytes: None,
            max_outbound_frame_bytes: None,
            max_inbound_queue_depth: None,
            request_deadline_millis: None,
            expired_nonce_at_unix_millis: None,
        };
    };

    let (
        max_inbound_frame_bytes,
        max_outbound_frame_bytes,
        max_inbound_queue_depth,
        request_deadline_millis,
        expired_nonce_at_unix_millis,
    ) = match detail {
        IpcRefusalDetail::PreParseFrameBoundExceeded {
            direction: IpcFrameDirection::Inbound,
            max_bound_bytes,
            ..
        } => (Some(*max_bound_bytes), None, None, None, None),
        IpcRefusalDetail::PreParseFrameBoundExceeded {
            direction: IpcFrameDirection::Outbound,
            max_bound_bytes,
            ..
        } => (None, Some(*max_bound_bytes), None, None, None),
        IpcRefusalDetail::InboundQueueSaturated { max_queue_depth } => {
            (None, None, Some(*max_queue_depth), None, None)
        }
        IpcRefusalDetail::DeadlineExceeded { deadline_millis } => {
            (None, None, None, Some(*deadline_millis), None)
        }
        IpcRefusalDetail::PresenceConfirmationExpired {
            expires_at_unix_millis,
            ..
        } => (None, None, None, None, Some(*expires_at_unix_millis)),
        IpcRefusalDetail::ReceiptFormRefusal { .. }
        | IpcRefusalDetail::UnselectedIdentifier { .. }
        | IpcRefusalDetail::LiveLeaseConflict
        | IpcRefusalDetail::KeyPayloadMismatch
        | IpcRefusalDetail::AlreadyClaimedSingleUseOutput
        | IpcRefusalDetail::OperationNotPermitted { .. }
        | IpcRefusalDetail::InsufficientCallerAuthority { .. }
        | IpcRefusalDetail::ControlPrincipalAuthenticationFailed { .. }
        | IpcRefusalDetail::ControlTokenFormMismatch { .. }
        | IpcRefusalDetail::PrincipalIdentityMismatch { .. }
        | IpcRefusalDetail::PrincipalFormMismatch { .. }
        | IpcRefusalDetail::PresenceNonceFormMismatch { .. }
        | IpcRefusalDetail::PresenceConfirmationRequired { .. }
        | IpcRefusalDetail::PresenceConfirmationRejected { .. }
        | IpcRefusalDetail::PresenceBindingMismatch { .. }
        | IpcRefusalDetail::BoundaryDeclaration(_)
        | IpcRefusalDetail::ReplayedFailure { .. } => (None, None, None, None, None),
    };

    InvokeRefusalSummary {
        detail_label: detail.to_string(),
        max_inbound_frame_bytes,
        max_outbound_frame_bytes,
        max_inbound_queue_depth,
        request_deadline_millis,
        expired_nonce_at_unix_millis,
    }
}

pub(super) fn emit_invoke_refusal_event(error: &IpcError, duration_millis: u64) {
    let disposition = error.disposition().name();
    let failed_capability = error.failed_capability().name();
    let recovery_action = error.recovery_action().name();
    let countered_threat = error
        .countered_threat()
        .map_or("none", IpcSupplyChainThreatKind::name);
    let summary = summarize_refusal(error.refusal_detail());
    let unconsumed_inputs = error.unconsumed_inputs().to_string();

    tracing::warn!(
        duration_millis = duration_millis,
        disposition = disposition,
        refusal_detail = %summary.detail_label,
        failed_capability = failed_capability,
        recovery_action = recovery_action,
        countered_threat = countered_threat,
        max_inbound_frame_bytes = summary.max_inbound_frame_bytes,
        max_outbound_frame_bytes = summary.max_outbound_frame_bytes,
        max_inbound_queue_depth = summary.max_inbound_queue_depth,
        request_deadline_millis = summary.request_deadline_millis,
        expired_nonce_at_unix_millis = summary.expired_nonce_at_unix_millis,
        unconsumed_inputs = %unconsumed_inputs,
        "ipc port substitute invocation refused or failed"
    );
}

pub(super) fn emit_invoke_success_event(output: &IpcOutput, duration_millis: u64) {
    let outbound_frame_form = output.outbound_frame.form_descriptor().name();
    match &output.presence_outcome {
        IpcPresenceConfirmationOutcome::NotRequired => {
            tracing::info!(
                duration_millis = duration_millis,
                outbound_frame_form = outbound_frame_form,
                presence_confirmed = false,
                "ipc port substitute invocation completed"
            );
        }
        IpcPresenceConfirmationOutcome::Confirmed(confirmed) => {
            let presence_receipt_form = confirmed.presence_receipt.form_descriptor().name();
            let commit_mode = confirmed.commit_receipt.commit_mode.name();
            tracing::info!(
                duration_millis = duration_millis,
                outbound_frame_form = outbound_frame_form,
                presence_receipt_form = presence_receipt_form,
                commit_mode = commit_mode,
                presence_confirmed = true,
                "ipc port substitute invocation completed"
            );
        }
    }
}
