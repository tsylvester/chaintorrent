//! Private `tracing` span and structured event instrumentation for [`super`], targeting
//! [`RQBIT_TRANSPORT_TELEMETRY_TARGET`] with zero duration fields (`RO-04`, `RO-05@v2`,
//! `XA-10@v3`).

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use clock_port::declaration::ClockOperationKind;
use transport_port::declaration::{TransportIdentifier, TransportOperationKind};
use transport_port::error::{TransportError, TransportRefusalDetail};

use crate::settings::RqbitSettingField;

use super::interface::RQBIT_TRANSPORT_TELEMETRY_TARGET;

fn encode_lowercase_hex(bytes: &[u8]) -> String {
    const HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let high = usize::from(byte >> 4_u8);
        let low = usize::from(byte & 0x0F_u8);
        out.push(char::from(HEX_DIGITS[high]));
        out.push(char::from(HEX_DIGITS[low]));
    }
    out
}

pub(super) fn operation_span(
    idempotency_key: &StageIdempotencyKey,
    operation: TransportOperationKind,
) -> tracing::Span {
    let run_key = format!(
        "{}:{}:{}",
        idempotency_key.scope_kind().name(),
        encode_lowercase_hex(idempotency_key.correlation_id()),
        idempotency_key.issued_at_unix_millis()
    );
    let stage_id = encode_lowercase_hex(idempotency_key.stage_identity_digest());
    tracing::info_span!(
        target: RQBIT_TRANSPORT_TELEMETRY_TARGET,
        "rqbit_transport.invoke",
        run_key = %run_key,
        stage_id = %stage_id,
        member_id = TransportIdentifier::Rqbit.name(),
        operation = operation.name(),
    )
}

pub(super) fn verify_piece_span(
    operation: TransportOperationKind,
    piece_index: Option<u64>,
) -> tracing::Span {
    tracing::info_span!(
        target: RQBIT_TRANSPORT_TELEMETRY_TARGET,
        "rqbit_transport.verify_piece",
        member_id = TransportIdentifier::Rqbit.name(),
        operation = operation.name(),
        piece_index = piece_index,
    )
}

pub(super) fn clock_call_span(
    transport_operation: TransportOperationKind,
    clock_operation: ClockOperationKind,
) -> tracing::Span {
    tracing::info_span!(
        target: RQBIT_TRANSPORT_TELEMETRY_TARGET,
        "rqbit_transport.clock_call",
        member_id = TransportIdentifier::Rqbit.name(),
        operation = transport_operation.name(),
        clock_operation = clock_operation.name(),
    )
}

fn refusal_detail_label(error: &TransportError) -> &'static str {
    match error.refusal_detail() {
        Some(TransportRefusalDetail::UnselectedIdentifier { .. }) => "unselected_identifier",
        Some(TransportRefusalDetail::HolderScopeRefusal { .. }) => "holder_scope_refusal",
        Some(TransportRefusalDetail::ReceiptFormRefusal { .. }) => "receipt_form_refusal",
        Some(TransportRefusalDetail::DeclarationValidation { .. }) => "declaration_validation",
        Some(TransportRefusalDetail::PieceMerkleVerificationRefusal { .. }) => {
            "piece_merkle_verification_refusal"
        }
        Some(TransportRefusalDetail::ResumableTransferInterrupted { .. }) => {
            "resumable_transfer_interrupted"
        }
        Some(TransportRefusalDetail::ReplayedFailure { .. }) => "replayed_failure",
        Some(TransportRefusalDetail::LiveLeaseConflict { .. }) => "live_lease_conflict",
        Some(TransportRefusalDetail::KeyPayloadMismatch { .. }) => "key_payload_mismatch",
        Some(TransportRefusalDetail::AlreadyClaimedSingleUseOutput { .. }) => {
            "already_claimed_single_use_output"
        }
        None => "member_source",
    }
}

pub(super) fn emit_success_outcome(operation: TransportOperationKind, output_form: &'static str) {
    tracing::info!(
        target: RQBIT_TRANSPORT_TELEMETRY_TARGET,
        outcome = "ok",
        member_id = TransportIdentifier::Rqbit.name(),
        operation = operation.name(),
        output_form = output_form,
        "transport operation succeeded",
    );
}

pub(super) fn emit_error_outcome(operation: TransportOperationKind, error: &TransportError) {
    let disposition = error.disposition().name();
    let refusal_detail = refusal_detail_label(error);
    tracing::warn!(
        target: RQBIT_TRANSPORT_TELEMETRY_TARGET,
        outcome = "err",
        member_id = TransportIdentifier::Rqbit.name(),
        operation = operation.name(),
        disposition = disposition,
        refusal_detail = refusal_detail,
        "transport operation refused or failed",
    );
}

pub(super) fn emit_peer_bound_reached(
    operation: TransportOperationKind,
    setting: RqbitSettingField,
    limit: u16,
    attempted: usize,
) {
    tracing::warn!(
        target: RQBIT_TRANSPORT_TELEMETRY_TARGET,
        event_kind = "bound_reached",
        setting = setting.name(),
        operation = operation.name(),
        limit = limit,
        attempted = attempted,
        "peer connection limit reached; capping injected candidate peers",
    );
}

pub(super) fn emit_retry_backoff_event(
    operation: TransportOperationKind,
    attempt_index: u32,
    backoff_delay_millis: u64,
    retry_initial_backoff_millis: u64,
    retry_backoff_ceiling_millis: u64,
    max_retry_attempts: u8,
) {
    tracing::warn!(
        target: RQBIT_TRANSPORT_TELEMETRY_TARGET,
        event_kind = "retry_backoff",
        setting_initial = RqbitSettingField::RetryInitialBackoffMillis.name(),
        setting_ceiling = RqbitSettingField::RetryBackoffCeilingMillis.name(),
        setting_max_attempts = RqbitSettingField::MaxRetryAttempts.name(),
        operation = operation.name(),
        attempt_index = attempt_index,
        backoff_delay_millis = backoff_delay_millis,
        retry_initial_backoff_millis = retry_initial_backoff_millis,
        retry_backoff_ceiling_millis = retry_backoff_ceiling_millis,
        max_retry_attempts = max_retry_attempts,
        "scheduling bounded exponential-backoff retry wait",
    );
}

pub(super) fn emit_deadline_elapsed_event(
    operation: TransportOperationKind,
    call_deadline_millis: u64,
    verified_piece_count: u64,
) {
    tracing::warn!(
        target: RQBIT_TRANSPORT_TELEMETRY_TARGET,
        event_kind = "deadline_elapsed",
        setting = RqbitSettingField::CallDeadlineMillis.name(),
        operation = operation.name(),
        call_deadline_millis = call_deadline_millis,
        verified_piece_count = verified_piece_count,
        "transport call deadline elapsed; halting at verified piece boundary",
    );
}
