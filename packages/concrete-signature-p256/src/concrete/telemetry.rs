//! Direct workspace `tracing` spans, WASM-compatible monotonic elapsed-microsecond telemetry,
//! and secret-free structured outcome events for [`super`] (`CR-03`, `LC08`).

use std::fmt::Write as _;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use signature_port::declaration::{SignatureInputSlot, SignatureOperationKind};
use signature_port::error::{
    SignatureDisposition, SignatureError, SignatureErrorCauseRef, SignatureRefusalDetail,
};

use crate::declaration::P256_MEMBER_IDENTIFIER;
use crate::error::P256ErrorKind;

pub(super) struct TelemetryTimer {
    #[cfg(not(target_arch = "wasm32"))]
    started_at: Instant,
}

impl TelemetryTimer {
    pub(super) fn start() -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            started_at: Instant::now(),
        }
    }

    pub(super) fn elapsed_micros(&self) -> u128 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.started_at.elapsed().as_micros()
        }
        #[cfg(target_arch = "wasm32")]
        {
            0_u128
        }
    }
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

pub(super) fn build_concrete_span(
    idempotency_key: &StageIdempotencyKey,
    operation: SignatureOperationKind,
) -> tracing::Span {
    let run_key = encode_lower_hex(idempotency_key.correlation_id());
    let stage_id = encode_lower_hex(idempotency_key.stage_identity_digest());
    tracing::info_span!(
        "p256_signature_concrete",
        run_key = run_key.as_str(),
        stage_id = stage_id.as_str(),
        member_identifier = P256_MEMBER_IDENTIFIER.name(),
        operation = operation.name(),
    )
}

pub(super) fn emit_ok_event(
    operation: SignatureOperationKind,
    emitted_form_name: &'static str,
    duration_micros: u128,
) {
    tracing::info!(
        duration_micros = duration_micros,
        member_identifier = P256_MEMBER_IDENTIFIER.name(),
        operation = operation.name(),
        emitted_form = emitted_form_name,
        "p256 signature concrete operation completed",
    );
}

fn extract_refusal_summary(error: &SignatureError) -> (&'static str, Option<SignatureInputSlot>) {
    match error.cause() {
        SignatureErrorCauseRef::RefusalDetail(detail) => {
            let expected_slot = match detail {
                SignatureRefusalDetail::ReceiptFormRefusal { expected_slot } => {
                    Some(*expected_slot)
                }
                SignatureRefusalDetail::UnselectedIdentifier { .. }
                | SignatureRefusalDetail::ReplayedFailure { .. }
                | SignatureRefusalDetail::LiveLeaseConflict
                | SignatureRefusalDetail::KeyPayloadMismatch
                | SignatureRefusalDetail::AlreadyClaimedSingleUseOutput => None,
            };
            (detail.kind().name(), expected_slot)
        }
        SignatureErrorCauseRef::MemberSource(_) => ("member_source", None),
    }
}

pub(super) fn emit_err_event(
    operation: SignatureOperationKind,
    reason_kind: P256ErrorKind,
    error: &SignatureError,
    duration_micros: u128,
) {
    let (refusal_detail, expected_slot) = extract_refusal_summary(error);
    match expected_slot {
        Some(slot) => {
            tracing::warn!(
                duration_micros = duration_micros,
                member_identifier = P256_MEMBER_IDENTIFIER.name(),
                operation = operation.name(),
                disposition = SignatureDisposition::ValueRefusal.name(),
                reason_kind = reason_kind.name(),
                refusal_detail = refusal_detail,
                expected_slot = slot.name(),
                "p256 signature concrete operation refused",
            );
        }
        None => {
            tracing::warn!(
                duration_micros = duration_micros,
                member_identifier = P256_MEMBER_IDENTIFIER.name(),
                operation = operation.name(),
                disposition = SignatureDisposition::ValueRefusal.name(),
                reason_kind = reason_kind.name(),
                refusal_detail = refusal_detail,
                "p256 signature concrete operation refused",
            );
        }
    }
}
