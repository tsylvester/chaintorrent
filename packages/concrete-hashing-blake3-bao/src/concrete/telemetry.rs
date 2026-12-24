//! Direct workspace `tracing` instrumentation (`"concrete_hashing_blake3_bao.invoke"` span,
//! monotonic operational duration measurement, and secret-free `info!` / `warn!` outcome events)
//! for [`super`].

use std::fmt::Write;

use hashing_port::declaration::HashingOutput;
use hashing_port::error::{HashingError, HashingErrorCause, HashingRefusalDetail, HashingSlotForm};
use hashing_port::port::{HashingPortParams, HashingPortPayload};

use crate::declaration::BLAKE3_BAO_IDENTIFIER;
use crate::error::Blake3BaoError;

pub(super) struct InvokeTimer {
    #[cfg(not(target_arch = "wasm32"))]
    started_at: std::time::Instant,
}

impl InvokeTimer {
    pub(super) fn start() -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            started_at: std::time::Instant::now(),
        }
    }

    pub(super) fn elapsed_micros(&self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            u64::try_from(self.started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
        }
        #[cfg(target_arch = "wasm32")]
        {
            0_u64
        }
    }
}

fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

pub(super) fn build_invoke_span(
    params: &HashingPortParams,
    payload: &HashingPortPayload,
) -> tracing::Span {
    let run_key = encode_lowercase_hex(payload.idempotency_key.correlation_id());
    let stage_digest_hex = encode_lowercase_hex(payload.idempotency_key.stage_identity_digest());
    let stage_id = format!(
        "{}:{stage_digest_hex}",
        payload.idempotency_key.scope_kind().name()
    );
    tracing::info_span!(
        "concrete_hashing_blake3_bao.invoke",
        run_key = run_key.as_str(),
        stage_id = stage_id.as_str(),
        member_id = BLAKE3_BAO_IDENTIFIER.name(),
        operation_kind = params.operation_kind().name(),
        invocation_kind = payload.kind().name(),
    )
}

const fn error_cause_kind_name(cause: &HashingErrorCause) -> &'static str {
    match cause {
        HashingErrorCause::MemberSource { .. } => "member_source",
        HashingErrorCause::RefusalDetail(_) => "refusal_detail",
    }
}

pub(super) fn emit_ok_event(duration_micros: u64, output: &HashingOutput) {
    let output_form = output.form();
    let stage_output_slot_form = HashingSlotForm::StageOutput(output_form);
    tracing::info!(
        outcome = "ok",
        duration_micros = duration_micros,
        operation_kind = output_form.operation_kind().name(),
        output_form_kind = stage_output_slot_form.kind_name(),
        stage_output_form = %stage_output_slot_form,
        "completed BLAKE3/Bao hashing invocation"
    );
}

pub(super) fn emit_err_event(duration_micros: u64, error: &HashingError) {
    let disposition = error.disposition().name();
    let cause_kind = error_cause_kind_name(error.cause());
    let unconsumed_single_use_count = error.unconsumed_single_use_inputs().len();
    let member_error_kind = error
        .downcast_member_source::<Blake3BaoError>()
        .map(|member_err| member_err.kind().kind_name());

    let (refusal_slot_kind, refusal_slot_target, received_form_kind) = match error.refusal_detail()
    {
        Some(HashingRefusalDetail::ReceiptFormRefusal {
            slot,
            received_form,
            ..
        }) => (
            Some(slot.kind_name()),
            Some(slot.target_name()),
            Some(received_form.kind_name()),
        ),
        Some(
            HashingRefusalDetail::UnselectedIdentifier { .. }
            | HashingRefusalDetail::ReplayedFailure { .. }
            | HashingRefusalDetail::LiveLeaseConflict
            | HashingRefusalDetail::KeyPayloadMismatch
            | HashingRefusalDetail::AlreadyClaimedSingleUseOutput,
        )
        | None => (None, None, None),
    };

    tracing::warn!(
        outcome = "err",
        duration_micros = duration_micros,
        disposition = disposition,
        cause_kind = cause_kind,
        member_id = BLAKE3_BAO_IDENTIFIER.name(),
        unconsumed_single_use_count = unconsumed_single_use_count,
        error_kind = member_error_kind,
        refusal_slot_kind = refusal_slot_kind,
        refusal_slot_target = refusal_slot_target,
        received_form_kind = received_form_kind,
        "refused BLAKE3/Bao hashing invocation"
    );
}
