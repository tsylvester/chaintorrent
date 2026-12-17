//! Direct workspace `tracing` `"hashing_port.call"` span construction, monotonic telemetry duration timer, and
//! secret-free structured `tracing::info!` and `tracing::warn!` outcome events for [`super::call_hashing`].

use std::fmt::Write;

use crate::declaration::{HashingIdentifier, HashingOutput};
use crate::error::{HashingError, HashingErrorCause, HashingRefusalDetail, HashingSlotForm};
use crate::port::HashingPortPayload;

use super::interface::HashingCallParams;

fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

pub(super) struct TelemetryTimer {
    #[cfg(not(target_arch = "wasm32"))]
    started_at: std::time::Instant,
}

impl TelemetryTimer {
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

pub(super) fn build_hashing_call_span(
    params: &HashingCallParams,
    payload: &HashingPortPayload,
) -> tracing::Span {
    let run_key = encode_lowercase_hex(payload.idempotency_key.correlation_id());
    let stage_digest_hex = encode_lowercase_hex(payload.idempotency_key.stage_identity_digest());
    let stage_id = format!(
        "{}:{stage_digest_hex}",
        payload.idempotency_key.scope_kind().name()
    );
    tracing::info_span!(
        "hashing_port.call",
        run_key = run_key.as_str(),
        stage_id = stage_id.as_str(),
        member_id = params.identifier.name(),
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

#[derive(Default)]
struct RefusalTelemetryFields {
    refusal_detail: Option<&'static str>,
    refusal_slot_kind: Option<&'static str>,
    refusal_slot_target: Option<&'static str>,
    expected_form_kind: Option<&'static str>,
    expected_form: Option<String>,
    received_form_kind: Option<&'static str>,
    received_form: Option<String>,
    refused_member_id: Option<&'static str>,
    replayed_record_version: Option<&'static str>,
    replayed_outcome_kind: Option<&'static str>,
}

impl RefusalTelemetryFields {
    fn from_refusal_detail(detail: Option<&HashingRefusalDetail>) -> Self {
        let mut fields = Self::default();
        match detail {
            None => {}
            Some(HashingRefusalDetail::ReceiptFormRefusal {
                slot,
                expected_form,
                received_form,
            }) => {
                fields.refusal_detail = Some("receipt_form_refusal");
                fields.refusal_slot_kind = Some(slot.kind_name());
                fields.refusal_slot_target = Some(slot.target_name());
                fields.expected_form_kind = expected_form.as_ref().map(HashingSlotForm::kind_name);
                fields.expected_form = expected_form.map(|form| form.to_string());
                fields.received_form_kind = Some(received_form.kind_name());
                fields.received_form = Some(received_form.to_string());
            }
            Some(HashingRefusalDetail::UnselectedIdentifier { identifier }) => {
                fields.refusal_detail = Some("unselected_identifier");
                fields.refused_member_id = Some(identifier.name());
            }
            Some(HashingRefusalDetail::ReplayedFailure { outcome }) => {
                fields.refusal_detail = Some("replayed_failure");
                fields.replayed_record_version = Some(outcome.record_version().name());
                fields.replayed_outcome_kind = Some(outcome.outcome_kind().name());
            }
            Some(HashingRefusalDetail::LiveLeaseConflict) => {
                fields.refusal_detail = Some("live_lease_conflict");
            }
            Some(HashingRefusalDetail::KeyPayloadMismatch) => {
                fields.refusal_detail = Some("key_payload_mismatch");
            }
            Some(HashingRefusalDetail::AlreadyClaimedSingleUseOutput) => {
                fields.refusal_detail = Some("already_claimed_single_use_output");
            }
        }
        fields
    }
}

pub(super) fn emit_hashing_call_ok_event(duration_micros: u64, output: &HashingOutput) {
    let output_form = output.form();
    let stage_output_slot_form = HashingSlotForm::StageOutput(output_form);
    let output_form_summary = stage_output_slot_form.to_string();
    tracing::info!(
        outcome = "ok",
        duration_micros = duration_micros,
        operation_kind = output_form.operation_kind().name(),
        output_form_kind = stage_output_slot_form.kind_name(),
        output_form = output_form_summary.as_str(),
    );
}

pub(super) fn emit_hashing_call_err_event(duration_micros: u64, error: &HashingError) {
    let disposition = error.disposition().name();
    let cause_kind = error_cause_kind_name(error.cause());
    let cause_member_id = error.member_identifier().map(HashingIdentifier::name);
    let unconsumed_single_use_count = error.unconsumed_single_use_inputs().len();
    let refusal = RefusalTelemetryFields::from_refusal_detail(error.refusal_detail());
    tracing::warn!(
        outcome = "err",
        duration_micros = duration_micros,
        disposition = disposition,
        cause_kind = cause_kind,
        cause_member_id = cause_member_id,
        unconsumed_single_use_count = unconsumed_single_use_count,
        refusal_detail = refusal.refusal_detail,
        refusal_slot_kind = refusal.refusal_slot_kind,
        refusal_slot_target = refusal.refusal_slot_target,
        expected_form_kind = refusal.expected_form_kind,
        expected_form = refusal.expected_form.as_deref(),
        received_form_kind = refusal.received_form_kind,
        received_form = refusal.received_form.as_deref(),
        refused_member_id = refusal.refused_member_id,
        replayed_record_version = refusal.replayed_record_version,
        replayed_outcome_kind = refusal.replayed_outcome_kind,
    );
}
