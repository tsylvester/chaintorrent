//! Direct workspace `tracing` `"publish_stage_port.call"` boundary span, write-only monotonic duration timer, and secret-free structured outcome-event emitters for [`super::call_publish_stage`].

use std::fmt::Write;

use crate::declaration::PublishStageOperationKind;
use crate::error::PublishStageError;
use crate::port::{PublishStageOutput, PublishStagePayload, PublishStagePortReturn};

use super::interface::PublishStageCallParams;

const PUBLISH_STAGE_CALL_SPAN_NAME: &str = "publish_stage_port.call";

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

pub(super) struct PublishCallTelemetryContext {
    run_key: String,
    stage_id: String,
    member_id: &'static str,
    operation: &'static str,
    envelope_operation: Option<&'static str>,
    idempotency_scope: &'static str,
    issued_at_unix_millis: u64,
}

impl PublishCallTelemetryContext {
    pub(super) fn from_call(
        params: &PublishStageCallParams,
        payload: &PublishStagePayload,
    ) -> Self {
        Self {
            run_key: encode_lowercase_hex(payload.idempotency_key.correlation_id()),
            stage_id: encode_lowercase_hex(payload.idempotency_key.stage_identity_digest()),
            member_id: params.identifier.name(),
            operation: params.plan_params.operation().name(),
            envelope_operation: payload.operation().map(PublishStageOperationKind::name),
            idempotency_scope: payload.idempotency_key.scope_kind().name(),
            issued_at_unix_millis: payload.idempotency_key.issued_at_unix_millis(),
        }
    }

    pub(super) fn build_span(&self) -> tracing::Span {
        tracing::info_span!(
            PUBLISH_STAGE_CALL_SPAN_NAME,
            run_key = self.run_key.as_str(),
            stage_id = self.stage_id.as_str(),
            member_id = self.member_id,
            operation = self.operation,
            envelope_operation = self.envelope_operation,
            idempotency_scope = self.idempotency_scope,
            issued_at_unix_millis = self.issued_at_unix_millis,
        )
    }

    fn emit_ok_event(&self, duration_micros: u64, output: &PublishStageOutput) {
        tracing::info!(
            outcome = "ok",
            disposition = "ok",
            duration_micros = duration_micros,
            run_key = self.run_key.as_str(),
            stage_id = self.stage_id.as_str(),
            member_id = self.member_id,
            operation = self.operation,
            envelope_operation = self.envelope_operation,
            emitted_operation = output.operation().name(),
            idempotency_scope = self.idempotency_scope,
            issued_at_unix_millis = self.issued_at_unix_millis,
        );
    }

    fn emit_err_event(&self, duration_micros: u64, error: &PublishStageError) {
        let refusal_detail = error.refusal_detail().map(ToString::to_string);
        let unconsumed_single_use_count =
            u64::try_from(error.unconsumed_single_use_input_count()).unwrap_or(u64::MAX);
        tracing::warn!(
            outcome = "err",
            duration_micros = duration_micros,
            run_key = self.run_key.as_str(),
            stage_id = self.stage_id.as_str(),
            member_id = self.member_id,
            operation = self.operation,
            envelope_operation = self.envelope_operation,
            idempotency_scope = self.idempotency_scope,
            issued_at_unix_millis = self.issued_at_unix_millis,
            disposition = error.disposition().name(),
            failed_capability = error.failed_capability().name(),
            recovery_action = error.recovery_action().name(),
            refusal_detail = refusal_detail.as_deref(),
            has_member_source = error.has_member_source(),
            unconsumed_single_use_count = unconsumed_single_use_count,
        );
    }

    pub(super) fn emit_outcome_event(
        &self,
        duration_micros: u64,
        outcome: &PublishStagePortReturn,
    ) {
        match outcome {
            Ok(output) => self.emit_ok_event(duration_micros, output),
            Err(error) => self.emit_err_event(duration_micros, error),
        }
    }
}
