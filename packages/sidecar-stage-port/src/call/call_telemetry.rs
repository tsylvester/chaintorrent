//! Direct workspace `tracing` `"sidecar_stage_port.call"` boundary span, write-only monotonic duration timer, and secret-free structured outcome-event emitters for [`super::call_sidecar_stage`].

use std::fmt::Write;

use crate::declaration::{
    SidecarStageOperationKind, SidecarStageOutputForm, SidecarValidationPhase,
};
use crate::error::SidecarStageError;
use crate::port::SidecarStageOutput;

use super::interface::{SidecarStageCallParams, SidecarStageCallPayload, SidecarStageCallReturn};

const SIDECAR_STAGE_CALL_SPAN_NAME: &str = "sidecar_stage_port.call";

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

pub(super) struct SidecarCallTelemetryContext {
    run_key: String,
    stage_id: String,
    member_id: &'static str,
    operation: &'static str,
    envelope_operation: Option<&'static str>,
    idempotency_scope: &'static str,
    issued_at_unix_millis: u64,
}

impl SidecarCallTelemetryContext {
    pub(super) fn from_call(
        params: &SidecarStageCallParams,
        payload: &SidecarStageCallPayload,
    ) -> Self {
        Self {
            run_key: encode_lowercase_hex(payload.idempotency_key.correlation_id()),
            stage_id: encode_lowercase_hex(payload.idempotency_key.stage_identity_digest()),
            member_id: params.identifier.name(),
            operation: params.plan_params.operation_kind().name(),
            envelope_operation: payload
                .envelope
                .operation_kind()
                .map(SidecarStageOperationKind::name),
            idempotency_scope: payload.idempotency_key.scope_kind().name(),
            issued_at_unix_millis: payload.idempotency_key.issued_at_unix_millis(),
        }
    }

    pub(super) fn build_span(&self) -> tracing::Span {
        tracing::info_span!(
            SIDECAR_STAGE_CALL_SPAN_NAME,
            run_key = self.run_key.as_str(),
            stage_id = self.stage_id.as_str(),
            member_id = self.member_id,
            operation = self.operation,
            envelope_operation = self.envelope_operation,
            idempotency_scope = self.idempotency_scope,
            issued_at_unix_millis = self.issued_at_unix_millis,
        )
    }

    fn emit_ok_event(&self, duration_micros: u64, output: &SidecarStageOutput) {
        match output.emitted_output_form() {
            SidecarStageOutputForm::WrapPieceGroupKey(form) => {
                tracing::info!(
                    outcome = "ok",
                    disposition = "ok",
                    duration_micros = duration_micros,
                    run_key = self.run_key.as_str(),
                    stage_id = self.stage_id.as_str(),
                    member_id = self.member_id,
                    operation = self.operation,
                    envelope_operation = self.envelope_operation,
                    idempotency_scope = self.idempotency_scope,
                    issued_at_unix_millis = self.issued_at_unix_millis,
                    wrapped_piece_group_key_form = form.wrapped_piece_group_key_form.name(),
                    sidecar_entry_form = form.sidecar_entry_form.name(),
                );
            }
            SidecarStageOutputForm::UnwrapPieceGroupKey(form) => {
                tracing::info!(
                    outcome = "ok",
                    disposition = "ok",
                    duration_micros = duration_micros,
                    run_key = self.run_key.as_str(),
                    stage_id = self.stage_id.as_str(),
                    member_id = self.member_id,
                    operation = self.operation,
                    envelope_operation = self.envelope_operation,
                    idempotency_scope = self.idempotency_scope,
                    issued_at_unix_millis = self.issued_at_unix_millis,
                    emitted_counter_layout =
                        form.emitted_piece_group_key_slot.counter_layout.name(),
                    emitted_custody_mode = form.emitted_piece_group_key_slot.custody_mode.name(),
                );
            }
            SidecarStageOutputForm::BuildHeaderSidecar(form) => {
                tracing::info!(
                    outcome = "ok",
                    disposition = "ok",
                    duration_micros = duration_micros,
                    run_key = self.run_key.as_str(),
                    stage_id = self.stage_id.as_str(),
                    member_id = self.member_id,
                    operation = self.operation,
                    envelope_operation = self.envelope_operation,
                    idempotency_scope = self.idempotency_scope,
                    issued_at_unix_millis = self.issued_at_unix_millis,
                    authority_posture = form.authority_posture.name(),
                    entry_form = form.entry_form.name(),
                    counter_layout = form.counter_layout().name(),
                    commitment_scheme = form.deployment_commitment_scheme.name(),
                    merkle_codec_kind = form.merkle_codec_kind.name(),
                    plaintext_disclosure_mode = form.plaintext_disclosure_mode.name(),
                );
            }
            SidecarStageOutputForm::ValidateManifestAndSidecar(form) => {
                tracing::info!(
                    outcome = "ok",
                    disposition = "ok",
                    duration_micros = duration_micros,
                    run_key = self.run_key.as_str(),
                    stage_id = self.stage_id.as_str(),
                    member_id = self.member_id,
                    operation = self.operation,
                    envelope_operation = self.envelope_operation,
                    idempotency_scope = self.idempotency_scope,
                    issued_at_unix_millis = self.issued_at_unix_millis,
                    hash_card_form = form.hash_card_form.name(),
                    entry_form = form.entry_form.name(),
                    commitment_scheme = form.deployment_commitment_scheme.name(),
                    merkle_codec_kind = form.merkle_codec_kind.name(),
                    swarm_codec_kind = form.swarm_codec_kind.name(),
                    plaintext_disclosure_mode = form.plaintext_disclosure_mode.name(),
                    locator_set_kind = form.locator_set_kind.name(),
                    target_scope = form.target_scope.name(),
                );
            }
        }
    }

    fn emit_err_event(&self, duration_micros: u64, error: &SidecarStageError) {
        let refusal_detail = error.refusal_detail().map(ToString::to_string);
        let validation_phase = error.validation_phase().map(SidecarValidationPhase::name);
        let unconsumed_single_use_count =
            u64::try_from(error.unconsumed_single_use_count()).unwrap_or(u64::MAX);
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
            cause_kind = error.cause_kind().name(),
            refusal_detail = refusal_detail.as_deref(),
            validation_phase = validation_phase,
            has_unconsumed_single_use = error.has_unconsumed_single_use_inputs(),
            unconsumed_single_use_count = unconsumed_single_use_count,
        );
    }

    pub(super) fn emit_outcome_event(
        &self,
        duration_micros: u64,
        outcome: &SidecarStageCallReturn,
    ) {
        match outcome {
            Ok(output) => self.emit_ok_event(duration_micros, output),
            Err(error) => self.emit_err_event(duration_micros, error),
        }
    }
}
