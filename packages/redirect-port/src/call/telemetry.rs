//! Direct workspace `tracing` `"redirect_port.call"` span, write-only duration timer, and secret-free structured outcome-event emitters for [`super::call_redirect`].

use std::fmt::Write;

use crate::declaration::RedirectExecutionPayload;
use crate::error::{RedirectError, RedirectRefusalDetail};

use super::interface::{RedirectCallParams, RedirectCallReturn};

const REDIRECT_CALL_SPAN_NAME: &str = "redirect_port.call";

fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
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

pub(super) struct RedirectCallTelemetryContext {
    run_key: String,
    stage_id: String,
    member_id: &'static str,
    execution_scope: &'static str,
    operation: &'static str,
    scope: &'static str,
    backup_policy: &'static str,
}

impl RedirectCallTelemetryContext {
    pub(super) fn from_call(
        params: &RedirectCallParams,
        payload: &RedirectExecutionPayload,
    ) -> Self {
        Self {
            run_key: encode_lowercase_hex(payload.idempotency_key.correlation_id()),
            stage_id: encode_lowercase_hex(payload.idempotency_key.stage_identity_digest()),
            member_id: params.identifier.name(),
            execution_scope: payload.idempotency_key.execution_scope_kind().name(),
            operation: params.plan_params.operation.name(),
            scope: params.plan_params.scope.name(),
            backup_policy: params.plan_params.backup_policy.name(),
        }
    }

    pub(super) fn build_span(&self) -> tracing::Span {
        tracing::info_span!(
            REDIRECT_CALL_SPAN_NAME,
            run_key = self.run_key.as_str(),
            stage_id = self.stage_id.as_str(),
            member_id = self.member_id,
            execution_scope = self.execution_scope,
            operation = self.operation,
            scope = self.scope,
            backup_policy = self.backup_policy,
        )
    }

    pub(super) fn emit_outcome_event(&self, duration_micros: u64, outcome: &RedirectCallReturn) {
        match outcome {
            Ok(output) => {
                let lifecycle_state = output.backup_snapshot.form().lifecycle_state.name();
                let baseline_state = output
                    .backup_snapshot
                    .prior_baseline()
                    .baseline_state()
                    .name();
                tracing::info!(
                    outcome = "ok",
                    duration_micros = duration_micros,
                    lifecycle_state = lifecycle_state,
                    baseline_state = baseline_state,
                );
            }
            Err(error) => Self::emit_err_event(duration_micros, error),
        }
    }

    fn emit_err_event(duration_micros: u64, error: &RedirectError) {
        let disposition = error.disposition().name();
        let cause_kind = error.cause_kind().name();
        let refusal_kind = error.refusal_detail().map(|detail| detail.kind().name());
        let receipt_slot = match error.refusal_detail() {
            Some(RedirectRefusalDetail::ReceiptFormRefusal { expected_slot, .. }) => {
                Some(expected_slot.name())
            }
            Some(
                RedirectRefusalDetail::UnselectedIdentifier { .. }
                | RedirectRefusalDetail::ReplayedFailure { .. }
                | RedirectRefusalDetail::LiveLeaseConflict
                | RedirectRefusalDetail::KeyPayloadMismatch
                | RedirectRefusalDetail::AlreadyClaimedSingleUseOutput,
            )
            | None => None,
        };
        let unselected_identifier = match error.refusal_detail() {
            Some(RedirectRefusalDetail::UnselectedIdentifier { identifier }) => {
                Some(identifier.name())
            }
            Some(
                RedirectRefusalDetail::ReceiptFormRefusal { .. }
                | RedirectRefusalDetail::ReplayedFailure { .. }
                | RedirectRefusalDetail::LiveLeaseConflict
                | RedirectRefusalDetail::KeyPayloadMismatch
                | RedirectRefusalDetail::AlreadyClaimedSingleUseOutput,
            )
            | None => None,
        };
        let unconsumed_single_use_form = error
            .unconsumed_single_use_form()
            .map(|descriptor| descriptor.to_string());
        let unconsumed_secret_form = error
            .unconsumed_secret_form()
            .map(|descriptor| descriptor.to_string());

        tracing::warn!(
            outcome = "err",
            duration_micros = duration_micros,
            disposition = disposition,
            cause_kind = cause_kind,
            refusal_kind = refusal_kind,
            receipt_slot = receipt_slot,
            unselected_identifier = unselected_identifier,
            unconsumed_single_use_form = unconsumed_single_use_form.as_deref(),
            unconsumed_secret_form = unconsumed_secret_form.as_deref(),
        );
    }
}
