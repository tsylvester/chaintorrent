//! Direct workspace `tracing` instrumentation (span creation, monotonic telemetry duration, and
//! secret-free `info!` / `warn!` outcome events) for [`super`] (`CR-01`, `CR-07`).

use std::fmt::Write;

use cipher_port::declaration::CipherIvFormDescriptor;
use cipher_port::error::CipherRefusalKind;
use cipher_port::port::{CipherPortParams, CipherPortPayload, CipherPortReturn};
use protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor;

use crate::error::Aes256CtrError;

/// Monotonic elapsed-time helper strictly for telemetry event fields (never read by domain logic).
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

    pub(super) fn elapsed_nanos(&self) -> u128 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.started_at.elapsed().as_nanos()
        }
        #[cfg(target_arch = "wasm32")]
        {
            0_u128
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

/// Builds the direct `tracing::info_span!` wrapping every `ICipherPort::invoke` call with
/// secret-free correlation, scope, digest, member, and operation metadata.
pub(super) fn build_invoke_span(
    member_name: &'static str,
    params: &CipherPortParams,
    payload: &CipherPortPayload,
) -> tracing::Span {
    let correlation_id = encode_lowercase_hex(payload.idempotency_key.correlation_id());
    let stage_identity_digest =
        encode_lowercase_hex(payload.idempotency_key.stage_identity_digest());
    tracing::info_span!(
        "concrete_cipher_aes_256_ctr.invoke",
        correlation_id = correlation_id.as_str(),
        scope_kind = payload.idempotency_key.scope_kind().name(),
        stage_identity_digest = stage_identity_digest.as_str(),
        member = member_name,
        operation = params.plan_params.operation.name(),
    )
}

/// Emits a secret-free structured `tracing` outcome event inside the active invoke span carrying
/// elapsed telemetry nanoseconds and closed form/error/single-use recovery metadata.
pub(super) fn emit_outcome_event(elapsed_nanos: u128, outcome: &CipherPortReturn) {
    match outcome {
        Ok(output) => {
            let output_slice_form = output.output_slice.form_descriptor().name();
            let committed_iv_form = output
                .committed_cipher_iv
                .as_ref()
                .map(|iv| iv.form_descriptor().name());
            let has_piece_group_key_commit_receipt =
                output.piece_group_key_commit_receipt.is_some();
            let has_initialization_vector_commit_receipt =
                output.initialization_vector_commit_receipt.is_some();
            tracing::info!(
                elapsed_nanos,
                output_slice_form,
                committed_iv_form,
                has_piece_group_key_commit_receipt,
                has_initialization_vector_commit_receipt,
                "AES-256-CTR cipher invocation completed",
            );
        }
        Err(error) => {
            let disposition = error.disposition().name();
            let cause_kind = error.cause_kind().name();
            let refusal_kind = error.refusal_kind().map(CipherRefusalKind::name);
            let member_error_kind = error
                .downcast_member_source_ref::<Aes256CtrError>()
                .map(|member_err| member_err.kind().name());
            let unconsumed_key_form = error
                .unconsumed_inputs()
                .piece_group_key_form()
                .map(PieceGroupKeyFormDescriptor::name);
            let unconsumed_iv_form = error
                .unconsumed_inputs()
                .initialization_vector_form()
                .map(CipherIvFormDescriptor::name);
            tracing::warn!(
                elapsed_nanos,
                disposition,
                cause_kind,
                refusal_kind,
                member_error_kind,
                unconsumed_key_form,
                unconsumed_iv_form,
                "AES-256-CTR cipher invocation refused",
            );
        }
    }
}
