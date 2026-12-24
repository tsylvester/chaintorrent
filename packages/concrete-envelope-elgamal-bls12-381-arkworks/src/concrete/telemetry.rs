//! Direct workspace `tracing` span construction, write-only telemetry duration timer, and secret-free structured `tracing::info!` / `tracing::warn!` outcome event emitters for [`super::ElgamalBls12_381ArkworksConcrete`].

use std::fmt::Write;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use envelope_port::declaration::{EnvelopeIdentifier, EnvelopeOperation};
use envelope_port::error::{EnvelopeError, EnvelopeRefusalKind};
use envelope_port::port::{
    EnvelopeGenerateKeysOutput, EnvelopeGenerateKeysReturn, EnvelopeUnwrapOutput,
    EnvelopeUnwrapReturn, EnvelopeVerifyPopOutput, EnvelopeVerifyPopReturn, EnvelopeWrapOutput,
    EnvelopeWrapReturn,
};

use crate::error::ElgamalBls12_381ArkworksError;

use super::interface::ELGAMAL_BLS12_381_CONCRETE_SPAN_NAME;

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

pub(super) fn build_concrete_span(
    idempotency_key: StageIdempotencyKey,
    operation: EnvelopeOperation,
) -> tracing::Span {
    let run_key = encode_lowercase_hex(idempotency_key.correlation_id());
    let stage_digest_hex = encode_lowercase_hex(idempotency_key.stage_identity_digest());
    let stage_id = format!("{}:{stage_digest_hex}", idempotency_key.scope_kind().name());
    tracing::info_span!(
        ELGAMAL_BLS12_381_CONCRETE_SPAN_NAME,
        run_key = run_key.as_str(),
        stage_id = stage_id.as_str(),
        member_id = EnvelopeIdentifier::ElgamalBls12_381Arkworks.name(),
        operation = operation.name(),
    )
}

fn emit_err_event(duration_micros: u64, error: &EnvelopeError) {
    let disposition = error.disposition().name();
    let cause_kind = error.cause_kind().name();
    let refusal_kind = error.refusal_kind().map(EnvelopeRefusalKind::name);
    let concrete_error = error.downcast_member_source_ref::<ElgamalBls12_381ArkworksError>();
    let concrete_error_kind = concrete_error.map(|err| err.kind().name());
    let concrete_refusal_kind = concrete_error
        .and_then(ElgamalBls12_381ArkworksError::concrete_refusal)
        .map(|detail| detail.kind().name());
    let unconsumed_single_use_count = u64::from(error.has_unconsumed_single_use_inputs());
    tracing::warn!(
        outcome = "err",
        duration_micros = duration_micros,
        disposition = disposition,
        cause_kind = cause_kind,
        refusal_kind = refusal_kind,
        concrete_error_kind = concrete_error_kind,
        concrete_refusal_kind = concrete_refusal_kind,
        unconsumed_single_use_count = unconsumed_single_use_count,
    );
}

pub(super) fn emit_generate_keys_outcome(
    duration_micros: u64,
    outcome: &EnvelopeGenerateKeysReturn,
) {
    match outcome {
        Ok(EnvelopeGenerateKeysOutput::RecipientDelivery(out)) => {
            tracing::info!(
                outcome = "ok",
                duration_micros = duration_micros,
                operation = EnvelopeOperation::GenerateKeys.name(),
                generated_public_key_form = out.generated_public_key.form_descriptor().name(),
                generated_secret_key_form = out.generated_secret_key.form_descriptor().name(),
                registration_pop_form = out.registration_pop.form_descriptor().name(),
            );
        }
        Ok(EnvelopeGenerateKeysOutput::PairwiseDevicePairing(out)) => {
            tracing::info!(
                outcome = "ok",
                duration_micros = duration_micros,
                operation = EnvelopeOperation::GenerateKeys.name(),
                generated_public_key_form = out.generated_public_key.form_descriptor().name(),
                generated_secret_key_form = out.generated_secret_key.form_descriptor().name(),
            );
        }
        Err(error) => emit_err_event(duration_micros, error),
    }
}

pub(super) fn emit_verify_pop_outcome(duration_micros: u64, outcome: &EnvelopeVerifyPopReturn) {
    match outcome {
        Ok(EnvelopeVerifyPopOutput::RecipientDelivery(out)) => {
            tracing::info!(
                outcome = "ok",
                duration_micros = duration_micros,
                operation = EnvelopeOperation::VerifyPop.name(),
                verified_pop_algebra = out.verified_pop_form.envelope_algebra().name(),
                verified_public_key_form = out.recipient_public_key.form_descriptor().name(),
            );
        }
        Ok(EnvelopeVerifyPopOutput::PairwiseDevicePairing(out)) => {
            tracing::info!(
                outcome = "ok",
                duration_micros = duration_micros,
                operation = EnvelopeOperation::VerifyPop.name(),
                verified_pop_algebra = out.verified_pop_form.envelope_algebra().name(),
                verified_public_key_form = out.recipient_public_key.form_descriptor().name(),
            );
        }
        Err(error) => emit_err_event(duration_micros, error),
    }
}

pub(super) fn emit_wrap_outcome(duration_micros: u64, outcome: &EnvelopeWrapReturn) {
    match outcome {
        Ok(EnvelopeWrapOutput::RecipientDelivery(out)) => {
            tracing::info!(
                outcome = "ok",
                duration_micros = duration_micros,
                operation = EnvelopeOperation::Wrap.name(),
                wrapped_envelope_form = out.wrapped_envelope.form_descriptor().name(),
                wrap_coins_commit_mode = out.wrap_coins_commit_receipt.commit_mode.name(),
                wrap_coins_commit_scope =
                    out.wrap_coins_commit_receipt.form_descriptor.scope().name(),
            );
        }
        Ok(EnvelopeWrapOutput::PairwiseDevicePairing(out)) => {
            tracing::info!(
                outcome = "ok",
                duration_micros = duration_micros,
                operation = EnvelopeOperation::Wrap.name(),
                wrapped_envelope_form = out.wrapped_envelope.form_descriptor().name(),
                wrap_coins_commit_mode = out.wrap_coins_commit_receipt.commit_mode.name(),
                wrap_coins_commit_scope =
                    out.wrap_coins_commit_receipt.form_descriptor.scope().name(),
            );
        }
        Err(error) => emit_err_event(duration_micros, error),
    }
}

pub(super) fn emit_unwrap_outcome(duration_micros: u64, outcome: &EnvelopeUnwrapReturn) {
    match outcome {
        Ok(EnvelopeUnwrapOutput::RecipientDelivery(out)) => {
            tracing::info!(
                outcome = "ok",
                duration_micros = duration_micros,
                operation = EnvelopeOperation::Unwrap.name(),
                decrypted_credential_form = out.decrypted_credential.form_descriptor().name(),
            );
        }
        Ok(EnvelopeUnwrapOutput::PairwiseDevicePairing(out)) => {
            tracing::info!(
                outcome = "ok",
                duration_micros = duration_micros,
                operation = EnvelopeOperation::Unwrap.name(),
                synced_secrets_form = out.synced_secrets_form.name(),
            );
        }
        Err(error) => emit_err_event(duration_micros, error),
    }
}
