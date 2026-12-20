//! Secret-free `tracing` spans, WASM-compatible monotonic elapsed-microsecond telemetry, and structured outcome events for [`super`] (`CR-03`).

use std::fmt::Write;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, SignatureIdentifier, SignatureLayerRole,
    SignatureMessageFormDescriptor, SignatureOperationKind, SignatureVerificationFormDescriptor,
    SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
};
use signature_port::error::{SignatureError, SignatureErrorCauseRef};

use crate::error::MlDsa87Error;

use super::interface::{ML_DSA_87_SIGN_SPAN_NAME, ML_DSA_87_VERIFY_SPAN_NAME};

/// Write-only monotonic microsecond timer (`std::time::Instant` off-WASM, `0_u64` on `wasm32`) that never enters any branch, product, or error (`CR-03`).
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

pub(super) fn build_sign_span(
    idempotency_key: &StageIdempotencyKey,
    member_identifier: SignatureIdentifier,
    layer_role: SignatureLayerRole,
) -> tracing::Span {
    let run_key = encode_lowercase_hex(idempotency_key.correlation_id());
    let stage_digest_hex = encode_lowercase_hex(idempotency_key.stage_identity_digest());
    let stage_id = format!("{}:{stage_digest_hex}", idempotency_key.scope_kind().name());
    tracing::info_span!(
        ML_DSA_87_SIGN_SPAN_NAME,
        run_key = run_key.as_str(),
        stage_id = stage_id.as_str(),
        member_id = member_identifier.name(),
        operation = SignatureOperationKind::Sign.name(),
        layer_role = layer_role.name(),
    )
}

pub(super) fn build_verify_span(
    idempotency_key: &StageIdempotencyKey,
    member_identifier: SignatureIdentifier,
    layer_role: SignatureLayerRole,
) -> tracing::Span {
    let run_key = encode_lowercase_hex(idempotency_key.correlation_id());
    let stage_digest_hex = encode_lowercase_hex(idempotency_key.stage_identity_digest());
    let stage_id = format!("{}:{stage_digest_hex}", idempotency_key.scope_kind().name());
    tracing::info_span!(
        ML_DSA_87_VERIFY_SPAN_NAME,
        run_key = run_key.as_str(),
        stage_id = stage_id.as_str(),
        member_id = member_identifier.name(),
        operation = SignatureOperationKind::Verify.name(),
        layer_role = layer_role.name(),
    )
}

pub(super) struct SignTelemetryContext {
    pub(super) member_identifier: SignatureIdentifier,
    pub(super) layer_role: SignatureLayerRole,
    pub(super) signing_key_form: SigningKeyFormDescriptor,
    pub(super) message_form: SignatureMessageFormDescriptor,
}

pub(super) struct VerifyTelemetryContext {
    pub(super) member_identifier: SignatureIdentifier,
    pub(super) layer_role: SignatureLayerRole,
    pub(super) verifying_key_form: VerifyingKeyFormDescriptor,
    pub(super) message_form: SignatureMessageFormDescriptor,
    pub(super) signature_form: DigitalSignatureFormDescriptor,
}

fn error_detail_summary(error: &SignatureError) -> &'static str {
    match error.cause() {
        SignatureErrorCauseRef::RefusalDetail(detail) => detail.kind().name(),
        SignatureErrorCauseRef::MemberSource(_) => error
            .downcast_member_source::<MlDsa87Error>()
            .map_or("member_source", |member| member.kind().name()),
    }
}

pub(super) fn emit_sign_ok_event(
    ctx: &SignTelemetryContext,
    emitted_form: DigitalSignatureFormDescriptor,
    duration_micros: u64,
) {
    tracing::info!(
        outcome = "ok",
        duration_micros = duration_micros,
        member_id = ctx.member_identifier.name(),
        operation = SignatureOperationKind::Sign.name(),
        layer_role = ctx.layer_role.name(),
        signing_key_form = ctx.signing_key_form.name(),
        message_form = ctx.message_form.name(),
        emitted_form = emitted_form.name(),
        "ml_dsa_87 sign completed",
    );
}

pub(super) fn emit_sign_err_event(
    ctx: &SignTelemetryContext,
    error: &SignatureError,
    duration_micros: u64,
) {
    let detail = error_detail_summary(error);
    tracing::warn!(
        outcome = "err",
        duration_micros = duration_micros,
        member_id = ctx.member_identifier.name(),
        operation = SignatureOperationKind::Sign.name(),
        layer_role = ctx.layer_role.name(),
        signing_key_form = ctx.signing_key_form.name(),
        message_form = ctx.message_form.name(),
        disposition = error.disposition().name(),
        cause_kind = error.cause_kind().name(),
        refusal_detail = detail,
        "ml_dsa_87 sign failed",
    );
}

pub(super) fn emit_verify_ok_event(
    ctx: &VerifyTelemetryContext,
    emitted_form: SignatureVerificationFormDescriptor,
    duration_micros: u64,
) {
    tracing::info!(
        outcome = "ok",
        duration_micros = duration_micros,
        member_id = ctx.member_identifier.name(),
        operation = SignatureOperationKind::Verify.name(),
        layer_role = ctx.layer_role.name(),
        verifying_key_form = ctx.verifying_key_form.name(),
        message_form = ctx.message_form.name(),
        signature_form = ctx.signature_form.name(),
        emitted_form = emitted_form.name(),
        "ml_dsa_87 verify completed",
    );
}

pub(super) fn emit_verify_err_event(
    ctx: &VerifyTelemetryContext,
    error: &SignatureError,
    duration_micros: u64,
) {
    let detail = error_detail_summary(error);
    tracing::warn!(
        outcome = "err",
        duration_micros = duration_micros,
        member_id = ctx.member_identifier.name(),
        operation = SignatureOperationKind::Verify.name(),
        layer_role = ctx.layer_role.name(),
        verifying_key_form = ctx.verifying_key_form.name(),
        message_form = ctx.message_form.name(),
        signature_form = ctx.signature_form.name(),
        disposition = error.disposition().name(),
        cause_kind = error.cause_kind().name(),
        refusal_detail = detail,
        "ml_dsa_87 verify failed",
    );
}
