//! Private direct `tracing` span and structured event helpers for [`super::substitute_verify`].

use std::fmt::Write as _;

use crate::error::ArtifactVerifierRefusalDetailKind;
use crate::port::{ArtifactVerifierPortPayload, ArtifactVerifierPortReturn};

pub(super) enum VerifyLimitEvent {
    None,
    ServiceModeUnavailableOrElapsed {
        service_mode: &'static str,
    },
    BoundReached {
        setting: &'static str,
        limit: u64,
        actual: u64,
    },
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(super) fn build_verify_span(
    verifier_name: &'static str,
    payload: &ArtifactVerifierPortPayload,
) -> tracing::Span {
    let exec_key = payload.execution_context.execution_idempotency_key();
    let execution_scope = exec_key.execution_scope_kind().name();
    let correlation_id_hex = encode_lower_hex(exec_key.correlation_id());
    let stage_identity_digest_hex = encode_lower_hex(exec_key.stage_identity_digest());
    let issued_at_unix_millis = exec_key.issued_at_unix_millis();
    tracing::info_span!(
        "artifact_verifier_port_substitute",
        verifier = verifier_name,
        execution_scope = execution_scope,
        correlation_id = correlation_id_hex.as_str(),
        stage_identity_digest = stage_identity_digest_hex.as_str(),
        issued_at_unix_millis = issued_at_unix_millis,
    )
}

pub(super) fn emit_verify_events(
    verifier_name: &'static str,
    duration_micros: u64,
    limit_event: VerifyLimitEvent,
    outcome: &ArtifactVerifierPortReturn,
) {
    match limit_event {
        VerifyLimitEvent::None => {}
        VerifyLimitEvent::ServiceModeUnavailableOrElapsed { service_mode } => {
            tracing::warn!(
                verifier = verifier_name,
                service_mode = service_mode,
                "artifact verifier substitute outer-edge pre-effect failure"
            );
        }
        VerifyLimitEvent::BoundReached {
            setting,
            limit,
            actual,
        } => {
            tracing::warn!(
                verifier = verifier_name,
                setting = setting,
                limit = limit,
                actual = actual,
                "artifact verifier substitute reached configured bound"
            );
        }
    }
    match outcome {
        Ok(output) => {
            tracing::info!(
                verifier = verifier_name,
                duration_micros = duration_micros,
                attestation_form = output.output_forms().attestation_form.name(),
                single_use_ticket_committed = output.single_use_commit_receipt.is_some(),
                "artifact verifier substitute verification succeeded"
            );
        }
        Err(error) => {
            let disposition = error.disposition().name();
            let refusal_detail_kind = error
                .refusal_detail_kind()
                .map(ArtifactVerifierRefusalDetailKind::name);
            let refusal_detail = error.refusal_detail().map(ToString::to_string);
            let recovery_action = error.recovery_action().name();
            let unconsumed_ticket_form = error
                .unconsumed_single_use_ticket_form()
                .map(|form| form.to_string());
            tracing::warn!(
                verifier = verifier_name,
                duration_micros = duration_micros,
                disposition = disposition,
                refusal_detail_kind = refusal_detail_kind,
                refusal_detail = refusal_detail.as_deref(),
                recovery_action = recovery_action,
                unconsumed_ticket_form = unconsumed_ticket_form.as_deref(),
                "artifact verifier substitute verification refused or failed"
            );
        }
    }
}
