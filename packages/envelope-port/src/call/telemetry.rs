//! Direct workspace `tracing` `"envelope_port.call"` span construction, monotonic write-only telemetry duration timer, and secret-free structured outcome events for [`super::call_envelope`].

use std::fmt::Write;

use protocol_products::envelope_and_pop_forms::WrapCoinsFormDescriptor;

use crate::declaration::EnvelopeCrossSlotRelation;
use crate::error::{EnvelopeError, EnvelopeReceiptRefusalReason, EnvelopeRefusalDetail};
use crate::port::{
    EnvelopeGenerateKeysOutput, EnvelopeUnwrapOutput, EnvelopeVerifyPopOutput, EnvelopeWrapOutput,
};

use super::interface::{
    EnvelopeCallOutput, EnvelopeCallParams, EnvelopeCallPayload, EnvelopeCallReturn,
};

const ENVELOPE_PORT_CALL_SPAN_NAME: &str = "envelope_port.call";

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

pub(super) fn build_envelope_call_span(
    params: &EnvelopeCallParams,
    payload: &EnvelopeCallPayload,
) -> tracing::Span {
    let run_key = encode_lowercase_hex(payload.idempotency_key.correlation_id());
    let stage_digest_hex = encode_lowercase_hex(payload.idempotency_key.stage_identity_digest());
    let stage_id = format!(
        "{}:{stage_digest_hex}",
        payload.idempotency_key.scope_kind().name()
    );
    tracing::info_span!(
        ENVELOPE_PORT_CALL_SPAN_NAME,
        run_key = run_key.as_str(),
        stage_id = stage_id.as_str(),
        member_id = params.identifier.name(),
    )
}

fn emit_envelope_call_ok_event(duration_micros: u64, output: &EnvelopeCallOutput) {
    let operation = output.operation().name();
    let channel_role = output.channel_role().name();
    match output {
        EnvelopeCallOutput::GenerateKeys(EnvelopeGenerateKeysOutput::RecipientDelivery(out)) => {
            tracing::info!(
                outcome = "ok",
                duration_micros = duration_micros,
                operation = operation,
                channel_role = channel_role,
                generated_public_key_form = out.generated_public_key.form_descriptor().name(),
                generated_secret_key_form = out.generated_secret_key.form_descriptor().name(),
                registration_pop_form = out.registration_pop.form_descriptor().name(),
            );
        }
        EnvelopeCallOutput::GenerateKeys(EnvelopeGenerateKeysOutput::PairwiseDevicePairing(
            out,
        )) => {
            tracing::info!(
                outcome = "ok",
                duration_micros = duration_micros,
                operation = operation,
                channel_role = channel_role,
                generated_public_key_form = out.generated_public_key.form_descriptor().name(),
                generated_secret_key_form = out.generated_secret_key.form_descriptor().name(),
            );
        }
        EnvelopeCallOutput::VerifyPop(EnvelopeVerifyPopOutput::RecipientDelivery(out)) => {
            tracing::info!(
                outcome = "ok",
                duration_micros = duration_micros,
                operation = operation,
                channel_role = channel_role,
                verified_pop_algebra = out.verified_pop_form.envelope_algebra().name(),
                verified_public_key_form = out.recipient_public_key.form_descriptor().name(),
            );
        }
        EnvelopeCallOutput::VerifyPop(EnvelopeVerifyPopOutput::PairwiseDevicePairing(out)) => {
            tracing::info!(
                outcome = "ok",
                duration_micros = duration_micros,
                operation = operation,
                channel_role = channel_role,
                verified_pop_algebra = out.verified_pop_form.envelope_algebra().name(),
                verified_public_key_form = out.recipient_public_key.form_descriptor().name(),
            );
        }
        EnvelopeCallOutput::Wrap(EnvelopeWrapOutput::RecipientDelivery(out)) => {
            tracing::info!(
                outcome = "ok",
                duration_micros = duration_micros,
                operation = operation,
                channel_role = channel_role,
                wrapped_envelope_form = out.wrapped_envelope.form_descriptor().name(),
                wrap_coins_commit_mode = out.wrap_coins_commit_receipt.commit_mode.name(),
                wrap_coins_commit_scope =
                    out.wrap_coins_commit_receipt.form_descriptor.scope().name(),
            );
        }
        EnvelopeCallOutput::Wrap(EnvelopeWrapOutput::PairwiseDevicePairing(out)) => {
            tracing::info!(
                outcome = "ok",
                duration_micros = duration_micros,
                operation = operation,
                channel_role = channel_role,
                wrapped_envelope_form = out.wrapped_envelope.form_descriptor().name(),
                wrap_coins_commit_mode = out.wrap_coins_commit_receipt.commit_mode.name(),
                wrap_coins_commit_scope =
                    out.wrap_coins_commit_receipt.form_descriptor.scope().name(),
            );
        }
        EnvelopeCallOutput::Unwrap(EnvelopeUnwrapOutput::RecipientDelivery(out)) => {
            tracing::info!(
                outcome = "ok",
                duration_micros = duration_micros,
                operation = operation,
                channel_role = channel_role,
                decrypted_credential_form = out.decrypted_credential.form_descriptor().name(),
            );
        }
        EnvelopeCallOutput::Unwrap(EnvelopeUnwrapOutput::PairwiseDevicePairing(out)) => {
            tracing::info!(
                outcome = "ok",
                duration_micros = duration_micros,
                operation = operation,
                channel_role = channel_role,
                synced_secrets_form = out.synced_secrets_form.name(),
            );
        }
    }
}

#[derive(Default)]
struct RefusalTelemetryFields {
    refusal_detail: Option<&'static str>,
    receipt_refusal_reason: Option<&'static str>,
    refused_member_id: Option<&'static str>,
    expected_slot: Option<&'static str>,
    received_form_kind: Option<&'static str>,
    received_form: Option<String>,
    violated_relation: Option<&'static str>,
    expected_channel_role: Option<&'static str>,
    received_channel_role: Option<&'static str>,
    expected_operation: Option<&'static str>,
    received_operation: Option<&'static str>,
    refused_credential_form: Option<&'static str>,
    refused_hpke_kem_id: Option<&'static str>,
    refused_commit_mode: Option<&'static str>,
    refused_wrap_coins_scope: Option<&'static str>,
    refused_chain_forms: Option<&'static str>,
    refused_signer_commitment_form: Option<&'static str>,
    refused_resume_operation: Option<&'static str>,
    replayed_record_version: Option<&'static str>,
    replayed_fact_kind: Option<&'static str>,
    replayed_fencing_sequence: Option<u64>,
}

impl RefusalTelemetryFields {
    fn from_refusal_detail(detail: Option<&EnvelopeRefusalDetail>) -> Self {
        let mut fields = Self::default();
        let Some(detail) = detail else {
            return fields;
        };
        fields.refusal_detail = Some(detail.kind().name());
        match detail {
            EnvelopeRefusalDetail::UnselectedIdentifier { identifier } => {
                fields.refused_member_id = Some(identifier.name());
            }
            EnvelopeRefusalDetail::ReplayedFailure { outcome } => {
                fields.replayed_record_version = Some(outcome.record_version().name());
                fields.replayed_fact_kind = Some(outcome.observation().fact_kind().name());
                fields.replayed_fencing_sequence = Some(outcome.fencing_token().sequence());
            }
            EnvelopeRefusalDetail::LiveLeaseConflict
            | EnvelopeRefusalDetail::KeyPayloadMismatch
            | EnvelopeRefusalDetail::AlreadyClaimedSingleUseOutput => {}
            EnvelopeRefusalDetail::ReceiptFormRefusal { reason } => {
                fields.populate_receipt_reason(*reason);
            }
        }
        fields
    }

    fn populate_receipt_reason(&mut self, reason: EnvelopeReceiptRefusalReason) {
        match reason {
            EnvelopeReceiptRefusalReason::SlotFormMismatch {
                mismatch,
                violated_relation,
            } => {
                let received = mismatch.received_form();
                self.receipt_refusal_reason = Some("slot_form_mismatch");
                self.expected_slot = Some(mismatch.expected_slot().name());
                self.received_form_kind = Some(received.kind().name());
                self.received_form = Some(received.to_string());
                self.violated_relation = violated_relation.map(EnvelopeCrossSlotRelation::name);
            }
            EnvelopeReceiptRefusalReason::ChannelRoleMismatch {
                member,
                expected_role,
                received_role,
            } => {
                self.receipt_refusal_reason = Some("channel_role_mismatch");
                self.refused_member_id = Some(member.name());
                self.expected_channel_role = Some(expected_role.name());
                self.received_channel_role = Some(received_role.name());
            }
            EnvelopeReceiptRefusalReason::OperationMismatch {
                expected_operation,
                received_operation,
            } => {
                self.receipt_refusal_reason = Some("operation_mismatch");
                self.expected_operation = Some(expected_operation.name());
                self.received_operation = Some(received_operation.name());
            }
            EnvelopeReceiptRefusalReason::DisallowedCredentialForm {
                member,
                credential_form,
            } => {
                self.receipt_refusal_reason = Some("disallowed_credential_form");
                self.refused_member_id = Some(member.name());
                self.refused_credential_form = Some(credential_form.name());
            }
            EnvelopeReceiptRefusalReason::DisallowedPairwiseKemId {
                member,
                hpke_kem_id,
            } => {
                self.receipt_refusal_reason = Some("disallowed_pairwise_kem_id");
                self.refused_member_id = Some(member.name());
                self.refused_hpke_kem_id = Some(hpke_kem_id.name());
            }
            EnvelopeReceiptRefusalReason::DisallowedWrapCommitMode {
                member,
                commit_mode,
                wrap_coins_scope,
            } => {
                self.receipt_refusal_reason = Some("disallowed_wrap_commit_mode");
                self.refused_member_id = Some(member.name());
                self.refused_commit_mode = Some(commit_mode.name());
                self.refused_wrap_coins_scope = Some(wrap_coins_scope.name());
            }
            EnvelopeReceiptRefusalReason::DisallowedChainForms {
                member,
                chain_forms,
            } => {
                self.receipt_refusal_reason = Some("disallowed_chain_forms");
                self.refused_member_id = Some(member.name());
                self.refused_chain_forms = Some(chain_forms.name());
            }
            EnvelopeReceiptRefusalReason::ClassicalSignerCommitmentOnPostQuantumChain {
                member,
                chain_forms,
                signer_commitment_form,
            } => {
                self.receipt_refusal_reason =
                    Some("classical_signer_commitment_on_post_quantum_chain");
                self.refused_member_id = Some(member.name());
                self.refused_chain_forms = Some(chain_forms.name());
                self.refused_signer_commitment_form = Some(signer_commitment_form.name());
            }
            EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume { operation } => {
                self.receipt_refusal_reason = Some("unsupported_key_only_resume");
                self.refused_resume_operation = Some(operation.name());
            }
        }
    }
}

fn emit_envelope_call_err_event(duration_micros: u64, error: &EnvelopeError) {
    let disposition = error.disposition().name();
    let cause_kind = error.cause_kind().name();
    let unconsumed_single_use_count = u64::from(error.has_unconsumed_single_use_inputs());
    let unconsumed_wrap_coins_form = error
        .unconsumed_wrap_coins_form()
        .map(WrapCoinsFormDescriptor::name);
    let refusal = RefusalTelemetryFields::from_refusal_detail(error.refusal_detail());
    tracing::warn!(
        outcome = "err",
        duration_micros = duration_micros,
        disposition = disposition,
        cause_kind = cause_kind,
        refusal_detail = refusal.refusal_detail,
        unconsumed_single_use_count = unconsumed_single_use_count,
        unconsumed_wrap_coins_form = unconsumed_wrap_coins_form,
        receipt_refusal_reason = refusal.receipt_refusal_reason,
        refused_member_id = refusal.refused_member_id,
        expected_slot = refusal.expected_slot,
        received_form_kind = refusal.received_form_kind,
        received_form = refusal.received_form.as_deref(),
        violated_relation = refusal.violated_relation,
        expected_channel_role = refusal.expected_channel_role,
        received_channel_role = refusal.received_channel_role,
        expected_operation = refusal.expected_operation,
        received_operation = refusal.received_operation,
        refused_credential_form = refusal.refused_credential_form,
        refused_hpke_kem_id = refusal.refused_hpke_kem_id,
        refused_commit_mode = refusal.refused_commit_mode,
        refused_wrap_coins_scope = refusal.refused_wrap_coins_scope,
        refused_chain_forms = refusal.refused_chain_forms,
        refused_signer_commitment_form = refusal.refused_signer_commitment_form,
        refused_resume_operation = refusal.refused_resume_operation,
        replayed_record_version = refusal.replayed_record_version,
        replayed_fact_kind = refusal.replayed_fact_kind,
        replayed_fencing_sequence = refusal.replayed_fencing_sequence,
    );
}

pub(super) fn emit_envelope_call_outcome_event(duration_micros: u64, outcome: &EnvelopeCallReturn) {
    match outcome {
        Ok(output) => emit_envelope_call_ok_event(duration_micros, output),
        Err(error) => emit_envelope_call_err_event(duration_micros, error),
    }
}
