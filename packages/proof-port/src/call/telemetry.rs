//! Direct workspace `tracing` `"proof_port.call"` boundary span, monotonic write-only telemetry duration timer, secret-free outcome event emission, and inner dispatch execution for [`super::call_delivery_proof`].

use std::fmt::Write;

use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, WrapCoinsFormDescriptor,
};

use crate::acceptance::{
    DeliveryProofAcceptanceDeps, DeliveryProofAcceptanceParams, DeliveryProofAcceptancePayload,
    accept_delivery_proof_forms,
};
use crate::declaration::{
    DeliveryProofCrossSlotRelation, DeliveryProofInputSlot, DeliveryProofOperationKind,
};
use crate::error::{
    DeliveryProofError, DeliveryProofErrorConstructorParams, DeliveryProofFailureEnvelope,
    DeliveryProofPreEffectDisposition, DeliveryProofRefusalDetail, DeliveryProofUnconsumedInputs,
};
use crate::port::{
    DeliveryProofInvocationEnvelope, DeliveryProofOperationOutput, ProveMintParams,
    ProveMintPayload, ProveTransferParams, ProveTransferPayload, VerifyDeliveryParams,
    VerifyDeliveryPayload,
};

use tracing::Instrument;

use super::interface::{
    DeliveryProofCallDeps, DeliveryProofCallFuture, DeliveryProofCallParams,
    DeliveryProofCallPayload, DeliveryProofCallReturn,
};
use super::projections_and_checks::{project_composition_refusal, verify_operation_output};

pub(super) const PROOF_PORT_CALL_SPAN_NAME: &str = "proof_port.call";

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

struct ProjectedRefusalTelemetry {
    cause_kind: &'static str,
    refusal_kind: Option<&'static str>,
    refused_identifier: Option<&'static str>,
    expected_slot: Option<&'static str>,
    violated_relation: Option<&'static str>,
    expected_form: Option<String>,
    actual_form: Option<String>,
    replayed_outcome_kind: Option<&'static str>,
    replayed_record_version: Option<&'static str>,
}

impl ProjectedRefusalTelemetry {
    fn from_error(error: &DeliveryProofError) -> Self {
        match error.refusal_detail() {
            None => Self {
                cause_kind: "member_source",
                refusal_kind: None,
                refused_identifier: None,
                expected_slot: None,
                violated_relation: None,
                expected_form: None,
                actual_form: None,
                replayed_outcome_kind: None,
                replayed_record_version: None,
            },
            Some(DeliveryProofRefusalDetail::ReceiptFormRefusal {
                expected_slot,
                violated_relation,
                expected_form,
                actual_form,
            }) => Self {
                cause_kind: "refusal_detail",
                refusal_kind: Some("receipt_form_refusal"),
                refused_identifier: None,
                expected_slot: Some(expected_slot.name()),
                violated_relation: violated_relation.map(DeliveryProofCrossSlotRelation::name),
                expected_form: expected_form.map(|form| form.to_string()),
                actual_form: actual_form.map(|form| form.to_string()),
                replayed_outcome_kind: None,
                replayed_record_version: None,
            },
            Some(DeliveryProofRefusalDetail::UnselectedIdentifier { identifier }) => Self {
                cause_kind: "refusal_detail",
                refusal_kind: Some("unselected_identifier"),
                refused_identifier: Some(identifier.name()),
                expected_slot: None,
                violated_relation: None,
                expected_form: None,
                actual_form: None,
                replayed_outcome_kind: None,
                replayed_record_version: None,
            },
            Some(DeliveryProofRefusalDetail::ReplayedFailure { outcome }) => Self {
                cause_kind: "refusal_detail",
                refusal_kind: Some("replayed_failure"),
                refused_identifier: None,
                expected_slot: None,
                violated_relation: None,
                expected_form: None,
                actual_form: None,
                replayed_outcome_kind: Some(outcome.outcome_kind().name()),
                replayed_record_version: Some(outcome.record_version().name()),
            },
            Some(DeliveryProofRefusalDetail::LiveLeaseConflict) => Self {
                cause_kind: "refusal_detail",
                refusal_kind: Some("live_lease_conflict"),
                refused_identifier: None,
                expected_slot: None,
                violated_relation: None,
                expected_form: None,
                actual_form: None,
                replayed_outcome_kind: None,
                replayed_record_version: None,
            },
            Some(DeliveryProofRefusalDetail::KeyPayloadMismatch) => Self {
                cause_kind: "refusal_detail",
                refusal_kind: Some("key_payload_mismatch"),
                refused_identifier: None,
                expected_slot: None,
                violated_relation: None,
                expected_form: None,
                actual_form: None,
                replayed_outcome_kind: None,
                replayed_record_version: None,
            },
            Some(DeliveryProofRefusalDetail::AlreadyClaimedSingleUseOutput) => Self {
                cause_kind: "refusal_detail",
                refusal_kind: Some("already_claimed_single_use_output"),
                refused_identifier: None,
                expected_slot: None,
                violated_relation: None,
                expected_form: None,
                actual_form: None,
                replayed_outcome_kind: None,
                replayed_record_version: None,
            },
        }
    }
}

pub(super) struct DeliveryProofCallTelemetryContext {
    run_key: String,
    stage_id: String,
    member_id: &'static str,
    idempotency_scope: &'static str,
    issued_at_unix_millis: u64,
    has_input_fingerprint: bool,
    operation: &'static str,
    envelope_operation: &'static str,
    purpose: &'static str,
    verifier_form: &'static str,
    credential_form: &'static str,
    chain_forms: &'static str,
}

impl DeliveryProofCallTelemetryContext {
    pub(super) fn from_call(
        params: &DeliveryProofCallParams,
        payload: &DeliveryProofCallPayload,
    ) -> Self {
        let key = &payload.context.idempotency_key;
        Self {
            run_key: encode_lowercase_hex(key.correlation_id()),
            stage_id: encode_lowercase_hex(key.stage_identity_digest()),
            member_id: params.identifier.name(),
            idempotency_scope: key.scope_kind().name(),
            issued_at_unix_millis: key.issued_at_unix_millis(),
            has_input_fingerprint: payload.context.input_fingerprint.is_some(),
            operation: params.plan_params.operation.name(),
            envelope_operation: payload.operation_kind().name(),
            purpose: params.plan_params.purpose.name(),
            verifier_form: params.plan_params.verifier_form.name(),
            credential_form: params.plan_params.credential_form.name(),
            chain_forms: params.plan_params.chain_forms.name(),
        }
    }

    pub(super) fn build_span(&self) -> tracing::Span {
        tracing::info_span!(
            PROOF_PORT_CALL_SPAN_NAME,
            run_key = self.run_key.as_str(),
            stage_id = self.stage_id.as_str(),
            member_id = self.member_id,
            idempotency_scope = self.idempotency_scope,
            issued_at_unix_millis = self.issued_at_unix_millis,
            has_input_fingerprint = self.has_input_fingerprint,
            operation = self.operation,
            envelope_operation = self.envelope_operation,
            purpose = self.purpose,
            verifier_form = self.verifier_form,
            credential_form = self.credential_form,
            chain_forms = self.chain_forms,
        )
    }

    fn emit_ok_event(&self, duration_micros: u64, output: &DeliveryProofOperationOutput) {
        match output {
            DeliveryProofOperationOutput::MintProof(mint_out) => {
                tracing::info!(
                    outcome = "ok",
                    disposition = "ok",
                    duration_micros = duration_micros,
                    run_key = self.run_key.as_str(),
                    stage_id = self.stage_id.as_str(),
                    member_id = self.member_id,
                    operation = self.operation,
                    purpose = self.purpose,
                    verifier_form = self.verifier_form,
                    chain_forms = self.chain_forms,
                    output_kind = "mint_proof",
                    statement_form = mint_out.statement_form.name(),
                    proof_form = mint_out.proof.form_descriptor().name(),
                    credential_form = mint_out.credential_form.name(),
                    witness_commit_mode = mint_out.witness_commit_receipt.commit_mode.name(),
                    wrap_coins_commit_mode = mint_out.wrap_coins_commit_receipt.commit_mode.name(),
                );
            }
            DeliveryProofOperationOutput::TransferProof(transfer_out) => {
                let used_author_secret_form = transfer_out
                    .used_author_envelope_secret_key
                    .map(EnvelopeSecretKeyFormDescriptor::name);
                tracing::info!(
                    outcome = "ok",
                    disposition = "ok",
                    duration_micros = duration_micros,
                    run_key = self.run_key.as_str(),
                    stage_id = self.stage_id.as_str(),
                    member_id = self.member_id,
                    operation = self.operation,
                    purpose = self.purpose,
                    verifier_form = self.verifier_form,
                    chain_forms = self.chain_forms,
                    output_kind = "transfer_proof",
                    statement_form = transfer_out.statement_form.name(),
                    proof_form = transfer_out.proof.form_descriptor().name(),
                    credential_form = transfer_out.credential_form.name(),
                    witness_commit_mode = transfer_out.witness_commit_receipt.commit_mode.name(),
                    wrap_coins_commit_mode =
                        transfer_out.wrap_coins_commit_receipt.commit_mode.name(),
                    used_author_envelope_secret_key_form = used_author_secret_form,
                );
            }
            DeliveryProofOperationOutput::VerifiedDelivery(verify_out) => {
                tracing::info!(
                    outcome = "ok",
                    disposition = "ok",
                    duration_micros = duration_micros,
                    run_key = self.run_key.as_str(),
                    stage_id = self.stage_id.as_str(),
                    member_id = self.member_id,
                    operation = self.operation,
                    purpose = self.purpose,
                    verifier_form = self.verifier_form,
                    chain_forms = self.chain_forms,
                    output_kind = "verified_delivery",
                    statement_form = verify_out.statement_form.name(),
                    proof_form = verify_out.proof_form.name(),
                    credential_form = verify_out.binding.credential_form.name(),
                    statement_version = verify_out.binding.statement_version.name(),
                    identity_scope = verify_out.binding.identity_scope.name(),
                );
            }
        }
    }

    fn emit_err_event(&self, duration_micros: u64, error: &DeliveryProofError) {
        let projected = ProjectedRefusalTelemetry::from_error(error);
        let unconsumed = error.unconsumed_input_descriptors();
        let unconsumed_witness_form = unconsumed
            .witness_form
            .map(ReissueWitnessFormDescriptor::name);
        let unconsumed_credential_form = unconsumed
            .credential_form
            .map(CredentialProductFormDescriptor::name);
        let unconsumed_wrap_coins_form = unconsumed
            .wrap_coins_form
            .map(WrapCoinsFormDescriptor::name);
        let unconsumed_single_use_wrapper_form = unconsumed
            .single_use_wrapper_form
            .map(|form| form.to_string());
        tracing::warn!(
            outcome = "err",
            duration_micros = duration_micros,
            run_key = self.run_key.as_str(),
            stage_id = self.stage_id.as_str(),
            member_id = self.member_id,
            operation = self.operation,
            envelope_operation = self.envelope_operation,
            purpose = self.purpose,
            verifier_form = self.verifier_form,
            credential_form = self.credential_form,
            chain_forms = self.chain_forms,
            disposition = error.disposition().name(),
            cause_kind = projected.cause_kind,
            refusal_kind = projected.refusal_kind,
            refused_identifier = projected.refused_identifier,
            expected_slot = projected.expected_slot,
            violated_relation = projected.violated_relation,
            expected_form = projected.expected_form.as_deref(),
            actual_form = projected.actual_form.as_deref(),
            replayed_outcome_kind = projected.replayed_outcome_kind,
            replayed_record_version = projected.replayed_record_version,
            has_unconsumed_inputs = error.has_unconsumed_inputs(),
            unconsumed_witness_form = unconsumed_witness_form,
            unconsumed_credential_form = unconsumed_credential_form,
            unconsumed_wrap_coins_form = unconsumed_wrap_coins_form,
            unconsumed_single_use_wrapper_form = unconsumed_single_use_wrapper_form.as_deref(),
        );
    }

    pub(super) fn emit_outcome_event(
        &self,
        duration_micros: u64,
        outcome: &DeliveryProofCallReturn,
    ) {
        match outcome {
            Ok(output) => self.emit_ok_event(duration_micros, output),
            Err(error) => self.emit_err_event(duration_micros, error),
        }
    }
}

pub(super) fn execute_instrumented_delivery_proof_call<'a>(
    deps: &'a DeliveryProofCallDeps,
    params: DeliveryProofCallParams,
    payload: DeliveryProofCallPayload,
) -> DeliveryProofCallFuture<'a> {
    let telemetry_ctx = DeliveryProofCallTelemetryContext::from_call(&params, &payload);
    let span = telemetry_ctx.build_span();
    Box::pin(
        async move {
            let timer = TelemetryTimer::start();
            let outcome: DeliveryProofCallReturn = async {
                let Some(registered) = deps.members.get(&params.identifier) else {
                    return Err(DeliveryProofError::new(
                        DeliveryProofErrorConstructorParams {
                            context: params.error_context(),
                            envelope: DeliveryProofFailureEnvelope::UnselectedMember {
                                disposition: DeliveryProofPreEffectDisposition::ValueRefusal,
                                identifier: params.identifier,
                                unconsumed_inputs: payload.into_unconsumed_inputs(),
                            },
                        },
                    ));
                };
                if registered.declaration.identifier() != params.identifier {
                    return Err(DeliveryProofError::new(
                        DeliveryProofErrorConstructorParams {
                            context: params.error_context(),
                            envelope: DeliveryProofFailureEnvelope::UnselectedMember {
                                disposition: DeliveryProofPreEffectDisposition::ValueRefusal,
                                identifier: params.identifier,
                                unconsumed_inputs: payload.into_unconsumed_inputs(),
                            },
                        },
                    ));
                }
                if payload.operation_kind() != params.plan_params.operation {
                    let expected_slot = match params.plan_params.operation {
                        DeliveryProofOperationKind::ProveMint
                        | DeliveryProofOperationKind::ProveTransfer => {
                            DeliveryProofInputSlot::SingleUseWitness
                        }
                        DeliveryProofOperationKind::Verify => DeliveryProofInputSlot::DeliveryProof,
                    };
                    return Err(DeliveryProofError::new(
                        DeliveryProofErrorConstructorParams {
                            context: params.error_context(),
                            envelope: DeliveryProofFailureEnvelope::ReceiptForm {
                                expected_slot,
                                violated_relation: None,
                                expected_form: None,
                                actual_form: None,
                                unconsumed_inputs: payload.into_unconsumed_inputs(),
                            },
                        },
                    ));
                }
                let accepted_forms = match accept_delivery_proof_forms(
                    &DeliveryProofAcceptanceDeps,
                    DeliveryProofAcceptanceParams {
                        declaration: registered.declaration.clone(),
                        plan_params: params.plan_params,
                    },
                    DeliveryProofAcceptancePayload {
                        input_forms: payload.input_form_set(),
                        companion_forms: None,
                    },
                ) {
                    Ok(forms) => forms,
                    Err(refusal) => {
                        let projection = project_composition_refusal(&refusal);
                        return Err(DeliveryProofError::new(
                            DeliveryProofErrorConstructorParams {
                                context: params.error_context(),
                                envelope: DeliveryProofFailureEnvelope::ReceiptForm {
                                    expected_slot: projection.expected_slot,
                                    violated_relation: projection.violated_relation,
                                    expected_form: projection.expected_form,
                                    actual_form: projection.actual_form,
                                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                                },
                            },
                        ));
                    }
                };

                let port = registered.port.as_ref();
                let DeliveryProofCallPayload { context, envelope } = payload;
                let operation_output = match envelope {
                    DeliveryProofInvocationEnvelope::ProveMint(input) => {
                        let mint_output = port
                            .prove_mint(
                                ProveMintParams {
                                    plan_params: params.plan_params,
                                },
                                ProveMintPayload { context, input },
                            )
                            .await?;
                        DeliveryProofOperationOutput::MintProof(mint_output)
                    }
                    DeliveryProofInvocationEnvelope::ProveTransfer(input) => {
                        let transfer_output = port
                            .prove_transfer(
                                ProveTransferParams {
                                    plan_params: params.plan_params,
                                },
                                ProveTransferPayload { context, input },
                            )
                            .await?;
                        DeliveryProofOperationOutput::TransferProof(transfer_output)
                    }
                    DeliveryProofInvocationEnvelope::Verify(input) => {
                        let verify_output = port
                            .verify(
                                VerifyDeliveryParams {
                                    plan_params: params.plan_params,
                                },
                                VerifyDeliveryPayload { context, input },
                            )
                            .await?;
                        DeliveryProofOperationOutput::VerifiedDelivery(verify_output)
                    }
                };
                if let Err(projection) =
                    verify_operation_output(params.plan_params, &accepted_forms, &operation_output)
                {
                    return Err(DeliveryProofError::new(
                        DeliveryProofErrorConstructorParams {
                            context: params.error_context(),
                            envelope: DeliveryProofFailureEnvelope::ReceiptForm {
                                expected_slot: projection.expected_slot,
                                violated_relation: projection.violated_relation,
                                expected_form: projection.expected_form,
                                actual_form: projection.actual_form,
                                unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
                            },
                        },
                    ));
                }
                Ok(operation_output)
            }
            .await;
            telemetry_ctx.emit_outcome_event(timer.elapsed_micros(), &outcome);
            outcome
        }
        .instrument(span),
    )
}
