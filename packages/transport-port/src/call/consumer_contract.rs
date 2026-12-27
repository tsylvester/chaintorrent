//! Reusable `test-support` consumer contract test runner [`run_transport_consumer_contract`] for [`super`] (`SW-01`).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, InputFingerprint};
use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::declaration::{
    TransportFingerprintParams, TransportIdentifier, TransportOperationKind,
    TransportStagePlanParams, TransportTransferEnvelope, VerifiedPieceBatchPayload,
    arb_transport_transfer_envelope_for_form, build_transport_transfer_envelope_form_samples,
};
use crate::error::{
    CompareInputFingerprintsParams, DistinctInputFingerprints, InputFingerprintComparison,
};

use super::call_transport;
use super::consumer_malformed_refusals::verify_out_of_bounds_and_malformed_refusals;
use super::consumer_refusals::{ConsumerRefusalContext, verify_unaccepted_forms_and_scopes};
use super::contract_fixtures::{
    check_pre_run_stage_acceptance, check_sample_pre_decode_acceptance,
    collect_admitted_stage_plans, draw_seeded_envelopes, increment_checked_counter,
};
use super::contract_staging::{FixtureStagingInput, prepare_envelope_with_fixture_staging};
use super::interface::{TransportCallParams, TransportCallPayload};
use super::interface_contract::{
    InternalContractCountReturn, RunTransportConsumerContractDeps,
    RunTransportConsumerContractFuture, RunTransportConsumerContractParams,
    RunTransportConsumerContractPayload, RunTransportConsumerContractSuccessReturn,
    TransportContractPhase, TransportContractViolation,
};

const MAX_FINGERPRINT_CANDIDATES_PER_OP: usize = 3;
const MAX_FINGERPRINT_CANDIDATES_TOTAL: usize = 9;
const MAX_COMPACT_FINGERPRINT_PAYLOAD_BYTES: u64 = 1_048_576;
const MAX_COMPACT_FINGERPRINT_PIECES: usize = 64;

fn is_compact_fingerprint_candidate(envelope: &TransportTransferEnvelope) -> bool {
    match envelope {
        TransportTransferEnvelope::TranslateRootToLocator(req) => {
            req.target().total_byte_length() <= MAX_COMPACT_FINGERPRINT_PAYLOAD_BYTES
                && match req.verified_payload() {
                    VerifiedPieceBatchPayload::EmptyObjectRootLeaf { .. } => true,
                    VerifiedPieceBatchPayload::Pieces { pieces } => {
                        pieces.len() <= MAX_COMPACT_FINGERPRINT_PIECES
                    }
                }
        }
        TransportTransferEnvelope::AcquireVerifiedPieces(_) => true,
        TransportTransferEnvelope::StageVerifiedObjectForSeeding(req) => {
            req.target().total_byte_length() <= MAX_COMPACT_FINGERPRINT_PAYLOAD_BYTES
                && match req.verified_payload() {
                    VerifiedPieceBatchPayload::EmptyObjectRootLeaf { .. } => true,
                    VerifiedPieceBatchPayload::Pieces { pieces } => {
                        pieces.len() <= MAX_COMPACT_FINGERPRINT_PIECES
                    }
                }
        }
    }
}

fn verify_envelope_fingerprints(
    identifier: TransportIdentifier,
    envelopes: &[TransportTransferEnvelope],
    digest_key: &[u8],
    secret_context: Option<&SecretWrapper>,
) -> InternalContractCountReturn {
    let fp_params = TransportFingerprintParams {
        digest_key,
        secret_context,
    };
    let mut observed: Vec<(&TransportTransferEnvelope, InputFingerprint)> =
        Vec::with_capacity(envelopes.len());
    let mut verified_count: usize = 0;

    for envelope in envelopes {
        let first_fp = envelope
            .compute_envelope_fingerprint(fp_params)
            .map_err(
                |error| TransportContractViolation::FingerprintComputationFailed {
                    identifier,
                    error: Box::new(error),
                },
            )?;
        let second_fp = envelope
            .compute_envelope_fingerprint(fp_params)
            .map_err(
                |error| TransportContractViolation::FingerprintComputationFailed {
                    identifier,
                    error: Box::new(error),
                },
            )?;
        if let InputFingerprintComparison::Distinct(_) =
            DistinctInputFingerprints::compare(CompareInputFingerprintsParams {
                expected_fingerprint: first_fp,
                actual_fingerprint: second_fp,
            })
        {
            return Err(
                TransportContractViolation::NonDeterministicEnvelopeFingerprint {
                    identifier,
                    first_fingerprint: Box::new(first_fp),
                    second_fingerprint: Box::new(second_fp),
                },
            );
        }

        for &(prior_envelope, prior_fp) in &observed {
            if prior_envelope != envelope
                && let InputFingerprintComparison::Identical { fingerprint } =
                    DistinctInputFingerprints::compare(CompareInputFingerprintsParams {
                        expected_fingerprint: prior_fp,
                        actual_fingerprint: first_fp,
                    })
            {
                return Err(
                    TransportContractViolation::CollidingFingerprintsAcrossPayloads {
                        identifier,
                        colliding_fingerprint: Box::new(fingerprint),
                    },
                );
            }
        }

        observed.push((envelope, first_fp));
        verified_count = increment_checked_counter(
            verified_count,
            TransportContractPhase::ConsumerFingerprintDeterminism,
        )?;
    }

    Ok(verified_count)
}

/// Executes the reusable `transport-port` consumer contract across accepted multi-input and exact-bound forms, secret-safe envelope fingerprints, unaccepted closed descriptors and scopes, out-of-bounds inputs, and persisted plus seeded malformed envelopes (`SW-01`).
pub fn run_transport_consumer_contract<'a>(
    deps: &'a RunTransportConsumerContractDeps,
    params: RunTransportConsumerContractParams,
    payload: RunTransportConsumerContractPayload,
) -> RunTransportConsumerContractFuture<'a> {
    Box::pin(async move {
        let admitted_plans = collect_admitted_stage_plans(
            params.identifier,
            &params.declaration,
            params.holder_scope.as_ref(),
            params.sample_params.samples_per_form,
        )?;
        let caller_scope = payload.execution_context.idempotency_key.scope_kind();
        let mut seen_operations: BTreeSet<TransportOperationKind> = BTreeSet::new();
        let mut representative_plans: Vec<TransportStagePlanParams> = Vec::new();
        let mut fingerprint_candidates: Vec<TransportTransferEnvelope> = Vec::new();
        let mut first_accepted_sample: Option<TransportTransferEnvelope> = None;

        let mut verified_accepted_sample_count: usize = 0;
        let mut verified_exact_bound_sample_count: usize = 0;

        for (stage_index, stage_plan_params) in admitted_plans.into_iter().enumerate() {
            for scope in [
                caller_scope,
                IdempotencyScopeKind::StageExecution,
                IdempotencyScopeKind::InnerFamilyCall,
            ] {
                check_pre_run_stage_acceptance(
                    &params.declaration,
                    params.holder_scope.as_ref(),
                    stage_plan_params,
                    scope,
                )?;
            }

            let expected_input_form = stage_plan_params.expected_input_form();
            let is_representative = seen_operations.insert(stage_plan_params.operation_kind());
            let samples = if is_representative {
                representative_plans.push(stage_plan_params);
                build_transport_transfer_envelope_form_samples(
                    expected_input_form,
                    params.sample_params,
                )
            } else {
                let salt = u8::try_from(stage_index & 0xFF_usize).unwrap_or(0_u8);
                draw_seeded_envelopes(
                    arb_transport_transfer_envelope_for_form(expected_input_form),
                    params.sample_params.seed,
                    salt,
                    params.sample_params.samples_per_form,
                )
            };

            let boundary_count = if is_representative {
                samples
                    .len()
                    .saturating_sub(params.sample_params.samples_per_form)
            } else {
                0_usize
            };

            let mut op_fingerprint_count: usize = 0;

            for (sample_idx, sample) in samples.into_iter().enumerate() {
                check_sample_pre_decode_acceptance(
                    &params.declaration,
                    params.holder_scope.as_ref(),
                    stage_plan_params,
                    caller_scope,
                    &sample,
                )?;
                if caller_scope != IdempotencyScopeKind::StageExecution {
                    check_sample_pre_decode_acceptance(
                        &params.declaration,
                        params.holder_scope.as_ref(),
                        stage_plan_params,
                        IdempotencyScopeKind::StageExecution,
                        &sample,
                    )?;
                }
                if caller_scope != IdempotencyScopeKind::InnerFamilyCall {
                    check_sample_pre_decode_acceptance(
                        &params.declaration,
                        params.holder_scope.as_ref(),
                        stage_plan_params,
                        IdempotencyScopeKind::InnerFamilyCall,
                        &sample,
                    )?;
                }

                let prepared = prepare_envelope_with_fixture_staging(FixtureStagingInput {
                    call_deps: &deps.call_deps,
                    peer_seed_port: deps.peer_seed_port.as_ref(),
                    identifier: params.identifier,
                    declaration: &params.declaration,
                    holder_scope: params.holder_scope.as_ref(),
                    execution_context: payload.execution_context,
                    seed_peer_endpoints: &payload.seed_peer_endpoints,
                    stage_plan_params,
                    envelope: sample,
                })
                .await?;

                let keep_first = first_accepted_sample.is_none();
                let keep_for_fingerprint = is_representative
                    && op_fingerprint_count < MAX_FINGERPRINT_CANDIDATES_PER_OP
                    && fingerprint_candidates.len() < MAX_FINGERPRINT_CANDIDATES_TOTAL
                    && is_compact_fingerprint_candidate(&prepared)
                    && !fingerprint_candidates.contains(&prepared);

                let retained = if keep_first || keep_for_fingerprint {
                    Some(prepared.clone())
                } else {
                    None
                };

                call_transport(
                    &deps.call_deps,
                    TransportCallParams {
                        identifier: params.identifier,
                        plan_params: stage_plan_params,
                    },
                    TransportCallPayload {
                        execution_context: payload.execution_context,
                        envelope: prepared,
                    },
                )
                .await
                .map_err(|error| {
                    TransportContractViolation::AcceptedDispatchFailed {
                        phase: TransportContractPhase::ConsumerAcceptedDispatch,
                        stage_plan_params: Box::new(stage_plan_params),
                        error: Box::new(error),
                    }
                })?;

                if let Some(retained_envelope) = retained {
                    match (keep_first, keep_for_fingerprint) {
                        (true, true) => {
                            first_accepted_sample = Some(retained_envelope.clone());
                            fingerprint_candidates.push(retained_envelope);
                            op_fingerprint_count = op_fingerprint_count.saturating_add(1);
                        }
                        (true, false) => {
                            first_accepted_sample = Some(retained_envelope);
                        }
                        (false, true) => {
                            fingerprint_candidates.push(retained_envelope);
                            op_fingerprint_count = op_fingerprint_count.saturating_add(1);
                        }
                        (false, false) => {}
                    }
                }

                if sample_idx < boundary_count {
                    verified_exact_bound_sample_count = increment_checked_counter(
                        verified_exact_bound_sample_count,
                        TransportContractPhase::ConsumerAcceptedDispatch,
                    )?;
                }
                verified_accepted_sample_count = increment_checked_counter(
                    verified_accepted_sample_count,
                    TransportContractPhase::ConsumerAcceptedDispatch,
                )?;
            }
        }

        if fingerprint_candidates.is_empty()
            && let Some(ref fallback) = first_accepted_sample
        {
            fingerprint_candidates.push(fallback.clone());
        }

        let verified_fingerprint_check_count = verify_envelope_fingerprints(
            params.identifier,
            &fingerprint_candidates,
            &payload.fingerprint_digest_key,
            payload.fingerprint_secret_context.as_ref(),
        )?;

        let Some(&base_plan) = representative_plans.first() else {
            return Err(TransportContractViolation::NoAdmittedStageForms {
                identifier: params.identifier,
            });
        };
        let Some(ref base_sample) = first_accepted_sample else {
            return Err(TransportContractViolation::NoAdmittedStageForms {
                identifier: params.identifier,
            });
        };

        let refusal_ctx = ConsumerRefusalContext {
            call_deps: &deps.call_deps,
            identifier: params.identifier,
            declaration: &params.declaration,
            holder_scope: params.holder_scope.as_ref(),
            execution_context: payload.execution_context,
            sample_params: params.sample_params,
        };
        let verified_unaccepted_refusal_count =
            verify_unaccepted_forms_and_scopes(&refusal_ctx, base_plan, base_sample).await?;
        let oob_and_malformed =
            verify_out_of_bounds_and_malformed_refusals(&refusal_ctx, &representative_plans)
                .await?;

        Ok(RunTransportConsumerContractSuccessReturn {
            identifier: params.identifier,
            verified_accepted_sample_count,
            verified_exact_bound_sample_count,
            verified_unaccepted_refusal_count,
            verified_out_of_bounds_refusal_count: oob_and_malformed.out_of_bounds_count,
            verified_malformed_refusal_count: oob_and_malformed.malformed_count,
            verified_fingerprint_check_count,
        })
    })
}
