//! Inner-family `clock-port` and `chain-forms-port` call helpers for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use chain_forms_port::call::{ChainFormsCallParams, ChainFormsCallPayload, call_chain_forms};
use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainFormsPlanConstructorParams, ChainFormsPlanParams,
    ChainIntentTranscriptFormDescriptor, ContentTermsFormExpectation, HashCardFormExpectation,
    PaymentAssetFormExpectation,
};
use chain_forms_port::error::{
    ChainFormsError, ChainFormsErrorParams, ChainFormsFailureClassification,
    ChainFormsSingleUseInput,
};
use chain_forms_port::port::{
    ChainFormsInput, ChainFormsInvocationEnvelope, ChainFormsOperationParams, ChainFormsOutput,
    ExtractSignedIntentTranscriptInput, ExtractSignedIntentTranscriptParams,
};
use clock_port::call::{CallClockParams, CallClockPayload, read_clock, wait_clock_retry};
use clock_port::declaration::{
    ClockRequestForm, ClockRequestProduct, ClockRequestView, ClockStagePlanParams,
    ClockTimestampForm, ClockTimestampView, EncodeClockRequestParams, RetryBackoffBounds,
    RetryBackoffBoundsParams, RetryBackoffDelayParams,
};
use clock_port::port::ClockInvocationEnvelope;
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;
use submission_port::declaration::{
    SubmissionFundingMode, SubmissionOperationKind, SubmissionPlanParameters,
};
use submission_port::error::{
    PreEffectRecoveryAction, SubmissionError, ValueRefusalRecoveryAction,
};
use tracing::Instrument;

use crate::error::{
    PaymasterErrorOutcome, PaymasterFromChainFormsErrorParams, PaymasterFromClockErrorParams,
    PaymasterSponsorshipPolicyFault, PaymasterSubmissionError, PaymasterSubmissionErrorKind,
    PaymasterWireFaultKind, TypedPaymasterSubmissionErrorParams,
};

use super::interface::PaymasterSubmissionAdapter;
use super::telemetry::{emit_error_event, make_pre_effect_err, make_value_refusal_err};

pub(super) fn read_wall_clock_millis(
    adapter: &PaymasterSubmissionAdapter,
    operation: SubmissionOperationKind,
    stage_key: StageIdempotencyKey,
    unconsumed_signed_intent: Option<SignedIntentProduct>,
) -> Result<(u64, Option<SignedIntentProduct>), SubmissionError> {
    let clock_span = tracing::info_span!(
        target: "adapter_submission_paymaster::adapter",
        "adapter_submission_paymaster.inner_clock",
        inner_family = "clock"
    );
    let _entered = clock_span.enter();
    let request = match ClockRequestProduct::encode(EncodeClockRequestParams {
        form: ClockRequestForm::WallClockSample,
        view: ClockRequestView::WallClockSample,
    }) {
        Ok(req) => req,
        Err(_) => {
            return Err(make_pre_effect_err(
                operation,
                unconsumed_signed_intent,
                "clock_request_encode_failed",
            ));
        }
    };
    let params = CallClockParams {
        identifier: adapter.clock_identifier,
        plan_params: ClockStagePlanParams {
            required_authority_scope: adapter.clock_authority_scope,
            requested_form: ClockRequestForm::WallClockSample,
        },
    };
    let payload = CallClockPayload {
        idempotency_key: stage_key,
        envelope: ClockInvocationEnvelope::Fresh(request),
    };
    let ts_product = match read_clock(&adapter.deps.clock, params, payload) {
        Ok(ts) => ts,
        Err(clock_err) => {
            let lifted = lift_clock_error(operation, clock_err, unconsumed_signed_intent);
            emit_error_event(
                lifted.disposition(),
                lifted.recovery_action(),
                lifted.category(),
                "inner_clock_error",
            );
            return Err(lifted.into_submission_error());
        }
    };
    let decoded = match ts_product.decode_receipt(ClockTimestampForm::WallClock) {
        Ok(ClockTimestampView::WallClock { unix_millis }) => unix_millis,
        Ok(
            ClockTimestampView::Monotonic { .. }
            | ClockTimestampView::FreshnessEvaluated { .. }
            | ClockTimestampView::RetryWindowCompleted { .. },
        )
        | Err(_) => {
            return Err(make_pre_effect_err(
                operation,
                unconsumed_signed_intent,
                "clock_decode_failed",
            ));
        }
    };
    Ok((decoded, unconsumed_signed_intent))
}

pub(super) async fn wait_retry_backoff(
    adapter: &PaymasterSubmissionAdapter,
    stage_key: StageIdempotencyKey,
    attempt_index: u8,
) {
    let policy = adapter.settings.retry_backoff();
    let Ok(bounds) = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
        base_delay_millis: policy.initial_backoff_millis(),
        max_ceiling_millis: policy.max_backoff_millis(),
        max_attempts: u32::from(policy.max_retry_attempts()).max(1),
    }) else {
        return;
    };
    let Ok(computed_wait_millis) = bounds.compute_backoff_delay(RetryBackoffDelayParams {
        attempt_index: u32::from(attempt_index),
        jitter_millis: 0,
    }) else {
        return;
    };
    let form = ClockRequestForm::RetryBackoffWait(bounds);
    let Ok(request) = ClockRequestProduct::encode(EncodeClockRequestParams {
        form,
        view: ClockRequestView::RetryBackoffWait {
            attempt_index: u32::from(attempt_index),
            jitter_millis: 0,
            computed_wait_millis,
        },
    }) else {
        return;
    };
    let wait_span = tracing::info_span!(
        target: "adapter_submission_paymaster::adapter",
        "adapter_submission_paymaster.inner_clock_wait",
        inner_family = "clock"
    );
    let _ = wait_clock_retry(
        &adapter.deps.clock,
        CallClockParams {
            identifier: adapter.clock_identifier,
            plan_params: ClockStagePlanParams {
                required_authority_scope: adapter.clock_authority_scope,
                requested_form: form,
            },
        },
        CallClockPayload {
            idempotency_key: stage_key,
            envelope: ClockInvocationEnvelope::Fresh(request),
        },
    )
    .instrument(wait_span)
    .await;
}

pub(super) fn lift_clock_error(
    operation: SubmissionOperationKind,
    source: clock_port::error::ClockError,
    unconsumed_signed_intent: Option<SignedIntentProduct>,
) -> PaymasterSubmissionError {
    match PaymasterSubmissionError::from_clock_error(PaymasterFromClockErrorParams {
        operation,
        source,
        unconsumed_signed_intent,
    }) {
        Ok(err) => err,
        Err(build_err) => {
            let recovered = build_err.into_unconsumed_signed_intent();
            PaymasterSubmissionError::from_typed(TypedPaymasterSubmissionErrorParams {
                operation,
                kind: PaymasterSubmissionErrorKind::WireTransport {
                    fault: PaymasterWireFaultKind::MalformedWireFrame,
                    http_status: None,
                    response_bytes: None,
                },
                outcome: PaymasterErrorOutcome::PreEffectFailure {
                    recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
                    unconsumed_signed_intent: recovered,
                },
            })
        }
    }
}

/// Extracts the unsigned intent transcript via `call_chain_forms` fail-closed (zero bypass when unwired).
pub(super) fn extract_transcript_via_chain_forms(
    adapter: &PaymasterSubmissionAdapter,
    operation: SubmissionOperationKind,
    stage_key: StageIdempotencyKey,
    plan_params: &SubmissionPlanParameters,
    signed_intent: SignedIntentProduct,
) -> Result<SignedIntentProduct, SubmissionError> {
    let namespace = plan_params.target_chain_id().namespace();
    let Some(&cf_id) = adapter.chain_forms_identifiers.get(&namespace) else {
        return Err(make_value_refusal_err(
            operation,
            PaymasterSubmissionErrorKind::SponsorshipPolicy {
                fault: PaymasterSponsorshipPolicyFault::ChainNamespaceUnsupported,
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: Some(plan_params.payment_class()),
                action_kind: None,
                chain_namespace: Some(namespace),
            },
            ValueRefusalRecoveryAction::CorrectInputAndRetry,
            Some(signed_intent),
            "chain_forms_identifier_missing",
        ));
    };
    let cf_span = tracing::info_span!(
        target: "adapter_submission_paymaster::adapter",
        "adapter_submission_paymaster.inner_chain_forms",
        inner_family = "chain_forms"
    );
    let _entered = cf_span.enter();
    let (release_compat, expected_transcript_form) = match cf_id {
        ChainFormsIdentifier::Evm => (
            ReleaseCompatibilitySetFormDescriptor::ALL[0],
            ChainIntentTranscriptFormDescriptor::EvmEip712,
        ),
        ChainFormsIdentifier::Pq => (
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ChainIntentTranscriptFormDescriptor::PqMlDsa87,
        ),
    };
    let cf_plan = ChainFormsPlanParams::for_identifier(ChainFormsPlanConstructorParams {
        identifier: cf_id,
        release_compatibility_form: release_compat,
        expected_settlement_tier_floor: plan_params.minimum_confirmation_tier(),
        expected_hash_card_form: HashCardFormExpectation::Unconstrained,
        expected_content_terms_form: ContentTermsFormExpectation::Unconstrained,
        expected_payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
    });
    let cf_params = ChainFormsCallParams {
        identifier: cf_id,
        operation_params: ChainFormsOperationParams::ExtractSignedIntentTranscript(
            ExtractSignedIntentTranscriptParams {
                plan_params: cf_plan,
                accepted_signed_intent_form: plan_params.signed_intent_form(),
                expected_intent_transcript_form: expected_transcript_form,
            },
        ),
    };
    let cf_payload = ChainFormsCallPayload {
        idempotency_key: stage_key,
        envelope: ChainFormsInvocationEnvelope::Fresh(
            ChainFormsInput::ExtractSignedIntentTranscript(ExtractSignedIntentTranscriptInput {
                signed_intent,
            }),
        ),
    };
    match call_chain_forms(&adapter.deps.chain_forms, cf_params, cf_payload) {
        Ok(ChainFormsOutput::ExtractSignedIntentTranscript(extracted)) => {
            Ok(extracted.signed_intent)
        }
        Ok(
            ChainFormsOutput::DerivePrincipal(_)
            | ChainFormsOutput::EncodeStatementTranscript(_)
            | ChainFormsOutput::EncodeUnsignedIntentTranscript(_)
            | ChainFormsOutput::AssembleSignedIntent(_),
        ) => Err(make_pre_effect_err(
            operation,
            None,
            "chain_forms_unexpected_output",
        )),
        Err(cf_err) => {
            let parts = cf_err.into_parts();
            let mut recovered_intent = None;
            for item in parts.unconsumed_inputs {
                if let ChainFormsSingleUseInput::SignedIntent(si) = item {
                    recovered_intent = Some(si);
                }
            }
            let stripped_err = ChainFormsError::new(ChainFormsErrorParams {
                context: parts.context,
                classification: ChainFormsFailureClassification::WithoutInputRecovery {
                    disposition: parts.disposition,
                    cause: parts.cause,
                },
            });
            let lifted = match PaymasterSubmissionError::from_chain_forms_error(
                PaymasterFromChainFormsErrorParams {
                    operation,
                    source: stripped_err,
                    unconsumed_signed_intent: recovered_intent,
                },
            ) {
                Ok(err) => err,
                Err(build_err) => {
                    let recovered = build_err.into_unconsumed_signed_intent();
                    PaymasterSubmissionError::from_typed(TypedPaymasterSubmissionErrorParams {
                        operation,
                        kind: PaymasterSubmissionErrorKind::WireTransport {
                            fault: PaymasterWireFaultKind::MalformedWireFrame,
                            http_status: None,
                            response_bytes: None,
                        },
                        outcome: PaymasterErrorOutcome::PreEffectFailure {
                            recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
                            unconsumed_signed_intent: recovered,
                        },
                    })
                }
            };
            emit_error_event(
                lifted.disposition(),
                lifted.recovery_action(),
                lifted.category(),
                "inner_chain_forms_error",
            );
            Err(lifted.into_submission_error())
        }
    }
}
