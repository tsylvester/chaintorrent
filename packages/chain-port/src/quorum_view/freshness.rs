//! `clock_port` `τ_soft` freshness evaluation, backward wall-clock regression detection, stricter effective-`τ_soft` ceiling clamping, `BS36` `P15`-clamped license expiry verification, and `ReadQuorumViewSuccessReturn` finalization for [`super::read_quorum_view`].

use boundary_wrappers::idempotency_primitives::{ChildIdempotencyKeyParams, IdempotencyScopeKind};
use clock_port::call::{CallClockParams, CallClockPayload, call_clock};
use clock_port::declaration::{
    ClockDeclarationError, ClockFreshnessVerdict, ClockOperationKind, ClockRequestProduct,
    ClockRequestView, ClockTimestampForm, ClockTimestampView, EncodeClockRequestParams,
};
use clock_port::port::ClockInvocationEnvelope;

use crate::error::{
    ChainError, ChainPreEffectDisposition, ChainQuorumRefusal, ChainValidErrorParams,
    ChainValidFailureEnvelope, ValidChainQuorumRefusal, ValidChainQuorumRefusalParams,
    VerifiedStaleQuorumReference, VerifiedStaleQuorumReferenceConstructorParams,
};
use crate::ledger_views::{AuthorizationEvaluationOutcome, AuthorizationItemEvaluation};

use super::fanout::AgreedQuorumView;
use super::interface::{
    BackwardClockRegressionDetail, InternalQuorumResult, LicenseWindowClampedExpiredDetail,
    MILLIS_PER_SECOND, QuorumFreshnessEvidence, QuorumVerifiedOutput, QuorumViewError,
    QuorumViewValidationError, ReadQuorumViewDeps, ReadQuorumViewParams, ReadQuorumViewPayload,
    ReadQuorumViewReturn, ReadQuorumViewSuccessReturn,
};
use super::pre_fanout::{ValidatedPreFanout, validation_error};

fn compute_effective_tau_soft_seconds(
    params_tau_soft_seconds: u32,
    clock_window_millis: u64,
    verified_output: &QuorumVerifiedOutput,
) -> InternalQuorumResult<u32> {
    let mut effective = params_tau_soft_seconds;
    let clock_secs_u64 = clock_window_millis
        .checked_div(MILLIS_PER_SECOND)
        .ok_or_else(|| validation_error(QuorumViewValidationError::TimestampConversionOverflow))?;
    if let Ok(clock_secs) = u32::try_from(clock_secs_u64) {
        effective = effective.min(clock_secs);
    }
    match verified_output {
        QuorumVerifiedOutput::ReferenceTierInspection(out) => {
            effective = effective.min(out.inspection.tau_soft_seconds());
        }
        QuorumVerifiedOutput::SingleAuthorization(out) => {
            effective = effective.min(out.evaluation.declared_tau_soft_seconds());
        }
        QuorumVerifiedOutput::AuthorizationBatch(out) => {
            for item in out.page.evaluations() {
                effective = effective.min(item.declared_tau_soft_seconds());
            }
        }
        QuorumVerifiedOutput::DeploymentAndLocators(out) => {
            effective = effective.min(out.deployment.tau_soft_seconds());
        }
        QuorumVerifiedOutput::SettlementHead(_)
        | QuorumVerifiedOutput::AssetSupplyAndParameterSets(_)
        | QuorumVerifiedOutput::EntitlementTransitionsAndLocks(_)
        | QuorumVerifiedOutput::GrantRequestsBatch(_)
        | QuorumVerifiedOutput::AccountAndEnvelopeKeys(_)
        | QuorumVerifiedOutput::StateAndEventProofs(_)
        | QuorumVerifiedOutput::ArchiveEnvelopeRecovery(_) => {}
    }
    Ok(effective)
}

fn authorization_evaluations(output: &QuorumVerifiedOutput) -> &[AuthorizationItemEvaluation] {
    match output {
        QuorumVerifiedOutput::SingleAuthorization(out) => std::slice::from_ref(&out.evaluation),
        QuorumVerifiedOutput::AuthorizationBatch(out) => out.page.evaluations(),
        QuorumVerifiedOutput::SettlementHead(_)
        | QuorumVerifiedOutput::ReferenceTierInspection(_)
        | QuorumVerifiedOutput::DeploymentAndLocators(_)
        | QuorumVerifiedOutput::AssetSupplyAndParameterSets(_)
        | QuorumVerifiedOutput::EntitlementTransitionsAndLocks(_)
        | QuorumVerifiedOutput::GrantRequestsBatch(_)
        | QuorumVerifiedOutput::AccountAndEnvelopeKeys(_)
        | QuorumVerifiedOutput::StateAndEventProofs(_)
        | QuorumVerifiedOutput::ArchiveEnvelopeRecovery(_) => &[],
    }
}

pub(super) async fn verify_freshness_and_finalize(
    deps: &ReadQuorumViewDeps,
    params: &ReadQuorumViewParams,
    payload: &ReadQuorumViewPayload,
    pre: &ValidatedPreFanout,
    agreed: AgreedQuorumView,
) -> ReadQuorumViewReturn {
    let agreed_reference = agreed.agreed_reference;
    let plan_op = params.plan_params.operation();

    let anchor_unix_millis = agreed_reference
        .block_timestamp_unix_seconds()
        .checked_mul(MILLIS_PER_SECOND)
        .ok_or_else(|| validation_error(QuorumViewValidationError::TimestampConversionOverflow))?;

    let clock_child_key = pre
        .parent_key
        .derive_child(ChildIdempotencyKeyParams {
            child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            child_identity_label: b"quorum:clock_freshness",
            issued_at_unix_millis: payload.observation_context.observed_at_unix_millis(),
        })
        .map_err(QuorumViewError::IdempotencyPrimitives)?;

    let clock_request = ClockRequestProduct::encode(EncodeClockRequestParams {
        form: params.clock_plan_params.requested_form,
        view: ClockRequestView::FreshnessWindowCheck {
            anchor_millis: anchor_unix_millis,
            require_nonzero_unix_anchor: true,
        },
    })
    .map_err(|err| QuorumViewError::ClockDeclaration(Box::new(err)))?;

    let clock_product = call_clock(
        &deps.clock_deps,
        CallClockParams {
            identifier: params.clock_identifier,
            plan_params: params.clock_plan_params,
        },
        CallClockPayload {
            idempotency_key: clock_child_key,
            envelope: ClockInvocationEnvelope::Fresh(clock_request),
        },
    )
    .await
    .map_err(|err| QuorumViewError::Clock(Box::new(err)))?;

    let expected_ts_form = ClockTimestampForm::FreshnessEvaluated(pre.clock_bounds);
    let ts_view = clock_product
        .decode_receipt(expected_ts_form)
        .map_err(|err| QuorumViewError::ClockDeclaration(Box::new(err)))?;

    let (anchor_millis, evaluated_unix_millis, evaluated_monotonic_millis, evaluation) =
        match ts_view {
            ClockTimestampView::FreshnessEvaluated {
                anchor_millis,
                evaluated_unix_millis,
                evaluated_monotonic_millis,
                require_nonzero_unix_anchor: _,
                evaluation,
            } => (
                anchor_millis,
                evaluated_unix_millis,
                evaluated_monotonic_millis,
                evaluation,
            ),
            ClockTimestampView::WallClock { .. } => {
                return Err(QuorumViewError::ClockDeclaration(Box::new(
                    ClockDeclarationError::FormViewOperationMismatch {
                        form_operation: ClockOperationKind::FreshnessWindowCheck,
                        view_operation: ClockOperationKind::WallClockSample,
                    },
                )));
            }
            ClockTimestampView::Monotonic { .. } => {
                return Err(QuorumViewError::ClockDeclaration(Box::new(
                    ClockDeclarationError::FormViewOperationMismatch {
                        form_operation: ClockOperationKind::FreshnessWindowCheck,
                        view_operation: ClockOperationKind::MonotonicSample,
                    },
                )));
            }
            ClockTimestampView::RetryWindowCompleted { .. } => {
                return Err(QuorumViewError::ClockDeclaration(Box::new(
                    ClockDeclarationError::FormViewOperationMismatch {
                        form_operation: ClockOperationKind::FreshnessWindowCheck,
                        view_operation: ClockOperationKind::RetryBackoffWait,
                    },
                )));
            }
        };

    if evaluation.verdict == ClockFreshnessVerdict::ClockRegressionDetected
        || evaluated_unix_millis < anchor_millis
    {
        return Err(QuorumViewError::BackwardClockRegression(Box::new(
            BackwardClockRegressionDetail {
                chain: params.chain_identifier,
                operation: plan_op,
                reference: agreed_reference,
                reference_unix_millis: anchor_millis,
                evaluated_unix_millis,
                backward_skew_millis: evaluation.delta_millis,
            },
        )));
    }

    let effective_tau_soft_seconds = compute_effective_tau_soft_seconds(
        params.tau_soft_seconds,
        pre.clock_bounds.effective_window_millis(),
        &agreed.verified_output,
    )?;
    let effective_window_millis = u64::from(effective_tau_soft_seconds)
        .checked_mul(MILLIS_PER_SECOND)
        .ok_or_else(|| validation_error(QuorumViewValidationError::TimestampConversionOverflow))?;

    let observed_age_millis = evaluation.delta_millis;
    let whole_secs = observed_age_millis
        .checked_div(MILLIS_PER_SECOND)
        .ok_or_else(|| validation_error(QuorumViewValidationError::TimestampConversionOverflow))?;
    let rem_millis = observed_age_millis
        .checked_rem(MILLIS_PER_SECOND)
        .ok_or_else(|| validation_error(QuorumViewValidationError::TimestampConversionOverflow))?;
    let observed_age_seconds = if rem_millis > 0_u64 {
        whole_secs.checked_add(1_u64).ok_or_else(|| {
            validation_error(QuorumViewValidationError::TimestampConversionOverflow)
        })?
    } else {
        whole_secs
    };

    if evaluation.verdict == ClockFreshnessVerdict::StalePastWindow
        || observed_age_millis > effective_window_millis
    {
        let staleness =
            VerifiedStaleQuorumReference::try_new(VerifiedStaleQuorumReferenceConstructorParams {
                reference: agreed_reference,
                observed_age_seconds,
                tau_soft_seconds: effective_tau_soft_seconds,
            })
            .map_err(QuorumViewError::ChainInvariant)?;
        let quorum = ChainQuorumRefusal::from_valid(ValidChainQuorumRefusalParams {
            refusal: ValidChainQuorumRefusal::StaleReference {
                operation: plan_op,
                staleness,
            },
        });
        return Err(QuorumViewError::Chain(Box::new(ChainError::from_valid(
            ChainValidErrorParams {
                envelope: ChainValidFailureEnvelope::QuorumRefusal {
                    disposition: ChainPreEffectDisposition::ValueRefusal,
                    quorum,
                    recovered_input: None,
                },
                observation_context: Some(payload.observation_context),
            },
        ))));
    }

    // Enforce BS36 P15-clamped license expiry on Authorized outcomes.
    let mut min_authorized_valid_until_millis: Option<u64> = None;
    for eval in authorization_evaluations(&agreed.verified_output) {
        match eval.outcome() {
            AuthorizationEvaluationOutcome::Authorized { .. } => {
                if let Some(valid_until) = eval.valid_until_unix_seconds() {
                    let valid_until_millis =
                        valid_until.checked_mul(MILLIS_PER_SECOND).ok_or_else(|| {
                            validation_error(QuorumViewValidationError::TimestampConversionOverflow)
                        })?;
                    if valid_until < agreed_reference.block_timestamp_unix_seconds()
                        || evaluated_unix_millis > valid_until_millis
                    {
                        return Err(QuorumViewError::LicenseWindowClampedExpired(Box::new(
                            LicenseWindowClampedExpiredDetail {
                                chain: params.chain_identifier,
                                operation: plan_op,
                                reference: agreed_reference,
                                entitlement_id: eval.attempt_context().entitlement_id().clone(),
                                valid_until_unix_seconds: valid_until,
                                evaluated_unix_millis,
                            },
                        )));
                    }
                    min_authorized_valid_until_millis =
                        Some(match min_authorized_valid_until_millis {
                            Some(current) => current.min(valid_until_millis),
                            None => valid_until_millis,
                        });
                }
            }
            AuthorizationEvaluationOutcome::PendingSettlement { .. }
            | AuthorizationEvaluationOutcome::Denied { .. } => {}
        }
    }

    let clock_deadline = pre
        .clock_bounds
        .compute_expiry_deadline(anchor_millis)
        .map_err(|err| QuorumViewError::ClockDeclaration(Box::new(err)))?;
    let tau_deadline = anchor_millis
        .checked_add(effective_window_millis)
        .ok_or_else(|| validation_error(QuorumViewValidationError::TimestampConversionOverflow))?;
    let mut view_expires_at_unix_millis = clock_deadline.min(tau_deadline);
    if let Some(license_deadline) = min_authorized_valid_until_millis {
        view_expires_at_unix_millis = view_expires_at_unix_millis.min(license_deadline);
    }

    let freshness = QuorumFreshnessEvidence {
        anchor_unix_millis: anchor_millis,
        evaluated_unix_millis,
        evaluated_monotonic_millis,
        observed_age_millis,
        observed_age_seconds,
        effective_tau_soft_seconds,
        effective_window_millis,
        view_expires_at_unix_millis,
    };

    Ok(ReadQuorumViewSuccessReturn {
        chain_identifier: params.chain_identifier,
        agreed_reference,
        configured_endpoint_count: pre.configured_endpoint_count,
        reachable_endpoint_count: agreed.reachable_endpoint_count,
        agreeing_ordinals: agreed.agreeing_ordinals,
        endpoint_observations: agreed.endpoint_observations,
        freshness,
        verified_chain_pq_proofs: agreed.verified_chain_pq_proofs,
        verified_output: agreed.verified_output,
    })
}
