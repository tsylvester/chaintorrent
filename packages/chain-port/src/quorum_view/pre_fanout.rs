//! Pre-fanout request invariant checks, clock wiring and acceptance, endpoint-count floor, and pinned tier floor checks for [`super::read_quorum_view`].

use std::num::NonZeroU8;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyNarrowing,
};
use clock_port::acceptance::{
    AcceptClockFormsDeps, AcceptClockFormsParams, AcceptClockFormsPayload, accept_clock_forms,
};
use clock_port::call::{CallClockParams, CallClockPayload, call_clock};
use clock_port::declaration::{ClockRequestForm, FreshnessWindowBounds};
use clock_port::port::ClockInvocationEnvelope;
use protocol_products::compatibility_suite::MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS;

use crate::call::ChainEndpointOrdinal;
use crate::declaration::{
    ChainInputForms, ChainStagePlanParams, CurrentSettlementReferenceInputForms,
    InspectReferenceTierInputForms, MIN_QUORUM_ENDPOINT_COUNT, NonArchiveChainOperation,
};
use crate::error::{
    ChainError, ChainPreEffectDisposition, ChainQuorumRefusal, ChainValidErrorParams,
    ChainValidFailureEnvelope, ValidChainQuorumRefusal, ValidChainQuorumRefusalParams,
    VerifiedInsufficientQuorumAgreement, VerifiedInsufficientSettlementTier,
    VerifiedInsufficientSettlementTierConstructorParams, ZeroReachableQuorumParams,
};
use crate::ledger_views::ChainIdentifier;

use super::interface::{
    InternalQuorumResult, MILLIS_PER_SECOND, QuorumQueryKind, QuorumReadQuery,
    QuorumReferenceSelection, QuorumViewError, QuorumViewValidationError, ReadQuorumViewDeps,
    ReadQuorumViewParams, ReadQuorumViewPayload,
};
use super::pre_fanout_plans::{
    EndpointAcceptancePlans, build_auxiliary_stage_plan, validate_chain_pq_proof_companion,
    validate_endpoints_tls_and_acceptance,
};

pub(super) struct ValidatedPreFanout {
    pub(super) query_kind: QuorumQueryKind,
    pub(super) parent_key: StageIdempotencyKey,
    pub(super) clock_bounds: FreshnessWindowBounds,
    pub(super) configured_endpoint_count: u8,
    pub(super) ordinals: Vec<ChainEndpointOrdinal>,
    pub(super) aux_current_plan: ChainStagePlanParams,
    pub(super) aux_current_input_forms: ChainInputForms,
    pub(super) aux_inspect_plan: ChainStagePlanParams,
    pub(super) aux_inspect_input_forms: ChainInputForms,
}

pub(super) fn validation_error(err: QuorumViewValidationError) -> QuorumViewError {
    QuorumViewError::Validation(Box::new(err))
}

fn validate_query_chain_identity(
    expected_chain: ChainIdentifier,
    query: &QuorumReadQuery,
) -> InternalQuorumResult<()> {
    match query {
        QuorumReadQuery::SingleAuthorization { attempt_context } => {
            let actual_chain = attempt_context.settlement_reference().chain_identifier();
            if actual_chain != expected_chain {
                return Err(validation_error(
                    QuorumViewValidationError::ChainIdentityMismatch {
                        expected_chain,
                        actual_chain,
                    },
                ));
            }
        }
        QuorumReadQuery::AuthorizationBatch { contexts, .. } => {
            for ctx in contexts {
                let actual_chain = ctx.settlement_reference().chain_identifier();
                if actual_chain != expected_chain {
                    return Err(validation_error(
                        QuorumViewValidationError::ChainIdentityMismatch {
                            expected_chain,
                            actual_chain,
                        },
                    ));
                }
            }
        }
        QuorumReadQuery::ArchiveEnvelopeRecovery { lookup_key } => {
            let actual_chain = lookup_key.chain_identifier();
            if actual_chain != expected_chain {
                return Err(validation_error(
                    QuorumViewValidationError::ChainIdentityMismatch {
                        expected_chain,
                        actual_chain,
                    },
                ));
            }
        }
        QuorumReadQuery::SettlementHead
        | QuorumReadQuery::ReferenceTierInspection
        | QuorumReadQuery::DeploymentAndLocators { .. }
        | QuorumReadQuery::AssetSupplyAndParameterSets { .. }
        | QuorumReadQuery::EntitlementTransitionsAndLocks { .. }
        | QuorumReadQuery::GrantRequestsBatch { .. }
        | QuorumReadQuery::AccountAndEnvelopeKeys { .. }
        | QuorumReadQuery::StateAndEventProofs { .. } => {}
    }
    Ok(())
}

pub(super) async fn validate_pre_fanout(
    deps: &ReadQuorumViewDeps,
    params: &ReadQuorumViewParams,
    payload: &ReadQuorumViewPayload,
) -> InternalQuorumResult<ValidatedPreFanout> {
    let plan_op = params.plan_params.operation();
    let query_kind = QuorumQueryKind::from_chain_operation(plan_op).map_err(validation_error)?;
    let forms_op = params.input_forms.operation();
    let query_op = payload.query.operation();
    if query_op != plan_op || forms_op != plan_op {
        return Err(validation_error(
            QuorumViewValidationError::OperationMismatch {
                plan_operation: plan_op,
                forms_operation: forms_op,
                query_operation: query_op,
            },
        ));
    }

    let expected_chain = params.chain_identifier;
    if params.plan_params.expected_chain() != expected_chain {
        return Err(validation_error(
            QuorumViewValidationError::ChainIdentityMismatch {
                expected_chain,
                actual_chain: params.plan_params.expected_chain(),
            },
        ));
    }
    let obs_chain = payload
        .observation_context
        .settlement_reference()
        .chain_identifier();
    if obs_chain != expected_chain {
        return Err(validation_error(
            QuorumViewValidationError::ChainIdentityMismatch {
                expected_chain,
                actual_chain: obs_chain,
            },
        ));
    }
    if let QuorumReferenceSelection::PinnedCheckpoint { reference } = &payload.reference_selection
        && reference.chain_identifier() != expected_chain
    {
        return Err(validation_error(
            QuorumViewValidationError::ChainIdentityMismatch {
                expected_chain,
                actual_chain: reference.chain_identifier(),
            },
        ));
    }
    validate_query_chain_identity(expected_chain, &payload.query)?;

    let Some(parent_key) = payload.observation_context.stage_idempotency_key() else {
        return Err(validation_error(
            QuorumViewValidationError::MissingStageIdempotencyKey,
        ));
    };
    let exec_key = match parent_key.into_narrowing() {
        StageIdempotencyKeyNarrowing::SagaRun(_) => {
            return Err(validation_error(
                QuorumViewValidationError::DisallowedSagaRunScope,
            ));
        }
        StageIdempotencyKeyNarrowing::Execution(exec) => exec,
    };
    let execution_scope = exec_key.scope_kind();

    if !(1_u32..=MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS).contains(&params.tau_soft_seconds) {
        return Err(validation_error(
            QuorumViewValidationError::TauSoftWindowOutOfBounds {
                supplied_seconds: params.tau_soft_seconds,
                max_seconds: MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS,
            },
        ));
    }
    let clock_bounds = match params.clock_plan_params.requested_form {
        ClockRequestForm::FreshnessWindowCheck(bounds) => bounds,
        ClockRequestForm::WallClockSample
        | ClockRequestForm::MonotonicSample
        | ClockRequestForm::RetryBackoffWait(_) => {
            return Err(validation_error(
                QuorumViewValidationError::ClockPlanRequiresFreshnessCheck {
                    actual_operation: params.clock_plan_params.requested_form.operation_kind(),
                },
            ));
        }
    };
    let expected_max_window_millis = u64::from(params.tau_soft_seconds)
        .checked_mul(MILLIS_PER_SECOND)
        .ok_or_else(|| validation_error(QuorumViewValidationError::TimestampConversionOverflow))?;
    let clock_window_millis = clock_bounds.effective_window_millis();
    if clock_window_millis < MILLIS_PER_SECOND
        || clock_window_millis > expected_max_window_millis
        || clock_window_millis.checked_rem(MILLIS_PER_SECOND) != Some(0_u64)
    {
        return Err(validation_error(
            QuorumViewValidationError::ClockFreshnessWindowIncompatible {
                clock_window_millis,
                expected_max_window_millis,
            },
        ));
    }

    let needs_companion = query_kind.requires_chain_pq_proof_companion(expected_chain);
    match (needs_companion, payload.chain_pq_proof_companion.as_ref()) {
        (true, None) => {
            return Err(validation_error(
                QuorumViewValidationError::MissingChainPqProofCompanion { operation: plan_op },
            ));
        }
        (false, Some(_)) => {
            return Err(validation_error(
                QuorumViewValidationError::UnexpectedBaseProofCompanion { operation: plan_op },
            ));
        }
        (true, Some(companion)) => validate_chain_pq_proof_companion(plan_op, companion)?,
        (false, None) => {}
    }

    // Clock wiring and pre-fanout acceptance
    let Some(wired_clock) = deps.clock_deps.members.get(&params.clock_identifier) else {
        let unwired_outcome = call_clock(
            &deps.clock_deps,
            CallClockParams {
                identifier: params.clock_identifier,
                plan_params: params.clock_plan_params,
            },
            CallClockPayload {
                idempotency_key: parent_key,
                envelope: ClockInvocationEnvelope::ResumeByKey,
            },
        )
        .await;
        return match unwired_outcome {
            Err(clock_err) => Err(QuorumViewError::Clock(Box::new(clock_err))),
            Ok(_) => Err(validation_error(
                QuorumViewValidationError::ClockPlanRequiresFreshnessCheck {
                    actual_operation: params.clock_plan_params.requested_form.operation_kind(),
                },
            )),
        };
    };
    accept_clock_forms(
        &AcceptClockFormsDeps {},
        AcceptClockFormsParams {
            declaration: wired_clock.declaration.clone(),
            plan_params: params.clock_plan_params,
        },
        AcceptClockFormsPayload {
            request_form: params.clock_plan_params.requested_form,
        },
    )
    .map_err(|refusal| {
        validation_error(QuorumViewValidationError::ClockAcceptance(Box::new(
            refusal,
        )))
    })?;

    // Chain selection and >= MIN_QUORUM_ENDPOINT_COUNT (3) floor
    if !deps.chain_deps.has_chain(expected_chain) {
        return Err(QuorumViewError::Chain(Box::new(ChainError::from_valid(
            ChainValidErrorParams {
                envelope: ChainValidFailureEnvelope::UnselectedMember {
                    member: Some(expected_chain),
                    operation: plan_op,
                    identifier: expected_chain,
                    recovered_input: None,
                },
                observation_context: Some(payload.observation_context),
            },
        ))));
    }
    let configured_endpoint_count = deps.chain_deps.configured_endpoint_count(expected_chain);
    if configured_endpoint_count < MIN_QUORUM_ENDPOINT_COUNT {
        let Some(nonzero_configured) = NonZeroU8::new(configured_endpoint_count) else {
            return Err(QuorumViewError::Chain(Box::new(ChainError::from_valid(
                ChainValidErrorParams {
                    envelope: ChainValidFailureEnvelope::UnselectedMember {
                        member: Some(expected_chain),
                        operation: plan_op,
                        identifier: expected_chain,
                        recovered_input: None,
                    },
                    observation_context: Some(payload.observation_context),
                },
            ))));
        };
        let counts = VerifiedInsufficientQuorumAgreement::from_valid(ZeroReachableQuorumParams {
            configured_endpoint_count: nonzero_configured,
        });
        let quorum = ChainQuorumRefusal::from_valid(ValidChainQuorumRefusalParams {
            refusal: ValidChainQuorumRefusal::InsufficientAgreement {
                chain_identifier: expected_chain,
                operation: plan_op,
                counts,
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

    // Uniform TLS profile, auxiliary plans, pre-fanout accept_chain, and pinned tier floor
    let ordinals = deps.chain_deps.endpoint_ordinals(expected_chain);
    let aux_current_plan = build_auxiliary_stage_plan(
        &params.plan_params,
        NonArchiveChainOperation::CurrentSettlementReference,
    );
    let aux_inspect_plan = build_auxiliary_stage_plan(
        &params.plan_params,
        NonArchiveChainOperation::InspectReferenceTier,
    );
    let discover_target_tier = match payload.reference_selection {
        QuorumReferenceSelection::DiscoverCommonHead { target_tier } => target_tier,
        QuorumReferenceSelection::PinnedCheckpoint { .. } => {
            params.plan_params.minimum_settlement_tier()
        }
    };
    let aux_current_input_forms =
        ChainInputForms::CurrentSettlementReference(CurrentSettlementReferenceInputForms {
            chain_identifier: expected_chain,
            word_layout: expected_chain.word_layout(),
            target_settlement_tier: discover_target_tier,
        });
    let aux_inspect_input_forms =
        ChainInputForms::InspectReferenceTier(InspectReferenceTierInputForms {
            chain_identifier: expected_chain,
            word_layout: expected_chain.word_layout(),
            required_minimum_tier: params.plan_params.minimum_settlement_tier(),
            is_priced_deployment: params.plan_params.is_priced_deployment(),
            requires_ct_jmt_and_receipt_proofs: expected_chain.requires_ct_jmt_and_receipt_proofs(),
        });

    validate_endpoints_tls_and_acceptance(
        deps,
        params,
        payload,
        &EndpointAcceptancePlans {
            ordinals: &ordinals,
            execution_scope,
            aux_current_plan: &aux_current_plan,
            aux_current_input_forms,
            aux_inspect_plan: &aux_inspect_plan,
            aux_inspect_input_forms,
        },
    )?;

    if let QuorumReferenceSelection::PinnedCheckpoint { reference } = &payload.reference_selection
        && !reference.satisfies_minimum_tier(params.plan_params.minimum_settlement_tier())
    {
        let deficit = VerifiedInsufficientSettlementTier::try_new(
            VerifiedInsufficientSettlementTierConstructorParams {
                reference: **reference,
                required_minimum_tier: params.plan_params.minimum_settlement_tier(),
            },
        )
        .map_err(QuorumViewError::ChainInvariant)?;
        let quorum = ChainQuorumRefusal::from_valid(ValidChainQuorumRefusalParams {
            refusal: ValidChainQuorumRefusal::InsufficientTier {
                operation: plan_op,
                deficit,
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

    Ok(ValidatedPreFanout {
        query_kind,
        parent_key,
        clock_bounds,
        configured_endpoint_count,
        ordinals,
        aux_current_plan,
        aux_current_input_forms,
        aux_inspect_plan,
        aux_inspect_input_forms,
    })
}
