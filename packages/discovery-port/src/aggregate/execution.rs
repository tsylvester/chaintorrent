//! Pre-dispatch acceptance/preflight preparation and lock-free `std::future::poll_fn` concurrent member-future polling for [`super::aggregate_discovery`].

use std::future::poll_fn;
use std::task::Poll;

use protocol_products::swarm_locators::{SwarmLocatorForm, SwarmLocatorProduct};

use crate::acceptance::{
    AcceptDiscoveryDeps, AcceptDiscoveryParams, AcceptDiscoveryPayload,
    DiscoveryAcceptanceDeclarations, DiscoveryAcceptanceMode, DiscoveryQueryReceiptDescriptors,
    DiscoveryReceivedEnvelopeForms, accept_discovery,
};
use crate::admit_peers::{AdmitPeersDeps, AdmitPeersParams, AdmitPeersPayload, admit_peers};
use crate::declaration::{
    DiscoveryEffectPosture, DiscoveryIdentifier, DiscoveryInvocationEnvelope,
    DiscoveryInvocationPayload,
};
use crate::error::{
    DiscoveryAggregationFailurePolicy, DiscoveryDisposition, DiscoveryError,
    DiscoveryRefusalDetail, DiscoveryRefusalDetailErrorParams,
};
use crate::port::DiscoveryPortParams;

use super::interface::{
    AggregateDiscoveryDeps, AggregateDiscoveryParams, AggregateDiscoveryPayload,
    ConcurrentPollCompletion, InFlightDiscoveryFutureMap, InternalConcurrentPollReturn,
    InternalPreDispatchReturn, PreparedConcurrentDispatch, ResolvedMemberOutcome,
};
use super::telemetry::emit_stage_error_event;
use super::validation::{attribute_abort_error, map_composition_refusal_to_error};

/// Polls every configured member future concurrently inside `std::future::poll_fn` in ascending [`DiscoveryIdentifier`] order per poll pass without holding any `!Send` guard across `.await`.
pub(super) async fn poll_configured_member_futures(
    mut in_flight: InFlightDiscoveryFutureMap<'_>,
    span: &tracing::Span,
) -> InternalConcurrentPollReturn {
    let mut resolved_outcomes = Vec::with_capacity(in_flight.len());
    let mut poll_pass_count = 0_usize;
    poll_fn(|cx| {
        span.in_scope(|| {
            poll_pass_count = poll_pass_count.saturating_add(1_usize);
            let active_members: Vec<DiscoveryIdentifier> = in_flight.keys().copied().collect();
            for invoked_member in active_members {
                let poll_outcome = match in_flight.get_mut(&invoked_member) {
                    Some(fut) => fut.as_mut().poll(cx),
                    None => continue,
                };
                match poll_outcome {
                    Poll::Pending => {}
                    Poll::Ready(outcome) => {
                        in_flight.remove(&invoked_member);
                        match outcome {
                            Ok(batch) => {
                                resolved_outcomes.push(ResolvedMemberOutcome::Batch {
                                    invoked_member,
                                    batch,
                                });
                            }
                            Err(member_err) => match member_err.disposition().aggregation_policy()
                            {
                                DiscoveryAggregationFailurePolicy::AbortStageImmediately => {
                                    in_flight.clear();
                                    let abort_err =
                                        attribute_abort_error(invoked_member, member_err);
                                    emit_stage_error_event(
                                        &abort_err,
                                        "concurrent_member_immediate_stage_abort",
                                        poll_pass_count,
                                    );
                                    return Poll::Ready(Err(abort_err));
                                }
                                DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource => {
                                    resolved_outcomes.push(ResolvedMemberOutcome::PortFailure {
                                        invoked_member,
                                        error: member_err,
                                    });
                                }
                            },
                        }
                    }
                }
            }
            if in_flight.is_empty() {
                Poll::Ready(Ok(ConcurrentPollCompletion {
                    resolved_outcomes: std::mem::take(&mut resolved_outcomes),
                    poll_pass_count,
                }))
            } else {
                Poll::Pending
            }
        })
    })
    .await
}

/// Validates envelope posture, pre-decode stage `QueryReceipt` acceptance, configured port completeness, and upfront `admit_peers` preflight ahead of creating concurrent `IDiscoveryPort::invoke` futures.
pub(super) fn prepare_concurrent_dispatch<'a>(
    deps: &'a AggregateDiscoveryDeps,
    params: &AggregateDiscoveryParams,
    payload: &AggregateDiscoveryPayload,
) -> InternalPreDispatchReturn<'a> {
    let idempotency_key = payload.invocation.idempotency_key;
    let query = match &payload.invocation.envelope {
        DiscoveryInvocationEnvelope::ResumeByKey => {
            let err = DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::ValueRefusal,
                member: None,
                detail: DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                    idempotency_key,
                    effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
                },
            });
            emit_stage_error_event(&err, "unsupported_resume_envelope", 0_usize);
            return Err(err);
        }
        DiscoveryInvocationEnvelope::Fresh(fresh_query) => fresh_query.clone(),
    };

    let received_locator_forms: Vec<SwarmLocatorForm> = query
        .locators()
        .iter()
        .map(SwarmLocatorProduct::form)
        .collect();
    let accepted_forms = match accept_discovery(
        &AcceptDiscoveryDeps,
        AcceptDiscoveryParams {
            declarations: DiscoveryAcceptanceDeclarations::ConfiguredStage(
                params.declarations.clone(),
            ),
            stage_plan_params: params.stage_plan.clone(),
            seeder_map_chain_service: params.seeder_map_chain_service.clone(),
        },
        AcceptDiscoveryPayload {
            query_form: query.query_form(),
            mode: DiscoveryAcceptanceMode::QueryReceipt(DiscoveryQueryReceiptDescriptors {
                idempotency_scope: idempotency_key.scope_kind(),
                envelope_forms: DiscoveryReceivedEnvelopeForms::Fresh {
                    declared_query_form: query.query_form(),
                    received_locator_forms,
                },
            }),
        },
    ) {
        Ok(accepted) => accepted,
        Err(composition_refusal) => {
            let err = map_composition_refusal_to_error(
                composition_refusal,
                query.query_form(),
                idempotency_key,
                None,
            );
            emit_stage_error_event(&err, "stage_acceptance_or_query_receipt_refusal", 0_usize);
            return Err(err);
        }
    };

    let mut configured_ports = Vec::with_capacity(params.stage_plan.configured_sources().len());
    for &member in params.stage_plan.configured_sources() {
        let Some(port) = deps.members.get(&member) else {
            let err = DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                disposition: DiscoveryDisposition::PreEffectFailure,
                member: Some(member),
                detail: DiscoveryRefusalDetail::UnselectedIdentifier { identifier: member },
            });
            emit_stage_error_event(&err, "missing_configured_member_port", 0_usize);
            return Err(err);
        };
        configured_ports.push((member, port));
    }

    if let Err(preflight_err) = admit_peers(
        &AdmitPeersDeps,
        AdmitPeersParams {
            stage_plan: params.stage_plan.clone(),
            expected_member_forms: accepted_forms.member_output_forms.clone(),
        },
        AdmitPeersPayload {
            query: query.clone(),
            existing_peer_set: payload.existing_peer_set.clone(),
            batches: Vec::new(),
        },
    ) {
        emit_stage_error_event(
            &preflight_err,
            "pre_dispatch_query_or_existing_set_refusal",
            0_usize,
        );
        return Err(preflight_err);
    }

    let mut in_flight = InFlightDiscoveryFutureMap::new();
    for (member, port) in configured_ports {
        let member_future = port.invoke(
            DiscoveryPortParams {
                plan_params: params.stage_plan.clone(),
            },
            DiscoveryInvocationPayload {
                idempotency_key,
                envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()),
            },
        );
        in_flight.insert(member, member_future);
    }

    Ok(PreparedConcurrentDispatch {
        query,
        accepted_forms,
        in_flight,
    })
}
