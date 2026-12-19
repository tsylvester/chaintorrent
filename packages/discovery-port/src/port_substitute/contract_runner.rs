//! Reusable four-slot `discovery-port` port-contract runner [`run_discovery_port_contract`] covering producer, consumer, stateful swarm, outer-edge fault, and sibling resilience checks (`SW-02`).

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Arc;

use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::call::{
    DiscoveryConsumerContractDeps, DiscoveryConsumerContractParams,
    DiscoveryConsumerContractPayload, DiscoveryContractSeedQuery, DiscoveryProducerContractDeps,
    DiscoveryProducerContractParams, DiscoveryProducerContractPayload,
    run_discovery_consumer_contract, run_discovery_producer_contract,
};
use crate::declaration::{
    ComputeMemberOutputFormParams, DiscoveryAdmittedPeerPolicy, DiscoveryInnerServiceExpectation,
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayload, DiscoveryStagePlanParams,
    DiscoveryStagePlanParamsConstructorParams, MAX_AGGREGATED_CANDIDATE_PEERS,
};
use crate::error::DiscoveryErrorCauseKind;
use crate::port::DiscoveryPortParams;

use super::contract_resilience::{SiblingResilienceContext, run_sibling_resilience_stage};
use super::contract_stateful::{
    ApplyStageScenarioRequest, VerifyBatchAttributionRequest, apply_stage_scenario,
    build_distinct_root, build_query_for_root, checked_add_stage, default_contract_endpoint_pair,
    stage_err, verify_batch_attribution,
};
use super::interface::{
    DiscoveryBoundedEndpointBatch, DiscoveryOuterEdgeFault, DiscoveryPortContractCheck,
};
use super::interface_harness::{
    DiscoveryPortContractDeps, DiscoveryPortContractFuture, DiscoveryPortContractParams,
    DiscoveryPortContractPayload, DiscoveryPortContractScenario,
    DiscoveryPortContractSuccessReturn,
};

/// Reusable four-slot `discovery-port` port-contract runner executing producer conformance, consumer/boundary refusals, stateful swarm announcement and ceiling checks, outer-edge fault attribution, and non-authoritative sibling resilience checks (`SW-02`).
pub fn run_discovery_port_contract<'a>(
    deps: &'a DiscoveryPortContractDeps,
    params: DiscoveryPortContractParams,
    payload: DiscoveryPortContractPayload,
) -> DiscoveryPortContractFuture<'a> {
    Box::pin(async move {
        let member = params.declaration.identifier();

        // Stage 1: ProducerConformance
        let producer_deps = DiscoveryProducerContractDeps {
            port: Arc::clone(&deps.port),
            fixture: Arc::clone(&deps.fixture),
        };
        let producer_ok = run_discovery_producer_contract(
            &producer_deps,
            DiscoveryProducerContractParams {
                declaration: params.declaration.clone(),
                seeder_map_chain_service: params.seeder_map_chain_service.clone(),
                cases_per_accepted_form: params.cases_per_accepted_form,
            },
            DiscoveryProducerContractPayload {
                idempotency_key: payload.idempotency_key,
                regression_cases: payload.producer_regressions,
            },
        )
        .await
        .map_err(|err| {
            stage_err(
                DiscoveryPortContractCheck::ProducerConformance,
                member,
                err.diagnostic,
            )
        })?;
        let producer_cases_verified = producer_ok.cases_verified;

        // Stage 2: ConsumerAndBoundaryRefusals
        let consumer_deps = DiscoveryConsumerContractDeps {
            port: Arc::clone(&deps.port),
            fixture: Arc::clone(&deps.fixture),
        };
        let consumer_ok = run_discovery_consumer_contract(
            &consumer_deps,
            DiscoveryConsumerContractParams {
                declaration: params.declaration.clone(),
                seeder_map_chain_service: params.seeder_map_chain_service.clone(),
                cases_per_accepted_form: params.cases_per_accepted_form,
            },
            DiscoveryConsumerContractPayload {
                idempotency_key: payload.idempotency_key,
                regression_cases: payload.consumer_regressions,
            },
        )
        .await
        .map_err(|err| {
            stage_err(
                DiscoveryPortContractCheck::ConsumerAndBoundaryRefusals,
                member,
                err.diagnostic,
            )
        })?;
        let consumer_cases_verified = consumer_ok.cases_verified;

        // Prepare Stage 3-5 context
        let Some(&query_form) = params.declaration.accepted_query_forms().iter().next() else {
            return Err(stage_err(
                DiscoveryPortContractCheck::EmptySwarmAndStatefulAnnouncement,
                member,
                String::from("declaration accepted_query_forms is empty"),
            ));
        };
        let Some(&output_codec_kind) = params.declaration.supported_output_codecs().iter().next()
        else {
            return Err(stage_err(
                DiscoveryPortContractCheck::EmptySwarmAndStatefulAnnouncement,
                member,
                String::from("declaration supported_output_codecs is empty"),
            ));
        };
        let min_seeder_tier = match params.declaration.inner_service_expectation() {
            DiscoveryInnerServiceExpectation::None => SettlementTierIdentifier::Soft,
            DiscoveryInnerServiceExpectation::SeederMapChainLocators(expectation) => {
                expectation.minimum_settlement_tier()
            }
        };
        let stage_plan =
            DiscoveryStagePlanParams::try_new(DiscoveryStagePlanParamsConstructorParams {
                configured_sources: BTreeSet::from([member]),
                admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
                output_codec_kind,
                max_candidates_per_source: params.declaration.max_candidates_per_query(),
                max_aggregated_candidates: MAX_AGGREGATED_CANDIDATE_PEERS,
                minimum_seeder_map_settlement_tier: min_seeder_tier,
            })
            .map_err(|err| {
                stage_err(
                    DiscoveryPortContractCheck::EmptySwarmAndStatefulAnnouncement,
                    member,
                    err.to_string(),
                )
            })?;
        let root_a = build_distinct_root(query_form.scheme_id(), 0x51_u8, member)?;
        let root_b = build_distinct_root(query_form.scheme_id(), 0x52_u8, member)?;
        let root_query_a = build_query_for_root(query_form, root_a, member)?;
        let query_a = root_query_a.query;
        let view_a = root_query_a.primary_locator_view;
        let query_b = build_query_for_root(query_form, root_b, member)?.query;
        let Some(expected_member_output_form) =
            params
                .declaration
                .compute_member_output_form(ComputeMemberOutputFormParams {
                    query_form,
                    output_codec_kind,
                })
        else {
            return Err(stage_err(
                DiscoveryPortContractCheck::EmptySwarmAndStatefulAnnouncement,
                member,
                String::from("declaration rejected its own first accepted query form"),
            ));
        };
        let seed_query_a = DiscoveryContractSeedQuery {
            query: query_a.clone(),
            primary_locator_view: view_a,
            expected_object_root: root_a,
            expected_member_output_form,
        };
        let endpoint_pair =
            default_contract_endpoint_pair(params.declaration.inner_service_expectation());

        let mut stateful_and_resilience_cases_verified = 0_usize;

        // Stage 3: EmptySwarmAndStatefulAnnouncement
        let check3 = DiscoveryPortContractCheck::EmptySwarmAndStatefulAnnouncement;
        apply_stage_scenario(ApplyStageScenarioRequest {
            deps,
            params: &params,
            stage_plan: &stage_plan,
            scenario: DiscoveryPortContractScenario::EmptySwarm {
                object_root: root_a,
            },
            seed_query: None,
            failed_check: check3,
            label: "empty_swarm",
        })?;
        verify_batch_attribution(VerifyBatchAttributionRequest {
            deps,
            member,
            stage_plan: stage_plan.clone(),
            payload: DiscoveryInvocationPayload {
                idempotency_key: payload.idempotency_key,
                envelope: DiscoveryInvocationEnvelope::Fresh(query_a.clone()),
            },
            expected_root: root_a,
            expected_count: 0_usize,
            label: "empty_swarm",
        })
        .await?;
        stateful_and_resilience_cases_verified = checked_add_stage(
            stateful_and_resilience_cases_verified,
            1_usize,
            check3,
            member,
        )?;

        apply_stage_scenario(ApplyStageScenarioRequest {
            deps,
            params: &params,
            stage_plan: &stage_plan,
            scenario: DiscoveryPortContractScenario::AnnouncedSwarm {
                object_root: root_a,
                endpoints: DiscoveryBoundedEndpointBatch::from_pair(endpoint_pair.clone()),
            },
            seed_query: Some(seed_query_a.clone()),
            failed_check: check3,
            label: "announced_swarm",
        })?;
        let expected_announced_len = 2_usize.min(params.declaration.max_candidates_per_query());
        verify_batch_attribution(VerifyBatchAttributionRequest {
            deps,
            member,
            stage_plan: stage_plan.clone(),
            payload: DiscoveryInvocationPayload {
                idempotency_key: payload.idempotency_key,
                envelope: DiscoveryInvocationEnvelope::Fresh(query_a.clone()),
            },
            expected_root: root_a,
            expected_count: expected_announced_len,
            label: "announced_swarm",
        })
        .await?;
        stateful_and_resilience_cases_verified = checked_add_stage(
            stateful_and_resilience_cases_verified,
            1_usize,
            check3,
            member,
        )?;

        let tightened_plan =
            DiscoveryStagePlanParams::try_new(DiscoveryStagePlanParamsConstructorParams {
                configured_sources: BTreeSet::from([member]),
                admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
                output_codec_kind,
                max_candidates_per_source: 1_usize,
                max_aggregated_candidates: MAX_AGGREGATED_CANDIDATE_PEERS,
                minimum_seeder_map_settlement_tier: min_seeder_tier,
            })
            .map_err(|err| stage_err(check3, member, err.to_string()))?;
        verify_batch_attribution(VerifyBatchAttributionRequest {
            deps,
            member,
            stage_plan: tightened_plan,
            payload: DiscoveryInvocationPayload {
                idempotency_key: payload.idempotency_key,
                envelope: DiscoveryInvocationEnvelope::Fresh(query_a.clone()),
            },
            expected_root: root_a,
            expected_count: 1_usize,
            label: "tightened_ceiling",
        })
        .await?;
        stateful_and_resilience_cases_verified = checked_add_stage(
            stateful_and_resilience_cases_verified,
            1_usize,
            check3,
            member,
        )?;

        apply_stage_scenario(ApplyStageScenarioRequest {
            deps,
            params: &params,
            stage_plan: &stage_plan,
            scenario: DiscoveryPortContractScenario::EmptySwarm {
                object_root: root_b,
            },
            seed_query: None,
            failed_check: check3,
            label: "distinct_root_isolation",
        })?;
        verify_batch_attribution(VerifyBatchAttributionRequest {
            deps,
            member,
            stage_plan: stage_plan.clone(),
            payload: DiscoveryInvocationPayload {
                idempotency_key: payload.idempotency_key,
                envelope: DiscoveryInvocationEnvelope::Fresh(query_b),
            },
            expected_root: root_b,
            expected_count: 0_usize,
            label: "distinct_root_isolation",
        })
        .await?;
        stateful_and_resilience_cases_verified = checked_add_stage(
            stateful_and_resilience_cases_verified,
            1_usize,
            check3,
            member,
        )?;

        for retry_label in ["safe_idempotent_retry_1", "safe_idempotent_retry_2"] {
            verify_batch_attribution(VerifyBatchAttributionRequest {
                deps,
                member,
                stage_plan: stage_plan.clone(),
                payload: DiscoveryInvocationPayload {
                    idempotency_key: payload.idempotency_key,
                    envelope: DiscoveryInvocationEnvelope::Fresh(query_a.clone()),
                },
                expected_root: root_a,
                expected_count: expected_announced_len,
                label: retry_label,
            })
            .await?;
        }
        stateful_and_resilience_cases_verified = checked_add_stage(
            stateful_and_resilience_cases_verified,
            1_usize,
            check3,
            member,
        )?;

        // Stage 4: OuterEdgeFaultAttribution
        let check4 = DiscoveryPortContractCheck::OuterEdgeFaultAttribution;
        for fault in DiscoveryOuterEdgeFault::ALL {
            apply_stage_scenario(ApplyStageScenarioRequest {
                deps,
                params: &params,
                stage_plan: &stage_plan,
                scenario: DiscoveryPortContractScenario::OuterEdgeFault(fault),
                seed_query: None,
                failed_check: check4,
                label: fault.name(),
            })?;
            let outcome = deps
                .port
                .invoke(
                    DiscoveryPortParams {
                        plan_params: stage_plan.clone(),
                    },
                    DiscoveryInvocationPayload {
                        idempotency_key: payload.idempotency_key,
                        envelope: DiscoveryInvocationEnvelope::Fresh(query_a.clone()),
                    },
                )
                .await;
            match outcome {
                Ok(_) => {
                    return Err(stage_err(
                        check4,
                        member,
                        format!(
                            "outer-edge fault {} succeeded instead of failing with opaque member source",
                            fault.name()
                        ),
                    ));
                }
                Err(err) => {
                    if err.cause_kind() != DiscoveryErrorCauseKind::OpaqueMemberSource
                        || err.member() != Some(member)
                        || err.source().is_none()
                        || err.disposition() != fault.disposition()
                    {
                        return Err(stage_err(
                            check4,
                            member,
                            format!(
                                "outer-edge fault {} violated cause_kind, member, source, or disposition attribution",
                                fault.name()
                            ),
                        ));
                    }
                }
            }
            stateful_and_resilience_cases_verified = checked_add_stage(
                stateful_and_resilience_cases_verified,
                1_usize,
                check4,
                member,
            )?;
        }

        apply_stage_scenario(ApplyStageScenarioRequest {
            deps,
            params: &params,
            stage_plan: &stage_plan,
            scenario: DiscoveryPortContractScenario::ResetAvailable,
            seed_query: None,
            failed_check: check4,
            label: "post_fault_reset_available",
        })?;
        let recovered = deps
            .port
            .invoke(
                DiscoveryPortParams {
                    plan_params: stage_plan,
                },
                DiscoveryInvocationPayload {
                    idempotency_key: payload.idempotency_key,
                    envelope: DiscoveryInvocationEnvelope::Fresh(query_a.clone()),
                },
            )
            .await
            .map_err(|err| {
                stage_err(
                    check4,
                    member,
                    format!("post-fault ResetAvailable recovery invoke failed: {err}"),
                )
            })?;
        if recovered.output_form() != expected_member_output_form {
            return Err(stage_err(
                check4,
                member,
                String::from("post-fault ResetAvailable recovery returned mismatched output_form"),
            ));
        }
        stateful_and_resilience_cases_verified = checked_add_stage(
            stateful_and_resilience_cases_verified,
            1_usize,
            check4,
            member,
        )?;

        // Stage 5: NonAuthoritativeSiblingResilience
        let resilience_cases = run_sibling_resilience_stage(SiblingResilienceContext {
            deps,
            declaration: &params.declaration,
            seeder_map_chain_service: params.seeder_map_chain_service,
            idempotency_key: payload.idempotency_key,
            query_form,
            output_codec_kind,
            min_seeder_tier,
            primary_query: &query_a,
            root_a,
            root_b,
            seed_query_a: &seed_query_a,
            ep_primary: endpoint_pair.primary,
        })
        .await?;
        stateful_and_resilience_cases_verified = checked_add_stage(
            stateful_and_resilience_cases_verified,
            resilience_cases,
            DiscoveryPortContractCheck::NonAuthoritativeSiblingResilience,
            member,
        )?;

        let subtotal = checked_add_stage(
            producer_cases_verified,
            consumer_cases_verified,
            DiscoveryPortContractCheck::NonAuthoritativeSiblingResilience,
            member,
        )?;
        let total_cases_verified = checked_add_stage(
            subtotal,
            stateful_and_resilience_cases_verified,
            DiscoveryPortContractCheck::NonAuthoritativeSiblingResilience,
            member,
        )?;

        Ok(DiscoveryPortContractSuccessReturn {
            producer_cases_verified,
            consumer_cases_verified,
            stateful_and_resilience_cases_verified,
            total_cases_verified,
        })
    })
}
