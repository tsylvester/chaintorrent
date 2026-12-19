//! Unselected-member, `ResumeByKey`, idempotency-scope, and `SeederMap` settlement-tier floor consumer-contract checks for [`super::run_discovery_consumer_contract`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorProductConstructorParamsOverrides, build_swarm_locator_product,
};

use crate::acceptance::SeederMapChainServiceForms;
use crate::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayload, DiscoveryLocatorQuery,
    DiscoveryLocatorQueryConstructorParams, DiscoveryLocatorQueryForm, DiscoveryStagePlanParams,
    DiscoveryStagePlanParamsConstructorParams, MAX_AGGREGATED_CANDIDATE_PEERS,
};
use crate::error::DiscoveryDisposition;
use crate::port::DiscoveryPortParams;

use super::call_discovery;
use super::interface::{
    DiscoveryCallDeps, DiscoveryCallParams, DiscoveryCallPayload, DiscoveryCallSelection,
};
use super::interface_contract::{
    DiscoveryConsumerContractCheck, DiscoveryConsumerContractDeps, DiscoveryConsumerContractError,
    DiscoveryConsumerContractParams, InternalConsumerCountReturn, SeedDiscoveryContractQueryParams,
    SeedDiscoveryContractQueryPayload,
};
use super::mock_consumer_boundaries::checked_add_consumer_count;
use super::mock_consumer_runner::{
    QueryValueRefusalProbe, default_single_member_stage_plan, verify_query_value_refusal,
};

pub(super) async fn verify_unselected_and_resume_guards(
    deps: &DiscoveryConsumerContractDeps,
    params: &DiscoveryConsumerContractParams,
    idempotency_key: StageIdempotencyKey,
    first_query_form: DiscoveryLocatorQueryForm,
    first_codec: SwarmCodecKind,
) -> InternalConsumerCountReturn {
    let member = params.declaration.identifier();
    let mut verified = 0_usize;
    let valid_locator =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(first_query_form.swarm_locator_form()),
            view: None,
        });
    let valid_query = DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
        query_form: first_query_form,
        locators: vec![valid_locator],
    })
    .expect("valid single locator forms DiscoveryLocatorQuery");
    let own_stage_plan = default_single_member_stage_plan(params, first_codec);
    let call_deps = DiscoveryCallDeps {
        members: BTreeMap::from([(member, Arc::clone(&deps.port))]),
    };

    for other_member in DiscoveryIdentifier::ALL {
        if other_member == member {
            continue;
        }
        let other_plan =
            DiscoveryStagePlanParams::try_new(DiscoveryStagePlanParamsConstructorParams {
                configured_sources: BTreeSet::from([other_member]),
                admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
                output_codec_kind: first_codec,
                max_candidates_per_source: params.declaration.max_candidates_per_query(),
                max_aggregated_candidates: MAX_AGGREGATED_CANDIDATE_PEERS,
                minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
            })
            .expect("single other_member stage plan constructs");
        deps.fixture
            .seed_query(
                SeedDiscoveryContractQueryParams {
                    declaration: params.declaration.clone(),
                    stage_plan: other_plan.clone(),
                },
                SeedDiscoveryContractQueryPayload { seed_query: None },
            )
            .map_err(|err| DiscoveryConsumerContractError {
                failed_check: DiscoveryConsumerContractCheck::UnselectedMemberAndResumeGuard,
                member,
                regression_case: None,
                diagnostic: err.to_string(),
            })?;
        match deps
            .port
            .invoke(
                DiscoveryPortParams {
                    plan_params: other_plan,
                },
                DiscoveryInvocationPayload {
                    idempotency_key,
                    envelope: DiscoveryInvocationEnvelope::Fresh(valid_query.clone()),
                },
            )
            .await
        {
            Err(err) if err.disposition() == DiscoveryDisposition::ValueRefusal => {}
            Ok(_) | Err(_) => {
                return Err(DiscoveryConsumerContractError {
                    failed_check: DiscoveryConsumerContractCheck::UnselectedMemberAndResumeGuard,
                    member,
                    regression_case: None,
                    diagnostic: format!(
                        "port invoke did not refuse unselected stage plan for {}",
                        other_member.name()
                    ),
                });
            }
        }
        match call_discovery(
            &call_deps,
            DiscoveryCallParams {
                selection: DiscoveryCallSelection::SingleMember(other_member),
                declarations: BTreeMap::from([(member, params.declaration.clone())]),
                stage_plan: own_stage_plan.clone(),
                seeder_map_chain_service: params.seeder_map_chain_service.clone(),
            },
            DiscoveryCallPayload {
                invocation: DiscoveryInvocationPayload {
                    idempotency_key,
                    envelope: DiscoveryInvocationEnvelope::Fresh(valid_query.clone()),
                },
                existing_peer_set: None,
            },
        )
        .await
        {
            Err(err) if err.disposition() == DiscoveryDisposition::ValueRefusal => {}
            Ok(_) | Err(_) => {
                return Err(DiscoveryConsumerContractError {
                    failed_check: DiscoveryConsumerContractCheck::UnselectedMemberAndResumeGuard,
                    member,
                    regression_case: None,
                    diagnostic: String::from(
                        "call_discovery did not refuse unselected SingleMember",
                    ),
                });
            }
        }
        verified = checked_add_consumer_count(verified, 1_usize, member)?;
    }

    deps.fixture
        .seed_query(
            SeedDiscoveryContractQueryParams {
                declaration: params.declaration.clone(),
                stage_plan: own_stage_plan.clone(),
            },
            SeedDiscoveryContractQueryPayload { seed_query: None },
        )
        .map_err(|err| DiscoveryConsumerContractError {
            failed_check: DiscoveryConsumerContractCheck::UnselectedMemberAndResumeGuard,
            member,
            regression_case: None,
            diagnostic: err.to_string(),
        })?;
    for resume_outcome in [
        deps.port
            .invoke(
                DiscoveryPortParams {
                    plan_params: own_stage_plan.clone(),
                },
                DiscoveryInvocationPayload {
                    idempotency_key,
                    envelope: DiscoveryInvocationEnvelope::ResumeByKey,
                },
            )
            .await
            .map(|_| ()),
        call_discovery(
            &call_deps,
            DiscoveryCallParams {
                selection: DiscoveryCallSelection::SingleMember(member),
                declarations: BTreeMap::from([(member, params.declaration.clone())]),
                stage_plan: own_stage_plan.clone(),
                seeder_map_chain_service: params.seeder_map_chain_service.clone(),
            },
            DiscoveryCallPayload {
                invocation: DiscoveryInvocationPayload {
                    idempotency_key,
                    envelope: DiscoveryInvocationEnvelope::ResumeByKey,
                },
                existing_peer_set: None,
            },
        )
        .await
        .map(|_| ()),
    ] {
        match resume_outcome {
            Err(err) if err.disposition() == DiscoveryDisposition::ValueRefusal => {}
            Ok(()) | Err(_) => {
                return Err(DiscoveryConsumerContractError {
                    failed_check: DiscoveryConsumerContractCheck::UnselectedMemberAndResumeGuard,
                    member,
                    regression_case: None,
                    diagnostic: String::from(
                        "ResumeByKey envelope was not refused with ValueRefusal",
                    ),
                });
            }
        }
    }
    verified = checked_add_consumer_count(verified, 1_usize, member)?;

    for disallowed_scope in [
        IdempotencyScopeKind::SagaRun,
        IdempotencyScopeKind::SagaCompensation,
        IdempotencyScopeKind::SagaFinalizer,
    ] {
        let disallowed_key =
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(disallowed_scope),
                ..StageIdempotencyKeyConstructorParamsOverrides::default()
            });
        verify_query_value_refusal(
            deps,
            params,
            QueryValueRefusalProbe {
                idempotency_key: disallowed_key,
                check: DiscoveryConsumerContractCheck::UnselectedMemberAndResumeGuard,
                output_codec_kind: first_codec,
                query: valid_query.clone(),
                regression_case: None,
                label: disallowed_scope.name(),
            },
        )
        .await?;
        verified = checked_add_consumer_count(verified, 1_usize, member)?;
    }

    Ok(verified)
}

pub(super) async fn verify_seeder_map_settlement_tier_floor(
    deps: &DiscoveryConsumerContractDeps,
    params: &DiscoveryConsumerContractParams,
    idempotency_key: StageIdempotencyKey,
    first_codec: SwarmCodecKind,
    one_locator_query: DiscoveryLocatorQuery,
) -> InternalConsumerCountReturn {
    let member = params.declaration.identifier();
    let mut verified = 0_usize;
    let DiscoveryInnerServiceExpectation::SeederMapChainLocators(expectation) =
        params.declaration.inner_service_expectation()
    else {
        return Ok(0_usize);
    };

    let call_deps = DiscoveryCallDeps {
        members: BTreeMap::from([(member, Arc::clone(&deps.port))]),
    };
    for tier in SettlementTierIdentifier::ALL {
        if tier < expectation.minimum_settlement_tier() {
            let below_plan =
                DiscoveryStagePlanParams::try_new(DiscoveryStagePlanParamsConstructorParams {
                    configured_sources: BTreeSet::from([member]),
                    admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
                    output_codec_kind: first_codec,
                    max_candidates_per_source: params.declaration.max_candidates_per_query(),
                    max_aggregated_candidates: MAX_AGGREGATED_CANDIDATE_PEERS,
                    minimum_seeder_map_settlement_tier: tier,
                })
                .expect("below-floor SettlementTierIdentifier still constructs stage plan");
            let below_out = call_discovery(
                &call_deps,
                DiscoveryCallParams {
                    selection: DiscoveryCallSelection::SingleMember(member),
                    declarations: BTreeMap::from([(member, params.declaration.clone())]),
                    stage_plan: below_plan,
                    seeder_map_chain_service: params.seeder_map_chain_service.clone(),
                },
                DiscoveryCallPayload {
                    invocation: DiscoveryInvocationPayload {
                        idempotency_key,
                        envelope: DiscoveryInvocationEnvelope::Fresh(one_locator_query.clone()),
                    },
                    existing_peer_set: None,
                },
            )
            .await;
            match below_out {
                Err(err) if err.disposition() == DiscoveryDisposition::ValueRefusal => {}
                Ok(_) | Err(_) => {
                    return Err(DiscoveryConsumerContractError {
                        failed_check: DiscoveryConsumerContractCheck::DeclaredBoundaryExtremes,
                        member,
                        regression_case: None,
                        diagnostic: String::from(
                            "SeederMap settlement tier below member minimum floor was not refused",
                        ),
                    });
                }
            }
            verified = checked_add_consumer_count(verified, 1_usize, member)?;
        }
    }
    if let Some(base_service) = &params.seeder_map_chain_service {
        let settled_plan =
            DiscoveryStagePlanParams::try_new(DiscoveryStagePlanParamsConstructorParams {
                configured_sources: BTreeSet::from([member]),
                admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
                output_codec_kind: first_codec,
                max_candidates_per_source: params.declaration.max_candidates_per_query(),
                max_aggregated_candidates: MAX_AGGREGATED_CANDIDATE_PEERS,
                minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Settled,
            })
            .expect("Settled stage plan constructs");
        let soft_only_service = SeederMapChainServiceForms {
            deployment_id_form: base_service.deployment_id_form,
            available_settlement_tiers: BTreeSet::from([SettlementTierIdentifier::Soft]),
            emitted_chain_locator_forms: base_service.emitted_chain_locator_forms.clone(),
        };
        let unsupported_out = call_discovery(
            &call_deps,
            DiscoveryCallParams {
                selection: DiscoveryCallSelection::SingleMember(member),
                declarations: BTreeMap::from([(member, params.declaration.clone())]),
                stage_plan: settled_plan,
                seeder_map_chain_service: Some(soft_only_service),
            },
            DiscoveryCallPayload {
                invocation: DiscoveryInvocationPayload {
                    idempotency_key,
                    envelope: DiscoveryInvocationEnvelope::Fresh(one_locator_query),
                },
                existing_peer_set: None,
            },
        )
        .await;
        match unsupported_out {
            Err(err) if err.disposition() == DiscoveryDisposition::ValueRefusal => {}
            Ok(_) | Err(_) => {
                return Err(DiscoveryConsumerContractError {
                    failed_check: DiscoveryConsumerContractCheck::DeclaredBoundaryExtremes,
                    member,
                    regression_case: None,
                    diagnostic: String::from(
                        "SeederMap settlement tier unsupported by chain service was not refused",
                    ),
                });
            }
        }
        verified = checked_add_consumer_count(verified, 1_usize, member)?;
    }

    Ok(verified)
}
