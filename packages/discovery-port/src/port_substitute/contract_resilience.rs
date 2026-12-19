//! Stage 5 (`NonAuthoritativeSiblingResilience`) multi-source resilience verification and final `ResetAvailable` restoration for [`super::run_discovery_port_contract`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerPolicy, DecodeCandidatePeerParams, Ipv4PeerEndpoint,
    SwarmCodecKind,
};

use crate::acceptance::SeederMapChainServiceForms;
use crate::call::{
    DiscoveryCallDeps, DiscoveryCallParams, DiscoveryCallPayload, DiscoveryCallSelection,
    DiscoveryContractSeedQuery, call_discovery,
};
use crate::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryCrashRepetition, DiscoveryDeclaration,
    DiscoveryDeclarationConstructorParams, DiscoveryEffectPosture, DiscoveryIdentifier,
    DiscoveryInnerServiceExpectation, DiscoveryInvocationEnvelope, DiscoveryInvocationPayload,
    DiscoveryLocatorQuery, DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm,
    DiscoveryStagePlanParams, DiscoveryStagePlanParamsConstructorParams,
    MAX_AGGREGATED_CANDIDATE_PEERS, MAX_CANDIDATES_PER_SOURCE_LIMIT,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryErrorCauseKind, NonEmptyDiscoverySourceFailures,
};
use crate::port::IDiscoveryPort;

use super::interface::{
    DiscoveryBoundedEndpointBatch, DiscoveryMaliciousBehavior, DiscoveryOuterEdgeFault,
    DiscoveryPortContractCheck, DiscoveryPortSubstitute, DiscoveryPortSubstituteStateParams,
    DiscoverySubstituteMemberError, DiscoverySubstituteObjectEntry,
    DiscoverySubstituteObjectEntryConstructorParams, DiscoverySubstituteServiceState,
    PairEndpointBatchParams, SingleEndpointBatchParams, UpsertDiscoverySubstituteObjectParams,
};
use super::interface_harness::{
    ApplyDiscoveryPortContractScenarioParams, ApplyDiscoveryPortContractScenarioPayload,
    DiscoveryPortContractDeps, DiscoveryPortContractError, DiscoveryPortContractScenario,
    InternalPortContractCountReturn, InternalPortContractStepReturn,
    InternalSiblingDeclarationReturn, InternalStagePlanReturn,
};

pub(super) struct SiblingResilienceContext<'a> {
    pub(super) deps: &'a DiscoveryPortContractDeps,
    pub(super) declaration: &'a DiscoveryDeclaration,
    pub(super) seeder_map_chain_service: Option<SeederMapChainServiceForms>,
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) query_form: DiscoveryLocatorQueryForm,
    pub(super) output_codec_kind: SwarmCodecKind,
    pub(super) min_seeder_tier: SettlementTierIdentifier,
    pub(super) primary_query: &'a DiscoveryLocatorQuery,
    pub(super) root_a: MerkleRoot,
    pub(super) root_b: MerkleRoot,
    pub(super) seed_query_a: &'a DiscoveryContractSeedQuery,
    pub(super) ep_primary: CandidatePeerEndpoint,
}

fn resilience_err(member: DiscoveryIdentifier, diagnostic: String) -> DiscoveryPortContractError {
    DiscoveryPortContractError {
        failed_check: DiscoveryPortContractCheck::NonAuthoritativeSiblingResilience,
        member,
        diagnostic,
    }
}

fn checked_inc(count: usize, member: DiscoveryIdentifier) -> InternalPortContractCountReturn {
    count
        .checked_add(1_usize)
        .ok_or_else(|| resilience_err(member, String::from("resilience case counter overflow")))
}

fn select_non_seeder_sibling(member: DiscoveryIdentifier) -> DiscoveryIdentifier {
    match member {
        DiscoveryIdentifier::Dht => DiscoveryIdentifier::Tracker,
        DiscoveryIdentifier::Local
        | DiscoveryIdentifier::Pex
        | DiscoveryIdentifier::Tracker
        | DiscoveryIdentifier::SeederMap => DiscoveryIdentifier::Dht,
    }
}

fn build_sibling_declaration(
    sibling_id: DiscoveryIdentifier,
    query_form: DiscoveryLocatorQueryForm,
    output_codec_kind: SwarmCodecKind,
    member: DiscoveryIdentifier,
) -> InternalSiblingDeclarationReturn {
    DiscoveryDeclaration::try_new(DiscoveryDeclarationConstructorParams {
        identifier: sibling_id,
        accepted_query_forms: BTreeSet::from([query_form]),
        emission_policy: CandidatePeerPolicy::ObservedUnfiltered,
        supported_output_codecs: BTreeSet::from([output_codec_kind]),
        max_candidates_per_query: MAX_CANDIDATES_PER_SOURCE_LIMIT,
        inner_service_expectation: DiscoveryInnerServiceExpectation::None,
        effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
        crash_repetition: DiscoveryCrashRepetition::SafeIdempotentRetry,
        can_raise_post_admission_failure: true,
    })
    .map_err(|err| resilience_err(member, err.to_string()))
}

fn build_two_source_plan(
    member: DiscoveryIdentifier,
    sibling_id: DiscoveryIdentifier,
    output_codec_kind: SwarmCodecKind,
    max_per_source: usize,
    min_seeder_tier: SettlementTierIdentifier,
) -> InternalStagePlanReturn {
    DiscoveryStagePlanParams::try_new(DiscoveryStagePlanParamsConstructorParams {
        configured_sources: BTreeSet::from([member, sibling_id]),
        admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
        output_codec_kind,
        max_candidates_per_source: max_per_source,
        max_aggregated_candidates: MAX_AGGREGATED_CANDIDATE_PEERS,
        minimum_seeder_map_settlement_tier: min_seeder_tier,
    })
    .map_err(|err| resilience_err(member, err.to_string()))
}

struct HarnessScenarioStep<'a> {
    deps: &'a DiscoveryPortContractDeps,
    declaration: &'a DiscoveryDeclaration,
    stage_plan: &'a DiscoveryStagePlanParams,
    scenario: DiscoveryPortContractScenario,
    seed_query: Option<DiscoveryContractSeedQuery>,
    label: &'a str,
}

fn apply_harness_scenario(step: HarnessScenarioStep<'_>) -> InternalPortContractStepReturn {
    let member = step.declaration.identifier();
    let res = step
        .deps
        .harness
        .apply_scenario(
            ApplyDiscoveryPortContractScenarioParams {
                declaration: step.declaration.clone(),
                stage_plan: step.stage_plan.clone(),
            },
            ApplyDiscoveryPortContractScenarioPayload {
                scenario: step.scenario,
                seed_query: step.seed_query,
            },
        )
        .map_err(|err| {
            resilience_err(
                member,
                format!("{}: apply_scenario failed: {err}", step.label),
            )
        })?;
    if !res.applied {
        return Err(resilience_err(
            member,
            format!("{}: apply_scenario returned applied == false", step.label),
        ));
    }
    Ok(())
}

pub(super) async fn run_sibling_resilience_stage(
    ctx: SiblingResilienceContext<'_>,
) -> InternalPortContractCountReturn {
    let member = ctx.declaration.identifier();
    let sibling_id = select_non_seeder_sibling(member);
    let sibling_decl =
        build_sibling_declaration(sibling_id, ctx.query_form, ctx.output_codec_kind, member)?;
    let max_per_source = ctx.declaration.max_candidates_per_query().min(16_usize);
    let two_source_plan = build_two_source_plan(
        member,
        sibling_id,
        ctx.output_codec_kind,
        max_per_source,
        ctx.min_seeder_tier,
    )?;
    let single_plan =
        DiscoveryStagePlanParams::try_new(DiscoveryStagePlanParamsConstructorParams {
            configured_sources: BTreeSet::from([member]),
            admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
            output_codec_kind: ctx.output_codec_kind,
            max_candidates_per_source: max_per_source,
            max_aggregated_candidates: MAX_AGGREGATED_CANDIDATE_PEERS,
            minimum_seeder_map_settlement_tier: ctx.min_seeder_tier,
        })
        .map_err(|err| resilience_err(member, err.to_string()))?;

    let ep_extra = CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
        octets: [8, 8, 8, 8],
        port: 6_889,
    });
    let mut verified = 0_usize;

    // Re-announce primary object on port under test
    apply_harness_scenario(HarnessScenarioStep {
        deps: ctx.deps,
        declaration: ctx.declaration,
        stage_plan: &single_plan,
        scenario: DiscoveryPortContractScenario::AnnouncedSwarm {
            object_root: ctx.root_a,
            endpoints: DiscoveryBoundedEndpointBatch::from_single(SingleEndpointBatchParams {
                endpoint: ctx.ep_primary.clone(),
            }),
        },
        seed_query: Some(ctx.seed_query_a.clone()),
        label: "announce_primary_for_resilience",
    })?;

    let declarations = BTreeMap::from([
        (member, ctx.declaration.clone()),
        (sibling_id, sibling_decl.clone()),
    ]);
    let make_call_payload = || DiscoveryCallPayload {
        invocation: DiscoveryInvocationPayload {
            idempotency_key: ctx.idempotency_key,
            envelope: DiscoveryInvocationEnvelope::Fresh(ctx.primary_query.clone()),
        },
        existing_peer_set: None,
    };

    // 1: Overlapping candidate deduplication
    let overlap_sub = Arc::new(DiscoveryPortSubstitute::new_in_state(
        DiscoveryPortSubstituteStateParams {
            declaration: sibling_decl.clone(),
            initial_state: DiscoverySubstituteServiceState::Available,
        },
    ));
    let overlap_entry =
        DiscoverySubstituteObjectEntry::try_new(DiscoverySubstituteObjectEntryConstructorParams {
            endpoints: vec![ctx.ep_primary.clone(), ep_extra.clone()],
            chain_deployment_locators: Vec::new(),
        })
        .map_err(|err| resilience_err(member, err.to_string()))?;
    overlap_sub
        .upsert_object_entry(UpsertDiscoverySubstituteObjectParams {
            object_root: ctx.root_a,
            entry: overlap_entry,
        })
        .map_err(|err| resilience_err(member, err.to_string()))?;
    let overlap_port: Arc<dyn IDiscoveryPort> = overlap_sub;
    let overlap_out = call_discovery(
        &DiscoveryCallDeps {
            members: BTreeMap::from([
                (member, Arc::clone(&ctx.deps.port)),
                (sibling_id, overlap_port),
            ]),
        },
        DiscoveryCallParams {
            selection: DiscoveryCallSelection::ConfiguredStageSources,
            declarations: declarations.clone(),
            stage_plan: two_source_plan.clone(),
            seeder_map_chain_service: ctx.seeder_map_chain_service.clone(),
        },
        make_call_payload(),
    )
    .await
    .map_err(|err| resilience_err(member, format!("overlapping_dedup call failed: {err}")))?;
    if overlap_out.duplicate_count == 0
        || overlap_out.isolated_source_failures.is_some()
        || !overlap_out.succeeded_sources.contains(&member)
        || !overlap_out.succeeded_sources.contains(&sibling_id)
    {
        return Err(resilience_err(
            member,
            String::from("overlapping_dedup did not deduplicate shared candidate cleanly"),
        ));
    }
    verified = checked_inc(verified, member)?;

    // 2: Unavailable outer-edge fault sibling isolation + downcast recovery
    let fault_sub = Arc::new(DiscoveryPortSubstitute::new_in_state(
        DiscoveryPortSubstituteStateParams {
            declaration: sibling_decl.clone(),
            initial_state: DiscoverySubstituteServiceState::OuterEdgeFault(
                DiscoveryOuterEdgeFault::TransportUnavailable,
            ),
        },
    ));
    let fault_port: Arc<dyn IDiscoveryPort> = fault_sub;
    let fault_out = call_discovery(
        &DiscoveryCallDeps {
            members: BTreeMap::from([
                (member, Arc::clone(&ctx.deps.port)),
                (sibling_id, fault_port),
            ]),
        },
        DiscoveryCallParams {
            selection: DiscoveryCallSelection::ConfiguredStageSources,
            declarations: declarations.clone(),
            stage_plan: two_source_plan.clone(),
            seeder_map_chain_service: ctx.seeder_map_chain_service.clone(),
        },
        make_call_payload(),
    )
    .await
    .map_err(|err| resilience_err(member, format!("unavailable_sibling call failed: {err}")))?;
    let recovered =
        fault_out.downcast_isolated_member_source::<DiscoverySubstituteMemberError>(sibling_id);
    if fault_out.succeeded_sources != BTreeSet::from([member])
        || !matches!(
            recovered,
            Some(DiscoverySubstituteMemberError::OuterEdgeFault {
                fault: DiscoveryOuterEdgeFault::TransportUnavailable,
                ..
            })
        )
    {
        return Err(resilience_err(
            member,
            String::from("unavailable_sibling did not isolate and preserve opaque member source"),
        ));
    }
    verified = checked_inc(verified, member)?;

    // 3: All six DiscoveryMaliciousBehavior variants isolated cleanly
    let bogon_ep = CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
        octets: [0, 0, 0, 0],
        port: 0,
    });
    let ssrf_ep = CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
        octets: [127, 0, 0, 1],
        port: 8_080,
    });
    let mismatched_form = DiscoveryMemberOutputForm::GlobalUnicast {
        source: sibling_id,
        scheme_id: ctx.query_form.scheme_id(),
        codec_kind: ctx.output_codec_kind,
    };
    let malicious_behaviors = [
        DiscoveryMaliciousBehavior::MaliciousWireEndpoints {
            endpoints: DiscoveryBoundedEndpointBatch::from_pair(PairEndpointBatchParams {
                primary: bogon_ep,
                secondary: ssrf_ep,
            }),
        },
        DiscoveryMaliciousBehavior::ConflictingObjectRoot {
            poisoned_root: ctx.root_b,
            endpoints: DiscoveryBoundedEndpointBatch::from_single(SingleEndpointBatchParams {
                endpoint: ep_extra.clone(),
            }),
        },
        DiscoveryMaliciousBehavior::SpoofedSourceAttribution {
            spoofed_source_id: member.source_id(),
            endpoints: DiscoveryBoundedEndpointBatch::from_single(SingleEndpointBatchParams {
                endpoint: ep_extra.clone(),
            }),
        },
        DiscoveryMaliciousBehavior::MismatchedBatchOutputForm {
            override_output_form: mismatched_form,
            endpoints: DiscoveryBoundedEndpointBatch::from_single(SingleEndpointBatchParams {
                endpoint: ep_extra.clone(),
            }),
        },
        DiscoveryMaliciousBehavior::OversizedCandidateBatch {
            template_endpoint: ep_extra,
        },
        DiscoveryMaliciousBehavior::MalformedCandidateEncoding {
            deterministic_seed: 7_u32,
        },
    ];
    for behavior in malicious_behaviors {
        let kind_name = behavior.kind().name();
        let mal_sub = Arc::new(DiscoveryPortSubstitute::new_in_state(
            DiscoveryPortSubstituteStateParams {
                declaration: sibling_decl.clone(),
                initial_state: DiscoverySubstituteServiceState::Malicious(behavior),
            },
        ));
        let mal_port: Arc<dyn IDiscoveryPort> = mal_sub;
        let mal_out = call_discovery(
            &DiscoveryCallDeps {
                members: BTreeMap::from([
                    (member, Arc::clone(&ctx.deps.port)),
                    (sibling_id, mal_port),
                ]),
            },
            DiscoveryCallParams {
                selection: DiscoveryCallSelection::ConfiguredStageSources,
                declarations: declarations.clone(),
                stage_plan: two_source_plan.clone(),
                seeder_map_chain_service: ctx.seeder_map_chain_service.clone(),
            },
            make_call_payload(),
        )
        .await
        .map_err(|err| {
            resilience_err(
                member,
                format!("malicious sibling {kind_name} aborted healthy port: {err}"),
            )
        })?;
        let isolated_sibling = mal_out
            .isolated_source_failures
            .as_ref()
            .and_then(|set| set.get(sibling_id))
            .is_some();
        if mal_out.succeeded_sources != BTreeSet::from([member]) || !isolated_sibling {
            return Err(resilience_err(
                member,
                format!("malicious sibling {kind_name} was not isolated cleanly"),
            ));
        }
        let stage_cand_form = mal_out
            .candidate_peer_set
            .output_form()
            .candidate_peer_form();
        for cand in mal_out.candidate_peer_set.candidates() {
            let decoded = cand
                .decode_receipt(DecodeCandidatePeerParams {
                    accepted_form: stage_cand_form,
                })
                .map_err(|err| {
                    resilience_err(
                        member,
                        format!("malicious sibling {kind_name} corrupted stage output: {err}"),
                    )
                })?;
            if decoded.view.source_id != member.source_id()
                || decoded.view.object_root != ctx.root_a
            {
                return Err(resilience_err(
                    member,
                    format!(
                        "malicious sibling {kind_name} leaked attributed peer into stage output"
                    ),
                ));
            }
        }
        verified = checked_inc(verified, member)?;
    }

    // 4: All-sources-failing ExhaustedNonAuthoritativeSources probe
    apply_harness_scenario(HarnessScenarioStep {
        deps: ctx.deps,
        declaration: ctx.declaration,
        stage_plan: &single_plan,
        scenario: DiscoveryPortContractScenario::OuterEdgeFault(
            DiscoveryOuterEdgeFault::TransportUnavailable,
        ),
        seed_query: None,
        label: "exhausted_sources_fault",
    })?;
    let dead_sub = Arc::new(DiscoveryPortSubstitute::new_in_state(
        DiscoveryPortSubstituteStateParams {
            declaration: sibling_decl,
            initial_state: DiscoverySubstituteServiceState::OuterEdgeFault(
                DiscoveryOuterEdgeFault::RequestDeadlineElapsed,
            ),
        },
    ));
    let dead_port: Arc<dyn IDiscoveryPort> = dead_sub;
    let exhausted_res = call_discovery(
        &DiscoveryCallDeps {
            members: BTreeMap::from([
                (member, Arc::clone(&ctx.deps.port)),
                (sibling_id, dead_port),
            ]),
        },
        DiscoveryCallParams {
            selection: DiscoveryCallSelection::ConfiguredStageSources,
            declarations,
            stage_plan: two_source_plan,
            seeder_map_chain_service: ctx.seeder_map_chain_service,
        },
        make_call_payload(),
    )
    .await;
    match exhausted_res {
        Ok(_) => {
            return Err(resilience_err(
                member,
                String::from("exhausted_sources probe succeeded unexpectedly"),
            ));
        }
        Err(err) => {
            let count = err
                .exhausted_sources()
                .map(NonEmptyDiscoverySourceFailures::failure_count);
            let sib_downcast =
                err.downcast_source_member_error::<DiscoverySubstituteMemberError>(sibling_id);
            if err.cause_kind() != DiscoveryErrorCauseKind::ExhaustedNonAuthoritativeSources
                || err.disposition() != DiscoveryDisposition::PreEffectFailure
                || count != Some(2_usize)
                || !matches!(
                    sib_downcast,
                    Some(DiscoverySubstituteMemberError::OuterEdgeFault {
                        fault: DiscoveryOuterEdgeFault::RequestDeadlineElapsed,
                        ..
                    })
                )
            {
                return Err(resilience_err(
                    member,
                    String::from(
                        "exhausted_sources probe did not synthesize ExhaustedNonAuthoritativeSources with sibling downcast",
                    ),
                ));
            }
        }
    }
    verified = checked_inc(verified, member)?;

    // 5: Final ResetAvailable restoration
    apply_harness_scenario(HarnessScenarioStep {
        deps: ctx.deps,
        declaration: ctx.declaration,
        stage_plan: &single_plan,
        scenario: DiscoveryPortContractScenario::ResetAvailable,
        seed_query: None,
        label: "final_reset_available",
    })?;

    Ok(verified)
}
