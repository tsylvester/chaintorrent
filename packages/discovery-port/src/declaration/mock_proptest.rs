//! Multi-sample deterministic seeded `proptest` strategies and boundary sample emitters for [`DiscoveryLocatorQuery`], [`DiscoveryMemberCandidateBatch`], and [`DiscoveryCandidatePeerSet`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerForm, CandidatePeerProduct,
    CandidatePeerProductConstructorParams, CandidatePeerView, DecodeCandidatePeerParams,
    DecodeSwarmLocatorParams, DiscoverySourceId, Ipv4PeerEndpoint, Ipv6PeerEndpoint,
    OverlayRelayPeerEndpoint, SwarmFormSampleParams, SwarmLocatorForm, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorScope, SwarmLocatorTargetView,
    SwarmLocatorView, arb_candidate_peer_product_for_form, arb_swarm_locator_product_for_form,
    build_candidate_peer_form_samples, build_swarm_locator_form_samples,
};

use super::interface::{
    DiscoveryCandidatePeerSet, DiscoveryCandidatePeerSetConstructorParams,
    DiscoveryCandidatePeerSetForm, DiscoveryIdentifier, DiscoveryLocatorQuery,
    DiscoveryLocatorQueryConstructorParams, DiscoveryLocatorQueryForm,
    DiscoveryMemberCandidateBatch, DiscoveryMemberCandidateBatchConstructorParams,
    DiscoveryMemberOutputForm, EmptyDiscoveryCandidatePeerSetParams,
    EmptyDiscoveryMemberCandidateBatchParams, MAX_AGGREGATED_CANDIDATE_PEERS,
    MAX_CANDIDATES_PER_SOURCE_LIMIT, MAX_DISCOVERY_LOCATORS_PER_QUERY,
    MIN_DISCOVERY_LOCATORS_PER_QUERY, SingleDiscoveryLocatorQueryParams,
    SingleDiscoveryMemberCandidateBatchParams,
};

fn draw_seeded_samples<T: std::fmt::Debug>(
    strategy: &BoxedStrategy<T>,
    params: SwarmFormSampleParams,
) -> Vec<T> {
    let count = usize::try_from(params.seeded_cases).expect("u32 seeded_cases fits in usize");
    let config = Config {
        failure_persistence: None,
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed);
    let mut runner = TestRunner::new_with_rng(config, rng);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("discovery-port declaration form strategy builds seeded value tree");
        out.push(tree.current());
    }
    out
}

fn compatible_secondary_swarm_forms(
    scope: SwarmLocatorScope,
    scheme_id: CommitmentSchemeId,
) -> Vec<SwarmLocatorForm> {
    SwarmLocatorForm::ALL
        .into_iter()
        .filter(|candidate| candidate.scope() == scope && candidate.scheme_id() == scheme_id)
        .collect()
}

fn retarget_locator_to_shared_target(
    template: &SwarmLocatorProduct,
    shared_target: &SwarmLocatorTargetView,
) -> SwarmLocatorProduct {
    let form = template.form();
    let decoded = template
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: form,
        })
        .expect("template SwarmLocatorProduct decodes under its own form");
    SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form,
        view: SwarmLocatorView {
            target: shared_target.clone(),
            addressing: decoded.view.addressing,
        },
    })
    .expect("retargeted multi-homed SwarmLocatorProduct satisfies form invariants")
}

/// Multi-sample seeded `proptest` strategy emitting valid [`DiscoveryLocatorQuery`] values for `form`.
pub fn arb_discovery_locator_query_for_form(
    form: DiscoveryLocatorQueryForm,
) -> BoxedStrategy<DiscoveryLocatorQuery> {
    let primary_swarm_form = form.swarm_locator_form();
    let compatible_forms = compatible_secondary_swarm_forms(form.scope(), form.scheme_id());
    let secondary_pool_strategy: Vec<BoxedStrategy<SwarmLocatorProduct>> = compatible_forms
        .into_iter()
        .map(arb_swarm_locator_product_for_form)
        .collect();
    let count_strategy = prop_oneof![
        Just(MIN_DISCOVERY_LOCATORS_PER_QUERY),
        Just(MAX_DISCOVERY_LOCATORS_PER_QUERY),
        2_usize..MAX_DISCOVERY_LOCATORS_PER_QUERY,
    ];
    let index_choices = collection::vec(0_usize..4_usize, MAX_DISCOVERY_LOCATORS_PER_QUERY);
    (
        arb_swarm_locator_product_for_form(primary_swarm_form),
        secondary_pool_strategy,
        count_strategy,
        index_choices,
    )
        .prop_map(move |(primary, pool, total_count, indices)| {
            let primary_decoded = primary
                .decode_receipt(DecodeSwarmLocatorParams {
                    accepted_form: primary_swarm_form,
                })
                .expect("generated primary SwarmLocatorProduct decodes under primary form");
            let shared_target = primary_decoded.view.target;
            let mut locators = Vec::with_capacity(total_count);
            locators.push(primary);
            let extra_needed = total_count.saturating_sub(1);
            for slot_idx in 0..extra_needed {
                let raw_choice = indices.get(slot_idx).copied().unwrap_or(slot_idx);
                let pool_idx = raw_choice
                    .checked_rem(pool.len())
                    .expect("compatible SwarmLocatorForm pool is non-empty");
                let template = &pool[pool_idx];
                locators.push(retarget_locator_to_shared_target(template, &shared_target));
            }
            DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
                query_form: form,
                locators,
            })
            .expect("generated multi-homed locators satisfy DiscoveryLocatorQuery::try_new")
        })
        .boxed()
}

/// Emits single-locator (`1`), multi-homed (`16`), and `params.seeded_cases` ChaCha-seeded interior [`DiscoveryLocatorQuery`] samples for `form`.
#[must_use]
pub fn build_discovery_locator_query_form_samples(
    form: DiscoveryLocatorQueryForm,
    params: SwarmFormSampleParams,
) -> Vec<DiscoveryLocatorQuery> {
    let primary_swarm_form = form.swarm_locator_form();
    let base_locators = build_swarm_locator_form_samples(
        primary_swarm_form,
        SwarmFormSampleParams {
            seeded_cases: 1,
            seed: params.seed,
        },
    );
    let mut samples: Vec<DiscoveryLocatorQuery> = base_locators
        .iter()
        .cloned()
        .map(|locator| {
            DiscoveryLocatorQuery::from_single_locator(SingleDiscoveryLocatorQueryParams {
                locator,
            })
        })
        .collect();

    let primary = base_locators
        .first()
        .expect("build_swarm_locator_form_samples emits non-empty boundary samples")
        .clone();
    let shared_target = primary
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: primary_swarm_form,
        })
        .expect("boundary primary SwarmLocatorProduct decodes")
        .view
        .target;
    let compatible_forms = compatible_secondary_swarm_forms(form.scope(), form.scheme_id());
    let mut secondary_templates = Vec::new();
    for sec_form in compatible_forms {
        let sec_samples = build_swarm_locator_form_samples(
            sec_form,
            SwarmFormSampleParams {
                seeded_cases: 0,
                seed: params.seed,
            },
        );
        for sec in sec_samples {
            secondary_templates.push(retarget_locator_to_shared_target(&sec, &shared_target));
        }
    }
    let mut max_locators = Vec::with_capacity(MAX_DISCOVERY_LOCATORS_PER_QUERY);
    max_locators.push(primary);
    for idx in 0..MAX_DISCOVERY_LOCATORS_PER_QUERY.saturating_sub(1) {
        let tpl_idx = idx
            .checked_rem(secondary_templates.len())
            .expect("secondary locator templates are non-empty");
        max_locators.push(secondary_templates[tpl_idx].clone());
    }
    samples.push(
        DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
            query_form: form,
            locators: max_locators,
        })
        .expect("16-locator multi-homed query sample satisfies DiscoveryLocatorQuery::try_new"),
    );

    let strategy = arb_discovery_locator_query_for_form(form);
    samples.extend(draw_seeded_samples(&strategy, params));
    samples
}

fn restamp_candidate_source_and_root(
    peer_form: CandidatePeerForm,
    template: &CandidatePeerProduct,
    source_id: DiscoverySourceId,
    object_root: MerkleRoot,
) -> CandidatePeerProduct {
    let decoded = template
        .decode_receipt(DecodeCandidatePeerParams {
            accepted_form: peer_form,
        })
        .expect("template CandidatePeerProduct decodes under peer_form");
    CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
        form: peer_form,
        view: CandidatePeerView {
            source_id,
            object_root,
            endpoint: decoded.view.endpoint,
        },
    })
    .expect("restamped CandidatePeerProduct satisfies peer_form invariants")
}

fn distinct_candidate_from_template(
    peer_form: CandidatePeerForm,
    template: &CandidatePeerProduct,
    source_id: DiscoverySourceId,
    object_root: MerkleRoot,
    index: usize,
) -> CandidatePeerProduct {
    let decoded = template
        .decode_receipt(DecodeCandidatePeerParams {
            accepted_form: peer_form,
        })
        .expect("template CandidatePeerProduct decodes under peer_form");
    let seq = 1_u16.saturating_add(u16::try_from(index).expect("candidate index fits in u16"));
    let endpoint = match decoded.view.endpoint {
        CandidatePeerEndpoint::Ipv4(ep) => CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
            octets: ep.octets,
            port: seq,
        }),
        CandidatePeerEndpoint::Ipv6(ep) => CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint {
            octets: ep.octets,
            port: seq,
        }),
        CandidatePeerEndpoint::OverlayRelay(ep) => {
            let mut endpoint_id = ep.endpoint_id;
            let tag = seq.to_be_bytes();
            endpoint_id[0] = tag[0];
            endpoint_id[1] = tag[1];
            CandidatePeerEndpoint::OverlayRelay(OverlayRelayPeerEndpoint {
                endpoint_id,
                relay_uri: ep.relay_uri,
            })
        }
    };
    CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
        form: peer_form,
        view: CandidatePeerView {
            source_id,
            object_root,
            endpoint,
        },
    })
    .expect("indexed distinct CandidatePeerProduct satisfies peer_form invariants")
}

/// Multi-sample seeded `proptest` strategy emitting valid [`DiscoveryMemberCandidateBatch`] values for `form`.
pub fn arb_discovery_member_candidate_batch_for_form(
    form: DiscoveryMemberOutputForm,
) -> BoxedStrategy<DiscoveryMemberCandidateBatch> {
    let peer_form = form.candidate_peer_form();
    let source_id = form.source_id();
    let scheme_id = form.scheme_id();
    let count_strategy = prop_oneof![
        Just(0_usize),
        Just(1_usize),
        Just(MAX_CANDIDATES_PER_SOURCE_LIMIT),
        2_usize..MAX_CANDIDATES_PER_SOURCE_LIMIT,
    ];
    let templates_strategy = collection::vec(
        arb_candidate_peer_product_for_form(peer_form),
        1_usize..=4_usize,
    );
    (count_strategy, templates_strategy)
        .prop_map(move |(count, templates)| {
            if count == 0 {
                return DiscoveryMemberCandidateBatch::empty(
                    EmptyDiscoveryMemberCandidateBatchParams { output_form: form },
                );
            }
            let object_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(scheme_id),
                bytes: None,
            });
            if count == 1 {
                let single = restamp_candidate_source_and_root(
                    peer_form,
                    &templates[0],
                    source_id,
                    object_root,
                );
                return DiscoveryMemberCandidateBatch::from_single_candidate(
                    SingleDiscoveryMemberCandidateBatchParams {
                        source: form.source(),
                        candidate: single,
                    },
                );
            }
            let mut candidates = Vec::with_capacity(count);
            for idx in 0..count {
                let tpl_idx = idx
                    .checked_rem(templates.len())
                    .expect("template pool is non-empty");
                candidates.push(distinct_candidate_from_template(
                    peer_form,
                    &templates[tpl_idx],
                    source_id,
                    object_root,
                    idx,
                ));
            }
            DiscoveryMemberCandidateBatch::try_new(DiscoveryMemberCandidateBatchConstructorParams {
                output_form: form,
                candidates,
            })
            .expect("generated member candidates satisfy DiscoveryMemberCandidateBatch::try_new")
        })
        .boxed()
}

/// Emits empty (`0`), single (`1`), max-capacity (`256`), and `params.seeded_cases` ChaCha-seeded interior [`DiscoveryMemberCandidateBatch`] samples for `form`.
#[must_use]
pub fn build_discovery_member_candidate_batch_form_samples(
    form: DiscoveryMemberOutputForm,
    params: SwarmFormSampleParams,
) -> Vec<DiscoveryMemberCandidateBatch> {
    let peer_form = form.candidate_peer_form();
    let source = form.source();
    let source_id = form.source_id();
    let object_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(form.scheme_id()),
        bytes: None,
    });
    let base_peers = build_candidate_peer_form_samples(
        peer_form,
        SwarmFormSampleParams {
            seeded_cases: 1,
            seed: params.seed,
        },
    );

    let mut samples = Vec::new();
    samples.push(DiscoveryMemberCandidateBatch::empty(
        EmptyDiscoveryMemberCandidateBatchParams { output_form: form },
    ));
    for base_peer in &base_peers {
        let stamped =
            restamp_candidate_source_and_root(peer_form, base_peer, source_id, object_root);
        samples.push(DiscoveryMemberCandidateBatch::from_single_candidate(
            SingleDiscoveryMemberCandidateBatchParams {
                source,
                candidate: stamped,
            },
        ));
    }

    let mut max_candidates = Vec::with_capacity(MAX_CANDIDATES_PER_SOURCE_LIMIT);
    for idx in 0..MAX_CANDIDATES_PER_SOURCE_LIMIT {
        let tpl_idx = idx
            .checked_rem(base_peers.len())
            .expect("build_candidate_peer_form_samples is non-empty");
        max_candidates.push(distinct_candidate_from_template(
            peer_form,
            &base_peers[tpl_idx],
            source_id,
            object_root,
            idx,
        ));
    }
    samples.push(
        DiscoveryMemberCandidateBatch::try_new(DiscoveryMemberCandidateBatchConstructorParams {
            output_form: form,
            candidates: max_candidates,
        })
        .expect("256-candidate batch satisfies DiscoveryMemberCandidateBatch::try_new"),
    );

    let strategy = arb_discovery_member_candidate_batch_for_form(form);
    samples.extend(draw_seeded_samples(&strategy, params));
    samples
}

fn arb_non_empty_source_subset() -> BoxedStrategy<BTreeSet<DiscoveryIdentifier>> {
    collection::btree_set(
        prop_oneof![
            Just(DiscoveryIdentifier::Local),
            Just(DiscoveryIdentifier::Dht),
            Just(DiscoveryIdentifier::Pex),
            Just(DiscoveryIdentifier::Tracker),
            Just(DiscoveryIdentifier::SeederMap),
        ],
        1_usize..=5_usize,
    )
    .boxed()
}

/// Multi-sample seeded `proptest` strategy emitting endpoint-deduplicated [`DiscoveryCandidatePeerSet`] values for `form`.
pub fn arb_discovery_candidate_peer_set_for_form(
    form: DiscoveryCandidatePeerSetForm,
) -> BoxedStrategy<DiscoveryCandidatePeerSet> {
    let peer_form = form.candidate_peer_form();
    let scheme_id = form.scheme_id();
    let count_strategy = prop_oneof![
        Just(0_usize),
        Just(1_usize),
        Just(MAX_AGGREGATED_CANDIDATE_PEERS),
        2_usize..64_usize,
        64_usize..MAX_AGGREGATED_CANDIDATE_PEERS,
    ];
    let templates_strategy = collection::vec(
        arb_candidate_peer_product_for_form(peer_form),
        1_usize..=4_usize,
    );
    (
        count_strategy,
        arb_non_empty_source_subset(),
        templates_strategy,
    )
        .prop_map(move |(requested_count, raw_sources, templates)| {
            if requested_count == 0 {
                return DiscoveryCandidatePeerSet::empty(EmptyDiscoveryCandidatePeerSetParams {
                    output_form: form,
                });
            }
            let source_vec: Vec<DiscoveryIdentifier> =
                raw_sources.into_iter().take(requested_count).collect();
            let contributing_sources: BTreeSet<DiscoveryIdentifier> =
                source_vec.iter().copied().collect();
            let object_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(scheme_id),
                bytes: None,
            });
            let mut candidates = Vec::with_capacity(requested_count);
            for idx in 0..requested_count {
                let tpl_idx = idx
                    .checked_rem(templates.len())
                    .expect("template pool is non-empty");
                let src_idx = idx
                    .checked_rem(source_vec.len())
                    .expect("active contributing_sources slice is non-empty");
                candidates.push(distinct_candidate_from_template(
                    peer_form,
                    &templates[tpl_idx],
                    source_vec[src_idx].source_id(),
                    object_root,
                    idx,
                ));
            }
            DiscoveryCandidatePeerSet::try_new(DiscoveryCandidatePeerSetConstructorParams {
                output_form: form,
                contributing_sources,
                candidates,
            })
            .expect("generated deduplicated candidate peer set satisfies DiscoveryCandidatePeerSet::try_new")
        })
        .boxed()
}

/// Emits empty (`0`/`0`), `1..=5` contributing-source subsets, max-capacity (`1_280`), and `params.seeded_cases` ChaCha-seeded interior [`DiscoveryCandidatePeerSet`] samples for `form`.
#[must_use]
pub fn build_discovery_candidate_peer_set_form_samples(
    form: DiscoveryCandidatePeerSetForm,
    params: SwarmFormSampleParams,
) -> Vec<DiscoveryCandidatePeerSet> {
    let peer_form = form.candidate_peer_form();
    let object_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(form.scheme_id()),
        bytes: None,
    });
    let base_peers = build_candidate_peer_form_samples(
        peer_form,
        SwarmFormSampleParams {
            seeded_cases: 1,
            seed: params.seed,
        },
    );

    let mut samples = Vec::new();
    samples.push(DiscoveryCandidatePeerSet::empty(
        EmptyDiscoveryCandidatePeerSetParams { output_form: form },
    ));

    for source_count in 1..=DiscoveryIdentifier::ALL.len() {
        let active_sources = &DiscoveryIdentifier::ALL[..source_count];
        let contributing_sources: BTreeSet<DiscoveryIdentifier> =
            active_sources.iter().copied().collect();
        let mut subset_candidates = Vec::with_capacity(source_count);
        for (idx, source) in active_sources.iter().copied().enumerate() {
            let tpl_idx = idx
                .checked_rem(base_peers.len())
                .expect("build_candidate_peer_form_samples is non-empty");
            subset_candidates.push(distinct_candidate_from_template(
                peer_form,
                &base_peers[tpl_idx],
                source.source_id(),
                object_root,
                idx,
            ));
        }
        samples.push(
            DiscoveryCandidatePeerSet::try_new(DiscoveryCandidatePeerSetConstructorParams {
                output_form: form,
                contributing_sources,
                candidates: subset_candidates,
            })
            .expect(
                "contributing-source subset sample satisfies DiscoveryCandidatePeerSet::try_new",
            ),
        );
    }

    let all_sources: BTreeSet<DiscoveryIdentifier> = DiscoveryIdentifier::ALL.into_iter().collect();
    let mut max_candidates = Vec::with_capacity(MAX_AGGREGATED_CANDIDATE_PEERS);
    for idx in 0..MAX_AGGREGATED_CANDIDATE_PEERS {
        let tpl_idx = idx
            .checked_rem(base_peers.len())
            .expect("build_candidate_peer_form_samples is non-empty");
        let src_idx = idx
            .checked_rem(DiscoveryIdentifier::ALL.len())
            .expect("DiscoveryIdentifier::ALL is non-empty");
        max_candidates.push(distinct_candidate_from_template(
            peer_form,
            &base_peers[tpl_idx],
            DiscoveryIdentifier::ALL[src_idx].source_id(),
            object_root,
            idx,
        ));
    }
    samples.push(
        DiscoveryCandidatePeerSet::try_new(DiscoveryCandidatePeerSetConstructorParams {
            output_form: form,
            contributing_sources: all_sources,
            candidates: max_candidates,
        })
        .expect("1280-candidate peer set satisfies DiscoveryCandidatePeerSet::try_new"),
    );

    let strategy = arb_discovery_candidate_peer_set_for_form(form);
    samples.extend(draw_seeded_samples(&strategy, params));
    samples
}
