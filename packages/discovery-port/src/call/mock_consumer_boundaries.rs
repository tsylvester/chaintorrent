//! Declared boundary-extreme and divergent-root verification helpers for [`super::run_discovery_consumer_contract`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, DecodeSwarmLocatorParams, MAGNET_BTIH_PREFIX,
    MAX_MAGNET_URI_BYTES, MAX_RELAY_HINT_URI_BYTES, MIN_MAGNET_URI_BYTES, MIN_RELAY_HINT_URI_BYTES,
    MerkleStreamLocatorView, SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind,
    SwarmLocatorPayloadView, SwarmLocatorProduct, SwarmLocatorProductConstructorParams,
    SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorView, build_swarm_locator_product,
};

use crate::declaration::{
    DiscoveryAdmittedPeerPolicy, DiscoveryIdentifier, DiscoveryInnerServiceExpectation,
    DiscoveryInvocationEnvelope, DiscoveryInvocationPayload, DiscoveryLocatorQuery,
    DiscoveryLocatorQueryConstructorParams, DiscoveryLocatorQueryForm, DiscoveryStagePlanParams,
    DiscoveryStagePlanParamsConstructorParams, MAX_AGGREGATED_CANDIDATE_PEERS,
    MAX_CANDIDATES_PER_SOURCE_LIMIT, MAX_DISCOVERY_LOCATORS_PER_QUERY,
    MIN_CANDIDATES_PER_SOURCE_LIMIT, MIN_DISCOVERY_LOCATORS_PER_QUERY,
};
use crate::port::DiscoveryPortParams;

use super::call_discovery;
use super::interface::{
    DiscoveryCallDeps, DiscoveryCallParams, DiscoveryCallPayload, DiscoveryCallSelection,
};
use super::interface_contract::{
    DiscoveryConsumerContractCheck, DiscoveryConsumerContractDeps, DiscoveryConsumerContractError,
    DiscoveryConsumerContractParams, DiscoveryContractSeedQuery, InternalConsumerCountReturn,
    InternalConsumerStepReturn, SeedDiscoveryContractQueryParams,
    SeedDiscoveryContractQueryPayload,
};
use super::mock_consumer_guards::verify_seeder_map_settlement_tier_floor;
use super::mock_proptest_shrink::build_related_multi_homed_query;

pub(super) fn checked_add_consumer_count(
    current: usize,
    increment: usize,
    member: DiscoveryIdentifier,
) -> InternalConsumerCountReturn {
    current
        .checked_add(increment)
        .ok_or_else(|| DiscoveryConsumerContractError {
            failed_check: DiscoveryConsumerContractCheck::DeclaredBoundaryExtremes,
            member,
            regression_case: None,
            diagnostic: String::from("verified consumer contract case counter overflowed usize"),
        })
}

fn format_btih_hex(btih: [u8; BTIH_V1_BYTE_LENGTH]) -> String {
    const HEX: [char; 16] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    ];
    let mut out = String::with_capacity(40);
    for byte in btih {
        let hi = byte.checked_shr(4_u32).unwrap_or(0_u8);
        let lo = byte & 0x0F_u8;
        out.push(HEX.get(usize::from(hi)).copied().unwrap_or('0'));
        out.push(HEX.get(usize::from(lo)).copied().unwrap_or('0'));
    }
    out
}

async fn verify_boundary_query_executes(
    deps: &DiscoveryConsumerContractDeps,
    params: &DiscoveryConsumerContractParams,
    idempotency_key: StageIdempotencyKey,
    stage_plan: DiscoveryStagePlanParams,
    query: DiscoveryLocatorQuery,
    label: &str,
) -> InternalConsumerStepReturn {
    let member = params.declaration.identifier();
    let query_form = query.query_form();
    let decoded = query.locators()[0]
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: query_form.swarm_locator_form(),
        })
        .map_err(|err| DiscoveryConsumerContractError {
            failed_check: DiscoveryConsumerContractCheck::DeclaredBoundaryExtremes,
            member,
            regression_case: None,
            diagnostic: format!("{label}: {err}"),
        })?;
    let expected_root = *decoded.view.target.object_root();
    let expected_member_output_form =
        crate::declaration::DiscoveryMemberOutputForm::from_member_policy(
            member,
            params.declaration.emission_policy(),
            query_form.scheme_id(),
            stage_plan.output_codec_kind(),
        );
    let seed_params = SeedDiscoveryContractQueryParams {
        declaration: params.declaration.clone(),
        stage_plan: stage_plan.clone(),
    };
    let seed_payload = SeedDiscoveryContractQueryPayload {
        seed_query: Some(DiscoveryContractSeedQuery {
            query: query.clone(),
            primary_locator_view: decoded.view,
            expected_object_root: expected_root,
            expected_member_output_form,
        }),
    };
    deps.fixture
        .seed_query(seed_params.clone(), seed_payload.clone())
        .map_err(|err| DiscoveryConsumerContractError {
            failed_check: DiscoveryConsumerContractCheck::DeclaredBoundaryExtremes,
            member,
            regression_case: None,
            diagnostic: format!("{label}: fixture seeding failed: {err}"),
        })?;
    deps.port
        .invoke(
            DiscoveryPortParams {
                plan_params: stage_plan.clone(),
            },
            DiscoveryInvocationPayload {
                idempotency_key,
                envelope: DiscoveryInvocationEnvelope::Fresh(query.clone()),
            },
        )
        .await
        .map_err(|err| DiscoveryConsumerContractError {
            failed_check: DiscoveryConsumerContractCheck::DeclaredBoundaryExtremes,
            member,
            regression_case: None,
            diagnostic: format!("{label}: port invoke failed at declared bound: {err}"),
        })?;

    deps.fixture
        .seed_query(seed_params, seed_payload)
        .map_err(|err| DiscoveryConsumerContractError {
            failed_check: DiscoveryConsumerContractCheck::DeclaredBoundaryExtremes,
            member,
            regression_case: None,
            diagnostic: format!("{label}: fixture seeding failed: {err}"),
        })?;
    let call_deps = DiscoveryCallDeps {
        members: BTreeMap::from([(member, Arc::clone(&deps.port))]),
    };
    call_discovery(
        &call_deps,
        DiscoveryCallParams {
            selection: DiscoveryCallSelection::SingleMember(member),
            declarations: BTreeMap::from([(member, params.declaration.clone())]),
            stage_plan,
            seeder_map_chain_service: params.seeder_map_chain_service.clone(),
        },
        DiscoveryCallPayload {
            invocation: DiscoveryInvocationPayload {
                idempotency_key,
                envelope: DiscoveryInvocationEnvelope::Fresh(query),
            },
            existing_peer_set: None,
        },
    )
    .await
    .map_err(|err| DiscoveryConsumerContractError {
        failed_check: DiscoveryConsumerContractCheck::DeclaredBoundaryExtremes,
        member,
        regression_case: None,
        diagnostic: format!("{label}: call_discovery failed at declared bound: {err}"),
    })?;
    Ok(())
}

struct UriBoundaryCheckInput {
    probe_form: Option<DiscoveryLocatorQueryForm>,
    locator_form: SwarmLocatorForm,
    rejected_payloads: Vec<SwarmLocatorPayloadView>,
    accepted_payloads: Vec<SwarmLocatorPayloadView>,
    label: &'static str,
}

async fn verify_locator_uri_boundaries(
    deps: &DiscoveryConsumerContractDeps,
    params: &DiscoveryConsumerContractParams,
    idempotency_key: StageIdempotencyKey,
    stage_plan: &DiscoveryStagePlanParams,
    input: UriBoundaryCheckInput,
) -> InternalConsumerCountReturn {
    let member = params.declaration.identifier();
    let mut verified = 0_usize;
    let seed = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(input.locator_form),
        view: None,
    });
    let target = seed
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: input.locator_form,
        })
        .expect("seed locator decodes")
        .view
        .target;
    for bad_payload in input.rejected_payloads {
        if SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
            form: input.locator_form,
            view: SwarmLocatorView {
                target: target.clone(),
                addressing: bad_payload,
            },
        })
        .is_ok()
        {
            return Err(DiscoveryConsumerContractError {
                failed_check: DiscoveryConsumerContractCheck::DeclaredBoundaryExtremes,
                member,
                regression_case: None,
                diagnostic: format!("out-of-bounds {} URI was not refused", input.label),
            });
        }
        verified = checked_add_consumer_count(verified, 1_usize, member)?;
    }
    for good_payload in input.accepted_payloads {
        let product = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
            form: input.locator_form,
            view: SwarmLocatorView {
                target: target.clone(),
                addressing: good_payload,
            },
        })
        .map_err(|err| DiscoveryConsumerContractError {
            failed_check: DiscoveryConsumerContractCheck::DeclaredBoundaryExtremes,
            member,
            regression_case: None,
            diagnostic: err.to_string(),
        })?;
        if let Some(accepted_qf) = input.probe_form {
            let q = DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
                query_form: accepted_qf,
                locators: vec![product],
            })
            .expect("accepted boundary product forms valid query");
            verify_boundary_query_executes(
                deps,
                params,
                idempotency_key,
                stage_plan.clone(),
                q,
                input.label,
            )
            .await?;
        }
        verified = checked_add_consumer_count(verified, 1_usize, member)?;
    }
    Ok(verified)
}

/// Verifies at-bound acceptance and just-outside-bound refusal across locator counts (`1`, `16` vs `0`, `17`), per-source ceilings (`1`, `256` vs `0`, `257`), aggregated ceilings (`1`, `1_280` vs `0`, `1_281`), magnet URI lengths (`60`, `2_048` vs `59`, `2_049`), relay-hint URI lengths (`10`, `1_024` vs `9`, `1_025`), and `SeederMap` settlement-tier floors.
pub(super) async fn verify_declared_boundary_extremes(
    deps: &DiscoveryConsumerContractDeps,
    params: &DiscoveryConsumerContractParams,
    idempotency_key: StageIdempotencyKey,
) -> InternalConsumerCountReturn {
    let member = params.declaration.identifier();
    let mut verified = 0_usize;
    let first_query_form = *params
        .declaration
        .accepted_query_forms()
        .iter()
        .next()
        .expect("validated DiscoveryDeclaration carries non-empty accepted_query_forms");
    let first_codec: SwarmCodecKind = *params
        .declaration
        .supported_output_codecs()
        .iter()
        .next()
        .expect("validated DiscoveryDeclaration carries non-empty supported_output_codecs");
    let min_seeder_tier = match params.declaration.inner_service_expectation() {
        DiscoveryInnerServiceExpectation::None => SettlementTierIdentifier::Soft,
        DiscoveryInnerServiceExpectation::SeederMapChainLocators(expectation) => {
            expectation.minimum_settlement_tier()
        }
    };

    // 1. Query locator counts: 0 and 17 refused; MIN (1) and MAX (16) accepted and executed.
    let base_locator = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(first_query_form.swarm_locator_form()),
        view: None,
    });
    let base_decoded = base_locator
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: first_query_form.swarm_locator_form(),
        })
        .expect("built SwarmLocatorProduct decodes");
    if DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
        query_form: first_query_form,
        locators: Vec::new(),
    })
    .is_ok()
    {
        return Err(DiscoveryConsumerContractError {
            failed_check: DiscoveryConsumerContractCheck::DeclaredBoundaryExtremes,
            member,
            regression_case: None,
            diagnostic: String::from("0-locator query was not refused"),
        });
    }
    let mut seventeen_locators = Vec::with_capacity(17);
    for _ in 0..17_usize {
        seventeen_locators.push(base_locator.clone());
    }
    if DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
        query_form: first_query_form,
        locators: seventeen_locators,
    })
    .is_ok()
    {
        return Err(DiscoveryConsumerContractError {
            failed_check: DiscoveryConsumerContractCheck::DeclaredBoundaryExtremes,
            member,
            regression_case: None,
            diagnostic: String::from(
                "17-locator query above MAX_DISCOVERY_LOCATORS_PER_QUERY was not refused",
            ),
        });
    }
    let one_locator_query =
        DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
            query_form: first_query_form,
            locators: vec![base_locator.clone(); MIN_DISCOVERY_LOCATORS_PER_QUERY],
        })
        .map_err(|err| DiscoveryConsumerContractError {
            failed_check: DiscoveryConsumerContractCheck::DeclaredBoundaryExtremes,
            member,
            regression_case: None,
            diagnostic: err.to_string(),
        })?;
    let sixteen_locator_query = build_related_multi_homed_query(
        first_query_form,
        &base_locator,
        &base_decoded.view,
        MAX_DISCOVERY_LOCATORS_PER_QUERY,
    )
    .ok_or_else(|| DiscoveryConsumerContractError {
        failed_check: DiscoveryConsumerContractCheck::DeclaredBoundaryExtremes,
        member,
        regression_case: None,
        diagnostic: String::from("failed to construct 16-locator boundary query"),
    })?;

    // 2. Per-source and aggregated candidate ceilings: 0, 257, 1_281 refused; 1, 256, 1_280 accepted.
    for (bad_per_source, bad_agg, label) in [
        (0_usize, 1_usize, "per_source_0"),
        (
            MAX_CANDIDATES_PER_SOURCE_LIMIT.saturating_add(1),
            MAX_AGGREGATED_CANDIDATE_PEERS,
            "per_source_257",
        ),
        (1_usize, 0_usize, "aggregated_0"),
        (
            MAX_CANDIDATES_PER_SOURCE_LIMIT,
            MAX_AGGREGATED_CANDIDATE_PEERS.saturating_add(1),
            "aggregated_1281",
        ),
    ] {
        if DiscoveryStagePlanParams::try_new(DiscoveryStagePlanParamsConstructorParams {
            configured_sources: BTreeSet::from([member]),
            admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
            output_codec_kind: first_codec,
            max_candidates_per_source: bad_per_source,
            max_aggregated_candidates: bad_agg,
            minimum_seeder_map_settlement_tier: min_seeder_tier,
        })
        .is_ok()
        {
            return Err(DiscoveryConsumerContractError {
                failed_check: DiscoveryConsumerContractCheck::DeclaredBoundaryExtremes,
                member,
                regression_case: None,
                diagnostic: format!("out-of-bounds stage plan {label} was not refused"),
            });
        }
        verified = checked_add_consumer_count(verified, 1_usize, member)?;
    }

    let min_plan = DiscoveryStagePlanParams::try_new(DiscoveryStagePlanParamsConstructorParams {
        configured_sources: BTreeSet::from([member]),
        admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
        output_codec_kind: first_codec,
        max_candidates_per_source: MIN_CANDIDATES_PER_SOURCE_LIMIT,
        max_aggregated_candidates: 1_usize,
        minimum_seeder_map_settlement_tier: min_seeder_tier,
    })
    .map_err(|err| DiscoveryConsumerContractError {
        failed_check: DiscoveryConsumerContractCheck::DeclaredBoundaryExtremes,
        member,
        regression_case: None,
        diagnostic: err.to_string(),
    })?;
    let max_plan = DiscoveryStagePlanParams::try_new(DiscoveryStagePlanParamsConstructorParams {
        configured_sources: BTreeSet::from([member]),
        admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
        output_codec_kind: first_codec,
        max_candidates_per_source: MAX_CANDIDATES_PER_SOURCE_LIMIT,
        max_aggregated_candidates: MAX_AGGREGATED_CANDIDATE_PEERS,
        minimum_seeder_map_settlement_tier: min_seeder_tier,
    })
    .map_err(|err| DiscoveryConsumerContractError {
        failed_check: DiscoveryConsumerContractCheck::DeclaredBoundaryExtremes,
        member,
        regression_case: None,
        diagnostic: err.to_string(),
    })?;

    verify_boundary_query_executes(
        deps,
        params,
        idempotency_key,
        min_plan.clone(),
        one_locator_query.clone(),
        "min_locators_and_min_ceilings",
    )
    .await?;
    verify_boundary_query_executes(
        deps,
        params,
        idempotency_key,
        max_plan.clone(),
        sixteen_locator_query,
        "max_locators_and_max_ceilings",
    )
    .await?;
    verified = checked_add_consumer_count(verified, 4_usize, member)?;

    // 3. Magnet URI bounds (60, 2_048 vs 59, 2_049) and 4. Relay-hint URI bounds (10, 1_024 vs 9, 1_025).
    let bt_probe_form = params
        .declaration
        .accepted_query_forms()
        .iter()
        .copied()
        .find(|qf| qf.swarm_locator_form().locator_kind() == SwarmLocatorKind::BitTorrentV1);
    let bt_locator_form = bt_probe_form.map_or(
        SwarmLocatorForm::BitTorrentV1RootOnly {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        DiscoveryLocatorQueryForm::swarm_locator_form,
    );
    let btih = [0x42_u8; BTIH_V1_BYTE_LENGTH];
    let magnet_60 = format!("{MAGNET_BTIH_PREFIX}{}", format_btih_hex(btih));
    let magnet_59 = magnet_60[..MIN_MAGNET_URI_BYTES.saturating_sub(1)].to_owned();
    let pad_max_magnet = MAX_MAGNET_URI_BYTES
        .saturating_sub(MIN_MAGNET_URI_BYTES)
        .saturating_sub(4_usize);
    let magnet_2048 = format!("{magnet_60}&dn={}", "a".repeat(pad_max_magnet));
    let magnet_2049 = format!("{magnet_2048}a");
    let magnet_checked = verify_locator_uri_boundaries(
        deps,
        params,
        idempotency_key,
        &max_plan,
        UriBoundaryCheckInput {
            probe_form: bt_probe_form,
            locator_form: bt_locator_form,
            rejected_payloads: vec![
                SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                    btih,
                    magnet_uri: magnet_59,
                }),
                SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                    btih,
                    magnet_uri: magnet_2049,
                }),
            ],
            accepted_payloads: vec![
                SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                    btih,
                    magnet_uri: magnet_60,
                }),
                SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                    btih,
                    magnet_uri: magnet_2048,
                }),
            ],
            label: "magnet_uri_boundary",
        },
    )
    .await?;
    verified = checked_add_consumer_count(verified, magnet_checked, member)?;

    let ms_probe_form = params
        .declaration
        .accepted_query_forms()
        .iter()
        .copied()
        .find(|qf| qf.swarm_locator_form().locator_kind() == SwarmLocatorKind::MerkleStreamNative);
    let ms_locator_form = ms_probe_form.map_or(
        SwarmLocatorForm::MerkleStreamRootOnly {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        DiscoveryLocatorQueryForm::swarm_locator_form,
    );
    let relay_prefix = "iroh://relay.chaintorrent.example/";
    let relay_1024 = format!(
        "{relay_prefix}{}",
        "r".repeat(MAX_RELAY_HINT_URI_BYTES.saturating_sub(relay_prefix.len()))
    );
    let relay_1025 = format!("{relay_1024}r");
    let _ = MIN_RELAY_HINT_URI_BYTES;
    let relay_checked = verify_locator_uri_boundaries(
        deps,
        params,
        idempotency_key,
        &max_plan,
        UriBoundaryCheckInput {
            probe_form: ms_probe_form,
            locator_form: ms_locator_form,
            rejected_payloads: vec![
                SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                    relay_hint_uri: Some(String::from("ws://a.bc")),
                }),
                SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                    relay_hint_uri: Some(relay_1025),
                }),
            ],
            accepted_payloads: vec![
                SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                    relay_hint_uri: Some(String::from("iroh://a.b")),
                }),
                SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                    relay_hint_uri: Some(relay_1024),
                }),
            ],
            label: "relay_hint_uri_boundary",
        },
    )
    .await?;
    verified = checked_add_consumer_count(verified, relay_checked, member)?;

    // 5. SeederMap SettlementTierIdentifier minimum floor.
    let seeder_tier_checked = verify_seeder_map_settlement_tier_floor(
        deps,
        params,
        idempotency_key,
        first_codec,
        one_locator_query,
    )
    .await?;
    verified = checked_add_consumer_count(verified, seeder_tier_checked, member)?;

    Ok(verified)
}
