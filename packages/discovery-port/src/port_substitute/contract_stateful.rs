//! Stateful swarm query/endpoint builders and batch/scenario verification helpers for [`super::contract_runner`].

use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, ParameterSetDigestConstructorParamsOverrides,
    build_deployment_id, build_parameter_set_digest,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};
use protocol_products::swarm_locators::{
    BitTorrentV1LocatorViewOverrides, CandidatePeerEndpoint, DecodeCandidatePeerParams,
    DecodeSwarmLocatorParams, Ipv4PeerEndpoint, Ipv6PeerEndpoint, MerkleStreamLocatorViewOverrides,
    OVERLAY_ENDPOINT_ID_BYTES, OverlayRelayPeerEndpoint, SwarmLocatorKind, SwarmLocatorPayloadView,
    SwarmLocatorProduct, SwarmLocatorProductConstructorParams, SwarmLocatorScope,
    SwarmLocatorTargetView, SwarmLocatorView, build_bit_torrent_v1_locator_view,
    build_merkle_stream_locator_view,
};

use crate::call::DiscoveryContractSeedQuery;
use crate::declaration::{
    DiscoveryIdentifier, DiscoveryInnerServiceExpectation, DiscoveryInvocationPayload,
    DiscoveryLocatorQuery, DiscoveryLocatorQueryConstructorParams, DiscoveryLocatorQueryForm,
    DiscoveryStagePlanParams,
};
use crate::port::DiscoveryPortParams;

use super::interface::{DiscoveryPortContractCheck, PairEndpointBatchParams};
use super::interface_harness::{
    ApplyDiscoveryPortContractScenarioParams, ApplyDiscoveryPortContractScenarioPayload,
    DiscoveryPortContractDeps, DiscoveryPortContractError, DiscoveryPortContractParams,
    DiscoveryPortContractScenario, InternalDistinctRootReturn, InternalPortContractCountReturn,
    InternalPortContractStepReturn, InternalRootQueryPair, InternalRootQueryPairReturn,
};

pub(super) fn stage_err(
    failed_check: DiscoveryPortContractCheck,
    member: DiscoveryIdentifier,
    diagnostic: String,
) -> DiscoveryPortContractError {
    DiscoveryPortContractError {
        failed_check,
        member,
        diagnostic,
    }
}

pub(super) fn checked_add_stage(
    current: usize,
    increment: usize,
    failed_check: DiscoveryPortContractCheck,
    member: DiscoveryIdentifier,
) -> InternalPortContractCountReturn {
    current.checked_add(increment).ok_or_else(|| {
        stage_err(
            failed_check,
            member,
            String::from("port contract verified case counter overflowed usize"),
        )
    })
}

pub(super) fn build_distinct_root(
    scheme_id: CommitmentSchemeId,
    fill_byte: u8,
    member: DiscoveryIdentifier,
) -> InternalDistinctRootReturn {
    let mut bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => bytes.fill(fill_byte),
        CommitmentSchemeId::Blake3Bao1k => bytes[..32].fill(fill_byte),
    }
    MerkleRoot::try_new(MerkleRootConstructorParams { scheme_id, bytes }).map_err(|err| {
        stage_err(
            DiscoveryPortContractCheck::EmptySwarmAndStatefulAnnouncement,
            member,
            err.to_string(),
        )
    })
}

pub(super) fn build_query_for_root(
    query_form: DiscoveryLocatorQueryForm,
    object_root: MerkleRoot,
    member: DiscoveryIdentifier,
) -> InternalRootQueryPairReturn {
    let locator_form = query_form.swarm_locator_form();
    let target = match locator_form.scope() {
        SwarmLocatorScope::RootOnly => SwarmLocatorTargetView::RootOnly { object_root },
        SwarmLocatorScope::DeploymentCiphertext => SwarmLocatorTargetView::DeploymentCiphertext {
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
            object_root,
        },
        SwarmLocatorScope::DeploymentSidecar => SwarmLocatorTargetView::DeploymentSidecar {
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
            parameter_set_digest: build_parameter_set_digest(
                ParameterSetDigestConstructorParamsOverrides::default(),
            ),
            object_root,
        },
    };
    let addressing = match locator_form.locator_kind() {
        SwarmLocatorKind::BitTorrentV1 => SwarmLocatorPayloadView::BitTorrentV1(
            build_bit_torrent_v1_locator_view(BitTorrentV1LocatorViewOverrides::default()),
        ),
        SwarmLocatorKind::MerkleStreamNative => SwarmLocatorPayloadView::MerkleStreamNative(
            build_merkle_stream_locator_view(MerkleStreamLocatorViewOverrides::default()),
        ),
    };
    let view = SwarmLocatorView { target, addressing };
    let locator = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
        form: locator_form,
        view,
    })
    .map_err(|err| {
        stage_err(
            DiscoveryPortContractCheck::EmptySwarmAndStatefulAnnouncement,
            member,
            err.to_string(),
        )
    })?;
    let decoded = locator
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: locator_form,
        })
        .map_err(|err| {
            stage_err(
                DiscoveryPortContractCheck::EmptySwarmAndStatefulAnnouncement,
                member,
                err.to_string(),
            )
        })?;
    let query = DiscoveryLocatorQuery::try_new(DiscoveryLocatorQueryConstructorParams {
        query_form,
        locators: vec![locator],
    })
    .map_err(|err| {
        stage_err(
            DiscoveryPortContractCheck::EmptySwarmAndStatefulAnnouncement,
            member,
            err.to_string(),
        )
    })?;
    Ok(InternalRootQueryPair {
        query,
        primary_locator_view: decoded.view,
    })
}

pub(super) fn default_contract_endpoint_pair(
    expectation: &DiscoveryInnerServiceExpectation,
) -> PairEndpointBatchParams {
    match expectation {
        DiscoveryInnerServiceExpectation::SeederMapChainLocators(_) => PairEndpointBatchParams {
            primary: CandidatePeerEndpoint::OverlayRelay(OverlayRelayPeerEndpoint {
                endpoint_id: [0x61_u8; OVERLAY_ENDPOINT_ID_BYTES],
                relay_uri: String::from("iroh://relay-a.chaintorrent.example:4433"),
            }),
            secondary: CandidatePeerEndpoint::OverlayRelay(OverlayRelayPeerEndpoint {
                endpoint_id: [0x62_u8; OVERLAY_ENDPOINT_ID_BYTES],
                relay_uri: String::from("iroh://relay-b.chaintorrent.example:4433"),
            }),
        },
        DiscoveryInnerServiceExpectation::None => PairEndpointBatchParams {
            primary: CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
                octets: [1, 1, 1, 1],
                port: 6_881,
            }),
            secondary: CandidatePeerEndpoint::Ipv6(Ipv6PeerEndpoint {
                octets: [
                    0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x88, 0x88,
                ],
                port: 6_881,
            }),
        },
    }
}

pub(super) struct ApplyStageScenarioRequest<'a> {
    pub(super) deps: &'a DiscoveryPortContractDeps,
    pub(super) params: &'a DiscoveryPortContractParams,
    pub(super) stage_plan: &'a DiscoveryStagePlanParams,
    pub(super) scenario: DiscoveryPortContractScenario,
    pub(super) seed_query: Option<DiscoveryContractSeedQuery>,
    pub(super) failed_check: DiscoveryPortContractCheck,
    pub(super) label: &'a str,
}

pub(super) fn apply_stage_scenario(
    req: ApplyStageScenarioRequest<'_>,
) -> InternalPortContractStepReturn {
    let member = req.params.declaration.identifier();
    let res = req
        .deps
        .harness
        .apply_scenario(
            ApplyDiscoveryPortContractScenarioParams {
                declaration: req.params.declaration.clone(),
                stage_plan: req.stage_plan.clone(),
            },
            ApplyDiscoveryPortContractScenarioPayload {
                scenario: req.scenario,
                seed_query: req.seed_query,
            },
        )
        .map_err(|err| {
            stage_err(
                req.failed_check,
                member,
                format!("{}: apply_scenario failed: {err}", req.label),
            )
        })?;
    if !res.applied {
        return Err(stage_err(
            req.failed_check,
            member,
            format!("{}: apply_scenario returned applied == false", req.label),
        ));
    }
    Ok(())
}

pub(super) struct VerifyBatchAttributionRequest<'a> {
    pub(super) deps: &'a DiscoveryPortContractDeps,
    pub(super) member: DiscoveryIdentifier,
    pub(super) stage_plan: DiscoveryStagePlanParams,
    pub(super) payload: DiscoveryInvocationPayload,
    pub(super) expected_root: MerkleRoot,
    pub(super) expected_count: usize,
    pub(super) label: &'a str,
}

pub(super) async fn verify_batch_attribution(
    req: VerifyBatchAttributionRequest<'_>,
) -> InternalPortContractStepReturn {
    let batch = req
        .deps
        .port
        .invoke(
            DiscoveryPortParams {
                plan_params: req.stage_plan,
            },
            req.payload,
        )
        .await
        .map_err(|err| {
            stage_err(
                DiscoveryPortContractCheck::EmptySwarmAndStatefulAnnouncement,
                req.member,
                format!("{}: invoke failed: {err}", req.label),
            )
        })?;
    if batch.candidates().len() != req.expected_count {
        return Err(stage_err(
            DiscoveryPortContractCheck::EmptySwarmAndStatefulAnnouncement,
            req.member,
            format!(
                "{}: expected {} candidates, observed {}",
                req.label,
                req.expected_count,
                batch.candidates().len()
            ),
        ));
    }
    let cand_form = batch.output_form().candidate_peer_form();
    for candidate in batch.candidates() {
        let decoded = candidate
            .decode_receipt(DecodeCandidatePeerParams {
                accepted_form: cand_form,
            })
            .map_err(|err| {
                stage_err(
                    DiscoveryPortContractCheck::EmptySwarmAndStatefulAnnouncement,
                    req.member,
                    format!("{}: candidate decode failed: {err}", req.label),
                )
            })?;
        if decoded.view.source_id != req.member.source_id()
            || decoded.view.object_root != req.expected_root
        {
            return Err(stage_err(
                DiscoveryPortContractCheck::EmptySwarmAndStatefulAnnouncement,
                req.member,
                format!(
                    "{}: candidate source or object_root attribution mismatch",
                    req.label
                ),
            ));
        }
    }
    Ok(())
}
