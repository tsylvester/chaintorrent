//! Unit tests proving [`IDiscoveryPort`] `dyn` object safety, `Send + Sync` concurrency bounds, [`DiscoveryPortCallFuture`] multi-poll and drop-cancellation invariants, and [`DiscoveryPortParams`] / [`build_discovery_port_params`] fidelity (`SW-02`).

use std::collections::{BTreeSet, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, CandidatePeerForm, CandidatePeerProduct,
    CandidatePeerProductConstructorParams, CandidatePeerProductConstructorParamsOverrides,
    CandidatePeerView, CandidatePeerViewOverrides, DecodeSwarmLocatorParams, DiscoverySourceId,
    Ipv4PeerEndpointOverrides, OverlayRelayPeerEndpointOverrides, SwarmCodecKind, SwarmLocatorForm,
    SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorProductConstructorParamsOverrides,
    SwarmLocatorTargetView, SwarmLocatorViewOverrides, build_candidate_peer_product,
    build_candidate_peer_view, build_ipv4_peer_endpoint, build_merkle_stream_locator_view,
    build_overlay_relay_peer_endpoint, build_swarm_locator_product, build_swarm_locator_view,
};

use crate::declaration::{
    ComputeMemberOutputFormParams, DiscoveryAdmittedPeerPolicy, DiscoveryDeclaration,
    DiscoveryDeclarationError, DiscoveryDeclarationOverrides, DiscoveryEffectPosture,
    DiscoveryIdentifier, DiscoveryInputSlot, DiscoveryInvocationEnvelope,
    DiscoveryInvocationPayload, DiscoveryInvocationPayloadOverrides, DiscoveryLocatorQueryForm,
    DiscoveryLocatorQueryOverrides, DiscoveryMemberCandidateBatch,
    DiscoveryMemberCandidateBatchConstructorParams, DiscoveryMemberCandidateBatchOverrides,
    DiscoveryMemberOutputForm, DiscoveryStagePlanParamsOverrides, MAX_AGGREGATED_CANDIDATE_PEERS,
    MAX_CANDIDATES_PER_SOURCE_LIMIT, build_discovery_declaration,
    build_discovery_invocation_payload, build_discovery_locator_query,
    build_discovery_member_candidate_batch, build_discovery_stage_plan_params,
};
use crate::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryMemberSourceErrorParams,
    DiscoveryReceiptSlotFormMismatch, DiscoveryRefusalDetail, DiscoveryRefusalDetailErrorParams,
    SampleOpaqueDiscoveryMemberErrorOverrides, build_sample_opaque_discovery_member_error,
};

use super::{
    DiscoveryPortCallFuture, DiscoveryPortParams, DiscoveryPortParamsOverrides,
    DiscoveryPortReturn, IDiscoveryPort, build_discovery_port_params,
};

pub(super) enum ConfiguredPortBehavior {
    DeliverEndpoints(Vec<CandidatePeerEndpoint>),
    FailWithMemberError {
        disposition: DiscoveryDisposition,
        sequence: u32,
    },
}

pub(super) struct RecordedMemberPortConstructorParams {
    pub(super) declaration: DiscoveryDeclaration,
    pub(super) behavior: ConfiguredPortBehavior,
}

pub(super) struct RecordedMemberPort {
    declaration: DiscoveryDeclaration,
    behavior: ConfiguredPortBehavior,
}

impl RecordedMemberPort {
    pub(super) fn new(params: RecordedMemberPortConstructorParams) -> Self {
        Self {
            declaration: params.declaration,
            behavior: params.behavior,
        }
    }
}

impl IDiscoveryPort for RecordedMemberPort {
    fn invoke<'a>(
        &'a self,
        params: DiscoveryPortParams,
        payload: DiscoveryInvocationPayload,
    ) -> DiscoveryPortCallFuture<'a> {
        Box::pin(async move {
            let member = self.declaration.identifier();
            match payload.envelope {
                DiscoveryInvocationEnvelope::ResumeByKey => Err(
                    DiscoveryError::from_refusal_detail(DiscoveryRefusalDetailErrorParams {
                        disposition: DiscoveryDisposition::ValueRefusal,
                        member: Some(member),
                        detail: DiscoveryRefusalDetail::UnsupportedResumeEnvelope {
                            idempotency_key: payload.idempotency_key,
                            effect_posture: DiscoveryEffectPosture::ReadOnlyNonIrreversible,
                        },
                    }),
                ),
                DiscoveryInvocationEnvelope::Fresh(query) => {
                    if !params.plan_params.includes_source(member) {
                        return Err(DiscoveryError::from_refusal_detail(
                            DiscoveryRefusalDetailErrorParams {
                                disposition: DiscoveryDisposition::ValueRefusal,
                                member: Some(member),
                                detail: DiscoveryRefusalDetail::UnselectedIdentifier {
                                    identifier: member,
                                },
                            },
                        ));
                    }
                    let Some(expected_output_form) = self.declaration.compute_member_output_form(
                        ComputeMemberOutputFormParams {
                            query_form: query.query_form(),
                            output_codec_kind: params.plan_params.output_codec_kind(),
                        },
                    ) else {
                        return Err(DiscoveryError::from_refusal_detail(
                            DiscoveryRefusalDetailErrorParams {
                                disposition: DiscoveryDisposition::ValueRefusal,
                                member: Some(member),
                                detail: DiscoveryRefusalDetail::ReceiptFormRefusal {
                                    mismatch: DiscoveryReceiptSlotFormMismatch::InputLocatorQuery {
                                        slot: DiscoveryInputSlot::LocatorQuery,
                                        received_form: query.query_form(),
                                    },
                                },
                            },
                        ));
                    };
                    let mut target_root: Option<MerkleRoot> = None;
                    for locator in query.locators() {
                        let decoded = match locator.decode_receipt(DecodeSwarmLocatorParams {
                            accepted_form: locator.form(),
                        }) {
                            Ok(decoded) => decoded,
                            Err(err) => {
                                return Err(DiscoveryError::from_refusal_detail(
                                    DiscoveryRefusalDetailErrorParams {
                                        disposition: DiscoveryDisposition::ValueRefusal,
                                        member: Some(member),
                                        detail: DiscoveryRefusalDetail::SwarmLocators(err),
                                    },
                                ));
                            }
                        };
                        let locator_root = *decoded.view.target.object_root();
                        if let Some(expected_root) = target_root {
                            if locator_root != expected_root {
                                return Err(DiscoveryError::from_refusal_detail(
                                    DiscoveryRefusalDetailErrorParams {
                                        disposition: DiscoveryDisposition::ValueRefusal,
                                        member: Some(member),
                                        detail: DiscoveryRefusalDetail::QueryObjectRootMismatch {
                                            expected_root,
                                            actual_root: locator_root,
                                        },
                                    },
                                ));
                            }
                        } else {
                            target_root = Some(locator_root);
                        }
                    }
                    let Some(verified_root) = target_root else {
                        return Err(DiscoveryError::from_refusal_detail(
                            DiscoveryRefusalDetailErrorParams {
                                disposition: DiscoveryDisposition::ValueRefusal,
                                member: Some(member),
                                detail: DiscoveryRefusalDetail::Declaration(
                                    DiscoveryDeclarationError::EmptyQueryLocators,
                                ),
                            },
                        ));
                    };
                    match &self.behavior {
                        ConfiguredPortBehavior::DeliverEndpoints(endpoints) => {
                            let candidate_limit = self
                                .declaration
                                .max_candidates_per_query()
                                .min(params.plan_params.max_candidates_per_source());
                            let candidate_form = expected_output_form.candidate_peer_form();
                            let mut candidates =
                                Vec::with_capacity(endpoints.len().min(candidate_limit));
                            for endpoint in endpoints.iter().take(candidate_limit) {
                                let candidate = match CandidatePeerProduct::try_new(
                                    CandidatePeerProductConstructorParams {
                                        form: candidate_form,
                                        view: CandidatePeerView {
                                            source_id: member.source_id(),
                                            object_root: verified_root,
                                            endpoint: endpoint.clone(),
                                        },
                                    },
                                ) {
                                    Ok(product) => product,
                                    Err(err) => {
                                        return Err(DiscoveryError::from_refusal_detail(
                                            DiscoveryRefusalDetailErrorParams {
                                                disposition: DiscoveryDisposition::ValueRefusal,
                                                member: Some(member),
                                                detail: DiscoveryRefusalDetail::SwarmLocators(err),
                                            },
                                        ));
                                    }
                                };
                                candidates.push(candidate);
                            }
                            DiscoveryMemberCandidateBatch::try_new(
                                DiscoveryMemberCandidateBatchConstructorParams {
                                    output_form: expected_output_form,
                                    candidates,
                                },
                            )
                            .map_err(|err| {
                                DiscoveryError::from_refusal_detail(
                                    DiscoveryRefusalDetailErrorParams {
                                        disposition: DiscoveryDisposition::ValueRefusal,
                                        member: Some(member),
                                        detail: DiscoveryRefusalDetail::Declaration(err),
                                    },
                                )
                            })
                        }
                        ConfiguredPortBehavior::FailWithMemberError {
                            disposition,
                            sequence,
                        } => Err(DiscoveryError::from_member_source(
                            DiscoveryMemberSourceErrorParams {
                                disposition: *disposition,
                                member,
                                source: Box::new(build_sample_opaque_discovery_member_error(
                                    SampleOpaqueDiscoveryMemberErrorOverrides {
                                        member: Some(member),
                                        sequence: Some(*sequence),
                                    },
                                )),
                            },
                        )),
                    }
                }
            }
        })
    }
}

struct YieldOnceFuture<'a> {
    inner: DiscoveryPortCallFuture<'a>,
    dropped_before_completion: &'a AtomicBool,
    yielded_once: bool,
    completed: bool,
}

impl Drop for YieldOnceFuture<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.dropped_before_completion.store(true, Ordering::SeqCst);
        }
    }
}

impl Future for YieldOnceFuture<'_> {
    type Output = DiscoveryPortReturn;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if !self.yielded_once {
            self.yielded_once = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let poll = self.inner.as_mut().poll(cx);
        if poll.is_ready() {
            self.completed = true;
        }
        poll
    }
}

struct YieldingOnceMemberPortConstructorParams {
    declaration: DiscoveryDeclaration,
    endpoints: Vec<CandidatePeerEndpoint>,
    dropped_before_completion: Arc<AtomicBool>,
}

struct YieldingOnceMemberPort {
    inner: RecordedMemberPort,
    dropped_before_completion: Arc<AtomicBool>,
}

impl YieldingOnceMemberPort {
    fn new(params: YieldingOnceMemberPortConstructorParams) -> Self {
        Self {
            inner: RecordedMemberPort::new(RecordedMemberPortConstructorParams {
                declaration: params.declaration,
                behavior: ConfiguredPortBehavior::DeliverEndpoints(params.endpoints),
            }),
            dropped_before_completion: params.dropped_before_completion,
        }
    }
}

impl IDiscoveryPort for YieldingOnceMemberPort {
    fn invoke<'a>(
        &'a self,
        params: DiscoveryPortParams,
        payload: DiscoveryInvocationPayload,
    ) -> DiscoveryPortCallFuture<'a> {
        Box::pin(YieldOnceFuture {
            inner: self.inner.invoke(params, payload),
            dropped_before_completion: &self.dropped_before_completion,
            yielded_once: false,
            completed: false,
        })
    }
}

pub(super) fn poll_discovery_future_to_ready(
    mut future: DiscoveryPortCallFuture<'_>,
) -> Option<DiscoveryPortReturn> {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0_u8..4_u8 {
        if let Poll::Ready(outcome) = future.as_mut().poll(&mut cx) {
            return Some(outcome);
        }
    }
    None
}

/// Covers: SW-02
/// Contract: build_discovery_port_params produces valid multi-source defaults from build_discovery_stage_plan_params and preserves explicit DiscoveryStagePlanParams overrides verbatim while DiscoveryPortParams satisfies Clone, Eq, Ord, and Hash.
/// Arrange: default DiscoveryPortParamsOverrides plus two distinct overridden DiscoveryStagePlanParams values ({Local, Pex} LocalNetwork/EvmAbi/12/48/Hard and {SeederMap} with default remaining fields).
/// Act: construct all three DiscoveryPortParams values via build_discovery_port_params, sort them in a BTreeSet, and insert duplicates into a HashSet.
/// Assert: default and overridden plan_params match independent expected values, BTreeSet orders Local-first < Dht-first < SeederMap-first deterministically, and HashSet deduplicates cloned instances.
#[test]
fn discovery_port_params_and_builder_preserve_defaults_overrides_and_total_order() {
    // Arrange
    let local_pex_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([
            DiscoveryIdentifier::Local,
            DiscoveryIdentifier::Pex,
        ])),
        admitted_peer_policy: Some(DiscoveryAdmittedPeerPolicy::LocalNetwork),
        output_codec_kind: Some(SwarmCodecKind::EvmAbi),
        max_candidates_per_source: Some(12),
        max_aggregated_candidates: Some(48),
        minimum_seeder_map_settlement_tier: Some(SettlementTierIdentifier::Hard),
    });
    let seeder_only_plan = build_discovery_stage_plan_params(DiscoveryStagePlanParamsOverrides {
        configured_sources: Some(BTreeSet::from([DiscoveryIdentifier::SeederMap])),
        ..DiscoveryStagePlanParamsOverrides::default()
    });

    // Act
    let default_params = build_discovery_port_params(DiscoveryPortParamsOverrides::default());
    let local_pex_params = build_discovery_port_params(DiscoveryPortParamsOverrides {
        plan_params: Some(local_pex_plan),
    });
    let seeder_only_params = build_discovery_port_params(DiscoveryPortParamsOverrides {
        plan_params: Some(seeder_only_plan),
    });
    let ordered: Vec<DiscoveryPortParams> = BTreeSet::from([
        seeder_only_params.clone(),
        default_params.clone(),
        local_pex_params.clone(),
    ])
    .into_iter()
    .collect();
    let hashed = HashSet::from([
        default_params.clone(),
        default_params.clone(),
        local_pex_params.clone(),
    ]);

    // Assert
    assert_eq!(
        default_params.plan_params.configured_sources(),
        &BTreeSet::from([
            DiscoveryIdentifier::Dht,
            DiscoveryIdentifier::Tracker,
            DiscoveryIdentifier::SeederMap,
        ])
    );
    assert_eq!(
        default_params.plan_params.admitted_peer_policy(),
        DiscoveryAdmittedPeerPolicy::GlobalUnicast
    );
    assert_eq!(
        default_params.plan_params.output_codec_kind(),
        SwarmCodecKind::FieldFrame
    );
    assert_eq!(
        default_params.plan_params.max_candidates_per_source(),
        MAX_CANDIDATES_PER_SOURCE_LIMIT
    );
    assert_eq!(
        default_params.plan_params.max_aggregated_candidates(),
        MAX_AGGREGATED_CANDIDATE_PEERS
    );
    assert_eq!(
        default_params
            .plan_params
            .minimum_seeder_map_settlement_tier(),
        SettlementTierIdentifier::Soft
    );
    assert_eq!(
        local_pex_params.plan_params.configured_sources(),
        &BTreeSet::from([DiscoveryIdentifier::Local, DiscoveryIdentifier::Pex])
    );
    assert_eq!(
        local_pex_params.plan_params.admitted_peer_policy(),
        DiscoveryAdmittedPeerPolicy::LocalNetwork
    );
    assert_eq!(
        local_pex_params.plan_params.output_codec_kind(),
        SwarmCodecKind::EvmAbi
    );
    assert_eq!(local_pex_params.plan_params.max_candidates_per_source(), 12);
    assert_eq!(local_pex_params.plan_params.max_aggregated_candidates(), 48);
    assert_eq!(
        local_pex_params
            .plan_params
            .minimum_seeder_map_settlement_tier(),
        SettlementTierIdentifier::Hard
    );
    assert_eq!(
        ordered,
        vec![local_pex_params, default_params, seeder_only_params]
    );
    assert_eq!(hashed.len(), 2);
} // discovery_port_params_and_builder_preserve_defaults_overrides_and_total_order

fn assert_send<T: Send>() {}
fn assert_send_sync<T: Send + Sync + ?Sized>() {}

/// Covers: SW-02
/// Contract: IDiscoveryPort is dyn-compatible and Send + Sync across &dyn, Box<dyn>, and heterogeneous Arc<dyn> slices, and DiscoveryPortCallFuture<'a> is Send, borrows only &'a self, progresses across Pending-to-Ready polls, and cancels cleanly when dropped before completion.
/// Arrange: a RecordedMemberPort configured as Dht (IPv4 8.8.8.8:6881) and a YieldingOnceMemberPort configured as SeederMap (OverlayRelay), both accepting MerkleStreamNative Blake3Bao1k RootOnly queries committed to a canonical Blake3Bao1k MerkleRoot.
/// Act: assert compile-time Send + Sync bounds, invoke &dyn IDiscoveryPort inside an inner scope dropping params and payload before polling, invoke Box<dyn IDiscoveryPort> and heterogeneous [Arc<dyn IDiscoveryPort>; 2], and drop one Pending YieldingOnceMemberPort future mid-flight.
/// Assert: &dyn and Box<dyn> return Dht batches, heterogeneous [Arc<dyn>; 2] yields Dht immediately and SeederMap after one Poll::Pending, completed futures keep dropped_before_completion false, and dropping the Pending future sets dropped_before_completion true.
#[test]
fn dyn_discovery_port_is_object_safe_and_send_sync_across_borrowed_boxed_and_shared_handles() {
    // Arrange
    let target_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let query_form = DiscoveryLocatorQueryForm::RootOnly {
        locator_kind: SwarmLocatorKind::MerkleStreamNative,
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let locator = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::MerkleStreamRootOnly {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
        }),
        view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
            target: Some(SwarmLocatorTargetView::RootOnly {
                object_root: target_root,
            }),
            addressing: Some(SwarmLocatorPayloadView::MerkleStreamNative(
                build_merkle_stream_locator_view(Default::default()),
            )),
        })),
    });
    let dht_endpoints = vec![CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
        Ipv4PeerEndpointOverrides {
            octets: Some([8, 8, 8, 8]),
            port: None,
        },
    ))];
    let seeder_endpoints = vec![CandidatePeerEndpoint::OverlayRelay(
        build_overlay_relay_peer_endpoint(OverlayRelayPeerEndpointOverrides::default()),
    )];
    let dht_declaration = build_discovery_declaration(DiscoveryDeclarationOverrides {
        accepted_query_forms: Some(BTreeSet::from([query_form])),
        ..DiscoveryDeclarationOverrides::default()
    });
    let seeder_declaration = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::SeederMap),
        accepted_query_forms: Some(BTreeSet::from([query_form])),
        ..DiscoveryDeclarationOverrides::default()
    });

    let completed_drop_flag = Arc::new(AtomicBool::new(false));
    let cancelled_drop_flag = Arc::new(AtomicBool::new(false));

    let borrowed_owner = RecordedMemberPort::new(RecordedMemberPortConstructorParams {
        declaration: dht_declaration.clone(),
        behavior: ConfiguredPortBehavior::DeliverEndpoints(dht_endpoints.clone()),
    });
    let borrowed_port: &dyn IDiscoveryPort = &borrowed_owner;
    let boxed_port: Box<dyn IDiscoveryPort> = Box::new(RecordedMemberPort::new(
        RecordedMemberPortConstructorParams {
            declaration: dht_declaration.clone(),
            behavior: ConfiguredPortBehavior::DeliverEndpoints(dht_endpoints.clone()),
        },
    ));
    let heterogeneous_ports: [Arc<dyn IDiscoveryPort>; 2] = [
        Arc::new(RecordedMemberPort::new(
            RecordedMemberPortConstructorParams {
                declaration: dht_declaration,
                behavior: ConfiguredPortBehavior::DeliverEndpoints(dht_endpoints),
            },
        )),
        Arc::new(YieldingOnceMemberPort::new(
            YieldingOnceMemberPortConstructorParams {
                declaration: seeder_declaration.clone(),
                endpoints: seeder_endpoints.clone(),
                dropped_before_completion: Arc::clone(&completed_drop_flag),
            },
        )),
    ];
    let cancellable_port: Box<dyn IDiscoveryPort> = Box::new(YieldingOnceMemberPort::new(
        YieldingOnceMemberPortConstructorParams {
            declaration: seeder_declaration,
            endpoints: seeder_endpoints,
            dropped_before_completion: Arc::clone(&cancelled_drop_flag),
        },
    ));

    // Act
    assert_send_sync::<dyn IDiscoveryPort>();
    assert_send_sync::<Box<dyn IDiscoveryPort>>();
    assert_send_sync::<Arc<dyn IDiscoveryPort>>();
    assert_send_sync::<DiscoveryPortParams>();
    assert_send_sync::<DiscoveryPortReturn>();
    assert_send::<DiscoveryPortCallFuture<'_>>();

    let borrowed_future = {
        let ephemeral_params = build_discovery_port_params(DiscoveryPortParamsOverrides::default());
        let ephemeral_payload =
            build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides {
                envelope: Some(DiscoveryInvocationEnvelope::Fresh(
                    build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
                        query_form: Some(query_form),
                        locators: Some(vec![locator.clone()]),
                    }),
                )),
                ..DiscoveryInvocationPayloadOverrides::default()
            });
        borrowed_port.invoke(ephemeral_params, ephemeral_payload)
    };
    let borrowed_outcome = poll_discovery_future_to_ready(borrowed_future);

    let call_params = build_discovery_port_params(DiscoveryPortParamsOverrides::default());
    let call_payload = build_discovery_invocation_payload(DiscoveryInvocationPayloadOverrides {
        envelope: Some(DiscoveryInvocationEnvelope::Fresh(
            build_discovery_locator_query(DiscoveryLocatorQueryOverrides {
                query_form: Some(query_form),
                locators: Some(vec![locator]),
            }),
        )),
        ..DiscoveryInvocationPayloadOverrides::default()
    });
    let boxed_outcome = poll_discovery_future_to_ready(
        boxed_port.invoke(call_params.clone(), call_payload.clone()),
    );

    let mut cx = Context::from_waker(Waker::noop());
    let first_arc_outcome = poll_discovery_future_to_ready(
        heterogeneous_ports[0].invoke(call_params.clone(), call_payload.clone()),
    );
    let mut second_arc_future =
        heterogeneous_ports[1].invoke(call_params.clone(), call_payload.clone());
    let second_arc_first_poll = second_arc_future.as_mut().poll(&mut cx);
    let second_arc_second_poll = second_arc_future.as_mut().poll(&mut cx);
    drop(second_arc_future);

    let mut cancelled_future = cancellable_port.invoke(call_params, call_payload);
    let cancelled_first_poll = cancelled_future.as_mut().poll(&mut cx);
    drop(cancelled_future);

    // Assert
    let expected_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let expected_peer_form = CandidatePeerForm::GlobalUnicastAdmitted {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let expected_dht_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(DiscoveryMemberOutputForm::GlobalUnicast {
                source: DiscoveryIdentifier::Dht,
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: SwarmCodecKind::FieldFrame,
            }),
            candidates: Some(vec![build_candidate_peer_product(
                CandidatePeerProductConstructorParamsOverrides {
                    form: Some(expected_peer_form),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: None,
                        object_root: Some(expected_root),
                        endpoint: Some(CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
                            Ipv4PeerEndpointOverrides {
                                octets: Some([8, 8, 8, 8]),
                                port: None,
                            },
                        ))),
                    })),
                },
            )]),
        });
    let expected_seeder_batch =
        build_discovery_member_candidate_batch(DiscoveryMemberCandidateBatchOverrides {
            output_form: Some(DiscoveryMemberOutputForm::GlobalUnicast {
                source: DiscoveryIdentifier::SeederMap,
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: SwarmCodecKind::FieldFrame,
            }),
            candidates: Some(vec![build_candidate_peer_product(
                CandidatePeerProductConstructorParamsOverrides {
                    form: Some(expected_peer_form),
                    view: Some(build_candidate_peer_view(CandidatePeerViewOverrides {
                        source_id: Some(DiscoverySourceId::SeederMap),
                        object_root: Some(expected_root),
                        endpoint: Some(CandidatePeerEndpoint::OverlayRelay(
                            build_overlay_relay_peer_endpoint(
                                OverlayRelayPeerEndpointOverrides::default(),
                            ),
                        )),
                    })),
                },
            )]),
        });
    assert_eq!(borrowed_outcome, Some(Ok(expected_dht_batch.clone())));
    assert_eq!(boxed_outcome, Some(Ok(expected_dht_batch.clone())));
    assert_eq!(first_arc_outcome, Some(Ok(expected_dht_batch)));
    assert_eq!(second_arc_first_poll, Poll::Pending);
    assert_eq!(
        second_arc_second_poll,
        Poll::Ready(Ok(expected_seeder_batch))
    );
    assert!(!completed_drop_flag.load(Ordering::SeqCst));
    assert_eq!(cancelled_first_poll, Poll::Pending);
    assert!(cancelled_drop_flag.load(Ordering::SeqCst));
} // dyn_discovery_port_is_object_safe_and_send_sync_across_borrowed_boxed_and_shared_handles
