//! Unit tests proving `2`-of-`3` verified quorum success across differing honest heights, fault tolerance, `P15`-clamped view expiry, `Chain_PQ` companion proofs, direct `tracing` telemetry, and all remaining `Base` query variants for [`super::read_quorum_view`].

use std::collections::BTreeSet;
use std::sync::PoisonError;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides,
    EntitlementIdConstructorParamsOverrides, IntervalIndexConstructorParamsOverrides,
    IntervalIndexFormDescriptor, PrincipalIdConstructorParamsOverrides, SettlementTierIdentifier,
    build_deployment_id, build_entitlement_id, build_interval_index, build_principal_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::call::{ChainEndpointOrdinalConstructorParamsOverrides, build_chain_endpoint_ordinal};
use crate::declaration::ChainOperation;
use crate::ledger_views::{
    ArchiveEnvelopeLookupKeyOverrides, ChainIdentifier, build_archive_envelope_lookup_key,
};
use crate::port::{
    AssetLedgerQueryTarget, ChainProofVerificationOutcome, ReceiptEventFilterQuery,
    StateProofSlotQuery,
};

use super::interface::{
    BuiltQuorumCallPair, BuiltQuorumTestDeps, CHAIN_QUORUM_VIEW_SPAN_TARGET,
    QuorumEndpointDisposition, QuorumReadQuery, QuorumReferenceSelection, QuorumVerifiedOutput,
};
use super::read_quorum_view;
use super::test_fixture::{QuorumPortBehavior, QuorumTestChainPort, poll_to_ready};
use super::test_fixture_helpers::{
    QuorumTestCallParams, build_ct_attempt_context, build_full_declaration,
    build_params_and_payload, build_pq_companion_for_registry, build_quorum_deps_with_clock,
    build_ref_at,
};
use super::test_telemetry_harness::{CaptureSubscriber, TELEMETRY_LOCK};

/// Covers: XA-06, BS36, BRANCH-QUORUM-AGREEMENT-AND-FRESHNESS-VERIFIED-SUCCESS
/// Contract: read_quorum_view converges differing honest head heights (105, 100, 95) onto the highest common ancestor height 100, tolerates one lagging or one unreachable peer, clamps view_expires_at_unix_millis against P15 valid_until_unix_seconds, verifies Chain_PQ proof companions, and emits secret-free tracing spans and events under CHAIN_QUORUM_VIEW_SPAN_TARGET.
/// Arrange: (a) Base 3-endpoint pool at heights [105, 100, 95] with pending_polls > 0, (b) Base 3-endpoint pool with 1 unreachable peer and valid_until_unix_seconds clamping view expiry, and (c) Chain_PQ 3-endpoint pool exercising DeploymentAndLocators with companion proof and StateAndEventProofs.
/// Act: invoke read_quorum_view inside CaptureSubscriber across all configurations.
/// Assert: differing heights converge to height 100 with endpoint 2 LaggingBehindReference and ordinals {0, 1} agreeing; 1 unreachable peer succeeds with TransportUnreachable and P15-clamped view_expires_at_unix_millis; Chain_PQ returns Some(VerifiedChainProofBundle); and tracing captures CHAIN_QUORUM_VIEW_SPAN_TARGET spans and ok events.
#[test]
fn verified_two_of_three_quorum_converges_heights_tolerates_faults_clamps_expiry_and_emits_telemetry()
 {
    let _guard = TELEMETRY_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let subscriber = CaptureSubscriber::new();
    let dispatch = tracing::Dispatch::from(subscriber.clone());

    // Arrange: (a) differing honest heights [105, 100, 95] with multi-poll lock-free concurrency
    let ref_105 = build_ref_at(
        ChainIdentifier::Base,
        105,
        SettlementTierIdentifier::Soft,
        1_700_000_002,
        0x15,
    );
    let ref_100 = build_ref_at(
        ChainIdentifier::Base,
        100,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x11,
    );
    let ref_95 = build_ref_at(
        ChainIdentifier::Base,
        95,
        SettlementTierIdentifier::Soft,
        1_699_999_998,
        0x09,
    );
    let BuiltQuorumTestDeps {
        deps: height_deps,
        substitute: _sub1,
        clock_plan_params: clock_plan,
    } = build_quorum_deps_with_clock(
        ChainIdentifier::Base,
        vec![
            QuorumTestChainPort::with_behavior(
                ChainIdentifier::Base,
                QuorumPortBehavior::Healthy {
                    head: ref_105,
                    view_tau_soft_seconds: Some(30),
                    valid_until_unix_seconds: None,
                    divergence_tag: 0,
                    pending_polls: 2,
                },
            ),
            QuorumTestChainPort::with_behavior(
                ChainIdentifier::Base,
                QuorumPortBehavior::Healthy {
                    head: ref_100,
                    view_tau_soft_seconds: Some(30),
                    valid_until_unix_seconds: None,
                    divergence_tag: 0,
                    pending_polls: 1,
                },
            ),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, ref_95),
        ],
        1_700_000_005_000,
        30_000,
    );
    let BuiltQuorumCallPair {
        params: p_head,
        payload: pl_head,
    } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::Base,
        op: ChainOperation::CurrentSettlementReference,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: ref_100,
        selection: QuorumReferenceSelection::DiscoverCommonHead {
            target_tier: SettlementTierIdentifier::Soft,
        },
        query: QuorumReadQuery::SettlementHead,
        companion: None,
    });

    // Arrange: (b) 1 unreachable peer + P15 license valid_until clamping view_expires_at_unix_millis
    let base_decl = build_full_declaration(ChainIdentifier::Base);
    let base_registry = base_decl.service_capabilities().registry_contract().clone();
    let attempt_base = build_ct_attempt_context(ref_100, base_registry);
    let clamped_port = || {
        QuorumTestChainPort::with_behavior(
            ChainIdentifier::Base,
            QuorumPortBehavior::Healthy {
                head: ref_100,
                view_tau_soft_seconds: Some(30),
                valid_until_unix_seconds: Some(1_700_000_012),
                divergence_tag: 0,
                pending_polls: 0,
            },
        )
    };
    let BuiltQuorumTestDeps {
        deps: unreach_ok_deps,
        substitute: _sub2,
        clock_plan_params: _,
    } = build_quorum_deps_with_clock(
        ChainIdentifier::Base,
        vec![
            clamped_port(),
            QuorumTestChainPort::with_behavior(
                ChainIdentifier::Base,
                QuorumPortBehavior::TransportUnreachable,
            ),
            clamped_port(),
        ],
        1_700_000_005_000,
        30_000,
    );
    let BuiltQuorumCallPair {
        params: p_auth_base,
        payload: pl_auth_base,
    } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::Base,
        op: ChainOperation::EvaluateAuthorization,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: ref_100,
        selection: QuorumReferenceSelection::DiscoverCommonHead {
            target_tier: SettlementTierIdentifier::Soft,
        },
        query: QuorumReadQuery::SingleAuthorization {
            attempt_context: attempt_base,
        },
        companion: None,
    });

    // Arrange: (c) Chain_PQ 2-of-3 with companion proof
    let pq_ref = build_ref_at(
        ChainIdentifier::ChainPq,
        400,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x22,
    );
    let pq_decl = build_full_declaration(ChainIdentifier::ChainPq);
    let pq_registry = pq_decl.service_capabilities().registry_contract().clone();
    let pq_companion = build_pq_companion_for_registry(&pq_decl);
    let BuiltQuorumTestDeps {
        deps: pq_deps,
        substitute: _sub3,
        clock_plan_params: _,
    } = build_quorum_deps_with_clock(
        ChainIdentifier::ChainPq,
        vec![
            QuorumTestChainPort::healthy(ChainIdentifier::ChainPq, pq_ref),
            QuorumTestChainPort::healthy(ChainIdentifier::ChainPq, pq_ref),
            QuorumTestChainPort::with_behavior(
                ChainIdentifier::ChainPq,
                QuorumPortBehavior::LaggingTierRefusal,
            ),
        ],
        1_700_000_004_000,
        30_000,
    );
    let BuiltQuorumCallPair {
        params: p_pq_dep,
        payload: pl_pq_dep,
    } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::ChainPq,
        op: ChainOperation::ReadDeploymentAndLocators,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: pq_ref,
        selection: QuorumReferenceSelection::PinnedCheckpoint {
            reference: Box::new(pq_ref),
        },
        query: QuorumReadQuery::DeploymentAndLocators {
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
        },
        companion: Some(pq_companion),
    });
    let BuiltQuorumCallPair {
        params: p_pq_proofs,
        payload: pl_pq_proofs,
    } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::ChainPq,
        op: ChainOperation::VerifyStateAndEventProofs,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: pq_ref,
        selection: QuorumReferenceSelection::PinnedCheckpoint {
            reference: Box::new(pq_ref),
        },
        query: QuorumReadQuery::StateAndEventProofs {
            state_slot_queries: vec![StateProofSlotQuery {
                account_principal: pq_registry,
                storage_slot_key_64b: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
            }],
            event_log_queries: Vec::new(),
            supplied_proof_bundle: None,
        },
        companion: None,
    });

    // Act
    let (height_res, unreach_ok_res, pq_dep_res, pq_proofs_res) =
        tracing::dispatcher::with_default(&dispatch, || {
            (
                poll_to_ready(read_quorum_view(&height_deps, p_head, pl_head)),
                poll_to_ready(read_quorum_view(
                    &unreach_ok_deps,
                    p_auth_base,
                    pl_auth_base,
                )),
                poll_to_ready(read_quorum_view(&pq_deps, p_pq_dep, pl_pq_dep)),
                poll_to_ready(read_quorum_view(&pq_deps, p_pq_proofs, pl_pq_proofs)),
            )
        });

    // Assert
    let ord_0 = build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides {
        ordinal: Some(0),
    });
    let ord_1 = build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides {
        ordinal: Some(1),
    });
    let ord_2 = build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides {
        ordinal: Some(2),
    });

    let height_ok = match height_res {
        Ok(s) => s,
        Err(err) => unreachable!("differing honest heights must converge, got {err}"),
    };
    assert_eq!(height_ok.agreed_reference, ref_100);
    assert_eq!(height_ok.configured_endpoint_count, 3);
    assert_eq!(height_ok.reachable_endpoint_count, 3);
    assert_eq!(height_ok.agreeing_ordinals, BTreeSet::from([ord_0, ord_1]));
    assert_eq!(height_ok.endpoint_observations.len(), 3);
    assert_eq!(
        height_ok.endpoint_observations[0].disposition,
        QuorumEndpointDisposition::AgreedAtReference
    );
    assert_eq!(
        height_ok.endpoint_observations[0].observed_head_height,
        Some(105)
    );
    assert_eq!(
        height_ok.endpoint_observations[1].disposition,
        QuorumEndpointDisposition::AgreedAtReference
    );
    assert_eq!(
        height_ok.endpoint_observations[1].observed_head_height,
        Some(100)
    );
    assert_eq!(
        height_ok.endpoint_observations[2].disposition,
        QuorumEndpointDisposition::LaggingBehindReference
    );
    assert_eq!(
        height_ok.endpoint_observations[2].observed_head_height,
        Some(95)
    );
    assert!(height_ok.verified_chain_pq_proofs.is_none());

    let unreach_ok = match unreach_ok_res {
        Ok(s) => s,
        Err(err) => unreachable!("1 unreachable peer must be tolerated, got {err}"),
    };
    assert_eq!(unreach_ok.reachable_endpoint_count, 2);
    assert_eq!(unreach_ok.agreeing_ordinals, BTreeSet::from([ord_0, ord_2]));
    assert_eq!(
        unreach_ok.endpoint_observations[1].disposition,
        QuorumEndpointDisposition::TransportUnreachable
    );
    assert_eq!(
        unreach_ok.freshness.view_expires_at_unix_millis,
        1_700_000_012_000
    );

    let pq_dep_ok = match pq_dep_res {
        Ok(s) => s,
        Err(err) => unreachable!("Chain_PQ 2-of-3 with companion proof must succeed, got {err}"),
    };
    assert!(pq_dep_ok.verified_chain_pq_proofs.is_some());
    assert_eq!(pq_dep_ok.agreeing_ordinals, BTreeSet::from([ord_0, ord_1]));
    assert_eq!(
        pq_dep_ok.endpoint_observations[2].disposition,
        QuorumEndpointDisposition::LaggingBehindReference
    );

    let pq_proofs_ok = match pq_proofs_res {
        Ok(s) => s,
        Err(err) => unreachable!("Chain_PQ StateAndEventProofs must succeed, got {err}"),
    };
    assert!(pq_proofs_ok.verified_chain_pq_proofs.is_some());
    assert!(matches!(
        pq_proofs_ok.verified_output,
        QuorumVerifiedOutput::StateAndEventProofs(ref o)
            if matches!(o.verification, ChainProofVerificationOutcome::ChainPqBundle(_))
    ));

    let spans = subscriber
        .spans
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let events = subscriber
        .events
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    assert!(spans.iter().any(|s| {
        s.target == CHAIN_QUORUM_VIEW_SPAN_TARGET
            && s.fields.strings.get("member_id").map(String::as_str) == Some("base")
            && s.fields.strings.contains_key("run_key")
            && s.fields.strings.contains_key("stage_id")
    }));
    assert!(events.iter().any(|e| {
        e.target == CHAIN_QUORUM_VIEW_SPAN_TARGET
            && e.level == tracing::Level::INFO
            && e.fields.strings.get("outcome").map(String::as_str) == Some("ok")
    }));
} // verified_two_of_three_quorum_converges_heights_tolerates_faults_clamps_expiry_and_emits_telemetry

/// Covers: XA-06, BS36, BRANCH-QUORUM-AGREEMENT-AND-FRESHNESS-VERIFIED-SUCCESS
/// Contract: read_quorum_view executes every remaining Base QuorumReadQuery variant (ReferenceTierInspection, AuthorizationBatch, AssetSupplyAndParameterSets, EntitlementTransitionsAndLocks, GrantRequestsBatch, AccountAndEnvelopeKeys, StateAndEventProofs, ArchiveEnvelopeRecovery) across a 3-endpoint pool returning identical verified outputs.
/// Arrange: healthy 3-endpoint Base pool at reference height 200 and all eight remaining Base QuorumReadQuery variants aligned with registry contracts.
/// Act: invoke read_quorum_view for each of the eight query variants.
/// Assert: every call returns Ok(ReadQuorumViewSuccessReturn) with 3 agreeing ordinals and the matching QuorumVerifiedOutput variant.
#[test]
fn verified_quorum_executes_remaining_base_query_variants_end_to_end() {
    // Arrange
    let base_ref = build_ref_at(
        ChainIdentifier::Base,
        200,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x11,
    );
    let base_decl = build_full_declaration(ChainIdentifier::Base);
    let base_registry = base_decl.service_capabilities().registry_contract().clone();
    let BuiltQuorumTestDeps {
        deps,
        substitute: _sub,
        clock_plan_params: clock_plan,
    } = build_quorum_deps_with_clock(
        ChainIdentifier::Base,
        vec![
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
        ],
        1_700_000_005_000,
        30_000,
    );
    let entitlement_id = build_entitlement_id(EntitlementIdConstructorParamsOverrides::default());
    let attempt = build_ct_attempt_context(base_ref, base_registry.clone());
    let mut base_topic = [0_u8; BYTES64_IDENTIFIER_BYTES];
    base_topic[..32].copy_from_slice(&[0x53_u8; 32]);
    let cases = [
        (
            ChainOperation::InspectReferenceTier,
            QuorumReadQuery::ReferenceTierInspection,
        ),
        (
            ChainOperation::EvaluateAuthorizationBatch,
            QuorumReadQuery::AuthorizationBatch {
                contexts: vec![attempt],
                page_offset: 0,
                max_page_items: 4,
            },
        ),
        (
            ChainOperation::ReadAssetSupplyAndParameterSets,
            QuorumReadQuery::AssetSupplyAndParameterSets {
                target: AssetLedgerQueryTarget::AssetRoot {
                    asset_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                        ..MerkleRootConstructorParamsOverrides::default()
                    }),
                    root_product: None,
                },
            },
        ),
        (
            ChainOperation::ReadEntitlementTransitionsAndLocks,
            QuorumReadQuery::EntitlementTransitionsAndLocks {
                entitlement_contract: base_registry.clone(),
                entitlement_id: entitlement_id.clone(),
                target_interval: None,
            },
        ),
        (
            ChainOperation::ReadGrantRequestsBatch,
            QuorumReadQuery::GrantRequestsBatch {
                include_closed_requests: false,
                asset_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                    scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                    ..MerkleRootConstructorParamsOverrides::default()
                }),
                requester_filter: None,
                page_offset: 0,
                max_page_items: 4,
            },
        ),
        (
            ChainOperation::ReadAccountAndEnvelopeKeys,
            QuorumReadQuery::AccountAndEnvelopeKeys {
                suite_filter: None,
                account_principal: build_principal_id(
                    PrincipalIdConstructorParamsOverrides::default(),
                ),
            },
        ),
        (
            ChainOperation::VerifyStateAndEventProofs,
            QuorumReadQuery::StateAndEventProofs {
                state_slot_queries: Vec::new(),
                event_log_queries: vec![ReceiptEventFilterQuery {
                    emitting_contract: base_registry.clone(),
                    topic_filters: vec![base_topic],
                }],
                supplied_proof_bundle: None,
            },
        ),
        (
            ChainOperation::RecoverArchiveEnvelope,
            QuorumReadQuery::ArchiveEnvelopeRecovery {
                lookup_key: build_archive_envelope_lookup_key(ArchiveEnvelopeLookupKeyOverrides {
                    chain_identifier: Some(ChainIdentifier::Base),
                    entitlement_contract: Some(base_registry),
                    entitlement_id: Some(entitlement_id),
                    interval_index: Some(build_interval_index(
                        IntervalIndexConstructorParamsOverrides {
                            form_descriptor: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
                            ..IntervalIndexConstructorParamsOverrides::default()
                        },
                    )),
                }),
            },
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(op, query)| {
            let expected_kind = query.query_kind();
            let BuiltQuorumCallPair { params, payload } =
                build_params_and_payload(QuorumTestCallParams {
                    chain: ChainIdentifier::Base,
                    op,
                    clock_plan_params: clock_plan,
                    tau_soft_seconds: 30,
                    reference: base_ref,
                    selection: QuorumReferenceSelection::PinnedCheckpoint {
                        reference: Box::new(base_ref),
                    },
                    query,
                    companion: None,
                });
            (
                op,
                expected_kind,
                poll_to_ready(read_quorum_view(&deps, params, payload)),
            )
        })
        .collect();

    // Assert
    for (op, expected_kind, outcome) in outcomes {
        let ok = match outcome {
            Ok(s) => s,
            Err(err) => unreachable!("Base query {} failed unexpectedly: {err}", op.name()),
        };
        assert_eq!(ok.agreeing_ordinals.len(), 3);
        assert_eq!(ok.verified_output.query_kind(), expected_kind);
        assert!(ok.verified_chain_pq_proofs.is_none());
    }
} // verified_quorum_executes_remaining_base_query_variants_end_to_end
