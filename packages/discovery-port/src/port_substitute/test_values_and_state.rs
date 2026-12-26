//! Unit tests for [`super::DiscoveryBoundedEndpointBatch`], [`super::DiscoverySubstituteObjectEntry`], and [`super::DiscoveryPortSubstitute`] construction, mutations, FIFO eviction, snapshots, and lock-poisoned refusals (`SW-02`).

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{
    CandidatePeerEndpoint, Ipv4PeerEndpointOverrides, Ipv6PeerEndpointOverrides, SwarmCodecKind,
    SwarmLocatorForm, SwarmLocatorProductConstructorParamsOverrides, build_ipv4_peer_endpoint,
    build_ipv6_peer_endpoint, build_swarm_locator_product,
};

use crate::declaration::{
    DiscoveryDeclarationOverrides, DiscoveryIdentifier, MAX_DISCOVERY_LOCATORS_PER_QUERY,
    build_discovery_declaration,
};

use super::test_helpers::poison_substitute_lock;
use super::{
    DiscoveryBoundedEndpointBatch, DiscoveryBoundedEndpointBatchConstructorParamsOverrides,
    DiscoveryOuterEdgeFault, DiscoveryPortSubstitute,
    DiscoveryPortSubstituteConstructorParamsOverrides, DiscoveryPortSubstituteError,
    DiscoveryPortSubstituteOverrides, DiscoveryPortSubstituteStateParamsOverrides,
    DiscoverySubstituteObjectEntry, DiscoverySubstituteObjectEntryConstructorParamsOverrides,
    DiscoverySubstituteObjectEntryOverrides, DiscoverySubstituteScriptedStep,
    DiscoverySubstituteServiceMode, DiscoverySubstituteServiceState,
    DiscoverySubstituteStateSummaryOverrides, EmptyDiscoverySubstituteObjectEntryParamsOverrides,
    EnqueueDiscoverySubstituteStepsParamsOverrides, MAX_SUBSTITUTE_SCRIPTED_STEPS,
    MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT, MAX_SUBSTITUTE_TRACKED_OBJECTS,
    PairEndpointBatchParamsOverrides, SetDiscoverySubstituteStateParamsOverrides,
    SingleEndpointBatchParamsOverrides, SinglePeerDiscoverySubstituteObjectEntryParamsOverrides,
    UpsertDiscoverySubstituteObjectParamsOverrides,
    build_discovery_bounded_endpoint_batch_constructor_params, build_discovery_port_substitute,
    build_discovery_port_substitute_constructor_params,
    build_discovery_port_substitute_state_params, build_discovery_substitute_object_entry,
    build_discovery_substitute_object_entry_constructor_params,
    build_discovery_substitute_state_summary, build_empty_discovery_substitute_object_entry_params,
    build_enqueue_discovery_substitute_steps_params, build_pair_endpoint_batch_params,
    build_set_discovery_substitute_state_params, build_single_endpoint_batch_params,
    build_single_peer_discovery_substitute_object_entry_params,
    build_upsert_discovery_substitute_object_params,
};

fn numbered_root(index: usize) -> MerkleRoot {
    let mut bytes = [0x10_u8; 64];
    let encoded = u16::try_from(index)
        .expect("index fits in u16")
        .to_be_bytes();
    bytes[0] = encoded[0];
    bytes[1] = encoded[1];
    build_merkle_root(MerkleRootConstructorParamsOverrides {
        bytes: Some(bytes),
        ..MerkleRootConstructorParamsOverrides::default()
    })
}

/// Covers: SW-02@v2, BRANCH-ENDPOINT-BATCH-TRY-NEW-EMPTY, BRANCH-ENDPOINT-BATCH-TRY-NEW-EXCEEDS-MAX, BRANCH-ENDPOINT-BATCH-VALID-AND-INFALLIBLE
/// Contract: DiscoveryBoundedEndpointBatch::try_new rejects empty and >256 vectors, admits 1..=256 endpoints preserving duplicates and order, and from_single/from_pair construct batches infallibly with is_empty() == false.
/// Arrange: empty, 257-element, repeated-endpoint valid, single-endpoint, and pair-endpoint inputs.
/// Act: invoke try_new, from_single, from_pair, endpoints(), len(), and is_empty().
/// Assert: empty returns EmptyEndpointBatch, 257 returns TooManyEndpointsInBatch { 257, 256 }, valid batch preserves duplicates at length 256, and from_single/from_pair expose exact ordered endpoints with is_empty() == false.
#[test]
fn bounded_endpoint_batch_enforces_bounds_and_infallible_constructors() {
    // Arrange
    let ep_v4 = CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
        Ipv4PeerEndpointOverrides::default(),
    ));
    let ep_v6 = CandidatePeerEndpoint::Ipv6(build_ipv6_peer_endpoint(
        Ipv6PeerEndpointOverrides::default(),
    ));
    let at_max = vec![ep_v4.clone(); MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT];
    let over_max = vec![ep_v4.clone(); MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT + 1];

    // Act
    let empty_err = DiscoveryBoundedEndpointBatch::try_new(
        build_discovery_bounded_endpoint_batch_constructor_params(
            DiscoveryBoundedEndpointBatchConstructorParamsOverrides {
                endpoints: Some(Vec::new()),
            },
        ),
    );
    let over_err = DiscoveryBoundedEndpointBatch::try_new(
        build_discovery_bounded_endpoint_batch_constructor_params(
            DiscoveryBoundedEndpointBatchConstructorParamsOverrides {
                endpoints: Some(over_max),
            },
        ),
    );
    let valid = DiscoveryBoundedEndpointBatch::try_new(
        build_discovery_bounded_endpoint_batch_constructor_params(
            DiscoveryBoundedEndpointBatchConstructorParamsOverrides {
                endpoints: Some(at_max.clone()),
            },
        ),
    )
    .expect("256 repeated endpoints admitted");
    let single = DiscoveryBoundedEndpointBatch::from_single(build_single_endpoint_batch_params(
        SingleEndpointBatchParamsOverrides {
            endpoint: Some(ep_v4.clone()),
        },
    ));
    let pair = DiscoveryBoundedEndpointBatch::from_pair(build_pair_endpoint_batch_params(
        PairEndpointBatchParamsOverrides {
            primary: Some(ep_v4.clone()),
            secondary: Some(ep_v6.clone()),
        },
    ));

    // Assert
    assert_eq!(
        empty_err,
        Err(DiscoveryPortSubstituteError::EmptyEndpointBatch)
    );
    assert_eq!(
        over_err,
        Err(DiscoveryPortSubstituteError::TooManyEndpointsInBatch {
            actual_count: MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT + 1,
            max_count: MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT,
        })
    );
    assert_eq!(valid.len(), MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT);
    assert!(!valid.is_empty());
    assert_eq!(valid.endpoints(), at_max.as_slice());
    assert_eq!(single.len(), 1);
    assert!(!single.is_empty());
    assert_eq!(single.endpoints(), std::slice::from_ref(&ep_v4));
    assert_eq!(pair.len(), 2);
    assert!(!pair.is_empty());
    assert_eq!(pair.endpoints(), &[ep_v4, ep_v6]);
} // bounded_endpoint_batch_enforces_bounds_and_infallible_constructors

/// Covers: SW-02@v2, BRANCH-OBJECT-ENTRY-TRY-NEW-TOO-MANY-ENDPOINTS, BRANCH-OBJECT-ENTRY-TRY-NEW-TOO-MANY-CHAIN-LOCATORS, BRANCH-OBJECT-ENTRY-TRY-NEW-ROOT-ONLY-CHAIN-LOCATOR, BRANCH-OBJECT-ENTRY-VALID-AND-INFALLIBLE
/// Contract: DiscoverySubstituteObjectEntry::try_new rejects >256 endpoints, >16 chain deployment locators, and any RootOnly chain locator, while admitting bounded deployment-scoped entries and providing infallible empty() and from_single_peer() constructors.
/// Arrange: 257-endpoint, 17-locator, RootOnly-locator, valid deployment-scoped, empty, and single-peer inputs.
/// Act: invoke try_new, empty, from_single_peer, endpoints(), and chain_deployment_locators().
/// Assert: each invalid case returns its exact DiscoveryPortSubstituteError variant, and valid/infallible entries preserve ordered slices.
#[test]
fn substitute_object_entry_enforces_bounds_and_deployment_scoped_locators() {
    // Arrange
    let ep = CandidatePeerEndpoint::Ipv4(build_ipv4_peer_endpoint(
        Ipv4PeerEndpointOverrides::default(),
    ));
    let deploy_locator =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            }),
            view: None,
        });
    let root_only_form = SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let root_only_locator =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(root_only_form),
            view: None,
        });

    // Act
    let too_many_eps = DiscoverySubstituteObjectEntry::try_new(
        build_discovery_substitute_object_entry_constructor_params(
            DiscoverySubstituteObjectEntryConstructorParamsOverrides {
                endpoints: Some(vec![ep.clone(); MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT + 1]),
                ..DiscoverySubstituteObjectEntryConstructorParamsOverrides::default()
            },
        ),
    );
    let too_many_locs = DiscoverySubstituteObjectEntry::try_new(
        build_discovery_substitute_object_entry_constructor_params(
            DiscoverySubstituteObjectEntryConstructorParamsOverrides {
                endpoints: Some(vec![ep.clone()]),
                chain_deployment_locators: Some(vec![
                    deploy_locator.clone();
                    MAX_DISCOVERY_LOCATORS_PER_QUERY + 1
                ]),
            },
        ),
    );
    let root_only_err = DiscoverySubstituteObjectEntry::try_new(
        build_discovery_substitute_object_entry_constructor_params(
            DiscoverySubstituteObjectEntryConstructorParamsOverrides {
                endpoints: Some(vec![ep.clone()]),
                chain_deployment_locators: Some(vec![deploy_locator.clone(), root_only_locator]),
            },
        ),
    );
    let valid = DiscoverySubstituteObjectEntry::try_new(
        build_discovery_substitute_object_entry_constructor_params(
            DiscoverySubstituteObjectEntryConstructorParamsOverrides {
                endpoints: Some(vec![ep.clone()]),
                chain_deployment_locators: Some(vec![deploy_locator.clone()]),
            },
        ),
    )
    .expect("deployment-scoped entry admitted");
    let empty_entry = DiscoverySubstituteObjectEntry::empty(
        build_empty_discovery_substitute_object_entry_params(
            EmptyDiscoverySubstituteObjectEntryParamsOverrides,
        ),
    );
    let single_entry = DiscoverySubstituteObjectEntry::from_single_peer(
        build_single_peer_discovery_substitute_object_entry_params(
            SinglePeerDiscoverySubstituteObjectEntryParamsOverrides {
                endpoint: Some(ep.clone()),
            },
        ),
    );

    // Assert
    assert_eq!(
        too_many_eps,
        Err(DiscoveryPortSubstituteError::TooManyEndpointsInBatch {
            actual_count: MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT + 1,
            max_count: MAX_SUBSTITUTE_SEEDED_PEERS_PER_OBJECT,
        })
    );
    assert_eq!(
        too_many_locs,
        Err(
            DiscoveryPortSubstituteError::TooManyChainDeploymentLocators {
                actual_count: MAX_DISCOVERY_LOCATORS_PER_QUERY + 1,
                max_count: MAX_DISCOVERY_LOCATORS_PER_QUERY,
            }
        )
    );
    assert_eq!(
        root_only_err,
        Err(
            DiscoveryPortSubstituteError::RootOnlyChainDeploymentLocator {
                offending_form: root_only_form,
            }
        )
    );
    assert_eq!(valid.endpoints(), std::slice::from_ref(&ep));
    assert_eq!(valid.chain_deployment_locators(), &[deploy_locator]);
    assert!(empty_entry.endpoints().is_empty());
    assert!(empty_entry.chain_deployment_locators().is_empty());
    assert_eq!(single_entry.endpoints(), &[ep]);
    assert!(single_entry.chain_deployment_locators().is_empty());
} // substitute_object_entry_enforces_bounds_and_deployment_scoped_locators

/// Covers: SW-02@v2, BRANCH-SUBSTITUTE-NEW-IN-STATE, BRANCH-SUBSTITUTE-TRY-NEW-TOO-MANY-OBJECTS, BRANCH-SUBSTITUTE-TRY-NEW-TOO-MANY-STEPS, BRANCH-SUBSTITUTE-TRY-NEW-VALID
/// Contract: DiscoveryPortSubstitute::new_in_state initializes empty collections with immutable declaration/identifier accessors, and try_new rejects >64 initial objects or >64 scripted steps while admitting bounded tables.
/// Arrange: valid state params, 65-object map, 65-step vector, and bounded 2-object/2-step params.
/// Act: call new_in_state and try_new across all four cases and inspect declaration(), identifier(), and snapshot().
/// Assert: new_in_state yields zero counts with matching declaration/identifier, oversized objects and steps fail with TooManyTrackedObjects and TooManyScriptedSteps, and bounded try_new initializes matching counts.
#[test]
fn substitute_constructors_enforce_bounds_and_initialize_state() {
    // Arrange
    let decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Tracker),
        ..DiscoveryDeclarationOverrides::default()
    });
    let entry =
        build_discovery_substitute_object_entry(DiscoverySubstituteObjectEntryOverrides::default());
    let mut too_many_objects = BTreeMap::new();
    for idx in 0..=MAX_SUBSTITUTE_TRACKED_OBJECTS {
        too_many_objects.insert(numbered_root(idx), entry.clone());
    }
    let step = DiscoverySubstituteScriptedStep::OneShot {
        state: DiscoverySubstituteServiceState::Available,
    };
    let too_many_steps = vec![step.clone(); MAX_SUBSTITUTE_SCRIPTED_STEPS + 1];
    let valid_objects =
        BTreeMap::from([(numbered_root(1), entry.clone()), (numbered_root(2), entry)]);

    // Act
    let fresh = DiscoveryPortSubstitute::new_in_state(
        build_discovery_port_substitute_state_params(DiscoveryPortSubstituteStateParamsOverrides {
            declaration: Some(decl.clone()),
            initial_state: Some(DiscoverySubstituteServiceState::OuterEdgeFault(
                DiscoveryOuterEdgeFault::TransportUnavailable,
            )),
        }),
    );
    let too_many_obj_err =
        DiscoveryPortSubstitute::try_new(build_discovery_port_substitute_constructor_params(
            DiscoveryPortSubstituteConstructorParamsOverrides {
                declaration: Some(decl.clone()),
                initial_objects: Some(too_many_objects),
                ..DiscoveryPortSubstituteConstructorParamsOverrides::default()
            },
        ));
    let too_many_steps_err =
        DiscoveryPortSubstitute::try_new(build_discovery_port_substitute_constructor_params(
            DiscoveryPortSubstituteConstructorParamsOverrides {
                declaration: Some(decl.clone()),
                scripted_steps: Some(too_many_steps),
                ..DiscoveryPortSubstituteConstructorParamsOverrides::default()
            },
        ));
    let bounded =
        DiscoveryPortSubstitute::try_new(build_discovery_port_substitute_constructor_params(
            DiscoveryPortSubstituteConstructorParamsOverrides {
                declaration: Some(decl.clone()),
                initial_state: Some(DiscoverySubstituteServiceState::Available),
                initial_objects: Some(valid_objects),
                scripted_steps: Some(vec![step.clone(), step]),
            },
        ))
        .expect("bounded substitute constructs cleanly");

    // Assert
    assert_eq!(fresh.declaration(), &decl);
    assert_eq!(fresh.identifier(), DiscoveryIdentifier::Tracker);
    let fresh_snap = fresh.snapshot().expect("unpoisoned snapshot");
    assert_eq!(fresh_snap.tracked_object_count, 0);
    assert_eq!(fresh_snap.pending_scripted_steps, 0);
    assert_eq!(fresh_snap.total_invocation_count, 0);
    assert!(fresh_snap.recorded_invocations.is_empty());
    assert_eq!(
        too_many_obj_err.expect_err("over-capacity objects rejected"),
        DiscoveryPortSubstituteError::TooManyTrackedObjects {
            actual_count: MAX_SUBSTITUTE_TRACKED_OBJECTS + 1,
            max_count: MAX_SUBSTITUTE_TRACKED_OBJECTS,
        }
    );
    assert_eq!(
        too_many_steps_err.expect_err("over-capacity steps rejected"),
        DiscoveryPortSubstituteError::TooManyScriptedSteps {
            requested_total: MAX_SUBSTITUTE_SCRIPTED_STEPS + 1,
            max_count: MAX_SUBSTITUTE_SCRIPTED_STEPS,
        }
    );
    let bounded_snap = bounded.snapshot().expect("bounded snapshot");
    assert_eq!(bounded_snap.member, DiscoveryIdentifier::Tracker);
    assert_eq!(bounded_snap.tracked_object_count, 2);
    assert_eq!(bounded_snap.pending_scripted_steps, 2);
} // substitute_constructors_enforce_bounds_and_initialize_state

/// Covers: SW-02@v2, BRANCH-SUBSTITUTE-MUTATE-AND-SNAPSHOT, BRANCH-SUBSTITUTE-ENQUEUE-STEPS-OVERFLOW, BRANCH-SUBSTITUTE-UPSERT-EVICTS-OLDEST-AT-CAPACITY
/// Contract: synchronous mutations update state, append bounded scripted steps, reject step overflow without mutating pending steps, evict the oldest tracked MerkleRoot FIFO when upserting at capacity 64, update existing roots in place without eviction, and reset cleanly on clear_recorded_state.
/// Arrange: an Available Dht DiscoveryPortSubstitute built via build_discovery_port_substitute.
/// Act: call set_service_state, enqueue_scripted_steps (valid then overflow), upsert_object_entry up to 64 + update existing + 65th fresh root, snapshot, and clear_recorded_state.
/// Assert: every summary and snapshot reflects exact counts, overflow returns TooManyScriptedSteps leaving 64 pending steps intact, capacity stays 64 with oldest root evicted on 65th insert, and clear_recorded_state resets to Available and zero counts.
#[test]
fn substitute_mutations_handle_overflow_fifo_eviction_and_clear() {
    // Arrange
    let sub = build_discovery_port_substitute(DiscoveryPortSubstituteOverrides::default());
    let fault_state = DiscoverySubstituteServiceState::OuterEdgeFault(
        DiscoveryOuterEdgeFault::RemoteTargetRefusal,
    );
    let step = DiscoverySubstituteScriptedStep::OneShot {
        state: DiscoverySubstituteServiceState::Available,
    };

    // Act
    let state_summary = sub
        .set_service_state(build_set_discovery_substitute_state_params(
            SetDiscoverySubstituteStateParamsOverrides {
                state: Some(fault_state.clone()),
            },
        ))
        .expect("set_service_state succeeds");
    let enqueue_ok = sub
        .enqueue_scripted_steps(build_enqueue_discovery_substitute_steps_params(
            EnqueueDiscoverySubstituteStepsParamsOverrides {
                steps: Some(vec![step.clone(); MAX_SUBSTITUTE_SCRIPTED_STEPS]),
            },
        ))
        .expect("enqueuing 64 steps succeeds");
    let enqueue_overflow =
        sub.enqueue_scripted_steps(build_enqueue_discovery_substitute_steps_params(
            EnqueueDiscoverySubstituteStepsParamsOverrides {
                steps: Some(vec![step]),
            },
        ));
    for idx in 0..MAX_SUBSTITUTE_TRACKED_OBJECTS {
        let _ = sub
            .upsert_object_entry(build_upsert_discovery_substitute_object_params(
                UpsertDiscoverySubstituteObjectParamsOverrides {
                    object_root: Some(numbered_root(idx)),
                    ..UpsertDiscoverySubstituteObjectParamsOverrides::default()
                },
            ))
            .expect("upsert within capacity succeeds");
    }
    let update_existing = sub
        .upsert_object_entry(build_upsert_discovery_substitute_object_params(
            UpsertDiscoverySubstituteObjectParamsOverrides {
                object_root: Some(numbered_root(0)),
                ..UpsertDiscoverySubstituteObjectParamsOverrides::default()
            },
        ))
        .expect("updating existing root succeeds");
    let evict_summary = sub
        .upsert_object_entry(build_upsert_discovery_substitute_object_params(
            UpsertDiscoverySubstituteObjectParamsOverrides {
                object_root: Some(numbered_root(MAX_SUBSTITUTE_TRACKED_OBJECTS)),
                ..UpsertDiscoverySubstituteObjectParamsOverrides::default()
            },
        ))
        .expect("upserting fresh root at capacity evicts oldest");
    let before_clear = sub.snapshot().expect("snapshot before clear");
    let (oldest_root_evicted, second_root_retained, newest_root_retained) = {
        let guard = sub.state.lock().expect("unpoisoned mutex");
        (
            !guard.tracked_objects.contains_key(&numbered_root(0)),
            guard.tracked_objects.contains_key(&numbered_root(1)),
            guard
                .tracked_objects
                .contains_key(&numbered_root(MAX_SUBSTITUTE_TRACKED_OBJECTS)),
        )
    };
    let after_clear = sub
        .clear_recorded_state()
        .expect("clear_recorded_state succeeds");
    let cleared_snap = sub.snapshot().expect("snapshot after clear");

    // Assert
    assert!(oldest_root_evicted);
    assert!(second_root_retained);
    assert!(newest_root_retained);
    assert_eq!(
        state_summary,
        build_discovery_substitute_state_summary(DiscoverySubstituteStateSummaryOverrides {
            member: Some(DiscoveryIdentifier::Dht),
            active_mode: Some(DiscoverySubstituteServiceMode::OuterEdgeFault),
            tracked_object_count: Some(0),
            pending_scripted_steps: Some(0),
        })
    );
    assert_eq!(
        enqueue_ok.pending_scripted_steps,
        MAX_SUBSTITUTE_SCRIPTED_STEPS
    );
    assert_eq!(
        enqueue_overflow,
        Err(DiscoveryPortSubstituteError::TooManyScriptedSteps {
            requested_total: MAX_SUBSTITUTE_SCRIPTED_STEPS + 1,
            max_count: MAX_SUBSTITUTE_SCRIPTED_STEPS,
        })
    );
    assert_eq!(
        update_existing.tracked_object_count,
        MAX_SUBSTITUTE_TRACKED_OBJECTS
    );
    assert_eq!(
        evict_summary.tracked_object_count,
        MAX_SUBSTITUTE_TRACKED_OBJECTS
    );
    assert_eq!(before_clear.active_state, fault_state);
    assert_eq!(
        before_clear.pending_scripted_steps,
        MAX_SUBSTITUTE_SCRIPTED_STEPS
    );
    assert_eq!(
        before_clear.tracked_object_count,
        MAX_SUBSTITUTE_TRACKED_OBJECTS
    );
    assert_eq!(
        after_clear.active_mode,
        DiscoverySubstituteServiceMode::Available
    );
    assert_eq!(after_clear.tracked_object_count, 0);
    assert_eq!(after_clear.pending_scripted_steps, 0);
    assert_eq!(
        cleared_snap.active_state,
        DiscoverySubstituteServiceState::Available
    );
    assert_eq!(cleared_snap.total_invocation_count, 0);
} // substitute_mutations_handle_overflow_fifo_eviction_and_clear

/// Covers: SW-02@v2, BRANCH-SUBSTITUTE-LOCK-POISONED-REFUSAL
/// Contract: snapshot, set_service_state, enqueue_scripted_steps, upsert_object_entry, and clear_recorded_state fail closed with DiscoveryPortSubstituteError::StateLockPoisoned { member } when the internal Mutex is poisoned.
/// Arrange: an Arc<DiscoveryPortSubstitute> for DiscoveryIdentifier::Local whose internal Mutex is poisoned on a panicking helper thread.
/// Act: invoke all five synchronous control/inspection methods on the poisoned substitute.
/// Assert: every method returns Err(DiscoveryPortSubstituteError::StateLockPoisoned { member: DiscoveryIdentifier::Local }).
#[test]
fn substitute_control_methods_refuse_poisoned_mutex_without_panicking() {
    // Arrange
    let decl = build_discovery_declaration(DiscoveryDeclarationOverrides {
        identifier: Some(DiscoveryIdentifier::Local),
        ..DiscoveryDeclarationOverrides::default()
    });
    let sub = Arc::new(build_discovery_port_substitute(
        DiscoveryPortSubstituteOverrides {
            declaration: Some(decl),
            ..DiscoveryPortSubstituteOverrides::default()
        },
    ));
    poison_substitute_lock(&sub);
    let expected = DiscoveryPortSubstituteError::StateLockPoisoned {
        member: DiscoveryIdentifier::Local,
    };

    // Act
    let snap_res = sub.snapshot();
    let set_state_res = sub.set_service_state(build_set_discovery_substitute_state_params(
        SetDiscoverySubstituteStateParamsOverrides::default(),
    ));
    let enqueue_res = sub.enqueue_scripted_steps(build_enqueue_discovery_substitute_steps_params(
        EnqueueDiscoverySubstituteStepsParamsOverrides::default(),
    ));
    let upsert_res = sub.upsert_object_entry(build_upsert_discovery_substitute_object_params(
        UpsertDiscoverySubstituteObjectParamsOverrides::default(),
    ));
    let clear_res = sub.clear_recorded_state();

    // Assert
    assert_eq!(snap_res, Err(expected.clone()));
    assert_eq!(set_state_res, Err(expected.clone()));
    assert_eq!(enqueue_res, Err(expected.clone()));
    assert_eq!(upsert_res, Err(expected.clone()));
    assert_eq!(clear_res, Err(expected));
} // substitute_control_methods_refuse_poisoned_mutex_without_panicking
