//! Unit tests for `SimulatedSwarmObjectKey::from_target` role isolation and `TransportSimulatedSwarm` catalog snapshotting across shared substitute handles (`SW-01`, `EC-02`).

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleObjectRole};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    ObjectSeedingTransferEnvelopeOverrides, SwarmObjectTargetOverrides, TransportObjectKind,
    TransportObjectTargetFormOverrides, TransportOperationKind, TransportStagePlanParamsOverrides,
    TransportTransferEnvelope, build_object_seeding_transfer_envelope, build_swarm_object_target,
    build_transport_execution_context, build_transport_object_target_form,
    build_transport_stage_plan_params,
};
use crate::port::{
    ITransportPort, TransportPortParamsOverrides, TransportPortPayloadOverrides,
    build_transport_port_params, build_transport_port_payload,
};

use super::test::drive_bounded_future;
use super::{
    InspectSimulatedSwarmParamsOverrides, InspectSimulatedSwarmPayloadOverrides,
    SimulatedSwarmObjectKey, TransportPortSubstituteConstructorParamsOverrides,
    TransportSimulatedSwarmConstructorParamsOverrides, build_inspect_simulated_swarm_params,
    build_inspect_simulated_swarm_payload, build_transport_port_substitute,
    build_transport_simulated_swarm,
};

/// Covers: SW-01@v2, EC-02@v2, BRANCH-OBJECT-KEY-FROM-TARGET, BRANCH-SWARM-NEW-AND-CATALOG-SNAPSHOT
/// Contract: SimulatedSwarmObjectKey::from_target unites RootScopedCiphertext and DeploymentCiphertext targets sharing one bytes64 MerkleRoot and geometry while isolating HeaderSidecar targets, and TransportSimulatedSwarm::new and inspect_catalog snapshot staged object keys and deduplicated locator counts accurately across shared substitute handles.
/// Arrange: an empty TransportSimulatedSwarm shared across two TransportPortSubstitute handles, RootScopedCiphertext and DeploymentCiphertext targets sharing one bytes64 root, and an independent HeaderSidecar target sharing the raw 64-byte root digest under MerkleObjectRole::Sidecar.
/// Act: inspect the initial empty catalog, stage the RootScopedCiphertext target on peer A with BitTorrentV1, stage the DeploymentCiphertext target on peer B with MerkleStreamNative, stage the HeaderSidecar target on peer A, and inspect the resulting catalog snapshot.
/// Assert: initial catalog snapshot reports zero staged objects and zero locators, all three staging calls succeed, RootScopedCiphertext and DeploymentCiphertext share one SimulatedSwarmObjectKey (MerkleObjectRole::Ciphertext), HeaderSidecar occupies a distinct SimulatedSwarmObjectKey (MerkleObjectRole::Sidecar), populated staged_object_keys holds exactly 2 entries in ascending order, and total_registered_locator_count equals 3.
#[test]
fn simulated_swarm_object_key_and_catalog_snapshot_isolate_roles_and_share_multi_homed_objects() {
    // Arrange
    let swarm = build_transport_simulated_swarm(TransportSimulatedSwarmConstructorParamsOverrides);
    let peer_a =
        build_transport_port_substitute(TransportPortSubstituteConstructorParamsOverrides {
            simulated_swarm: Some(swarm.clone()),
            ..Default::default()
        });
    let peer_b =
        build_transport_port_substitute(TransportPortSubstituteConstructorParamsOverrides {
            simulated_swarm: Some(swarm.clone()),
            ..Default::default()
        });
    let root_only_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(build_transport_object_target_form(
            TransportObjectTargetFormOverrides {
                object_kind: Some(TransportObjectKind::RootScopedCiphertext),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let deployment_ct_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(build_transport_object_target_form(
            TransportObjectTargetFormOverrides {
                object_kind: Some(TransportObjectKind::DeploymentCiphertext),
                merkle_codec_kind: Some(MerkleCodecKind::EvmAbi),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let sidecar_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(build_transport_object_target_form(
            TransportObjectTargetFormOverrides {
                object_kind: Some(TransportObjectKind::HeaderSidecar),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    let root_only_key = SimulatedSwarmObjectKey::from_target(&root_only_target);
    let deployment_ct_key = SimulatedSwarmObjectKey::from_target(&deployment_ct_target);
    let sidecar_key = SimulatedSwarmObjectKey::from_target(&sidecar_target);

    let exec_ctx = build_transport_execution_context(Default::default());

    let seed_plan_a = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
        target_form: Some(root_only_target.form()),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        ..Default::default()
    });
    let seed_env_a =
        build_object_seeding_transfer_envelope(ObjectSeedingTransferEnvelopeOverrides {
            form: Some(seed_plan_a.expected_input_form()),
            target: Some(root_only_target),
            candidate_peers: Some(Vec::new()),
            ..Default::default()
        });

    let seed_plan_b = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
        target_form: Some(deployment_ct_target.form()),
        locator_kind: Some(SwarmLocatorKind::MerkleStreamNative),
        swarm_codec_kind: Some(SwarmCodecKind::EvmAbi),
        ..Default::default()
    });
    let seed_env_b =
        build_object_seeding_transfer_envelope(ObjectSeedingTransferEnvelopeOverrides {
            form: Some(seed_plan_b.expected_input_form()),
            target: Some(deployment_ct_target),
            candidate_peers: Some(Vec::new()),
            ..Default::default()
        });

    let seed_plan_sidecar = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
        target_form: Some(sidecar_target.form()),
        locator_kind: Some(SwarmLocatorKind::BitTorrentV1),
        swarm_codec_kind: Some(SwarmCodecKind::FieldFrame),
        ..Default::default()
    });
    let seed_env_sidecar =
        build_object_seeding_transfer_envelope(ObjectSeedingTransferEnvelopeOverrides {
            form: Some(seed_plan_sidecar.expected_input_form()),
            target: Some(sidecar_target),
            candidate_peers: Some(Vec::new()),
            ..Default::default()
        });

    // Act
    let initial_snapshot = swarm.inspect_catalog(
        build_inspect_simulated_swarm_params(InspectSimulatedSwarmParamsOverrides),
        build_inspect_simulated_swarm_payload(InspectSimulatedSwarmPayloadOverrides),
    );
    let out_a = drive_bounded_future(peer_a.invoke(
        build_transport_port_params(TransportPortParamsOverrides {
            plan_params: Some(seed_plan_a),
        }),
        build_transport_port_payload(TransportPortPayloadOverrides {
            execution_context: Some(exec_ctx),
            envelope: Some(TransportTransferEnvelope::StageVerifiedObjectForSeeding(
                seed_env_a,
            )),
        }),
    ));
    let out_b = drive_bounded_future(peer_b.invoke(
        build_transport_port_params(TransportPortParamsOverrides {
            plan_params: Some(seed_plan_b),
        }),
        build_transport_port_payload(TransportPortPayloadOverrides {
            execution_context: Some(exec_ctx),
            envelope: Some(TransportTransferEnvelope::StageVerifiedObjectForSeeding(
                seed_env_b,
            )),
        }),
    ));
    let out_sidecar = drive_bounded_future(peer_a.invoke(
        build_transport_port_params(TransportPortParamsOverrides {
            plan_params: Some(seed_plan_sidecar),
        }),
        build_transport_port_payload(TransportPortPayloadOverrides {
            execution_context: Some(exec_ctx),
            envelope: Some(TransportTransferEnvelope::StageVerifiedObjectForSeeding(
                seed_env_sidecar,
            )),
        }),
    ));
    let populated_snapshot = swarm.inspect_catalog(
        build_inspect_simulated_swarm_params(InspectSimulatedSwarmParamsOverrides),
        build_inspect_simulated_swarm_payload(InspectSimulatedSwarmPayloadOverrides),
    );

    // Assert
    assert!(initial_snapshot.staged_object_keys.is_empty());
    assert_eq!(initial_snapshot.total_registered_locator_count, 0);
    assert!(out_a.is_ok());
    assert!(out_b.is_ok());
    assert!(out_sidecar.is_ok());
    assert_eq!(root_only_key.object_role, MerkleObjectRole::Ciphertext);
    assert_eq!(root_only_key, deployment_ct_key);
    assert_eq!(sidecar_key.object_role, MerkleObjectRole::Sidecar);
    assert_ne!(root_only_key, sidecar_key);
    assert_eq!(
        populated_snapshot.staged_object_keys,
        BTreeSet::from([root_only_key, sidecar_key])
    );
    assert_eq!(populated_snapshot.total_registered_locator_count, 3);
} // simulated_swarm_object_key_and_catalog_snapshot_isolate_roles_and_share_multi_homed_objects
