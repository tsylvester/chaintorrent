//! Unit tests covering peer spawning, state transitions, virtual-clock advances, lock/service seeding, and snapshots for [`super`].

use std::error::Error;
use std::num::NonZeroU64;

use idempotency_store_port::port_substitute::{
    InspectSubstituteSnapshotParamsOverrides, InspectSubstituteSnapshotPayloadOverrides,
    build_inspect_substitute_snapshot_params, build_inspect_substitute_snapshot_payload,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use protocol_products::merkle_commitment::build_ct_merkle_512_root;

use crate::declaration::{LifecycleServiceRegistrationState, LifecycleServiceRuntimeState};

use crate::port_substitute::{
    AdvanceLifecycleSubstituteClockParams, AdvanceLifecycleSubstituteClockPayload,
    ApplyLifecycleContractFaultParams, ApplyLifecycleContractFaultPayload,
    DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS, ILifecyclePortContractFaultInjector,
    InspectLifecycleSubstituteSnapshotParams, InspectLifecycleSubstituteSnapshotPayload,
    LifecycleHostUnitKeyOverrides, LifecyclePortContractFaultMode,
    LifecycleSimulatedLockEntryOverrides, LifecycleSimulatedServiceEntryOverrides,
    LifecycleSubstituteControlError, LifecycleSubstituteInstanceId,
    LifecycleSubstituteInstanceIdFromNonZeroParams, LifecycleSubstituteState,
    SeedLifecycleLockStateParams, SeedLifecycleLockStatePayload, SeedLifecycleServiceStateParams,
    SeedLifecycleServiceStatePayload, SpawnLifecyclePeerInstanceParams,
    SpawnLifecyclePeerInstancePayload, TransitionLifecycleSubstituteStateParams,
    TransitionLifecycleSubstituteStatePayload, build_lifecycle_host_unit_key,
    build_lifecycle_port_substitute, build_lifecycle_simulated_lock_entry,
    build_lifecycle_simulated_service_entry,
};

fn build_protocol_bytes64_principal() -> Result<PrincipalId, Box<dyn Error>> {
    Ok(PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
        view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
            bytes: [0xAB_u8; BYTES64_IDENTIFIER_BYTES],
        }),
    })?)
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-SPAWN-PEER-INSTANCE-EXHAUSTED, BRANCH-SPAWN-PEER-INSTANCE-SUCCESS
/// Contract: spawn_peer_instance allocates monotonically increasing instance IDs sharing the host kernel and refuses wraparound at u64::MAX.
/// Arrange: a fresh LifecyclePortSubstitute; then advance its internal last_instance_id to u64::MAX.
/// Act: spawn two peer instances normally, mutate state and virtual clock on primary and inspect via peer2, then attempt a third spawn at u64::MAX.
/// Assert: normal spawns yield instance IDs 2 and 3 observing shared state mutations, and u64::MAX returns Err(InstanceSequenceExhausted).
#[test]
fn spawn_peer_instance_increments_and_refuses_u64_max_overflow() -> Result<(), Box<dyn Error>> {
    // Arrange
    let primary = build_lifecycle_port_substitute(Default::default());

    // Act
    let peer2 = primary.spawn_peer_instance(
        SpawnLifecyclePeerInstanceParams,
        SpawnLifecyclePeerInstancePayload,
    )?;
    let peer3 = primary.spawn_peer_instance(
        SpawnLifecyclePeerInstanceParams,
        SpawnLifecyclePeerInstancePayload,
    )?;
    let _ = primary.transition_service_state(
        TransitionLifecycleSubstituteStateParams {
            target_state: LifecycleSubstituteState::StrictInstalledUnitPrerequisite,
        },
        TransitionLifecycleSubstituteStatePayload,
    );
    let _ = primary.advance_virtual_clock(
        AdvanceLifecycleSubstituteClockParams { delta_millis: 500 },
        AdvanceLifecycleSubstituteClockPayload,
    )?;
    let peer2_snap = peer2.inspect_snapshot(
        InspectLifecycleSubstituteSnapshotParams {
            include_expired_locks: true,
        },
        InspectLifecycleSubstituteSnapshotPayload,
    );
    let peer3_snap = peer3.inspect_snapshot(
        InspectLifecycleSubstituteSnapshotParams {
            include_expired_locks: true,
        },
        InspectLifecycleSubstituteSnapshotPayload,
    );
    let max_id = LifecycleSubstituteInstanceId::from_nonzero(
        LifecycleSubstituteInstanceIdFromNonZeroParams {
            id: NonZeroU64::MAX,
        },
    );
    {
        let mut guard = primary
            .shared_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.last_instance_id = max_id;
    }
    let exhausted = primary.spawn_peer_instance(
        SpawnLifecyclePeerInstanceParams,
        SpawnLifecyclePeerInstancePayload,
    );

    // Assert
    assert_eq!(primary.instance_id().get(), 1);
    assert_eq!(peer2.instance_id().get(), 2);
    assert_eq!(peer3.instance_id().get(), 3);
    assert_eq!(
        peer2_snap.active_state,
        LifecycleSubstituteState::StrictInstalledUnitPrerequisite
    );
    assert_eq!(
        peer2_snap.current_unix_millis,
        DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS.saturating_add(500)
    );
    assert_eq!(peer3_snap.active_state, peer2_snap.active_state);
    assert_eq!(
        peer3_snap.current_unix_millis,
        peer2_snap.current_unix_millis
    );
    assert_eq!(
        exhausted.err(),
        Some(LifecycleSubstituteControlError::InstanceSequenceExhausted {
            last_instance_id: max_id,
        })
    );
    Ok(())
} // spawn_peer_instance_increments_and_refuses_u64_max_overflow

/// Covers: SI-06@v2, IC-03@v2, BRANCH-TRANSITION-SERVICE-STATE
/// Contract: transition_service_state atomically records previous_state, installs target_state, and clears any wedged_fault_unit when returning to Healthy.
/// Arrange: a LifecyclePortSubstitute with WedgedFailedRuntimeForEscalation applied on a unit key.
/// Act: transition to PostCustodyCrashBeforeEffect and then back to Healthy.
/// Assert: both transitions return exact previous/active states and Healthy clears wedged_fault_unit.
#[test]
fn transition_service_state_updates_state_and_clears_wedged_unit_on_healthy()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let sub = build_lifecycle_port_substitute(Default::default());
    let unit = build_lifecycle_host_unit_key(LifecycleHostUnitKeyOverrides::default());
    let _ = sub.apply_subject_fault(
        ApplyLifecycleContractFaultParams {
            fault_mode: LifecyclePortContractFaultMode::WedgedFailedRuntimeForEscalation,
        },
        ApplyLifecycleContractFaultPayload {
            target_unit: Some(unit),
        },
    )?;

    // Act
    let first = sub.transition_service_state(
        TransitionLifecycleSubstituteStateParams {
            target_state: LifecycleSubstituteState::PostCustodyCrashBeforeEffect,
        },
        TransitionLifecycleSubstituteStatePayload,
    );
    let second = sub.transition_service_state(
        TransitionLifecycleSubstituteStateParams {
            target_state: LifecycleSubstituteState::Healthy,
        },
        TransitionLifecycleSubstituteStatePayload,
    );

    // Assert
    assert_eq!(first.previous_state, LifecycleSubstituteState::Healthy);
    assert_eq!(
        first.active_state,
        LifecycleSubstituteState::PostCustodyCrashBeforeEffect
    );
    assert_eq!(
        second.previous_state,
        LifecycleSubstituteState::PostCustodyCrashBeforeEffect
    );
    assert_eq!(second.active_state, LifecycleSubstituteState::Healthy);
    let guard = sub
        .shared_state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert!(guard.wedged_fault_unit.is_none());
    assert!(!guard.wedged_all_daemon_units);
    Ok(())
} // transition_service_state_updates_state_and_clears_wedged_unit_on_healthy

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-VIRTUAL-CLOCK-OVERFLOW, BRANCH-VIRTUAL-CLOCK-ADVANCE-SUCCESS
/// Contract: advance_virtual_clock advances both substitute and linked store clocks atomically and refuses u64 overflow without mutating either clock.
/// Arrange: a LifecyclePortSubstitute linked to its backing IdempotencyStorePortSubstitute at DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS.
/// Act: advance by 2_500 ms, then attempt an overflowing advance of u64::MAX.
/// Assert: first advance moves both clocks by 2_500 ms; second returns Err(VirtualClockOverflow) leaving both clocks unchanged.
#[test]
fn virtual_clock_advances_in_lockstep_and_refuses_overflow() -> Result<(), Box<dyn Error>> {
    // Arrange
    let sub = build_lifecycle_port_substitute(Default::default());
    let expected_after = DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS.saturating_add(2_500);

    // Act
    let ok = sub.advance_virtual_clock(
        AdvanceLifecycleSubstituteClockParams {
            delta_millis: 2_500,
        },
        AdvanceLifecycleSubstituteClockPayload,
    )?;
    let overflow = sub.advance_virtual_clock(
        AdvanceLifecycleSubstituteClockParams {
            delta_millis: u64::MAX,
        },
        AdvanceLifecycleSubstituteClockPayload,
    );
    let sub_snap = sub.inspect_snapshot(
        InspectLifecycleSubstituteSnapshotParams {
            include_expired_locks: true,
        },
        InspectLifecycleSubstituteSnapshotPayload,
    );
    let store_snap = sub
        .store_clock_substitute
        .as_ref()
        .ok_or("default substitute links store clock")?
        .inspect_snapshot(
            build_inspect_substitute_snapshot_params(
                InspectSubstituteSnapshotParamsOverrides::default(),
            ),
            build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides),
        );

    // Assert
    assert_eq!(
        ok.previous_unix_millis,
        DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS
    );
    assert_eq!(ok.current_unix_millis, expected_after);
    assert_eq!(
        overflow,
        Err(LifecycleSubstituteControlError::VirtualClockOverflow {
            current_unix_millis: expected_after,
            delta_millis: u64::MAX,
        })
    );
    assert_eq!(sub_snap.current_unix_millis, expected_after);
    assert_eq!(store_snap.current_unix_millis, expected_after);
    Ok(())
} // virtual_clock_advances_in_lockstep_and_refuses_overflow

/// Covers: SI-06@v2, IC-03@v2, BRANCH-SEED-HOST-LOCK-INVALID, BRANCH-SEED-HOST-LOCK-APPLIED, BRANCH-INSPECT-SNAPSHOT
/// Contract: seed_host_lock_state rejects principal-form mismatch, zero timestamp, and non-advancing expiry, inserts/replaces/removes valid entries, and inspect_snapshot distinguishes live vs expired locks.
/// Arrange: valid host unit key (EvmBytes20) and invalid/valid lock entries with short TTL.
/// Act: invoke seed_host_lock_state on all three invalid shapes, seed valid entry, inspect live/expired snapshots before and after clock advance, and remove entry.
/// Assert: each invalid shape returns its exact LifecycleSubstituteControlError; valid seed reports active_lock_count 1 when live, 0 vs 1 when expired, and remove returns previous entry.
#[test]
fn seed_host_lock_state_validates_invariants_and_snapshot_tracks_expiry()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let sub = build_lifecycle_port_substitute(Default::default());
    let key = build_lifecycle_host_unit_key(LifecycleHostUnitKeyOverrides::default());
    let bad_principal =
        build_lifecycle_simulated_lock_entry(LifecycleSimulatedLockEntryOverrides {
            owner_principal: Some(build_protocol_bytes64_principal()?),
            ..Default::default()
        });
    let zero_ts = build_lifecycle_simulated_lock_entry(LifecycleSimulatedLockEntryOverrides {
        acquired_at_unix_millis: Some(0),
        lease_expires_at_unix_millis: Some(1_000),
        ..Default::default()
    });
    let bad_expiry = build_lifecycle_simulated_lock_entry(LifecycleSimulatedLockEntryOverrides {
        acquired_at_unix_millis: Some(DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS),
        lease_expires_at_unix_millis: Some(DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS),
        ..Default::default()
    });
    let valid_entry = build_lifecycle_simulated_lock_entry(LifecycleSimulatedLockEntryOverrides {
        acquired_at_unix_millis: Some(DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS),
        lease_expires_at_unix_millis: Some(
            DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS.saturating_add(1_000),
        ),
        ..Default::default()
    });

    // Act
    let err_principal = sub.seed_host_lock_state(
        SeedLifecycleLockStateParams {
            unit_key: key.clone(),
        },
        SeedLifecycleLockStatePayload {
            entry: Some(bad_principal),
        },
    );
    let err_zero = sub.seed_host_lock_state(
        SeedLifecycleLockStateParams {
            unit_key: key.clone(),
        },
        SeedLifecycleLockStatePayload {
            entry: Some(zero_ts),
        },
    );
    let err_expiry = sub.seed_host_lock_state(
        SeedLifecycleLockStateParams {
            unit_key: key.clone(),
        },
        SeedLifecycleLockStatePayload {
            entry: Some(bad_expiry),
        },
    );
    let inserted = sub.seed_host_lock_state(
        SeedLifecycleLockStateParams {
            unit_key: key.clone(),
        },
        SeedLifecycleLockStatePayload {
            entry: Some(valid_entry.clone()),
        },
    )?;
    let snap_live = sub.inspect_snapshot(
        InspectLifecycleSubstituteSnapshotParams {
            include_expired_locks: false,
        },
        InspectLifecycleSubstituteSnapshotPayload,
    );
    let _ = sub.advance_virtual_clock(
        AdvanceLifecycleSubstituteClockParams {
            delta_millis: 1_000,
        },
        AdvanceLifecycleSubstituteClockPayload,
    )?;
    let snap_expired_excluded = sub.inspect_snapshot(
        InspectLifecycleSubstituteSnapshotParams {
            include_expired_locks: false,
        },
        InspectLifecycleSubstituteSnapshotPayload,
    );
    let snap_expired_included = sub.inspect_snapshot(
        InspectLifecycleSubstituteSnapshotParams {
            include_expired_locks: true,
        },
        InspectLifecycleSubstituteSnapshotPayload,
    );
    let removed = sub.seed_host_lock_state(
        SeedLifecycleLockStateParams { unit_key: key },
        SeedLifecycleLockStatePayload { entry: None },
    )?;

    // Assert
    assert_eq!(
        err_principal,
        Err(
            LifecycleSubstituteControlError::PrincipalFormDisagreesWithUnitKey {
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            }
        )
    );
    assert_eq!(
        err_zero,
        Err(LifecycleSubstituteControlError::ZeroSeedTimestamp)
    );
    assert_eq!(
        err_expiry,
        Err(LifecycleSubstituteControlError::InvalidSeedLockExpiry {
            acquired_at_unix_millis: DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS,
            lease_expires_at_unix_millis: DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS,
        })
    );
    assert!(inserted.previous_entry.is_none());
    assert_eq!(snap_live.active_lock_count, 1);
    assert_eq!(snap_expired_excluded.active_lock_count, 0);
    assert_eq!(snap_expired_included.active_lock_count, 1);
    assert_eq!(removed.previous_entry, Some(valid_entry));
    Ok(())
} // seed_host_lock_state_validates_invariants_and_snapshot_tracks_expiry

/// Covers: SI-06@v2, IC-03@v2, BRANCH-SEED-HOST-SERVICE-INVALID, BRANCH-SEED-HOST-SERVICE-APPLIED
/// Contract: seed_host_service_state rejects principal mismatch, zero timestamp, uninstalled binary root, and installed missing binary root, and inserts/replaces/removes valid service entries.
/// Arrange: valid host unit key and four invalid plus one valid LifecycleSimulatedServiceEntry.
/// Act: invoke seed_host_service_state across all invalid shapes, insert valid entry, and remove it.
/// Assert: exact LifecycleSubstituteControlError variants on invalid shapes, tracked_service_count == 1 after insert, and previous_entry returned on removal.
#[test]
fn seed_host_service_state_validates_invariants_and_tracks_entries() -> Result<(), Box<dyn Error>> {
    // Arrange
    let sub = build_lifecycle_port_substitute(Default::default());
    let key = build_lifecycle_host_unit_key(LifecycleHostUnitKeyOverrides::default());
    let bad_principal =
        build_lifecycle_simulated_service_entry(LifecycleSimulatedServiceEntryOverrides {
            owner_principal: Some(build_protocol_bytes64_principal()?),
            ..Default::default()
        });
    let zero_ts =
        build_lifecycle_simulated_service_entry(LifecycleSimulatedServiceEntryOverrides {
            updated_at_unix_millis: Some(0),
            ..Default::default()
        });
    let missing_root =
        build_lifecycle_simulated_service_entry(LifecycleSimulatedServiceEntryOverrides {
            registration_state: Some(LifecycleServiceRegistrationState::InstalledEnabled),
            active_binary_root: Some(None),
            ..Default::default()
        });
    let extra_root =
        build_lifecycle_simulated_service_entry(LifecycleSimulatedServiceEntryOverrides {
            registration_state: Some(LifecycleServiceRegistrationState::NotInstalled),
            runtime_state: Some(LifecycleServiceRuntimeState::Stopped),
            active_binary_root: Some(Some(build_ct_merkle_512_root(Default::default()))),
            ..Default::default()
        });
    let valid_entry = build_lifecycle_simulated_service_entry(Default::default());

    // Act
    let err_p = sub.seed_host_service_state(
        SeedLifecycleServiceStateParams {
            unit_key: key.clone(),
        },
        SeedLifecycleServiceStatePayload {
            entry: Some(bad_principal),
        },
    );
    let err_z = sub.seed_host_service_state(
        SeedLifecycleServiceStateParams {
            unit_key: key.clone(),
        },
        SeedLifecycleServiceStatePayload {
            entry: Some(zero_ts),
        },
    );
    let err_m = sub.seed_host_service_state(
        SeedLifecycleServiceStateParams {
            unit_key: key.clone(),
        },
        SeedLifecycleServiceStatePayload {
            entry: Some(missing_root),
        },
    );
    let err_e = sub.seed_host_service_state(
        SeedLifecycleServiceStateParams {
            unit_key: key.clone(),
        },
        SeedLifecycleServiceStatePayload {
            entry: Some(extra_root),
        },
    );
    let inserted = sub.seed_host_service_state(
        SeedLifecycleServiceStateParams {
            unit_key: key.clone(),
        },
        SeedLifecycleServiceStatePayload {
            entry: Some(valid_entry.clone()),
        },
    )?;
    let snap = sub.inspect_snapshot(
        InspectLifecycleSubstituteSnapshotParams {
            include_expired_locks: true,
        },
        InspectLifecycleSubstituteSnapshotPayload,
    );
    let removed = sub.seed_host_service_state(
        SeedLifecycleServiceStateParams { unit_key: key },
        SeedLifecycleServiceStatePayload { entry: None },
    )?;

    // Assert
    assert_eq!(
        err_p,
        Err(
            LifecycleSubstituteControlError::PrincipalFormDisagreesWithUnitKey {
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            }
        )
    );
    assert_eq!(
        err_z,
        Err(LifecycleSubstituteControlError::ZeroSeedTimestamp)
    );
    assert_eq!(
        err_m,
        Err(
            LifecycleSubstituteControlError::InstalledSeedMissingBinaryRoot {
                registration_state: LifecycleServiceRegistrationState::InstalledEnabled,
            }
        )
    );
    assert_eq!(
        err_e,
        Err(LifecycleSubstituteControlError::UninstalledSeedCarriesBinaryRoot)
    );
    assert!(inserted.previous_entry.is_none());
    assert_eq!(snap.tracked_service_count, 1);
    assert_eq!(removed.previous_entry, Some(valid_entry));
    Ok(())
} // seed_host_service_state_validates_invariants_and_tracks_entries
