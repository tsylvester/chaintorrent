//! Unit tests for `<OwnedSeedHostAdapter as ISeedHostPort>::invoke` covering receipt acceptance,
//! decode refusal, clock/deadline expiry, schedule/power pause, inner-port retry/failure, and
//! by-move ticket recovery.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::error::Error;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use clock_port::call::{CallClockDeps, WiredClockMember};
use clock_port::declaration::ClockIdentifier;
use clock_port::error::ClockError;
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, ClockSubstituteFault,
    ClockSubstituteServiceState, build_clock_port_substitute,
};
use filesystem_port::declaration::FilesystemIdentifier;
use filesystem_port::error::FilesystemError;
use filesystem_port::port_substitute::{
    FilesystemPortSubstituteConstructorParamsOverrides, FilesystemSubstituteState,
    build_filesystem_port_substitute,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdView, SingleUseDeploymentId,
    SingleUseDeploymentIdConstructorParams,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::piece_geometry::{
    AddressableExtent, AddressableExtentConstructorParams, CounterLayout,
    EncodePieceGeometryParams, ExtentWireWidth, MIN_PIECE_SIZE_BYTES, PieceGeometry,
    PieceGeometryConstructorParams, PieceGeometryForm, PieceGeometryProduct, PieceGeometryView,
    PieceGroupSize, PieceGroupSizeConstructorParams, PieceSize, PieceSizeConstructorParams,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
use seed_host_port::call::{
    MaterializeMerkleFixtureParams, MaterializeMerkleFixturePayload,
    build_structural_seed_host_merkle_fixture,
};
use seed_host_port::declaration::{
    ObjectSeedingDirective, SeedHostCapacityQuota, SeedHostCapacityQuotaConstructorParams,
    SeedHostDeclarationError, SeedHostEvictionPolicy, SeedHostFinalityMode, SeedHostHoldingKind,
    SeedHostIdentifier, SeedHostInput, SeedHostInputConstructorParams, SeedHostInputSlot,
    SeedHostInvocationEnvelope, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostOperationPayload, SeedHostPinCustodyRequest,
    SeedHostPinCustodyRequestConstructorParams, SeedHostPlanParams,
    SeedHostPlanParamsConstructorParams, SeedHostQuotaMode, SeedHostSingleUseTicket,
    SeedHostSingleUseTicketConstructorParams, SeedHostSingleUseTicketPayload,
    VoluntaryHoldingPolicy,
};
use seed_host_port::error::{
    SeedHostAnyDispositionRefusal, SeedHostBoundaryError, SeedHostDispositionCustody,
    SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause, SeedHostPreEffectDisposition,
    SeedHostRecoverableValueRefusal, SeedHostSlotBoundary,
};
use seed_host_port::port::{ISeedHostPort, SeedHostPortParams, SeedHostPortPayload};

use crate::error::{
    OwnedPauseReason, OwnedScheduleOrPowerPausedErrorParams, OwnedSeedHostError,
    OwnedSeedHostFailureKind,
};
use crate::settings::{OwnedSeedHostSettingsOverrides, build_owned_seed_host_settings};

use super::interface::{
    OwnedFilesystemCollaborator, OwnedHostEnvironmentState, OwnedSeedHostAdapter,
    OwnedSeedHostAdapterConstructorParams,
};
use super::mock::{
    OwnedSeedHostAdapterConstructorParamsOverrides, build_default_ciphertext_fs_declaration,
    build_default_clock_declaration, build_default_digest_secret, build_default_inner_deps,
    build_default_store_namespace, build_default_store_timing_policy,
    build_owned_seed_host_adapter,
};

pub(super) fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..4_096_usize {
        if let Poll::Ready(val) = future.as_mut().poll(&mut cx) {
            return val;
        }
    }
    panic!("deterministic adapter future must complete within 4096 polls");
}

pub(super) fn unbounded_quota() -> SeedHostCapacityQuota {
    SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
        mode: SeedHostQuotaMode::Unbounded,
        max_bytes: None,
    })
    .expect("unbounded quota")
}

pub(super) fn make_plan(
    operation: SeedHostOperationKind,
    object_role: Option<SeedHostObjectRole>,
    holding_kind: Option<SeedHostHoldingKind>,
    capacity_quota: SeedHostCapacityQuota,
    eviction_policy: SeedHostEvictionPolicy,
    requested_finality: Option<SeedHostFinalityMode>,
) -> SeedHostPlanParams {
    let admits_crash_repetition = !matches!(
        operation,
        SeedHostOperationKind::ChallengeCustody | SeedHostOperationKind::InspectArchive
    );
    SeedHostPlanParams::try_new(SeedHostPlanParamsConstructorParams {
        operation,
        object_role,
        commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        merkle_codec_kind: MerkleCodecKind::FieldFrame,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        holding_kind,
        voluntary_policy: VoluntaryHoldingPolicy::OwnClosure,
        capacity_quota,
        eviction_policy,
        requested_finality,
        admits_crash_repetition,
    })
    .expect("valid stage plan")
}

pub(super) fn make_deployment_ticket(fill: u8) -> SeedHostSingleUseTicket {
    let alloc = SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView {
            bytes: [fill; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .expect("valid deployment allocation");
    SeedHostSingleUseTicket::try_new(SeedHostSingleUseTicketConstructorParams {
        payload: SeedHostSingleUseTicketPayload::DeploymentAllocation(alloc),
    })
    .expect("valid deployment ticket")
}

pub(super) fn make_ciphertext_pin_input(
    fill: u8,
    total_bytes: usize,
    holding_kind: SeedHostHoldingKind,
    seeding_directive: ObjectSeedingDirective,
    single_use_ticket: Option<SeedHostSingleUseTicket>,
) -> (
    SeedHostInput,
    seed_host_port::call::SeedHostMerkleObjectFixture,
) {
    let fixture = build_structural_seed_host_merkle_fixture(
        MaterializeMerkleFixtureParams {
            object_role: SeedHostObjectRole::Ciphertext,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            merkle_codec_kind: MerkleCodecKind::FieldFrame,
            challenged_leaf_index: 0,
        },
        MaterializeMerkleFixturePayload {
            object_bytes: vec![fill; total_bytes],
            challenge_nonce: [0x77_u8; 32],
        },
    )
    .expect("structural merkle fixture");
    let geom_form = PieceGeometryForm::FieldFrame {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::SixtyFour,
    };
    let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size: PieceSize::try_new(PieceSizeConstructorParams {
            bytes: MIN_PIECE_SIZE_BYTES,
        })
        .expect("piece size"),
        piece_group_size: PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
            bytes: MIN_PIECE_SIZE_BYTES,
        })
        .expect("piece group size"),
        addressable_extent: AddressableExtent::try_new(AddressableExtentConstructorParams {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            total_bytes: u128::try_from(total_bytes).expect("usize fits u128"),
        })
        .expect("addressable extent"),
    })
    .expect("piece geometry");
    let piece_geometry = PieceGeometryProduct::encode(EncodePieceGeometryParams {
        form: geom_form,
        view: PieceGeometryView { geometry },
    })
    .expect("encoded geometry");
    let req = SeedHostPinCustodyRequest::try_new(SeedHostPinCustodyRequestConstructorParams {
        object_role: SeedHostObjectRole::Ciphertext,
        target_root: fixture.target_root.clone(),
        deployment_id: None,
        parameter_set_digest: None,
        piece_geometry: Some(piece_geometry),
        outboard: Some(fixture.outboard.clone()),
        verified_slices: fixture.verified_slices.clone(),
        locators: Vec::new(),
        holding_kind,
        seeding_directive,
        single_use_ticket,
    })
    .expect("valid pin request");
    let input = SeedHostInput::try_new(SeedHostInputConstructorParams {
        payload: SeedHostOperationPayload::PinCustody(req),
    })
    .expect("valid pin input");
    (input, fixture)
}

// Covers: SW-03@v2, ST-06, XA-04@v4, BRANCH-INVOKE-RECEIPT-ACCEPTANCE-REFUSED, BRANCH-INVOKE-SCHEDULE-OR-POWER-PAUSED
// Contract: ResumeByKey on InspectArchive is refused pre-effect by receipt acceptance, and PinCustody on battery power is refused with ScheduleOrPowerPaused(OnBatteryPower) while recovering the move-only ticket intact.
// Arrange: an OwnedSeedHostAdapter on battery power with pause_on_battery enabled, an InspectArchive ResumeByKey payload, and a PinCustody Fresh payload carrying a DeploymentAllocation ticket.
// Act: invoke InspectArchive(ResumeByKey) and PinCustody(Fresh) with ticket.
// Assert: InspectArchive refuses with ValueRefusal; PinCustody refuses with PreEffectFailure, downcasts to OwnedSeedHostError::ScheduleOrPowerPaused(OnBatteryPower), and returns the exact ticket intact by move.
#[test]
fn invoke_refuses_readonly_resume_and_battery_pause_with_ticket_recovery() {
    // Arrange
    let adapter = build_owned_seed_host_adapter(OwnedSeedHostAdapterConstructorParamsOverrides {
        initial_environment: Some(OwnedHostEnvironmentState {
            on_battery: true,
            metered_network: false,
        }),
        ..OwnedSeedHostAdapterConstructorParamsOverrides::default()
    });
    let key_1 = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x11_u8; 32]),
        stage_identity_digest: Some([0x21_u8; 64]),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let key_2 = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x12_u8; 32]),
        stage_identity_digest: Some([0x22_u8; 64]),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let inspect_plan = make_plan(
        SeedHostOperationKind::InspectArchive,
        None,
        None,
        unbounded_quota(),
        SeedHostEvictionPolicy::EvictVoluntaryLru,
        None,
    );
    let pin_plan = make_plan(
        SeedHostOperationKind::PinCustody,
        Some(SeedHostObjectRole::Ciphertext),
        Some(SeedHostHoldingKind::Obligated),
        unbounded_quota(),
        SeedHostEvictionPolicy::EvictVoluntaryLru,
        Some(SeedHostFinalityMode::Resumable),
    );
    let expected_ticket = make_deployment_ticket(0x33_u8);
    let (pin_input, _) = make_ciphertext_pin_input(
        0x44_u8,
        4_096,
        SeedHostHoldingKind::Obligated,
        ObjectSeedingDirective::Seed,
        Some(make_deployment_ticket(0x33_u8)),
    );

    // Act
    let resume_err = poll_ready(adapter.invoke(
        SeedHostPortParams {
            plan_params: inspect_plan,
        },
        SeedHostPortPayload {
            idempotency_key: key_1,
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::ResumeByKey,
        },
    ))
    .expect_err("ResumeByKey on InspectArchive must fail");
    let pause_err = poll_ready(adapter.invoke(
        SeedHostPortParams {
            plan_params: pin_plan,
        },
        SeedHostPortPayload {
            idempotency_key: key_2,
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(pin_input),
        },
    ))
    .expect_err("battery pause must refuse PinCustody");

    // Assert
    let expected_resume_err = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::InspectArchive),
        cause: SeedHostInfallibleCause::RecoverableValueRefusal {
            member_id: Some(SeedHostIdentifier::Owned),
            refusal: SeedHostRecoverableValueRefusal::InputReceiptForm {
                slot: SeedHostInputSlot::TargetRoot,
            },
            unconsumed_single_use_ticket: None,
        },
    });
    assert_eq!(resume_err, expected_resume_err);
    let expected_pause_member =
        OwnedSeedHostError::from_schedule_or_power_paused(OwnedScheduleOrPowerPausedErrorParams {
            operation: Some(SeedHostOperationKind::PinCustody),
            reason: OwnedPauseReason::OnBatteryPower,
            unconsumed_single_use_ticket: None,
        });
    let expected_pause_outer =
        OwnedSeedHostError::from_schedule_or_power_paused(OwnedScheduleOrPowerPausedErrorParams {
            operation: Some(SeedHostOperationKind::PinCustody),
            reason: OwnedPauseReason::OnBatteryPower,
            unconsumed_single_use_ticket: Some(make_deployment_ticket(0x33_u8)),
        })
        .into_seed_host_error();
    assert_eq!(pause_err, expected_pause_outer);
    assert_eq!(
        pause_err.downcast_member_source::<OwnedSeedHostError>(),
        Some(&expected_pause_member)
    );
    assert_eq!(
        pause_err.into_unconsumed_single_use_ticket(),
        Some(expected_ticket)
    );
}

// Covers: SW-03@v2, XA-04@v4, XA-10@v3, BRANCH-INVOKE-CLOCK-OR-DEADLINE-EXPIRED, BRANCH-INVOKE-DECODE-OR-FINGERPRINT-REFUSED
// Contract: Clock SourceUnavailable wraps ClockError unchanged with ticket recovery, and mismatched outboard root refuses pre-effect with BoundaryValidation while returning the ticket intact.
// Arrange: an adapter with a fault-latched ClockPortSubstitute (SourceUnavailable) and a healthy adapter fed a PinCustody request whose outboard root disagrees with target_root.
// Act: invoke both adapters.
// Assert: clock failure downcasts to OwnedSeedHostError::ClockDependency -> ClockError with ticket recovered; mismatched outboard refuses with ValueRefusal + BoundaryValidation with ticket recovered.
#[test]
fn invoke_handles_clock_fault_and_decode_mismatch_with_ticket_recovery() {
    // Arrange
    let clock_decl = build_default_clock_declaration();
    let faulty_clock = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(clock_decl.clone()),
        initial_service_state: Some(ClockSubstituteServiceState::FaultLatch(
            ClockSubstituteFault::SourceUnavailable,
        )),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let mut inner_faulty_clock = build_default_inner_deps();
    inner_faulty_clock.clock_deps = Arc::new(CallClockDeps {
        members: BTreeMap::from([(
            ClockIdentifier::OsClock,
            WiredClockMember {
                declaration: clock_decl,
                port: Box::new(faulty_clock),
            },
        )]),
    });
    let clock_adapter = OwnedSeedHostAdapter::try_new(OwnedSeedHostAdapterConstructorParams {
        settings: build_owned_seed_host_settings(OwnedSeedHostSettingsOverrides::default()),
        inner_deps: inner_faulty_clock,
        digest_secret: build_default_digest_secret(),
        store_namespace: build_default_store_namespace(),
        store_timing_policy: build_default_store_timing_policy(),
        initial_environment: OwnedHostEnvironmentState {
            on_battery: false,
            metered_network: false,
        },
    })
    .expect("construct clock-fault adapter");
    let healthy_adapter = build_owned_seed_host_adapter(Default::default());
    let pin_plan = make_plan(
        SeedHostOperationKind::PinCustody,
        Some(SeedHostObjectRole::Ciphertext),
        Some(SeedHostHoldingKind::Obligated),
        unbounded_quota(),
        SeedHostEvictionPolicy::EvictVoluntaryLru,
        Some(SeedHostFinalityMode::Resumable),
    );
    let (clock_input, f1) = make_ciphertext_pin_input(
        0x51_u8,
        4_096,
        SeedHostHoldingKind::Obligated,
        ObjectSeedingDirective::Seed,
        Some(make_deployment_ticket(0x61_u8)),
    );
    let (_, f2) = make_ciphertext_pin_input(
        0x52_u8,
        4_096,
        SeedHostHoldingKind::Obligated,
        ObjectSeedingDirective::Seed,
        None,
    );
    let geom_form = PieceGeometryForm::FieldFrame {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::SixtyFour,
    };
    let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size: PieceSize::try_new(PieceSizeConstructorParams {
            bytes: MIN_PIECE_SIZE_BYTES,
        })
        .expect("piece size"),
        piece_group_size: PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
            bytes: MIN_PIECE_SIZE_BYTES,
        })
        .expect("group size"),
        addressable_extent: AddressableExtent::try_new(AddressableExtentConstructorParams {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            total_bytes: 4_096,
        })
        .expect("extent"),
    })
    .expect("geom");
    let bad_pin_req =
        SeedHostPinCustodyRequest::try_new(SeedHostPinCustodyRequestConstructorParams {
            object_role: SeedHostObjectRole::Ciphertext,
            target_root: f1.target_root,
            deployment_id: None,
            parameter_set_digest: None,
            piece_geometry: Some(
                PieceGeometryProduct::encode(EncodePieceGeometryParams {
                    form: geom_form,
                    view: PieceGeometryView { geometry },
                })
                .expect("encoded"),
            ),
            outboard: Some(f2.outboard),
            verified_slices: Vec::new(),
            locators: Vec::new(),
            holding_kind: SeedHostHoldingKind::Obligated,
            seeding_directive: ObjectSeedingDirective::Seed,
            single_use_ticket: Some(make_deployment_ticket(0x62_u8)),
        })
        .expect("mismatched outboard request");
    let bad_pin_input = SeedHostInput::try_new(SeedHostInputConstructorParams {
        payload: SeedHostOperationPayload::PinCustody(bad_pin_req),
    })
    .expect("input");

    // Act
    let clock_err = poll_ready(clock_adapter.invoke(
        SeedHostPortParams {
            plan_params: pin_plan,
        },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    stage_identity_digest: Some([0x31_u8; 64]),
                    ..StageIdempotencyKeyConstructorParamsOverrides::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(clock_input),
        },
    ))
    .expect_err("faulty clock must fail");
    let bad_ob_err = poll_ready(healthy_adapter.invoke(
        SeedHostPortParams {
            plan_params: pin_plan,
        },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    stage_identity_digest: Some([0x32_u8; 64]),
                    ..StageIdempotencyKeyConstructorParamsOverrides::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(bad_pin_input),
        },
    ))
    .expect_err("mismatched outboard root must fail");

    // Assert
    let owned_clock = clock_err
        .downcast_member_source::<OwnedSeedHostError>()
        .expect("OwnedSeedHostError");
    assert_eq!(
        owned_clock.kind(),
        OwnedSeedHostFailureKind::ClockDependency
    );
    assert!(
        owned_clock
            .source()
            .and_then(|s| s.downcast_ref::<ClockError>())
            .is_some()
    );
    assert_eq!(
        clock_err.into_unconsumed_single_use_ticket(),
        Some(make_deployment_ticket(0x61_u8))
    );
    let expected_bad_ob_err = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::PinCustody),
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(SeedHostIdentifier::Owned),
            refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                slot: Some(SeedHostSlotBoundary::Input(SeedHostInputSlot::Outboard)),
                source: Box::new(SeedHostBoundaryError::Declaration(
                    SeedHostDeclarationError::ZeroDeduplicationIdentity,
                )),
            },
            custody: SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                unconsumed_single_use_ticket: Some(make_deployment_ticket(0x62_u8)),
            },
        },
    });
    assert_eq!(bad_ob_err, expected_bad_ob_err);
    assert_eq!(
        bad_ob_err.into_unconsumed_single_use_ticket(),
        Some(make_deployment_ticket(0x62_u8))
    );
}

// Covers: SW-03@v2, XA-04@v4, XA-10@v3, BRANCH-INVOKE-INNER-PORT-RETRY-OR-FAILURE
// Contract: when inner filesystem-port returns PreEffectFailure persistently, the adapter retries via wait_clock_retry within deadline and preserves FilesystemError unchanged via Error::source.
// Arrange: an OwnedSeedHostAdapter wired with FilesystemPortSubstitute in PreEffectUnavailable state.
// Act: invoke PinCustody with a Fresh input.
// Assert: returns Err with OwnedSeedHostFailureKind::FilesystemDependency and Error::source downcasting to FilesystemError.
#[test]
fn invoke_retries_and_preserves_inner_filesystem_error_source() {
    // Arrange
    let fs_decl = build_default_ciphertext_fs_declaration();
    let faulty_fs =
        build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
            declaration: Some(fs_decl.clone()),
            initial_state: Some(FilesystemSubstituteState::PreEffectIoUnavailable),
            ..FilesystemPortSubstituteConstructorParamsOverrides::default()
        });
    let mut inner = build_default_inner_deps();
    inner.filesystem = OwnedFilesystemCollaborator {
        identifier: FilesystemIdentifier::Os,
        declaration: fs_decl,
        port: Arc::new(faulty_fs),
    };
    let adapter = OwnedSeedHostAdapter::try_new(OwnedSeedHostAdapterConstructorParams {
        settings: build_owned_seed_host_settings(OwnedSeedHostSettingsOverrides::default()),
        inner_deps: inner,
        digest_secret: build_default_digest_secret(),
        store_namespace: build_default_store_namespace(),
        store_timing_policy: build_default_store_timing_policy(),
        initial_environment: OwnedHostEnvironmentState {
            on_battery: false,
            metered_network: false,
        },
    })
    .expect("construct fs-fault adapter");
    let pin_plan = make_plan(
        SeedHostOperationKind::PinCustody,
        Some(SeedHostObjectRole::Ciphertext),
        Some(SeedHostHoldingKind::Obligated),
        unbounded_quota(),
        SeedHostEvictionPolicy::EvictVoluntaryLru,
        Some(SeedHostFinalityMode::Resumable),
    );
    let (pin_input, _) = make_ciphertext_pin_input(
        0x81_u8,
        4_096,
        SeedHostHoldingKind::Obligated,
        ObjectSeedingDirective::Seed,
        Some(make_deployment_ticket(0x82_u8)),
    );

    // Act
    let err = poll_ready(adapter.invoke(
        SeedHostPortParams {
            plan_params: pin_plan,
        },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    stage_identity_digest: Some([0x83_u8; 64]),
                    ..StageIdempotencyKeyConstructorParamsOverrides::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(pin_input),
        },
    ))
    .expect_err("faulty filesystem must fail after retries");

    // Assert
    let owned_err = err
        .downcast_member_source::<OwnedSeedHostError>()
        .expect("OwnedSeedHostError");
    assert_eq!(
        owned_err.kind(),
        OwnedSeedHostFailureKind::FilesystemDependency
    );
    assert!(
        owned_err
            .source()
            .and_then(|s| s.downcast_ref::<FilesystemError>())
            .is_some()
    );
    assert_eq!(
        err.into_unconsumed_single_use_ticket(),
        Some(make_deployment_ticket(0x82_u8))
    );
}
