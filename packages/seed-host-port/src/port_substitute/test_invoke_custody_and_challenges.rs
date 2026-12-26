//! Unit tests for `PinCustody` quota/LRU/sharing, `FinalizeCustody`/`CompensateCustody` sagas, and `InspectArchive`.

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, MerkleCodecKind,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, PieceGeometryConstructorParamsOverrides,
    PieceGeometryProductOverrides, PieceGeometryViewOverrides, build_addressable_extent,
    build_piece_geometry, build_piece_geometry_product, build_piece_geometry_view,
};
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorViewOverrides, MerkleStreamLocatorViewOverrides,
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorPayloadView,
    SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorTargetView,
    SwarmLocatorViewOverrides, build_bit_torrent_v1_locator_view, build_merkle_stream_locator_view,
    build_swarm_locator_product, build_swarm_locator_view,
};

use crate::call::{
    MaterializeMerkleFixtureParams, MaterializeMerkleFixturePayload,
    build_structural_seed_host_merkle_fixture,
};
use crate::declaration::{
    SeedHostCapacityQuotaOverrides, SeedHostCustodyAuditStatus, SeedHostCustodyState,
    SeedHostEvictionPolicy, SeedHostFinalityMode, SeedHostHoldingKind, SeedHostIdentifier,
    SeedHostInputOverrides, SeedHostInspectArchiveRequestOverrides, SeedHostInvocationEnvelope,
    SeedHostObjectRole, SeedHostOperationKind, SeedHostOperationPayload, SeedHostOutputPayload,
    SeedHostPinCustodyRequestOverrides, SeedHostPlanParamsOverrides, SeedHostQuotaMode,
    SeedHostSettlementRequestOverrides, SeedHostSingleUseTicketOverrides,
    SeedHostSingleUseTicketPayload, build_seed_host_capacity_quota, build_seed_host_input,
    build_seed_host_inspect_archive_request, build_seed_host_pin_custody_request,
    build_seed_host_plan_params, build_seed_host_settlement_request,
    build_seed_host_single_use_ticket,
};
use crate::error::{
    SeedHostError, SeedHostErrorParams, SeedHostInfallibleCause, SeedHostRecoverableValueRefusal,
};
use crate::port::{ISeedHostPort, SeedHostPortParams, SeedHostPortPayload};

use super::mock::build_seed_host_port_substitute;
use super::test::block_on_ready;

/// Covers: SW-05@v3, BRANCH-INVOKE-PIN-CUSTODY-QUOTA-OR-METADATA-REFUSED@v3, BRANCH-INVOKE-PIN-CUSTODY-COMMITTED-OR-PROVISIONAL@v3, BRANCH-INVOKE-FINALIZE-AND-COMPENSATE-SAGA-SETTLEMENT@v3, BRANCH-INVOKE-INSPECT-ARCHIVE-VISIBLE-SNAPSHOT@v3
/// Contract: PinCustody shares one stored byte copy across multi-homed locators, upgrades retention monotonically, evicts voluntary LRU or refuses over-quota with ticket recovery, hides Provisional holdings from InspectArchive, and settles via FinalizeCustody and CompensateCustody.
/// Arrange: a default Owned SeedHostPortSubstitute, an 8_192-byte BoundedBytes quota, three 4_096-byte ciphertext fixtures, BitTorrentV1 and MerkleStreamNative locators, and a PresenceConfirmationNonce ticket.
/// Act: pin f1 Voluntary and f2 Obligated, re-pin f2 with a MerkleStreamNative locator, attempt over-quota f3 under RefuseOverQuota, pin f3 Compensable under EvictVoluntaryLru, inspect archive, compensate f3, re-pin f3 Compensable, and finalize f3.
/// Assert: multi-homed re-pin keeps total_held_bytes == 8_192 and Obligated retention, over-quota refusal equals exact CapacityQuotaExceeded with recovered ticket, Provisional f3 is hidden while multi-homed f2 reports 2 locators in InspectArchive, CompensateCustody reclaims 4_096 bytes, and FinalizeCustody transitions f3 to VerifiedSeeding with LocalOutboard.
#[test]
fn pin_quota_eviction_multi_homed_sharing_and_saga_settlement_enforce_invariants() {
    // Arrange
    let sub = build_seed_host_port_substitute(Default::default());
    let f1 = build_structural_seed_host_merkle_fixture(
        MaterializeMerkleFixtureParams {
            object_role: SeedHostObjectRole::Ciphertext,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            merkle_codec_kind: MerkleCodecKind::FieldFrame,
            challenged_leaf_index: 0,
        },
        MaterializeMerkleFixturePayload {
            object_bytes: vec![0x11_u8; 4_096],
            challenge_nonce: [0x11_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
        },
    )
    .expect("valid structural fixture f1");
    let f2 = build_structural_seed_host_merkle_fixture(
        MaterializeMerkleFixtureParams {
            object_role: SeedHostObjectRole::Ciphertext,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            merkle_codec_kind: MerkleCodecKind::FieldFrame,
            challenged_leaf_index: 0,
        },
        MaterializeMerkleFixturePayload {
            object_bytes: vec![0x12_u8; 4_096],
            challenge_nonce: [0x12_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
        },
    )
    .expect("valid structural fixture f2");
    let f3 = build_structural_seed_host_merkle_fixture(
        MaterializeMerkleFixtureParams {
            object_role: SeedHostObjectRole::Ciphertext,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            merkle_codec_kind: MerkleCodecKind::FieldFrame,
            challenged_leaf_index: 0,
        },
        MaterializeMerkleFixturePayload {
            object_bytes: vec![0x13_u8; 4_096],
            challenge_nonce: [0x13_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
        },
    )
    .expect("valid structural fixture f3");
    let quota_8k = build_seed_host_capacity_quota(SeedHostCapacityQuotaOverrides {
        mode: Some(SeedHostQuotaMode::BoundedBytes),
        max_bytes: Some(Some(8_192)),
    });
    let geom_4k = build_piece_geometry_product(PieceGeometryProductOverrides {
        view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
            geometry: Some(build_piece_geometry(
                PieceGeometryConstructorParamsOverrides {
                    addressable_extent: Some(build_addressable_extent(
                        AddressableExtentConstructorParamsOverrides {
                            total_bytes: Some(4_096),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
        })),
        ..Default::default()
    });
    let loc_f1 = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::BitTorrentV1RootOnly {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        }),
        view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
            target: Some(SwarmLocatorTargetView::RootOnly {
                object_root: f1.root,
            }),
            addressing: Some(SwarmLocatorPayloadView::BitTorrentV1(
                build_bit_torrent_v1_locator_view(BitTorrentV1LocatorViewOverrides {
                    btih: Some([0x21_u8; BTIH_V1_BYTE_LENGTH]),
                    magnet_uri: None,
                }),
            )),
        })),
    });
    let loc_f2_btih = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::BitTorrentV1RootOnly {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        }),
        view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
            target: Some(SwarmLocatorTargetView::RootOnly {
                object_root: f2.root,
            }),
            addressing: Some(SwarmLocatorPayloadView::BitTorrentV1(
                build_bit_torrent_v1_locator_view(BitTorrentV1LocatorViewOverrides {
                    btih: Some([0x22_u8; BTIH_V1_BYTE_LENGTH]),
                    magnet_uri: None,
                }),
            )),
        })),
    });
    let loc_f2_native =
        build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
            form: Some(SwarmLocatorForm::MerkleStreamRootOnly {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::FieldFrame,
            }),
            view: Some(build_swarm_locator_view(SwarmLocatorViewOverrides {
                target: Some(SwarmLocatorTargetView::RootOnly {
                    object_root: f2.root,
                }),
                addressing: Some(SwarmLocatorPayloadView::MerkleStreamNative(
                    build_merkle_stream_locator_view(MerkleStreamLocatorViewOverrides {
                        relay_hint_uri: Some(None),
                    }),
                )),
            })),
        });
    let vol_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        holding_kind: Some(Some(SeedHostHoldingKind::Voluntary)),
        requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
        capacity_quota: Some(quota_8k),
        eviction_policy: Some(SeedHostEvictionPolicy::EvictVoluntaryLru),
        ..Default::default()
    });
    let ob_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        holding_kind: Some(Some(SeedHostHoldingKind::Obligated)),
        requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
        capacity_quota: Some(quota_8k),
        eviction_policy: Some(SeedHostEvictionPolicy::EvictVoluntaryLru),
        ..Default::default()
    });
    let multi_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        holding_kind: Some(Some(SeedHostHoldingKind::Voluntary)),
        requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
        capacity_quota: Some(quota_8k),
        eviction_policy: Some(SeedHostEvictionPolicy::RefuseOverQuota),
        ..Default::default()
    });
    let refuse_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        holding_kind: Some(Some(SeedHostHoldingKind::Obligated)),
        requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
        capacity_quota: Some(quota_8k),
        eviction_policy: Some(SeedHostEvictionPolicy::RefuseOverQuota),
        ..Default::default()
    });
    let comp_pin_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        holding_kind: Some(Some(SeedHostHoldingKind::Obligated)),
        requested_finality: Some(Some(SeedHostFinalityMode::Compensable)),
        capacity_quota: Some(quota_8k),
        eviction_policy: Some(SeedHostEvictionPolicy::EvictVoluntaryLru),
        ..Default::default()
    });
    let inspect_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::InspectArchive),
        ..Default::default()
    });
    let comp_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::CompensateCustody),
        ..Default::default()
    });
    let fin_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::FinalizeCustody),
        ..Default::default()
    });
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let submitted_ticket = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(nonce_form),
                material: Some(SingleUseMaterial::Public(vec![0x91_u8; 32])),
            }),
        )),
    });
    let expected_ticket_for_err =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
            payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(nonce_form),
                    material: Some(SingleUseMaterial::Public(vec![0x91_u8; 32])),
                }),
            )),
        });
    let expected_ticket = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(nonce_form),
                material: Some(SingleUseMaterial::Public(vec![0x91_u8; 32])),
            }),
        )),
    });
    let expected_quota_err = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::PinCustody),
        cause: SeedHostInfallibleCause::RecoverableValueRefusal {
            member_id: Some(SeedHostIdentifier::Owned),
            refusal: SeedHostRecoverableValueRefusal::CapacityQuotaExceeded {
                quota: quota_8k,
                obligated_bytes: 4_096,
                voluntary_bytes: 4_096,
                requested_additional_bytes: 4_096,
            },
            unconsumed_single_use_ticket: Some(expected_ticket_for_err),
        },
    });

    // Act
    let out1 = block_on_ready(sub.invoke(
        SeedHostPortParams {
            plan_params: vol_plan,
        },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([20_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([20_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::PinCustody(
                        build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                            target_root: Some(f1.target_root),
                            deployment_id: Some(None),
                            piece_geometry: Some(Some(geom_4k.clone())),
                            outboard: Some(Some(f1.outboard)),
                            verified_slices: Some(f1.verified_slices),
                            holding_kind: Some(SeedHostHoldingKind::Voluntary),
                            locators: Some(vec![loc_f1]),
                            single_use_ticket: Some(None),
                            ..Default::default()
                        }),
                    )),
                },
            )),
        },
    ))
    .expect("voluntary pin f1 succeeds");
    let out2 = block_on_ready(sub.invoke(
        SeedHostPortParams {
            plan_params: ob_plan,
        },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([21_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([21_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::PinCustody(
                        build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                            target_root: Some(f2.target_root.clone()),
                            deployment_id: Some(None),
                            piece_geometry: Some(Some(geom_4k.clone())),
                            outboard: Some(Some(f2.outboard.clone())),
                            verified_slices: Some(f2.verified_slices.clone()),
                            holding_kind: Some(SeedHostHoldingKind::Obligated),
                            locators: Some(vec![loc_f2_btih]),
                            single_use_ticket: Some(None),
                            ..Default::default()
                        }),
                    )),
                },
            )),
        },
    ))
    .expect("obligated pin f2 succeeds");
    let out2_multi = block_on_ready(sub.invoke(
        SeedHostPortParams {
            plan_params: multi_plan,
        },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([22_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::PinCustody(
                        build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                            target_root: Some(f2.target_root.clone()),
                            deployment_id: Some(None),
                            piece_geometry: Some(Some(geom_4k.clone())),
                            outboard: Some(Some(f2.outboard)),
                            verified_slices: Some(f2.verified_slices),
                            holding_kind: Some(SeedHostHoldingKind::Voluntary),
                            locators: Some(vec![loc_f2_native]),
                            single_use_ticket: Some(None),
                            ..Default::default()
                        }),
                    )),
                },
            )),
        },
    ))
    .expect("multi-homed re-pin succeeds without double counting");
    let quota_err = block_on_ready(sub.invoke(
        SeedHostPortParams {
            plan_params: refuse_plan,
        },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([23_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([23_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::PinCustody(
                        build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                            target_root: Some(f3.target_root.clone()),
                            deployment_id: Some(None),
                            piece_geometry: Some(Some(geom_4k.clone())),
                            outboard: Some(Some(f3.outboard.clone())),
                            verified_slices: Some(f3.verified_slices.clone()),
                            holding_kind: Some(SeedHostHoldingKind::Obligated),
                            locators: Some(Vec::new()),
                            single_use_ticket: Some(Some(submitted_ticket)),
                            ..Default::default()
                        }),
                    )),
                },
            )),
        },
    ))
    .expect_err("RefuseOverQuota rejects f3");
    let out3_prov = block_on_ready(sub.invoke(
        SeedHostPortParams {
            plan_params: comp_pin_plan,
        },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([24_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([24_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::PinCustody(
                        build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                            target_root: Some(f3.target_root.clone()),
                            deployment_id: Some(None),
                            piece_geometry: Some(Some(geom_4k.clone())),
                            outboard: Some(Some(f3.outboard.clone())),
                            verified_slices: Some(f3.verified_slices.clone()),
                            holding_kind: Some(SeedHostHoldingKind::Obligated),
                            locators: Some(Vec::new()),
                            single_use_ticket: Some(None),
                            ..Default::default()
                        }),
                    )),
                },
            )),
        },
    ))
    .expect("EvictVoluntaryLru evicts f1 and pins provisional f3");
    let arch = block_on_ready(sub.invoke(
        SeedHostPortParams {
            plan_params: inspect_plan,
        },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([25_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([25_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::InspectArchive(
                        build_seed_host_inspect_archive_request(
                            SeedHostInspectArchiveRequestOverrides::default(),
                        ),
                    )),
                },
            )),
        },
    ))
    .expect("inspect succeeds");
    let comp_out = block_on_ready(sub.invoke(
        SeedHostPortParams {
            plan_params: comp_plan,
        },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([26_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([26_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::Settlement(
                        build_seed_host_settlement_request(SeedHostSettlementRequestOverrides {
                            operation: Some(SeedHostOperationKind::CompensateCustody),
                            object_role: Some(SeedHostObjectRole::Ciphertext),
                            target_root: Some(f3.target_root.clone()),
                        }),
                    )),
                },
            )),
        },
    ))
    .expect("CompensateCustody succeeds");
    let _ = block_on_ready(sub.invoke(
        SeedHostPortParams {
            plan_params: comp_pin_plan,
        },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([27_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([27_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::PinCustody(
                        build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                            target_root: Some(f3.target_root.clone()),
                            deployment_id: Some(None),
                            piece_geometry: Some(Some(geom_4k)),
                            outboard: Some(Some(f3.outboard)),
                            verified_slices: Some(f3.verified_slices),
                            holding_kind: Some(SeedHostHoldingKind::Obligated),
                            locators: Some(Vec::new()),
                            single_use_ticket: Some(None),
                            ..Default::default()
                        }),
                    )),
                },
            )),
        },
    ))
    .expect("re-pin provisional f3");
    let fin_out = block_on_ready(sub.invoke(
        SeedHostPortParams {
            plan_params: fin_plan,
        },
        SeedHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([28_u8; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([28_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            ),
            lease_context: None,
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::Settlement(
                        build_seed_host_settlement_request(SeedHostSettlementRequestOverrides {
                            operation: Some(SeedHostOperationKind::FinalizeCustody),
                            object_role: Some(SeedHostObjectRole::Ciphertext),
                            target_root: Some(f3.target_root.clone()),
                        }),
                    )),
                },
            )),
        },
    ))
    .expect("FinalizeCustody succeeds");

    // Assert
    assert_eq!(out1.capacity_snapshot().voluntary_bytes(), 4_096);
    assert_eq!(out2.capacity_snapshot().total_held_bytes(), 8_192);
    assert_eq!(out2_multi.capacity_snapshot().total_held_bytes(), 8_192);
    if let SeedHostOutputPayload::CustodyPinned { holding, .. } = out2_multi.payload() {
        assert_eq!(holding.holding_kind(), SeedHostHoldingKind::Obligated);
        assert_eq!(holding.locators().len(), 1);
    } else {
        panic!("expected CustodyPinned");
    }
    assert_eq!(&quota_err, &expected_quota_err);
    assert_eq!(
        quota_err.into_unconsumed_single_use_ticket(),
        Some(expected_ticket)
    );
    if let SeedHostOutputPayload::CustodyPinned { holding, .. } = out3_prov.payload() {
        assert_eq!(holding.custody_state(), SeedHostCustodyState::Provisional);
    } else {
        panic!("expected CustodyPinned");
    }
    if let SeedHostOutputPayload::ArchiveSnapshot { holdings } = arch.payload() {
        assert_eq!(holdings.len(), 1);
        assert_eq!(holdings[0].object_root(), &f2.target_root);
        assert_eq!(holdings[0].locators().len(), 2);
    } else {
        panic!("expected ArchiveSnapshot");
    }
    assert_eq!(
        comp_out.payload(),
        &SeedHostOutputPayload::CustodyCompensated {
            object_role: SeedHostObjectRole::Ciphertext,
            compensated_root: f3.target_root,
            reclaimed_bytes: 4_096,
        }
    );
    if let SeedHostOutputPayload::CustodyFinalized { holding } = fin_out.payload() {
        assert_eq!(
            holding.custody_state(),
            SeedHostCustodyState::VerifiedSeeding
        );
        assert_eq!(
            holding.audit_status(),
            Some(SeedHostCustodyAuditStatus::LocalOutboard)
        );
    } else {
        panic!("expected CustodyFinalized");
    }
} // pin_quota_eviction_multi_homed_sharing_and_saga_settlement_enforce_invariants
