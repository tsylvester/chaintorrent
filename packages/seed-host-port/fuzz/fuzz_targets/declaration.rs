//! Coverage-guided `libfuzzer-sys` fuzz target for `seed_host_port::declaration` untrusted boundary intakes and product receipt decoders (`SW-03`, `SW-04`, `SW-05`, `SW-07`, `PR-05`).

#![no_main]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, arb_malformed_deployment_id, arb_malformed_single_use_deployment_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm, MerkleRootForm,
    MerkleVerifiedSliceForm, arb_malformed_merkle_custody_challenge_product,
    arb_malformed_merkle_root_product, arb_malformed_merkle_verified_slice_product,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, MalformedPieceGeometryStrategyParams, PieceGeometryForm,
    arb_malformed_piece_geometry_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProductConstructorParamsOverrides,
    arb_malformed_swarm_locator_product_for_form, build_swarm_locator_product,
};
use seed_host_port::declaration::{
    ObjectSeedingDirective, SEED_HOST_DEDUPLICATION_ID_BYTES, SeedHostCapacityQuota,
    SeedHostCapacityQuotaConstructorParams, SeedHostCapacitySnapshot,
    SeedHostCapacitySnapshotConstructorParamsOverrides, SeedHostCrashRepetitionBehavior,
    SeedHostCustodyAuditStatus, SeedHostCustodyState, SeedHostDeduplicationIdentity,
    SeedHostDeduplicationIdentityConstructorParams, SeedHostDomain, SeedHostEvictionPolicy,
    SeedHostFinalityMode, SeedHostFingerprintParamsOverrides, SeedHostHoldingKind,
    SeedHostHoldingRecord, SeedHostHoldingRecordConstructorParamsOverrides, SeedHostIdentifier,
    SeedHostInnerFamilyKind, SeedHostInputOverrides, SeedHostInputSlot,
    SeedHostInspectArchiveRequestOverrides, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostOperationPayload, SeedHostOutputSlot, SeedHostPinCustodyRequest,
    SeedHostPinCustodyRequestConstructorParamsOverrides, SeedHostQuotaAdditionParams,
    SeedHostQuotaMode, SeedHostSettlementRequestOverrides, SeedHostSingleUseTicket,
    SeedHostSingleUseTicketConstructorParamsOverrides, SeedHostSingleUseTicketOverrides,
    SeedHostSingleUseTicketPayload, VoluntaryHoldingPolicy,
    build_seed_host_capacity_snapshot_constructor_params, build_seed_host_fingerprint_params,
    build_seed_host_holding_record_constructor_params, build_seed_host_input,
    build_seed_host_inspect_archive_request,
    build_seed_host_pin_custody_request_constructor_params, build_seed_host_settlement_request,
    build_seed_host_single_use_ticket, build_seed_host_single_use_ticket_constructor_params,
};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x6D_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn read_fixed_array<const N: usize>(data: &[u8], offset: usize) -> [u8; N] {
    let mut out = [0_u8; N];
    if let Some(slice) = data.get(offset..) {
        let copy_len = slice.len().min(N);
        out[..copy_len].copy_from_slice(&slice[..copy_len]);
    }
    out
}

macro_rules! check_closed_wire_codes {
    ($byte:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(variant) = $ty::try_from_wire_code($byte) {
                assert_eq!(variant.wire_code(), $byte);
                assert_eq!($ty::try_from($byte), Ok(variant));
            }
        )*
    };
}

macro_rules! check_closed_names {
    ($text:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(variant) = $ty::try_from_name($text) {
                assert_eq!(variant.name(), $text);
                assert_eq!($ty::try_from($text), Ok(variant));
            }
        )*
    };
}

fn exercise_boundary_identifiers_and_quotas(data: &[u8]) {
    for &byte in data.iter().take(16) {
        check_closed_wire_codes!(
            byte,
            [
                SeedHostDomain,
                SeedHostIdentifier,
                SeedHostHoldingKind,
                VoluntaryHoldingPolicy,
                ObjectSeedingDirective,
                SeedHostQuotaMode,
                SeedHostEvictionPolicy,
                SeedHostObjectRole,
                SeedHostCustodyState,
                SeedHostCustodyAuditStatus,
                SeedHostOperationKind,
                SeedHostFinalityMode,
                SeedHostCrashRepetitionBehavior,
                SeedHostInnerFamilyKind,
                SeedHostInputSlot,
                SeedHostOutputSlot,
            ]
        );
    }

    if let Ok(text) = std::str::from_utf8(data) {
        check_closed_names!(
            text,
            [
                SeedHostDomain,
                SeedHostIdentifier,
                SeedHostHoldingKind,
                VoluntaryHoldingPolicy,
                ObjectSeedingDirective,
                SeedHostQuotaMode,
                SeedHostEvictionPolicy,
                SeedHostObjectRole,
                SeedHostCustodyState,
                SeedHostCustodyAuditStatus,
                SeedHostOperationKind,
                SeedHostFinalityMode,
                SeedHostCrashRepetitionBehavior,
                SeedHostInnerFamilyKind,
                SeedHostInputSlot,
                SeedHostOutputSlot,
            ]
        );
    }

    let mode = if data.first().copied().unwrap_or(0) & 1 == 0 {
        SeedHostQuotaMode::Unbounded
    } else {
        SeedHostQuotaMode::BoundedBytes
    };
    let raw_limit = u64::from_le_bytes(read_fixed_array::<8>(data, 1));
    let max_bytes = if data.get(9).copied().unwrap_or(0) & 1 == 0 {
        None
    } else {
        Some(raw_limit)
    };
    if let Ok(quota) =
        SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams { mode, max_bytes })
    {
        let cur = u64::from_le_bytes(read_fixed_array::<8>(data, 10));
        let add = u64::from_le_bytes(read_fixed_array::<8>(data, 18));
        let _ = quota.admits_additional_bytes(SeedHostQuotaAdditionParams {
            current_total_bytes: cur,
            additional_bytes: add,
        });
    }

    let ob_bytes = u64::from_le_bytes(read_fixed_array::<8>(data, 2));
    let vol_bytes = u64::from_le_bytes(read_fixed_array::<8>(data, 10));
    let tot_bytes = u64::from_le_bytes(read_fixed_array::<8>(data, 18));
    let _ =
        SeedHostCapacitySnapshot::try_new(build_seed_host_capacity_snapshot_constructor_params(
            SeedHostCapacitySnapshotConstructorParamsOverrides {
                obligated_bytes: Some(ob_bytes),
                voluntary_bytes: Some(vol_bytes),
                total_held_bytes: Some(tot_bytes),
                ..SeedHostCapacitySnapshotConstructorParamsOverrides::default()
            },
        ));

    let dedup_bytes = read_fixed_array::<SEED_HOST_DEDUPLICATION_ID_BYTES>(data, 0);
    let _ =
        SeedHostDeduplicationIdentity::try_new(SeedHostDeduplicationIdentityConstructorParams {
            bytes: dedup_bytes,
        });
}

fn exercise_seeded_malformed_products(data: &[u8], seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let fp_params = build_seed_host_fingerprint_params(
        &stage_key,
        &secret,
        SeedHostFingerprintParamsOverrides {
            digest_key: Some(data.get(..32).unwrap_or(b"fuzz-fallback-key")),
        },
    );

    let geom_form = PieceGeometryForm::FieldFrame {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::SixtyFour,
    };
    if let Ok(tree) = arb_malformed_piece_geometry_product(MalformedPieceGeometryStrategyParams {
        form: geom_form,
    })
    .new_tree(&mut runner)
    {
        let mal_geom = tree.current();
        assert!(
            SeedHostHoldingRecord::try_new(build_seed_host_holding_record_constructor_params(
                SeedHostHoldingRecordConstructorParamsOverrides {
                    piece_geometry: Some(Some(mal_geom.clone())),
                    ..SeedHostHoldingRecordConstructorParamsOverrides::default()
                },
            ))
            .is_err()
        );
        let pin_refusal = SeedHostPinCustodyRequest::try_new(
            build_seed_host_pin_custody_request_constructor_params(
                SeedHostPinCustodyRequestConstructorParamsOverrides {
                    piece_geometry: Some(Some(mal_geom)),
                    single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                        SeedHostSingleUseTicketOverrides::default(),
                    ))),
                    locators: Some(vec![build_swarm_locator_product(
                        SwarmLocatorProductConstructorParamsOverrides {
                            form: Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                codec_kind: SwarmCodecKind::FieldFrame,
                            }),
                            view: None,
                        },
                    )]),
                    ..SeedHostPinCustodyRequestConstructorParamsOverrides::default()
                },
            ),
        )
        .expect_err("malformed PieceGeometryProduct must refuse PinCustody");
        assert!(pin_refusal.into_unconsumed_ticket().is_some());
    }

    if let Ok(tree) =
        arb_malformed_single_use_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64)
            .new_tree(&mut runner)
    {
        if let Ok(ticket) =
            SeedHostSingleUseTicket::try_new(build_seed_host_single_use_ticket_constructor_params(
                SeedHostSingleUseTicketConstructorParamsOverrides {
                    payload: Some(SeedHostSingleUseTicketPayload::DeploymentAllocation(
                        tree.current(),
                    )),
                },
            ))
        {
            let err = ticket
                .commit_for_custody_or_emission(SingleUseCommitParams {
                    mode: SingleUseCommitMode::DurableStoreCustody,
                })
                .expect_err("malformed SingleUseDeploymentId must refuse commit");
            let _recovered = err.into_unconsumed();
        }
    }

    if let Ok(tree) = arb_malformed_merkle_root_product(MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    })
    .new_tree(&mut runner)
    {
        let input = build_seed_host_input(SeedHostInputOverrides {
            payload: Some(SeedHostOperationPayload::Settlement(
                build_seed_host_settlement_request(SeedHostSettlementRequestOverrides {
                    target_root: Some(tree.current()),
                    ..SeedHostSettlementRequestOverrides::default()
                }),
            )),
        });
        assert!(input.compute_input_fingerprint(fp_params).is_err());
    }

    if let Ok(tree) = arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64)
        .new_tree(&mut runner)
    {
        let input = build_seed_host_input(SeedHostInputOverrides {
            payload: Some(SeedHostOperationPayload::InspectArchive(
                build_seed_host_inspect_archive_request(SeedHostInspectArchiveRequestOverrides {
                    deployment_id: Some(Some(tree.current())),
                    ..SeedHostInspectArchiveRequestOverrides::default()
                }),
            )),
        });
        assert!(input.compute_input_fingerprint(fp_params).is_err());
    }

    if let Ok(tree) =
        arb_malformed_merkle_verified_slice_product(MerkleVerifiedSliceForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        })
        .new_tree(&mut runner)
    {
        assert!(
            SeedHostPinCustodyRequest::try_new(
                build_seed_host_pin_custody_request_constructor_params(
                    SeedHostPinCustodyRequestConstructorParamsOverrides {
                        verified_slices: Some(vec![tree.current()]),
                        ..SeedHostPinCustodyRequestConstructorParamsOverrides::default()
                    },
                ),
            )
            .is_err()
        );
    }

    if let Ok(tree) =
        arb_malformed_merkle_custody_challenge_product(MerkleCustodyChallengeForm::Request {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        })
        .new_tree(&mut runner)
    {
        let challenge_req = seed_host_port::declaration::build_seed_host_challenge_custody_request(
            seed_host_port::declaration::SeedHostChallengeCustodyRequestOverrides {
                challenge_request: Some(tree.current()),
                ..Default::default()
            },
        );
        let input = build_seed_host_input(SeedHostInputOverrides {
            payload: Some(SeedHostOperationPayload::ChallengeCustody(challenge_req)),
        });
        assert!(input.compute_input_fingerprint(fp_params).is_err());
    }

    let loc_form = SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    if let Ok(tree) = arb_malformed_swarm_locator_product_for_form(loc_form).new_tree(&mut runner) {
        let challenge_req = seed_host_port::declaration::build_seed_host_challenge_custody_request(
            seed_host_port::declaration::SeedHostChallengeCustodyRequestOverrides {
                locators: Some(vec![tree.current()]),
                ..Default::default()
            },
        );
        let input = build_seed_host_input(SeedHostInputOverrides {
            payload: Some(SeedHostOperationPayload::ChallengeCustody(challenge_req)),
        });
        assert!(input.compute_input_fingerprint(fp_params).is_err());
    }
}

fuzz_target!(|data: &[u8]| {
    let seed = derive_seed_32(data);
    exercise_boundary_identifiers_and_quotas(data);
    exercise_seeded_malformed_products(data, &seed);
});
