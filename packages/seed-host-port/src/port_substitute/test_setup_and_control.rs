//! Unit tests for substitute construction, authority scoping, control methods, snapshot projection, harness adapters, and contract controllers.

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyStoreDeclarationError,
    RetentionAndLeasePolicyOverrides, build_idempotency_namespace,
    build_retention_and_lease_policy,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    IdempotencyStoreSubstituteControlError, build_idempotency_store_port_substitute,
};
use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, MerkleCodecKind,
    MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, PieceGeometryConstructorParamsOverrides,
    PieceGeometryProductOverrides, PieceGeometryViewOverrides, build_addressable_extent,
    build_piece_geometry, build_piece_geometry_product, build_piece_geometry_view,
};

use crate::call::{
    MaterializeMerkleFixtureParams, MaterializeMerkleFixturePayload,
    build_structural_seed_host_merkle_fixture,
};
use crate::declaration::{
    ObjectSeedingDirective, SeedHostAuthorityScopeOverrides, SeedHostCapacityQuotaOverrides,
    SeedHostCustodyState, SeedHostDeclarationOverrides, SeedHostFinalityMode, SeedHostHoldingKind,
    SeedHostIdentifier, SeedHostObjectRole, SeedHostOperationKind, SeedHostPlanParamsOverrides,
    SeedHostQuotaMode, build_seed_host_authority_scope, build_seed_host_capacity_quota,
    build_seed_host_declaration, build_seed_host_plan_params,
};

use super::interface::{
    ChallengeSimulationTarget, SeedHostChallengeSimulationMode, SeedHostPortSubstitute,
    SeedHostSubstituteControlError, SeedHostSubstituteHarness, SeedHostSubstituteSetupError,
    SeedHostSubstituteState,
};
use super::mock::{
    AdvanceSeedHostClockParamsOverrides, BuildSubstituteReconcileParamsOverrides,
    ConfigureChallengeSimulationParamsOverrides, ConfigureChallengeSimulationPayloadOverrides,
    InspectSeedHostSnapshotParamsOverrides, ScopeSubstituteAuthorityParamsOverrides,
    SeedHostPortSubstituteConstructorParamsOverrides, SeedHostSubstituteFromHarnessParamsOverrides,
    StageResumingTransferParamsOverrides, StageResumingTransferPayloadOverrides,
    TransitionSeedHostStateParamsOverrides, build_advance_seed_host_clock_params,
    build_advance_seed_host_clock_payload, build_configure_challenge_simulation_params,
    build_configure_challenge_simulation_payload, build_inspect_seed_host_snapshot_params,
    build_inspect_seed_host_snapshot_payload, build_read_substitute_declaration_params,
    build_read_substitute_declaration_payload, build_scope_substitute_authority_params,
    build_scope_substitute_authority_payload, build_seed_host_port_substitute,
    build_seed_host_port_substitute_constructor_params,
    build_seed_host_substitute_from_harness_params,
    build_seed_host_substitute_harness_constructor_params, build_stage_resuming_transfer_params,
    build_stage_resuming_transfer_payload, build_substitute_reconcile_deps_params,
    build_substitute_reconcile_deps_payload, build_substitute_reconcile_params,
    build_substitute_reconcile_payload, build_transition_seed_host_state_params,
    build_transition_seed_host_state_payload,
};
/// Covers: SW-04@v3, SW-05@v3, BRANCH-SETUP-ZERO-INITIAL-TIMESTAMP, BRANCH-SETUP-INVALID-DIGEST-SECRET-FORM, BRANCH-SETUP-ALL-ZERO-DIGEST-SECRET, BRANCH-SETUP-STORE-OR-TIMING-REFUSAL, BRANCH-SETUP-VALID, BRANCH-SUBSTITUTE-FROM-HARNESS-INFALLIBLE
/// Contract: try_new refuses zero timestamps, wrong secret forms, all-zero secrets, timing-policy breaches, and foreign-confined backing stores, while valid setup and from_harness succeed cleanly.
/// Arrange: invalid SeedHostPortSubstituteConstructorParams variants (0 timestamp, 16-byte WrappingKey, all-zero 32-byte key, foreign-confined backing store, and out-of-bounds lease duration) alongside a valid SeedHostSubstituteHarness.
/// Act: invoke SeedHostPortSubstitute::try_new on each invalid configuration, SeedHostSubstituteHarness::try_new on valid harness params, and SeedHostPortSubstitute::from_harness at timestamp 1_700_000_005_000.
/// Assert: each invalid try_new call equals its exact expected SeedHostSubstituteSetupError and from_harness projects timestamp 1_700_000_005_000 and the harness declaration.
#[test]
fn setup_validates_timestamp_secret_form_all_zero_and_backing_store() {
    // Arrange
    let zero_ts = build_seed_host_port_substitute_constructor_params(
        SeedHostPortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(0),
            ..Default::default()
        },
    );
    let wrong_form_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: 16,
        }),
        secret_bytes: Some(vec![0x55_u8; 16]),
    });
    let wrong_form = build_seed_host_port_substitute_constructor_params(
        SeedHostPortSubstituteConstructorParamsOverrides {
            digest_secret: Some(wrong_form_secret),
            ..Default::default()
        },
    );
    let all_zero_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0_u8; 32]),
    });
    let all_zero = build_seed_host_port_substitute_constructor_params(
        SeedHostPortSubstituteConstructorParamsOverrides {
            digest_secret: Some(all_zero_secret),
            ..Default::default()
        },
    );
    let foreign_ns = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some(String::from("foreign.holder")),
    });
    let foreign_store = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            confined_namespace: Some(Some(foreign_ns.clone())),
            ..Default::default()
        },
    );
    let foreign_store_params = build_seed_host_port_substitute_constructor_params(
        SeedHostPortSubstituteConstructorParamsOverrides {
            backing_idempotency_store: Some(Some(foreign_store)),
            ..Default::default()
        },
    );
    let expected_requested_ns = foreign_store_params.store_namespace.clone();
    let narrow_lease = idempotency_store_port::declaration::build_lease_duration_bounds(
        idempotency_store_port::declaration::LeaseDurationBoundsOverrides {
            min_millis: Some(100),
            max_millis: Some(1_000),
        },
    );
    let narrow_store_decl =
        idempotency_store_port::declaration::build_idempotency_store_declaration(
            idempotency_store_port::declaration::IdempotencyStoreDeclarationOverrides {
                lease_duration_bounds: Some(narrow_lease),
                ..Default::default()
            },
        );
    let narrow_backing = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(narrow_store_decl),
            ..Default::default()
        },
    );
    let bad_timing_policy = build_retention_and_lease_policy(RetentionAndLeasePolicyOverrides {
        lease_duration_millis: Some(5_000),
        retention_duration_millis: Some(60_000),
    });
    let bad_timing = build_seed_host_port_substitute_constructor_params(
        SeedHostPortSubstituteConstructorParamsOverrides {
            store_timing_policy: Some(bad_timing_policy),
            backing_idempotency_store: Some(Some(narrow_backing)),
            ..Default::default()
        },
    );

    // Act
    let zero_ts_err = SeedHostPortSubstitute::try_new(zero_ts).err();
    let wrong_form_err = SeedHostPortSubstitute::try_new(wrong_form).err();
    let all_zero_err = SeedHostPortSubstitute::try_new(all_zero).err();
    let foreign_err = SeedHostPortSubstitute::try_new(foreign_store_params).err();
    let timing_err = SeedHostPortSubstitute::try_new(bad_timing).err();
    let harness = SeedHostSubstituteHarness::try_new(
        build_seed_host_substitute_harness_constructor_params(Default::default()),
    )
    .expect("valid harness");
    let from_harness =
        SeedHostPortSubstitute::from_harness(build_seed_host_substitute_from_harness_params(
            SeedHostSubstituteFromHarnessParamsOverrides {
                harness: Some(harness.clone()),
                initial_unix_millis: Some(NonZeroU64::new(1_700_000_005_000).expect("nonzero")),
                ..Default::default()
            },
        ));
    let snap = from_harness.inspect_snapshot(
        build_inspect_seed_host_snapshot_params(Default::default()),
        build_inspect_seed_host_snapshot_payload(Default::default()),
    );

    // Assert
    assert_eq!(
        zero_ts_err,
        Some(SeedHostSubstituteSetupError::ZeroInitialTimestamp)
    );
    assert_eq!(
        wrong_form_err,
        Some(SeedHostSubstituteSetupError::InvalidDigestSecretForm {
            actual_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: 16,
            },
        })
    );
    assert_eq!(
        all_zero_err,
        Some(SeedHostSubstituteSetupError::AllZeroDigestSecretMaterial)
    );
    assert_eq!(
        foreign_err,
        Some(SeedHostSubstituteSetupError::IdempotencyStoreControl(
            IdempotencyStoreSubstituteControlError::NamespaceScopeWideningForbidden {
                existing_namespace: foreign_ns,
                requested_namespace: expected_requested_ns,
            }
        ))
    );
    assert_eq!(
        timing_err,
        Some(SeedHostSubstituteSetupError::IdempotencyDeclaration(
            IdempotencyStoreDeclarationError::LeaseDurationOutOfBounds {
                min_millis: 100,
                max_millis: 1_000,
                actual_millis: 5_000,
            }
        ))
    );
    assert_eq!(snap.current_unix_millis, 1_700_000_005_000);
    assert_eq!(snap.declaration, *harness.declaration());
} // setup_validates_timestamp_secret_form_all_zero_and_backing_store

/// Covers: SW-04@v3, SW-05@v3, BRANCH-SUBSTITUTE-READ-DECLARATION, BRANCH-SCOPE-AUTHORITY-WIDENING-OR-MEMBER-MISMATCH-REFUSED, BRANCH-SCOPE-AUTHORITY-DERIVED, BRANCH-TRANSITION-SERVICE-STATE, BRANCH-CONFIGURE-CHALLENGE-SCOPE-REFUSED, BRANCH-CONFIGURE-CHALLENGE-APPLIED, BRANCH-STAGE-RESUMING-TRANSFER-REFUSED, BRANCH-STAGE-RESUMING-TRANSFER-INSERTED, BRANCH-ADVANCE-VIRTUAL-CLOCK-OVERFLOW, BRANCH-ADVANCE-VIRTUAL-CLOCK-SUCCESS, BRANCH-BUILD-RECONCILE-DEPS-AND-PARAMS, BRANCH-INSPECT-SNAPSHOT
/// Contract: all substitute control methods enforce least authority, deterministic challenge configuration, resuming-transfer admission, checked virtual-clock advancement, reconcile wiring, and lock-free snapshot projection.
/// Arrange: a default Owned SeedHostPortSubstitute, a narrowed 8_192-byte Ciphertext/Obligated/CtMerkle512_4kV1 declaration, an Rqbit declaration, and 4_096-byte and 16_384-byte structural fixtures.
/// Act: read declaration, derive and attempt to widen scope_authority, transition states, configure out-of-scope and in-scope challenge simulations, stage invalid and valid ResumingTransfer holdings, advance and overflow virtual clock, build reconcile deps/params, and inspect snapshot.
/// Assert: each control refusal equals its exact expected SeedHostSubstituteControlError, valid transitions/staging/clock advancement return exact expected values (1_700_000_001_250), and snapshot reports resuming_transfer_count == 1 and archive_visible_holding_count == 0.
#[test]
fn scope_authority_state_challenge_resuming_clock_reconcile_and_snapshot_work() {
    // Arrange
    let quota_8k = build_seed_host_capacity_quota(SeedHostCapacityQuotaOverrides {
        mode: Some(SeedHostQuotaMode::BoundedBytes),
        max_bytes: Some(Some(8_192)),
    });
    let narrow_scope = build_seed_host_authority_scope(SeedHostAuthorityScopeOverrides {
        admitted_operations: Some(BTreeSet::from([
            SeedHostOperationKind::PinCustody,
            SeedHostOperationKind::ChallengeCustody,
            SeedHostOperationKind::InspectArchive,
        ])),
        admitted_object_roles: Some(BTreeSet::from([SeedHostObjectRole::Ciphertext])),
        admitted_holding_kinds: Some(BTreeSet::from([SeedHostHoldingKind::Obligated])),
        admitted_commitment_schemes: Some(BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1])),
        max_capacity_quota: Some(quota_8k),
    });
    let narrow_decl = build_seed_host_declaration(SeedHostDeclarationOverrides {
        authority_scope: Some(narrow_scope.clone()),
        ..Default::default()
    });
    let wide_decl = build_seed_host_declaration(Default::default());
    let rqbit_decl = build_seed_host_declaration(SeedHostDeclarationOverrides {
        member_id: Some(SeedHostIdentifier::Rqbit),
        requires_delegated_custody_challenge: Some(true),
        ..Default::default()
    });
    let root_sub = build_seed_host_port_substitute(Default::default());
    let blake_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        ..Default::default()
    });
    let ct_root = build_merkle_root(MerkleRootConstructorParamsOverrides::default());
    let fixture = build_structural_seed_host_merkle_fixture(
        MaterializeMerkleFixtureParams {
            object_role: SeedHostObjectRole::Ciphertext,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            merkle_codec_kind: MerkleCodecKind::FieldFrame,
            challenged_leaf_index: 0,
        },
        MaterializeMerkleFixturePayload {
            object_bytes: vec![0x31_u8; 4_096],
            challenge_nonce: [0x31_u8; CUSTODY_CHALLENGE_NONCE_BYTES],
        },
    )
    .expect("valid structural fixture");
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
    let geom_16k = build_piece_geometry_product(PieceGeometryProductOverrides {
        view: Some(build_piece_geometry_view(PieceGeometryViewOverrides {
            geometry: Some(build_piece_geometry(
                PieceGeometryConstructorParamsOverrides {
                    addressable_extent: Some(build_addressable_extent(
                        AddressableExtentConstructorParamsOverrides {
                            total_bytes: Some(16_384),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
        })),
        ..Default::default()
    });
    let pin_plan = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::PinCustody),
        holding_kind: Some(Some(SeedHostHoldingKind::Obligated)),
        requested_finality: Some(Some(SeedHostFinalityMode::Resumable)),
        ..Default::default()
    });

    // Act
    let read_member = root_sub
        .declaration(
            build_read_substitute_declaration_params(Default::default()),
            build_read_substitute_declaration_payload(Default::default()),
        )
        .member_id();
    let member_mismatch_err = root_sub
        .scope_authority(
            build_scope_substitute_authority_params(ScopeSubstituteAuthorityParamsOverrides {
                scoped_declaration: Some(rqbit_decl),
            }),
            build_scope_substitute_authority_payload(Default::default()),
        )
        .err();
    let scoped = root_sub
        .scope_authority(
            build_scope_substitute_authority_params(ScopeSubstituteAuthorityParamsOverrides {
                scoped_declaration: Some(narrow_decl),
            }),
            build_scope_substitute_authority_payload(Default::default()),
        )
        .expect("narrowing scope succeeds");
    let widen_err = scoped
        .scope_authority(
            build_scope_substitute_authority_params(ScopeSubstituteAuthorityParamsOverrides {
                scoped_declaration: Some(wide_decl.clone()),
            }),
            build_scope_substitute_authority_payload(Default::default()),
        )
        .err();
    let tr = scoped.transition_service_state(
        build_transition_seed_host_state_params(TransitionSeedHostStateParamsOverrides {
            target_state: Some(SeedHostSubstituteState::PreEffectUnavailable),
        }),
        build_transition_seed_host_state_payload(Default::default()),
    );
    let _ = scoped.transition_service_state(
        build_transition_seed_host_state_params(TransitionSeedHostStateParamsOverrides {
            target_state: Some(SeedHostSubstituteState::Healthy),
        }),
        build_transition_seed_host_state_payload(Default::default()),
    );
    let sidecar_chal_err = scoped
        .configure_challenge_simulation(
            build_configure_challenge_simulation_params(
                ConfigureChallengeSimulationParamsOverrides {
                    mode: Some(SeedHostChallengeSimulationMode::CorruptedMerklePathOrLeaf),
                },
            ),
            build_configure_challenge_simulation_payload(
                ConfigureChallengeSimulationPayloadOverrides {
                    target: Some(ChallengeSimulationTarget::Holding {
                        object_role: SeedHostObjectRole::Sidecar,
                        target_root: ct_root,
                    }),
                },
            ),
        )
        .err();
    let blake_chal_err = scoped
        .configure_challenge_simulation(
            build_configure_challenge_simulation_params(Default::default()),
            build_configure_challenge_simulation_payload(
                ConfigureChallengeSimulationPayloadOverrides {
                    target: Some(ChallengeSimulationTarget::Holding {
                        object_role: SeedHostObjectRole::Ciphertext,
                        target_root: blake_root,
                    }),
                },
            ),
        )
        .err();
    let cfg = scoped
        .configure_challenge_simulation(
            build_configure_challenge_simulation_params(
                ConfigureChallengeSimulationParamsOverrides {
                    mode: Some(SeedHostChallengeSimulationMode::FalsePossessionMissingBytes),
                },
            ),
            build_configure_challenge_simulation_payload(
                ConfigureChallengeSimulationPayloadOverrides {
                    target: Some(ChallengeSimulationTarget::Holding {
                        object_role: SeedHostObjectRole::Ciphertext,
                        target_root: ct_root,
                    }),
                },
            ),
        )
        .expect("in-scope challenge simulation succeeds");
    let vol_resume_err = scoped
        .stage_resuming_transfer(
            build_stage_resuming_transfer_params(StageResumingTransferParamsOverrides {
                holding_kind: Some(SeedHostHoldingKind::Voluntary),
                ..Default::default()
            }),
            build_stage_resuming_transfer_payload(StageResumingTransferPayloadOverrides {
                object_root: Some(fixture.target_root.clone()),
                piece_geometry: Some(Some(geom_4k.clone())),
                ..Default::default()
            }),
        )
        .err();
    let over_quota_resume_err = scoped
        .stage_resuming_transfer(
            build_stage_resuming_transfer_params(StageResumingTransferParamsOverrides {
                holding_kind: Some(SeedHostHoldingKind::Obligated),
                total_byte_length: Some(16_384),
                ..Default::default()
            }),
            build_stage_resuming_transfer_payload(StageResumingTransferPayloadOverrides {
                object_root: Some(fixture.target_root.clone()),
                piece_geometry: Some(Some(geom_16k)),
                ..Default::default()
            }),
        )
        .err();
    let staged = scoped
        .stage_resuming_transfer(
            build_stage_resuming_transfer_params(StageResumingTransferParamsOverrides {
                holding_kind: Some(SeedHostHoldingKind::Obligated),
                seeding_directive: Some(ObjectSeedingDirective::DoNotSeed),
                total_byte_length: Some(4_096),
                ..Default::default()
            }),
            build_stage_resuming_transfer_payload(StageResumingTransferPayloadOverrides {
                object_root: Some(fixture.target_root.clone()),
                piece_geometry: Some(Some(geom_4k.clone())),
                ..Default::default()
            }),
        )
        .expect("valid resuming transfer staged");
    let dup_resume_err = scoped
        .stage_resuming_transfer(
            build_stage_resuming_transfer_params(StageResumingTransferParamsOverrides {
                holding_kind: Some(SeedHostHoldingKind::Obligated),
                total_byte_length: Some(4_096),
                ..Default::default()
            }),
            build_stage_resuming_transfer_payload(StageResumingTransferPayloadOverrides {
                object_root: Some(fixture.target_root),
                piece_geometry: Some(Some(geom_4k)),
                ..Default::default()
            }),
        )
        .err();
    let adv = scoped
        .advance_virtual_clock(
            build_advance_seed_host_clock_params(AdvanceSeedHostClockParamsOverrides {
                delta_millis: Some(1_250),
            }),
            build_advance_seed_host_clock_payload(Default::default()),
        )
        .expect("clock advances");
    let clock_overflow_err = scoped
        .advance_virtual_clock(
            build_advance_seed_host_clock_params(AdvanceSeedHostClockParamsOverrides {
                delta_millis: Some(u64::MAX),
            }),
            build_advance_seed_host_clock_payload(Default::default()),
        )
        .err();
    let r_deps = root_sub.reconcile_dependencies(
        build_substitute_reconcile_deps_params(Default::default()),
        build_substitute_reconcile_deps_payload(Default::default()),
    );
    let r_params = root_sub.reconcile_parameters(
        build_substitute_reconcile_params(BuildSubstituteReconcileParamsOverrides {
            seed_host_plan_params: Some(pin_plan),
        }),
        build_substitute_reconcile_payload(Default::default()),
    );
    let snap = root_sub.inspect_snapshot(
        build_inspect_seed_host_snapshot_params(InspectSeedHostSnapshotParamsOverrides {
            role_filter: Some(Some(SeedHostObjectRole::Ciphertext)),
        }),
        build_inspect_seed_host_snapshot_payload(Default::default()),
    );

    // Assert
    assert_eq!(read_member, SeedHostIdentifier::Owned);
    assert_eq!(
        member_mismatch_err,
        Some(SeedHostSubstituteControlError::MemberIdentifierMismatch {
            expected_member_id: SeedHostIdentifier::Owned,
            requested_member_id: SeedHostIdentifier::Rqbit,
        })
    );
    assert_eq!(
        widen_err,
        Some(
            SeedHostSubstituteControlError::AuthorityScopeWideningForbidden {
                existing_scope: Box::new(narrow_scope),
                requested_scope: Box::new(wide_decl.authority_scope().clone()),
            }
        )
    );
    assert_eq!(tr.previous_state, SeedHostSubstituteState::Healthy);
    assert_eq!(
        tr.active_state,
        SeedHostSubstituteState::PreEffectUnavailable
    );
    assert_eq!(
        sidecar_chal_err,
        Some(
            SeedHostSubstituteControlError::ObjectRoleOutsideAuthorityScope {
                object_role: SeedHostObjectRole::Sidecar,
            }
        )
    );
    assert_eq!(
        blake_chal_err,
        Some(
            SeedHostSubstituteControlError::CommitmentSchemeOutsideAuthorityScope {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
            }
        )
    );
    assert_eq!(
        cfg.active_mode,
        SeedHostChallengeSimulationMode::FalsePossessionMissingBytes
    );
    assert_eq!(
        vol_resume_err,
        Some(
            SeedHostSubstituteControlError::HoldingKindOutsideAuthorityScope {
                holding_kind: SeedHostHoldingKind::Voluntary,
            }
        )
    );
    assert_eq!(
        over_quota_resume_err,
        Some(
            SeedHostSubstituteControlError::ResumingTransferExceedsAuthorityQuota {
                max_capacity_quota: quota_8k,
                current_total_bytes: 0,
                additional_bytes: 16_384,
            }
        )
    );
    assert_eq!(
        staged.custody_state(),
        SeedHostCustodyState::ResumingTransfer
    );
    assert_eq!(
        dup_resume_err,
        Some(
            SeedHostSubstituteControlError::HoldingAlreadyPresentForResumingStage {
                object_role: SeedHostObjectRole::Ciphertext,
                target_root: fixture.root,
            }
        )
    );
    assert_eq!(adv.previous_unix_millis, 1_700_000_000_000);
    assert_eq!(adv.current_unix_millis, 1_700_000_001_250);
    assert_eq!(
        clock_overflow_err,
        Some(SeedHostSubstituteControlError::IdempotencyStoreControl(
            IdempotencyStoreSubstituteControlError::VirtualClockOverflow {
                current_unix_millis: 1_700_000_001_250,
                delta_millis: u64::MAX,
            }
        ))
    );
    assert!(r_deps.seed_hosts.contains_key(&SeedHostIdentifier::Owned));
    assert_eq!(r_params.seed_host_identifier, SeedHostIdentifier::Owned);
    assert_eq!(snap.resuming_transfer_count, 1);
    assert_eq!(snap.archive_visible_holding_count, 0);
} // scope_authority_state_challenge_resuming_clock_reconcile_and_snapshot_work
