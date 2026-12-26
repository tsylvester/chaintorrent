//! Unit tests for `RedirectPortSubstitute` construction, control, virtual clock, baseline seeding, drift simulation, and snapshots.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParamsOverrides, AdvanceSubstituteClockPayloadOverrides,
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    IdempotencyStoreSubstituteControlError, InspectSubstituteSnapshotParamsOverrides,
    InspectSubstituteSnapshotPayloadOverrides, build_advance_substitute_clock_params,
    build_advance_substitute_clock_payload, build_idempotency_store_port_substitute,
    build_inspect_substitute_snapshot_params, build_inspect_substitute_snapshot_payload,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};

use crate::declaration::{
    RedirectPassthroughCountConstructorParamsOverrides, RedirectPresentRootForm, RedirectScope,
    RedirectScopedBinding, RedirectScopedBindingForm, build_redirect_passthrough_count,
};
use crate::reconcile::ValidatedRedirectBindingParts;

use super::test::{make_present_root, make_prior_present_baseline};
use super::*;

/// Covers: SI-07@v3, IC-06@v3, XA-03@v3, BRANCH-SUBSTITUTE-TRY-NEW-ZERO-TIMESTAMP, BRANCH-SUBSTITUTE-TRY-NEW-INVALID-DIGEST-KEY, BRANCH-SUBSTITUTE-TRY-NEW-UNREGISTERED-STORE-MEMBER, BRANCH-SUBSTITUTE-TRY-NEW-AND-FROM-FACTORY-VALID
/// Contract: RedirectPortSubstitute::try_new refuses zero timestamp, wrong digest key form, all-zero digest key, and unregistered store member, while admitting valid params and from_subject_factory.
/// Arrange: invalid constructor params for each setup failure mode plus valid params and a validated RedirectPortSubstituteSubjectFactory.
/// Act: call RedirectPortSubstitute::try_new on each case and RedirectPortSubstitute::from_subject_factory on the validated factory.
/// Assert: each invalid input returns its exact RedirectSubstituteSetupError variant and valid constructions initialize empty state with expected timestamp and active_state.
#[test]
fn substitute_try_new_validates_setup_invariants_and_from_factory_initializes_cleanly() {
    // Arrange
    let zero_ts = build_redirect_port_substitute_constructor_params(
        RedirectPortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(0),
            ..Default::default()
        },
    );
    let wrong_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let wrong_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(wrong_form),
        secret_bytes: Some(vec![0x11_u8; 32]),
    });
    let bad_form_params = build_redirect_port_substitute_constructor_params(
        RedirectPortSubstituteConstructorParamsOverrides {
            digest_key: Some(wrong_key),
            ..Default::default()
        },
    );
    let zero_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: SUBSTITUTE_REDIRECT_DIGEST_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0_u8; SUBSTITUTE_REDIRECT_DIGEST_KEY_BYTES]),
    });
    let zero_key_params = build_redirect_port_substitute_constructor_params(
        RedirectPortSubstituteConstructorParamsOverrides {
            digest_key: Some(zero_key),
            ..Default::default()
        },
    );
    let empty_store = IdempotencyStoreCallDeps {
        members: BTreeMap::new(),
    };
    let unreg_params = build_redirect_port_substitute_constructor_params(
        RedirectPortSubstituteConstructorParamsOverrides {
            idempotency_store: Some(empty_store),
            store_member: Some(IdempotencyStoreIdentifier::Redb),
            ..Default::default()
        },
    );
    let valid_params = build_redirect_port_substitute_constructor_params(
        RedirectPortSubstituteConstructorParamsOverrides {
            initial_state: Some(RedirectSubstituteState::PreCustodyHostUnavailable),
            initial_unix_millis: Some(1_700_000_000_123),
            ..Default::default()
        },
    );
    let factory = build_redirect_port_substitute_subject_factory(Default::default());

    // Act
    let zero_ts_err = RedirectPortSubstitute::try_new(zero_ts).expect_err("zero timestamp fails");
    let bad_form_err =
        RedirectPortSubstitute::try_new(bad_form_params).expect_err("wrong key form fails");
    let zero_key_err =
        RedirectPortSubstitute::try_new(zero_key_params).expect_err("all-zero key fails");
    let unreg_err =
        RedirectPortSubstitute::try_new(unreg_params).expect_err("unregistered store fails");
    let sub = RedirectPortSubstitute::try_new(valid_params).expect("valid try_new must succeed");
    let snap = sub.inspect_snapshot(
        build_inspect_redirect_substitute_snapshot_params(Default::default()),
        build_inspect_redirect_substitute_snapshot_payload(Default::default()),
    );
    let from_factory =
        RedirectPortSubstitute::from_subject_factory(RedirectSubstituteFromFactoryParams {
            factory,
            initial_state: RedirectSubstituteState::ConfigDriftDetected,
            initial_unix_millis: NonZeroU64::new(1_700_000_000_999).expect("nonzero"),
        });
    let factory_snap = from_factory.inspect_snapshot(
        build_inspect_redirect_substitute_snapshot_params(Default::default()),
        build_inspect_redirect_substitute_snapshot_payload(Default::default()),
    );

    // Assert
    assert_eq!(
        zero_ts_err,
        RedirectSubstituteSetupError::ZeroInitialTimestamp
    );
    assert_eq!(
        bad_form_err,
        RedirectSubstituteSetupError::InvalidDigestKeyForm {
            actual_form: wrong_form,
        }
    );
    assert_eq!(
        zero_key_err,
        RedirectSubstituteSetupError::AllZeroDigestKeyMaterial
    );
    assert_eq!(
        unreg_err,
        RedirectSubstituteSetupError::UnregisteredStoreMember {
            store_member: IdempotencyStoreIdentifier::Redb,
        }
    );
    assert_eq!(
        snap.active_state,
        RedirectSubstituteState::PreCustodyHostUnavailable
    );
    assert_eq!(snap.current_unix_millis, 1_700_000_000_123);
    assert!(snap.host_configs.is_empty());
    assert_eq!(snap.recorded_execution_count, 0);
    assert_eq!(snap.reclaimed_context_count, 0);
    assert_eq!(
        factory_snap.active_state,
        RedirectSubstituteState::ConfigDriftDetected
    );
    assert_eq!(factory_snap.current_unix_millis, 1_700_000_000_999);
} // substitute_try_new_validates_setup_invariants_and_from_factory_initializes_cleanly

/// Covers: SI-07@v3, IC-06@v3, XA-03@v3, BRANCH-SUBSTITUTE-TRANSITION-STATE, BRANCH-SUBSTITUTE-ADVANCE-CLOCK-OVERFLOW-OR-STORE-ERROR, BRANCH-SUBSTITUTE-ADVANCE-CLOCK-VALID
/// Contract: transition_service_state swaps state atomically, advance_virtual_clock advances substitute and attached store clocks atomically, and refuses local or store u64 overflow without mutating timestamps.
/// Arrange: a RedirectPortSubstitute backed by a shared IdempotencyStorePortSubstitute, plus a second substitute whose store clock is near u64::MAX.
/// Act: transition state, advance valid delta, attempt local overflow, and trigger attached store clock overflow.
/// Assert: valid advance updates both substitute and store snapshots identically; overflow returns VirtualClockOverflow or StoreClockControl leaving local clock unchanged.
#[test]
fn substitute_state_transition_and_virtual_clock_advance_enforce_atomicity() {
    // Arrange
    let store_sub: IdempotencyStorePortSubstitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(1_700_000_000_000),
            ..Default::default()
        },
    );
    let sub = build_redirect_port_substitute(RedirectPortSubstituteConstructorParamsOverrides {
        initial_unix_millis: Some(1_700_000_000_000),
        backing_store_substitute: Some(Some(store_sub.clone())),
        ..Default::default()
    });

    // Act
    let trans = sub.transition_service_state(
        build_transition_redirect_substitute_state_params(
            TransitionRedirectSubstituteStateParamsOverrides {
                target_state: Some(RedirectSubstituteState::CrashBeforeHostMutation),
            },
        ),
        build_transition_redirect_substitute_state_payload(Default::default()),
    );
    let adv = sub
        .advance_virtual_clock(
            build_advance_redirect_substitute_clock_params(
                AdvanceRedirectSubstituteClockParamsOverrides {
                    delta_millis: Some(2_500),
                },
            ),
            build_advance_redirect_substitute_clock_payload(Default::default()),
        )
        .expect("valid clock advance should succeed");
    let store_snap = store_sub.inspect_snapshot(
        build_inspect_substitute_snapshot_params(
            InspectSubstituteSnapshotParamsOverrides::default(),
        ),
        build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides),
    );
    let overflow = sub.advance_virtual_clock(
        build_advance_redirect_substitute_clock_params(
            AdvanceRedirectSubstituteClockParamsOverrides {
                delta_millis: Some(u64::MAX),
            },
        ),
        build_advance_redirect_substitute_clock_payload(Default::default()),
    );
    let _ = store_sub
        .advance_virtual_clock(
            build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
                delta_millis: Some(u64::MAX - 1_700_000_002_500 - 10),
            }),
            build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
        )
        .expect("pre-positioning store clock near u64::MAX must succeed");
    let store_overflow = sub.advance_virtual_clock(
        build_advance_redirect_substitute_clock_params(
            AdvanceRedirectSubstituteClockParamsOverrides {
                delta_millis: Some(50),
            },
        ),
        build_advance_redirect_substitute_clock_payload(Default::default()),
    );
    let snap_after = sub.inspect_snapshot(
        build_inspect_redirect_substitute_snapshot_params(Default::default()),
        build_inspect_redirect_substitute_snapshot_payload(Default::default()),
    );

    // Assert
    assert_eq!(trans.previous_state, RedirectSubstituteState::Healthy);
    assert_eq!(
        trans.active_state,
        RedirectSubstituteState::CrashBeforeHostMutation
    );
    assert_eq!(adv.previous_unix_millis, 1_700_000_000_000);
    assert_eq!(adv.current_unix_millis, 1_700_000_002_500);
    assert_eq!(store_snap.current_unix_millis, 1_700_000_002_500);
    assert_eq!(
        overflow,
        Err(RedirectSubstituteControlError::VirtualClockOverflow {
            current_unix_millis: 1_700_000_002_500,
            delta_millis: u64::MAX,
        })
    );
    assert_eq!(
        store_overflow,
        Err(RedirectSubstituteControlError::StoreClockControl(
            IdempotencyStoreSubstituteControlError::VirtualClockOverflow {
                current_unix_millis: u64::MAX - 10,
                delta_millis: 50,
            }
        ))
    );
    assert_eq!(snap_after.current_unix_millis, 1_700_000_002_500);
} // substitute_state_transition_and_virtual_clock_advance_enforce_atomicity

/// Covers: SI-07@v3, IC-06@v3, XA-03@v3, BRANCH-SUBSTITUTE-SEED-HOST-CONFIG-REFUSED, BRANCH-SUBSTITUTE-SEED-HOST-CONFIG-VALID, BRANCH-SUBSTITUTE-SIMULATE-DRIFT-REFUSED, BRANCH-SUBSTITUTE-SIMULATE-DRIFT-VALID, BRANCH-SUBSTITUTE-INSPECT-SNAPSHOT
/// Contract: seed_host_config and simulate_config_drift refuse scope mismatches and invalid receipts without mutating host_configs, store PriorAbsent/PriorPresent baselines accurately, derive distinct Blake3Bao1k and CtMerkle512 drifted roots, and filter snapshots by scope in deterministic Ord order.
/// Arrange: a healthy RedirectPortSubstitute, User and Project scoped bindings, PriorPresent baseline with passthrough count 7, and Blake3Bao1k drifted root form.
/// Act: invoke invalid seed/drift calls, valid seed calls for User and Project, valid drift simulation under Blake3Bao1k, and filtered/unfiltered inspect_snapshot.
/// Assert: invalid calls return TargetScopeMismatch/HostConfigReceipt with zero mutation, valid seed stores exact roots/passthroughs, drift emits distinct zero-padded Blake3Bao1k root setting drifted_externally = true, and inspect_snapshot respects scope_filter.
#[test]
fn seed_host_config_simulate_drift_and_inspect_snapshot_enforce_receipts_and_ordering() {
    // Arrange
    let sub = build_redirect_port_substitute(Default::default());
    let root_form = RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let bao_form = RedirectPresentRootForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::FieldFrame,
    };

    // Act
    let bad_scope = sub.seed_host_config(
        SeedRedirectHostConfigParams {
            scope: RedirectScope::Project,
            scoped_binding_form: RedirectScopedBindingForm::User,
            prior_config_root_form: root_form,
        },
        build_seed_redirect_host_config_payload(Default::default()),
    );
    let bad_binding = sub.seed_host_config(
        SeedRedirectHostConfigParams {
            scope: RedirectScope::Project,
            scoped_binding_form: RedirectScopedBindingForm::Project {
                directory_root_form: root_form,
            },
            prior_config_root_form: root_form,
        },
        build_seed_redirect_host_config_payload(Default::default()),
    );
    let bad_drift_scope = sub.simulate_config_drift(
        SimulateRedirectConfigDriftParams {
            scope: RedirectScope::Workspace,
            scoped_binding_form: RedirectScopedBindingForm::User,
            drifted_root_form: root_form,
            drift_seed: [0xA1_u8; 32],
        },
        build_simulate_redirect_config_drift_payload(Default::default()),
    );
    let bad_drift_binding = sub.simulate_config_drift(
        SimulateRedirectConfigDriftParams {
            scope: RedirectScope::Project,
            scoped_binding_form: RedirectScopedBindingForm::Project {
                directory_root_form: root_form,
            },
            drifted_root_form: root_form,
            drift_seed: [0xA1_u8; 32],
        },
        build_simulate_redirect_config_drift_payload(Default::default()),
    );
    let empty_after_refusals = sub
        .inspect_snapshot(
            build_inspect_redirect_substitute_snapshot_params(Default::default()),
            build_inspect_redirect_substitute_snapshot_payload(Default::default()),
        )
        .host_configs
        .is_empty();

    let (prior_user_root, prior_user_baseline) = make_prior_present_baseline(root_form, 0x33, 7);
    let seeded_user = sub
        .seed_host_config(
            SeedRedirectHostConfigParams {
                scope: RedirectScope::User,
                scoped_binding_form: RedirectScopedBindingForm::User,
                prior_config_root_form: root_form,
            },
            SeedRedirectHostConfigPayload {
                scoped_binding: RedirectScopedBinding::User,
                prior_baseline: prior_user_baseline,
            },
        )
        .expect("valid user seed should succeed");

    let (proj_dir_root, proj_dir_prod) = make_present_root(root_form, 0x44);
    let seeded_proj = sub
        .seed_host_config(
            SeedRedirectHostConfigParams {
                scope: RedirectScope::Project,
                scoped_binding_form: RedirectScopedBindingForm::Project {
                    directory_root_form: root_form,
                },
                prior_config_root_form: root_form,
            },
            SeedRedirectHostConfigPayload {
                scoped_binding: RedirectScopedBinding::Project {
                    directory_root: proj_dir_prod,
                },
                prior_baseline: build_seed_redirect_host_config_payload(Default::default())
                    .prior_baseline,
            },
        )
        .expect("valid project seed should succeed");

    let replacement =
        build_redirect_passthrough_count(RedirectPassthroughCountConstructorParamsOverrides {
            count: Some(3),
        });
    let drifted = sub
        .simulate_config_drift(
            SimulateRedirectConfigDriftParams {
                scope: RedirectScope::User,
                scoped_binding_form: RedirectScopedBindingForm::User,
                drifted_root_form: bao_form,
                drift_seed: [0x99_u8; 32],
            },
            SimulateRedirectConfigDriftPayload {
                scoped_binding: RedirectScopedBinding::User,
                replacement_passthrough_count: Some(replacement),
            },
        )
        .expect("valid drift simulation under Blake3Bao1k should succeed");
    let all_snap = sub.inspect_snapshot(
        build_inspect_redirect_substitute_snapshot_params(Default::default()),
        build_inspect_redirect_substitute_snapshot_payload(Default::default()),
    );
    let proj_only = sub.inspect_snapshot(
        build_inspect_redirect_substitute_snapshot_params(
            InspectRedirectSubstituteSnapshotParamsOverrides {
                scope_filter: Some(Some(RedirectScope::Project)),
            },
        ),
        build_inspect_redirect_substitute_snapshot_payload(Default::default()),
    );

    // Assert
    assert_eq!(
        bad_scope,
        Err(RedirectSubstituteControlError::TargetScopeMismatch {
            target_scope: RedirectScope::Project,
            binding_scope: RedirectScope::User,
        })
    );
    let expected_binding_err = RedirectSubstituteControlError::HostConfigReceipt(Box::new(
        crate::declaration::RedirectDeclarationError::ScopedBindingFormMismatch {
            expected_form: RedirectScopedBindingForm::Project {
                directory_root_form: root_form,
            },
            actual_form: RedirectScopedBindingForm::User,
        },
    ));
    assert_eq!(bad_binding, Err(expected_binding_err.clone()));
    assert_eq!(
        bad_drift_scope,
        Err(RedirectSubstituteControlError::TargetScopeMismatch {
            target_scope: RedirectScope::Workspace,
            binding_scope: RedirectScope::User,
        })
    );
    assert_eq!(bad_drift_binding, Err(expected_binding_err));
    assert!(empty_after_refusals);

    assert_eq!(
        seeded_user.target_binding,
        ValidatedRedirectBindingParts::User
    );
    assert!(seeded_user.present);
    assert_eq!(seeded_user.current_config_root, Some(prior_user_root));
    assert_eq!(seeded_user.preserved_passthrough_count.get(), 7);
    assert!(!seeded_user.drifted_externally);

    assert_eq!(
        seeded_proj.target_binding,
        ValidatedRedirectBindingParts::Project {
            directory_root: proj_dir_root,
        }
    );
    assert!(!seeded_proj.present);
    assert_eq!(seeded_proj.current_config_root, None);
    assert_eq!(seeded_proj.preserved_passthrough_count.get(), 0);

    assert!(drifted.summary.present);
    assert!(drifted.summary.drifted_externally);
    assert_eq!(drifted.summary.preserved_passthrough_count.get(), 3);
    let drifted_root = drifted
        .summary
        .current_config_root
        .expect("drifted root must be present");
    assert_eq!(drifted_root.scheme_id(), CommitmentSchemeId::Blake3Bao1k);
    assert_eq!(&drifted_root.as_bytes()[32..64], &[0_u8; 32]);
    assert_ne!(drifted_root, prior_user_root);

    assert_eq!(all_snap.host_configs.len(), 2);
    assert_eq!(
        all_snap.host_configs[0].target_binding,
        ValidatedRedirectBindingParts::User
    );
    assert_eq!(
        all_snap.host_configs[1].target_binding,
        ValidatedRedirectBindingParts::Project {
            directory_root: proj_dir_root,
        }
    );
    assert_eq!(proj_only.host_configs.len(), 1);
    assert_eq!(
        proj_only.host_configs[0].target_binding,
        ValidatedRedirectBindingParts::Project {
            directory_root: proj_dir_root,
        }
    );
} // seed_host_config_simulate_drift_and_inspect_snapshot_enforce_receipts_and_ordering
