//! Unit tests covering [`super::LifecycleSubstituteInstanceId`] constructors, setup validation, factory construction, and `mock.rs` builders/function mock for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::num::NonZeroU64;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    MAX_DIGEST_KEY_BYTE_LENGTH, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use idempotency_store_port::acceptance::IdempotencyStoreCompositionRefusal;
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParamsOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParamsOverrides, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, build_derived_table_plan_params,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    LifecycleHostPlatform, LifecycleLockScope, LifecyclePrivilegeScope,
    MAX_LIFECYCLE_DEADLINE_MILLIS, MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
    MIN_LIFECYCLE_DEADLINE_MILLIS,
};
use crate::reconcile::{LifecycleFingerprintCheckOverrides, build_lifecycle_fingerprint_check};

use super::test::poll_ready;
use crate::port_substitute::{
    AdvanceLifecycleContractClockParamsOverrides, AdvanceLifecycleContractClockPayloadOverrides,
    AdvanceLifecycleSubstituteClockParamsOverrides,
    AdvanceLifecycleSubstituteClockPayloadOverrides, ApplyLifecycleContractFaultParamsOverrides,
    ApplyLifecycleContractFaultPayloadOverrides, DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS,
    LifecycleContractFaultAppliedOverrides, LifecycleHostUnitKeyOverrides,
    LifecycleLockStateSeededOverrides, LifecyclePortContractDepsOverrides,
    LifecyclePortContractFaultMode, LifecyclePortContractFn, LifecyclePortSubstitute,
    LifecyclePortSubstituteConstructorParamsOverrides, LifecycleServiceStateSeededOverrides,
    LifecycleSimulatedLockEntryOverrides, LifecycleSimulatedServiceEntryOverrides,
    LifecycleSubstituteClockAdvancedOverrides, LifecycleSubstituteFromFactoryParams,
    LifecycleSubstituteInstanceId, LifecycleSubstituteInstanceIdConstructorParams,
    LifecycleSubstituteInstanceIdConstructorParamsOverrides,
    LifecycleSubstituteInstanceIdFromNonZeroParams,
    LifecycleSubstituteInstanceIdFromNonZeroParamsOverrides, LifecycleSubstituteSetupError,
    LifecycleSubstituteSnapshotOverrides, LifecycleSubstituteState,
    LifecycleSubstituteStateTransitionedOverrides, LifecycleSubstituteSubjectFactory,
    LifecycleSubstituteSubjectFactoryConstructorParamsOverrides,
    PrepareLifecycleContractSubjectParamsOverrides,
    PrepareLifecycleContractSubjectPayloadOverrides, SeedLifecycleLockStateParamsOverrides,
    SeedLifecycleLockStatePayloadOverrides, SeedLifecycleServiceStateParamsOverrides,
    SeedLifecycleServiceStatePayloadOverrides, SpawnLifecyclePeerInstanceParamsOverrides,
    SpawnLifecyclePeerInstancePayloadOverrides, TransitionLifecycleSubstituteStateParamsOverrides,
    TransitionLifecycleSubstituteStatePayloadOverrides,
    build_advance_lifecycle_contract_clock_params, build_advance_lifecycle_contract_clock_payload,
    build_advance_lifecycle_substitute_clock_params,
    build_advance_lifecycle_substitute_clock_payload, build_apply_lifecycle_contract_fault_params,
    build_apply_lifecycle_contract_fault_payload,
    build_inspect_lifecycle_substitute_snapshot_params,
    build_inspect_lifecycle_substitute_snapshot_payload, build_lifecycle_contract_fault_applied,
    build_lifecycle_host_unit_key, build_lifecycle_lock_state_seeded,
    build_lifecycle_port_contract_deps, build_lifecycle_port_contract_params,
    build_lifecycle_port_contract_payload, build_lifecycle_port_contract_report,
    build_lifecycle_port_substitute, build_lifecycle_port_substitute_constructor_params,
    build_lifecycle_service_state_seeded, build_lifecycle_simulated_lock_entry,
    build_lifecycle_simulated_service_entry, build_lifecycle_substitute_clock_advanced,
    build_lifecycle_substitute_instance_id_constructor_params,
    build_lifecycle_substitute_instance_id_from_nonzero_params,
    build_lifecycle_substitute_snapshot, build_lifecycle_substitute_state_transitioned,
    build_lifecycle_substitute_subject_factory,
    build_lifecycle_substitute_subject_factory_constructor_params,
    build_prepare_lifecycle_contract_subject_params,
    build_prepare_lifecycle_contract_subject_payload, build_seed_lifecycle_lock_state_params,
    build_seed_lifecycle_lock_state_payload, build_seed_lifecycle_service_state_params,
    build_seed_lifecycle_service_state_payload, build_spawn_lifecycle_peer_instance_params,
    build_spawn_lifecycle_peer_instance_payload,
    build_transition_lifecycle_substitute_state_params,
    build_transition_lifecycle_substitute_state_payload, mock_run_lifecycle_port_contract,
};

/// Covers: SI-06@v2, IC-03@v2, BRANCH-INSTANCE-ID-CONSTRUCTORS
/// Contract: LifecycleSubstituteInstanceId::initial() returns 1, from_nonzero wraps NonZeroU64, and try_new rejects 0 while accepting nonzero raw_id.
/// Arrange: NonZeroU64(9), raw_id 5, and raw_id 0.
/// Act: invoke initial, from_nonzero, and try_new on valid and zero inputs.
/// Assert: initial is 1, from_nonzero is 9, try_new(5) is Ok(5), and try_new(0) is Err(ZeroInstanceIdentifier).
#[test]
fn instance_id_constructors_enforce_nonzero_invariant() -> Result<(), Box<dyn Error>> {
    // Arrange
    let nine = NonZeroU64::new(9).ok_or("9 is nonzero")?;

    // Act
    let initial = LifecycleSubstituteInstanceId::initial();
    let from_nz = LifecycleSubstituteInstanceId::from_nonzero(
        LifecycleSubstituteInstanceIdFromNonZeroParams { id: nine },
    );
    let ok =
        LifecycleSubstituteInstanceId::try_new(LifecycleSubstituteInstanceIdConstructorParams {
            raw_id: 5,
        });
    let err =
        LifecycleSubstituteInstanceId::try_new(LifecycleSubstituteInstanceIdConstructorParams {
            raw_id: 0,
        });

    // Assert
    assert_eq!(initial.get(), 1);
    assert_eq!(from_nz.get(), 9);
    assert_eq!(ok.map(LifecycleSubstituteInstanceId::get), Ok(5));
    assert_eq!(
        err,
        Err(LifecycleSubstituteSetupError::ZeroInstanceIdentifier)
    );
    Ok(())
} // instance_id_constructors_enforce_nonzero_invariant

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-SUBSTITUTE-FROM-SUBJECT-FACTORY
/// Contract: LifecyclePortSubstitute::from_subject_factory constructs an isolated substitute paired with a confined IdempotencyStorePortSubstitute at initial_unix_millis in initial_state.
/// Arrange: validated LifecycleSubstituteSubjectFactory, PreCustodySupervisorUnavailable state, and NonZeroU64 timestamp.
/// Act: construct via LifecyclePortSubstitute::from_subject_factory and inspect snapshot and accessors.
/// Assert: instance_id is 1, state is PreCustodySupervisorUnavailable, timestamp matches, and store_call_params matches the factory's store_plan_params.
#[test]
fn from_subject_factory_constructs_isolated_substitute() -> Result<(), Box<dyn Error>> {
    // Arrange
    let factory = build_lifecycle_substitute_subject_factory(Default::default());
    let ts = NonZeroU64::new(DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS.saturating_add(500))
        .ok_or("timestamp is nonzero")?;

    // Act
    let sub = LifecyclePortSubstitute::from_subject_factory(LifecycleSubstituteFromFactoryParams {
        factory: factory.clone(),
        initial_state: LifecycleSubstituteState::PreCustodySupervisorUnavailable,
        initial_unix_millis: ts,
    });
    let snap = sub.inspect_snapshot(
        build_inspect_lifecycle_substitute_snapshot_params(Default::default()),
        build_inspect_lifecycle_substitute_snapshot_payload(Default::default()),
    );

    // Assert
    assert_eq!(sub.instance_id(), LifecycleSubstituteInstanceId::initial());
    assert_eq!(sub.declaration(), factory.declaration());
    assert_eq!(
        sub.configured_deadline_millis(),
        factory.configured_deadline_millis()
    );
    assert_eq!(
        &sub.store_call_params().plan_params,
        factory.store_plan_params()
    );
    assert_eq!(
        snap.active_state,
        LifecycleSubstituteState::PreCustodySupervisorUnavailable
    );
    assert_eq!(snap.current_unix_millis, ts.get());
    assert_eq!(snap.active_lock_count, 0);
    assert_eq!(snap.tracked_service_count, 0);
    assert_eq!(snap.staged_command_count, 0);
    Ok(())
} // from_subject_factory_constructs_isolated_substitute

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-SETUP-ZERO-TIMESTAMP-OR-DEADLINE-REFUSAL
/// Contract: LifecyclePortSubstitute::try_new refuses zero initial_unix_millis and out-of-bounds configured_deadline_millis, and LifecycleSubstituteSubjectFactory::try_new refuses out-of-bounds configured_deadline_millis.
/// Arrange: params with initial_unix_millis = 0, configured_deadline_millis below MIN, and configured_deadline_millis above MAX.
/// Act: call LifecyclePortSubstitute::try_new and LifecycleSubstituteSubjectFactory::try_new on each invalid input.
/// Assert: exact ZeroInitialTimestamp and DeadlineCeilingOutOfBounds errors are returned.
#[test]
fn setup_refuses_zero_timestamp_and_out_of_bounds_deadlines() {
    // Arrange
    let zero_ts = build_lifecycle_port_substitute_constructor_params(
        LifecyclePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(0),
            ..Default::default()
        },
    );
    let low_deadline = MIN_LIFECYCLE_DEADLINE_MILLIS.saturating_sub(1);
    let high_deadline = MAX_LIFECYCLE_DEADLINE_MILLIS.saturating_add(1);
    let sub_low = build_lifecycle_port_substitute_constructor_params(
        LifecyclePortSubstituteConstructorParamsOverrides {
            configured_deadline_millis: Some(low_deadline),
            ..Default::default()
        },
    );
    let sub_high = build_lifecycle_port_substitute_constructor_params(
        LifecyclePortSubstituteConstructorParamsOverrides {
            configured_deadline_millis: Some(high_deadline),
            ..Default::default()
        },
    );
    let fac_low = build_lifecycle_substitute_subject_factory_constructor_params(
        LifecycleSubstituteSubjectFactoryConstructorParamsOverrides {
            configured_deadline_millis: Some(low_deadline),
            ..Default::default()
        },
    );

    // Act
    let res_zero = LifecyclePortSubstitute::try_new(zero_ts);
    let res_sub_low = LifecyclePortSubstitute::try_new(sub_low);
    let res_sub_high = LifecyclePortSubstitute::try_new(sub_high);
    let res_fac_low = LifecycleSubstituteSubjectFactory::try_new(fac_low);

    // Assert
    assert_eq!(
        res_zero.err(),
        Some(LifecycleSubstituteSetupError::ZeroInitialTimestamp)
    );
    assert_eq!(
        res_sub_low.err(),
        Some(LifecycleSubstituteSetupError::DeadlineCeilingOutOfBounds {
            configured_deadline_millis: low_deadline,
        })
    );
    assert_eq!(
        res_sub_high.err(),
        Some(LifecycleSubstituteSetupError::DeadlineCeilingOutOfBounds {
            configured_deadline_millis: high_deadline,
        })
    );
    assert_eq!(
        res_fac_low.err(),
        Some(LifecycleSubstituteSetupError::DeadlineCeilingOutOfBounds {
            configured_deadline_millis: low_deadline,
        })
    );
} // setup_refuses_zero_timestamp_and_out_of_bounds_deadlines

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-SETUP-FINGERPRINT-OR-STORE-REFUSAL
/// Contract: setup validation rejects oversized digest_key, oversized context, unregistered backing store member, and unaccepted store plan parameters.
/// Arrange: params triggering each of FingerprintDigestKeyExceedsMaximum, DigestContextExceedsMaximum, UnregisteredBackingStoreMember, and StoreComposition.
/// Act: call LifecyclePortSubstitute::try_new and LifecycleSubstituteSubjectFactory::try_new on each invalid configuration.
/// Assert: every refusal returns the exact expected LifecycleSubstituteSetupError variant.
#[test]
fn setup_refuses_invalid_fingerprint_bounds_and_backing_store() {
    // Arrange
    let over_key_len = MAX_DIGEST_KEY_BYTE_LENGTH.saturating_add(1);
    let over_key_fp = build_lifecycle_fingerprint_check(LifecycleFingerprintCheckOverrides {
        digest_key: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                    declared_byte_length: over_key_len,
                }),
                secret_bytes: Some(vec![0x11_u8; over_key_len]),
            },
        )),
        ..Default::default()
    });
    let over_ctx_len = MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES.saturating_add(1);
    let over_ctx_fp = build_lifecycle_fingerprint_check(LifecycleFingerprintCheckOverrides {
        context: Some(vec![0x22_u8; over_ctx_len]),
        ..Default::default()
    });
    let empty_store = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::new()),
    });
    let missing_ops_plan = IdempotencyStorePlanParams::from_operations(
        build_derived_table_plan_params(DerivedTablePlanParamsOverrides {
            primary_table: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            additional_tables: Some(BTreeSet::new()),
            primary_operation: Some(IdempotencyStoreOperationKind::AcquireStageLease),
            additional_operations: Some(BTreeSet::new()),
            ..Default::default()
        }),
    );
    let expected_store_comp = LifecycleSubstituteSetupError::StoreComposition(
        IdempotencyStoreCompositionRefusal::OperationNotAdmittedForHolder {
            namespace: missing_ops_plan.namespace().clone(),
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
        },
    );

    // Act
    let err_key =
        LifecyclePortSubstitute::try_new(build_lifecycle_port_substitute_constructor_params(
            LifecyclePortSubstituteConstructorParamsOverrides {
                fingerprint_check: Some(over_key_fp),
                ..Default::default()
            },
        ))
        .err();
    let err_ctx = LifecycleSubstituteSubjectFactory::try_new(
        build_lifecycle_substitute_subject_factory_constructor_params(
            LifecycleSubstituteSubjectFactoryConstructorParamsOverrides {
                fingerprint_check: Some(over_ctx_fp),
                ..Default::default()
            },
        ),
    )
    .err();
    let err_unreg =
        LifecyclePortSubstitute::try_new(build_lifecycle_port_substitute_constructor_params(
            LifecyclePortSubstituteConstructorParamsOverrides {
                idempotency_store: Some(empty_store),
                ..Default::default()
            },
        ))
        .err();
    let err_store_comp = LifecycleSubstituteSubjectFactory::try_new(
        build_lifecycle_substitute_subject_factory_constructor_params(
            LifecycleSubstituteSubjectFactoryConstructorParamsOverrides {
                store_plan_params: Some(missing_ops_plan.clone()),
                ..Default::default()
            },
        ),
    )
    .err();
    let err_sub_comp =
        LifecyclePortSubstitute::try_new(build_lifecycle_port_substitute_constructor_params(
            LifecyclePortSubstituteConstructorParamsOverrides {
                store_call_params: Some(build_idempotency_store_call_params(
                    IdempotencyStoreCallParamsOverrides {
                        identifier: Some(IdempotencyStoreIdentifier::Redb),
                        plan_params: Some(missing_ops_plan),
                    },
                )),
                ..Default::default()
            },
        ))
        .err();

    // Assert
    assert_eq!(
        err_key,
        Some(
            LifecycleSubstituteSetupError::FingerprintDigestKeyExceedsMaximum {
                actual_byte_length: over_key_len,
                max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
            }
        )
    );
    assert_eq!(
        err_ctx,
        Some(LifecycleSubstituteSetupError::DigestContextExceedsMaximum {
            actual_byte_length: over_ctx_len,
            max_byte_length: MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        err_unreg,
        Some(
            LifecycleSubstituteSetupError::UnregisteredBackingStoreMember {
                identifier: IdempotencyStoreIdentifier::Redb,
            }
        )
    );
    assert_eq!(err_store_comp, Some(expected_store_comp.clone()));
    assert_eq!(err_sub_comp, Some(expected_store_comp));
} // setup_refuses_invalid_fingerprint_bounds_and_backing_store

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-SETUP-VALID
/// Contract: valid setup parameters construct LifecyclePortSubstitute and LifecycleSubstituteSubjectFactory and expose all non-consuming accessors.
/// Arrange: valid default substitute and subject factory constructor parameters.
/// Act: invoke try_new on both types and query every metadata accessor.
/// Assert: both succeed and project matching declaration, deadline ceiling, store deps/plan, fingerprint check, and initial timestamp.
#[test]
fn valid_setup_constructs_substitute_and_factory_with_accessors() -> Result<(), Box<dyn Error>> {
    // Arrange
    let sub_params = build_lifecycle_port_substitute_constructor_params(Default::default());
    let fac_params =
        build_lifecycle_substitute_subject_factory_constructor_params(Default::default());

    // Act
    let sub = LifecyclePortSubstitute::try_new(sub_params.clone())?;
    let fac = LifecycleSubstituteSubjectFactory::try_new(fac_params.clone())?;

    // Assert
    assert_eq!(sub.instance_id(), LifecycleSubstituteInstanceId::initial());
    assert_eq!(sub.declaration(), &sub_params.declaration);
    assert_eq!(
        sub.configured_deadline_millis(),
        sub_params.configured_deadline_millis
    );
    assert_eq!(
        sub.idempotency_store().members.len(),
        sub_params.idempotency_store.members.len()
    );
    assert_eq!(sub.store_call_params(), &sub_params.store_call_params);
    assert_eq!(sub.fingerprint_check(), &sub_params.fingerprint_check);
    assert_eq!(fac.declaration(), &fac_params.declaration);
    assert_eq!(fac.store_factory(), &fac_params.store_factory);
    assert_eq!(fac.store_plan_params(), &fac_params.store_plan_params);
    assert_eq!(
        fac.configured_deadline_millis(),
        fac_params.configured_deadline_millis
    );
    assert_eq!(fac.fingerprint_check(), &fac_params.fingerprint_check);
    assert_eq!(
        fac.default_initial_nonzero_unix_millis().get(),
        DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS
    );
    Ok(())
} // valid_setup_constructs_substitute_and_factory_with_accessors

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-TEST-SUPPORT-BUILDERS-AND-FUNCTION-MOCK
/// Contract: every mock.rs builder returns valid defaults and mock_run_lifecycle_port_contract matches LifecyclePortContractFn and resolves to Ok(report).
/// Arrange: invoke all mock builders with default overrides and wire mock_run_lifecycle_port_contract through LifecyclePortContractFn.
/// Act: poll mock_run_lifecycle_port_contract synchronously and inspect constructed fixtures.
/// Assert: mock_run_lifecycle_port_contract resolves to the default LifecyclePortContractReport and all built fixtures carry expected defaults.
#[test]
fn test_support_builders_and_function_mock_produce_valid_defaults() -> Result<(), Box<dyn Error>> {
    // Arrange
    let id_nz = build_lifecycle_substitute_instance_id_from_nonzero_params(
        LifecycleSubstituteInstanceIdFromNonZeroParamsOverrides::default(),
    );
    let id_cp = build_lifecycle_substitute_instance_id_constructor_params(
        LifecycleSubstituteInstanceIdConstructorParamsOverrides::default(),
    );
    let unit_key = build_lifecycle_host_unit_key(LifecycleHostUnitKeyOverrides::default());
    let lock_entry =
        build_lifecycle_simulated_lock_entry(LifecycleSimulatedLockEntryOverrides::default());
    let svc_entry =
        build_lifecycle_simulated_service_entry(LifecycleSimulatedServiceEntryOverrides::default());
    let snap = build_lifecycle_substitute_snapshot(LifecycleSubstituteSnapshotOverrides::default());
    let sub = build_lifecycle_port_substitute(Default::default());
    let _spawn_p =
        build_spawn_lifecycle_peer_instance_params(SpawnLifecyclePeerInstanceParamsOverrides);
    let _spawn_pl =
        build_spawn_lifecycle_peer_instance_payload(SpawnLifecyclePeerInstancePayloadOverrides);
    let trans_p = build_transition_lifecycle_substitute_state_params(
        TransitionLifecycleSubstituteStateParamsOverrides::default(),
    );
    let _trans_pl = build_transition_lifecycle_substitute_state_payload(
        TransitionLifecycleSubstituteStatePayloadOverrides,
    );
    let trans_out = build_lifecycle_substitute_state_transitioned(
        LifecycleSubstituteStateTransitionedOverrides::default(),
    );
    let adv_p = build_advance_lifecycle_substitute_clock_params(
        AdvanceLifecycleSubstituteClockParamsOverrides::default(),
    );
    let _adv_pl = build_advance_lifecycle_substitute_clock_payload(
        AdvanceLifecycleSubstituteClockPayloadOverrides,
    );
    let adv_out = build_lifecycle_substitute_clock_advanced(
        LifecycleSubstituteClockAdvancedOverrides::default(),
    );
    let seed_lock_p =
        build_seed_lifecycle_lock_state_params(SeedLifecycleLockStateParamsOverrides::default());
    let seed_lock_pl =
        build_seed_lifecycle_lock_state_payload(SeedLifecycleLockStatePayloadOverrides::default());
    let seed_lock_out =
        build_lifecycle_lock_state_seeded(LifecycleLockStateSeededOverrides::default());
    let seed_svc_p = build_seed_lifecycle_service_state_params(
        SeedLifecycleServiceStateParamsOverrides::default(),
    );
    let seed_svc_pl = build_seed_lifecycle_service_state_payload(
        SeedLifecycleServiceStatePayloadOverrides::default(),
    );
    let seed_svc_out =
        build_lifecycle_service_state_seeded(LifecycleServiceStateSeededOverrides::default());
    let cc_p = build_advance_lifecycle_contract_clock_params(
        AdvanceLifecycleContractClockParamsOverrides::default(),
    );
    let _cc_pl = build_advance_lifecycle_contract_clock_payload(
        AdvanceLifecycleContractClockPayloadOverrides,
    );
    let cf_p = build_apply_lifecycle_contract_fault_params(
        ApplyLifecycleContractFaultParamsOverrides::default(),
    );
    let cf_pl = build_apply_lifecycle_contract_fault_payload(
        ApplyLifecycleContractFaultPayloadOverrides::default(),
    );
    let cf_out =
        build_lifecycle_contract_fault_applied(LifecycleContractFaultAppliedOverrides::default());
    let ps_p = build_prepare_lifecycle_contract_subject_params(
        PrepareLifecycleContractSubjectParamsOverrides::default(),
    );
    let _ps_pl = build_prepare_lifecycle_contract_subject_payload(
        PrepareLifecycleContractSubjectPayloadOverrides,
    );
    let factory = build_lifecycle_substitute_subject_factory(Default::default());
    let deps =
        build_lifecycle_port_contract_deps(Arc::new(factory), LifecyclePortContractDepsOverrides);
    let params = build_lifecycle_port_contract_params(Default::default());
    let payload = build_lifecycle_port_contract_payload(Default::default());
    let expected_report = build_lifecycle_port_contract_report(Default::default());
    let runner_fn: LifecyclePortContractFn = mock_run_lifecycle_port_contract;

    // Act
    let actual_report = poll_ready(runner_fn(&deps, params, payload))??;

    // Assert
    assert_eq!(id_nz.id.get(), 1);
    assert_eq!(id_cp.raw_id, 1);
    assert_eq!(unit_key.host_platform, LifecycleHostPlatform::Linux);
    assert_eq!(
        unit_key.privilege_scope,
        LifecyclePrivilegeScope::UserPersistent
    );
    assert_eq!(
        unit_key.lock_scope,
        LifecycleLockScope::UserPrincipalSingleInstance
    );
    assert_eq!(
        unit_key.principal_id_form,
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert!(lock_entry.lease_expires_at_unix_millis > lock_entry.acquired_at_unix_millis);
    assert!(svc_entry.active_binary_root.is_some());
    assert_eq!(snap.active_state, LifecycleSubstituteState::Healthy);
    assert_eq!(sub.instance_id().get(), 1);
    assert_eq!(trans_p.target_state, LifecycleSubstituteState::Healthy);
    assert_eq!(
        trans_out.active_state,
        LifecycleSubstituteState::PreCustodySupervisorUnavailable
    );
    assert!(adv_p.delta_millis > 0);
    assert!(adv_out.current_unix_millis > adv_out.previous_unix_millis);
    assert!(seed_lock_pl.entry.is_some());
    assert_eq!(seed_lock_p.unit_key, seed_lock_out.unit_key);
    assert!(seed_svc_pl.entry.is_some());
    assert_eq!(seed_svc_p.unit_key, seed_svc_out.unit_key);
    assert!(cc_p.delta_millis > 0);
    assert_eq!(cf_p.fault_mode, LifecyclePortContractFaultMode::Normal);
    assert!(cf_pl.target_unit.is_none());
    assert_eq!(
        cf_out.active_fault_mode,
        LifecyclePortContractFaultMode::Normal
    );
    assert_eq!(
        ps_p.initial_unix_millis,
        DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS
    );
    assert!(params.require_fault_injection);
    assert_eq!(actual_report, expected_report);
    Ok(())
} // test_support_builders_and_function_mock_produce_valid_defaults
