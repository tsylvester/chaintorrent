//! Unit tests for `evaluate_schedule_and_power_gate`, `OwnedSeedHostAdapter::try_new`,
//! `construct_owned_seed_host_adapter`, accessors, `environment_state`, `update_environment_state`,
//! and secret-free `Debug` in [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::Debug;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use clock_port::call::{CallClockDepsOverrides, build_call_clock_deps};
use clock_port::declaration::{ClockIdentifier, ClockOperationKind};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockRefusalDetail,
};
use filesystem_port::declaration::{
    FilesystemDeclarationOverrides, FilesystemHolderScope, FilesystemIdentifier,
    FilesystemOperationKind, build_filesystem_declaration,
};
use filesystem_port::error::{
    FilesystemError, FilesystemErrorNewParams, FilesystemMutatingOperationKind,
    FilesystemPreCustodyDisposition, FilesystemPreCustodyRefusalDetail,
    FilesystemStageErrorContext, FilesystemStageErrorContextNewParams,
    FilesystemStageOperationContext, FilesystemStageScopeContext, FilesystemTypedFailure,
};
use filesystem_port::port_substitute::{
    FilesystemPortSubstituteConstructorParamsOverrides, build_filesystem_port_substitute,
};
use hashing_port::call::{HashingCallDepsOverrides, build_hashing_call_deps};
use hashing_port::declaration::{HashingIdentifier, HashingOperationKind};
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, build_idempotency_store_call_deps,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, PreCustodyRefusalErrorParams,
};
use seed_host_port::declaration::{SeedHostDeclarationError, SeedHostIdentifier};
use storage_port::call::{StorageCallDepsConstructorParamsOverrides, build_storage_call_deps};
use storage_port::declaration::{StorageIdentifier, StorageTableId};
use storage_port::error::{
    EmptyStorageUnconsumedInputsParams, PreCustodyRefusalStorageErrorParams, StorageError,
    StoragePreCustodyDisposition, StorageRecoverableRefusalDetail, StorageUnconsumedInputs,
};
use transport_port::call::{TransportCallDepsOverrides, build_transport_call_deps};
use transport_port::declaration::{TransportIdentifier, TransportOperationKind};
use transport_port::error::{
    TransportError, TransportUnselectedIdentifierDisposition,
    TransportUnselectedIdentifierErrorParams,
};

use crate::declaration::OwnedSeedHostDeclarationError;
use crate::error::{
    OwnedClockDependencyErrorParams, OwnedDeclarationInvariantErrorParams,
    OwnedFilesystemDependencyErrorParams, OwnedHashingDependencyErrorParams,
    OwnedIdempotencyStoreDependencyErrorParams, OwnedPauseReason, OwnedSeedHostError,
    OwnedStorageDependencyErrorParams, OwnedTransportDependencyErrorParams,
};
use crate::settings::{
    ScheduleDayOfWeek, SeedingScheduleWindow, SeedingScheduleWindowConstructorParams,
};

use super::interface::{
    ConstructOwnedSeedHostAdapterFn, EvaluateScheduleAndPowerGateDeps,
    EvaluateScheduleAndPowerGateFn, EvaluateScheduleAndPowerGateParams,
    EvaluateScheduleAndPowerGatePayload, OwnedHostEnvironmentState, OwnedSeedHostAdapter,
    OwnedSeedHostAdapterConstructorParams, ReadEnvironmentStateParams, ReadEnvironmentStatePayload,
    UpdateEnvironmentStateParams, UpdateEnvironmentStatePayload,
};
use super::mock::{
    ConstructOwnedSeedHostAdapterDepsOverrides, ConstructOwnedSeedHostAdapterParamsOverrides,
    ConstructOwnedSeedHostAdapterPayloadOverrides, OwnedFilesystemCollaboratorOverrides,
    OwnedSeedHostAdapterConstructorParamsOverrides, build_construct_owned_seed_host_adapter_deps,
    build_construct_owned_seed_host_adapter_params,
    build_construct_owned_seed_host_adapter_payload, build_default_inner_deps,
    build_owned_filesystem_collaborator, build_owned_seed_host_adapter,
    build_owned_seed_host_adapter_constructor_params, mock_construct_owned_seed_host_adapter,
    mock_evaluate_schedule_and_power_gate,
};
use super::{construct_owned_seed_host_adapter, evaluate_schedule_and_power_gate};

// Covers: ST-06, BRANCH-PAUSE-GATE-BATTERY-PAUSED, BRANCH-PAUSE-GATE-METERED-PAUSED, BRANCH-PAUSE-GATE-OUTSIDE-SCHEDULE-WINDOW, BRANCH-PAUSE-GATE-ADMITTED
// Contract: evaluate_schedule_and_power_gate prioritizes battery pause, then metered pause, then half-open UTC schedule windows, and admits when no pause condition fires.
// Arrange: one Monday 09:00..17:00 UTC schedule window and four payloads covering battery, metered, outside-window, and admitted states.
// Act: evaluate evaluate_schedule_and_power_gate across all four states and confirm function-pointer parity with EvaluateScheduleAndPowerGateFn.
// Assert: returns Err(OnBatteryPower), Err(MeteredNetworkActive), Err(OutsideScheduleWindow), and Ok(()) in exact order.
#[test]
fn schedule_and_power_gate_enforces_priority_and_half_open_windows() {
    // Arrange
    let gate_fn: EvaluateScheduleAndPowerGateFn = evaluate_schedule_and_power_gate;
    let mock_fn: EvaluateScheduleAndPowerGateFn = mock_evaluate_schedule_and_power_gate;
    let window = SeedingScheduleWindow::try_new(SeedingScheduleWindowConstructorParams {
        days: BTreeSet::from([ScheduleDayOfWeek::Monday]),
        start_minute_utc: 540,
        end_minute_utc: 1_020,
    })
    .expect("valid Monday 09:00..17:00 UTC window");
    let windows = [window];
    let deps = EvaluateScheduleAndPowerGateDeps {};
    let params = EvaluateScheduleAndPowerGateParams {
        schedule_windows: &windows,
        pause_on_battery: true,
        pause_on_metered_connection: true,
    };

    // Act
    let battery_res = gate_fn(
        &deps,
        params,
        EvaluateScheduleAndPowerGatePayload {
            utc_day: ScheduleDayOfWeek::Monday,
            utc_minute_of_day: 600,
            environment: OwnedHostEnvironmentState {
                on_battery: true,
                metered_network: true,
            },
        },
    );
    let metered_res = gate_fn(
        &deps,
        params,
        EvaluateScheduleAndPowerGatePayload {
            utc_day: ScheduleDayOfWeek::Monday,
            utc_minute_of_day: 600,
            environment: OwnedHostEnvironmentState {
                on_battery: false,
                metered_network: true,
            },
        },
    );
    let outside_end_res = gate_fn(
        &deps,
        params,
        EvaluateScheduleAndPowerGatePayload {
            utc_day: ScheduleDayOfWeek::Monday,
            utc_minute_of_day: 1_020,
            environment: OwnedHostEnvironmentState {
                on_battery: false,
                metered_network: false,
            },
        },
    );
    let admitted_res = gate_fn(
        &deps,
        params,
        EvaluateScheduleAndPowerGatePayload {
            utc_day: ScheduleDayOfWeek::Monday,
            utc_minute_of_day: 540,
            environment: OwnedHostEnvironmentState {
                on_battery: false,
                metered_network: false,
            },
        },
    );
    let mock_res = mock_fn(
        &deps,
        params,
        EvaluateScheduleAndPowerGatePayload {
            utc_day: ScheduleDayOfWeek::Sunday,
            utc_minute_of_day: 0,
            environment: OwnedHostEnvironmentState {
                on_battery: true,
                metered_network: true,
            },
        },
    );

    // Assert
    assert_eq!(battery_res, Err(OwnedPauseReason::OnBatteryPower));
    assert_eq!(metered_res, Err(OwnedPauseReason::MeteredNetworkActive));
    assert_eq!(
        outside_end_res,
        Err(OwnedPauseReason::OutsideScheduleWindow)
    );
    assert_eq!(admitted_res, Ok(()));
    assert_eq!(mock_res, Ok(()));
}

// Covers: SW-03@v2, XA-04@v4, BRANCH-ADAPTER-NEW-DECLARATION-OR-SECRET-REFUSED
// Contract: OwnedSeedHostAdapter::try_new refuses a non-WrappingKey digest_secret with DeclarationInvariant before touching any inner port.
// Arrange: constructor params carrying a DerivedKeyMaterial SecretWrapper instead of WrappingKey.
// Act: invoke OwnedSeedHostAdapter::try_new.
// Assert: returns whole expected OwnedSeedHostError (DeclarationInvariant over ZeroDeduplicationIdentity).
#[test]
fn adapter_try_new_refuses_non_wrapping_key_digest_secret() {
    // Arrange
    let wrong_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x42_u8; 32]),
    });
    let params = build_owned_seed_host_adapter_constructor_params(
        OwnedSeedHostAdapterConstructorParamsOverrides {
            digest_secret: Some(wrong_secret),
            ..OwnedSeedHostAdapterConstructorParamsOverrides::default()
        },
    );
    let expected_err =
        OwnedSeedHostError::from_declaration_error(OwnedDeclarationInvariantErrorParams {
            operation: None,
            source: OwnedSeedHostDeclarationError::SeedHostDeclaration(
                SeedHostDeclarationError::ZeroDeduplicationIdentity,
            ),
            unconsumed_single_use_ticket: None,
        });

    // Act
    let err = OwnedSeedHostAdapter::try_new(params).expect_err("non-WrappingKey must be refused");

    // Assert
    assert_eq!(err, expected_err);
}

// Covers: SW-05@v2, PR-05, XA-04@v4, XA-10@v3, BRANCH-ADAPTER-NEW-CLOCK-OR-FILESYSTEM-UNWIRED
// Contract: OwnedSeedHostAdapter::try_new refuses unwired clock_deps or non-CiphertextStore filesystem declarations while preserving ClockError / FilesystemError via Error::source.
// Arrange: constructor params with empty clock_deps, and constructor params with PlaintextCasStore filesystem declaration.
// Act: call OwnedSeedHostAdapter::try_new on both invalid bundles.
// Assert: returns whole expected OwnedSeedHostError and exact downcast ClockError / FilesystemError via Error::source.
#[test]
fn adapter_try_new_refuses_unwired_clock_or_wrong_filesystem_scope() {
    // Arrange
    let mut missing_clock_inner = build_default_inner_deps();
    missing_clock_inner.clock_deps = Arc::new(build_call_clock_deps(
        BTreeMap::new(),
        CallClockDepsOverrides::default(),
    ));
    let missing_clock_params = build_owned_seed_host_adapter_constructor_params(
        OwnedSeedHostAdapterConstructorParamsOverrides {
            inner_deps: Some(missing_clock_inner),
            ..OwnedSeedHostAdapterConstructorParamsOverrides::default()
        },
    );

    let wrong_fs_decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        identifier: Some(FilesystemIdentifier::Os),
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        ..FilesystemDeclarationOverrides::default()
    });
    let wrong_fs_sub =
        build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
            declaration: Some(wrong_fs_decl.clone()),
            ..FilesystemPortSubstituteConstructorParamsOverrides::default()
        });
    let mut wrong_fs_inner = build_default_inner_deps();
    wrong_fs_inner.filesystem = build_owned_filesystem_collaborator(
        Arc::new(wrong_fs_sub),
        OwnedFilesystemCollaboratorOverrides {
            identifier: Some(FilesystemIdentifier::Os),
            declaration: Some(wrong_fs_decl),
        },
    );
    let wrong_fs_params = build_owned_seed_host_adapter_constructor_params(
        OwnedSeedHostAdapterConstructorParamsOverrides {
            inner_deps: Some(wrong_fs_inner),
            ..OwnedSeedHostAdapterConstructorParamsOverrides::default()
        },
    );

    let make_expected_clock_source = || {
        ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::ValueRefusal,
            cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::UnselectedIdentifier {
                identifier: ClockIdentifier::OsClock,
            }),
        })
    };
    let make_expected_fs_source = || {
        FilesystemError::new(FilesystemErrorNewParams {
            stage_context: FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
                scope: FilesystemStageScopeContext::Ciphertext {
                    optional_merkle_root: None,
                },
                operation: FilesystemStageOperationContext::UnkeyedMutation {
                    operation_kind: FilesystemMutatingOperationKind::AtomicTempThenRenameWrite,
                },
                optional_member_identifier: Some(FilesystemIdentifier::Os),
            }),
            failure: FilesystemTypedFailure::PreCustodyRefusal {
                disposition: FilesystemPreCustodyDisposition::ValueRefusal,
                detail: FilesystemPreCustodyRefusalDetail::UnselectedIdentifier {
                    identifier: FilesystemIdentifier::Os,
                },
                optional_recovered_inputs: None,
            },
        })
    };
    let expected_clock_err =
        OwnedSeedHostError::from_clock_error(OwnedClockDependencyErrorParams {
            operation: None,
            clock_operation: ClockOperationKind::MonotonicSample,
            source: make_expected_clock_source(),
        });
    let expected_fs_err =
        OwnedSeedHostError::from_filesystem_error(OwnedFilesystemDependencyErrorParams {
            operation: None,
            filesystem_operation: FilesystemOperationKind::AtomicTempThenRenameWrite,
            source: make_expected_fs_source(),
        });

    // Act
    let clock_err =
        OwnedSeedHostAdapter::try_new(missing_clock_params).expect_err("unwired clock must fail");
    let fs_err = OwnedSeedHostAdapter::try_new(wrong_fs_params)
        .expect_err("PlaintextCasStore filesystem must fail");

    // Assert
    assert_eq!(clock_err, expected_clock_err);
    assert_eq!(
        clock_err
            .source()
            .and_then(|s| s.downcast_ref::<ClockError>()),
        Some(&make_expected_clock_source())
    );
    assert_eq!(fs_err, expected_fs_err);
    assert_eq!(
        fs_err
            .source()
            .and_then(|s| s.downcast_ref::<FilesystemError>()),
        Some(&make_expected_fs_source())
    );
}

// Covers: SW-03@v2, SW-05@v2, XA-03@v2, XA-04@v4, BRANCH-ADAPTER-NEW-INNER-PORT-UNWIRED
// Contract: OwnedSeedHostAdapter::try_new refuses missing storage, transport, hashing, or idempotency-store collaborators while preserving each inner port error via Error::source.
// Arrange: four constructor parameter bundles each omitting one inner collaborator (storage, transport, hashing, idempotency_store).
// Act: invoke OwnedSeedHostAdapter::try_new on each bundle.
// Assert: each returns the whole expected OwnedSeedHostError and exact downcast inner port error via Error::source.
#[test]
fn adapter_try_new_refuses_unwired_storage_transport_hashing_or_store() {
    // Arrange
    let mut no_storage = build_default_inner_deps();
    no_storage.storage_deps = build_storage_call_deps(StorageCallDepsConstructorParamsOverrides {
        members: Some(Vec::new()),
    });
    let mut no_transport = build_default_inner_deps();
    no_transport.transport_deps =
        build_transport_call_deps(BTreeMap::new(), TransportCallDepsOverrides);
    let mut no_hashing = build_default_inner_deps();
    no_hashing.hashing_deps = build_hashing_call_deps(HashingCallDepsOverrides {
        members: Some(BTreeMap::new()),
    });
    let mut no_store = build_default_inner_deps();
    no_store.idempotency_store_deps =
        build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
            members: Some(BTreeMap::new()),
        });

    let p_storage = build_owned_seed_host_adapter_constructor_params(
        OwnedSeedHostAdapterConstructorParamsOverrides {
            inner_deps: Some(no_storage),
            ..OwnedSeedHostAdapterConstructorParamsOverrides::default()
        },
    );
    let p_transport = build_owned_seed_host_adapter_constructor_params(
        OwnedSeedHostAdapterConstructorParamsOverrides {
            inner_deps: Some(no_transport),
            ..OwnedSeedHostAdapterConstructorParamsOverrides::default()
        },
    );
    let p_hashing = build_owned_seed_host_adapter_constructor_params(
        OwnedSeedHostAdapterConstructorParamsOverrides {
            inner_deps: Some(no_hashing),
            ..OwnedSeedHostAdapterConstructorParamsOverrides::default()
        },
    );
    let p_store = build_owned_seed_host_adapter_constructor_params(
        OwnedSeedHostAdapterConstructorParamsOverrides {
            inner_deps: Some(no_store),
            ..OwnedSeedHostAdapterConstructorParamsOverrides::default()
        },
    );

    let make_storage_src = || {
        StorageError::from_pre_custody_refusal(PreCustodyRefusalStorageErrorParams {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            detail: StorageRecoverableRefusalDetail::UnselectedIdentifier {
                identifier: StorageIdentifier::Redb,
            },
            context: None,
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
                EmptyStorageUnconsumedInputsParams {},
            ),
        })
    };
    let make_transport_src = || {
        TransportError::unselected_identifier(TransportUnselectedIdentifierErrorParams {
            identifier: TransportIdentifier::Rqbit,
            disposition: TransportUnselectedIdentifierDisposition::ValueRefusal,
            operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
            idempotency_key: None,
        })
    };
    let make_hashing_src = || {
        HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                detail: HashingRecoverableRefusalDetail::UnselectedIdentifier {
                    identifier: HashingIdentifier::CtMerkle,
                },
                unconsumed_single_use_inputs: Vec::new(),
            },
        })
    };
    let make_store_src = || {
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                identifier: IdempotencyStoreIdentifier::Redb,
            },
            unconsumed_single_use_slots: Vec::new(),
        })
    };

    // Act
    let storage_err = OwnedSeedHostAdapter::try_new(p_storage).expect_err("missing storage");
    let transport_err = OwnedSeedHostAdapter::try_new(p_transport).expect_err("missing transport");
    let hashing_err = OwnedSeedHostAdapter::try_new(p_hashing).expect_err("missing hashing");
    let store_err = OwnedSeedHostAdapter::try_new(p_store).expect_err("missing idempotency store");

    // Assert
    assert_eq!(
        storage_err,
        OwnedSeedHostError::from_storage_error(OwnedStorageDependencyErrorParams {
            operation: None,
            storage_table: StorageTableId::CiphertextIndex,
            source: make_storage_src(),
        })
    );
    assert_eq!(
        storage_err
            .source()
            .and_then(|s| s.downcast_ref::<StorageError>()),
        Some(&make_storage_src())
    );
    assert_eq!(
        transport_err,
        OwnedSeedHostError::from_transport_error(OwnedTransportDependencyErrorParams {
            operation: None,
            transport_operation: TransportOperationKind::StageVerifiedObjectForSeeding,
            source: make_transport_src(),
        })
    );
    assert_eq!(
        transport_err
            .source()
            .and_then(|s| s.downcast_ref::<TransportError>()),
        Some(&make_transport_src())
    );
    assert_eq!(
        hashing_err,
        OwnedSeedHostError::from_hashing_error(OwnedHashingDependencyErrorParams {
            operation: None,
            hashing_operation: HashingOperationKind::VerifySliceProof,
            source: make_hashing_src(),
        })
    );
    assert_eq!(
        hashing_err
            .source()
            .and_then(|s| s.downcast_ref::<HashingError>()),
        Some(&make_hashing_src())
    );
    assert_eq!(
        store_err,
        OwnedSeedHostError::from_idempotency_store_error(
            OwnedIdempotencyStoreDependencyErrorParams {
                operation: None,
                store_operation: IdempotencyStoreOperationKind::AcquireStageLease,
                source: make_store_src(),
            }
        )
    );
    assert_eq!(
        store_err
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreError>()),
        Some(&make_store_src())
    );
}

// Covers: SW-03@v2, ST-06, RO-04, BRANCH-ADAPTER-NEW-VALID, BRANCH-ADAPTER-INSPECT-ENV-AND-DEBUG
// Contract: construct_owned_seed_host_adapter constructs OwnedSeedHostAdapter with zero I/O, exposes immutable metadata accessors, updates environment_state atomically, and renders secret-free Debug text.
// Arrange: default valid factory deps, params, and payload carrying a 0x5A-filled WrappingKey.
// Act: invoke construct_owned_seed_host_adapter, inspect accessors, update environment_state, and format Debug.
// Assert: declaration member_id is Owned, environment_state reflects update, and Debug includes declaration_bundle without leaking raw key bytes.
#[test]
fn construct_adapter_accessors_environment_update_and_secret_free_debug() {
    // Arrange
    let factory_fn: ConstructOwnedSeedHostAdapterFn = construct_owned_seed_host_adapter;
    let mock_factory_fn: ConstructOwnedSeedHostAdapterFn = mock_construct_owned_seed_host_adapter;
    let deps = build_construct_owned_seed_host_adapter_deps(
        ConstructOwnedSeedHostAdapterDepsOverrides::default(),
    );
    let params = build_construct_owned_seed_host_adapter_params(
        ConstructOwnedSeedHostAdapterParamsOverrides::default(),
    );
    let payload = build_construct_owned_seed_host_adapter_payload(
        ConstructOwnedSeedHostAdapterPayloadOverrides::default(),
    );

    // Act
    let constructed = factory_fn(&deps, params.clone(), payload).expect("factory must succeed");
    let adapter = constructed.adapter;
    let initial_env = adapter.environment_state(
        ReadEnvironmentStateParams {},
        ReadEnvironmentStatePayload {},
    );
    let updated_env = adapter.update_environment_state(
        UpdateEnvironmentStateParams {
            environment: OwnedHostEnvironmentState {
                on_battery: true,
                metered_network: false,
            },
        },
        UpdateEnvironmentStatePayload {},
    );
    let observed_env = adapter.environment_state(
        ReadEnvironmentStateParams {},
        ReadEnvironmentStatePayload {},
    );
    let debug_text = format!("{adapter:?}");
    let mock_constructed = mock_factory_fn(
        &deps,
        params,
        build_construct_owned_seed_host_adapter_payload(
            ConstructOwnedSeedHostAdapterPayloadOverrides::default(),
        ),
    )
    .expect("mock factory must succeed");
    let builder_adapter = build_owned_seed_host_adapter(Default::default());
    let _ = ClockIdentifier::OsClock;
    let _ = OwnedSeedHostAdapterConstructorParams::fmt;

    // Assert
    assert_eq!(adapter.declaration().member_id(), SeedHostIdentifier::Owned);
    assert_eq!(
        adapter.declaration_bundle().declaration(),
        adapter.declaration()
    );
    assert_eq!(
        adapter.store_namespace().as_str(),
        super::OWNED_SEED_HOST_DEFAULT_STORE_NAMESPACE
    );
    assert_eq!(
        adapter.store_timing_policy(),
        builder_adapter.store_timing_policy()
    );
    assert_eq!(adapter.settings(), builder_adapter.settings());
    assert_eq!(
        initial_env,
        OwnedHostEnvironmentState {
            on_battery: false,
            metered_network: false,
        }
    );
    assert_eq!(
        updated_env,
        OwnedHostEnvironmentState {
            on_battery: true,
            metered_network: false,
        }
    );
    assert_eq!(observed_env, updated_env);
    assert!(debug_text.contains("OwnedSeedHostAdapter"));
    assert!(debug_text.contains("declaration_bundle"));
    assert!(debug_text.contains("store_namespace"));
    assert!(!debug_text.contains("5a5a5a5a"));
    assert_eq!(
        mock_constructed.adapter.declaration().member_id(),
        SeedHostIdentifier::Owned
    );
}
