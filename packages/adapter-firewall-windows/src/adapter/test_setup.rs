//! Unit tests for `build_windows_firewall_adapter`, `WindowsFirewallAdapter::try_new`, `WindowsFirewallAdapterSetupError`, accessors, and metadata-only `Debug`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use firewall_port::declaration::{FirewallDeclarationError, FirewallIdentifier};
use firewall_port::port_substitute::FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyNamespaceConstructorParams, IdempotencyRecordTableKind,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    IdempotencyStorePlanParamsConstructorParams, RetentionAndLeasePolicy,
    RetentionAndLeasePolicyConstructorParams, build_idempotency_store_declaration,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStoreSubstituteState,
    IdempotencyStoreSubstituteSubjectFactory,
    IdempotencyStoreSubstituteSubjectFactoryConstructorParams, SubstituteFromFactoryParams,
};

use crate::declaration::WINDOWS_FIREWALL_IDENTIFIER;

use super::{
    BuildWindowsFirewallAdapterFn, MAX_WINDOWS_FIREWALL_OS_RULE_NAME_BYTES,
    TEST_WINDOWS_FIREWALL_INITIAL_UNIX_MILLIS, WINDOWS_FIREWALL_ADAPTER_TRACING_TARGET,
    WINDOWS_FIREWALL_PRESENCE_DIGEST_SLOT_INDEX, WINDOWS_FIREWALL_RULE_DIGEST_SLOT_INDEX,
    WINDOWS_FIREWALL_RULE_NAME_SEPARATOR, WindowsFirewallAdapter, WindowsFirewallAdapterDeps,
    WindowsFirewallAdapterDepsOverrides, WindowsFirewallAdapterParamsOverrides,
    WindowsFirewallAdapterPayload, WindowsFirewallAdapterPayloadOverrides,
    WindowsFirewallAdapterSetupError, build_default_windows_firewall_store_plan_params,
    build_windows_firewall_adapter, build_windows_firewall_adapter_deps,
    build_windows_firewall_adapter_params, build_windows_firewall_adapter_payload,
};

fn build_valid_store_deps() -> IdempotencyStoreCallDeps {
    let decl = build_idempotency_store_declaration(Default::default());
    let wrapping_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES,
        },
        secret_bytes: vec![0x55_u8; FIREWALL_SUBSTITUTE_STORE_WRAPPING_KEY_BYTES],
    })
    .expect("valid wrapping key");
    let factory = IdempotencyStoreSubstituteSubjectFactory::try_new(
        IdempotencyStoreSubstituteSubjectFactoryConstructorParams {
            declaration: decl.clone(),
            default_initial_unix_millis: TEST_WINDOWS_FIREWALL_INITIAL_UNIX_MILLIS,
            wrapping_key,
        },
    )
    .expect("valid store factory");
    let sub = IdempotencyStorePortSubstitute::from_subject_factory(SubstituteFromFactoryParams {
        factory,
        initial_state: IdempotencyStoreSubstituteState::Healthy,
        initial_unix_millis: std::num::NonZeroU64::new(TEST_WINDOWS_FIREWALL_INITIAL_UNIX_MILLIS)
            .expect("non-zero timestamp"),
        confined_namespace: Some(
            build_default_windows_firewall_store_plan_params()
                .namespace()
                .clone(),
        ),
    });
    IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            decl.identifier(),
            IdempotencyStoreRegisteredMember {
                declaration: decl,
                port: std::sync::Arc::new(sub),
            },
        )]),
    }
}

/// Covers: SI-19, ST-06, BRANCH-BUILD-ADAPTER-ZERO-TIMESTAMP
/// Contract: build_windows_firewall_adapter rejects initial_unix_millis == 0 ahead of store inspection.
/// Arrange: valid adapter deps/payload and params with initial_unix_millis = 0.
/// Act: invoke build_windows_firewall_adapter(&deps, params, payload).
/// Assert: result equals Err(WindowsFirewallAdapterSetupError::ZeroInitialTimestamp).
#[test]
fn build_adapter_refuses_zero_initial_timestamp() {
    // Arrange
    let deps = build_windows_firewall_adapter_deps(
        IdempotencyStoreCallDeps {
            members: BTreeMap::new(),
        },
        WindowsFirewallAdapterDepsOverrides,
    );
    let params = build_windows_firewall_adapter_params(WindowsFirewallAdapterParamsOverrides {
        initial_unix_millis: Some(0),
        ..Default::default()
    });
    let payload =
        build_windows_firewall_adapter_payload(WindowsFirewallAdapterPayloadOverrides::default());

    // Act
    let result = build_windows_firewall_adapter(&deps, params, payload);

    // Assert
    assert_eq!(
        result.as_ref().err(),
        Some(&WindowsFirewallAdapterSetupError::ZeroInitialTimestamp)
    );
} // build_adapter_refuses_zero_initial_timestamp

/// Covers: SI-19, ST-06, BRANCH-BUILD-ADAPTER-INVALID-STORE-REGISTRY-OR-PERMISSIONS
/// Contract: build_windows_firewall_adapter refuses empty store registries, missing StageLeasesAndOutcomes table, and missing required store operations (with UnregisteredIdempotencyStoreMember enforced for forward-compatibility and exercised in build_adapter_valid_and_setup_error_display_and_source).
/// Arrange: store deps/params configurations exercising empty map, missing StageLeasesAndOutcomes table, and missing RenewStageLease operation (IdempotencyStoreIdentifier currently carries single variant Redb).
/// Act: invoke build_windows_firewall_adapter across all three constructible invalid store configurations.
/// Assert: each returns the exact WindowsFirewallAdapterSetupError variant naming EmptyIdempotencyStoreMembers, MissingRequiredStoreTable, or MissingRequiredStoreOperation.
#[test]
fn build_adapter_refuses_invalid_store_registry_and_permissions() {
    // Arrange
    let empty_deps = WindowsFirewallAdapterDeps {
        idempotency_store: IdempotencyStoreCallDeps {
            members: BTreeMap::new(),
        },
    };
    let valid_deps = build_windows_firewall_adapter_deps(
        build_valid_store_deps(),
        WindowsFirewallAdapterDepsOverrides,
    );
    let base_params =
        build_windows_firewall_adapter_params(WindowsFirewallAdapterParamsOverrides::default());
    let payload =
        build_windows_firewall_adapter_payload(WindowsFirewallAdapterPayloadOverrides::default());

    let missing_table_plan =
        IdempotencyStorePlanParams::try_new(IdempotencyStorePlanParamsConstructorParams {
            namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
                namespace: "adapter.winfw.notable".to_owned(),
            })
            .expect("namespace"),
            timing_policy: RetentionAndLeasePolicy::try_new(
                RetentionAndLeasePolicyConstructorParams {
                    lease_duration_millis: 5_000,
                    retention_duration_millis: 60_000,
                },
            )
            .expect("timing"),
            admitted_tables: BTreeSet::from([IdempotencyRecordTableKind::SagaRuns]),
            admitted_operations: BTreeSet::from([IdempotencyStoreOperationKind::CheckpointSagaRun]),
        })
        .expect("missing table plan");

    let missing_op_plan =
        IdempotencyStorePlanParams::try_new(IdempotencyStorePlanParamsConstructorParams {
            namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
                namespace: "adapter.winfw.noop".to_owned(),
            })
            .expect("namespace"),
            timing_policy: RetentionAndLeasePolicy::try_new(
                RetentionAndLeasePolicyConstructorParams {
                    lease_duration_millis: 5_000,
                    retention_duration_millis: 60_000,
                },
            )
            .expect("timing"),
            admitted_tables: BTreeSet::from([IdempotencyRecordTableKind::StageLeasesAndOutcomes]),
            admitted_operations: BTreeSet::from([
                IdempotencyStoreOperationKind::AcquireStageLease,
                IdempotencyStoreOperationKind::ResumeStageByKey,
                IdempotencyStoreOperationKind::SettleStageOutcome,
            ]),
        })
        .expect("missing op plan");

    let registered_member = valid_deps
        .idempotency_store
        .members
        .values()
        .next()
        .expect("registered member")
        .clone();

    // Act
    let err_empty =
        build_windows_firewall_adapter(&empty_deps, base_params.clone(), payload.clone());
    let err_missing_table = build_windows_firewall_adapter(
        &WindowsFirewallAdapterDeps {
            idempotency_store: IdempotencyStoreCallDeps {
                members: BTreeMap::from([(IdempotencyStoreIdentifier::Redb, registered_member)]),
            },
        },
        build_windows_firewall_adapter_params(WindowsFirewallAdapterParamsOverrides {
            store_identifier: Some(IdempotencyStoreIdentifier::Redb),
            store_plan_params: Some(missing_table_plan),
            ..Default::default()
        }),
        payload.clone(),
    );
    let err_missing_op = build_windows_firewall_adapter(
        &valid_deps,
        build_windows_firewall_adapter_params(WindowsFirewallAdapterParamsOverrides {
            store_plan_params: Some(missing_op_plan),
            ..Default::default()
        }),
        payload,
    );

    // Assert
    assert_eq!(
        err_empty.as_ref().err(),
        Some(&WindowsFirewallAdapterSetupError::EmptyIdempotencyStoreMembers)
    );
    assert_eq!(
        err_missing_table.as_ref().err(),
        Some(
            &WindowsFirewallAdapterSetupError::MissingRequiredStoreTable {
                required_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            }
        )
    );
    assert_eq!(
        err_missing_op.as_ref().err(),
        Some(
            &WindowsFirewallAdapterSetupError::MissingRequiredStoreOperation {
                required_operation: IdempotencyStoreOperationKind::RenewStageLease,
            }
        )
    );
} // build_adapter_refuses_invalid_store_registry_and_permissions

/// Covers: SI-19, ST-06, BRANCH-BUILD-ADAPTER-VALID, BRANCH-BUILD-ADAPTER-DECLARATION-REFUSED, BRANCH-SETUP-ERROR-DISPLAY-AND-SOURCE
/// Contract: WindowsFirewallAdapter::try_new constructs a Send + Sync + 'static adapter exposing exact accessors and secret-free Debug, and WindowsFirewallAdapterSetupError formats all variants cleanly (< 128 bytes) with source() returning Some only on Declaration (preserving upstream FirewallDeclarationError propagation even though every admitted WindowsFirewallSettings satisfies FirewallMemberDeclaration::try_new).
/// Arrange: valid deps/params/payload and representative WindowsFirewallAdapterSetupError variants (including Declaration and UnregisteredIdempotencyStoreMember).
/// Act: construct via BuildWindowsFirewallAdapterFn and WindowsFirewallAdapter::try_new, inspect accessors, Debug output, and SetupError size/Display/source.
/// Assert: identifier is Windows, store_identifier is Redb, constants match spec, Debug omits raw secret bytes, SetupError size < 128 bytes, and source() delegates only on Declaration.
#[test]
fn build_adapter_valid_and_setup_error_display_and_source() {
    // Arrange
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    assert_send_sync_static::<WindowsFirewallAdapter>();
    assert_send_sync_static::<WindowsFirewallAdapterDeps>();
    assert_send_sync_static::<WindowsFirewallAdapterPayload>();
    assert_send_sync_static::<WindowsFirewallAdapterSetupError>();

    let builder_fn: BuildWindowsFirewallAdapterFn = build_windows_firewall_adapter;
    let deps = build_windows_firewall_adapter_deps(
        build_valid_store_deps(),
        WindowsFirewallAdapterDepsOverrides,
    );
    let params =
        build_windows_firewall_adapter_params(WindowsFirewallAdapterParamsOverrides::default());
    let payload =
        build_windows_firewall_adapter_payload(WindowsFirewallAdapterPayloadOverrides::default());

    // Act
    let adapter = builder_fn(&deps, params.clone(), payload.clone()).expect("valid adapter");
    let adapter_via_try_new =
        WindowsFirewallAdapter::try_new(&deps, params.clone(), payload.clone())
            .expect("valid adapter via try_new");
    let deps_dbg = format!("{deps:?}");
    let payload_dbg = format!("{payload:?}");
    let adapter_dbg = format!("{adapter:?}");
    let decl_err = WindowsFirewallAdapterSetupError::Declaration(
        FirewallDeclarationError::AbsentPresenceFormCarriesNoNonce,
    );
    let unreg_err = WindowsFirewallAdapterSetupError::UnregisteredIdempotencyStoreMember {
        identifier: IdempotencyStoreIdentifier::Redb,
    };
    let table_err = WindowsFirewallAdapterSetupError::MissingRequiredStoreTable {
        required_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
    };
    let op_err = WindowsFirewallAdapterSetupError::MissingRequiredStoreOperation {
        required_operation: IdempotencyStoreOperationKind::AcquireStageLease,
    };

    // Assert
    assert_eq!(
        WINDOWS_FIREWALL_ADAPTER_TRACING_TARGET,
        "adapter_firewall_windows::adapter"
    );
    assert_eq!(WINDOWS_FIREWALL_RULE_DIGEST_SLOT_INDEX, 0_u16);
    assert_eq!(WINDOWS_FIREWALL_PRESENCE_DIGEST_SLOT_INDEX, 1_u16);
    assert_eq!(WINDOWS_FIREWALL_RULE_NAME_SEPARATOR, ".");
    assert_eq!(MAX_WINDOWS_FIREWALL_OS_RULE_NAME_BYTES, 255);
    assert_eq!(adapter.identifier(), WINDOWS_FIREWALL_IDENTIFIER);
    assert_eq!(adapter.identifier(), FirewallIdentifier::Windows);
    assert_eq!(adapter.store_identifier(), IdempotencyStoreIdentifier::Redb);
    assert_eq!(adapter.settings(), &params.settings);
    assert_eq!(adapter.store_plan_params(), &params.store_plan_params);
    assert_eq!(
        adapter.declaration().identifier(),
        adapter_via_try_new.declaration().identifier()
    );
    assert!(deps_dbg.contains("redb"));
    assert!(!payload_dbg.contains("5a5a"));
    assert!(adapter_dbg.contains("windows"));
    assert!(std::mem::size_of::<WindowsFirewallAdapterSetupError>() < 128);
    assert!(decl_err.source().is_some());
    assert!(decl_err.to_string().contains("declaration"));
    assert!(unreg_err.source().is_none());
    assert!(unreg_err.to_string().contains("redb"));
    assert!(table_err.source().is_none());
    assert!(table_err.to_string().contains("stage_leases_and_outcomes"));
    assert!(op_err.source().is_none());
    assert!(op_err.to_string().contains("acquire_stage_lease"));
} // build_adapter_valid_and_setup_error_display_and_source
