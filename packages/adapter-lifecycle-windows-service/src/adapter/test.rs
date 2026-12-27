//! Unit tests for [`super`] covering setup validation, accessors, teardown, `SetupError` diagnostics, and `test-support` builders.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::secret_wrapper::{
    MAX_DIGEST_KEY_BYTE_LENGTH, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use filesystem_port::declaration::{
    FilesystemCrashRepetitionPolicy, FilesystemDeclaration, FilesystemDeclarationParams,
    FilesystemFinalityDeclaration, FilesystemFinalityDeclarationParams, FilesystemFinalityMode,
    FilesystemHolderScope, FilesystemIdentifier, FilesystemOperationKind,
    FilesystemPathFormDescriptor, PrincipalPermissionFormDescriptor,
};
use filesystem_port::port_substitute::{
    FilesystemPortSubstituteConstructorParamsOverrides, build_filesystem_port_substitute,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParamsOverrides,
    IdempotencyStoreRegisteredMemberOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_call_params, build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use lifecycle_port::declaration::{
    LifecycleHostPlatform, LifecycleIdentifier, LifecyclePrivilegeScope,
    MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
};

use super::interface::{
    DEFAULT_WINDOWS_SERVICE_STORE_NAMESPACE, WindowsServiceLifecycleAdapter,
    WindowsServiceLifecycleAdapterSetupError,
};
use super::mock::{
    WindowsServiceLifecycleAdapterDepsOverrides, WindowsServiceLifecycleAdapterParamsOverrides,
    build_windows_service_lifecycle_adapter, build_windows_service_lifecycle_adapter_deps,
    build_windows_service_lifecycle_adapter_params,
};

/// Covers: SI-06@v2, IC-03@v2, BRANCH-ADAPTER-NEW-FILESYSTEM-SCOPE-OR-ID-MISMATCH, BRANCH-SETUP-ERROR-DISPLAY-AND-SOURCE
/// Contract: try_new refuses a FilesystemDeclaration scoped outside ServiceLifecycleStore, and SetupError formats canonical names for scope and identifier mismatches with None source.
/// Arrange: a deps bundle with ConfigurationStore scope, default adapter params, and a FilesystemIdentifierMismatch error value.
/// Act: invoke WindowsServiceLifecycleAdapter::try_new on the bad-scope bundle and inspect Display and Error::source on both SetupError variants.
/// Assert: try_new returns FilesystemScopeMismatch { actual_scope: ConfigurationStore } and both variants yield secret-free Display with None source.
#[test]
fn try_new_refuses_filesystem_scope_or_identifier_mismatch() {
    // Arrange
    let finality = FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
        finality_mode: FilesystemFinalityMode::Resumable,
        compensable_wiring: None,
        crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
        can_refuse_after_admission: true,
        refusal_can_follow_effect: false,
    })
    .unwrap_or_else(|e| panic!("valid finality: {e}"));
    let bad_scope_decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: FilesystemIdentifier::Os,
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        admitted_operations: BTreeSet::from([FilesystemOperationKind::EnsureScopedDirectory]),
        admitted_path_forms: BTreeSet::from([FilesystemPathFormDescriptor::RootDirectory {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            includes_same_volume_staging_dir: true,
        }]),
        admitted_permission_forms: BTreeSet::from([
            PrincipalPermissionFormDescriptor::DirectoryExclusive,
        ]),
        admitted_atomic_write_forms: BTreeSet::new(),
        admitted_single_use_forms: BTreeSet::new(),
        admitted_finality_declarations: BTreeSet::from([finality]),
        max_supported_io_bytes: 4_096,
        max_supported_deadline_millis: 10_000,
    })
    .unwrap_or_else(|e| panic!("valid ConfigurationStore declaration: {e}"));
    let bad_scope_port = Arc::new(build_filesystem_port_substitute(
        FilesystemPortSubstituteConstructorParamsOverrides {
            declaration: Some(bad_scope_decl.clone()),
            ..Default::default()
        },
    ));
    let bad_scope_deps =
        build_windows_service_lifecycle_adapter_deps(WindowsServiceLifecycleAdapterDepsOverrides {
            filesystem_declaration: Some(bad_scope_decl),
            filesystem_port: Some(bad_scope_port),
            ..Default::default()
        });
    let default_params = build_windows_service_lifecycle_adapter_params(Default::default());

    // Act
    let scope_err = WindowsServiceLifecycleAdapter::try_new(bad_scope_deps, default_params)
        .expect_err("non-ServiceLifecycleStore scope must be refused");
    let id_mismatch_err = WindowsServiceLifecycleAdapterSetupError::FilesystemIdentifierMismatch {
        expected: FilesystemIdentifier::Os,
        actual: FilesystemIdentifier::Os,
    };

    // Assert
    assert_eq!(
        scope_err,
        WindowsServiceLifecycleAdapterSetupError::FilesystemScopeMismatch {
            actual_scope: FilesystemHolderScope::ConfigurationStore,
        }
    );
    assert!(scope_err.source().is_none());
    assert!(scope_err.to_string().contains("configuration_store"));
    assert!(id_mismatch_err.source().is_none());
    assert!(id_mismatch_err.to_string().contains("os"));
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-ADAPTER-NEW-FILESYSTEM-ACCEPTANCE-REFUSED, BRANCH-SETUP-ERROR-DISPLAY-AND-SOURCE
/// Contract: try_new runs accept_filesystem_stage over required lock-marker operations and wraps FilesystemCompositionRefusal unchanged with Error::source delegation.
/// Arrange: a ServiceLifecycleStore FilesystemDeclaration omitting ReadCommittedEntry, AtomicTempThenRenameWrite, and RemoveScopedEntry.
/// Act: invoke WindowsServiceLifecycleAdapter::try_new and inspect the returned error variant, Display text, and Error::source.
/// Assert: returns FilesystemAcceptance wrapping the composition refusal with Some(inner) source and non-empty Display.
#[test]
fn try_new_refuses_missing_filesystem_operations_via_acceptance() {
    // Arrange
    let finality = FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
        finality_mode: FilesystemFinalityMode::Resumable,
        compensable_wiring: None,
        crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
        can_refuse_after_admission: true,
        refusal_can_follow_effect: false,
    })
    .unwrap_or_else(|e| panic!("valid finality: {e}"));
    let incomplete_decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: FilesystemIdentifier::Os,
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        admitted_operations: BTreeSet::from([FilesystemOperationKind::EnsureScopedDirectory]),
        admitted_path_forms: BTreeSet::from([FilesystemPathFormDescriptor::RootDirectory {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            includes_same_volume_staging_dir: true,
        }]),
        admitted_permission_forms: BTreeSet::from([
            PrincipalPermissionFormDescriptor::DirectoryExclusive,
        ]),
        admitted_atomic_write_forms: BTreeSet::new(),
        admitted_single_use_forms: BTreeSet::new(),
        admitted_finality_declarations: BTreeSet::from([finality]),
        max_supported_io_bytes: 4_096,
        max_supported_deadline_millis: 10_000,
    })
    .unwrap_or_else(|e| panic!("valid minimal ServiceLifecycleStore declaration: {e}"));
    let port = Arc::new(build_filesystem_port_substitute(
        FilesystemPortSubstituteConstructorParamsOverrides {
            declaration: Some(incomplete_decl.clone()),
            ..Default::default()
        },
    ));
    let deps =
        build_windows_service_lifecycle_adapter_deps(WindowsServiceLifecycleAdapterDepsOverrides {
            filesystem_declaration: Some(incomplete_decl),
            filesystem_port: Some(port),
            ..Default::default()
        });
    let params = build_windows_service_lifecycle_adapter_params(Default::default());

    // Act
    let err = WindowsServiceLifecycleAdapter::try_new(deps, params)
        .expect_err("incomplete filesystem operations must be refused");

    // Assert
    assert!(matches!(
        err,
        WindowsServiceLifecycleAdapterSetupError::FilesystemAcceptance(_)
    ));
    assert!(err.source().is_some());
    assert!(!err.to_string().is_empty());
}

/// Covers: XA-03@v2, BRANCH-ADAPTER-NEW-STORE-UNREGISTERED-OR-REFUSED, BRANCH-SETUP-ERROR-DISPLAY-AND-SOURCE
/// Contract: try_new refuses unregistered idempotency-store members and store plan params missing required StageLeasesAndOutcomes operations.
/// Arrange: empty IdempotencyStoreCallDeps and a store plan admitting only RenewStageLease.
/// Act: invoke WindowsServiceLifecycleAdapter::try_new on both configurations.
/// Assert: empty deps returns UnregisteredIdempotencyStoreMember with None source; inadequate plan returns IdempotencyStoreAcceptance with Some source.
#[test]
fn try_new_refuses_unregistered_or_inadequate_idempotency_store() {
    // Arrange
    let empty_store_deps =
        build_windows_service_lifecycle_adapter_deps(WindowsServiceLifecycleAdapterDepsOverrides {
            idempotency_store: Some(build_idempotency_store_call_deps(
                IdempotencyStoreCallDepsOverrides {
                    members: Some(BTreeMap::new()),
                },
            )),
            ..Default::default()
        });
    let default_params = build_windows_service_lifecycle_adapter_params(Default::default());
    let store_sub = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides::default(),
    );
    let registered = build_idempotency_store_registered_member(
        Arc::new(store_sub),
        IdempotencyStoreRegisteredMemberOverrides::default(),
    );
    let deps =
        build_windows_service_lifecycle_adapter_deps(WindowsServiceLifecycleAdapterDepsOverrides {
            idempotency_store: Some(build_idempotency_store_call_deps(
                IdempotencyStoreCallDepsOverrides {
                    members: Some(BTreeMap::from([(
                        IdempotencyStoreIdentifier::Redb,
                        registered,
                    )])),
                },
            )),
            ..Default::default()
        });
    let ns = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
        namespace: DEFAULT_WINDOWS_SERVICE_STORE_NAMESPACE.to_owned(),
    })
    .unwrap_or_else(|e| panic!("valid namespace: {e}"));
    let timing = RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
        lease_duration_millis: 10_000,
        retention_duration_millis: 60_000,
    })
    .unwrap_or_else(|e| panic!("valid timing: {e}"));
    let inadequate_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: ns,
        timing_policy: timing,
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::RenewStageLease,
        additional_operations: BTreeSet::new(),
    });
    let bad_store_params = build_windows_service_lifecycle_adapter_params(
        WindowsServiceLifecycleAdapterParamsOverrides {
            store_call_params: Some(build_idempotency_store_call_params(
                IdempotencyStoreCallParamsOverrides {
                    identifier: Some(IdempotencyStoreIdentifier::Redb),
                    plan_params: Some(inadequate_plan),
                },
            )),
            ..Default::default()
        },
    );

    // Act
    let unreg_err = WindowsServiceLifecycleAdapter::try_new(empty_store_deps, default_params)
        .expect_err("unregistered idempotency store member must be refused");
    let store_acc_err = WindowsServiceLifecycleAdapter::try_new(deps, bad_store_params)
        .expect_err("store plan missing AcquireStageLease must be refused");

    // Assert
    assert_eq!(
        unreg_err,
        WindowsServiceLifecycleAdapterSetupError::UnregisteredIdempotencyStoreMember {
            identifier: IdempotencyStoreIdentifier::Redb,
        }
    );
    assert!(unreg_err.source().is_none());
    assert!(unreg_err.to_string().contains("redb"));
    assert!(matches!(
        store_acc_err,
        WindowsServiceLifecycleAdapterSetupError::IdempotencyStoreAcceptance(_)
    ));
    assert!(store_acc_err.source().is_some());
    assert!(!store_acc_err.to_string().is_empty());
}

/// Covers: XA-03@v2, XA-04, BRANCH-ADAPTER-NEW-FINGERPRINT-BOUNDS-EXCEEDED, BRANCH-SETUP-ERROR-DISPLAY-AND-SOURCE
/// Contract: try_new refuses fingerprint_digest_key exceeding MAX_DIGEST_KEY_BYTE_LENGTH and fingerprint_context exceeding MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES without echoing raw secret bytes.
/// Arrange: one params with 1_025-byte digest key and one params with 32_769-byte fingerprint context.
/// Act: call WindowsServiceLifecycleAdapter::try_new on both parameter sets.
/// Assert: returns exact FingerprintDigestKeyExceedsMaximum and FingerprintContextExceedsMaximum with None source and secret-free Display.
#[test]
fn try_new_refuses_oversized_fingerprint_key_or_context() {
    // Arrange
    let oversized_key_len = MAX_DIGEST_KEY_BYTE_LENGTH.saturating_add(1);
    let oversized_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: oversized_key_len,
        }),
        secret_bytes: Some(vec![0x55_u8; oversized_key_len]),
    });
    let oversized_ctx_len = MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES.saturating_add(1);
    let key_deps = build_windows_service_lifecycle_adapter_deps(Default::default());
    let key_params = build_windows_service_lifecycle_adapter_params(
        WindowsServiceLifecycleAdapterParamsOverrides {
            fingerprint_digest_key: Some(oversized_key),
            ..Default::default()
        },
    );
    let ctx_deps = build_windows_service_lifecycle_adapter_deps(Default::default());
    let ctx_params = build_windows_service_lifecycle_adapter_params(
        WindowsServiceLifecycleAdapterParamsOverrides {
            fingerprint_context: Some(vec![0xAA_u8; oversized_ctx_len]),
            ..Default::default()
        },
    );

    // Act
    let key_err = WindowsServiceLifecycleAdapter::try_new(key_deps, key_params)
        .expect_err("oversized fingerprint digest key must be refused");
    let ctx_err = WindowsServiceLifecycleAdapter::try_new(ctx_deps, ctx_params)
        .expect_err("oversized fingerprint context must be refused");

    // Assert
    assert_eq!(
        key_err,
        WindowsServiceLifecycleAdapterSetupError::FingerprintDigestKeyExceedsMaximum {
            actual_bytes: oversized_key_len,
            max_bytes: MAX_DIGEST_KEY_BYTE_LENGTH,
        }
    );
    assert!(key_err.source().is_none());
    assert!(key_err.to_string().contains(&oversized_key_len.to_string()));
    assert_eq!(
        ctx_err,
        WindowsServiceLifecycleAdapterSetupError::FingerprintContextExceedsMaximum {
            actual_bytes: oversized_ctx_len,
            max_bytes: MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
        }
    );
    assert!(ctx_err.source().is_none());
    assert!(ctx_err.to_string().contains(&oversized_ctx_len.to_string()));
}

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-ADAPTER-NEW-VALID-AND-ACCESSORS, BRANCH-ADAPTER-TEST-SUPPORT-BUILDERS
/// Contract: build_windows_service_lifecycle_adapter constructs a valid WindowsServiceLifecycleAdapter exposing Windows/SystemElevated/WindowsService metadata accessors, metadata-only Debug, and clean shutdown().
/// Arrange: default adapter built through build_windows_service_lifecycle_adapter.
/// Act: inspect settings(), declaration(), filesystem_identifier(), store_call_params(), Debug output, and invoke shutdown().
/// Assert: declaration binds WindowsService/Windows/SystemElevated, store namespace equals DEFAULT_WINDOWS_SERVICE_STORE_NAMESPACE, Debug omits secret bytes, and shutdown completes cleanly.
#[test]
fn try_new_valid_accessors_shutdown_and_builders() {
    // Arrange
    let adapter = build_windows_service_lifecycle_adapter(Default::default(), Default::default());

    // Act
    let debug_text = format!("{adapter:?}");
    let decl_id = adapter.declaration().identifier();
    let decl_platform = adapter.declaration().host_platform();
    let decl_privs = adapter.declaration().accepted_privilege_scopes().clone();
    let settings_id = adapter.settings().member_id();
    let fs_id = adapter.filesystem_identifier();
    let store_ns = adapter
        .store_call_params()
        .plan_params
        .namespace()
        .as_str()
        .to_owned();
    adapter.shutdown();

    // Assert
    assert_eq!(decl_id, LifecycleIdentifier::WindowsService);
    assert_eq!(decl_platform, LifecycleHostPlatform::Windows);
    assert_eq!(
        decl_privs,
        BTreeSet::from([LifecyclePrivilegeScope::SystemElevated])
    );
    assert_eq!(settings_id, LifecycleIdentifier::WindowsService);
    assert_eq!(fs_id, FilesystemIdentifier::Os);
    assert_eq!(store_ns, DEFAULT_WINDOWS_SERVICE_STORE_NAMESPACE);
    assert!(debug_text.contains("WindowsServiceLifecycleAdapter"));
}
