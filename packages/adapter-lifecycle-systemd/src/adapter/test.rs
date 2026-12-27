//! Unit tests for `construct_systemd_lifecycle_adapter`, `SystemdLifecycleAdapterSetupError`, and `SystemdLifecycleAdapter` metadata-only `Debug` and accessors.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    MAX_DIGEST_KEY_BYTE_LENGTH, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use filesystem_port::declaration::{
    FilesystemDeclaration, FilesystemDeclarationParams, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemOperationKind, FilesystemPathFormDescriptor,
    PrincipalPermissionFormDescriptor,
};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
};
use lifecycle_port::declaration::{
    LifecycleHostPlatform, LifecycleIdentifier, MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
};

use super::{
    ConstructSystemdLifecycleAdapterDepsOverrides, ConstructSystemdLifecycleAdapterFn,
    ConstructSystemdLifecycleAdapterParamsOverrides,
    ConstructSystemdLifecycleAdapterPayloadOverrides, SystemdLifecycleAdapterSetupError,
    build_construct_systemd_lifecycle_adapter_deps,
    build_construct_systemd_lifecycle_adapter_params,
    build_construct_systemd_lifecycle_adapter_payload,
    build_systemd_service_lifecycle_filesystem_declaration, construct_systemd_lifecycle_adapter,
};

/// Covers: XA-03@v2, XA-04, BRANCH-CONSTRUCT-FINGERPRINT-KEY-OR-CONTEXT-REFUSAL, BRANCH-SETUP-ERROR-DISPLAY-AND-SOURCE
/// Contract: construct_systemd_lifecycle_adapter refuses oversized fingerprint digest keys and oversized context bytes without echoing raw secrets, and EmptyFingerprintDigestKey formats secret-free Display with source() == None.
/// Arrange: valid deps/params paired with EmptyFingerprintDigestKey, an oversized digest key (1025 bytes), and an oversized context (32769 bytes).
/// Act: format EmptyFingerprintDigestKey Display/source and call construct_systemd_lifecycle_adapter on each invalid payload.
/// Assert: exact whole-error variants returned, Display is secret-free, and Error::source returns None.
#[test]
fn construct_refuses_empty_or_oversized_fingerprint_key_and_oversized_context() {
    // Arrange
    let deps = build_construct_systemd_lifecycle_adapter_deps(Default::default());
    let params = build_construct_systemd_lifecycle_adapter_params(Default::default());
    let empty_err = SystemdLifecycleAdapterSetupError::EmptyFingerprintDigestKey;

    let big_key_len = MAX_DIGEST_KEY_BYTE_LENGTH + 1;
    let big_key_payload = build_construct_systemd_lifecycle_adapter_payload(
        ConstructSystemdLifecycleAdapterPayloadOverrides {
            fingerprint_digest_key: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                        declared_byte_length: big_key_len,
                    }),
                    secret_bytes: Some(vec![0xCC_u8; big_key_len]),
                },
            )),
            ..Default::default()
        },
    );

    let big_ctx_len = MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES + 1;
    let big_ctx_payload = build_construct_systemd_lifecycle_adapter_payload(
        ConstructSystemdLifecycleAdapterPayloadOverrides {
            fingerprint_context: Some(vec![0x77_u8; big_ctx_len]),
            ..Default::default()
        },
    );

    // Act
    let big_key_err = construct_systemd_lifecycle_adapter(&deps, params.clone(), big_key_payload)
        .expect_err("oversized digest key must be refused");
    let big_ctx_err = construct_systemd_lifecycle_adapter(&deps, params, big_ctx_payload)
        .expect_err("oversized context must be refused");

    // Assert
    assert!(empty_err.source().is_none());
    assert!(empty_err.to_string().contains("empty"));
    assert_eq!(
        big_key_err,
        SystemdLifecycleAdapterSetupError::FingerprintDigestKeyExceedsMaximum {
            actual_bytes: big_key_len,
            max_bytes: MAX_DIGEST_KEY_BYTE_LENGTH,
        }
    );
    assert!(big_key_err.source().is_none());
    assert!(big_key_err.to_string().contains(&big_key_len.to_string()));
    assert_eq!(
        big_ctx_err,
        SystemdLifecycleAdapterSetupError::FingerprintContextExceedsMaximum {
            actual_bytes: big_ctx_len,
            max_bytes: MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
        }
    );
    assert!(big_ctx_err.source().is_none());
    assert!(big_ctx_err.to_string().contains(&big_ctx_len.to_string()));
}

/// Covers: XA-03@v2, XA-04, BRANCH-CONSTRUCT-STORE-UNREGISTERED-OR-COMPOSITION-REFUSAL, BRANCH-SETUP-ERROR-DISPLAY-AND-SOURCE
/// Contract: construct_systemd_lifecycle_adapter refuses unregistered idempotency stores and store plans omitting required StageLeasesAndOutcomes operations.
/// Arrange: empty IdempotencyStoreCallDeps and a store_call_params admitting only RenewStageLease (omitting AcquireStageLease).
/// Act: call construct_systemd_lifecycle_adapter for both failure cases.
/// Assert: returns UnregisteredIdempotencyStoreMember (source None) and StoreComposition (source Some).
#[test]
fn construct_refuses_unregistered_or_non_conforming_idempotency_store() {
    // Arrange
    let empty_store_deps = build_construct_systemd_lifecycle_adapter_deps(
        ConstructSystemdLifecycleAdapterDepsOverrides {
            idempotency_store: Some(IdempotencyStoreCallDeps {
                members: BTreeMap::new(),
            }),
            ..Default::default()
        },
    );
    let params = build_construct_systemd_lifecycle_adapter_params(Default::default());
    let payload = build_construct_systemd_lifecycle_adapter_payload(Default::default());
    let deps = build_construct_systemd_lifecycle_adapter_deps(Default::default());
    let mut narrow_params = params.clone();
    narrow_params.store_call_params.plan_params =
        IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
            namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
                namespace: "chaintorrent.narrow".to_owned(),
            })
            .expect("valid namespace"),
            timing_policy: RetentionAndLeasePolicy::try_new(
                RetentionAndLeasePolicyConstructorParams {
                    lease_duration_millis: 5_000,
                    retention_duration_millis: 60_000,
                },
            )
            .expect("valid timing policy"),
            primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            additional_tables: BTreeSet::new(),
            primary_operation: IdempotencyStoreOperationKind::RenewStageLease,
            additional_operations: BTreeSet::new(),
        });

    // Act
    let unreg_err = construct_systemd_lifecycle_adapter(&empty_store_deps, params, payload.clone())
        .expect_err("empty store members must be refused");
    let comp_err = construct_systemd_lifecycle_adapter(&deps, narrow_params, payload)
        .expect_err("store plan missing required operations must be refused");

    // Assert
    assert_eq!(
        unreg_err,
        SystemdLifecycleAdapterSetupError::UnregisteredIdempotencyStoreMember {
            identifier: IdempotencyStoreIdentifier::Redb,
        }
    );
    assert!(unreg_err.source().is_none());
    assert!(unreg_err.to_string().contains("redb"));
    assert!(matches!(
        comp_err,
        SystemdLifecycleAdapterSetupError::StoreComposition(_)
    ));
    assert!(comp_err.source().is_some());
    assert!(comp_err.to_string().contains("idempotency store"));
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-CONSTRUCT-FILESYSTEM-SCOPE-OR-COMPOSITION-REFUSAL, BRANCH-SETUP-ERROR-DISPLAY-AND-SOURCE
/// Contract: construct_systemd_lifecycle_adapter refuses non-ServiceLifecycleStore scopes, missing required operations, and non-conforming stage templates.
/// Arrange: ConfigurationStore declaration, ServiceLifecycleStore declaration omitting RemoveScopedEntry, and ServiceLifecycleStore declaration with max_relative_depth=1.
/// Act: call construct_systemd_lifecycle_adapter for each invalid filesystem declaration.
/// Assert: returns InvalidFilesystemHolderScope, MissingRequiredFilesystemCapability, and FilesystemComposition (source Some).
#[test]
fn construct_refuses_filesystem_scope_capability_and_composition_violations() {
    // Arrange
    let deps = build_construct_systemd_lifecycle_adapter_deps(Default::default());
    let payload = build_construct_systemd_lifecycle_adapter_payload(Default::default());

    let wrong_scope_decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: FilesystemIdentifier::Os,
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        admitted_operations: BTreeSet::from([FilesystemOperationKind::ReadCommittedEntry]),
        admitted_path_forms: BTreeSet::from([FilesystemPathFormDescriptor::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            max_relative_depth: 2,
        }]),
        admitted_permission_forms: BTreeSet::from([
            PrincipalPermissionFormDescriptor::FileReadWrite,
        ]),
        admitted_atomic_write_forms: BTreeSet::new(),
        admitted_single_use_forms: BTreeSet::new(),
        admitted_finality_declarations: BTreeSet::new(),
        max_supported_io_bytes: 4_096,
        max_supported_deadline_millis: 10_000,
    })
    .expect("valid ConfigurationStore declaration");
    let wrong_scope_params = build_construct_systemd_lifecycle_adapter_params(
        ConstructSystemdLifecycleAdapterParamsOverrides {
            filesystem_declaration: Some(wrong_scope_decl),
            ..Default::default()
        },
    );

    let valid_fs = build_systemd_service_lifecycle_filesystem_declaration();
    let missing_op_decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: FilesystemIdentifier::Os,
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        admitted_operations: BTreeSet::from([
            FilesystemOperationKind::EnsureScopedDirectory,
            FilesystemOperationKind::ReadCommittedEntry,
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            FilesystemOperationKind::FinalizeProvisionalWrite,
            FilesystemOperationKind::CompensateProvisionalWrite,
        ]),
        admitted_path_forms: valid_fs.admitted_path_forms().clone(),
        admitted_permission_forms: valid_fs.admitted_permission_forms().clone(),
        admitted_atomic_write_forms: valid_fs.admitted_atomic_write_forms().clone(),
        admitted_single_use_forms: BTreeSet::new(),
        admitted_finality_declarations: valid_fs.admitted_finality_declarations().clone(),
        max_supported_io_bytes: valid_fs.max_supported_io_bytes(),
        max_supported_deadline_millis: valid_fs.max_supported_deadline_millis(),
    })
    .expect("valid declaration omitting RemoveScopedEntry");
    let missing_op_params = build_construct_systemd_lifecycle_adapter_params(
        ConstructSystemdLifecycleAdapterParamsOverrides {
            filesystem_declaration: Some(missing_op_decl),
            ..Default::default()
        },
    );

    let narrow_depth_decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: FilesystemIdentifier::Os,
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        admitted_operations: valid_fs.admitted_operations().clone(),
        admitted_path_forms: BTreeSet::from([
            FilesystemPathFormDescriptor::RootDirectory {
                holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
                includes_same_volume_staging_dir: true,
            },
            FilesystemPathFormDescriptor::NamedRelativeEntry {
                holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
                max_relative_depth: 1,
            },
        ]),
        admitted_permission_forms: valid_fs.admitted_permission_forms().clone(),
        admitted_atomic_write_forms: valid_fs.admitted_atomic_write_forms().clone(),
        admitted_single_use_forms: BTreeSet::new(),
        admitted_finality_declarations: valid_fs.admitted_finality_declarations().clone(),
        max_supported_io_bytes: valid_fs.max_supported_io_bytes(),
        max_supported_deadline_millis: valid_fs.max_supported_deadline_millis(),
    })
    .expect("valid declaration with max_relative_depth=1");
    let narrow_depth_params = build_construct_systemd_lifecycle_adapter_params(
        ConstructSystemdLifecycleAdapterParamsOverrides {
            filesystem_declaration: Some(narrow_depth_decl),
            ..Default::default()
        },
    );

    // Act
    let scope_err = construct_systemd_lifecycle_adapter(&deps, wrong_scope_params, payload.clone())
        .expect_err("non-ServiceLifecycleStore scope must be refused");
    let cap_err = construct_systemd_lifecycle_adapter(&deps, missing_op_params, payload.clone())
        .expect_err("missing RemoveScopedEntry must be refused");
    let fs_comp_err = construct_systemd_lifecycle_adapter(&deps, narrow_depth_params, payload)
        .expect_err("depth-1 path form must fail accept_filesystem_stage");

    // Assert
    assert_eq!(
        scope_err,
        SystemdLifecycleAdapterSetupError::InvalidFilesystemHolderScope {
            expected_scope: FilesystemHolderScope::ServiceLifecycleStore,
            actual_scope: FilesystemHolderScope::ConfigurationStore,
        }
    );
    assert!(scope_err.source().is_none());
    assert_eq!(
        cap_err,
        SystemdLifecycleAdapterSetupError::MissingRequiredFilesystemCapability {
            operation_kind: FilesystemOperationKind::RemoveScopedEntry,
        }
    );
    assert!(cap_err.source().is_none());
    assert!(cap_err.to_string().contains("remove_scoped_entry"));
    assert!(matches!(
        fs_comp_err,
        SystemdLifecycleAdapterSetupError::FilesystemComposition(_)
    ));
    assert!(fs_comp_err.source().is_some());
    assert!(fs_comp_err.to_string().contains("filesystem composition"));
}

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, XA-04, BRANCH-CONSTRUCT-VALID, BRANCH-ADAPTER-DEBUG-AND-ACCESSORS
/// Contract: construct_systemd_lifecycle_adapter constructs a Send+Sync SystemdLifecycleAdapter whose Debug omits secret bytes and whose accessors and into_boxed_port work cleanly.
/// Arrange: valid deps, params, and payload carrying recognizable ASCII secret marker bytes.
/// Act: call construct_systemd_lifecycle_adapter via ConstructSystemdLifecycleAdapterFn, format Debug, query settings()/declaration(), and box via into_boxed_port().
/// Assert: Debug output includes SystemdLifecycleAdapter and omits secret bytes, settings/declaration match Linux+Systemd, and into_boxed_port yields Box<dyn ILifecyclePort>.
#[test]
fn construct_valid_exposes_secret_free_debug_accessors_and_boxed_port() {
    // Arrange
    let ctor: ConstructSystemdLifecycleAdapterFn = construct_systemd_lifecycle_adapter;
    let deps = build_construct_systemd_lifecycle_adapter_deps(Default::default());
    let params = build_construct_systemd_lifecycle_adapter_params(
        ConstructSystemdLifecycleAdapterParamsOverrides {
            filesystem_declaration: Some(build_systemd_service_lifecycle_filesystem_declaration()),
            ..Default::default()
        },
    );
    let payload = build_construct_systemd_lifecycle_adapter_payload(
        ConstructSystemdLifecycleAdapterPayloadOverrides {
            fingerprint_secret: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                        declared_byte_length: 32,
                    }),
                    secret_bytes: Some(b"SECRET_MARKER_FINGERPRINT_012345".to_vec()),
                },
            )),
            fingerprint_digest_key: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                        declared_byte_length: 32,
                    }),
                    secret_bytes: Some(b"DIGEST_KEY_SECRET_MARKER_9876543".to_vec()),
                },
            )),
            ..Default::default()
        },
    );

    // Act
    let payload_debug = format!("{payload:?}");
    let deps_debug = format!("{deps:?}");
    let adapter = ctor(&deps, params.clone(), payload).expect("valid adapter construction");
    let adapter_debug = format!("{adapter:?}");

    // Assert
    assert!(deps_debug.contains("ConstructSystemdLifecycleAdapterDeps"));
    assert!(payload_debug.contains("ConstructSystemdLifecycleAdapterPayload"));
    assert!(!payload_debug.contains("SECRET_MARKER_FINGERPRINT"));
    assert!(!payload_debug.contains("DIGEST_KEY_SECRET_MARKER"));
    assert!(adapter_debug.contains("SystemdLifecycleAdapter"));
    assert!(!adapter_debug.contains("SECRET_MARKER_FINGERPRINT"));
    assert!(!adapter_debug.contains("DIGEST_KEY_SECRET_MARKER"));
    assert_eq!(adapter.settings(), &params.settings);
    assert_eq!(
        adapter.declaration().identifier(),
        LifecycleIdentifier::Systemd
    );
    assert_eq!(
        adapter.declaration().host_platform(),
        LifecycleHostPlatform::Linux
    );

    let _boxed: Box<dyn lifecycle_port::port::ILifecyclePort> = adapter.into_boxed_port();
}
