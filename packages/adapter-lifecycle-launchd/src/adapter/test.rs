//! Unit tests for `LaunchdLifecycleAdapter` setup validation, diagnostics, `Error::source`, and four-slot factory construction.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    MAX_DIGEST_KEY_BYTE_LENGTH, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use filesystem_port::declaration::{
    FilesystemDeclarationOverrides, FilesystemHolderScope, FilesystemIdentifier,
    FilesystemOperationKind, build_filesystem_declaration,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, build_idempotency_namespace, build_retention_and_lease_policy,
};
use lifecycle_port::declaration::{
    LifecycleHostPlatform, LifecycleIdentifier, MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
};

use super::{
    ConstructLaunchdAdapterFn, LAUNCHD_ADAPTER_TRACING_TARGET, LAUNCHD_DEDUP_LABEL_PREFIX,
    LAUNCHD_LOCK_FILE_SUFFIX, LAUNCHD_PLIST_FILE_SUFFIX, LaunchdAdapterFingerprintConfigOverrides,
    LaunchdAdapterSetupError, LaunchdFilesystemCollaboratorOverrides,
    LaunchdIdempotencyStoreCollaboratorOverrides, LaunchdLifecycleAdapter,
    LaunchdLifecycleAdapterConstructorParamsOverrides, build_construct_launchd_adapter_deps,
    build_construct_launchd_adapter_params, build_launchd_adapter_fingerprint_config,
    build_launchd_filesystem_collaborator, build_launchd_idempotency_store_collaborator,
    build_launchd_lifecycle_adapter_constructor_params, construct_launchd_adapter,
    mock_construct_launchd_adapter,
};

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-ADAPTER-SETUP-RUN-KEY-SCOPE-REFUSED
/// Contract: LaunchdLifecycleAdapter::try_new refuses any run_key whose scope_kind != SagaRun.
/// Arrange: constructor params with a StageExecution run_key.
/// Act: call LaunchdLifecycleAdapter::try_new.
/// Assert: returns Err(LaunchdAdapterSetupError::RunKeyScopeNotSagaRun { actual_scope: StageExecution }) with source() == None.
#[test]
fn setup_refuses_non_saga_run_key_scope() {
    // Arrange
    let params = build_launchd_lifecycle_adapter_constructor_params(
        LaunchdLifecycleAdapterConstructorParamsOverrides {
            run_key: Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(IdempotencyScopeKind::StageExecution),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    // Act
    let err =
        LaunchdLifecycleAdapter::try_new(params).expect_err("non-SagaRun key must be refused");

    // Assert
    assert_eq!(
        err,
        LaunchdAdapterSetupError::RunKeyScopeNotSagaRun {
            actual_scope: IdempotencyScopeKind::StageExecution,
        }
    );
    assert!(err.source().is_none());
    assert!(err.to_string().contains("stage_execution"));
}

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-ADAPTER-SETUP-FINGERPRINT-BOUNDS-REFUSED
/// Contract: LaunchdLifecycleAdapter::try_new refuses digest_key > MAX_DIGEST_KEY_BYTE_LENGTH and context > MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES.
/// Arrange: one params bundle with an oversized digest_key and one with an oversized context.
/// Act: call LaunchdLifecycleAdapter::try_new on both bundles.
/// Assert: returns exact FingerprintDigestKeyExceedsMaximum and DigestContextExceedsMaximum errors with source() == None.
#[test]
fn setup_refuses_oversized_fingerprint_digest_key_and_context() {
    // Arrange
    let oversized_key_len = MAX_DIGEST_KEY_BYTE_LENGTH + 1;
    let oversized_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: oversized_key_len,
        }),
        secret_bytes: Some(vec![0xAB_u8; oversized_key_len]),
    });
    let key_params = build_launchd_lifecycle_adapter_constructor_params(
        LaunchdLifecycleAdapterConstructorParamsOverrides {
            fingerprint_config: Some(build_launchd_adapter_fingerprint_config(
                LaunchdAdapterFingerprintConfigOverrides {
                    digest_key: Some(oversized_key),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let oversized_ctx_len = MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES + 1;
    let ctx_params = build_launchd_lifecycle_adapter_constructor_params(
        LaunchdLifecycleAdapterConstructorParamsOverrides {
            fingerprint_config: Some(build_launchd_adapter_fingerprint_config(
                LaunchdAdapterFingerprintConfigOverrides {
                    context: Some(vec![0xCD_u8; oversized_ctx_len]),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    // Act
    let key_err = LaunchdLifecycleAdapter::try_new(key_params)
        .expect_err("oversized digest key must be refused");
    let ctx_err = LaunchdLifecycleAdapter::try_new(ctx_params)
        .expect_err("oversized context must be refused");

    // Assert
    assert_eq!(
        key_err,
        LaunchdAdapterSetupError::FingerprintDigestKeyExceedsMaximum {
            actual_byte_length: oversized_key_len,
            max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
        }
    );
    assert!(key_err.source().is_none());
    assert_eq!(
        ctx_err,
        LaunchdAdapterSetupError::DigestContextExceedsMaximum {
            actual_byte_length: oversized_ctx_len,
            max_byte_length: MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
        }
    );
    assert!(ctx_err.source().is_none());
}

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-ADAPTER-SETUP-STORE-REFUSED, BRANCH-ADAPTER-DIAGNOSTICS-AND-ERROR-SOURCE
/// Contract: LaunchdLifecycleAdapter::try_new refuses missing store members with UnregisteredIdempotencyStoreMember and incomplete store plans with StoreComposition delegating Error::source.
/// Arrange: one params bundle with empty store deps and one with a store plan missing SettleStageOutcome.
/// Act: call LaunchdLifecycleAdapter::try_new on both.
/// Assert: missing member yields UnregisteredIdempotencyStoreMember (source None) and missing operation yields StoreComposition (source Some).
#[test]
fn setup_refuses_unregistered_or_unadmitted_idempotency_store() {
    // Arrange
    let missing_store = build_launchd_idempotency_store_collaborator(
        LaunchdIdempotencyStoreCollaboratorOverrides {
            deps: Some(IdempotencyStoreCallDeps {
                members: BTreeMap::new(),
            }),
            ..Default::default()
        },
    );
    let missing_id = missing_store.call_params.identifier;
    let missing_params = build_launchd_lifecycle_adapter_constructor_params(
        LaunchdLifecycleAdapterConstructorParamsOverrides {
            idempotency_store: Some(missing_store),
            ..Default::default()
        },
    );

    let base_store = build_launchd_idempotency_store_collaborator(Default::default());
    let partial_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(Default::default()),
        timing_policy: build_retention_and_lease_policy(Default::default()),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        additional_operations: BTreeSet::new(),
    });
    let partial_store = build_launchd_idempotency_store_collaborator(
        LaunchdIdempotencyStoreCollaboratorOverrides {
            deps: Some(base_store.deps.clone()),
            call_params: Some(IdempotencyStoreCallParams {
                identifier: base_store.call_params.identifier,
                plan_params: partial_plan,
            }),
        },
    );
    let partial_params = build_launchd_lifecycle_adapter_constructor_params(
        LaunchdLifecycleAdapterConstructorParamsOverrides {
            idempotency_store: Some(partial_store),
            ..Default::default()
        },
    );

    // Act
    let missing_err = LaunchdLifecycleAdapter::try_new(missing_params)
        .expect_err("unregistered store must be refused");
    let partial_err = LaunchdLifecycleAdapter::try_new(partial_params)
        .expect_err("incomplete store plan must be refused");

    // Assert
    assert_eq!(
        missing_err,
        LaunchdAdapterSetupError::UnregisteredIdempotencyStoreMember {
            identifier: missing_id,
        }
    );
    assert!(missing_err.source().is_none());
    assert!(matches!(
        partial_err,
        LaunchdAdapterSetupError::StoreComposition(_)
    ));
    assert!(partial_err.source().is_some());
}

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-ADAPTER-SETUP-FILESYSTEM-REFUSED, BRANCH-ADAPTER-DIAGNOSTICS-AND-ERROR-SOURCE
/// Contract: LaunchdLifecycleAdapter::try_new refuses mismatched filesystem identifiers and declarations missing required plist/lock operations, delegating Error::source on FilesystemComposition.
/// Arrange: a collaborator whose declaration omits AtomicTempThenRenameWrite.
/// Act: call LaunchdLifecycleAdapter::try_new.
/// Assert: returns Err(LaunchdAdapterSetupError::FilesystemComposition(_)) with source() == Some(_).
#[test]
fn setup_refuses_filesystem_mismatch_and_composition_refusal() {
    // Arrange
    let restricted_decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        identifier: Some(FilesystemIdentifier::Os),
        holder_scope: Some(FilesystemHolderScope::ServiceLifecycleStore),
        admitted_operations: Some(BTreeSet::from([
            FilesystemOperationKind::ReadCommittedEntry,
        ])),
        ..Default::default()
    });
    let fs_collab = build_launchd_filesystem_collaborator(LaunchdFilesystemCollaboratorOverrides {
        identifier: Some(FilesystemIdentifier::Os),
        declaration: Some(restricted_decl),
        holder_scope: Some(FilesystemHolderScope::ServiceLifecycleStore),
        ..Default::default()
    });
    let params = build_launchd_lifecycle_adapter_constructor_params(
        LaunchdLifecycleAdapterConstructorParamsOverrides {
            filesystem: Some(fs_collab),
            ..Default::default()
        },
    );

    // Act
    let err = LaunchdLifecycleAdapter::try_new(params)
        .expect_err("restricted filesystem declaration must be refused");

    // Assert
    assert!(matches!(
        err,
        LaunchdAdapterSetupError::FilesystemComposition(_)
    ));
    assert!(err.source().is_some());
    assert!(err.to_string().contains("filesystem composition"));
}

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, XA-04, BRANCH-ADAPTER-SETUP-VALID, BRANCH-ADAPTER-DIAGNOSTICS-AND-ERROR-SOURCE
/// Contract: construct_launchd_adapter and mock_construct_launchd_adapter construct LaunchdLifecycleAdapter exposing exact projections while Debug omits raw secret bytes.
/// Arrange: valid constructor params carrying recognizable ASCII secret markers in secret and digest_key.
/// Act: format constructor params with Debug, invoke construct_launchd_adapter and mock_construct_launchd_adapter, and format the constructed adapter with Debug.
/// Assert: projections match settings and Launchd/MacOs declaration, constants match contract values, and zero secret markers appear in Debug output.
#[test]
fn setup_valid_and_diagnostics_redact_secrets() {
    // Arrange
    let secret_marker = b"LAUNCHD_SECRET_MARKER_0123456789";
    let key_marker = b"LAUNCHD_DIGKEY_MARKER_0123456789";
    let fp = build_launchd_adapter_fingerprint_config(LaunchdAdapterFingerprintConfigOverrides {
        secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 32,
                }),
                secret_bytes: Some(secret_marker.to_vec()),
            },
        )),
        digest_key: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 32,
                }),
                secret_bytes: Some(key_marker.to_vec()),
            },
        )),
        ..Default::default()
    });
    let params = build_launchd_lifecycle_adapter_constructor_params(
        LaunchdLifecycleAdapterConstructorParamsOverrides {
            fingerprint_config: Some(fp),
            ..Default::default()
        },
    );
    let expected_settings = params.settings.clone();
    let params_debug = format!("{params:?}");
    let factory: ConstructLaunchdAdapterFn = construct_launchd_adapter;
    let mock_factory: ConstructLaunchdAdapterFn = mock_construct_launchd_adapter;
    let deps = build_construct_launchd_adapter_deps(Default::default());
    let call_params = build_construct_launchd_adapter_params(Default::default());

    // Act
    let adapter = factory(&deps, call_params, params).expect("valid setup must succeed");
    let mock_adapter = mock_factory(
        &deps,
        call_params,
        build_launchd_lifecycle_adapter_constructor_params(Default::default()),
    )
    .expect("mock factory must succeed");
    let adapter_debug = format!("{adapter:?}");

    // Assert
    assert_eq!(adapter.settings(), &expected_settings);
    assert_eq!(
        adapter.member_declaration().identifier(),
        LifecycleIdentifier::Launchd
    );
    assert_eq!(
        adapter.member_declaration().host_platform(),
        LifecycleHostPlatform::MacOs
    );
    assert_eq!(
        adapter.declaration().member_declaration(),
        adapter.member_declaration()
    );
    assert_eq!(
        mock_adapter.member_declaration().identifier(),
        LifecycleIdentifier::Launchd
    );
    assert_eq!(
        LAUNCHD_ADAPTER_TRACING_TARGET,
        "adapter_lifecycle_launchd::adapter"
    );
    assert_eq!(
        LAUNCHD_DEDUP_LABEL_PREFIX,
        "chaintorrent.adapter-lifecycle-launchd.unit.v1"
    );
    assert_eq!(LAUNCHD_PLIST_FILE_SUFFIX, ".plist");
    assert_eq!(LAUNCHD_LOCK_FILE_SUFFIX, ".lock");
    assert!(!params_debug.contains("LAUNCHD_SECRET_MARKER"));
    assert!(!params_debug.contains("LAUNCHD_DIGKEY_MARKER"));
    assert!(!adapter_debug.contains("LAUNCHD_SECRET_MARKER"));
    assert!(!adapter_debug.contains("LAUNCHD_DIGKEY_MARKER"));
}
