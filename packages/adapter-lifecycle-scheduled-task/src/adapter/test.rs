//! Setup, accessor, secret-free diagnostic, and full producer/consumer/port contract tests for [`super`] (`SI-06@v2`, `IC-03@v2`, `XA-03@v2`, `XA-04`, `RO-04`, `RO-05@v2`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    MAX_DIGEST_KEY_BYTE_LENGTH, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use filesystem_port::declaration::{
    FilesystemDeclaration, FilesystemDeclarationParams, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemOperationKind, FilesystemPathFormDescriptor,
    PrincipalPermissionFormDescriptor,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
};
use lifecycle_port::call::{
    LifecycleCallDeps, LifecycleConsumerContractParams, LifecycleProducerContractParams,
    LifecycleRegisteredMember, build_lifecycle_consumer_contract_payload,
    build_lifecycle_producer_contract_payload, run_lifecycle_consumer_contract,
    run_lifecycle_producer_contract,
};
use lifecycle_port::declaration::{
    LifecycleHostPlatform, LifecycleIdentifier, MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
};
use lifecycle_port::port_substitute::{
    DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS, ILifecyclePortContractSubjectFactory,
    LifecyclePortContractDeps, LifecyclePortContractParams, PrepareLifecycleContractSubjectParams,
    PrepareLifecycleContractSubjectPayload, build_lifecycle_port_contract_payload,
    run_lifecycle_port_contract,
};

use crate::settings::ScheduledTaskSettingsDocumentOverrides;

use super::interface::{
    SCHEDULED_TASK_DEDUP_PREFIX, SCHEDULED_TASK_LOCK_FILE_SUFFIX, SCHEDULED_TASK_TRACING_TARGET,
    ScheduledTaskAdapterSetupError, ScheduledTaskLifecycleAdapter,
};
use super::mock::{
    ScheduledTaskLifecycleAdapterConstructorParamsOverrides,
    build_scheduled_task_lifecycle_adapter_constructor_params,
};
use super::mock_harness::build_scheduled_task_adapter_subject_factory;

fn run_async<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("current-thread paused tokio runtime builds")
        .block_on(future)
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-ADAPTER-SETUP-FILESYSTEM-REFUSAL
/// Contract: ScheduledTaskLifecycleAdapter::try_new refuses non-ServiceLifecycleStore holder scopes and missing required ServiceLifecycleStore filesystem operations ahead of adapter construction.
/// Arrange: one constructor params carrying ConfigurationStore declaration and one carrying ServiceLifecycleStore declaration omitting AtomicTempThenRenameWrite.
/// Act: invoke ScheduledTaskLifecycleAdapter::try_new on both parameter records.
/// Assert: first returns FilesystemScopeMismatch { actual_scope: ConfigurationStore } and second returns FilesystemComposition with Error::source() present.
#[test]
fn try_new_refuses_wrong_filesystem_scope_and_missing_operations() {
    // Arrange
    let wrong_scope_decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: FilesystemIdentifier::Os,
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        admitted_operations: BTreeSet::from([FilesystemOperationKind::ReadCommittedEntry]),
        admitted_path_forms: BTreeSet::from([FilesystemPathFormDescriptor::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            max_relative_depth: 1,
        }]),
        admitted_permission_forms: BTreeSet::from([
            PrincipalPermissionFormDescriptor::FileReadWrite,
        ]),
        admitted_atomic_write_forms: BTreeSet::new(),
        admitted_single_use_forms: BTreeSet::new(),
        admitted_finality_declarations: BTreeSet::new(),
        max_supported_io_bytes: 1_024,
        max_supported_deadline_millis: 5_000,
    })
    .expect("ConfigurationStore declaration is valid");
    let wrong_scope_params = build_scheduled_task_lifecycle_adapter_constructor_params(
        ScheduledTaskLifecycleAdapterConstructorParamsOverrides {
            filesystem_declaration: Some(wrong_scope_decl),
            ..Default::default()
        },
    );

    let missing_ops_decl = FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: FilesystemIdentifier::Os,
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        admitted_operations: BTreeSet::from([FilesystemOperationKind::ReadCommittedEntry]),
        admitted_path_forms: BTreeSet::from([FilesystemPathFormDescriptor::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
            max_relative_depth: 1,
        }]),
        admitted_permission_forms: BTreeSet::from([
            PrincipalPermissionFormDescriptor::FileReadWrite,
        ]),
        admitted_atomic_write_forms: BTreeSet::new(),
        admitted_single_use_forms: BTreeSet::new(),
        admitted_finality_declarations: BTreeSet::new(),
        max_supported_io_bytes: 1_024,
        max_supported_deadline_millis: 5_000,
    })
    .expect("partial ServiceLifecycleStore declaration is valid");
    let missing_ops_params = build_scheduled_task_lifecycle_adapter_constructor_params(
        ScheduledTaskLifecycleAdapterConstructorParamsOverrides {
            filesystem_declaration: Some(missing_ops_decl),
            ..Default::default()
        },
    );

    // Act
    let wrong_scope_err = ScheduledTaskLifecycleAdapter::try_new(wrong_scope_params)
        .expect_err("ConfigurationStore must be refused");
    let missing_ops_err = ScheduledTaskLifecycleAdapter::try_new(missing_ops_params)
        .expect_err("incomplete ServiceLifecycleStore operations must be refused");

    // Assert
    assert_eq!(
        wrong_scope_err,
        ScheduledTaskAdapterSetupError::FilesystemScopeMismatch {
            actual_scope: FilesystemHolderScope::ConfigurationStore,
        }
    );
    assert!(wrong_scope_err.source().is_none());
    assert!(matches!(
        missing_ops_err,
        ScheduledTaskAdapterSetupError::FilesystemComposition(_)
    ));
    assert!(missing_ops_err.source().is_some());
}

/// Covers: XA-03@v2, BRANCH-ADAPTER-SETUP-IDEMPOTENCY-STORE-REFUSAL
/// Contract: ScheduledTaskLifecycleAdapter::try_new refuses unregistered idempotency-store members and store plans omitting required stage-lease operations.
/// Arrange: one constructor params with empty idempotency_store members and one with a store plan admitting only RenewStageLease.
/// Act: invoke ScheduledTaskLifecycleAdapter::try_new on both parameter records.
/// Assert: first returns UnregisteredIdempotencyStoreMember and second returns IdempotencyStoreComposition with Error::source() present.
#[test]
fn try_new_refuses_unregistered_and_incomplete_idempotency_store() {
    // Arrange
    let missing_member_params = build_scheduled_task_lifecycle_adapter_constructor_params(
        ScheduledTaskLifecycleAdapterConstructorParamsOverrides {
            idempotency_store: Some(IdempotencyStoreCallDeps {
                members: BTreeMap::new(),
            }),
            ..Default::default()
        },
    );

    let incomplete_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
            namespace: "chaintorrent.incomplete".to_owned(),
        })
        .expect("namespace is valid"),
        timing_policy: RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
            lease_duration_millis: 5_000,
            retention_duration_millis: 60_000,
        })
        .expect("timing policy is valid"),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::RenewStageLease,
        additional_operations: BTreeSet::new(),
    });
    let incomplete_store_params = build_scheduled_task_lifecycle_adapter_constructor_params(
        ScheduledTaskLifecycleAdapterConstructorParamsOverrides {
            store_call_params: Some(IdempotencyStoreCallParams {
                identifier: IdempotencyStoreIdentifier::Redb,
                plan_params: incomplete_plan,
            }),
            ..Default::default()
        },
    );

    // Act
    let unregistered_err = ScheduledTaskLifecycleAdapter::try_new(missing_member_params)
        .expect_err("unregistered store member must be refused");
    let composition_err = ScheduledTaskLifecycleAdapter::try_new(incomplete_store_params)
        .expect_err("incomplete store plan must be refused");

    // Assert
    assert_eq!(
        unregistered_err,
        ScheduledTaskAdapterSetupError::UnregisteredIdempotencyStoreMember {
            identifier: IdempotencyStoreIdentifier::Redb,
        }
    );
    assert!(unregistered_err.source().is_none());
    assert!(matches!(
        composition_err,
        ScheduledTaskAdapterSetupError::IdempotencyStoreComposition(_)
    ));
    assert!(composition_err.source().is_some());
}

/// Covers: XA-03@v2, BRANCH-ADAPTER-SETUP-FINGERPRINT-BOUNDS-REFUSAL
/// Contract: ScheduledTaskLifecycleAdapter::try_new refuses oversized fingerprint_digest_key and fingerprint_context inputs ahead of sealing the adapter.
/// Arrange: constructor params with fingerprint_context exceeding MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES by 1 byte and digest key exceeding MAX_DIGEST_KEY_BYTE_LENGTH by 1 byte.
/// Act: invoke ScheduledTaskLifecycleAdapter::try_new on both parameter records.
/// Assert: returns exact FingerprintContextExceedsMaximum and InvalidFingerprintDigestKeyLength refusals.
#[test]
fn try_new_refuses_out_of_bounds_fingerprint_key_and_context() {
    // Arrange
    let oversized_ctx_len = MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES + 1;
    let oversized_ctx_params = build_scheduled_task_lifecycle_adapter_constructor_params(
        ScheduledTaskLifecycleAdapterConstructorParamsOverrides {
            fingerprint_context: Some(vec![0x11_u8; oversized_ctx_len]),
            ..Default::default()
        },
    );
    let oversized_key_len = MAX_DIGEST_KEY_BYTE_LENGTH + 1;
    let oversized_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: oversized_key_len,
        },
        secret_bytes: vec![0x22_u8; oversized_key_len],
    })
    .expect("oversized WrappingKey wrapper is valid");
    let oversized_key_params = build_scheduled_task_lifecycle_adapter_constructor_params(
        ScheduledTaskLifecycleAdapterConstructorParamsOverrides {
            fingerprint_digest_key: Some(oversized_key),
            ..Default::default()
        },
    );

    // Act
    let ctx_err = ScheduledTaskLifecycleAdapter::try_new(oversized_ctx_params)
        .expect_err("oversized context must be refused");
    let key_err = ScheduledTaskLifecycleAdapter::try_new(oversized_key_params)
        .expect_err("oversized digest key must be refused");

    // Assert
    assert_eq!(
        ctx_err,
        ScheduledTaskAdapterSetupError::FingerprintContextExceedsMaximum {
            actual_byte_length: oversized_ctx_len,
            max_byte_length: MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
        }
    );
    assert_eq!(
        key_err,
        ScheduledTaskAdapterSetupError::InvalidFingerprintDigestKeyLength {
            actual_byte_length: oversized_key_len,
            max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
        }
    );
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, BRANCH-ADAPTER-SETUP-VALID-AND-PROJECTIONS, BRANCH-ADAPTER-DEBUG-AND-SETUP-ERROR-DIAGNOSTICS
/// Contract: ScheduledTaskLifecycleAdapter::try_new seals valid settings, exposes exact metadata accessors, and formats secret-free Debug/Display output.
/// Arrange: constructor params with recognizable secret markers in fingerprint_secret and fingerprint_digest_key.
/// Act: format constructor params with Debug, build adapter via try_new, inspect all four accessors, and format adapter with Debug.
/// Assert: accessors match ScheduledTask/Windows/ServiceLifecycleStore/Redb, constants match canonical strings, and Debug omits all raw secret marker bytes.
#[test]
fn try_new_valid_exposes_accessors_and_secret_free_debug() {
    // Arrange
    let secret_marker = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        },
        secret_bytes: b"RAW_FINGERPRINT_SECRET_MARKER_01".to_vec(),
    })
    .expect("32-byte secret is valid");
    let key_marker = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        },
        secret_bytes: b"RAW_DIGEST_KEY_SECRET_MARKER_002".to_vec(),
    })
    .expect("32-byte digest key is valid");
    let params = build_scheduled_task_lifecycle_adapter_constructor_params(
        ScheduledTaskLifecycleAdapterConstructorParamsOverrides {
            fingerprint_secret: Some(secret_marker),
            fingerprint_digest_key: Some(key_marker),
            ..Default::default()
        },
    );

    // Act
    let params_debug = format!("{params:?}");
    let adapter = ScheduledTaskLifecycleAdapter::try_new(params).expect("valid setup must succeed");
    let adapter_debug = format!("{adapter:?}");

    // Assert
    assert_eq!(
        SCHEDULED_TASK_TRACING_TARGET,
        "adapter_lifecycle_scheduled_task::adapter"
    );
    assert_eq!(
        SCHEDULED_TASK_DEDUP_PREFIX,
        "chaintorrent.adapter-lifecycle-scheduled-task.v1"
    );
    assert_eq!(SCHEDULED_TASK_LOCK_FILE_SUFFIX, ".lock");
    assert_eq!(
        adapter.settings().lifecycle_identifier(),
        LifecycleIdentifier::ScheduledTask
    );
    assert_eq!(
        adapter.declaration().identifier(),
        LifecycleIdentifier::ScheduledTask
    );
    assert_eq!(
        adapter.declaration().host_platform(),
        LifecycleHostPlatform::Windows
    );
    assert_eq!(
        adapter.filesystem_declaration().holder_scope(),
        FilesystemHolderScope::ServiceLifecycleStore
    );
    assert_eq!(
        adapter.store_call_params().identifier,
        IdempotencyStoreIdentifier::Redb
    );
    assert!(params_debug.contains("ScheduledTaskLifecycleAdapterConstructorParams"));
    assert!(!params_debug.contains("RAW_FINGERPRINT_SECRET_MARKER_01"));
    assert!(!params_debug.contains("RAW_DIGEST_KEY_SECRET_MARKER_002"));
    assert!(adapter_debug.contains("ScheduledTaskLifecycleAdapter"));
    assert!(!adapter_debug.contains("RAW_FINGERPRINT_SECRET_MARKER_01"));
    assert!(!adapter_debug.contains("RAW_DIGEST_KEY_SECRET_MARKER_002"));
}

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, XA-04, RO-04, RO-05@v2, BRANCH-TEST-SUPPORT-BUILDERS-AND-CONTRACT-HARNESS, BRANCH-INVOKE-INSPECT-LOCK-SUCCESS, BRANCH-INVOKE-INSPECT-SERVICE-SUCCESS, BRANCH-INVOKE-MUTATION-SETTLED-REPLAY, BRANCH-INVOKE-MUTATION-STORE-PRE-CUSTODY-CONFLICT-OR-FAILURE, BRANCH-INVOKE-MUTATION-SINGLE-USE-CUSTODY-COMMIT, BRANCH-INVOKE-LOCK-MUTATION-SETTLED, BRANCH-INVOKE-SERVICE-MUTATION-COMPENSABLE-AND-RESUMABLE-SETTLED, BRANCH-INVOKE-MUTATION-OBSERVED-CONFLICT-SETTLED, BRANCH-INVOKE-MUTATION-POST-CUSTODY-AMBIGUOUS-OR-SETTLED-FAILURE
/// Contract: ScheduledTaskLifecycleAdapter passes run_lifecycle_producer_contract, run_lifecycle_consumer_contract, and all ten checks of run_lifecycle_port_contract over ScheduledTaskAdapterSubjectFactory with fault injection enabled.
/// Arrange: ScheduledTaskAdapterSubjectFactory with default settings and bounded contract sample parameters.
/// Act: execute run_lifecycle_producer_contract, run_lifecycle_consumer_contract, and run_lifecycle_port_contract.
/// Assert: all three contract runners resolve to Ok reports naming LifecycleIdentifier::ScheduledTask with verified_check_count == 10.
#[test]
fn adapter_passes_producer_consumer_and_full_port_contract() {
    run_async(async {
        // Arrange
        let factory =
            build_scheduled_task_adapter_subject_factory(ScheduledTaskSettingsDocumentOverrides {
                ..Default::default()
            });
        let prepared = factory
            .prepare_lifecycle_contract_subject(
                PrepareLifecycleContractSubjectParams {
                    initial_unix_millis: DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS,
                },
                PrepareLifecycleContractSubjectPayload,
            )
            .expect("subject factory must prepare isolated subject");
        let call_deps = LifecycleCallDeps {
            members: BTreeMap::from([(
                LifecycleIdentifier::ScheduledTask,
                LifecycleRegisteredMember {
                    declaration: prepared.declaration,
                    port: prepared.call_port,
                },
            )]),
        };

        // Act
        let producer_report = run_lifecycle_producer_contract(
            &call_deps,
            LifecycleProducerContractParams {
                identifier: LifecycleIdentifier::ScheduledTask,
                cases_per_form: 1,
            },
            build_lifecycle_producer_contract_payload(Default::default()),
        )
        .await
        .expect("producer contract must pass");

        let consumer_report = run_lifecycle_consumer_contract(
            &call_deps,
            LifecycleConsumerContractParams {
                identifier: LifecycleIdentifier::ScheduledTask,
                cases_per_form: 1,
            },
            build_lifecycle_consumer_contract_payload(Default::default()),
        )
        .await
        .expect("consumer contract must pass");

        let port_report = run_lifecycle_port_contract(
            &LifecyclePortContractDeps {
                subject_factory: Arc::new(factory),
            },
            LifecyclePortContractParams {
                cases_per_form: 1,
                initial_unix_millis: DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS,
                require_fault_injection: true,
            },
            build_lifecycle_port_contract_payload(Default::default()),
        )
        .await
        .expect("full port contract must pass");

        // Assert
        assert_eq!(producer_report.member, LifecycleIdentifier::ScheduledTask);
        assert!(producer_report.cases_verified > 0);
        assert_eq!(consumer_report.member, LifecycleIdentifier::ScheduledTask);
        assert!(consumer_report.accepted_cases_verified > 0);
        assert!(consumer_report.refusal_cases_verified > 0);
        assert_eq!(port_report.member, LifecycleIdentifier::ScheduledTask);
        assert_eq!(port_report.verified_check_count, 10);
        assert!(port_report.verified_case_count > 0);
    });
}
