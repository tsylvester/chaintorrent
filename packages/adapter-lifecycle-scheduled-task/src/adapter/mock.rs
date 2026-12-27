//! Reusable `test-support` builders for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    FilesystemCrashRepetitionPolicy, FilesystemDeclaration, FilesystemDeclarationParams,
    FilesystemFinalityDeclaration, FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode,
    FilesystemHolderScope, FilesystemIdentifier, FilesystemOperationKind,
    FilesystemPathFormDescriptor, PayloadPersistenceClass, PrincipalPermissionFormDescriptor,
    build_filesystem_finality_declaration,
};
use filesystem_port::port::BoxedFilesystemPort;
use filesystem_port::port_substitute::{
    FilesystemPortSubstituteConstructorParamsOverrides, FilesystemSubstituteState,
    build_filesystem_port_substitute,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreRegisteredMember,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
};
use idempotency_store_port::port_substitute::{
    InspectSubstituteSnapshotParams, InspectSubstituteSnapshotPayload,
    build_idempotency_store_port_substitute,
};
use lifecycle_port::declaration::MAX_LIFECYCLE_DEADLINE_MILLIS;
#[cfg(test)]
use lifecycle_port::port_substitute::DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS;

#[cfg(test)]
use crate::settings::ScheduledTaskSettingsDocumentOverrides;
use crate::settings::{ScheduledTaskLifecycleSettings, build_scheduled_task_lifecycle_settings};

#[cfg(test)]
use super::interface::ScheduledTaskSupervisorDriver;
use super::interface::{
    ScheduledTaskLifecycleAdapter, ScheduledTaskLifecycleAdapterConstructorParams,
};
#[cfg(test)]
use super::supervisor::FixtureScheduledTaskHost;

/// Default lock-file atomic-write byte ceiling admitted by `test-support` `ServiceLifecycleStore` declarations (`4_096`).
pub const DEFAULT_LOCK_FILE_MAX_IO_BYTES: u64 = 4_096;

/// Default holder-scoped `idempotency-store-port` namespace used by `test-support` adapter fixtures.
pub const DEFAULT_SCHEDULED_TASK_STORE_NAMESPACE: &str =
    "chaintorrent.adapter-lifecycle-scheduled-task.test";

/// Builds a valid `ServiceLifecycleStore` [`FilesystemDeclaration`] admitting all lock-file operations, path forms, permissions, and finality modes required by [`ScheduledTaskLifecycleAdapter::try_new`].
#[must_use]
pub fn build_service_lifecycle_filesystem_declaration() -> FilesystemDeclaration {
    let write_form = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: DEFAULT_LOCK_FILE_MAX_IO_BYTES,
    })
    .expect(
        "ServiceLifecycleStore ProvisionalBackupSwap PublicOrAtRestCiphertext write form is valid",
    );
    let resumable_finality =
        build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
            finality_mode: Some(FilesystemFinalityMode::Resumable),
            compensable_wiring: Some(None),
            crash_repetition_policy: Some(
                FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
            ),
            ..Default::default()
        });
    let compensable_finality =
        build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
            finality_mode: Some(FilesystemFinalityMode::Compensable),
            crash_repetition_policy: Some(
                FilesystemCrashRepetitionPolicy::DeduplicatedByStagingKey,
            ),
            ..Default::default()
        });
    let finality_set: BTreeSet<FilesystemFinalityDeclaration> =
        BTreeSet::from([resumable_finality, compensable_finality]);

    FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: FilesystemIdentifier::Os,
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        admitted_operations: BTreeSet::from([
            FilesystemOperationKind::EnsureScopedDirectory,
            FilesystemOperationKind::ReadCommittedEntry,
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            FilesystemOperationKind::RemoveScopedEntry,
        ]),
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
        admitted_permission_forms: BTreeSet::from([
            PrincipalPermissionFormDescriptor::DirectoryExclusive,
            PrincipalPermissionFormDescriptor::FileReadWrite,
        ]),
        admitted_atomic_write_forms: BTreeSet::from([write_form]),
        admitted_single_use_forms: BTreeSet::new(),
        admitted_finality_declarations: finality_set,
        max_supported_io_bytes: DEFAULT_LOCK_FILE_MAX_IO_BYTES,
        max_supported_deadline_millis: MAX_LIFECYCLE_DEADLINE_MILLIS,
    })
    .expect("ServiceLifecycleStore FilesystemDeclaration is valid")
}

/// Builds a valid holder-scoped [`IdempotencyStorePlanParams`] admitting all stage-lease operations required by [`ScheduledTaskLifecycleAdapter::try_new`].
#[must_use]
pub fn build_scheduled_task_store_plan_params() -> IdempotencyStorePlanParams {
    let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
        namespace: DEFAULT_SCHEDULED_TASK_STORE_NAMESPACE.to_owned(),
    })
    .expect("default scheduled-task store namespace is valid");
    let timing_policy =
        RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
            lease_duration_millis: 5_000,
            retention_duration_millis: 60_000,
        })
        .expect("default timing policy is valid");
    IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace,
        timing_policy,
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        additional_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::ResumeStageByKey,
            IdempotencyStoreOperationKind::RenewStageLease,
            IdempotencyStoreOperationKind::SettleStageOutcome,
            IdempotencyStoreOperationKind::ListLapsedRecords,
        ]),
    })
}

pub(super) fn build_default_fingerprint_secret() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x5A_u8; 32]),
    })
}

pub(super) fn build_default_fingerprint_digest_key() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0xA5_u8; 32]),
    })
}

/// Optional field overrides for [`build_scheduled_task_lifecycle_adapter_constructor_params`] and [`build_scheduled_task_lifecycle_adapter`].
#[derive(Default)]
pub struct ScheduledTaskLifecycleAdapterConstructorParamsOverrides {
    /// Optional replacement [`ScheduledTaskLifecycleSettings`].
    pub settings: Option<ScheduledTaskLifecycleSettings>,
    /// Optional replacement `ServiceLifecycleStore` [`FilesystemDeclaration`].
    pub filesystem_declaration: Option<FilesystemDeclaration>,
    /// Optional replacement [`BoxedFilesystemPort`].
    pub filesystem_port: Option<BoxedFilesystemPort>,
    /// Optional replacement [`IdempotencyStoreCallDeps`].
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement [`IdempotencyStoreCallParams`].
    pub store_call_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement `fingerprint_secret` [`SecretWrapper`].
    pub fingerprint_secret: Option<SecretWrapper>,
    /// Optional replacement `fingerprint_digest_key` [`SecretWrapper`].
    pub fingerprint_digest_key: Option<SecretWrapper>,
    /// Optional replacement `fingerprint_context` bytes.
    pub fingerprint_context: Option<Vec<u8>>,
}

/// Builds valid [`ScheduledTaskLifecycleAdapterConstructorParams`] wired over `FilesystemPortSubstitute` and `IdempotencyStorePortSubstitute`.
#[must_use]
pub fn build_scheduled_task_lifecycle_adapter_constructor_params(
    overrides: ScheduledTaskLifecycleAdapterConstructorParamsOverrides,
) -> ScheduledTaskLifecycleAdapterConstructorParams {
    let settings = overrides
        .settings
        .unwrap_or_else(|| build_scheduled_task_lifecycle_settings(Default::default()));
    let filesystem_declaration = overrides
        .filesystem_declaration
        .unwrap_or_else(build_service_lifecycle_filesystem_declaration);
    let filesystem_port = overrides.filesystem_port.unwrap_or_else(|| {
        Box::new(build_filesystem_port_substitute(
            FilesystemPortSubstituteConstructorParamsOverrides {
                declaration: Some(filesystem_declaration.clone()),
                initial_state: Some(FilesystemSubstituteState::Healthy),
                ..Default::default()
            },
        ))
    });
    let store_plan_params = build_scheduled_task_store_plan_params();
    let (idempotency_store, store_call_params) =
        match (overrides.idempotency_store, overrides.store_call_params) {
            (Some(deps), Some(params)) => (deps, params),
            (Some(deps), None) => (
                deps,
                IdempotencyStoreCallParams {
                    identifier: IdempotencyStoreIdentifier::Redb,
                    plan_params: store_plan_params,
                },
            ),
            (None, Some(params)) => {
                let store_sub = build_idempotency_store_port_substitute(Default::default());
                let store_decl = store_sub
                    .inspect_snapshot(
                        InspectSubstituteSnapshotParams {
                            namespace_filter: None,
                        },
                        InspectSubstituteSnapshotPayload,
                    )
                    .declaration;
                let deps = IdempotencyStoreCallDeps {
                    members: BTreeMap::from([(
                        store_decl.identifier(),
                        IdempotencyStoreRegisteredMember {
                            declaration: store_decl,
                            port: Arc::new(store_sub),
                        },
                    )]),
                };
                (deps, params)
            }
            (None, None) => {
                let store_sub = build_idempotency_store_port_substitute(Default::default());
                let store_decl = store_sub
                    .inspect_snapshot(
                        InspectSubstituteSnapshotParams {
                            namespace_filter: None,
                        },
                        InspectSubstituteSnapshotPayload,
                    )
                    .declaration;
                let identifier = store_decl.identifier();
                let deps = IdempotencyStoreCallDeps {
                    members: BTreeMap::from([(
                        identifier,
                        IdempotencyStoreRegisteredMember {
                            declaration: store_decl,
                            port: Arc::new(store_sub),
                        },
                    )]),
                };
                let params = IdempotencyStoreCallParams {
                    identifier,
                    plan_params: store_plan_params,
                };
                (deps, params)
            }
        };
    ScheduledTaskLifecycleAdapterConstructorParams {
        settings,
        filesystem_declaration,
        filesystem_port,
        idempotency_store,
        store_call_params,
        fingerprint_secret: overrides
            .fingerprint_secret
            .unwrap_or_else(build_default_fingerprint_secret),
        fingerprint_digest_key: overrides
            .fingerprint_digest_key
            .unwrap_or_else(build_default_fingerprint_digest_key),
        fingerprint_context: overrides
            .fingerprint_context
            .unwrap_or_else(|| b"chaintorrent.adapter-lifecycle-scheduled-task.ctx.v1".to_vec()),
    }
}

/// Builds a real validated [`ScheduledTaskLifecycleAdapter`] through [`ScheduledTaskLifecycleAdapter::try_new`].
#[must_use]
pub fn build_scheduled_task_lifecycle_adapter(
    overrides: ScheduledTaskLifecycleAdapterConstructorParamsOverrides,
) -> ScheduledTaskLifecycleAdapter {
    ScheduledTaskLifecycleAdapter::try_new(
        build_scheduled_task_lifecycle_adapter_constructor_params(overrides),
    )
    .expect("built ScheduledTaskLifecycleAdapterConstructorParams satisfy adapter setup")
}

#[cfg(test)]
pub(super) fn build_fixture_adapter_for_test(
    settings_overrides: ScheduledTaskSettingsDocumentOverrides,
    fs_state: FilesystemSubstituteState,
) -> (
    ScheduledTaskLifecycleAdapter,
    Arc<Mutex<FixtureScheduledTaskHost>>,
) {
    let fs_decl = build_service_lifecycle_filesystem_declaration();
    let fs_sub =
        build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
            declaration: Some(fs_decl.clone()),
            initial_state: Some(fs_state),
            ..Default::default()
        });
    let mut adapter = build_scheduled_task_lifecycle_adapter(
        ScheduledTaskLifecycleAdapterConstructorParamsOverrides {
            settings: Some(build_scheduled_task_lifecycle_settings(settings_overrides)),
            filesystem_declaration: Some(fs_decl),
            filesystem_port: Some(Box::new(fs_sub)),
            ..Default::default()
        },
    );
    let host = Arc::new(Mutex::new(FixtureScheduledTaskHost::new(
        DEFAULT_LIFECYCLE_SUBSTITUTE_INITIAL_UNIX_MILLIS,
    )));
    adapter.supervisor = ScheduledTaskSupervisorDriver::Fixture {
        instance_id: 1,
        shared: Arc::clone(&host),
    };
    (adapter, host)
}
