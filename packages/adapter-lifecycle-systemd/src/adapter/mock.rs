//! Owned-object `Overrides` and `build_*` test-support builders for [`super`] (zero `Default` on production types, zero mock variants in `LifecycleIdentifier`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    CompensableActionKind, CompensableWiringDescriptor, CompensableWiringDescriptorParams,
    FilesystemCrashRepetitionPolicy, FilesystemDeclaration, FilesystemDeclarationParams,
    FilesystemFinalityDeclaration, FilesystemFinalityDeclarationParams, FilesystemFinalityMode,
    FilesystemHolderScope, FilesystemIdentifier, FilesystemOperationKind,
    FilesystemPathFormDescriptor, PayloadPersistenceClass, PrincipalPermissionFormDescriptor,
};
use filesystem_port::port_substitute::{
    FilesystemPortSubstituteConstructorParamsOverrides, build_filesystem_port_substitute,
};
use filesystem_port::reconcile::SharedFilesystemPort;
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreRegisteredMember,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
    build_idempotency_store_declaration,
};
use idempotency_store_port::port_substitute::build_idempotency_store_port_substitute;
use lifecycle_port::declaration::{LifecycleLockScope, LifecyclePrivilegeScope};

use crate::settings::{
    SystemdLifecycleSettings, SystemdLifecycleSettingsOverrides, build_systemd_lifecycle_settings,
};

use super::interface::{
    ConstructSystemdLifecycleAdapterDeps, ConstructSystemdLifecycleAdapterParams,
    ConstructSystemdLifecycleAdapterPayload,
};

/// Default relative path depth admitted for `ServiceLifecycleStore` unit, lock, and staged-command files.
pub const SYSTEMD_FS_MAX_RELATIVE_DEPTH: u8 = 4_u8;

/// Default maximum atomic-write payload byte ceiling admitted for `ServiceLifecycleStore` files (`64 KiB`).
pub const SYSTEMD_FS_MAX_IO_BYTES: u64 = 65_536_u64;

/// Builds a validated `ServiceLifecycleStore` [`FilesystemDeclaration`] admitting all six lifecycle operations, atomic-write forms, and finality modes.
#[must_use]
pub fn build_systemd_service_lifecycle_filesystem_declaration() -> FilesystemDeclaration {
    let root_path = FilesystemPathFormDescriptor::RootDirectory {
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        includes_same_volume_staging_dir: true,
    };
    let named_path = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        max_relative_depth: SYSTEMD_FS_MAX_RELATIVE_DEPTH,
    };
    let write_overwrite = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: SYSTEMD_FS_MAX_IO_BYTES,
    })
    .unwrap_or_else(|err| unreachable!("valid OverwriteOrCreate form: {err}"));
    let write_provisional = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: SYSTEMD_FS_MAX_IO_BYTES,
    })
    .unwrap_or_else(|err| unreachable!("valid ProvisionalBackupSwap form: {err}"));
    let resumable_finality =
        FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
            finality_mode: FilesystemFinalityMode::Resumable,
            compensable_wiring: None,
            crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
            can_refuse_after_admission: true,
            refusal_can_follow_effect: false,
        })
        .unwrap_or_else(|err| unreachable!("valid Resumable finality: {err}"));
    let compensable_wiring =
        CompensableWiringDescriptor::try_new(CompensableWiringDescriptorParams {
            finalizer_scope: IdempotencyScopeKind::SagaFinalizer,
            finalizer_action: CompensableActionKind::RetireProvisionalBackup,
            compensation_scope: IdempotencyScopeKind::SagaCompensation,
            compensation_action: CompensableActionKind::RestoreSnapshotOrRemoveTarget,
        })
        .unwrap_or_else(|err| unreachable!("valid CompensableWiringDescriptor: {err}"));
    let compensable_finality =
        FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
            finality_mode: FilesystemFinalityMode::Compensable,
            compensable_wiring: Some(compensable_wiring),
            crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
            can_refuse_after_admission: true,
            refusal_can_follow_effect: false,
        })
        .unwrap_or_else(|err| unreachable!("valid Compensable finality: {err}"));

    FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: FilesystemIdentifier::Os,
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        admitted_operations: BTreeSet::from([
            FilesystemOperationKind::EnsureScopedDirectory,
            FilesystemOperationKind::ReadCommittedEntry,
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            FilesystemOperationKind::FinalizeProvisionalWrite,
            FilesystemOperationKind::CompensateProvisionalWrite,
            FilesystemOperationKind::RemoveScopedEntry,
        ]),
        admitted_path_forms: BTreeSet::from([root_path, named_path]),
        admitted_permission_forms: BTreeSet::from([
            PrincipalPermissionFormDescriptor::DirectoryExclusive,
            PrincipalPermissionFormDescriptor::FileReadWrite,
        ]),
        admitted_atomic_write_forms: BTreeSet::from([write_overwrite, write_provisional]),
        admitted_single_use_forms: BTreeSet::new(),
        admitted_finality_declarations: BTreeSet::from([resumable_finality, compensable_finality]),
        max_supported_io_bytes: SYSTEMD_FS_MAX_IO_BYTES,
        max_supported_deadline_millis: 300_000,
    })
    .unwrap_or_else(|err| unreachable!("valid ServiceLifecycleStore declaration: {err}"))
}

/// Builds default holder-scoped [`IdempotencyStoreCallParams`] admitting all five lifecycle store operations on `StageLeasesAndOutcomes`.
#[must_use]
pub fn build_systemd_idempotency_store_call_params() -> IdempotencyStoreCallParams {
    let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
        namespace: "chaintorrent.adapter-lifecycle-systemd".to_owned(),
    })
    .unwrap_or_else(|err| unreachable!("valid systemd idempotency namespace: {err}"));
    let timing_policy =
        RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
            lease_duration_millis: 5_000,
            retention_duration_millis: 60_000,
        })
        .unwrap_or_else(|err| unreachable!("valid timing policy: {err}"));
    let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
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
    });
    IdempotencyStoreCallParams {
        identifier: IdempotencyStoreIdentifier::Redb,
        plan_params,
    }
}

/// Optional overrides for [`build_construct_systemd_lifecycle_adapter_deps`].
#[derive(Clone, Default)]
pub struct ConstructSystemdLifecycleAdapterDepsOverrides {
    /// Optional replacement registered `idempotency-store-port` member table.
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement `ServiceLifecycleStore` `SharedFilesystemPort`.
    pub filesystem_port: Option<SharedFilesystemPort>,
}

/// Builds valid [`ConstructSystemdLifecycleAdapterDeps`] backed by in-memory `IdempotencyStorePortSubstitute` and `FilesystemPortSubstitute` handles.
#[must_use]
pub fn build_construct_systemd_lifecycle_adapter_deps(
    overrides: ConstructSystemdLifecycleAdapterDepsOverrides,
) -> ConstructSystemdLifecycleAdapterDeps {
    let idempotency_store = overrides.idempotency_store.unwrap_or_else(|| {
        let declaration = build_idempotency_store_declaration(Default::default());
        let store_sub = build_idempotency_store_port_substitute(Default::default());
        IdempotencyStoreCallDeps {
            members: BTreeMap::from([(
                declaration.identifier(),
                IdempotencyStoreRegisteredMember {
                    declaration,
                    port: Arc::new(store_sub),
                },
            )]),
        }
    });
    let filesystem_port = overrides.filesystem_port.unwrap_or_else(|| {
        let fs_decl = build_systemd_service_lifecycle_filesystem_declaration();
        let fs_sub =
            build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
                declaration: Some(fs_decl),
                ..Default::default()
            });
        Arc::new(fs_sub)
    });
    ConstructSystemdLifecycleAdapterDeps {
        idempotency_store,
        filesystem_port,
    }
}

/// Optional overrides for [`build_construct_systemd_lifecycle_adapter_params`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ConstructSystemdLifecycleAdapterParamsOverrides {
    /// Optional replacement validated [`SystemdLifecycleSettings`].
    pub settings: Option<SystemdLifecycleSettings>,
    /// Optional replacement [`IdempotencyStoreCallParams`].
    pub store_call_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement [`FilesystemIdentifier`].
    pub filesystem_identifier: Option<FilesystemIdentifier>,
    /// Optional replacement [`FilesystemDeclaration`].
    pub filesystem_declaration: Option<FilesystemDeclaration>,
}

/// Builds valid [`ConstructSystemdLifecycleAdapterParams`] admitting both privilege and lock scopes.
#[must_use]
pub fn build_construct_systemd_lifecycle_adapter_params(
    overrides: ConstructSystemdLifecycleAdapterParamsOverrides,
) -> ConstructSystemdLifecycleAdapterParams {
    let settings = overrides.settings.unwrap_or_else(|| {
        build_systemd_lifecycle_settings(SystemdLifecycleSettingsOverrides {
            allowed_privilege_scopes: Some(BTreeSet::from([
                LifecyclePrivilegeScope::SystemElevated,
                LifecyclePrivilegeScope::UserPersistent,
            ])),
            allowed_lock_scopes: Some(BTreeSet::from([
                LifecycleLockScope::MachineSingleInstance,
                LifecycleLockScope::UserPrincipalSingleInstance,
            ])),
            ..Default::default()
        })
    });
    ConstructSystemdLifecycleAdapterParams {
        settings,
        store_call_params: overrides
            .store_call_params
            .unwrap_or_else(build_systemd_idempotency_store_call_params),
        filesystem_identifier: overrides
            .filesystem_identifier
            .unwrap_or(FilesystemIdentifier::Os),
        filesystem_declaration: overrides
            .filesystem_declaration
            .unwrap_or_else(build_systemd_service_lifecycle_filesystem_declaration),
    }
}

/// Optional overrides for [`build_construct_systemd_lifecycle_adapter_payload`].
#[derive(Clone, Default)]
pub struct ConstructSystemdLifecycleAdapterPayloadOverrides {
    /// Optional replacement `KMAC256` fingerprint secret wrapper.
    pub fingerprint_secret: Option<SecretWrapper>,
    /// Optional replacement `KMAC256` fingerprint digest key wrapper.
    pub fingerprint_digest_key: Option<SecretWrapper>,
    /// Optional replacement public transcript context bytes.
    pub fingerprint_context: Option<Vec<u8>>,
}

/// Builds valid [`ConstructSystemdLifecycleAdapterPayload`] with non-empty `32`-byte `KMAC256` keys and context.
#[must_use]
pub fn build_construct_systemd_lifecycle_adapter_payload(
    overrides: ConstructSystemdLifecycleAdapterPayloadOverrides,
) -> ConstructSystemdLifecycleAdapterPayload {
    let fingerprint_secret = overrides.fingerprint_secret.unwrap_or_else(|| {
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            }),
            secret_bytes: Some(vec![0x5A_u8; 32]),
        })
    });
    let fingerprint_digest_key = overrides.fingerprint_digest_key.unwrap_or_else(|| {
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            }),
            secret_bytes: Some(vec![0xA5_u8; 32]),
        })
    });
    ConstructSystemdLifecycleAdapterPayload {
        fingerprint_secret,
        fingerprint_digest_key,
        fingerprint_context: overrides
            .fingerprint_context
            .unwrap_or_else(|| b"adapter-lifecycle-systemd.v1".to_vec()),
    }
}
