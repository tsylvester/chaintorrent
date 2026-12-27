//! Reusable `test-support` owned-object builders (`*Overrides` and `build_*`) for [`super`] with zero production `Default` bounds and zero mock variants on `LifecycleIdentifier`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    FilesystemCrashRepetitionPolicy, FilesystemDeclaration, FilesystemDeclarationParams,
    FilesystemFinalityDeclaration, FilesystemFinalityDeclarationParams, FilesystemFinalityMode,
    FilesystemHolderScope, FilesystemIdentifier, FilesystemOperationKind,
    FilesystemPathFormDescriptor, PayloadPersistenceClass, PrincipalPermissionFormDescriptor,
    build_filesystem_declaration,
};
use filesystem_port::port_substitute::{
    FilesystemPortSubstituteConstructorParamsOverrides, build_filesystem_port_substitute,
};
use filesystem_port::reconcile::SharedFilesystemPort;
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParams,
    IdempotencyStoreCallParamsOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, RetentionAndLeasePolicy, RetentionAndLeasePolicyConstructorParams,
    build_idempotency_namespace,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use lifecycle_port::declaration::MAX_LIFECYCLE_DEADLINE_MILLIS;

use crate::settings::{
    DEFAULT_WINDOWS_SERVICE_LOCK_LEASE_TTL_MILLIS, WindowsServiceLifecycleSettings,
    WindowsServiceLifecycleSettingsOverrides, build_windows_service_lifecycle_settings,
};

use super::interface::{
    DEFAULT_WINDOWS_SERVICE_STORE_NAMESPACE, WindowsServiceLifecycleAdapter,
    WindowsServiceLifecycleAdapterDeps, WindowsServiceLifecycleAdapterParams,
};

const DEFAULT_LOCK_MAX_IO_BYTES: u64 = 65_536;
const DEFAULT_STORE_RETENTION_MILLIS: u64 = 86_400_000;
const DEFAULT_FINGERPRINT_KEY_BYTES: usize = 32;
const DEFAULT_FINGERPRINT_SECRET_FILL: u8 = 0x3A_u8;
const DEFAULT_FINGERPRINT_KEY_FILL: u8 = 0x7B_u8;
const DEFAULT_FINGERPRINT_CONTEXT_BYTES: &[u8] =
    b"chaintorrent.adapter-lifecycle-windows-service.v1";

pub(super) fn build_default_service_lifecycle_filesystem_declaration() -> FilesystemDeclaration {
    let root_path = FilesystemPathFormDescriptor::RootDirectory {
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        includes_same_volume_staging_dir: true,
    };
    let named_entry = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        max_relative_depth: 2,
    };
    let Ok(write_form) = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: DEFAULT_LOCK_MAX_IO_BYTES,
    }) else {
        return build_filesystem_declaration(Default::default());
    };
    let Ok(finality) =
        FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
            finality_mode: FilesystemFinalityMode::Resumable,
            compensable_wiring: None,
            crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
            can_refuse_after_admission: true,
            refusal_can_follow_effect: false,
        })
    else {
        return build_filesystem_declaration(Default::default());
    };
    FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: FilesystemIdentifier::Os,
        holder_scope: FilesystemHolderScope::ServiceLifecycleStore,
        admitted_operations: BTreeSet::from([
            FilesystemOperationKind::EnsureScopedDirectory,
            FilesystemOperationKind::ReadCommittedEntry,
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            FilesystemOperationKind::RemoveScopedEntry,
        ]),
        admitted_path_forms: BTreeSet::from([root_path, named_entry]),
        admitted_permission_forms: BTreeSet::from([
            PrincipalPermissionFormDescriptor::DirectoryExclusive,
            PrincipalPermissionFormDescriptor::FileReadWrite,
        ]),
        admitted_atomic_write_forms: BTreeSet::from([write_form]),
        admitted_single_use_forms: BTreeSet::new(),
        admitted_finality_declarations: BTreeSet::from([finality]),
        max_supported_io_bytes: DEFAULT_LOCK_MAX_IO_BYTES,
        max_supported_deadline_millis: MAX_LIFECYCLE_DEADLINE_MILLIS,
    })
    .unwrap_or_else(|_| build_filesystem_declaration(Default::default()))
}

pub(super) fn build_default_windows_service_store_call_params() -> IdempotencyStoreCallParams {
    let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
        namespace: DEFAULT_WINDOWS_SERVICE_STORE_NAMESPACE.to_owned(),
    })
    .unwrap_or_else(|_| build_idempotency_namespace(Default::default()));
    let Ok(timing_policy) =
        RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
            lease_duration_millis: DEFAULT_WINDOWS_SERVICE_LOCK_LEASE_TTL_MILLIS,
            retention_duration_millis: DEFAULT_STORE_RETENTION_MILLIS,
        })
    else {
        return build_idempotency_store_call_params(Default::default());
    };
    let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace,
        timing_policy,
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        additional_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::ResumeStageByKey,
            IdempotencyStoreOperationKind::SettleStageOutcome,
            IdempotencyStoreOperationKind::ListLapsedRecords,
        ]),
    });
    build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
        identifier: Some(IdempotencyStoreIdentifier::Redb),
        plan_params: Some(plan_params),
    })
}

/// Optional field overrides for [`build_windows_service_lifecycle_adapter_deps`].
#[derive(Clone, Default)]
pub struct WindowsServiceLifecycleAdapterDepsOverrides {
    /// Optional replacement [`FilesystemDeclaration`] (defaults to `ServiceLifecycleStore`).
    pub filesystem_declaration: Option<FilesystemDeclaration>,
    /// Optional replacement shared `IFilesystemPort` handle.
    pub filesystem_port: Option<SharedFilesystemPort>,
    /// Optional replacement `idempotency-store-port` collaborator deps.
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
}

/// Builds valid [`WindowsServiceLifecycleAdapterDeps`] backed by `ServiceLifecycleStore` `FilesystemPortSubstitute` and `Redb` `IdempotencyStorePortSubstitute`.
#[must_use]
pub fn build_windows_service_lifecycle_adapter_deps(
    overrides: WindowsServiceLifecycleAdapterDepsOverrides,
) -> WindowsServiceLifecycleAdapterDeps {
    let filesystem_declaration = overrides
        .filesystem_declaration
        .unwrap_or_else(build_default_service_lifecycle_filesystem_declaration);
    let filesystem_port = overrides.filesystem_port.unwrap_or_else(|| {
        let sub =
            build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
                declaration: Some(filesystem_declaration.clone()),
                ..Default::default()
            });
        Arc::new(sub)
    });
    let idempotency_store = overrides.idempotency_store.unwrap_or_else(|| {
        let store_sub = build_idempotency_store_port_substitute(
            IdempotencyStorePortSubstituteConstructorParamsOverrides::default(),
        );
        let registered = build_idempotency_store_registered_member(
            Arc::new(store_sub),
            IdempotencyStoreRegisteredMemberOverrides::default(),
        );
        build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
            members: Some(BTreeMap::from([(
                IdempotencyStoreIdentifier::Redb,
                registered,
            )])),
        })
    });
    WindowsServiceLifecycleAdapterDeps {
        filesystem_declaration,
        filesystem_port,
        idempotency_store,
    }
}

/// Optional field overrides for [`build_windows_service_lifecycle_adapter_params`].
#[derive(Clone, Default)]
pub struct WindowsServiceLifecycleAdapterParamsOverrides {
    /// Optional replacement validated [`WindowsServiceLifecycleSettings`].
    pub settings: Option<WindowsServiceLifecycleSettings>,
    /// Optional replacement [`FilesystemIdentifier`].
    pub filesystem_identifier: Option<FilesystemIdentifier>,
    /// Optional replacement [`IdempotencyStoreCallParams`].
    pub store_call_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement `KMAC256` fingerprint [`SecretWrapper`].
    pub fingerprint_secret: Option<SecretWrapper>,
    /// Optional replacement `KMAC256` digest-key [`SecretWrapper`].
    pub fingerprint_digest_key: Option<SecretWrapper>,
    /// Optional replacement public fingerprint transcript context bytes.
    pub fingerprint_context: Option<Vec<u8>>,
}

/// Builds valid [`WindowsServiceLifecycleAdapterParams`] under [`DEFAULT_WINDOWS_SERVICE_STORE_NAMESPACE`].
#[must_use]
pub fn build_windows_service_lifecycle_adapter_params(
    overrides: WindowsServiceLifecycleAdapterParamsOverrides,
) -> WindowsServiceLifecycleAdapterParams {
    let settings =
        overrides.settings.unwrap_or_else(|| {
            build_windows_service_lifecycle_settings(
                WindowsServiceLifecycleSettingsOverrides::default(),
            )
        });
    let filesystem_identifier = overrides
        .filesystem_identifier
        .unwrap_or(FilesystemIdentifier::Os);
    let store_call_params = overrides
        .store_call_params
        .unwrap_or_else(build_default_windows_service_store_call_params);
    let fingerprint_secret = overrides.fingerprint_secret.unwrap_or_else(|| {
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                declared_byte_length: DEFAULT_FINGERPRINT_KEY_BYTES,
            }),
            secret_bytes: Some(vec![
                DEFAULT_FINGERPRINT_SECRET_FILL;
                DEFAULT_FINGERPRINT_KEY_BYTES
            ]),
        })
    });
    let fingerprint_digest_key = overrides.fingerprint_digest_key.unwrap_or_else(|| {
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                declared_byte_length: DEFAULT_FINGERPRINT_KEY_BYTES,
            }),
            secret_bytes: Some(vec![
                DEFAULT_FINGERPRINT_KEY_FILL;
                DEFAULT_FINGERPRINT_KEY_BYTES
            ]),
        })
    });
    let fingerprint_context = overrides
        .fingerprint_context
        .unwrap_or_else(|| DEFAULT_FINGERPRINT_CONTEXT_BYTES.to_vec());
    WindowsServiceLifecycleAdapterParams {
        settings,
        filesystem_identifier,
        store_call_params,
        fingerprint_secret,
        fingerprint_digest_key,
        fingerprint_context,
    }
}

/// Builds a real validated [`WindowsServiceLifecycleAdapter`] through [`WindowsServiceLifecycleAdapter::try_new`].
#[must_use]
pub fn build_windows_service_lifecycle_adapter(
    deps_overrides: WindowsServiceLifecycleAdapterDepsOverrides,
    params_overrides: WindowsServiceLifecycleAdapterParamsOverrides,
) -> WindowsServiceLifecycleAdapter {
    let deps = build_windows_service_lifecycle_adapter_deps(deps_overrides);
    let params = build_windows_service_lifecycle_adapter_params(params_overrides);
    match WindowsServiceLifecycleAdapter::try_new(deps, params) {
        Ok(adapter) => adapter,
        Err(_) => {
            let fallback_deps = build_windows_service_lifecycle_adapter_deps(Default::default());
            let fallback_params =
                build_windows_service_lifecycle_adapter_params(Default::default());
            match WindowsServiceLifecycleAdapter::try_new(fallback_deps, fallback_params) {
                Ok(adapter) => adapter,
                Err(_) => unreachable!("default adapter deps and params are always valid"),
            }
        }
    }
}
