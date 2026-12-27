//! Reusable `test-support` owned-object `Overrides` structs, `build_*` builders, and [`mock_construct_launchd_adapter`] for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorOverrides,
    FilesystemCrashRepetitionPolicy, FilesystemDeclaration, FilesystemDeclarationOverrides,
    FilesystemFinalityDeclaration, FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode,
    FilesystemHolderScope, FilesystemIdentifier, FilesystemOperationKind,
    FilesystemPathFormDescriptor, PayloadPersistenceClass, PrincipalPermissionFormDescriptor,
    build_atomic_write_form_descriptor, build_filesystem_declaration,
    build_filesystem_finality_declaration,
};
use filesystem_port::port::IFilesystemPort;
use filesystem_port::port_substitute::{
    FilesystemPortSubstituteConstructorParamsOverrides, build_filesystem_port_substitute,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreRegisteredMember,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParamsOverrides,
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, RetentionAndLeasePolicy, RetentionAndLeasePolicyOverrides,
    build_idempotency_namespace, build_retention_and_lease_policy,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};

use crate::settings::{LaunchdLifecycleSettings, build_launchd_lifecycle_settings};

use super::interface::{
    ConstructLaunchdAdapterDeps, ConstructLaunchdAdapterParams, LaunchdAdapterFingerprintConfig,
    LaunchdFilesystemCollaborator, LaunchdIdempotencyStoreCollaborator, LaunchdLifecycleAdapter,
    LaunchdLifecycleAdapterConstructorParams, LaunchdLifecycleAdapterTryNewReturn,
};

const DEFAULT_FINGERPRINT_SECRET_BYTE: u8 = 0x4C_u8;
const DEFAULT_FINGERPRINT_DIGEST_KEY_BYTE: u8 = 0x5D_u8;
const DEFAULT_FINGERPRINT_CONTEXT: &[u8] = b"chaintorrent.adapter-lifecycle-launchd.test.v1";
const DEFAULT_FILESYSTEM_MAX_IO_BYTES: u64 = 65_536;
const DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS: u64 = 5_000;
const DEFAULT_STORE_NAMESPACE: &str = "chaintorrent.adapter-lifecycle-launchd.store";

pub(crate) fn build_default_launchd_filesystem_declaration(
    identifier: FilesystemIdentifier,
    holder_scope: FilesystemHolderScope,
    max_io_bytes: u64,
    call_deadline_millis: u64,
) -> FilesystemDeclaration {
    let path_form = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope,
        max_relative_depth: 2,
    };
    let resumable_write: AtomicWriteFormDescriptor =
        build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
            holder_scope: Some(holder_scope),
            target_permission: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
            replacement_policy: Some(AtomicTargetReplacementPolicy::CreateOrIdempotentMatch),
            payload_persistence: Some(PayloadPersistenceClass::PublicOrAtRestCiphertext),
            optional_single_use_input: Some(None),
            required_merkle_root_form: Some(None),
            settled_output_custody: Some(OutputSlotCustodyMode::PublicMultiUse),
            max_payload_bytes: Some(max_io_bytes),
        });
    let compensable_write: AtomicWriteFormDescriptor =
        build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
            holder_scope: Some(holder_scope),
            target_permission: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
            replacement_policy: Some(AtomicTargetReplacementPolicy::ProvisionalBackupSwap),
            payload_persistence: Some(PayloadPersistenceClass::PublicOrAtRestCiphertext),
            optional_single_use_input: Some(None),
            required_merkle_root_form: Some(None),
            settled_output_custody: Some(OutputSlotCustodyMode::PublicMultiUse),
            max_payload_bytes: Some(max_io_bytes),
        });
    let resumable_finality: FilesystemFinalityDeclaration =
        build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
            finality_mode: Some(FilesystemFinalityMode::Resumable),
            compensable_wiring: Some(None),
            crash_repetition_policy: Some(
                FilesystemCrashRepetitionPolicy::DeduplicatedByStagingKey,
            ),
            outcome_record_version: Some(SettlementOutcomeRecordVersion::V1),
            can_refuse_after_admission: Some(true),
            refusal_can_follow_effect: Some(false),
        });
    let compensable_finality: FilesystemFinalityDeclaration =
        build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
            finality_mode: Some(FilesystemFinalityMode::Compensable),
            compensable_wiring: None,
            crash_repetition_policy: Some(
                FilesystemCrashRepetitionPolicy::DeduplicatedByStagingKey,
            ),
            outcome_record_version: Some(SettlementOutcomeRecordVersion::V1),
            can_refuse_after_admission: Some(true),
            refusal_can_follow_effect: Some(false),
        });
    build_filesystem_declaration(FilesystemDeclarationOverrides {
        identifier: Some(identifier),
        holder_scope: Some(holder_scope),
        admitted_operations: Some(BTreeSet::from([
            FilesystemOperationKind::ReadCommittedEntry,
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            FilesystemOperationKind::FinalizeProvisionalWrite,
            FilesystemOperationKind::CompensateProvisionalWrite,
            FilesystemOperationKind::RemoveScopedEntry,
        ])),
        admitted_path_forms: Some(BTreeSet::from([path_form])),
        admitted_permission_forms: Some(BTreeSet::from([
            PrincipalPermissionFormDescriptor::FileReadWrite,
        ])),
        admitted_atomic_write_forms: Some(BTreeSet::from([resumable_write, compensable_write])),
        admitted_single_use_forms: Some(BTreeSet::new()),
        admitted_finality_declarations: Some(BTreeSet::from([
            resumable_finality,
            compensable_finality,
        ])),
        max_supported_io_bytes: Some(max_io_bytes),
        max_supported_deadline_millis: Some(call_deadline_millis),
    })
}

/// Optional field overrides for [`build_launchd_adapter_fingerprint_config`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct LaunchdAdapterFingerprintConfigOverrides {
    /// Optional replacement zeroize-on-drop secret wrapper.
    pub secret: Option<SecretWrapper>,
    /// Optional replacement `KMAC256` PRF digest key wrapper.
    pub digest_key: Option<SecretWrapper>,
    /// Optional replacement public transcript context bytes.
    pub context: Option<Vec<u8>>,
}

/// Builds a valid [`LaunchdAdapterFingerprintConfig`].
#[must_use]
pub fn build_launchd_adapter_fingerprint_config(
    overrides: LaunchdAdapterFingerprintConfigOverrides,
) -> LaunchdAdapterFingerprintConfig {
    LaunchdAdapterFingerprintConfig {
        secret: overrides.secret.unwrap_or_else(|| {
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 32,
                }),
                secret_bytes: Some(vec![DEFAULT_FINGERPRINT_SECRET_BYTE; 32]),
            })
        }),
        digest_key: overrides.digest_key.unwrap_or_else(|| {
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 32,
                }),
                secret_bytes: Some(vec![DEFAULT_FINGERPRINT_DIGEST_KEY_BYTE; 32]),
            })
        }),
        context: overrides
            .context
            .unwrap_or_else(|| DEFAULT_FINGERPRINT_CONTEXT.to_vec()),
    }
}

/// Optional field overrides for [`build_launchd_filesystem_collaborator`].
#[derive(Default)]
pub struct LaunchdFilesystemCollaboratorOverrides {
    /// Optional replacement `filesystem-port` member identifier.
    pub identifier: Option<FilesystemIdentifier>,
    /// Optional replacement `filesystem-port` declaration.
    pub declaration: Option<FilesystemDeclaration>,
    /// Optional replacement boxed `IFilesystemPort` handle.
    pub port: Option<Box<dyn IFilesystemPort>>,
    /// Optional replacement least-authority holder scope.
    pub holder_scope: Option<FilesystemHolderScope>,
    /// Optional replacement maximum single-operation I/O byte ceiling.
    pub max_io_bytes: Option<u64>,
    /// Optional replacement maximum single-operation filesystem deadline in milliseconds.
    pub call_deadline_millis: Option<u64>,
}

/// Builds a valid [`LaunchdFilesystemCollaborator`] backed by [`filesystem_port::port_substitute::FilesystemPortSubstitute`].
#[must_use]
pub fn build_launchd_filesystem_collaborator(
    overrides: LaunchdFilesystemCollaboratorOverrides,
) -> LaunchdFilesystemCollaborator {
    let identifier = overrides.identifier.unwrap_or(FilesystemIdentifier::Os);
    let holder_scope = overrides
        .holder_scope
        .unwrap_or(FilesystemHolderScope::ServiceLifecycleStore);
    let max_io_bytes = overrides
        .max_io_bytes
        .unwrap_or(DEFAULT_FILESYSTEM_MAX_IO_BYTES);
    let call_deadline_millis = overrides
        .call_deadline_millis
        .unwrap_or(DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS);
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_default_launchd_filesystem_declaration(
            identifier,
            holder_scope,
            max_io_bytes,
            call_deadline_millis,
        )
    });
    let port = overrides.port.unwrap_or_else(|| {
        Box::new(build_filesystem_port_substitute(
            FilesystemPortSubstituteConstructorParamsOverrides {
                declaration: Some(declaration.clone()),
                ..Default::default()
            },
        ))
    });
    LaunchdFilesystemCollaborator {
        identifier,
        declaration,
        port,
        holder_scope,
        max_io_bytes,
        call_deadline_millis,
    }
}

/// Optional field overrides for [`build_launchd_idempotency_store_collaborator`].
#[derive(Clone, Default)]
pub struct LaunchdIdempotencyStoreCollaboratorOverrides {
    /// Optional replacement `IdempotencyStoreCallDeps`.
    pub deps: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement `IdempotencyStoreCallParams`.
    pub call_params: Option<IdempotencyStoreCallParams>,
}

/// Builds a valid [`LaunchdIdempotencyStoreCollaborator`] backed by [`idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute`].
#[must_use]
pub fn build_launchd_idempotency_store_collaborator(
    overrides: LaunchdIdempotencyStoreCollaboratorOverrides,
) -> LaunchdIdempotencyStoreCollaborator {
    let store_declaration =
        idempotency_store_port::declaration::build_idempotency_store_declaration(Default::default());
    let substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(store_declaration.clone()),
            ..Default::default()
        },
    );
    let declaration = store_declaration;
    let identifier: IdempotencyStoreIdentifier = declaration.identifier();
    let namespace: IdempotencyNamespace =
        build_idempotency_namespace(IdempotencyNamespaceConstructorParamsOverrides {
            namespace: Some(DEFAULT_STORE_NAMESPACE.to_owned()),
        });
    let timing_policy: RetentionAndLeasePolicy =
        build_retention_and_lease_policy(RetentionAndLeasePolicyOverrides {
            lease_duration_millis: Some(5_000),
            retention_duration_millis: Some(60_000),
        });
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
    let deps = overrides.deps.unwrap_or_else(|| IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            identifier,
            IdempotencyStoreRegisteredMember {
                declaration,
                port: Arc::new(substitute),
            },
        )]),
    });
    let call_params = overrides.call_params.unwrap_or(IdempotencyStoreCallParams {
        identifier,
        plan_params,
    });
    LaunchdIdempotencyStoreCollaborator { deps, call_params }
}

/// Optional field overrides for [`build_launchd_lifecycle_adapter_constructor_params`].
#[derive(Default)]
pub struct LaunchdLifecycleAdapterConstructorParamsOverrides {
    /// Optional replacement validated `LaunchdLifecycleSettings`.
    pub settings: Option<LaunchdLifecycleSettings>,
    /// Optional replacement `LaunchdFilesystemCollaborator`.
    pub filesystem: Option<LaunchdFilesystemCollaborator>,
    /// Optional replacement `LaunchdIdempotencyStoreCollaborator`.
    pub idempotency_store: Option<LaunchdIdempotencyStoreCollaborator>,
    /// Optional replacement `LaunchdAdapterFingerprintConfig`.
    pub fingerprint_config: Option<LaunchdAdapterFingerprintConfig>,
    /// Optional replacement `SagaRun` `StageIdempotencyKey`.
    pub run_key: Option<StageIdempotencyKey>,
}

/// Builds valid [`LaunchdLifecycleAdapterConstructorParams`].
#[must_use]
pub fn build_launchd_lifecycle_adapter_constructor_params(
    overrides: LaunchdLifecycleAdapterConstructorParamsOverrides,
) -> LaunchdLifecycleAdapterConstructorParams {
    LaunchdLifecycleAdapterConstructorParams {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_launchd_lifecycle_settings(Default::default())),
        filesystem: overrides
            .filesystem
            .unwrap_or_else(|| build_launchd_filesystem_collaborator(Default::default())),
        idempotency_store: overrides
            .idempotency_store
            .unwrap_or_else(|| build_launchd_idempotency_store_collaborator(Default::default())),
        fingerprint_config: overrides
            .fingerprint_config
            .unwrap_or_else(|| build_launchd_adapter_fingerprint_config(Default::default())),
        run_key: overrides.run_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::SagaRun),
                ..Default::default()
            })
        }),
    }
}

/// Optional field overrides for [`build_construct_launchd_adapter_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConstructLaunchdAdapterDepsOverrides {}

/// Builds valid fieldless [`ConstructLaunchdAdapterDeps`].
#[must_use]
pub const fn build_construct_launchd_adapter_deps(
    _overrides: ConstructLaunchdAdapterDepsOverrides,
) -> ConstructLaunchdAdapterDeps {
    ConstructLaunchdAdapterDeps {}
}

/// Optional field overrides for [`build_construct_launchd_adapter_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConstructLaunchdAdapterParamsOverrides {}

/// Builds valid fieldless [`ConstructLaunchdAdapterParams`].
#[must_use]
pub const fn build_construct_launchd_adapter_params(
    _overrides: ConstructLaunchdAdapterParamsOverrides,
) -> ConstructLaunchdAdapterParams {
    ConstructLaunchdAdapterParams {}
}

/// Production-typed function mock matching [`super::ConstructLaunchdAdapterFn`] with zero extra parameters or call-recording state.
pub fn mock_construct_launchd_adapter(
    _deps: &ConstructLaunchdAdapterDeps,
    _params: ConstructLaunchdAdapterParams,
    payload: LaunchdLifecycleAdapterConstructorParams,
) -> LaunchdLifecycleAdapterTryNewReturn {
    LaunchdLifecycleAdapter::try_new(payload)
}
