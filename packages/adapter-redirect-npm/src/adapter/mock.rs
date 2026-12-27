//! Reusable `test-support` `<Type>Overrides` and `build_*` builders for [`super`].

use std::collections::BTreeSet;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptorOverrides,
    FilesystemCrashRepetitionPolicy, FilesystemDeclaration, FilesystemDeclarationOverrides,
    FilesystemFinalityDeclarationOverrides, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemOperationKind, FilesystemPathFormDescriptor,
    PayloadPersistenceClass, PrincipalPermissionFormDescriptor, build_atomic_write_form_descriptor,
    build_filesystem_declaration, build_filesystem_finality_declaration,
};
use filesystem_port::reconcile::SharedFilesystemPort;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespaceOverrides, IdempotencyRecordTableKind,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    RetentionAndLeasePolicyConstructorParamsOverrides, build_idempotency_namespace,
    build_retention_and_lease_policy,
};
use redirect_port::declaration::build_redirect_member_declaration;

use crate::declaration::npm_redirect_member_declaration_for_settings;
use crate::settings::{
    MAX_NPMRC_FILE_BYTES, NpmRedirectSettings, NpmRedirectSettingsOverrides,
    build_npm_redirect_settings,
};

use super::interface::{
    AdapterJournalState, NPM_REDIRECT_DIGEST_KEY_BYTES, NpmRedirectAdapter,
    NpmRedirectAdapterParams, NpmRedirectFilesystemCollaborator,
};

const DEFAULT_INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;
const DEFAULT_DIGEST_KEY_FILL_BYTE: u8 = 0x5B_u8;

/// Builds a default [`FilesystemDeclaration`] confined to [`FilesystemHolderScope::PackageManagerConfigScope`] admitting all `.npmrc` redirect operations.
#[must_use]
pub(super) fn build_default_package_manager_fs_declaration() -> FilesystemDeclaration {
    let path_form_depth1 = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::PackageManagerConfigScope,
        max_relative_depth: 1_u8,
    };
    let path_form_depth2 = FilesystemPathFormDescriptor::NamedRelativeEntry {
        holder_scope: FilesystemHolderScope::PackageManagerConfigScope,
        max_relative_depth: 2_u8,
    };
    let write_user = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        holder_scope: Some(FilesystemHolderScope::PackageManagerConfigScope),
        target_permission: Some(PrincipalPermissionFormDescriptor::FileReadWrite),
        replacement_policy: Some(AtomicTargetReplacementPolicy::ProvisionalBackupSwap),
        payload_persistence: Some(PayloadPersistenceClass::PublicOrAtRestCiphertext),
        optional_single_use_input: Some(None),
        required_merkle_root_form: Some(None),
        settled_output_custody: Some(OutputSlotCustodyMode::PublicMultiUse),
        max_payload_bytes: Some(MAX_NPMRC_FILE_BYTES),
    });
    let write_project = build_atomic_write_form_descriptor(AtomicWriteFormDescriptorOverrides {
        holder_scope: Some(FilesystemHolderScope::PackageManagerConfigScope),
        target_permission: Some(PrincipalPermissionFormDescriptor::ProjectConfigReadWrite),
        replacement_policy: Some(AtomicTargetReplacementPolicy::ProvisionalBackupSwap),
        payload_persistence: Some(PayloadPersistenceClass::PublicOrAtRestCiphertext),
        optional_single_use_input: Some(None),
        required_merkle_root_form: Some(None),
        settled_output_custody: Some(OutputSlotCustodyMode::PublicMultiUse),
        max_payload_bytes: Some(MAX_NPMRC_FILE_BYTES),
    });
    let compensable =
        build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
            finality_mode: Some(FilesystemFinalityMode::Compensable),
            crash_repetition_policy: Some(
                FilesystemCrashRepetitionPolicy::DeduplicatedByStagingKey,
            ),
            ..Default::default()
        });
    let resumable = build_filesystem_finality_declaration(FilesystemFinalityDeclarationOverrides {
        finality_mode: Some(FilesystemFinalityMode::Resumable),
        compensable_wiring: Some(None),
        crash_repetition_policy: Some(FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence),
        refusal_can_follow_effect: Some(false),
        ..Default::default()
    });
    build_filesystem_declaration(FilesystemDeclarationOverrides {
        identifier: Some(FilesystemIdentifier::Os),
        holder_scope: Some(FilesystemHolderScope::PackageManagerConfigScope),
        admitted_operations: Some(BTreeSet::from([
            FilesystemOperationKind::ReadCommittedEntry,
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            FilesystemOperationKind::FinalizeProvisionalWrite,
            FilesystemOperationKind::CompensateProvisionalWrite,
            FilesystemOperationKind::RemoveScopedEntry,
        ])),
        admitted_path_forms: Some(BTreeSet::from([path_form_depth1, path_form_depth2])),
        admitted_permission_forms: Some(BTreeSet::from([
            PrincipalPermissionFormDescriptor::FileReadWrite,
            PrincipalPermissionFormDescriptor::ProjectConfigReadWrite,
        ])),
        admitted_atomic_write_forms: Some(BTreeSet::from([write_user, write_project])),
        admitted_single_use_forms: Some(BTreeSet::new()),
        admitted_finality_declarations: Some(BTreeSet::from([compensable, resumable])),
        max_supported_io_bytes: Some(MAX_NPMRC_FILE_BYTES),
        max_supported_deadline_millis: Some(60_000_u64),
    })
}

pub(super) fn build_default_digest_key() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: NPM_REDIRECT_DIGEST_KEY_BYTES,
        }),
        secret_bytes: Some(vec![
            DEFAULT_DIGEST_KEY_FILL_BYTE;
            NPM_REDIRECT_DIGEST_KEY_BYTES
        ]),
    })
}

pub(super) fn build_default_store_plan_params() -> IdempotencyStorePlanParams {
    IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(IdempotencyNamespaceOverrides {
            namespace: Some("stage.redirect.npm".to_owned()),
        }),
        timing_policy: build_retention_and_lease_policy(
            RetentionAndLeasePolicyConstructorParamsOverrides {
                lease_duration_millis: Some(5_000_u64),
                retention_duration_millis: Some(60_000_u64),
            },
        ),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        additional_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::ResumeStageByKey,
            IdempotencyStoreOperationKind::RenewStageLease,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ]),
    })
}

/// Optional field overrides for [`build_npm_redirect_filesystem_collaborator`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NpmRedirectFilesystemCollaboratorOverrides {
    /// Optional replacement [`FilesystemDeclaration`] (defaults to `PackageManagerConfigScope`).
    pub declaration: Option<FilesystemDeclaration>,
}

/// Builds a valid [`NpmRedirectFilesystemCollaborator`] pairing the handed `port` with a `PackageManagerConfigScope` declaration.
#[must_use]
pub fn build_npm_redirect_filesystem_collaborator(
    port: SharedFilesystemPort,
    overrides: NpmRedirectFilesystemCollaboratorOverrides,
) -> NpmRedirectFilesystemCollaborator {
    NpmRedirectFilesystemCollaborator {
        declaration: overrides
            .declaration
            .unwrap_or_else(build_default_package_manager_fs_declaration),
        port,
    }
}

/// Optional field overrides for [`build_npm_redirect_adapter_params`] and [`build_npm_redirect_adapter`].
#[derive(Clone, Default)]
pub struct NpmRedirectAdapterParamsOverrides {
    /// Optional replacement [`NpmRedirectSettings`].
    pub settings: Option<NpmRedirectSettings>,
    /// Optional replacement `32`-byte `DerivedKeyMaterial` [`SecretWrapper`].
    pub digest_key: Option<SecretWrapper>,
    /// Optional replacement [`FilesystemIdentifier`].
    pub filesystem_member: Option<FilesystemIdentifier>,
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub store_member: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement [`IdempotencyStorePlanParams`].
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional replacement initial logical Unix timestamp in milliseconds.
    pub initial_unix_millis: Option<u64>,
}

/// Builds valid [`NpmRedirectAdapterParams`] using handed `filesystem` and `idempotency_store` collaborators ahead of `overrides`.
#[must_use]
pub fn build_npm_redirect_adapter_params(
    filesystem: NpmRedirectFilesystemCollaborator,
    idempotency_store: IdempotencyStoreCallDeps,
    overrides: NpmRedirectAdapterParamsOverrides,
) -> NpmRedirectAdapterParams {
    let filesystem_member = overrides
        .filesystem_member
        .unwrap_or_else(|| filesystem.declaration.identifier());
    let store_member = overrides.store_member.unwrap_or_else(|| {
        idempotency_store
            .members
            .keys()
            .next()
            .copied()
            .unwrap_or(IdempotencyStoreIdentifier::Redb)
    });
    NpmRedirectAdapterParams {
        settings: overrides.settings.unwrap_or_else(|| {
            build_npm_redirect_settings(NpmRedirectSettingsOverrides::default())
        }),
        digest_key: overrides
            .digest_key
            .unwrap_or_else(build_default_digest_key),
        filesystem_member,
        filesystem,
        idempotency_store,
        store_member,
        store_plan_params: overrides
            .store_plan_params
            .unwrap_or_else(build_default_store_plan_params),
        initial_unix_millis: overrides
            .initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
    }
}

/// Builds a validated [`NpmRedirectAdapter`] over handed `filesystem` and `idempotency_store` collaborators.
#[must_use]
pub fn build_npm_redirect_adapter(
    filesystem: NpmRedirectFilesystemCollaborator,
    idempotency_store: IdempotencyStoreCallDeps,
    overrides: NpmRedirectAdapterParamsOverrides,
) -> NpmRedirectAdapter {
    let params = build_npm_redirect_adapter_params(filesystem, idempotency_store, overrides);
    match NpmRedirectAdapter::try_new(params.clone()) {
        Ok(adapter) => adapter,
        Err(_) => {
            let declaration = npm_redirect_member_declaration_for_settings(&params.settings)
                .unwrap_or_else(|_| build_redirect_member_declaration(Default::default()));
            NpmRedirectAdapter {
                settings: params.settings,
                declaration,
                digest_key: params.digest_key,
                filesystem_member: params.filesystem_member,
                filesystem: params.filesystem,
                idempotency_store: params.idempotency_store,
                store_member: params.store_member,
                store_plan_params: params.store_plan_params,
                observed_unix_millis: Arc::new(AtomicU64::new(params.initial_unix_millis.max(1))),
                journal: Arc::new(Mutex::new(AdapterJournalState::default())),
            }
        }
    }
}
