//! Reusable `test-support` handed-collaborator builders for [`super`] adapter constructor parameters and [`RedbIdempotencyStoreAdapter`] instances.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use at_rest_cipher_port::call::AtRestCipherCallDeps;
use at_rest_cipher_port::declaration::{
    AtRestCanonicalDeclarationParams, AtRestCipherDeclaration, AtRestCipherIdentifier,
};
use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use clock_port::call::CallClockDeps;
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    FilesystemCrashRepetitionPolicy, FilesystemDeclaration, FilesystemDeclarationParams,
    FilesystemFinalityDeclaration, FilesystemFinalityDeclarationParams, FilesystemFinalityMode,
    FilesystemHolderScope, FilesystemIdentifier, FilesystemOperationKind,
    FilesystemPathFormDescriptor, PayloadPersistenceClass, PrincipalPermissionFormDescriptor,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
};
use protocol_products::deployment_identity::{PrincipalId, build_principal_id};

use crate::declaration::{
    DeclareRedbIdempotencyStoreDeps, DeclareRedbIdempotencyStoreParams,
    DeclareRedbIdempotencyStorePayload, REDB_INNER_FILESYSTEM_MAX_IO_BYTES,
    REDB_STORE_MAX_RELATIVE_PATH_DEPTH, RedbIdempotencyStoreDeclaration,
    declare_redb_idempotency_store,
};
use crate::settings::{
    RedbIdempotencyStoreSettingsOverrides, build_redb_idempotency_store_settings,
};

use super::interface::{
    OwnedFilesystemPort, RedbIdempotencyStoreAdapter, RedbIdempotencyStoreAdapterConstructorParams,
};

/// Optional non-collaborator field overrides for [`build_redb_idempotency_store_adapter_constructor_params`] and [`build_redb_idempotency_store_adapter`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedbIdempotencyStoreAdapterConstructorParamsOverrides {
    /// Optional replacement holder-scoped [`RedbIdempotencyStoreDeclaration`].
    pub declaration: Option<RedbIdempotencyStoreDeclaration>,
    /// Optional replacement holder [`PrincipalId`].
    pub holder_principal: Option<PrincipalId>,
    /// Optional replacement inner `filesystem-port` [`FilesystemDeclaration`].
    pub filesystem_declaration: Option<FilesystemDeclaration>,
    /// Optional replacement inner `at-rest-cipher-port` [`AtRestCipherDeclaration`].
    pub at_rest_cipher_declaration: Option<AtRestCipherDeclaration>,
}

/// Builds a default `JobAndIdempotencyStore` [`FilesystemDeclaration`] matching `call_deadline_millis` and `REDB_INNER_FILESYSTEM_MAX_IO_BYTES`.
pub(super) fn default_redb_filesystem_declaration(
    call_deadline_millis: u64,
) -> FilesystemDeclaration {
    let write_form = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
        target_permission: PrincipalPermissionFormDescriptor::FileReadWrite,
        replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: None,
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: REDB_INNER_FILESYSTEM_MAX_IO_BYTES,
    })
    .expect("canonical redb snapshot AtomicWriteFormDescriptor is valid");
    let finality = FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
        finality_mode: FilesystemFinalityMode::Resumable,
        compensable_wiring: None,
        crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
        can_refuse_after_admission: true,
        refusal_can_follow_effect: false,
    })
    .expect("canonical Resumable FilesystemFinalityDeclaration is valid");
    FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: FilesystemIdentifier::Os,
        holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
        admitted_operations: BTreeSet::from([
            FilesystemOperationKind::EnsureScopedDirectory,
            FilesystemOperationKind::ReadCommittedEntry,
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            FilesystemOperationKind::RemoveScopedEntry,
        ]),
        admitted_path_forms: BTreeSet::from([
            FilesystemPathFormDescriptor::RootDirectory {
                holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
                includes_same_volume_staging_dir: true,
            },
            FilesystemPathFormDescriptor::NamedRelativeEntry {
                holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
                max_relative_depth: REDB_STORE_MAX_RELATIVE_PATH_DEPTH,
            },
            FilesystemPathFormDescriptor::SameVolumeStagingTemp {
                holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
                scope_kind: IdempotencyScopeKind::StageExecution,
            },
            FilesystemPathFormDescriptor::SameVolumeStagingTemp {
                holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
                scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            },
            FilesystemPathFormDescriptor::SameVolumeStagingTemp {
                holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
                scope_kind: IdempotencyScopeKind::SagaCompensation,
            },
            FilesystemPathFormDescriptor::SameVolumeStagingTemp {
                holder_scope: FilesystemHolderScope::JobAndIdempotencyStore,
                scope_kind: IdempotencyScopeKind::SagaFinalizer,
            },
        ]),
        admitted_permission_forms: BTreeSet::from([
            PrincipalPermissionFormDescriptor::DirectoryExclusive,
            PrincipalPermissionFormDescriptor::FileReadWrite,
        ]),
        admitted_atomic_write_forms: BTreeSet::from([write_form]),
        admitted_single_use_forms: BTreeSet::new(),
        admitted_finality_declarations: BTreeSet::from([finality]),
        max_supported_io_bytes: REDB_INNER_FILESYSTEM_MAX_IO_BYTES,
        max_supported_deadline_millis: call_deadline_millis,
    })
    .expect("canonical JobAndIdempotencyStore FilesystemDeclaration is valid")
}

/// Builds valid [`RedbIdempotencyStoreAdapterConstructorParams`] over handed `clock_deps`, `filesystem_port`, and `at_rest_cipher_deps` without fabricating dummy port stubs.
#[must_use]
pub fn build_redb_idempotency_store_adapter_constructor_params(
    clock_deps: CallClockDeps,
    filesystem_port: OwnedFilesystemPort,
    at_rest_cipher_deps: AtRestCipherCallDeps,
    overrides: RedbIdempotencyStoreAdapterConstructorParamsOverrides,
) -> RedbIdempotencyStoreAdapterConstructorParams {
    let declaration = overrides.declaration.unwrap_or_else(|| {
        let settings =
            build_redb_idempotency_store_settings(RedbIdempotencyStoreSettingsOverrides {
                admitted_tables: Some(BTreeSet::from(IdempotencyRecordTableKind::ALL)),
                admitted_operations: Some(BTreeSet::from(IdempotencyStoreOperationKind::ALL)),
                ..Default::default()
            });
        declare_redb_idempotency_store(
            &DeclareRedbIdempotencyStoreDeps {},
            DeclareRedbIdempotencyStoreParams {},
            DeclareRedbIdempotencyStorePayload::HolderScoped(settings),
        )
        .expect("default HolderScoped RedbIdempotencyStoreDeclaration is valid")
    });
    let holder_principal = overrides
        .holder_principal
        .unwrap_or_else(|| build_principal_id(Default::default()));
    let filesystem_declaration = overrides
        .filesystem_declaration
        .unwrap_or_else(|| default_redb_filesystem_declaration(declaration.call_deadline_millis()));
    let at_rest_cipher_declaration = overrides.at_rest_cipher_declaration.unwrap_or_else(|| {
        AtRestCipherDeclaration::canonical_for_member(AtRestCanonicalDeclarationParams {
            identifier: AtRestCipherIdentifier::Aes256Gcm,
        })
    });
    RedbIdempotencyStoreAdapterConstructorParams {
        declaration,
        holder_principal,
        clock_deps,
        filesystem_declaration,
        filesystem_port,
        at_rest_cipher_declaration,
        at_rest_cipher_deps,
    }
}

/// Builds a validated [`RedbIdempotencyStoreAdapter`] over handed `clock_deps`, `filesystem_port`, and `at_rest_cipher_deps` via [`RedbIdempotencyStoreAdapter::try_new`].
#[must_use]
pub fn build_redb_idempotency_store_adapter(
    clock_deps: CallClockDeps,
    filesystem_port: OwnedFilesystemPort,
    at_rest_cipher_deps: AtRestCipherCallDeps,
    overrides: RedbIdempotencyStoreAdapterConstructorParamsOverrides,
) -> RedbIdempotencyStoreAdapter {
    RedbIdempotencyStoreAdapter::try_new(build_redb_idempotency_store_adapter_constructor_params(
        clock_deps,
        filesystem_port,
        at_rest_cipher_deps,
        overrides,
    ))
    .expect("built RedbIdempotencyStoreAdapterConstructorParams satisfy all adapter invariants")
}
