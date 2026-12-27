//! `test-support` builders and re-exports for [`super`].

use std::collections::BTreeSet;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use filesystem_port::declaration::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    CompensableActionKind, CompensableWiringDescriptor, CompensableWiringDescriptorParams,
    ContentShardingLayout, FilesystemCrashRepetitionPolicy, FilesystemDeclaration,
    FilesystemDeclarationParams, FilesystemFinalityDeclaration,
    FilesystemFinalityDeclarationParams, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemOperationKind, FilesystemPathFormDescriptor,
    MAX_ATOMIC_WRITE_PAYLOAD_BYTES, MAX_FILESYSTEM_CALL_DEADLINE_MILLIS, PayloadPersistenceClass,
    PrincipalPermissionFormDescriptor,
};
use filesystem_port::port::IFilesystemPort;
use hashing_port::call::HashingCallDeps;
use hashing_port::declaration::HashingIdentifier;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyNamespaceConstructorParams, IdempotencyRecordTableKind,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    IdempotencyStorePlanParamsConstructorParams, RetentionAndLeasePolicy,
    RetentionAndLeasePolicyConstructorParams,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
};
use storage_port::call::StorageCallDeps;
use storage_port::declaration::{
    MAX_TRANSACTION_OPERATIONS_U16, StorageCheckpointForm, StorageCrashRepetitionBehavior,
    StorageCrossSlotRelation, StorageDeclaration, StorageDeclarationConstructorParams,
    StorageFinalityMode, StorageIdentifier, StorageInnerBackingKind, StorageRootIdentifier,
    StorageSchemaVersion, StorageTableSchemaForm, StorageTransactionForm,
};

use crate::settings::{
    FilesystemCasDefaultsForRootParams, FilesystemCasRootPath, FilesystemCasRootPathParams,
    FilesystemCasSettings,
};

use super::interface::{
    FILESYSTEM_CAS_DEFAULT_LEASE_DURATION_MILLIS, FILESYSTEM_CAS_DEFAULT_RETENTION_DURATION_MILLIS,
    FILESYSTEM_CAS_FINGERPRINT_KEY_BYTES, FILESYSTEM_CAS_IDEMPOTENCY_NAMESPACE,
    FilesystemCasAdapter, FilesystemCasAdapterConstructorParams, FilesystemCasAdapterDeps,
};

pub use super::mock_contract::FilesystemCasPortContractSubjectFactory;

const DEFAULT_KEY_FILL: u8 = 0x5A_u8;

/// Builds a canonical `PlaintextCasStore` [`FilesystemDeclaration`] admitting all CAS operations (`PR-04`).
#[must_use]
pub fn build_cas_plaintext_filesystem_declaration() -> FilesystemDeclaration {
    let path_form = FilesystemPathFormDescriptor::ContentAddressedMerkle {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        object_role: MerkleObjectRole::Plaintext,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        sharding_layout: ContentShardingLayout::TwoPrefixLevels,
    };
    let root_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let resumable_write = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        target_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
        replacement_policy: AtomicTargetReplacementPolicy::CreateOrIdempotentMatch,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: Some(root_form),
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
    })
    .unwrap_or_else(|_| unreachable!());
    let compensable_write = AtomicWriteFormDescriptor::try_new(AtomicWriteFormDescriptorParams {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        target_permission: PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
        replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
        payload_persistence: PayloadPersistenceClass::PublicOrAtRestCiphertext,
        optional_single_use_input: None,
        required_merkle_root_form: Some(root_form),
        settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
        max_payload_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
    })
    .unwrap_or_else(|_| unreachable!());
    let wiring = CompensableWiringDescriptor::try_new(CompensableWiringDescriptorParams {
        finalizer_scope: IdempotencyScopeKind::SagaFinalizer,
        finalizer_action: CompensableActionKind::RetireProvisionalBackup,
        compensation_scope: IdempotencyScopeKind::SagaCompensation,
        compensation_action: CompensableActionKind::RestoreSnapshotOrRemoveTarget,
    })
    .unwrap_or_else(|_| unreachable!());
    let compensable_finality =
        FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
            finality_mode: FilesystemFinalityMode::Compensable,
            compensable_wiring: Some(wiring),
            crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
            can_refuse_after_admission: true,
            refusal_can_follow_effect: false,
        })
        .unwrap_or_else(|_| unreachable!());
    let resumable_finality =
        FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
            finality_mode: FilesystemFinalityMode::Resumable,
            compensable_wiring: None,
            crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
            outcome_record_version: SettlementOutcomeRecordVersion::V1,
            can_refuse_after_admission: true,
            refusal_can_follow_effect: false,
        })
        .unwrap_or_else(|_| unreachable!());
    FilesystemDeclaration::try_new(FilesystemDeclarationParams {
        identifier: FilesystemIdentifier::Os,
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        admitted_operations: BTreeSet::from([
            FilesystemOperationKind::AtomicTempThenRenameWrite,
            FilesystemOperationKind::ReadCommittedEntry,
            FilesystemOperationKind::FinalizeProvisionalWrite,
            FilesystemOperationKind::CompensateProvisionalWrite,
            FilesystemOperationKind::RemoveScopedEntry,
        ]),
        admitted_path_forms: BTreeSet::from([path_form]),
        admitted_permission_forms: BTreeSet::from([
            PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile,
        ]),
        admitted_atomic_write_forms: BTreeSet::from([resumable_write, compensable_write]),
        admitted_single_use_forms: BTreeSet::new(),
        admitted_finality_declarations: BTreeSet::from([compensable_finality, resumable_finality]),
        max_supported_io_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
        max_supported_deadline_millis: MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
    })
    .unwrap_or_else(|_| unreachable!())
}

/// Builds a canonical `PlaintextCas` [`StorageDeclaration`] admitting `CasIndex` read and atomic-write transactions (`PR-05`).
#[must_use]
pub fn build_cas_plaintext_storage_declaration() -> StorageDeclaration {
    let cas_schema = StorageTableSchemaForm::CasIndex {
        schema_version: StorageSchemaVersion::V1,
    };
    StorageDeclaration::try_new(StorageDeclarationConstructorParams {
        member_id: StorageIdentifier::Redb,
        scoped_store_roots: BTreeSet::from([StorageRootIdentifier::PlaintextCas]),
        accepted_table_schemas: BTreeSet::from([cas_schema]),
        accepted_transaction_forms: BTreeSet::from([
            StorageTransactionForm::ReadSnapshot {
                table_schema: cas_schema,
            },
            StorageTransactionForm::AtomicWrite {
                table_schema: cas_schema,
            },
        ]),
        accepted_checkpoint_forms: BTreeSet::from([StorageCheckpointForm::CreateCheckpoint {
            store_root: StorageRootIdentifier::PlaintextCas,
            schema_version: StorageSchemaVersion::V1,
        }]),
        min_retained_schema_version: StorageSchemaVersion::V1,
        max_supported_schema_version: StorageSchemaVersion::V1,
        max_operations_per_transaction: MAX_TRANSACTION_OPERATIONS_U16,
        cross_slot_relations: BTreeSet::from([
            StorageCrossSlotRelation::TransactionOperationsMatchTableSchema,
            StorageCrossSlotRelation::SeparateCasAndCiphertextBudgets,
            StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence,
        ]),
        inner_backing: StorageInnerBackingKind::ScopedFilesystem,
        performs_irreversible_effect: true,
        finality_mode: Some(StorageFinalityMode::Compensable),
        crash_repetition: StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent,
        can_raise_post_admission_refusal: true,
        refusal_can_follow_own_effect: false,
    })
    .unwrap_or_else(|_| unreachable!())
}

/// Builds a canonical [`IdempotencyStorePlanParams`] for [`FILESYSTEM_CAS_IDEMPOTENCY_NAMESPACE`].
#[must_use]
pub fn build_cas_idempotency_plan_params(
    lease_duration_millis: u64,
    retention_duration_millis: u64,
) -> IdempotencyStorePlanParams {
    let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
        namespace: FILESYSTEM_CAS_IDEMPOTENCY_NAMESPACE.to_owned(),
    })
    .unwrap_or_else(|_| unreachable!());
    let timing_policy =
        RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
            lease_duration_millis,
            retention_duration_millis,
        })
        .unwrap_or_else(|_| unreachable!());
    IdempotencyStorePlanParams::try_new(IdempotencyStorePlanParamsConstructorParams {
        namespace,
        admitted_tables: BTreeSet::from([IdempotencyRecordTableKind::StageLeasesAndOutcomes]),
        admitted_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::AcquireStageLease,
            IdempotencyStoreOperationKind::ResumeStageByKey,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ]),
        timing_policy,
    })
    .unwrap_or_else(|_| unreachable!())
}

/// Builds a valid non-zero `32`-byte `DerivedKeyMaterial` [`SecretWrapper`] for fingerprinting.
#[must_use]
pub fn build_default_cas_fingerprint_key() -> SecretWrapper {
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: FILESYSTEM_CAS_FINGERPRINT_KEY_BYTES,
        },
        secret_bytes: vec![DEFAULT_KEY_FILL; FILESYSTEM_CAS_FINGERPRINT_KEY_BYTES],
    })
    .unwrap_or_else(|_| unreachable!())
}

/// Builds a valid default [`FilesystemCasSettings`] for testing.
#[must_use]
pub fn build_default_cas_settings() -> FilesystemCasSettings {
    let root = FilesystemCasRootPath::try_new(FilesystemCasRootPathParams {
        raw: "/var/lib/chaintorrent/plaintext-cas".to_owned(),
    })
    .unwrap_or_else(|_| unreachable!());
    FilesystemCasSettings::with_defaults_for_root(FilesystemCasDefaultsForRootParams {
        cas_root_path: root,
    })
}

/// Optional field overrides for [`build_filesystem_cas_adapter_deps`].
#[derive(Clone, Default)]
pub struct FilesystemCasAdapterDepsOverrides {
    /// Optional replacement `filesystem-port` identifier.
    pub filesystem_identifier: Option<FilesystemIdentifier>,
    /// Optional replacement `filesystem-port` declaration.
    pub filesystem_declaration: Option<FilesystemDeclaration>,
    /// Optional replacement `idempotency-store-port` identifier.
    pub idempotency_store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement `idempotency-store-port` plan parameters.
    pub idempotency_store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional replacement `hashing-port` identifier.
    pub hashing_identifier: Option<HashingIdentifier>,
    /// Optional replacement `storage-port` identifier.
    pub storage_identifier: Option<StorageIdentifier>,
}

/// Builds [`FilesystemCasAdapterDeps`] from handed collaborator ports and optional overrides.
#[must_use]
pub fn build_filesystem_cas_adapter_deps(
    filesystem_port: Arc<dyn IFilesystemPort>,
    idempotency_store_deps: IdempotencyStoreCallDeps,
    hashing_deps: HashingCallDeps,
    storage_deps: StorageCallDeps,
    overrides: FilesystemCasAdapterDepsOverrides,
) -> FilesystemCasAdapterDeps {
    FilesystemCasAdapterDeps {
        filesystem_identifier: overrides
            .filesystem_identifier
            .unwrap_or(FilesystemIdentifier::Os),
        filesystem_declaration: overrides
            .filesystem_declaration
            .unwrap_or_else(build_cas_plaintext_filesystem_declaration),
        filesystem_port,
        idempotency_store_deps,
        idempotency_store_identifier: overrides
            .idempotency_store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        idempotency_store_plan_params: overrides.idempotency_store_plan_params.unwrap_or_else(
            || {
                build_cas_idempotency_plan_params(
                    FILESYSTEM_CAS_DEFAULT_LEASE_DURATION_MILLIS,
                    FILESYSTEM_CAS_DEFAULT_RETENTION_DURATION_MILLIS,
                )
            },
        ),
        hashing_deps,
        hashing_identifier: overrides
            .hashing_identifier
            .unwrap_or(HashingIdentifier::CtMerkle),
        storage_deps,
        storage_identifier: overrides
            .storage_identifier
            .unwrap_or(StorageIdentifier::Redb),
    }
}

/// Optional field overrides for [`build_filesystem_cas_adapter_constructor_params`] and [`build_filesystem_cas_adapter`].
#[derive(Default)]
pub struct FilesystemCasAdapterConstructorParamsOverrides {
    /// Optional replacement [`FilesystemCasSettings`].
    pub settings: Option<FilesystemCasSettings>,
    /// Optional replacement `32`-byte `DerivedKeyMaterial` [`SecretWrapper`].
    pub fingerprint_key: Option<SecretWrapper>,
}

/// Builds [`FilesystemCasAdapterConstructorParams`] from handed [`FilesystemCasAdapterDeps`] and optional overrides.
#[must_use]
pub fn build_filesystem_cas_adapter_constructor_params(
    deps: FilesystemCasAdapterDeps,
    overrides: FilesystemCasAdapterConstructorParamsOverrides,
) -> FilesystemCasAdapterConstructorParams {
    FilesystemCasAdapterConstructorParams {
        settings: overrides
            .settings
            .unwrap_or_else(build_default_cas_settings),
        fingerprint_key: overrides
            .fingerprint_key
            .unwrap_or_else(build_default_cas_fingerprint_key),
        deps,
    }
}

/// Builds a real [`FilesystemCasAdapter`] from handed [`FilesystemCasAdapterDeps`] and optional overrides.
#[must_use]
pub fn build_filesystem_cas_adapter(
    deps: FilesystemCasAdapterDeps,
    overrides: FilesystemCasAdapterConstructorParamsOverrides,
) -> FilesystemCasAdapter {
    FilesystemCasAdapter::try_new(build_filesystem_cas_adapter_constructor_params(
        deps, overrides,
    ))
    .unwrap_or_else(|_| unreachable!())
}
