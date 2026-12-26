//! Inherent methods, boundary admissions, monotonic holder-scope narrowing, and pre-fold stage
//! plan admission for [`super`].

use std::collections::BTreeSet;

use storage_port::declaration::{
    StorageCheckpointForm, StorageCheckpointOperationKind, StorageCrashRepetitionBehavior,
    StorageCrossSlotRelation, StorageDeclaration, StorageDeclarationConstructorParams,
    StorageFinalityMode, StorageIdentifier, StorageInnerBackingKind, StoragePlanParams,
    StorageRootIdentifier, StorageSchemaVersion, StorageStageOperationPlan, StorageTableSchemaForm,
    StorageTransactionForm, StorageTransactionMode,
};

use crate::settings::{
    MAX_REDB_CACHE_SIZE_BYTES, MAX_REDB_CALL_DEADLINE_MILLIS, MIN_REDB_CACHE_SIZE_BYTES,
    MIN_REDB_CALL_DEADLINE_MILLIS, RedbStorageSettings,
};

use super::interface::{
    REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION, RedbStorageDeclaration,
    RedbStorageDeclarationConstructorParams, RedbStorageDeclarationDomain,
    RedbStorageDeclarationDomainAdmissionReturn, RedbStorageDeclarationError,
    RedbStorageDeclarationReturn, RedbStorageDeclarationScopeKind,
    RedbStorageDeclarationScopeKindAdmissionReturn, RedbStorageInnerFamilyKind,
    RedbStorageInnerFamilyKindAdmissionReturn, RedbStoragePlanAdmissionReturn,
};

struct DerivedStoreRootForms {
    table_schemas: BTreeSet<StorageTableSchemaForm>,
    transaction_forms: BTreeSet<StorageTransactionForm>,
    checkpoint_forms: BTreeSet<StorageCheckpointForm>,
}

fn derive_forms_for_roots(
    scoped_store_roots: &BTreeSet<StorageRootIdentifier>,
) -> DerivedStoreRootForms {
    let table_schemas: BTreeSet<StorageTableSchemaForm> = StorageTableSchemaForm::ALL
        .into_iter()
        .filter(|schema| scoped_store_roots.contains(&schema.store_root()))
        .collect();
    let transaction_forms: BTreeSet<StorageTransactionForm> = StorageTransactionForm::ALL
        .into_iter()
        .filter(|tx_form| table_schemas.contains(&tx_form.table_schema()))
        .collect();
    let checkpoint_forms: BTreeSet<StorageCheckpointForm> = StorageCheckpointForm::ALL
        .into_iter()
        .filter(|cp_form| scoped_store_roots.contains(&cp_form.store_root()))
        .collect();
    DerivedStoreRootForms {
        table_schemas,
        transaction_forms,
        checkpoint_forms,
    }
}

pub(super) fn build_redb_member_declaration(
    scoped_store_roots: BTreeSet<StorageRootIdentifier>,
    accepted_table_schemas: BTreeSet<StorageTableSchemaForm>,
    accepted_transaction_forms: BTreeSet<StorageTransactionForm>,
    accepted_checkpoint_forms: BTreeSet<StorageCheckpointForm>,
) -> Result<StorageDeclaration, RedbStorageDeclarationError> {
    let declaration = StorageDeclaration::try_new(StorageDeclarationConstructorParams {
        member_id: StorageIdentifier::Redb,
        scoped_store_roots,
        accepted_table_schemas,
        accepted_transaction_forms,
        accepted_checkpoint_forms,
        min_retained_schema_version: StorageSchemaVersion::V1,
        max_supported_schema_version: StorageSchemaVersion::V1,
        max_operations_per_transaction: REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION,
        cross_slot_relations: StorageCrossSlotRelation::ALL.into_iter().collect(),
        inner_backing: StorageInnerBackingKind::ScopedFilesystem,
        performs_irreversible_effect: true,
        finality_mode: Some(StorageFinalityMode::Resumable),
        crash_repetition: StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent,
        can_raise_post_admission_refusal: true,
        refusal_can_follow_own_effect: false,
    })?;
    Ok(declaration)
}

impl RedbStorageDeclarationDomain {
    /// All closed declaration identifier domains in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [Self::Domain, Self::ScopeKind, Self::InnerFamily];

    /// Returns the distinct canonical lowercase snake-case spelling for this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::ScopeKind => "scope_kind",
            Self::InnerFamily => "inner_family",
        }
    }

    /// Admits a boundary domain spelling against [`Self::ALL`], failing closed on unrecognized names.
    pub fn try_from_name(name: &str) -> RedbStorageDeclarationDomainAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(RedbStorageDeclarationError::UnknownIdentifierName {
            domain: RedbStorageDeclarationDomain::Domain,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for RedbStorageDeclarationDomain {
    type Error = RedbStorageDeclarationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl RedbStorageDeclarationScopeKind {
    /// All closed declaration scope kinds in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::StaticFullCapability, Self::HolderScoped];

    /// Returns the distinct canonical lowercase snake-case spelling for this scope kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StaticFullCapability => "static_full_capability",
            Self::HolderScoped => "holder_scoped",
        }
    }

    /// Admits a boundary scope-kind spelling against [`Self::ALL`], failing closed on unrecognized names.
    pub fn try_from_name(name: &str) -> RedbStorageDeclarationScopeKindAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(RedbStorageDeclarationError::UnknownIdentifierName {
            domain: RedbStorageDeclarationDomain::ScopeKind,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for RedbStorageDeclarationScopeKind {
    type Error = RedbStorageDeclarationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl RedbStorageInnerFamilyKind {
    /// All closed inner family selections in strictly ascending `Ord` order.
    pub const ALL: [Self; 1] = [Self::Filesystem];

    /// Returns the distinct canonical lowercase snake-case spelling for this inner family kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Filesystem => "filesystem_port",
        }
    }

    /// Admits a boundary inner-family spelling against [`Self::ALL`], failing closed on unrecognized names.
    pub fn try_from_name(name: &str) -> RedbStorageInnerFamilyKindAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(RedbStorageDeclarationError::UnknownIdentifierName {
            domain: RedbStorageDeclarationDomain::InnerFamily,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for RedbStorageInnerFamilyKind {
    type Error = RedbStorageDeclarationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl RedbStorageDeclaration {
    /// Validates `StorageIdentifier::Redb` identity, additive `V1` schema retention, batch ceiling,
    /// cross-slot relations, `ScopedFilesystem` inner backing, ACID resumable finality, operational
    /// bounds, and scope consistency before constructing an immutable [`RedbStorageDeclaration`].
    pub fn try_new(
        params: RedbStorageDeclarationConstructorParams,
    ) -> RedbStorageDeclarationReturn {
        let member = &params.member_declaration;

        if member.member_id() != StorageIdentifier::Redb {
            return Err(RedbStorageDeclarationError::UnexpectedMemberIdentifier {
                actual_identifier: member.member_id(),
            });
        }
        if member.min_retained_schema_version() != StorageSchemaVersion::V1
            || member.max_supported_schema_version() != StorageSchemaVersion::V1
        {
            return Err(RedbStorageDeclarationError::UnsupportedSchemaVersionRange {
                min_retained: member.min_retained_schema_version(),
                max_supported: member.max_supported_schema_version(),
            });
        }
        if member.max_operations_per_transaction() != REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION {
            return Err(
                RedbStorageDeclarationError::UnexpectedOperationBatchCeiling {
                    expected_max_operations: REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION,
                    actual_max_operations: member.max_operations_per_transaction(),
                },
            );
        }
        for required_relation in StorageCrossSlotRelation::ALL {
            if !member.cross_slot_relations().contains(&required_relation) {
                return Err(
                    RedbStorageDeclarationError::MissingRequiredCrossSlotRelation {
                        missing_relation: required_relation,
                    },
                );
            }
        }
        if member.inner_backing() != StorageInnerBackingKind::ScopedFilesystem {
            return Err(RedbStorageDeclarationError::UnexpectedInnerBacking {
                actual_backing: member.inner_backing(),
            });
        }
        if !member.performs_irreversible_effect()
            || member.finality_mode() != Some(StorageFinalityMode::Resumable)
            || member.crash_repetition()
                != StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent
            || !member.can_raise_post_admission_refusal()
            || member.refusal_can_follow_own_effect()
        {
            return Err(RedbStorageDeclarationError::InvalidFinalityContract);
        }
        if !(MIN_REDB_CACHE_SIZE_BYTES..=MAX_REDB_CACHE_SIZE_BYTES)
            .contains(&params.cache_size_bytes)
        {
            return Err(RedbStorageDeclarationError::CacheSizeOutOfBounds {
                actual_bytes: params.cache_size_bytes,
                min_bytes: MIN_REDB_CACHE_SIZE_BYTES,
                max_bytes: MAX_REDB_CACHE_SIZE_BYTES,
            });
        }
        if !(MIN_REDB_CALL_DEADLINE_MILLIS..=MAX_REDB_CALL_DEADLINE_MILLIS)
            .contains(&params.call_deadline_millis)
        {
            return Err(RedbStorageDeclarationError::CallDeadlineOutOfBounds {
                actual_millis: params.call_deadline_millis,
                min_millis: MIN_REDB_CALL_DEADLINE_MILLIS,
                max_millis: MAX_REDB_CALL_DEADLINE_MILLIS,
            });
        }

        match params.scope_kind {
            RedbStorageDeclarationScopeKind::StaticFullCapability => {
                let all_roots: BTreeSet<StorageRootIdentifier> =
                    StorageRootIdentifier::ALL.into_iter().collect();
                let all_schemas: BTreeSet<StorageTableSchemaForm> =
                    StorageTableSchemaForm::ALL.into_iter().collect();
                let all_tx_forms: BTreeSet<StorageTransactionForm> =
                    StorageTransactionForm::ALL.into_iter().collect();
                let all_cp_forms: BTreeSet<StorageCheckpointForm> =
                    StorageCheckpointForm::ALL.into_iter().collect();
                if params.database_path.is_some()
                    || params.cache_size_bytes != MAX_REDB_CACHE_SIZE_BYTES
                    || params.call_deadline_millis != MAX_REDB_CALL_DEADLINE_MILLIS
                    || member.scoped_store_roots() != &all_roots
                    || member.accepted_table_schemas() != &all_schemas
                    || member.accepted_transaction_forms() != &all_tx_forms
                    || member.accepted_checkpoint_forms() != &all_cp_forms
                {
                    return Err(RedbStorageDeclarationError::ScopeSettingsMismatch {
                        scope_kind: RedbStorageDeclarationScopeKind::StaticFullCapability,
                    });
                }
            }
            RedbStorageDeclarationScopeKind::HolderScoped => {
                let derived = derive_forms_for_roots(member.scoped_store_roots());
                if params.database_path.is_none()
                    || derived.table_schemas.is_empty()
                    || member.accepted_table_schemas() != &derived.table_schemas
                    || member.accepted_transaction_forms() != &derived.transaction_forms
                    || member.accepted_checkpoint_forms() != &derived.checkpoint_forms
                {
                    return Err(RedbStorageDeclarationError::ScopeSettingsMismatch {
                        scope_kind: RedbStorageDeclarationScopeKind::HolderScoped,
                    });
                }
            }
        }

        Ok(Self {
            scope_kind: params.scope_kind,
            member_declaration: params.member_declaration,
            database_path: params.database_path,
            cache_size_bytes: params.cache_size_bytes,
            call_deadline_millis: params.call_deadline_millis,
        })
    }

    /// Reads whether this declaration is `StaticFullCapability` or `HolderScoped`.
    #[must_use]
    pub const fn scope_kind(&self) -> RedbStorageDeclarationScopeKind {
        self.scope_kind
    }

    /// Reads the fixed storage member identifier ([`StorageIdentifier::Redb`]).
    #[must_use]
    pub const fn member_id(&self) -> StorageIdentifier {
        self.member_declaration.member_id()
    }

    /// Borrows the underlying [`StorageDeclaration`] for `StorageIdentifier::Redb`.
    #[must_use]
    pub const fn member_declaration(&self) -> &StorageDeclaration {
        &self.member_declaration
    }

    /// Borrows the holder-scoped database path, or `None` on `StaticFullCapability`.
    #[must_use]
    pub fn database_path(&self) -> Option<&str> {
        self.database_path.as_deref()
    }

    /// Reads the admitted `redb` page-cache size ceiling in bytes.
    #[must_use]
    pub const fn cache_size_bytes(&self) -> u64 {
        self.cache_size_bytes
    }

    /// Reads the admitted operational call deadline ceiling in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Returns the adapter's fixed inner family set (`{ RedbStorageInnerFamilyKind::Filesystem }`).
    #[must_use]
    pub fn declared_inner_families(&self) -> BTreeSet<RedbStorageInnerFamilyKind> {
        BTreeSet::from([RedbStorageInnerFamilyKind::Filesystem])
    }

    /// Monotonically narrows this declaration to admitted holder [`RedbStorageSettings`], refusing
    /// root/cache/deadline widening, database-path repointing across holder scopes, or tableless root sets.
    pub fn narrow_for_holder_settings(
        &self,
        settings: &RedbStorageSettings,
    ) -> RedbStorageDeclarationReturn {
        for &requested_root in settings.scoped_store_roots() {
            if !self
                .member_declaration
                .scoped_store_roots()
                .contains(&requested_root)
            {
                return Err(RedbStorageDeclarationError::StoreRootScopeWideningRefused {
                    disallowed_root: requested_root,
                });
            }
        }
        if settings.cache_size_bytes() > self.cache_size_bytes {
            return Err(RedbStorageDeclarationError::CacheSizeWideningRefused {
                parent_cache_size_bytes: self.cache_size_bytes,
                requested_cache_size_bytes: settings.cache_size_bytes(),
            });
        }
        if settings.call_deadline_millis() > self.call_deadline_millis {
            return Err(RedbStorageDeclarationError::CallDeadlineWideningRefused {
                parent_deadline_millis: self.call_deadline_millis,
                requested_deadline_millis: settings.call_deadline_millis(),
            });
        }
        if let Some(parent_path) = self.database_path.as_deref()
            && parent_path != settings.database_path()
        {
            return Err(RedbStorageDeclarationError::DatabasePathNarrowingMismatch);
        }

        let derived = derive_forms_for_roots(settings.scoped_store_roots());
        if derived.table_schemas.is_empty() {
            return Err(RedbStorageDeclarationError::NoTableSchemasForScopedStoreRoots);
        }

        let member_declaration = build_redb_member_declaration(
            settings.scoped_store_roots().clone(),
            derived.table_schemas,
            derived.transaction_forms,
            derived.checkpoint_forms,
        )?;
        Self::try_new(RedbStorageDeclarationConstructorParams {
            scope_kind: RedbStorageDeclarationScopeKind::HolderScoped,
            member_declaration,
            database_path: Some(settings.database_path().to_owned()),
            cache_size_bytes: settings.cache_size_bytes(),
            call_deadline_millis: settings.call_deadline_millis(),
        })
    }

    /// Verifies that a stage [`StoragePlanParams`] falls strictly inside this declaration's
    /// scoped store roots, retained schema versions, accepted form sets, and transaction batch ceiling.
    pub fn admits_plan_params(
        &self,
        plan_params: &StoragePlanParams,
    ) -> RedbStoragePlanAdmissionReturn {
        let member = &self.member_declaration;
        let min_ver = member.min_retained_schema_version();
        let max_ver = member.max_supported_schema_version();

        match plan_params.operation_plan() {
            StorageStageOperationPlan::Transaction {
                expected_table_schema,
                required_mode,
                requires_fencing_token,
                max_batch_operations,
            } => {
                let store_root = expected_table_schema.store_root();
                if !member.scoped_store_roots().contains(&store_root) {
                    return Err(RedbStorageDeclarationError::PlanStoreRootOutOfScope {
                        store_root,
                    });
                }
                let schema_version = expected_table_schema.schema_version();
                if !schema_version.is_within_retained_range(min_ver, max_ver) {
                    return Err(
                        RedbStorageDeclarationError::PlanSchemaVersionOutsideRetainedRange {
                            schema_version,
                        },
                    );
                }
                if !member
                    .accepted_table_schemas()
                    .contains(&expected_table_schema)
                {
                    return Err(RedbStorageDeclarationError::PlanTableSchemaUnaccepted {
                        table_schema: expected_table_schema,
                    });
                }
                let transaction_form = match (required_mode, requires_fencing_token) {
                    (StorageTransactionMode::ReadOnlySnapshot, false | true) => {
                        StorageTransactionForm::ReadSnapshot {
                            table_schema: expected_table_schema,
                        }
                    }
                    (StorageTransactionMode::ReadWriteAtomic, false) => {
                        StorageTransactionForm::AtomicWrite {
                            table_schema: expected_table_schema,
                        }
                    }
                    (StorageTransactionMode::ReadWriteAtomic, true) => {
                        StorageTransactionForm::LeaseFencedAtomicWrite {
                            table_schema: expected_table_schema,
                        }
                    }
                };
                if !member
                    .accepted_transaction_forms()
                    .contains(&transaction_form)
                {
                    return Err(RedbStorageDeclarationError::PlanTransactionFormUnaccepted {
                        transaction_form,
                    });
                }
                let max_operations = member.max_operations_per_transaction();
                if max_batch_operations > max_operations {
                    return Err(
                        RedbStorageDeclarationError::PlanBatchOperationsExceedCeiling {
                            requested_operations: max_batch_operations,
                            max_operations,
                        },
                    );
                }
                Ok(())
            }
            StorageStageOperationPlan::Checkpoint {
                target_store_root,
                operation_kind,
                source_or_active_version,
                target_version,
            } => {
                if !member.scoped_store_roots().contains(&target_store_root) {
                    return Err(RedbStorageDeclarationError::PlanStoreRootOutOfScope {
                        store_root: target_store_root,
                    });
                }
                if !source_or_active_version.is_within_retained_range(min_ver, max_ver) {
                    return Err(
                        RedbStorageDeclarationError::PlanSchemaVersionOutsideRetainedRange {
                            schema_version: source_or_active_version,
                        },
                    );
                }
                if !target_version.is_within_retained_range(min_ver, max_ver) {
                    return Err(
                        RedbStorageDeclarationError::PlanSchemaVersionOutsideRetainedRange {
                            schema_version: target_version,
                        },
                    );
                }
                let checkpoint_form = match operation_kind {
                    StorageCheckpointOperationKind::CreateConsistentCheckpoint => {
                        StorageCheckpointForm::CreateCheckpoint {
                            store_root: target_store_root,
                            schema_version: source_or_active_version,
                        }
                    }
                    StorageCheckpointOperationKind::VerifyCheckpointIntegrity => {
                        StorageCheckpointForm::VerifyCheckpoint {
                            store_root: target_store_root,
                            schema_version: source_or_active_version,
                        }
                    }
                    StorageCheckpointOperationKind::PrepareSchemaMigration => {
                        StorageCheckpointForm::PrepareMigration {
                            store_root: target_store_root,
                            source_version: source_or_active_version,
                            target_version,
                        }
                    }
                    StorageCheckpointOperationKind::CommitSchemaMigration => {
                        StorageCheckpointForm::CommitMigration {
                            store_root: target_store_root,
                            source_version: source_or_active_version,
                            target_version,
                        }
                    }
                    StorageCheckpointOperationKind::RollbackToCheckpoint => {
                        StorageCheckpointForm::RollbackCheckpoint {
                            store_root: target_store_root,
                            target_version,
                        }
                    }
                };
                if !member
                    .accepted_checkpoint_forms()
                    .contains(&checkpoint_form)
                {
                    return Err(RedbStorageDeclarationError::PlanCheckpointFormUnaccepted {
                        checkpoint_form,
                    });
                }
                Ok(())
            }
        }
    }
}
