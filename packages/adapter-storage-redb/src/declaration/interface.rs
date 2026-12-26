//! Declared capability, cardinality, and batch-ceiling constants, closed declaration identifiers,
//! [`RedbStorageDeclaration`] value object, [`RedbStorageDeclarationError`] refusal surface,
//! and four-slot declaration signature types for [`super`].

use storage_port::declaration::{
    MAX_TRANSACTION_OPERATIONS_U16, StorageCheckpointForm, StorageCrossSlotRelation,
    StorageDeclaration, StorageDeclarationError, StorageIdentifier, StorageInnerBackingKind,
    StorageRootIdentifier, StorageSchemaVersion, StorageTableSchemaForm, StorageTransactionForm,
};

use crate::settings::RedbStorageSettings;

/// Number of repointable `ST-02` store roots supported by `adapter-storage-redb` (`6`, equal to `StorageRootIdentifier::ALL.len()`).
pub const REDB_STORAGE_SUPPORTED_STORE_ROOTS_COUNT: usize = 6_usize;

/// Number of `StorageSchemaVersion::V1` table schemas supported by `adapter-storage-redb` (`17`, equal to `StorageTableSchemaForm::ALL.len()`).
pub const REDB_STORAGE_SUPPORTED_TABLE_SCHEMAS_COUNT: usize = 17_usize;

/// Number of transaction forms supported by `adapter-storage-redb` (`51`, equal to `StorageTransactionForm::ALL.len()`).
pub const REDB_STORAGE_SUPPORTED_TRANSACTION_FORMS_COUNT: usize = 51_usize;

/// Number of checkpoint and migration forms supported by `adapter-storage-redb` (`30`, equal to `StorageCheckpointForm::ALL.len()`).
pub const REDB_STORAGE_SUPPORTED_CHECKPOINT_FORMS_COUNT: usize = 30_usize;

/// Maximum atomic operations admitted per transaction (`16_u16`, equal to [`MAX_TRANSACTION_OPERATIONS_U16`]).
pub const REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION: u16 = 16_u16;

/// Number of cross-slot invariants enforced by `adapter-storage-redb` (`5`, equal to `StorageCrossSlotRelation::ALL.len()`).
pub const REDB_STORAGE_REQUIRED_CROSS_SLOT_RELATIONS_COUNT: usize = 5_usize;

const _: () = assert!(REDB_STORAGE_SUPPORTED_STORE_ROOTS_COUNT == StorageRootIdentifier::ALL.len());
const _: () =
    assert!(REDB_STORAGE_SUPPORTED_TABLE_SCHEMAS_COUNT == StorageTableSchemaForm::ALL.len());
const _: () =
    assert!(REDB_STORAGE_SUPPORTED_TRANSACTION_FORMS_COUNT == StorageTransactionForm::ALL.len());
const _: () =
    assert!(REDB_STORAGE_SUPPORTED_CHECKPOINT_FORMS_COUNT == StorageCheckpointForm::ALL.len());
const _: () =
    assert!(REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION == MAX_TRANSACTION_OPERATIONS_U16);
const _: () = assert!(
    REDB_STORAGE_REQUIRED_CROSS_SLOT_RELATIONS_COUNT == StorageCrossSlotRelation::ALL.len()
);

/// Closed identifier naming every closed identifier domain in [`super`] for typed unknown-name refusals.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, ST-02, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-CLOSED-SET-ORDER
/// // Contract: RedbStorageDeclarationDomain round-trips canonical spellings via try_from_name and TryFrom<&str>, refuses unknown spellings with UnknownIdentifierName, and ALL is strictly ascending under Ord.
/// // Arrange: RedbStorageDeclarationDomain::ALL and an unrecognized spelling "unknown_domain".
/// // Act: project name(), admit every spelling via TryFrom::try_from, refuse "unknown_domain", and collect reversed ALL into a BTreeSet.
/// // Assert: spellings equal ["domain", "scope_kind", "inner_family"], round-trip succeeds, "unknown_domain" fails with UnknownIdentifierName, and BTreeSet reproduces ALL.
/// use std::collections::BTreeSet;
/// use adapter_storage_redb::declaration::{
///     RedbStorageDeclarationDomain, RedbStorageDeclarationError,
/// };
///
/// // Arrange
/// let all = RedbStorageDeclarationDomain::ALL;
/// let unknown = "unknown_domain";
///
/// // Act
/// let names: Vec<&'static str> = all
///     .into_iter()
///     .map(RedbStorageDeclarationDomain::name)
///     .collect();
/// let round_tripped: Result<Vec<RedbStorageDeclarationDomain>, RedbStorageDeclarationError> =
///     names
///         .iter()
///         .map(|spelling| RedbStorageDeclarationDomain::try_from(*spelling))
///         .collect();
/// let rejected = RedbStorageDeclarationDomain::try_from_name(unknown);
/// let ordered: Vec<RedbStorageDeclarationDomain> = all
///     .iter()
///     .rev()
///     .copied()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(names, vec!["domain", "scope_kind", "inner_family"]);
/// assert_eq!(round_tripped?, all.to_vec());
/// assert_eq!(
///     rejected,
///     Err(RedbStorageDeclarationError::UnknownIdentifierName {
///         domain: RedbStorageDeclarationDomain::Domain,
///         unrecognized_name: unknown.to_owned(),
///     })
/// );
/// assert_eq!(ordered, all);
/// # Ok::<(), RedbStorageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedbStorageDeclarationDomain {
    /// [`RedbStorageDeclarationDomain`] domain (`"domain"`).
    Domain,
    /// [`RedbStorageDeclarationScopeKind`] domain (`"scope_kind"`).
    ScopeKind,
    /// [`RedbStorageInnerFamilyKind`] domain (`"inner_family"`).
    InnerFamily,
}

/// Two-arm boundary admission return type for [`RedbStorageDeclarationDomain::try_from_name`].
pub type RedbStorageDeclarationDomainAdmissionReturn =
    Result<RedbStorageDeclarationDomain, RedbStorageDeclarationError>;

/// Closed identifier distinguishing unnarrowed static catalog capability ceilings from holder-narrowed least-authority adapter declarations (`ST-02`).
///
/// # Examples
///
/// ```
/// // Covers: ST-02, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-CLOSED-SET-ORDER
/// // Contract: RedbStorageDeclarationScopeKind round-trips canonical spellings, refuses unknown spellings with UnknownIdentifierName(ScopeKind), and ALL is strictly ascending.
/// // Arrange: RedbStorageDeclarationScopeKind::ALL and an unrecognized spelling "unrestricted".
/// // Act: project name(), round-trip via try_from_name, reject "unrestricted", and collect reversed ALL into a BTreeSet.
/// // Assert: spellings equal ["static_full_capability", "holder_scoped"], round-trip succeeds, "unrestricted" fails closed, and BTreeSet reproduces ALL.
/// use std::collections::BTreeSet;
/// use adapter_storage_redb::declaration::{
///     RedbStorageDeclarationDomain, RedbStorageDeclarationError, RedbStorageDeclarationScopeKind,
/// };
///
/// // Arrange
/// let all = RedbStorageDeclarationScopeKind::ALL;
/// let unknown = "unrestricted";
///
/// // Act
/// let names: Vec<&'static str> = all
///     .into_iter()
///     .map(RedbStorageDeclarationScopeKind::name)
///     .collect();
/// let round_tripped: Result<Vec<RedbStorageDeclarationScopeKind>, RedbStorageDeclarationError> =
///     names
///         .iter()
///         .map(|spelling| RedbStorageDeclarationScopeKind::try_from_name(spelling))
///         .collect();
/// let rejected = RedbStorageDeclarationScopeKind::try_from_name(unknown);
/// let ordered: Vec<RedbStorageDeclarationScopeKind> = all
///     .iter()
///     .rev()
///     .copied()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(names, vec!["static_full_capability", "holder_scoped"]);
/// assert_eq!(round_tripped?, all.to_vec());
/// assert_eq!(
///     rejected,
///     Err(RedbStorageDeclarationError::UnknownIdentifierName {
///         domain: RedbStorageDeclarationDomain::ScopeKind,
///         unrecognized_name: unknown.to_owned(),
///     })
/// );
/// assert_eq!(ordered, all);
/// # Ok::<(), RedbStorageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedbStorageDeclarationScopeKind {
    /// Unnarrowed static catalog capability ceiling across all six `ST-02` store roots (`"static_full_capability"`).
    StaticFullCapability,
    /// Holder-narrowed least-authority adapter declaration bound to admitted settings (`"holder_scoped"`).
    HolderScoped,
}

/// Two-arm boundary admission return type for [`RedbStorageDeclarationScopeKind::try_from_name`].
pub type RedbStorageDeclarationScopeKindAdmissionReturn =
    Result<RedbStorageDeclarationScopeKind, RedbStorageDeclarationError>;

/// Closed identifier naming the adapter's sole fixed inner family selection (`StorageInnerBackingKind::ScopedFilesystem`) for pre-fold declaration-graph cycle checks without importing `filesystem-port`.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-CLOSED-SET-ORDER
/// // Contract: RedbStorageInnerFamilyKind maps Filesystem to "filesystem_port", round-trips via try_from_name and TryFrom<&str>, and refuses unknown inner family spellings.
/// // Arrange: RedbStorageInnerFamilyKind::ALL and an unrecognized spelling "network_port".
/// // Act: project name(), admit via TryFrom<&str>, and reject "network_port".
/// // Assert: spelling is "filesystem_port", round-trip returns Filesystem, and "network_port" returns UnknownIdentifierName(InnerFamily).
/// use adapter_storage_redb::declaration::{
///     RedbStorageDeclarationDomain, RedbStorageDeclarationError, RedbStorageInnerFamilyKind,
/// };
///
/// // Arrange
/// let all = RedbStorageInnerFamilyKind::ALL;
/// let unknown = "network_port";
///
/// // Act
/// let spelling = RedbStorageInnerFamilyKind::Filesystem.name();
/// let admitted = RedbStorageInnerFamilyKind::try_from(spelling)?;
/// let rejected = RedbStorageInnerFamilyKind::try_from_name(unknown);
///
/// // Assert
/// assert_eq!(all, [RedbStorageInnerFamilyKind::Filesystem]);
/// assert_eq!(spelling, "filesystem_port");
/// assert_eq!(admitted, RedbStorageInnerFamilyKind::Filesystem);
/// assert_eq!(
///     rejected,
///     Err(RedbStorageDeclarationError::UnknownIdentifierName {
///         domain: RedbStorageDeclarationDomain::InnerFamily,
///         unrecognized_name: unknown.to_owned(),
///     })
/// );
/// # Ok::<(), RedbStorageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedbStorageInnerFamilyKind {
    /// Fixed inner `filesystem-port` backing family (`"filesystem_port"`).
    Filesystem,
}

/// Two-arm boundary admission return type for [`RedbStorageInnerFamilyKind::try_from_name`].
pub type RedbStorageInnerFamilyKindAdmissionReturn =
    Result<RedbStorageInnerFamilyKind, RedbStorageDeclarationError>;

/// Constructor parameters for [`RedbStorageDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedbStorageDeclarationConstructorParams {
    /// Whether this declaration represents the unnarrowed static catalog ceiling or a holder-narrowed scope.
    pub scope_kind: RedbStorageDeclarationScopeKind,
    /// Upstream [`StorageDeclaration`] validated for `StorageIdentifier::Redb` invariants.
    pub member_declaration: StorageDeclaration,
    /// Optional repointable database path (`None` for `StaticFullCapability`, `Some(_)` for `HolderScoped`).
    pub database_path: Option<String>,
    /// Bounded `redb` page-cache size in bytes.
    pub cache_size_bytes: u64,
    /// Bounded operational call deadline in milliseconds.
    pub call_deadline_millis: u64,
}

/// Immutable adapter member declaration and monotonic least-authority value object over [`storage_port::declaration`] and [`crate::settings`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedbStorageDeclaration {
    pub(super) scope_kind: RedbStorageDeclarationScopeKind,
    pub(super) member_declaration: StorageDeclaration,
    pub(super) database_path: Option<String>,
    pub(super) cache_size_bytes: u64,
    pub(super) call_deadline_millis: u64,
}

/// Two-arm return alias for [`RedbStorageDeclaration::try_new`] and [`RedbStorageDeclaration::narrow_for_holder_settings`].
pub type RedbStorageDeclarationReturn = Result<RedbStorageDeclaration, RedbStorageDeclarationError>;

/// Two-arm return alias for [`RedbStorageDeclaration::admits_plan_params`].
pub type RedbStoragePlanAdmissionReturn = Result<(), RedbStorageDeclarationError>;

/// Fieldless collaborator slot for [`super::declare_redb_storage`] because pre-fold declaration construction invokes zero external ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareRedbStorageDeps {}

/// Fieldless caller-parameter slot for [`super::declare_redb_storage`] because scope and optional holder settings travel in [`DeclareRedbStoragePayload`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclareRedbStorageParams {}

/// Closed payload sum for [`super::declare_redb_storage`] making illegal scope-settings pairs unrepresentable.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeclareRedbStoragePayload {
    /// Construct the unnarrowed static capability ceiling across all six `ST-02` store roots.
    StaticFullCapability,
    /// Construct a holder-narrowed least-authority declaration bound to admitted [`RedbStorageSettings`].
    HolderScoped(RedbStorageSettings),
}

/// Success return wrapping an admitted [`RedbStorageDeclaration`] from [`super::declare_redb_storage`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareRedbStorageSuccessReturn {
    /// Validated `StorageIdentifier::Redb` adapter declaration.
    pub declaration: RedbStorageDeclaration,
}

/// Two-arm return alias for [`super::declare_redb_storage`].
pub type DeclareRedbStorageReturn =
    Result<DeclareRedbStorageSuccessReturn, RedbStorageDeclarationError>;

/// Standalone four-slot function signature implemented by [`super::declare_redb_storage`].
pub type DeclareRedbStorageFn = fn(
    &DeclareRedbStorageDeps,
    DeclareRedbStorageParams,
    DeclareRedbStoragePayload,
) -> DeclareRedbStorageReturn;

/// Distinct, uniquely owned, thread-safe, secret-free pre-fold declaration refusal for [`super`],
/// separate from `StorageError`, `RedbStorageSettingsError`, and runtime value refusals.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, ST-02, BRANCH-DECLARATION-TRY-NEW-BOUNDS-OR-SCOPE-MISMATCH
/// // Contract: RedbStorageDeclarationError formats secret-free diagnostics, downcasts StorageDeclaration via Error::source, and returns None on local refusal variants.
/// // Arrange: a local NoTableSchemasForScopedStoreRoots refusal and a wrapped StorageDeclarationError::InvalidStorageDeclaration.
/// // Act: format both via Display and inspect std::error::Error::source.
/// // Assert: local refusal reports no source while StorageDeclaration downcasts to the exact StorageDeclarationError.
/// use std::error::Error;
/// use adapter_storage_redb::declaration::RedbStorageDeclarationError;
/// use storage_port::declaration::StorageDeclarationError;
///
/// // Arrange
/// let local_refusal = RedbStorageDeclarationError::NoTableSchemasForScopedStoreRoots;
/// let inner = StorageDeclarationError::InvalidStorageDeclaration;
/// let wrapped = RedbStorageDeclarationError::from(inner.clone());
///
/// // Act
/// let local_msg = local_refusal.to_string();
/// let local_source = local_refusal.source();
/// let recovered = wrapped
///     .source()
///     .and_then(|source| source.downcast_ref::<StorageDeclarationError>());
///
/// // Assert
/// assert!(!local_msg.is_empty());
/// assert!(local_source.is_none());
/// assert_eq!(recovered, Some(&inner));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedbStorageDeclarationError {
    /// Upstream [`storage_port::declaration`] refusal surfaced unchanged via `std::error::Error::source`.
    StorageDeclaration(StorageDeclarationError),
    /// Boundary spelling did not match any closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain that refused the spelling.
        domain: RedbStorageDeclarationDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Upstream `StorageDeclaration` did not identify [`StorageIdentifier::Redb`].
    UnexpectedMemberIdentifier {
        /// Non-`Redb` storage member identifier encountered.
        actual_identifier: StorageIdentifier,
    },
    /// Retained or supported schema version range did not equal `V1..=V1`.
    UnsupportedSchemaVersionRange {
        /// Encountered minimum retained schema version.
        min_retained: StorageSchemaVersion,
        /// Encountered maximum supported schema version.
        max_supported: StorageSchemaVersion,
    },
    /// Transaction batch ceiling did not equal [`REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION`].
    UnexpectedOperationBatchCeiling {
        /// Expected per-transaction atomic operation ceiling.
        expected_max_operations: u16,
        /// Actual per-transaction atomic operation ceiling encountered.
        actual_max_operations: u16,
    },
    /// Upstream `StorageDeclaration` omitted a required [`StorageCrossSlotRelation`].
    MissingRequiredCrossSlotRelation {
        /// Required cross-slot relation absent from `cross_slot_relations`.
        missing_relation: StorageCrossSlotRelation,
    },
    /// Upstream `StorageDeclaration` did not select [`StorageInnerBackingKind::ScopedFilesystem`].
    UnexpectedInnerBacking {
        /// Actual inner backing kind encountered.
        actual_backing: StorageInnerBackingKind,
    },
    /// Upstream `StorageDeclaration` violated ACID resumable finality with zero post-effect refusals.
    InvalidFinalityContract,
    /// `scope_kind`, `database_path`, operational ceilings, or derived form sets disagreed with `scoped_store_roots`.
    ScopeSettingsMismatch {
        /// Scope kind whose consistency invariant failed.
        scope_kind: RedbStorageDeclarationScopeKind,
    },
    /// Filtering `StorageTableSchemaForm::ALL` by `scoped_store_roots` produced an empty schema set.
    NoTableSchemasForScopedStoreRoots,
    /// `cache_size_bytes` fell outside `MIN_REDB_CACHE_SIZE_BYTES..=MAX_REDB_CACHE_SIZE_BYTES`.
    CacheSizeOutOfBounds {
        /// Rejected page-cache size in bytes.
        actual_bytes: u64,
        /// Inclusive minimum permitted page-cache size in bytes.
        min_bytes: u64,
        /// Inclusive maximum permitted page-cache size in bytes.
        max_bytes: u64,
    },
    /// `call_deadline_millis` fell outside `MIN_REDB_CALL_DEADLINE_MILLIS..=MAX_REDB_CALL_DEADLINE_MILLIS`.
    CallDeadlineOutOfBounds {
        /// Rejected operational call deadline in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum permitted operational call deadline in milliseconds.
        min_millis: u64,
        /// Inclusive maximum permitted operational call deadline in milliseconds.
        max_millis: u64,
    },
    /// Monotonic narrowing attempted to widen `scoped_store_roots` with a root absent from the parent declaration.
    StoreRootScopeWideningRefused {
        /// Disallowed store root requested outside parent scope.
        disallowed_root: StorageRootIdentifier,
    },
    /// Monotonic narrowing attempted to raise `cache_size_bytes` above the parent declaration's bound.
    CacheSizeWideningRefused {
        /// Parent declaration's page-cache ceiling in bytes.
        parent_cache_size_bytes: u64,
        /// Requested page-cache size exceeding the parent ceiling.
        requested_cache_size_bytes: u64,
    },
    /// Monotonic narrowing attempted to raise `call_deadline_millis` above the parent declaration's bound.
    CallDeadlineWideningRefused {
        /// Parent declaration's call-deadline ceiling in milliseconds.
        parent_deadline_millis: u64,
        /// Requested call deadline exceeding the parent ceiling.
        requested_deadline_millis: u64,
    },
    /// Monotonic narrowing attempted to repoint `database_path` on an already holder-scoped declaration.
    DatabasePathNarrowingMismatch,
    /// Stage plan targeted a [`StorageRootIdentifier`] outside this declaration's `scoped_store_roots`.
    PlanStoreRootOutOfScope {
        /// Out-of-scope store root targeted by the stage plan.
        store_root: StorageRootIdentifier,
    },
    /// Stage plan targeted a [`StorageTableSchemaForm`] absent from `accepted_table_schemas`.
    PlanTableSchemaUnaccepted {
        /// Unaccepted table-schema form targeted by the stage plan.
        table_schema: StorageTableSchemaForm,
    },
    /// Stage plan required a [`StorageTransactionForm`] absent from `accepted_transaction_forms`.
    PlanTransactionFormUnaccepted {
        /// Unaccepted transaction form required by the stage plan.
        transaction_form: StorageTransactionForm,
    },
    /// Stage plan requested more atomic operations per batch than `max_operations_per_transaction`.
    PlanBatchOperationsExceedCeiling {
        /// Batch operation count requested by the stage plan.
        requested_operations: u16,
        /// Maximum per-transaction batch operations admitted by this declaration.
        max_operations: u16,
    },
    /// Stage plan required a [`StorageCheckpointForm`] absent from `accepted_checkpoint_forms`.
    PlanCheckpointFormUnaccepted {
        /// Unaccepted checkpoint form required by the stage plan.
        checkpoint_form: StorageCheckpointForm,
    },
    /// Stage plan targeted a [`StorageSchemaVersion`] outside `[min_retained_schema_version..=max_supported_schema_version]`.
    PlanSchemaVersionOutsideRetainedRange {
        /// Out-of-range schema version targeted by the stage plan.
        schema_version: StorageSchemaVersion,
    },
}
