//! Static `StorageDeclaration` for `StorageIdentifier::Redb` across holder-scoped `ST-02` store roots, additive `StorageSchemaVersion::V1` retention across 17 table schemas, and fixed inner `filesystem-port` selection over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], and [`storage_port::declaration`].
//!
//! This declaration folder binds admitted holder settings from [`crate::settings`] to `StorageDeclaration` from [`storage_port::declaration`] for `StorageIdentifier::Redb`, declares the adapter's fixed inner `filesystem-port` backing selection (`StorageInnerBackingKind::ScopedFilesystem`) for pre-fold declaration-graph cycle checks and composition-root wiring, enforces monotonic holder-scope least-authority narrowing across the six repointable `ST-02` store roots and operational bounds, and verifies stage `StoragePlanParams` against admitted table schemas, transaction/checkpoint forms, and retained `StorageSchemaVersion::V1` bounds with zero OS I/O and zero `redb` vendor type leakage.
//!
//! Requirements:
//! - `XA-03@v2`
//! - `SW-05@v2`
//! - `ST-02`
//!
//! Architectural surface and owned types (zero shared word prefix or suffix across any closed enum's variants, zero production `Default` implementations, and zero vendor `redb` types on the public surface):
//! - Declared capability, cardinality, and batch-ceiling constants aligning directly with [`storage_port::declaration`] so pre-fold checks compare exact integers with zero lossy casts:
//!   - `REDB_STORAGE_SUPPORTED_STORE_ROOTS_COUNT` (`6_usize`, equal to `StorageRootIdentifier::ALL.len()` across all six repointable `ST-02` store roots: `Configuration`, `PlaintextCas`, `OwnedCiphertext`, `JobStore`, `LogsAndMetrics`, `Temporary`).
//!   - `REDB_STORAGE_SUPPORTED_TABLE_SCHEMAS_COUNT` (`17_usize`, equal to `StorageTableSchemaForm::ALL.len()` across all 17 `StorageSchemaVersion::V1` table schemas parameterized over [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`]).
//!   - `REDB_STORAGE_SUPPORTED_TRANSACTION_FORMS_COUNT` (`51_usize`, equal to `StorageTransactionForm::ALL.len()` covering `ReadSnapshot`, `AtomicWrite`, and `LeaseFencedAtomicWrite` over [`boundary_wrappers::idempotency_primitives`]).
//!   - `REDB_STORAGE_SUPPORTED_CHECKPOINT_FORMS_COUNT` (`30_usize`, equal to `StorageCheckpointForm::ALL.len()` covering consistent checkpoints, integrity verification, single-use-ticket-gated migrations over [`boundary_wrappers::single_use_wrapper`], and rollback across all six `ST-02` roots).
//!   - `REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION` (`16_u16`, equal to `MAX_TRANSACTION_OPERATIONS_U16` in [`storage_port::declaration`], admitting the full per-transaction atomic batch ceiling).
//!   - `REDB_STORAGE_REQUIRED_CROSS_SLOT_RELATIONS_COUNT` (`5_usize`, equal to `StorageCrossSlotRelation::ALL.len()`, enforcing `TransactionOperationsMatchTableSchema`, `SeparateCasAndCiphertextBudgets`, `MigrationTicketMatchesCheckpointForm`, `CheckpointTablesWithinRetainedSchemaRange`, and `ZeroRawSecretAndZeroErrorPersistence` across [`boundary_wrappers::secret_wrapper`] and `SW-05@v2`).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, derived total order matching `ALL`, total lowercase snake-case `const fn name(self) -> &'static str`, boundary `try_from_name(name: &str) -> <Identifier>AdmissionReturn`, and `TryFrom<&str>`):
//!   - `RedbStorageDeclarationDomain` (`RedbStorageDeclarationDomainAdmissionReturn`; `ALL: [Self; 3]`; `Domain` (`"domain"`), `ScopeKind` (`"scope_kind"`), `InnerFamily` (`"inner_family"`)), typing unknown-name boundary refusals without carrying closed-set domain names as raw text.
//!   - `RedbStorageDeclarationScopeKind` (`RedbStorageDeclarationScopeKindAdmissionReturn`; `ALL: [Self; 2]`; `StaticFullCapability` (`"static_full_capability"`), `HolderScoped` (`"holder_scoped"`)), distinguishing unnarrowed static catalog capability ceilings from holder-narrowed least-authority adapter declarations (`ST-02`).
//!   - `RedbStorageInnerFamilyKind` (`RedbStorageInnerFamilyKindAdmissionReturn`; `ALL: [Self; 1]`; `Filesystem` (`"filesystem_port"`)), naming the adapter's sole fixed inner family selection (`StorageInnerBackingKind::ScopedFilesystem`) for pre-fold declaration-graph cycle checks without importing `filesystem-port` into `declaration`.
//! - Adapter member declaration and monotonic authority-narrowing value object over [`storage_port::declaration`] and [`crate::settings`]:
//!   - `RedbStorageDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     - Keeps all fields private (`scope_kind: RedbStorageDeclarationScopeKind`, `member_declaration: StorageDeclaration`, `database_path: Option<String>`, `cache_size_bytes: u64`, `call_deadline_millis: u64`) so valid instances exist strictly as outputs of `try_new`, `declare_redb_storage`, or `narrow_for_holder_settings` (correctness by construction).
//!     - Fixes `member_declaration` invariants for `StorageIdentifier::Redb`: `member_id() == StorageIdentifier::Redb`, `min_retained_schema_version() == StorageSchemaVersion::V1`, `max_supported_schema_version() == StorageSchemaVersion::V1` (additive `V1` retention under `XA-03@v2`), `max_operations_per_transaction() == REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION`, `cross_slot_relations() == &BTreeSet::from(StorageCrossSlotRelation::ALL)` (preserving separate `PlaintextCas` vs `CiphertextStore` budgets under `SW-05@v2` and zero raw-secret or error persistence under `XA-03@v2`), `inner_backing() == StorageInnerBackingKind::ScopedFilesystem`, `performs_irreversible_effect() == true`, `finality_mode() == Some(StorageFinalityMode::Resumable)`, `crash_repetition() == StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent`, `can_raise_post_admission_refusal() == true`, and `refusal_can_follow_own_effect() == false`.
//!     - Rationale for `refusal_can_follow_own_effect == false`: ACID `redb` write transactions commit atomically or roll back with zero durable mutation while returning unconsumed `SingleUseStorageCheckpointTicket` inputs by move, and `StorageDeclaration::try_new` restricts `refusal_can_follow_own_effect == true` to `StorageFinalityMode::Compensable`.
//!     - Rationale for refusing `{ StorageRootIdentifier::Temporary }` as a sole `scoped_store_roots` entry: none of the 11 `StorageTableId` variants maps to `StorageRootIdentifier::Temporary`, so a `Temporary`-only scope produces an empty `accepted_table_schemas` set that `StorageDeclaration::try_new` forbids; `Temporary` is admitted whenever paired with at least one table-owning `ST-02` root (`Configuration`, `PlaintextCas`, `OwnedCiphertext`, `JobStore`, or `LogsAndMetrics`).
//!     - `StaticFullCapability` binds all 6 `StorageRootIdentifier::ALL` roots, all 17 `StorageTableSchemaForm::ALL` schemas, all 51 `StorageTransactionForm::ALL` transaction forms, all 30 `StorageCheckpointForm::ALL` checkpoint forms, `database_path: None`, `cache_size_bytes: MAX_REDB_CACHE_SIZE_BYTES`, and `call_deadline_millis: MAX_REDB_CALL_DEADLINE_MILLIS`.
//!     - `HolderScoped` binds `settings.scoped_store_roots().clone()`, the exact non-empty subset of `StorageTableSchemaForm::ALL` whose `store_root()` belongs to `scoped_store_roots`, the exact subset of `StorageTransactionForm::ALL` whose `table_schema()` belongs to `accepted_table_schemas`, the exact subset of `StorageCheckpointForm::ALL` whose `store_root()` belongs to `scoped_store_roots`, `database_path: Some(settings.database_path().to_owned())`, `cache_size_bytes: settings.cache_size_bytes()`, and `call_deadline_millis: settings.call_deadline_millis()`.
//!     - Constructed at boundaries via `RedbStorageDeclaration::try_new(params: RedbStorageDeclarationConstructorParams) -> RedbStorageDeclarationReturn` (`Result<RedbStorageDeclaration, RedbStorageDeclarationError>`) or through `declare_redb_storage` and `narrow_for_holder_settings`.
//!     - Exposes read-only accessors (`scope_kind`, `member_id`, `member_declaration`, `database_path`, `cache_size_bytes`, `call_deadline_millis`, and `declared_inner_families(&self) -> BTreeSet<RedbStorageInnerFamilyKind>` returning `{ RedbStorageInnerFamilyKind::Filesystem }`), monotonic narrowing `narrow_for_holder_settings(&self, settings: &RedbStorageSettings) -> RedbStorageDeclarationReturn`, and pre-fold stage plan admission `admits_plan_params(&self, plan_params: &StoragePlanParams) -> RedbStoragePlanAdmissionReturn` (`Result<(), RedbStorageDeclarationError>`).
//! - Distinct pre-fold declaration refusal `RedbStorageDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, `From<StorageDeclarationError>`, uniquely owned with zero `Arc`/`Rc`, zero raw secret bytes, and zero `redb` vendor types; separate from `StorageError`, `RedbStorageSettingsError`, and runtime value refusals):
//!   - `std::error::Error::source` returns `Some(inner)` strictly on `StorageDeclaration(inner)` (surfacing `StorageDeclarationError` unchanged without alteration) and `None` on all other variants.
//!   - Member, bound, and upstream error variants: `StorageDeclaration(StorageDeclarationError)`, `UnknownIdentifierName { domain: RedbStorageDeclarationDomain, unrecognized_name: String }`, `UnexpectedMemberIdentifier { actual_identifier: StorageIdentifier }`, `UnsupportedSchemaVersionRange { min_retained: StorageSchemaVersion, max_supported: StorageSchemaVersion }`, `UnexpectedOperationBatchCeiling { expected_max_operations: u16, actual_max_operations: u16 }`, `MissingRequiredCrossSlotRelation { missing_relation: StorageCrossSlotRelation }`, `UnexpectedInnerBacking { actual_backing: StorageInnerBackingKind }`, `InvalidFinalityContract`, `ScopeSettingsMismatch { scope_kind: RedbStorageDeclarationScopeKind }`, `NoTableSchemasForScopedStoreRoots`, `CacheSizeOutOfBounds { actual_bytes: u64, min_bytes: u64, max_bytes: u64 }`, and `CallDeadlineOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`.
//!   - Monotonic narrowing and stage plan admission variants: `StoreRootScopeWideningRefused { disallowed_root: StorageRootIdentifier }`, `CacheSizeWideningRefused { parent_cache_size_bytes: u64, requested_cache_size_bytes: u64 }`, `CallDeadlineWideningRefused { parent_deadline_millis: u64, requested_deadline_millis: u64 }`, `DatabasePathNarrowingMismatch`, `PlanStoreRootOutOfScope { store_root: StorageRootIdentifier }`, `PlanTableSchemaUnaccepted { table_schema: StorageTableSchemaForm }`, `PlanTransactionFormUnaccepted { transaction_form: StorageTransactionForm }`, `PlanBatchOperationsExceedCeiling { requested_operations: u16, max_operations: u16 }`, `PlanCheckpointFormUnaccepted { checkpoint_form: StorageCheckpointForm }`, and `PlanSchemaVersionOutsideRetainedRange { schema_version: StorageSchemaVersion }`.
//! - Primary standalone four-slot function and signature aliases:
//!   - `DeclareRedbStorageDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless because pre-fold declaration construction invokes zero external ports).
//!   - `DeclareRedbStorageParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless because the declaration scope and optional admitted holder settings travel inside the closed payload sum so illegal scope-settings pairs are unrepresentable).
//!   - Closed payload sum `DeclareRedbStoragePayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `StaticFullCapability` and `HolderScoped(RedbStorageSettings)`.
//!   - `DeclareRedbStorageSuccessReturn { pub declaration: RedbStorageDeclaration }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `DeclareRedbStorageReturn = Result<DeclareRedbStorageSuccessReturn, RedbStorageDeclarationError>`.
//!   - `DeclareRedbStorageFn = fn(&DeclareRedbStorageDeps, DeclareRedbStorageParams, DeclareRedbStoragePayload) -> DeclareRedbStorageReturn`.
//!   - `declare_redb_storage(deps: &DeclareRedbStorageDeps, params: DeclareRedbStorageParams, payload: DeclareRedbStoragePayload) -> DeclareRedbStorageReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`Default`) and `build_<type>` builders for `DeclareRedbStorageDeps`, `DeclareRedbStorageParams`, `RedbStorageDeclarationConstructorParams`, `RedbStorageDeclaration`, and `DeclareRedbStorageSuccessReturn`, plus `mock_declare_redb_storage` matching `DeclareRedbStorageFn`.
//!   - Deterministic seeded `proptest` strategy `arb_redb_storage_declaration` generating both `StaticFullCapability` and `HolderScoped` declarations across table-owning `ST-02` `StorageRootIdentifier` subsets.
//!
//! Branches (`name`, `try_from_name`, and `TryFrom<&str>` across `RedbStorageDeclarationDomain`, `RedbStorageDeclarationScopeKind`, and `RedbStorageInnerFamilyKind`):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of `RedbStorageDeclarationDomain`, `RedbStorageDeclarationScopeKind`, or `RedbStorageInnerFamilyKind` is queried via `name(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one variant spelling in the target identifier's `ALL` slice (`TryFrom<&str>` delegates to `try_from_name`).
//!   Decision: total spelling scan across `ALL` locates the unique closed variant owning `name`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed at the text boundary. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(RedbStorageDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (canonical closed-set and ordered-record ordering across `RedbStorageDeclarationDomain`, `RedbStorageDeclarationScopeKind`, `RedbStorageInnerFamilyKind`, `DeclareRedbStoragePayload`, `RedbStorageDeclaration`, and `DeclareRedbStorageSuccessReturn`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set identifiers (`ALL` slices), `DeclareRedbStoragePayload`, `RedbStorageDeclaration`, or `DeclareRedbStorageSuccessReturn` values are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` (with zero hand-written `Ord` implementations) orders every unit closed-set enum strictly in declaration order matching its `ALL` slice, orders `DeclareRedbStoragePayload` by variant (`StaticFullCapability` ahead of `HolderScoped`) then carried settings, and orders structs lexicographically by declared fields. Dependency: `Ord::cmp`.
//!   Outcome: returns deterministic `std::cmp::Ordering` with every `ALL` slice strictly ascending.
//!
//! Branches (`RedbStorageDeclaration::try_new`, accessors, `narrow_for_holder_settings`, and `admits_plan_params`):
//! - `BRANCH-DECLARATION-TRY-NEW-MEMBER-OR-VERSION-INVALID`: Condition: `params.member_declaration.member_id() != StorageIdentifier::Redb` or `(min_retained_schema_version(), max_supported_schema_version()) != (StorageSchemaVersion::V1, StorageSchemaVersion::V1)`.
//!   Decision: enforces `StorageIdentifier::Redb` identity and additive `StorageSchemaVersion::V1` retention (`XA-03@v2`). Dependency: `StorageDeclaration::{member_id, min_retained_schema_version, max_supported_schema_version}` from [`storage_port::declaration`].
//!   Outcome: returns `Err(RedbStorageDeclarationError::UnexpectedMemberIdentifier { actual_identifier })` or `Err(RedbStorageDeclarationError::UnsupportedSchemaVersionRange { min_retained, max_supported })`.
//! - `BRANCH-DECLARATION-TRY-NEW-BATCH-RELATIONS-BACKING-OR-FINALITY-INVALID`: Condition: `max_operations_per_transaction() != REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION`, `cross_slot_relations()` omits any relation in `StorageCrossSlotRelation::ALL`, `inner_backing() != StorageInnerBackingKind::ScopedFilesystem`, `!performs_irreversible_effect()`, `finality_mode() != Some(StorageFinalityMode::Resumable)`, `crash_repetition() != StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent`, `!can_raise_post_admission_refusal()`, or `refusal_can_follow_own_effect()`.
//!   Decision: enforces full transaction batch ceiling, all five cross-slot invariants (`SW-05@v2`, `XA-03@v2`), fixed `ScopedFilesystem` inner backing, and ACID resumable finality with zero post-effect refusals. Dependency: `StorageDeclaration` accessors from [`storage_port::declaration`].
//!   Outcome: returns `Err(RedbStorageDeclarationError::UnexpectedOperationBatchCeiling { expected_max_operations, actual_max_operations })`, `Err(RedbStorageDeclarationError::MissingRequiredCrossSlotRelation { missing_relation })`, `Err(RedbStorageDeclarationError::UnexpectedInnerBacking { actual_backing })`, or `Err(RedbStorageDeclarationError::InvalidFinalityContract)`.
//! - `BRANCH-DECLARATION-TRY-NEW-BOUNDS-OR-SCOPE-MISMATCH`: Condition: `params.cache_size_bytes` lies outside `MIN_REDB_CACHE_SIZE_BYTES..=MAX_REDB_CACHE_SIZE_BYTES`, `params.call_deadline_millis` lies outside `MIN_REDB_CALL_DEADLINE_MILLIS..=MAX_REDB_CALL_DEADLINE_MILLIS`, `StaticFullCapability` carries `Some(_)` `database_path`, non-ceiling `cache_size_bytes`/`call_deadline_millis`, or narrowed store roots/table schemas/transaction forms/checkpoint forms below the full catalog, or `HolderScoped` carries `None` `database_path` or form sets disagreeing with the exact sets derived from `member_declaration.scoped_store_roots()`.
//!   Decision: enforces operational cache/deadline bounds and exact agreement between `scope_kind`, `database_path`, `scoped_store_roots`, and derived table/transaction/checkpoint form sets (`ST-02`). Dependency: `StorageDeclaration` accessors and `StorageTableSchemaForm::ALL`, `StorageTransactionForm::ALL`, `StorageCheckpointForm::ALL` from [`storage_port::declaration`].
//!   Outcome: returns `Err(RedbStorageDeclarationError::CacheSizeOutOfBounds { actual_bytes, min_bytes, max_bytes })`, `Err(RedbStorageDeclarationError::CallDeadlineOutOfBounds { actual_millis, min_millis, max_millis })`, or `Err(RedbStorageDeclarationError::ScopeSettingsMismatch { scope_kind })`.
//! - `BRANCH-DECLARATION-TRY-NEW-VALID-AND-ACCESSORS`: Condition: `params` satisfies all member identity, `V1` schema retention, batch ceiling, cross-slot relation, `ScopedFilesystem` backing, ACID resumable finality, operational bound, and scope-consistency invariants.
//!   Decision: constructs immutable `RedbStorageDeclaration` and exposes every read-only accessor (`scope_kind`, `member_id`, `member_declaration`, `database_path`, `cache_size_bytes`, `call_deadline_millis`, and `declared_inner_families`). Dependency: none.
//!   Outcome: returns `Ok(RedbStorageDeclaration)` (and each accessor returns its stored value or `{ RedbStorageInnerFamilyKind::Filesystem }`).
//! - `BRANCH-NARROW-FOR-HOLDER-SETTINGS-WIDENING-OR-PATH-REFUSAL`: Condition: `settings.scoped_store_roots()` contains a `StorageRootIdentifier` absent from `self.member_declaration.scoped_store_roots()`, `settings.cache_size_bytes() > self.cache_size_bytes`, `settings.call_deadline_millis() > self.call_deadline_millis`, or `self.database_path` is `Some(parent_path)` with `parent_path != settings.database_path()`.
//!   Decision: enforces monotonic holder-scope least-authority narrowing, refusing any root, cache, or deadline widening and forbidding database-path repointing across an already holder-scoped declaration (`ST-02`). Dependency: `RedbStorageSettings::{scoped_store_roots, database_path, cache_size_bytes, call_deadline_millis}` from [`crate::settings`], `StorageDeclaration::scoped_store_roots` from [`storage_port::declaration`].
//!   Outcome: returns `Err(RedbStorageDeclarationError::StoreRootScopeWideningRefused { disallowed_root })`, `Err(RedbStorageDeclarationError::CacheSizeWideningRefused { parent_cache_size_bytes, requested_cache_size_bytes })`, `Err(RedbStorageDeclarationError::CallDeadlineWideningRefused { parent_deadline_millis, requested_deadline_millis })`, or `Err(RedbStorageDeclarationError::DatabasePathNarrowingMismatch)`.
//! - `BRANCH-NARROW-FOR-HOLDER-SETTINGS-NO-TABLE-SCHEMAS`: Condition: `settings` satisfies all monotonic narrowing checks against `self`, but filtering `StorageTableSchemaForm::ALL` by `settings.scoped_store_roots()` yields an empty set (such as `{ StorageRootIdentifier::Temporary }` alone).
//!   Decision: fails closed before `StorageDeclaration::try_new` because `storage-port` requires at least one admitted table schema. Dependency: `StorageTableSchemaForm::store_root` from [`storage_port::declaration`].
//!   Outcome: returns `Err(RedbStorageDeclarationError::NoTableSchemasForScopedStoreRoots)`.
//! - `BRANCH-NARROW-FOR-HOLDER-SETTINGS-VALID`: Condition: `settings` is monotonically within `self` and `settings.scoped_store_roots()` includes at least one table-owning `ST-02` store root.
//!   Decision: derives the holder-scoped table schemas, transaction forms, and checkpoint forms, constructs the narrowed `StorageDeclaration` via `StorageDeclaration::try_new` (propagating `StorageDeclarationError` unchanged if refused), and returns the `HolderScoped` `RedbStorageDeclaration`. Dependency: `StorageDeclaration::try_new` from [`storage_port::declaration`], `RedbStorageSettings` accessors from [`crate::settings`].
//!   Outcome: returns `Ok(RedbStorageDeclaration)` with `scope_kind() == RedbStorageDeclarationScopeKind::HolderScoped`.
//! - `BRANCH-ADMITS-PLAN-PARAMS-TRANSACTION-REFUSED`: Condition: `plan_params.operation_plan()` is `StorageStageOperationPlan::Transaction { expected_table_schema, required_mode, requires_fencing_token, max_batch_operations }` and `expected_table_schema.store_root()` is outside `scoped_store_roots()`, `expected_table_schema.schema_version()` is outside `[min_retained_schema_version..=max_supported_schema_version]`, `expected_table_schema` is absent from `accepted_table_schemas()`, the matching `StorageTransactionForm` is absent from `accepted_transaction_forms()`, or `max_batch_operations > max_operations_per_transaction()`.
//!   Decision: checks holder-scoped store root, retained schema version, table schema, transaction form, and batch ceiling against `self.member_declaration` (`ST-02`, `SW-05@v2`, `XA-03@v2`). Dependency: `StoragePlanParams::operation_plan`, `StorageDeclaration` accessors, and `StorageTableSchemaForm::{store_root, schema_version}` from [`storage_port::declaration`].
//!   Outcome: returns `Err(RedbStorageDeclarationError::PlanStoreRootOutOfScope { store_root })`, `Err(RedbStorageDeclarationError::PlanSchemaVersionOutsideRetainedRange { schema_version })`, `Err(RedbStorageDeclarationError::PlanTableSchemaUnaccepted { table_schema })`, `Err(RedbStorageDeclarationError::PlanTransactionFormUnaccepted { transaction_form })`, or `Err(RedbStorageDeclarationError::PlanBatchOperationsExceedCeiling { requested_operations, max_operations })`.
//! - `BRANCH-ADMITS-PLAN-PARAMS-CHECKPOINT-REFUSED`: Condition: `plan_params.operation_plan()` is `StorageStageOperationPlan::Checkpoint { target_store_root, operation_kind, source_or_active_version, target_version }` and `target_store_root` is outside `scoped_store_roots()`, either `source_or_active_version` or `target_version` lies outside `[min_retained_schema_version..=max_supported_schema_version]`, or the matching `StorageCheckpointForm` is absent from `accepted_checkpoint_forms()`.
//!   Decision: checks holder-scoped store root, retained schema version bounds, and admitted checkpoint form against `self.member_declaration` (`ST-02`, `XA-03@v2`). Dependency: `StoragePlanParams::operation_plan`, `StorageDeclaration` accessors, and `StorageSchemaVersion::is_within_retained_range` from [`storage_port::declaration`].
//!   Outcome: returns `Err(RedbStorageDeclarationError::PlanStoreRootOutOfScope { store_root })`, `Err(RedbStorageDeclarationError::PlanSchemaVersionOutsideRetainedRange { schema_version })`, or `Err(RedbStorageDeclarationError::PlanCheckpointFormUnaccepted { checkpoint_form })`.
//! - `BRANCH-ADMITS-PLAN-PARAMS-VALID`: Condition: `plan_params.operation_plan()` satisfies every store-root, schema-version, table-schema, transaction/checkpoint-form, and batch-ceiling bound of `self.member_declaration`.
//!   Decision: confirms the stage plan falls strictly inside this declaration's admitted capability surface. Dependency: `StoragePlanParams::operation_plan` and `StorageDeclaration` accessors from [`storage_port::declaration`].
//!   Outcome: returns `Ok(())`.
//!
//! Branches (`declare_redb_storage`):
//! - `BRANCH-DECLARE-STATIC-FULL-CAPABILITY`: Condition: `payload` is `DeclareRedbStoragePayload::StaticFullCapability`.
//!   Decision: constructs the unnarrowed `StorageDeclaration` across all 6 `StorageRootIdentifier::ALL` roots, all 17 `StorageTableSchemaForm::ALL` schemas, all 51 `StorageTransactionForm::ALL` transaction forms, all 30 `StorageCheckpointForm::ALL` checkpoint forms, `StorageSchemaVersion::V1..=V1`, `REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION`, all 5 `StorageCrossSlotRelation::ALL` relations, `StorageInnerBackingKind::ScopedFilesystem`, and ACID resumable finality via `StorageDeclaration::try_new`, binding `MAX_REDB_CACHE_SIZE_BYTES` and `MAX_REDB_CALL_DEADLINE_MILLIS` with `database_path: None`. Dependency: `StorageDeclaration::try_new` from [`storage_port::declaration`].
//!   Outcome: returns `Ok(DeclareRedbStorageSuccessReturn { declaration })` with `declaration.scope_kind() == RedbStorageDeclarationScopeKind::StaticFullCapability` (or propagates `Err(RedbStorageDeclarationError::StorageDeclaration(source))` unchanged).
//! - `BRANCH-DECLARE-HOLDER-SCOPED-NO-TABLE-SCHEMAS`: Condition: `payload` is `DeclareRedbStoragePayload::HolderScoped(settings)` where `settings.scoped_store_roots()` contains no table-owning `StorageRootIdentifier` (such as `{ StorageRootIdentifier::Temporary }` alone).
//!   Decision: narrows from the static capability declaration via `narrow_for_holder_settings(&settings)` and refuses the tableless root set fail-closed. Dependency: `RedbStorageDeclaration::narrow_for_holder_settings`.
//!   Outcome: returns `Err(RedbStorageDeclarationError::NoTableSchemasForScopedStoreRoots)`.
//! - `BRANCH-DECLARE-HOLDER-SCOPED-VALID`: Condition: `payload` is `DeclareRedbStoragePayload::HolderScoped(settings)` where `settings.scoped_store_roots()` contains at least one table-owning `ST-02` store root.
//!   Decision: constructs the static full-capability declaration and monotonically narrows it via `narrow_for_holder_settings(&settings)` to the holder's admitted store roots, derived table/transaction/checkpoint forms, `database_path`, `cache_size_bytes`, and `call_deadline_millis` (`ST-02`, `SW-05@v2`, `XA-03@v2`). Dependency: `StorageDeclaration::try_new` from [`storage_port::declaration`], `RedbStorageDeclaration::narrow_for_holder_settings`, `RedbStorageSettings` accessors from [`crate::settings`].
//!   Outcome: returns `Ok(DeclareRedbStorageSuccessReturn { declaration })` with `declaration.scope_kind() == RedbStorageDeclarationScopeKind::HolderScoped`.

mod error_fmt;
mod impls;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_declaration;

use storage_port::declaration::{
    StorageCheckpointForm, StorageRootIdentifier, StorageTableSchemaForm, StorageTransactionForm,
};

use crate::settings::{MAX_REDB_CACHE_SIZE_BYTES, MAX_REDB_CALL_DEADLINE_MILLIS};

pub use self::interface::{
    DeclareRedbStorageDeps, DeclareRedbStorageFn, DeclareRedbStorageParams,
    DeclareRedbStoragePayload, DeclareRedbStorageReturn, DeclareRedbStorageSuccessReturn,
    REDB_STORAGE_MAX_OPERATIONS_PER_TRANSACTION, REDB_STORAGE_REQUIRED_CROSS_SLOT_RELATIONS_COUNT,
    REDB_STORAGE_SUPPORTED_CHECKPOINT_FORMS_COUNT, REDB_STORAGE_SUPPORTED_STORE_ROOTS_COUNT,
    REDB_STORAGE_SUPPORTED_TABLE_SCHEMAS_COUNT, REDB_STORAGE_SUPPORTED_TRANSACTION_FORMS_COUNT,
    RedbStorageDeclaration, RedbStorageDeclarationConstructorParams, RedbStorageDeclarationDomain,
    RedbStorageDeclarationDomainAdmissionReturn, RedbStorageDeclarationError,
    RedbStorageDeclarationReturn, RedbStorageDeclarationScopeKind,
    RedbStorageDeclarationScopeKindAdmissionReturn, RedbStorageInnerFamilyKind,
    RedbStorageInnerFamilyKindAdmissionReturn, RedbStoragePlanAdmissionReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DeclareRedbStorageDepsOverrides, DeclareRedbStorageParamsOverrides,
    DeclareRedbStorageSuccessReturnOverrides, RedbStorageDeclarationConstructorParamsOverrides,
    RedbStorageDeclarationOverrides, arb_redb_storage_declaration, build_declare_redb_storage_deps,
    build_declare_redb_storage_params, build_declare_redb_storage_success_return,
    build_redb_storage_declaration, build_redb_storage_declaration_constructor_params,
    mock_declare_redb_storage,
};

fn build_static_full_capability_declaration() -> RedbStorageDeclarationReturn {
    let member_declaration = self::impls::build_redb_member_declaration(
        StorageRootIdentifier::ALL.into_iter().collect(),
        StorageTableSchemaForm::ALL.into_iter().collect(),
        StorageTransactionForm::ALL.into_iter().collect(),
        StorageCheckpointForm::ALL.into_iter().collect(),
    )?;
    RedbStorageDeclaration::try_new(RedbStorageDeclarationConstructorParams {
        scope_kind: RedbStorageDeclarationScopeKind::StaticFullCapability,
        member_declaration,
        database_path: None,
        cache_size_bytes: MAX_REDB_CACHE_SIZE_BYTES,
        call_deadline_millis: MAX_REDB_CALL_DEADLINE_MILLIS,
    })
}

/// Constructs a static full-capability or holder-narrowed [`RedbStorageDeclaration`] for
/// `StorageIdentifier::Redb` with fixed `ScopedFilesystem` inner backing and zero OS I/O.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, SW-05@v2, ST-02, BRANCH-DECLARE-STATIC-FULL-CAPABILITY, BRANCH-DECLARE-HOLDER-SCOPED-VALID, BRANCH-DECLARE-HOLDER-SCOPED-NO-TABLE-SCHEMAS, BRANCH-ADMITS-PLAN-PARAMS-VALID, BRANCH-ADMITS-PLAN-PARAMS-TRANSACTION-REFUSED
/// // Contract: declare_redb_storage constructs both StaticFullCapability and HolderScoped declarations, refuses Temporary-only roots, and enforces holder-scoped plan admission.
/// // Arrange: fieldless deps/params, admitted JobStore settings, admitted Temporary-only settings, a valid Jobs transaction plan, and an out-of-scope CasIndex transaction plan.
/// // Act: invoke declare_redb_storage for static, holder-scoped, and temporary-only payloads, then check admits_plan_params on the holder-scoped declaration.
/// // Assert: static declaration exposes all 6 roots and 17 schemas, holder declaration admits Jobs while refusing CasIndex with PlanStoreRootOutOfScope, and Temporary-only fails with NoTableSchemasForScopedStoreRoots.
/// use adapter_storage_redb::declaration::{
///     DeclareRedbStorageDeps, DeclareRedbStorageParams, DeclareRedbStoragePayload,
///     REDB_STORAGE_SUPPORTED_STORE_ROOTS_COUNT, REDB_STORAGE_SUPPORTED_TABLE_SCHEMAS_COUNT,
///     RedbStorageDeclarationError, RedbStorageDeclarationScopeKind, RedbStorageInnerFamilyKind,
///     declare_redb_storage,
/// };
/// use adapter_storage_redb::settings::{
///     AdmitRedbStorageSettingsDeps, AdmitRedbStorageSettingsParams, admit_redb_storage_settings,
/// };
/// use std::collections::BTreeSet;
/// use storage_port::declaration::{
///     StoragePlanParams, StoragePlanParamsConstructorParams, StorageRootIdentifier,
///     StorageSchemaVersion, StorageStageOperationPlan, StorageTableSchemaForm,
///     StorageTransactionMode,
/// };
///
/// // Arrange
/// let deps = DeclareRedbStorageDeps {};
/// let params = DeclareRedbStorageParams {};
/// let settings_deps = AdmitRedbStorageSettingsDeps {};
/// let settings_params = AdmitRedbStorageSettingsParams {};
/// let job_settings = admit_redb_storage_settings(
///     &settings_deps,
///     settings_params,
///     serde_json::json!({
///         "scoped_store_roots": ["job_store"],
///         "database_path": "var/lib/chaintorrent/jobs.redb"
///     }),
/// )
/// .expect("job_store settings admit")
/// .settings;
/// let temp_only_settings = admit_redb_storage_settings(
///     &settings_deps,
///     settings_params,
///     serde_json::json!({
///         "scoped_store_roots": ["temporary"],
///         "database_path": "var/lib/chaintorrent/temp.redb"
///     }),
/// )
/// .expect("temporary settings admit")
/// .settings;
/// let jobs_plan = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
///     operation_plan: StorageStageOperationPlan::Transaction {
///         expected_table_schema: StorageTableSchemaForm::Jobs {
///             schema_version: StorageSchemaVersion::V1,
///         },
///         required_mode: StorageTransactionMode::ReadWriteAtomic,
///         requires_fencing_token: false,
///         max_batch_operations: 4,
///     },
/// })?;
/// let cas_plan = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
///     operation_plan: StorageStageOperationPlan::Transaction {
///         expected_table_schema: StorageTableSchemaForm::CasIndex {
///             schema_version: StorageSchemaVersion::V1,
///         },
///         required_mode: StorageTransactionMode::ReadOnlySnapshot,
///         requires_fencing_token: false,
///         max_batch_operations: 1,
///     },
/// })?;
///
/// // Act
/// let static_out =
///     declare_redb_storage(&deps, params, DeclareRedbStoragePayload::StaticFullCapability)?;
/// let holder_out = declare_redb_storage(
///     &deps,
///     params,
///     DeclareRedbStoragePayload::HolderScoped(job_settings),
/// )?;
/// let temp_err = declare_redb_storage(
///     &deps,
///     params,
///     DeclareRedbStoragePayload::HolderScoped(temp_only_settings),
/// );
/// let jobs_admitted = holder_out.declaration.admits_plan_params(&jobs_plan);
/// let cas_refused = holder_out.declaration.admits_plan_params(&cas_plan);
///
/// // Assert
/// assert_eq!(
///     static_out.declaration.scope_kind(),
///     RedbStorageDeclarationScopeKind::StaticFullCapability
/// );
/// assert_eq!(
///     static_out.declaration.member_declaration().scoped_store_roots().len(),
///     REDB_STORAGE_SUPPORTED_STORE_ROOTS_COUNT
/// );
/// assert_eq!(
///     static_out.declaration.member_declaration().accepted_table_schemas().len(),
///     REDB_STORAGE_SUPPORTED_TABLE_SCHEMAS_COUNT
/// );
/// assert_eq!(
///     static_out.declaration.declared_inner_families(),
///     BTreeSet::from([RedbStorageInnerFamilyKind::Filesystem])
/// );
/// assert_eq!(
///     holder_out.declaration.scope_kind(),
///     RedbStorageDeclarationScopeKind::HolderScoped
/// );
/// assert_eq!(
///     temp_err,
///     Err(RedbStorageDeclarationError::NoTableSchemasForScopedStoreRoots)
/// );
/// assert_eq!(jobs_admitted, Ok(()));
/// assert_eq!(
///     cas_refused,
///     Err(RedbStorageDeclarationError::PlanStoreRootOutOfScope {
///         store_root: StorageRootIdentifier::PlaintextCas,
///     })
/// );
/// # Ok::<(), RedbStorageDeclarationError>(())
/// ```
pub fn declare_redb_storage(
    deps: &DeclareRedbStorageDeps,
    params: DeclareRedbStorageParams,
    payload: DeclareRedbStoragePayload,
) -> DeclareRedbStorageReturn {
    let DeclareRedbStorageDeps {} = *deps;
    let DeclareRedbStorageParams {} = params;

    let static_declaration = build_static_full_capability_declaration()?;
    let declaration = match payload {
        DeclareRedbStoragePayload::StaticFullCapability => static_declaration,
        DeclareRedbStoragePayload::HolderScoped(settings) => {
            static_declaration.narrow_for_holder_settings(&settings)?
        }
    };
    Ok(DeclareRedbStorageSuccessReturn { declaration })
}
