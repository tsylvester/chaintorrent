//! Operational bounds, shipped defaults, intake ceilings, closed-set identifiers, settings value objects, configuration refusal error, and four-slot admission signature types for [`super`].

use std::collections::BTreeSet;

#[cfg(doc)]
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyRecordTableKind, IdempotencyStoreDeclarationError,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, LeaseDurationBounds,
    MAX_LEASE_DURATION_MILLIS, MAX_RETENTION_DURATION_MILLIS, MAX_SCAN_BATCH_RECORDS,
    MIN_LEASE_DURATION_MILLIS, MIN_RETENTION_DURATION_MILLIS, RetentionAndLeasePolicy,
    RetentionBounds,
};

/// Inclusive minimum operational call deadline in milliseconds (`100` ms, matching [`MIN_LEASE_DURATION_MILLIS`]), refusing zero-width or sub-scheduling-quantum deadlines that would abort healthy embedded B-tree fsync transactions.
pub const MIN_CALL_DEADLINE_MILLIS: u64 = MIN_LEASE_DURATION_MILLIS;

/// Inclusive maximum operational call deadline in milliseconds (`60_000` ms, one minute), bounding any single embedded `redb` store call so stalled disk I/O or lock contention fails closed within operational recovery windows.
pub const MAX_CALL_DEADLINE_MILLIS: u64 = 60_000_u64;

/// Shipped default operational call deadline in milliseconds (`5_000` ms, five seconds, inside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`), applied when `"call_deadline_millis"` is omitted from the JSON settings document.
pub const DEFAULT_CALL_DEADLINE_MILLIS: u64 = 5_000_u64;

/// Shipped default minimum in-flight lease duration in milliseconds (`100` ms, equal to [`MIN_LEASE_DURATION_MILLIS`]), applied when `"min_lease_duration_millis"` is omitted.
pub const DEFAULT_MIN_LEASE_DURATION_MILLIS: u64 = MIN_LEASE_DURATION_MILLIS;

/// Shipped default maximum in-flight lease duration in milliseconds (`300_000` ms, five minutes, inside `MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS`), applied when `"max_lease_duration_millis"` is omitted.
pub const DEFAULT_MAX_LEASE_DURATION_MILLIS: u64 = 300_000_u64;

/// Shipped default in-flight lease duration in milliseconds (`30_000` ms, thirty seconds, inside `DEFAULT_MIN_LEASE_DURATION_MILLIS..=DEFAULT_MAX_LEASE_DURATION_MILLIS`), applied when `"default_lease_duration_millis"` is omitted.
pub const DEFAULT_LEASE_DURATION_MILLIS: u64 = 30_000_u64;

/// Shipped default minimum settled-outcome retention duration in milliseconds (`1_000` ms, equal to [`MIN_RETENTION_DURATION_MILLIS`]), applied when `"min_retention_duration_millis"` is omitted.
pub const DEFAULT_MIN_RETENTION_DURATION_MILLIS: u64 = MIN_RETENTION_DURATION_MILLIS;

/// Shipped default maximum settled-outcome retention duration in milliseconds (`604_800_000` ms, seven days, inside `MIN_RETENTION_DURATION_MILLIS..=MAX_RETENTION_DURATION_MILLIS`), applied when `"max_retention_duration_millis"` is omitted.
pub const DEFAULT_MAX_RETENTION_DURATION_MILLIS: u64 = 604_800_000_u64;

/// Shipped default settled-outcome retention duration in milliseconds (`86_400_000` ms, twenty-four hours, inside `DEFAULT_MIN_RETENTION_DURATION_MILLIS..=DEFAULT_MAX_RETENTION_DURATION_MILLIS` and exceeding [`DEFAULT_LEASE_DURATION_MILLIS`]), applied when `"default_retention_duration_millis"` is omitted.
pub const DEFAULT_RETENTION_DURATION_MILLIS: u64 = 86_400_000_u64;

/// Inclusive minimum per-call scan batch ceiling (`1` record), refusing zero-record scan batches that prevent `ListLapsedRecords` and `PurgeExpiredRecords` from making progress.
pub const MIN_SCAN_BATCH_RECORDS: u16 = 1_u16;

/// Shipped default per-call scan batch ceiling (`128` records, inside `MIN_SCAN_BATCH_RECORDS..=MAX_SCAN_BATCH_RECORDS`), applied when `"max_scan_batch_records"` is omitted.
pub const DEFAULT_SCAN_BATCH_RECORDS: u16 = 128_u16;

/// Pre-scan structural ceiling on top-level JSON settings object keys (`11`, equal to `RedbSettingKey::ALL.len()`).
pub const MAX_SETTINGS_OBJECT_KEYS: usize = 11_usize;

/// Pre-scan structural ceiling on `"admitted_tables"` JSON array entries (`2`, equal to `IdempotencyRecordTableKind::ALL.len()`).
pub const MAX_ADMITTED_TABLES_ENTRIES: usize = 2_usize;

/// Pre-scan structural ceiling on `"admitted_operations"` JSON array entries (`8`, equal to `IdempotencyStoreOperationKind::ALL.len()`).
pub const MAX_ADMITTED_OPERATIONS_ENTRIES: usize = 8_usize;

const _: () = assert!(
    DEFAULT_CALL_DEADLINE_MILLIS >= MIN_CALL_DEADLINE_MILLIS
        && DEFAULT_CALL_DEADLINE_MILLIS <= MAX_CALL_DEADLINE_MILLIS
);
const _: () = assert!(
    DEFAULT_MIN_LEASE_DURATION_MILLIS >= MIN_LEASE_DURATION_MILLIS
        && DEFAULT_MIN_LEASE_DURATION_MILLIS <= DEFAULT_LEASE_DURATION_MILLIS
        && DEFAULT_LEASE_DURATION_MILLIS <= DEFAULT_MAX_LEASE_DURATION_MILLIS
        && DEFAULT_MAX_LEASE_DURATION_MILLIS <= MAX_LEASE_DURATION_MILLIS
);
const _: () = assert!(
    DEFAULT_MIN_RETENTION_DURATION_MILLIS >= MIN_RETENTION_DURATION_MILLIS
        && DEFAULT_MIN_RETENTION_DURATION_MILLIS <= DEFAULT_RETENTION_DURATION_MILLIS
        && DEFAULT_RETENTION_DURATION_MILLIS <= DEFAULT_MAX_RETENTION_DURATION_MILLIS
        && DEFAULT_MAX_RETENTION_DURATION_MILLIS <= MAX_RETENTION_DURATION_MILLIS
        && DEFAULT_RETENTION_DURATION_MILLIS >= DEFAULT_LEASE_DURATION_MILLIS
);
const _: () = assert!(
    DEFAULT_SCAN_BATCH_RECORDS >= MIN_SCAN_BATCH_RECORDS
        && DEFAULT_SCAN_BATCH_RECORDS <= MAX_SCAN_BATCH_RECORDS
);
const _: () = assert!(MAX_ADMITTED_TABLES_ENTRIES == IdempotencyRecordTableKind::ALL.len());
const _: () = assert!(MAX_ADMITTED_OPERATIONS_ENTRIES == IdempotencyStoreOperationKind::ALL.len());

/// Closed setting-key identifier for `adapter-idempotency-store-redb` JSON configuration objects.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-SETTING-KEY-SPELLING, BRANCH-SETTING-KEY-ADMIT-KNOWN-NAME, BRANCH-SETTING-KEY-REFUSE-UNKNOWN-NAME, BRANCH-CLOSED-SET-ORDER
/// // Contract: RedbSettingKey::name maps every closed variant to its canonical spelling, try_from_name and TryFrom<&str> round-trip known keys while refusing unknown keys, and ALL is strictly ascending under Ord.
/// // Arrange: RedbSettingKey::ALL and an unrecognized key spelling "db_path".
/// // Act: inspect name(), call try_from_name and TryFrom::try_from on known and unknown spellings, and collect reversed ALL into a BTreeSet.
/// // Assert: every variant round-trips cleanly, "db_path" returns UnknownSettingKey, and BTreeSet reproduces ALL.
/// use std::collections::BTreeSet;
/// use adapter_idempotency_store_redb::settings::{RedbSettingKey, RedbSettingsAdmissionError};
///
/// // Arrange
/// let all = RedbSettingKey::ALL;
/// let unknown = "db_path";
///
/// // Act
/// let names: Vec<&'static str> = all.into_iter().map(RedbSettingKey::name).collect();
/// let round_tripped: Result<Vec<RedbSettingKey>, RedbSettingsAdmissionError> = names
///     .iter()
///     .map(|spelling| RedbSettingKey::try_from(*spelling))
///     .collect();
/// let rejected = RedbSettingKey::try_from_name(unknown);
/// let ordered: Vec<RedbSettingKey> = all
///     .iter()
///     .rev()
///     .copied()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(round_tripped?, all.to_vec());
/// assert_eq!(
///     rejected,
///     Err(RedbSettingsAdmissionError::UnknownSettingKey {
///         unrecognized_key: unknown.to_owned(),
///     })
/// );
/// assert_eq!(ordered, all);
/// # Ok::<(), RedbSettingsAdmissionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedbSettingKey {
    /// Required holder-scoped namespace string (`"namespace"`).
    Namespace,
    /// Required non-empty array of admitted durable table spellings (`"admitted_tables"`).
    AdmittedTables,
    /// Required non-empty array of admitted store operation spellings (`"admitted_operations"`).
    AdmittedOperations,
    /// Optional minimum lease duration bound in milliseconds (`"min_lease_duration_millis"`).
    MinLeaseDurationMillis,
    /// Optional maximum lease duration bound in milliseconds (`"max_lease_duration_millis"`).
    MaxLeaseDurationMillis,
    /// Optional minimum retention duration bound in milliseconds (`"min_retention_duration_millis"`).
    MinRetentionDurationMillis,
    /// Optional maximum retention duration bound in milliseconds (`"max_retention_duration_millis"`).
    MaxRetentionDurationMillis,
    /// Optional default lease duration in milliseconds (`"default_lease_duration_millis"`).
    DefaultLeaseDurationMillis,
    /// Optional default retention duration in milliseconds (`"default_retention_duration_millis"`).
    DefaultRetentionDurationMillis,
    /// Optional operational call deadline in milliseconds (`"call_deadline_millis"`).
    CallDeadlineMillis,
    /// Optional bounded scan batch record ceiling (`"max_scan_batch_records"`).
    MaxScanBatchRecords,
}

/// Closed identifier classifying actual JSON value kinds in configuration refusal diagnostics without raw text fields.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-SETTING-KEY-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: JsonValueKind::name maps all six closed variants to canonical lowercase names and ALL is strictly ascending under Ord.
/// // Arrange: JsonValueKind::ALL.
/// // Act: project name() over ALL and collect reversed ALL into a BTreeSet.
/// // Assert: spellings equal ["null", "boolean", "number", "string", "array", "object"] and BTreeSet reproduces ALL.
/// use std::collections::BTreeSet;
/// use adapter_idempotency_store_redb::settings::JsonValueKind;
///
/// // Arrange
/// let all = JsonValueKind::ALL;
///
/// // Act
/// let spellings: Vec<&'static str> = all.into_iter().map(JsonValueKind::name).collect();
/// let ordered: Vec<JsonValueKind> = all
///     .iter()
///     .rev()
///     .copied()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(
///     spellings,
///     vec!["null", "boolean", "number", "string", "array", "object"]
/// );
/// assert_eq!(ordered, all);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum JsonValueKind {
    /// JSON `null` (`"null"`).
    Null,
    /// JSON boolean (`"boolean"`).
    Boolean,
    /// JSON number (`"number"`).
    Number,
    /// JSON string (`"string"`).
    Text,
    /// JSON array (`"array"`).
    Array,
    /// JSON object (`"object"`).
    Object,
}

/// Closed identifier classifying expected JSON value shapes for [`RedbSettingsAdmissionError::InvalidFieldType`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-SETTING-KEY-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: ExpectedJsonValueKind::name maps all three closed variants to canonical lowercase names and ALL is strictly ascending under Ord.
/// // Arrange: ExpectedJsonValueKind::ALL.
/// // Act: project name() over ALL and collect reversed ALL into a BTreeSet.
/// // Assert: spellings equal ["string", "string_array", "unsigned_integer"] and BTreeSet reproduces ALL.
/// use std::collections::BTreeSet;
/// use adapter_idempotency_store_redb::settings::ExpectedJsonValueKind;
///
/// // Arrange
/// let all = ExpectedJsonValueKind::ALL;
///
/// // Act
/// let spellings: Vec<&'static str> = all.into_iter().map(ExpectedJsonValueKind::name).collect();
/// let ordered: Vec<ExpectedJsonValueKind> = all
///     .iter()
///     .rev()
///     .copied()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(spellings, vec!["string", "string_array", "unsigned_integer"]);
/// assert_eq!(ordered, all);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExpectedJsonValueKind {
    /// Expected JSON string value (`"string"`).
    Text,
    /// Expected JSON array of strings (`"string_array"`).
    TextArray,
    /// Expected JSON non-negative `u64` integer (`"unsigned_integer"`).
    UnsignedInteger,
}

/// Narrowed constructor parameters for [`RedbIdempotencyStoreSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedbIdempotencyStoreSettingsConstructorParams {
    /// Validated least-authority holder namespace.
    pub namespace: IdempotencyNamespace,
    /// Ordered set of durable tables granted to this holder.
    pub admitted_tables: BTreeSet<IdempotencyRecordTableKind>,
    /// Ordered set of store operations granted to this holder.
    pub admitted_operations: BTreeSet<IdempotencyStoreOperationKind>,
    /// Validated inclusive lease duration bounds in milliseconds.
    pub lease_duration_bounds: LeaseDurationBounds,
    /// Validated inclusive retention duration bounds in milliseconds.
    pub retention_bounds: RetentionBounds,
    /// Validated default lease and retention timing policy bounded by `lease_duration_bounds` and `retention_bounds`.
    pub default_timing_policy: RetentionAndLeasePolicy,
    /// Operational call deadline in milliseconds (`MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`).
    pub call_deadline_millis: u64,
    /// Bounded per-call scan ceiling (`MIN_SCAN_BATCH_RECORDS..=MAX_SCAN_BATCH_RECORDS`).
    pub max_scan_batch_records: u16,
}

/// Validated holder-scoped settings value object for [`IdempotencyStoreIdentifier::Redb`], constructed solely via [`RedbIdempotencyStoreSettings::try_new`] or [`super::admit_redb_idempotency_store_settings`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-SETTINGS-TRY-NEW-VALID-AND-ACCESSORS
/// // Contract: RedbIdempotencyStoreSettings::try_new admits bounded holder scope, timing bounds, deadline, and scan batch, exposing member_identifier() == Redb and every admitted field verbatim.
/// // Arrange: validated namespace, admitted table and operation sets, lease/retention bounds, timing policy, call deadline, and scan batch.
/// // Act: construct RedbIdempotencyStoreSettings via try_new and read every accessor.
/// // Assert: member_identifier() is Redb and plan_params(), lease_duration_bounds(), retention_bounds(), call_deadline_millis(), and max_scan_batch_records() match inputs.
/// use std::collections::BTreeSet;
/// use adapter_idempotency_store_redb::settings::{
///     DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_LEASE_DURATION_MILLIS,
///     DEFAULT_MAX_LEASE_DURATION_MILLIS, DEFAULT_MAX_RETENTION_DURATION_MILLIS,
///     DEFAULT_MIN_LEASE_DURATION_MILLIS, DEFAULT_MIN_RETENTION_DURATION_MILLIS,
///     DEFAULT_RETENTION_DURATION_MILLIS, DEFAULT_SCAN_BATCH_RECORDS,
///     RedbIdempotencyStoreSettings, RedbIdempotencyStoreSettingsConstructorParams,
///     RedbSettingsAdmissionError,
/// };
/// use idempotency_store_port::declaration::{
///     IdempotencyNamespace, IdempotencyNamespaceConstructorParams, IdempotencyRecordTableKind,
///     IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, LeaseDurationBounds,
///     LeaseDurationBoundsConstructorParams, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams, RetentionBounds, RetentionBoundsConstructorParams,
/// };
///
/// // Arrange
/// let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///     namespace: "surface.holder.stage".to_owned(),
/// })?;
/// let lease_duration_bounds = LeaseDurationBounds::try_new(LeaseDurationBoundsConstructorParams {
///     min_millis: DEFAULT_MIN_LEASE_DURATION_MILLIS,
///     max_millis: DEFAULT_MAX_LEASE_DURATION_MILLIS,
/// })?;
/// let retention_bounds = RetentionBounds::try_new(RetentionBoundsConstructorParams {
///     min_millis: DEFAULT_MIN_RETENTION_DURATION_MILLIS,
///     max_millis: DEFAULT_MAX_RETENTION_DURATION_MILLIS,
/// })?;
/// let default_timing_policy =
///     RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
///         lease_duration_millis: DEFAULT_LEASE_DURATION_MILLIS,
///         retention_duration_millis: DEFAULT_RETENTION_DURATION_MILLIS,
///     })?;
/// let admitted_tables = BTreeSet::from([IdempotencyRecordTableKind::StageLeasesAndOutcomes]);
/// let admitted_operations = BTreeSet::from([IdempotencyStoreOperationKind::AcquireStageLease]);
///
/// // Act
/// let settings = RedbIdempotencyStoreSettings::try_new(
///     RedbIdempotencyStoreSettingsConstructorParams {
///         namespace: namespace.clone(),
///         admitted_tables: admitted_tables.clone(),
///         admitted_operations: admitted_operations.clone(),
///         lease_duration_bounds,
///         retention_bounds,
///         default_timing_policy,
///         call_deadline_millis: DEFAULT_CALL_DEADLINE_MILLIS,
///         max_scan_batch_records: DEFAULT_SCAN_BATCH_RECORDS,
///     },
/// )?;
///
/// // Assert
/// assert_eq!(settings.member_identifier(), IdempotencyStoreIdentifier::Redb);
/// assert_eq!(settings.plan_params().namespace(), &namespace);
/// assert_eq!(settings.plan_params().admitted_tables(), &admitted_tables);
/// assert_eq!(settings.plan_params().admitted_operations(), &admitted_operations);
/// assert_eq!(settings.plan_params().timing_policy(), default_timing_policy);
/// assert_eq!(settings.lease_duration_bounds(), lease_duration_bounds);
/// assert_eq!(settings.retention_bounds(), retention_bounds);
/// assert_eq!(settings.call_deadline_millis(), DEFAULT_CALL_DEADLINE_MILLIS);
/// assert_eq!(settings.max_scan_batch_records(), DEFAULT_SCAN_BATCH_RECORDS);
/// # Ok::<(), RedbSettingsAdmissionError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedbIdempotencyStoreSettings {
    pub(super) plan_params: IdempotencyStorePlanParams,
    pub(super) lease_duration_bounds: LeaseDurationBounds,
    pub(super) retention_bounds: RetentionBounds,
    pub(super) call_deadline_millis: u64,
    pub(super) max_scan_batch_records: u16,
}

/// Distinct, uniquely owned, thread-safe, secret-free pre-fold configuration refusal for [`super`], separate from runtime store errors and composition refusals.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-ADMIT-DOCUMENT-NOT-OBJECT, BRANCH-ADMIT-DECLARATION-VALIDATION-REFUSED
/// // Contract: RedbSettingsAdmissionError formats secret-free diagnostics, downcasts Declaration via Error::source, and returns None on local refusal variants.
/// // Arrange: a DocumentNotObject refusal and a Declaration(InvalidNamespaceSyntax) refusal.
/// // Act: format both refusals via Display and inspect std::error::Error::source.
/// // Assert: DocumentNotObject reports no source while Declaration downcasts to IdempotencyStoreDeclarationError::InvalidNamespaceSyntax.
/// use std::error::Error;
/// use adapter_idempotency_store_redb::settings::{JsonValueKind, RedbSettingsAdmissionError};
/// use idempotency_store_port::declaration::IdempotencyStoreDeclarationError;
///
/// // Arrange
/// let local_refusal = RedbSettingsAdmissionError::DocumentNotObject {
///     actual_kind: JsonValueKind::Null,
/// };
/// let declaration_refusal = RedbSettingsAdmissionError::from(
///     IdempotencyStoreDeclarationError::InvalidNamespaceSyntax,
/// );
///
/// // Act
/// let local_message = local_refusal.to_string();
/// let local_source = local_refusal.source();
/// let recovered = declaration_refusal
///     .source()
///     .and_then(|source| source.downcast_ref::<IdempotencyStoreDeclarationError>());
///
/// // Assert
/// assert!(local_message.contains("null"));
/// assert!(local_source.is_none());
/// assert_eq!(
///     recovered,
///     Some(&IdempotencyStoreDeclarationError::InvalidNamespaceSyntax)
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedbSettingsAdmissionError {
    /// Upstream [`idempotency_store_port::declaration`] refusal propagated unchanged.
    Declaration(IdempotencyStoreDeclarationError),
    /// Top-level JSON configuration payload was not a JSON object.
    DocumentNotObject {
        /// Actual JSON value kind encountered at the document root.
        actual_kind: JsonValueKind,
    },
    /// Top-level JSON object contained more than [`MAX_SETTINGS_OBJECT_KEYS`] keys.
    ObjectKeyCountExceedsMaximum {
        /// Actual number of keys in the rejected JSON object.
        actual_keys: usize,
        /// Inclusive maximum allowed key count ([`MAX_SETTINGS_OBJECT_KEYS`]).
        max_keys: usize,
    },
    /// Top-level JSON object contained a key outside `RedbSettingKey::ALL`.
    UnknownSettingKey {
        /// Unrecognized configuration key spelling.
        unrecognized_key: String,
    },
    /// Required least-authority holder-scope key (`Namespace`, `AdmittedTables`, or `AdmittedOperations`) was absent.
    MissingRequiredSetting {
        /// Closed identifier of the missing required setting.
        key: RedbSettingKey,
    },
    /// Setting value (or an element of `AdmittedTables` / `AdmittedOperations`) disagreed with its expected JSON value shape.
    InvalidFieldType {
        /// Closed identifier of the offending setting key.
        key: RedbSettingKey,
        /// Expected JSON value shape.
        expected_kind: ExpectedJsonValueKind,
        /// Actual JSON value kind encountered.
        actual_kind: JsonValueKind,
    },
    /// Capability array exceeded [`MAX_ADMITTED_TABLES_ENTRIES`] or [`MAX_ADMITTED_OPERATIONS_ENTRIES`].
    ArrayLengthExceedsMaximum {
        /// Closed identifier of the offending capability array setting.
        key: RedbSettingKey,
        /// Actual array length.
        actual_entries: usize,
        /// Inclusive maximum allowed array length.
        max_entries: usize,
    },
    /// `"admitted_tables"` repeated a canonical [`IdempotencyRecordTableKind`] spelling.
    DuplicateTableEntry {
        /// Repeated durable table identifier.
        table_kind: IdempotencyRecordTableKind,
    },
    /// `"admitted_operations"` repeated a canonical [`IdempotencyStoreOperationKind`] spelling.
    DuplicateOperationEntry {
        /// Repeated store operation identifier.
        operation_kind: IdempotencyStoreOperationKind,
    },
    /// `"call_deadline_millis"` lay outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`.
    CallDeadlineOutOfBounds {
        /// Inclusive minimum admitted call deadline in milliseconds.
        min_millis: u64,
        /// Inclusive maximum admitted call deadline in milliseconds.
        max_millis: u64,
        /// Rejected call deadline in milliseconds.
        actual_millis: u64,
    },
    /// `"max_scan_batch_records"` lay outside `MIN_SCAN_BATCH_RECORDS..=MAX_SCAN_BATCH_RECORDS`.
    ScanBatchOutOfBounds {
        /// Inclusive minimum admitted scan batch record count.
        min_records: u16,
        /// Inclusive maximum admitted scan batch record count.
        max_records: u16,
        /// Rejected scan batch record count prior to `u16` narrowing.
        actual_records: u64,
    },
}

/// Named two-arm return alias for [`RedbSettingKey::try_from_name`].
pub type RedbSettingKeyAdmissionReturn = Result<RedbSettingKey, RedbSettingsAdmissionError>;

/// Named two-arm return alias for [`RedbIdempotencyStoreSettings::try_new`].
pub type RedbIdempotencyStoreSettingsReturn =
    Result<RedbIdempotencyStoreSettings, RedbSettingsAdmissionError>;

/// Named two-arm return alias for [`super::admit_redb_idempotency_store_settings`].
pub type AdmitRedbIdempotencyStoreSettingsReturn =
    Result<RedbIdempotencyStoreSettings, RedbSettingsAdmissionError>;

/// Fieldless collaborator slot for [`super::admit_redb_idempotency_store_settings`], holding zero runtime collaborators because pre-fold settings admission is pure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitRedbIdempotencyStoreSettingsDeps {}

/// Fieldless caller-parameter slot for [`super::admit_redb_idempotency_store_settings`], holding zero fields because all configuration values arrive inside the untrusted JSON payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitRedbIdempotencyStoreSettingsParams {}

/// Named four-slot validating function signature implemented by [`super::admit_redb_idempotency_store_settings`].
pub type AdmitRedbIdempotencyStoreSettingsFn = fn(
    &AdmitRedbIdempotencyStoreSettingsDeps,
    AdmitRedbIdempotencyStoreSettingsParams,
    serde_json::Value,
) -> AdmitRedbIdempotencyStoreSettingsReturn;
