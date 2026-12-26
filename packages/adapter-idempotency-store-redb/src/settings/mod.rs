//! Holder-scoped `IdempotencyNamespace`, lease and retention bounds, and operational call-deadline settings admission narrowing untrusted JSON documents for `IdempotencyStoreIdentifier::Redb` over [`idempotency_store_port::declaration`].
//!
//! This leaf settings-admission folder owns pre-fold JSON configuration intake for `adapter-idempotency-store-redb`, narrowing untrusted `serde_json::Value` documents into strongly typed least-authority holder scopes, lease and retention timing bounds, operational call deadlines, and bounded scan-batch ceilings without exposing vendor `redb` types or mutating host state.
//!
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//! Requirements:
//! - `XA-03@v2`
//!
//! Declared operational bounds, shipped defaults, and intake ceilings (uniform `u64` millisecond units matching [`idempotency_store_port::declaration`] so deadline checks use exact integer comparison with zero unit-conversion truncation):
//! - Call-deadline bounds:
//!   - `MIN_CALL_DEADLINE_MILLIS` (`100_u64`): matches `MIN_LEASE_DURATION_MILLIS` from [`idempotency_store_port::declaration`] to refuse zero-width or sub-scheduling-quantum deadlines that would abort healthy embedded B-tree fsync transactions before completion.
//!   - `MAX_CALL_DEADLINE_MILLIS` (`60_000_u64`): bounds any single embedded `redb` store call to one minute so stalled disk I/O or lock contention fails closed with a typed deadline refusal within operational recovery windows.
//!   - `DEFAULT_CALL_DEADLINE_MILLIS` (`5_000_u64`): shipped five-second default call deadline accommodating local durable fsync latency spikes while surfacing stalls promptly, adjusted from measured deadline instrumentation events.
//! - Shipped lease and retention bound defaults (strictly inside `MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS` and `MIN_RETENTION_DURATION_MILLIS..=MAX_RETENTION_DURATION_MILLIS` from [`idempotency_store_port::declaration`]):
//!   - `DEFAULT_MIN_LEASE_DURATION_MILLIS` (`100_u64`, equal to `MIN_LEASE_DURATION_MILLIS`), `DEFAULT_MAX_LEASE_DURATION_MILLIS` (`300_000_u64`, five minutes, capping worst-case crashed-holder lease hold time by default while remaining expandable to `MAX_LEASE_DURATION_MILLIS`), and `DEFAULT_LEASE_DURATION_MILLIS` (`30_000_u64`, thirty seconds, enclosing bounded stage execution and lease renewal without prolonged reclamation delay on crash).
//!   - `DEFAULT_MIN_RETENTION_DURATION_MILLIS` (`1_000_u64`, equal to `MIN_RETENTION_DURATION_MILLIS`), `DEFAULT_MAX_RETENTION_DURATION_MILLIS` (`604_800_000_u64`, seven days, bounding embedded B-tree storage growth by default while remaining expandable to `MAX_RETENTION_DURATION_MILLIS`), and `DEFAULT_RETENTION_DURATION_MILLIS` (`86_400_000_u64`, twenty-four hours, enclosing offline restarts and delayed caller retries while exceeding `DEFAULT_LEASE_DURATION_MILLIS`).
//! - Bounded scan-batch ceilings:
//!   - `MIN_SCAN_BATCH_RECORDS` (`1_u16`): refuses zero-record scan batches that prevent `ListLapsedRecords` and `PurgeExpiredRecords` from making progress.
//!   - `DEFAULT_SCAN_BATCH_RECORDS` (`128_u16`): shipped default per-call scan ceiling bounding read-transaction duration and memory usage within `MAX_SCAN_BATCH_RECORDS` (`1_024_u16` from [`idempotency_store_port::declaration`]).
//! - Untrusted JSON structural ceilings (bounding work before per-key or per-element parsing):
//!   - `MAX_SETTINGS_OBJECT_KEYS` (`11_usize`, equal to `RedbSettingKey::ALL.len()`), `MAX_ADMITTED_TABLES_ENTRIES` (`2_usize`, equal to `IdempotencyRecordTableKind::ALL.len()`), and `MAX_ADMITTED_OPERATIONS_ENTRIES` (`8_usize`, equal to `IdempotencyStoreOperationKind::ALL.len()`).
//!
//! Architectural surface and owned types (with zero shared word prefix or suffix across every closed enum's variants and zero vendor `redb` types on the public surface):
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, derived total order matching `ALL`):
//!   - `RedbSettingKey` (`ALL: [Self; 11]`, total `const fn name(self) -> &'static str`, boundary `try_from_name(name: &str) -> RedbSettingKeyAdmissionReturn`, `TryFrom<&str>`): `Namespace` (`"namespace"`), `AdmittedTables` (`"admitted_tables"`), `AdmittedOperations` (`"admitted_operations"`), `MinLeaseDurationMillis` (`"min_lease_duration_millis"`), `MaxLeaseDurationMillis` (`"max_lease_duration_millis"`), `MinRetentionDurationMillis` (`"min_retention_duration_millis"`), `MaxRetentionDurationMillis` (`"max_retention_duration_millis"`), `DefaultLeaseDurationMillis` (`"default_lease_duration_millis"`), `DefaultRetentionDurationMillis` (`"default_retention_duration_millis"`), `CallDeadlineMillis` (`"call_deadline_millis"`), and `MaxScanBatchRecords` (`"max_scan_batch_records"`).
//!     Least-authority holder-scope keys (`Namespace`, `AdmittedTables`, `AdmittedOperations`) are required in every JSON document because defaulting holder authority would widen access or collapse namespace isolation; operational timing, call-deadline, and scan-batch keys apply their declared shipped defaults when omitted.
//!   - `JsonValueKind` (`ALL: [Self; 6]`, total `const fn name(self) -> &'static str`): `Null` (`"null"`), `Boolean` (`"boolean"`), `Number` (`"number"`), `Text` (`"string"`), `Array` (`"array"`), and `Object` (`"object"`), typing actual JSON value kinds in configuration refusals without raw text fields.
//!   - `ExpectedJsonValueKind` (`ALL: [Self; 3]`, total `const fn name(self) -> &'static str`): `Text` (`"string"`), `TextArray` (`"string_array"`), and `UnsignedInteger` (`"unsigned_integer"`), typing expected JSON value shapes for `InvalidFieldType` refusals without raw text fields.
//! - Narrowed constructor parameters and validated settings value object over [`idempotency_store_port::declaration`]:
//!   - `RedbIdempotencyStoreSettingsConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub namespace: IdempotencyNamespace, pub admitted_tables: BTreeSet<IdempotencyRecordTableKind>, pub admitted_operations: BTreeSet<IdempotencyStoreOperationKind>, pub lease_duration_bounds: LeaseDurationBounds, pub retention_bounds: RetentionBounds, pub default_timing_policy: RetentionAndLeasePolicy, pub call_deadline_millis: u64, pub max_scan_batch_records: u16 }`.
//!   - `RedbIdempotencyStoreSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private `plan_params: IdempotencyStorePlanParams`, `lease_duration_bounds: LeaseDurationBounds`, `retention_bounds: RetentionBounds`, `call_deadline_millis: u64`, `max_scan_batch_records: u16`), constructed exclusively via `RedbIdempotencyStoreSettings::try_new(params: RedbIdempotencyStoreSettingsConstructorParams) -> RedbIdempotencyStoreSettingsReturn` (also invoked by `admit_redb_idempotency_store_settings`).
//!     Exposes `const fn member_identifier(&self) -> IdempotencyStoreIdentifier` (always returning `IdempotencyStoreIdentifier::Redb`), `plan_params(&self) -> &IdempotencyStorePlanParams`, `const fn lease_duration_bounds(&self) -> LeaseDurationBounds`, `const fn retention_bounds(&self) -> RetentionBounds`, `const fn call_deadline_millis(&self) -> u64`, and `const fn max_scan_batch_records(&self) -> u16`.
//! - Distinct pre-fold configuration refusal error (separate from `IdempotencyStoreError`, `RedbIdempotencyStoreError`, composition refusals, and runtime value refusals):
//!   - `RedbSettingsAdmissionError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `From<IdempotencyStoreDeclarationError>`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc`, zero raw secrets, and zero vendor `redb` or `serde_json` types; `std::error::Error::source` returns `Some(source)` solely on `Declaration(source)`):
//!     - `Declaration(IdempotencyStoreDeclarationError)` — propagates upstream `IdempotencyNamespace`, `IdempotencyRecordTableKind`, `IdempotencyStoreOperationKind`, `LeaseDurationBounds`, `RetentionBounds`, `RetentionAndLeasePolicy`, or `IdempotencyStorePlanParams` refusal intact.
//!     - `DocumentNotObject { actual_kind: JsonValueKind }` — top-level JSON payload is not a JSON object.
//!     - `ObjectKeyCountExceedsMaximum { actual_keys: usize, max_keys: usize }` — top-level JSON object holds more than `MAX_SETTINGS_OBJECT_KEYS` keys.
//!     - `UnknownSettingKey { unrecognized_key: String }` — top-level JSON object contains a key outside `RedbSettingKey::ALL`.
//!     - `MissingRequiredSetting { key: RedbSettingKey }` — required least-authority scope key (`Namespace`, `AdmittedTables`, or `AdmittedOperations`) is absent.
//!     - `InvalidFieldType { key: RedbSettingKey, expected_kind: ExpectedJsonValueKind, actual_kind: JsonValueKind }` — setting key's JSON value (or an element of `AdmittedTables` / `AdmittedOperations`) does not match its required JSON value kind (`Text` for `Namespace` or a non-string element inside `AdmittedTables` / `AdmittedOperations`, `TextArray` for a non-array `AdmittedTables` / `AdmittedOperations`, and `UnsignedInteger` for millisecond or scan-batch settings, including negative, fractional, or out-of-`u64` numbers).
//!     - `ArrayLengthExceedsMaximum { key: RedbSettingKey, actual_entries: usize, max_entries: usize }` — `AdmittedTables` exceeds `MAX_ADMITTED_TABLES_ENTRIES` or `AdmittedOperations` exceeds `MAX_ADMITTED_OPERATIONS_ENTRIES`.
//!     - `DuplicateTableEntry { table_kind: IdempotencyRecordTableKind }` — `AdmittedTables` repeats a canonical `IdempotencyRecordTableKind` spelling.
//!     - `DuplicateOperationEntry { operation_kind: IdempotencyStoreOperationKind }` — `AdmittedOperations` repeats a canonical `IdempotencyStoreOperationKind` spelling.
//!     - `CallDeadlineOutOfBounds { min_millis: u64, max_millis: u64, actual_millis: u64 }` — `call_deadline_millis` lies outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`.
//!     - `ScanBatchOutOfBounds { min_records: u16, max_records: u16, actual_records: u64 }` — `max_scan_batch_records` lies outside `MIN_SCAN_BATCH_RECORDS..=MAX_SCAN_BATCH_RECORDS`.
//! - Primary standalone four-slot validating function and named type aliases:
//!   - `RedbSettingKeyAdmissionReturn = Result<RedbSettingKey, RedbSettingsAdmissionError>`, `RedbIdempotencyStoreSettingsReturn = Result<RedbIdempotencyStoreSettings, RedbSettingsAdmissionError>`, `AdmitRedbIdempotencyStoreSettingsReturn = Result<RedbIdempotencyStoreSettings, RedbSettingsAdmissionError>`.
//!   - `AdmitRedbIdempotencyStoreSettingsDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless because pre-fold settings admission uses zero runtime collaborators) and `AdmitRedbIdempotencyStoreSettingsParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless because all configuration values arrive inside the untrusted `serde_json::Value` payload).
//!   - `AdmitRedbIdempotencyStoreSettingsFn = fn(&AdmitRedbIdempotencyStoreSettingsDeps, AdmitRedbIdempotencyStoreSettingsParams, serde_json::Value) -> AdmitRedbIdempotencyStoreSettingsReturn`, implemented by `pub fn admit_redb_idempotency_store_settings(deps: &AdmitRedbIdempotencyStoreSettingsDeps, params: AdmitRedbIdempotencyStoreSettingsParams, payload: serde_json::Value) -> AdmitRedbIdempotencyStoreSettingsReturn`.
//!   - Emits secret-free direct `tracing` adapter events only (zero durations or timers) naming `IdempotencyStoreIdentifier::Redb.name()` and the governing `RedbSettingKey::name()` whenever a declared intake or operational bound is reached, without logging untrusted raw strings or secrets, verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` against `"adapter_idempotency_store_redb::settings"` with bounded `max_records` and zero local subscriber, harness, lock, or warm-up.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` and coverage-guided fuzzing (`fuzz/Cargo.toml`, `fuzz/fuzz_targets/settings.rs`):
//!   - Owned-object builders: `AdmitRedbIdempotencyStoreSettingsDepsOverrides` (`build_admit_redb_idempotency_store_settings_deps`), `AdmitRedbIdempotencyStoreSettingsParamsOverrides` (`build_admit_redb_idempotency_store_settings_params`), `RedbIdempotencyStoreSettingsConstructorParamsOverrides` + `RedbIdempotencyStoreSettingsOverrides` alias (`build_redb_idempotency_store_settings_constructor_params`, `build_redb_idempotency_store_settings`), and `RedbSettingsJsonDocumentOverrides` (`build_redb_settings_json_document`).
//!   - Multi-sample seeded `proptest` valid and malformed generators: `arb_redb_idempotency_store_settings`, `arb_valid_redb_settings_json_document` (covering explicit values and omitted shipped-default subsets across all valid table/operation sets), and `arb_malformed_redb_settings_json_document` (covering every refusal arm, seeding `fuzz/fuzz_targets/settings.rs` with shrinking and persisted unit-test regression fixtures replayed before new seeded cases).
//!
//! Branches (`RedbSettingKey::name`, `RedbSettingKey::try_from_name`, `JsonValueKind::name`, and `ExpectedJsonValueKind::name`):
//! - `BRANCH-SETTING-KEY-SPELLING`: Condition: any closed variant of `RedbSettingKey`, `JsonValueKind`, or `ExpectedJsonValueKind` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns the variant's distinct `&'static str` spelling.
//! - `BRANCH-SETTING-KEY-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in `RedbSettingKey::ALL` (`TryFrom<&str>` delegates to `try_from_name`).
//!   Decision: total spelling comparison locates the unique closed `RedbSettingKey` variant owning `name`. Dependency: `RedbSettingKey::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-SETTING-KEY-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in `RedbSettingKey::ALL`.
//!   Decision: spelling scan exhausts `RedbSettingKey::ALL` without a match and fails closed. Dependency: `RedbSettingKey::name`.
//!   Outcome: returns `Err(RedbSettingsAdmissionError::UnknownSettingKey { unrecognized_key: name.to_owned() })`.
//!
//! Branches (`RedbIdempotencyStoreSettings::try_new` and accessors `member_identifier`, `plan_params`, `lease_duration_bounds`, `retention_bounds`, `call_deadline_millis`, `max_scan_batch_records`):
//! - `BRANCH-SETTINGS-TRY-NEW-TIMING-POLICY-OUT-OF-BOUNDS`: Condition: `params.default_timing_policy.validate_against_bounds(params.lease_duration_bounds, params.retention_bounds)` returns `Err(declaration_error)`.
//!   Decision: rejects default lease or retention duration outside the declared `lease_duration_bounds` or `retention_bounds` window before constructing plan parameters. Dependency: `RetentionAndLeasePolicy::validate_against_bounds`.
//!   Outcome: returns `Err(RedbSettingsAdmissionError::Declaration(declaration_error))`.
//! - `BRANCH-SETTINGS-TRY-NEW-CALL-DEADLINE-OUT-OF-BOUNDS@v2`: Condition: `default_timing_policy` satisfies `lease_duration_bounds` and `retention_bounds`, and `params.call_deadline_millis < MIN_CALL_DEADLINE_MILLIS` or `params.call_deadline_millis > MAX_CALL_DEADLINE_MILLIS`.
//!   Decision: refuses operational call deadline outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS` and emits a secret-free `tracing` bound-reached event naming `RedbSettingKey::CallDeadlineMillis.name()`. Dependency: `RetentionAndLeasePolicy::validate_against_bounds` and `tracing`.
//!   Outcome: returns `Err(RedbSettingsAdmissionError::CallDeadlineOutOfBounds { min_millis: MIN_CALL_DEADLINE_MILLIS, max_millis: MAX_CALL_DEADLINE_MILLIS, actual_millis: params.call_deadline_millis })`.
//! - `BRANCH-SETTINGS-TRY-NEW-SCAN-BATCH-OUT-OF-BOUNDS@v2`: Condition: timing policy and `call_deadline_millis` are valid, and `params.max_scan_batch_records < MIN_SCAN_BATCH_RECORDS` or `params.max_scan_batch_records > MAX_SCAN_BATCH_RECORDS`.
//!   Decision: refuses scan batch size outside `MIN_SCAN_BATCH_RECORDS..=MAX_SCAN_BATCH_RECORDS` and emits a secret-free `tracing` bound-reached event naming `RedbSettingKey::MaxScanBatchRecords.name()`. Dependency: `RetentionAndLeasePolicy::validate_against_bounds` and `tracing`.
//!   Outcome: returns `Err(RedbSettingsAdmissionError::ScanBatchOutOfBounds { min_records: MIN_SCAN_BATCH_RECORDS, max_records: MAX_SCAN_BATCH_RECORDS, actual_records: u64::from(params.max_scan_batch_records) })`.
//! - `BRANCH-SETTINGS-TRY-NEW-PLAN-PARAMS-INVALID`: Condition: timing policy, `call_deadline_millis`, and `max_scan_batch_records` are valid, and `IdempotencyStorePlanParams::try_new` returns `Err(declaration_error)` (empty `admitted_tables` or `admitted_operations`, or an admitted operation whose `fixed_table_kind()` is absent from `admitted_tables`).
//!   Decision: refuses empty or table-inconsistent holder capability sets by propagating the port declaration error unchanged. Dependency: `RetentionAndLeasePolicy::validate_against_bounds` and `IdempotencyStorePlanParams::try_new`.
//!   Outcome: returns `Err(RedbSettingsAdmissionError::Declaration(declaration_error))`.
//! - `BRANCH-SETTINGS-TRY-NEW-VALID-AND-ACCESSORS`: Condition: timing policy satisfies declared bounds, `call_deadline_millis` lies in `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`, `max_scan_batch_records` lies in `MIN_SCAN_BATCH_RECORDS..=MAX_SCAN_BATCH_RECORDS`, and `IdempotencyStorePlanParams::try_new` returns `Ok(plan_params)`.
//!   Decision: constructs validated `RedbIdempotencyStoreSettings` storing `plan_params`, `lease_duration_bounds`, `retention_bounds`, `call_deadline_millis`, and `max_scan_batch_records`; `member_identifier` always returns `IdempotencyStoreIdentifier::Redb` and field accessors return each admitted setting verbatim. Dependency: `RetentionAndLeasePolicy::validate_against_bounds` and `IdempotencyStorePlanParams::try_new`.
//!   Outcome: returns `Ok(RedbIdempotencyStoreSettings)` (and each accessor returns its stored value or `IdempotencyStoreIdentifier::Redb`).
//!
//! Branches (`admit_redb_idempotency_store_settings`):
//! - `BRANCH-ADMIT-DOCUMENT-NOT-OBJECT`: Condition: `payload` is `serde_json::Value::Null`, `Bool`, `Number`, `String`, or `Array` rather than `Object`.
//!   Decision: classifies `payload` into `JsonValueKind` and fails closed before inspecting any setting key. Dependency: none.
//!   Outcome: returns `Err(RedbSettingsAdmissionError::DocumentNotObject { actual_kind })`.
//! - `BRANCH-ADMIT-OBJECT-KEY-COUNT-EXCEEDS-MAXIMUM@v2`: Condition: `payload` is `serde_json::Value::Object(map)` and `map.len() > MAX_SETTINGS_OBJECT_KEYS`.
//!   Decision: rejects oversized JSON object before per-key validation and emits a secret-free `tracing` bound-reached event naming `IdempotencyStoreIdentifier::Redb.name()`. Dependency: `tracing`.
//!   Outcome: returns `Err(RedbSettingsAdmissionError::ObjectKeyCountExceedsMaximum { actual_keys: map.len(), max_keys: MAX_SETTINGS_OBJECT_KEYS })`.
//! - `BRANCH-ADMIT-UNKNOWN-SETTING-KEY`: Condition: `payload` is a JSON object with `map.len() <= MAX_SETTINGS_OBJECT_KEYS`, and at least one key in `map` fails `RedbSettingKey::try_from_name`.
//!   Decision: scans keys in `serde_json::Map` order via `RedbSettingKey::try_from_name` and refuses the unrecognized key closed. Dependency: `RedbSettingKey::try_from_name`.
//!   Outcome: returns `Err(RedbSettingsAdmissionError::UnknownSettingKey { unrecognized_key })`.
//! - `BRANCH-ADMIT-MISSING-REQUIRED-SETTING`: Condition: `payload` is a known-key JSON object omitting `namespace`, `admitted_tables`, or `admitted_operations`.
//!   Decision: checks required least-authority holder-scope keys in declaration order (`Namespace`, `AdmittedTables`, `AdmittedOperations`) and refuses absence without supplying a default authority scope. Dependency: `RedbSettingKey::name`.
//!   Outcome: returns `Err(RedbSettingsAdmissionError::MissingRequiredSetting { key })`.
//! - `BRANCH-ADMIT-INVALID-FIELD-TYPE`: Condition: a present setting key holds a JSON value whose kind disagrees with its declared `ExpectedJsonValueKind` (`Text` for non-string `namespace`, `TextArray` for non-array `admitted_tables` or `admitted_operations`, `Text` for a non-string element inside `admitted_tables` or `admitted_operations`, or `UnsignedInteger` for non-`u64` values including negative, fractional, or exceeding-`u64::MAX` numbers on millisecond or scan-batch settings).
//!   Decision: classifies the offending JSON value (or offending array element) into `JsonValueKind` and refuses the type mismatch with its exact `ExpectedJsonValueKind` before downstream domain admission. Dependency: `serde_json::Value::as_str`, `serde_json::Value::as_array`, and `serde_json::Value::as_u64`.
//!   Outcome: returns `Err(RedbSettingsAdmissionError::InvalidFieldType { key, expected_kind, actual_kind })`.
//! - `BRANCH-ADMIT-ARRAY-LENGTH-EXCEEDS-MAXIMUM@v2`: Condition: `admitted_tables` is a JSON array with length exceeding `MAX_ADMITTED_TABLES_ENTRIES`, or `admitted_operations` is a JSON array with length exceeding `MAX_ADMITTED_OPERATIONS_ENTRIES`.
//!   Decision: refuses oversized capability array before element admission and emits a secret-free `tracing` bound-reached event naming `key.name()`. Dependency: `tracing`.
//!   Outcome: returns `Err(RedbSettingsAdmissionError::ArrayLengthExceedsMaximum { key, actual_entries, max_entries })`.
//! - `BRANCH-ADMIT-DUPLICATE-TABLE-OR-OPERATION`: Condition: `admitted_tables` or `admitted_operations` contains bounded valid canonical spellings where a table or operation identifier repeats.
//!   Decision: detects repeat membership on `BTreeSet::insert` after `IdempotencyRecordTableKind::try_from_name` or `IdempotencyStoreOperationKind::try_from_name` and refuses duplicate configuration entries. Dependency: `IdempotencyRecordTableKind::try_from_name`, `IdempotencyStoreOperationKind::try_from_name`, and `BTreeSet::insert`.
//!   Outcome: returns `Err(RedbSettingsAdmissionError::DuplicateTableEntry { table_kind })` or `Err(RedbSettingsAdmissionError::DuplicateOperationEntry { operation_kind })`.
//! - `BRANCH-ADMIT-DECLARATION-VALIDATION-REFUSED`: Condition: JSON structure and types are valid, and any upstream port constructor (`IdempotencyNamespace::try_new`, `IdempotencyRecordTableKind::try_from_name`, `IdempotencyStoreOperationKind::try_from_name`, `LeaseDurationBounds::try_new`, `RetentionBounds::try_new`, `RetentionAndLeasePolicy::try_new`) or delegated `RedbIdempotencyStoreSettings::try_new` check (`RetentionAndLeasePolicy::validate_against_bounds` or `IdempotencyStorePlanParams::try_new`) returns `Err(declaration_error)`.
//!   Decision: propagates the port declaration error unchanged inside the pre-fold configuration refusal type. Dependency: `IdempotencyNamespace::try_new`, `IdempotencyRecordTableKind::try_from_name`, `IdempotencyStoreOperationKind::try_from_name`, `LeaseDurationBounds::try_new`, `RetentionBounds::try_new`, `RetentionAndLeasePolicy::try_new`, and `RedbIdempotencyStoreSettings::try_new`.
//!   Outcome: returns `Err(RedbSettingsAdmissionError::Declaration(declaration_error))`.
//! - `BRANCH-ADMIT-OPERATIONAL-BOUND-REFUSED@v2`: Condition: holder scope and timing bounds parse cleanly, and `call_deadline_millis` lies outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS` or `max_scan_batch_records` (`u64`) lies outside `u64::from(MIN_SCAN_BATCH_RECORDS)..=u64::from(MAX_SCAN_BATCH_RECORDS)` prior to `u16::try_from` narrowing.
//!   Decision: refuses out-of-bounds operational call deadline or scan batch size and emits a secret-free `tracing` bound-reached event naming `RedbSettingKey::CallDeadlineMillis.name()` or `RedbSettingKey::MaxScanBatchRecords.name()`. Dependency: `RedbIdempotencyStoreSettings::try_new` and `tracing`.
//!   Outcome: returns `Err(RedbSettingsAdmissionError::CallDeadlineOutOfBounds { .. })` or `Err(RedbSettingsAdmissionError::ScanBatchOutOfBounds { .. })`.
//! - `BRANCH-ADMIT-DEFAULTS-AND-EXPLICIT-SETTINGS-VALID`: Condition: `payload` is a valid known-key JSON object providing `namespace`, `admitted_tables`, and `admitted_operations` plus any subset of optional timing, call-deadline, and scan-batch keys whose explicit values and shipped defaults (`DEFAULT_MIN_LEASE_DURATION_MILLIS`, `DEFAULT_MAX_LEASE_DURATION_MILLIS`, `DEFAULT_MIN_RETENTION_DURATION_MILLIS`, `DEFAULT_MAX_RETENTION_DURATION_MILLIS`, `DEFAULT_LEASE_DURATION_MILLIS`, `DEFAULT_RETENTION_DURATION_MILLIS`, `DEFAULT_CALL_DEADLINE_MILLIS`, `DEFAULT_SCAN_BATCH_RECORDS`) all satisfy declared bounds and table-operation consistency.
//!   Decision: narrows the JSON object into `RedbIdempotencyStoreSettingsConstructorParams` using `u16::try_from` for `max_scan_batch_records` and delegates final invariant construction to `RedbIdempotencyStoreSettings::try_new`. Dependency: `IdempotencyNamespace::try_new`, `IdempotencyRecordTableKind::try_from_name`, `IdempotencyStoreOperationKind::try_from_name`, `LeaseDurationBounds::try_new`, `RetentionBounds::try_new`, `RetentionAndLeasePolicy::try_new`, `u16::try_from`, and `RedbIdempotencyStoreSettings::try_new`.
//!   Outcome: returns `Ok(RedbIdempotencyStoreSettings)`.
//!
//! Branches (canonical closed-set and ordered-record ordering across `RedbSettingKey`, `JsonValueKind`, `ExpectedJsonValueKind`, and `RedbIdempotencyStoreSettings`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set identifiers (`RedbSettingKey::ALL`, `JsonValueKind::ALL`, `ExpectedJsonValueKind::ALL`) and ordered settings records (`RedbIdempotencyStoreSettings`) are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed-set enum strictly in declaration order matching its `ALL` slice and orders `RedbIdempotencyStoreSettings` lexicographically by its declared fields. Dependency: `Ord::cmp`.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice and single-field variation strictly ascending.

use std::collections::BTreeSet;

use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyNamespaceConstructorParams, IdempotencyRecordTableKind,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, LeaseDurationBounds,
    LeaseDurationBoundsConstructorParams, RetentionAndLeasePolicy,
    RetentionAndLeasePolicyConstructorParams, RetentionBounds, RetentionBoundsConstructorParams,
};

mod impls;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_corpus;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_malformed;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admit;
#[cfg(test)]
mod test_admit_domain;
#[cfg(test)]
mod test_proptest;
#[cfg(test)]
mod test_try_new;

pub use self::interface::{
    AdmitRedbIdempotencyStoreSettingsDeps, AdmitRedbIdempotencyStoreSettingsFn,
    AdmitRedbIdempotencyStoreSettingsParams, AdmitRedbIdempotencyStoreSettingsReturn,
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_LEASE_DURATION_MILLIS, DEFAULT_MAX_LEASE_DURATION_MILLIS,
    DEFAULT_MAX_RETENTION_DURATION_MILLIS, DEFAULT_MIN_LEASE_DURATION_MILLIS,
    DEFAULT_MIN_RETENTION_DURATION_MILLIS, DEFAULT_RETENTION_DURATION_MILLIS,
    DEFAULT_SCAN_BATCH_RECORDS, ExpectedJsonValueKind, JsonValueKind,
    MAX_ADMITTED_OPERATIONS_ENTRIES, MAX_ADMITTED_TABLES_ENTRIES, MAX_CALL_DEADLINE_MILLIS,
    MAX_SETTINGS_OBJECT_KEYS, MIN_CALL_DEADLINE_MILLIS, MIN_SCAN_BATCH_RECORDS,
    RedbIdempotencyStoreSettings, RedbIdempotencyStoreSettingsConstructorParams,
    RedbIdempotencyStoreSettingsReturn, RedbSettingKey, RedbSettingKeyAdmissionReturn,
    RedbSettingsAdmissionError,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AdmitRedbIdempotencyStoreSettingsDepsOverrides,
    AdmitRedbIdempotencyStoreSettingsParamsOverrides,
    RedbIdempotencyStoreSettingsConstructorParamsOverrides, RedbIdempotencyStoreSettingsOverrides,
    RedbSettingsJsonDocumentCorruptions, RedbSettingsJsonDocumentOverrides,
    build_admit_redb_idempotency_store_settings_deps,
    build_admit_redb_idempotency_store_settings_params, build_redb_idempotency_store_settings,
    build_redb_idempotency_store_settings_constructor_params, build_redb_settings_json_document,
    invalidate_redb_settings_json_document, mock_admit_redb_idempotency_store_settings,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_corpus::{
    RedbSettingsFuzzSeedCorpus, RedbSettingsFuzzSeedEntry, build_redb_settings_fuzz_seed_corpus,
    persisted_malformed_redb_settings_regression_documents,
    persisted_valid_redb_settings_regression_documents,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    arb_redb_idempotency_store_settings, arb_valid_redb_settings_json_document,
    settings_proptest_config,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest_malformed::arb_malformed_redb_settings_json_document;

fn classify_json_value(value: &serde_json::Value) -> JsonValueKind {
    match value {
        serde_json::Value::Null => JsonValueKind::Null,
        serde_json::Value::Bool(_) => JsonValueKind::Boolean,
        serde_json::Value::Number(_) => JsonValueKind::Number,
        serde_json::Value::String(_) => JsonValueKind::Text,
        serde_json::Value::Array(_) => JsonValueKind::Array,
        serde_json::Value::Object(_) => JsonValueKind::Object,
    }
}

fn narrow_required_text(
    map: &serde_json::Map<String, serde_json::Value>,
    key: RedbSettingKey,
) -> Result<&str, RedbSettingsAdmissionError> {
    let Some(value) = map.get(key.name()) else {
        return Err(RedbSettingsAdmissionError::MissingRequiredSetting { key });
    };
    value
        .as_str()
        .ok_or_else(|| RedbSettingsAdmissionError::InvalidFieldType {
            key,
            expected_kind: ExpectedJsonValueKind::Text,
            actual_kind: classify_json_value(value),
        })
}

fn narrow_required_text_array(
    map: &serde_json::Map<String, serde_json::Value>,
    key: RedbSettingKey,
    max_entries: usize,
) -> Result<Vec<&str>, RedbSettingsAdmissionError> {
    let Some(value) = map.get(key.name()) else {
        return Err(RedbSettingsAdmissionError::MissingRequiredSetting { key });
    };
    let Some(entries) = value.as_array() else {
        return Err(RedbSettingsAdmissionError::InvalidFieldType {
            key,
            expected_kind: ExpectedJsonValueKind::TextArray,
            actual_kind: classify_json_value(value),
        });
    };
    if entries.len() > max_entries {
        tracing::warn!(
            member_id = IdempotencyStoreIdentifier::Redb.name(),
            setting = key.name(),
            actual_entries = entries.len(),
            max_entries,
            "redb idempotency store capability array length ceiling reached"
        );
        return Err(RedbSettingsAdmissionError::ArrayLengthExceedsMaximum {
            key,
            actual_entries: entries.len(),
            max_entries,
        });
    }
    let mut texts = Vec::with_capacity(entries.len());
    for element in entries {
        let Some(text) = element.as_str() else {
            return Err(RedbSettingsAdmissionError::InvalidFieldType {
                key,
                expected_kind: ExpectedJsonValueKind::Text,
                actual_kind: classify_json_value(element),
            });
        };
        texts.push(text);
    }
    Ok(texts)
}

fn narrow_optional_u64(
    map: &serde_json::Map<String, serde_json::Value>,
    key: RedbSettingKey,
    default_value: u64,
) -> Result<u64, RedbSettingsAdmissionError> {
    let Some(value) = map.get(key.name()) else {
        return Ok(default_value);
    };
    value
        .as_u64()
        .ok_or_else(|| RedbSettingsAdmissionError::InvalidFieldType {
            key,
            expected_kind: ExpectedJsonValueKind::UnsignedInteger,
            actual_kind: classify_json_value(value),
        })
}

fn narrow_optional_u64_fields<const N: usize>(
    map: &serde_json::Map<String, serde_json::Value>,
    specs: [(RedbSettingKey, u64); N],
) -> Result<[u64; N], RedbSettingsAdmissionError> {
    let mut values = [0_u64; N];
    for (slot, (key, default_value)) in values.iter_mut().zip(specs) {
        *slot = narrow_optional_u64(map, key, default_value)?;
    }
    Ok(values)
}

/// Narrows an untrusted [`serde_json::Value`] configuration document into validated holder-scoped [`RedbIdempotencyStoreSettings`] for [`IdempotencyStoreIdentifier::Redb`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-ADMIT-DEFAULTS-AND-EXPLICIT-SETTINGS-VALID, BRANCH-ADMIT-MISSING-REQUIRED-SETTING, BRANCH-ADMIT-OPERATIONAL-BOUND-REFUSED@v2
/// // Contract: admit_redb_idempotency_store_settings applies shipped defaults for omitted operational keys, refuses missing required authority keys, and refuses out-of-bounds operational settings.
/// // Arrange: fieldless deps and params, a minimal valid JSON document, a document omitting namespace, and a document with call_deadline_millis below MIN_CALL_DEADLINE_MILLIS.
/// // Act: invoke admit_redb_idempotency_store_settings on all three documents.
/// // Assert: minimal valid document admits shipped defaults, missing namespace fails with MissingRequiredSetting, and low call deadline fails with CallDeadlineOutOfBounds.
/// use adapter_idempotency_store_redb::settings::{
///     AdmitRedbIdempotencyStoreSettingsDeps, AdmitRedbIdempotencyStoreSettingsParams,
///     DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_SCAN_BATCH_RECORDS, MAX_CALL_DEADLINE_MILLIS,
///     MIN_CALL_DEADLINE_MILLIS, RedbSettingKey, RedbSettingsAdmissionError,
///     admit_redb_idempotency_store_settings,
/// };
/// use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
///
/// // Arrange
/// let deps = AdmitRedbIdempotencyStoreSettingsDeps {};
/// let params = AdmitRedbIdempotencyStoreSettingsParams {};
/// let minimal_valid = serde_json::json!({
///     "namespace": "surface.holder.stage",
///     "admitted_tables": ["stage_leases_and_outcomes"],
///     "admitted_operations": ["acquire_stage_lease"]
/// });
/// let missing_namespace = serde_json::json!({
///     "admitted_tables": ["stage_leases_and_outcomes"],
///     "admitted_operations": ["acquire_stage_lease"]
/// });
/// let low_deadline = serde_json::json!({
///     "namespace": "surface.holder.stage",
///     "admitted_tables": ["stage_leases_and_outcomes"],
///     "admitted_operations": ["acquire_stage_lease"],
///     "call_deadline_millis": 50
/// });
///
/// // Act
/// let admitted = admit_redb_idempotency_store_settings(&deps, params, minimal_valid)?;
/// let missing_err = admit_redb_idempotency_store_settings(&deps, params, missing_namespace);
/// let deadline_err = admit_redb_idempotency_store_settings(&deps, params, low_deadline);
///
/// // Assert
/// assert_eq!(admitted.member_identifier(), IdempotencyStoreIdentifier::Redb);
/// assert_eq!(admitted.call_deadline_millis(), DEFAULT_CALL_DEADLINE_MILLIS);
/// assert_eq!(admitted.max_scan_batch_records(), DEFAULT_SCAN_BATCH_RECORDS);
/// assert_eq!(
///     missing_err,
///     Err(RedbSettingsAdmissionError::MissingRequiredSetting {
///         key: RedbSettingKey::Namespace,
///     })
/// );
/// assert_eq!(
///     deadline_err,
///     Err(RedbSettingsAdmissionError::CallDeadlineOutOfBounds {
///         min_millis: MIN_CALL_DEADLINE_MILLIS,
///         max_millis: MAX_CALL_DEADLINE_MILLIS,
///         actual_millis: 50,
///     })
/// );
/// # Ok::<(), RedbSettingsAdmissionError>(())
/// ```
pub fn admit_redb_idempotency_store_settings(
    deps: &AdmitRedbIdempotencyStoreSettingsDeps,
    params: AdmitRedbIdempotencyStoreSettingsParams,
    payload: serde_json::Value,
) -> AdmitRedbIdempotencyStoreSettingsReturn {
    let AdmitRedbIdempotencyStoreSettingsDeps {} = *deps;
    let AdmitRedbIdempotencyStoreSettingsParams {} = params;

    let serde_json::Value::Object(map) = payload else {
        return Err(RedbSettingsAdmissionError::DocumentNotObject {
            actual_kind: classify_json_value(&payload),
        });
    };

    if map.len() > MAX_SETTINGS_OBJECT_KEYS {
        tracing::warn!(
            member_id = IdempotencyStoreIdentifier::Redb.name(),
            actual_keys = map.len(),
            max_keys = MAX_SETTINGS_OBJECT_KEYS,
            "redb idempotency store settings object key ceiling reached"
        );
        return Err(RedbSettingsAdmissionError::ObjectKeyCountExceedsMaximum {
            actual_keys: map.len(),
            max_keys: MAX_SETTINGS_OBJECT_KEYS,
        });
    }

    for key in map.keys() {
        let _recognized = RedbSettingKey::try_from_name(key)?;
    }

    for required_key in [
        RedbSettingKey::Namespace,
        RedbSettingKey::AdmittedTables,
        RedbSettingKey::AdmittedOperations,
    ] {
        if !map.contains_key(required_key.name()) {
            return Err(RedbSettingsAdmissionError::MissingRequiredSetting { key: required_key });
        }
    }

    let namespace_raw = narrow_required_text(&map, RedbSettingKey::Namespace)?;
    let admitted_tables_raw = narrow_required_text_array(
        &map,
        RedbSettingKey::AdmittedTables,
        MAX_ADMITTED_TABLES_ENTRIES,
    )?;
    let admitted_operations_raw = narrow_required_text_array(
        &map,
        RedbSettingKey::AdmittedOperations,
        MAX_ADMITTED_OPERATIONS_ENTRIES,
    )?;
    let [
        min_lease_duration_millis,
        max_lease_duration_millis,
        min_retention_duration_millis,
        max_retention_duration_millis,
        default_lease_duration_millis,
        default_retention_duration_millis,
        call_deadline_millis,
        max_scan_batch_records,
    ] = narrow_optional_u64_fields(
        &map,
        [
            (
                RedbSettingKey::MinLeaseDurationMillis,
                DEFAULT_MIN_LEASE_DURATION_MILLIS,
            ),
            (
                RedbSettingKey::MaxLeaseDurationMillis,
                DEFAULT_MAX_LEASE_DURATION_MILLIS,
            ),
            (
                RedbSettingKey::MinRetentionDurationMillis,
                DEFAULT_MIN_RETENTION_DURATION_MILLIS,
            ),
            (
                RedbSettingKey::MaxRetentionDurationMillis,
                DEFAULT_MAX_RETENTION_DURATION_MILLIS,
            ),
            (
                RedbSettingKey::DefaultLeaseDurationMillis,
                DEFAULT_LEASE_DURATION_MILLIS,
            ),
            (
                RedbSettingKey::DefaultRetentionDurationMillis,
                DEFAULT_RETENTION_DURATION_MILLIS,
            ),
            (
                RedbSettingKey::CallDeadlineMillis,
                DEFAULT_CALL_DEADLINE_MILLIS,
            ),
            (
                RedbSettingKey::MaxScanBatchRecords,
                u64::from(DEFAULT_SCAN_BATCH_RECORDS),
            ),
        ],
    )?;

    let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
        namespace: namespace_raw.to_owned(),
    })?;

    let mut admitted_tables = BTreeSet::new();
    for entry in admitted_tables_raw {
        let table_kind = IdempotencyRecordTableKind::try_from_name(entry)?;
        if !admitted_tables.insert(table_kind) {
            return Err(RedbSettingsAdmissionError::DuplicateTableEntry { table_kind });
        }
    }

    let mut admitted_operations = BTreeSet::new();
    for entry in admitted_operations_raw {
        let operation_kind = IdempotencyStoreOperationKind::try_from_name(entry)?;
        if !admitted_operations.insert(operation_kind) {
            return Err(RedbSettingsAdmissionError::DuplicateOperationEntry { operation_kind });
        }
    }

    let lease_duration_bounds =
        LeaseDurationBounds::try_new(LeaseDurationBoundsConstructorParams {
            min_millis: min_lease_duration_millis,
            max_millis: max_lease_duration_millis,
        })?;
    let retention_bounds = RetentionBounds::try_new(RetentionBoundsConstructorParams {
        min_millis: min_retention_duration_millis,
        max_millis: max_retention_duration_millis,
    })?;
    let default_timing_policy =
        RetentionAndLeasePolicy::try_new(RetentionAndLeasePolicyConstructorParams {
            lease_duration_millis: default_lease_duration_millis,
            retention_duration_millis: default_retention_duration_millis,
        })?;

    RedbIdempotencyStoreSettings::try_new_inner(self::impls::SettingsConstructionInput {
        namespace,
        admitted_tables,
        admitted_operations,
        lease_duration_bounds,
        retention_bounds,
        default_timing_policy,
        call_deadline_millis,
        max_scan_batch_records,
    })
}
