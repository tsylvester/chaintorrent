//! Pre-fold operational settings admission for the owned local ciphertext and sidecar seed-host adapter (`SeedHostIdentifier::Owned`) over [`seed_host_port::declaration`].
//!
//! Cross-references:
//! - [`seed_host_port::declaration`]
//!
//! This leaf adapter folder narrows untrusted `serde_json::Value` configuration documents into a validated `OwnedSeedHostSettings` value before the composition-root fold and post-fold adapter construction.
//! It enforces explicit pre-admission JSON structural ceilings, strict versioned-schema and unknown-key rejection, holder-scoped least-authority containment against `SeedHostAuthorityScope` from [`seed_host_port::declaration`], separate ciphertext store root and quota/eviction bounds (`SW-05@v2`), active upload/download bandwidth and idle-CPU limits (`RO-07`), seeding schedule windows and battery/metered pause flags (`ST-06`), and call-deadline bounds, returning a distinct pre-fold configuration refusal (`OwnedSeedHostSettingsError`) separate from runtime family and member errors.
//! Settings hold zero secret material, zero production `Default` derives, and zero ambient OS path fabrication: declared operational defaults apply strictly inside `admit_owned_seed_host_settings`, while `ciphertext_store_root` is required from the configuration document resolved by the composition root.
//!
//! Requirements:
//! - `XA-01`
//! - `SW-05@v2`
//! - `ST-06`
//! - `RO-07`
//!
//! Architectural surface and owned types:
//! - Pre-admission intake ceilings and operational bound/default constants:
//!   - `MAX_SETTINGS_JSON_DEPTH` (`8_usize`, bounding untrusted JSON nesting depth prior to field decoding so deeply nested documents cannot exhaust stack space).
//!   - `MAX_SETTINGS_JSON_NODES` (`256_usize`, bounding total JSON values visited across objects and arrays prior to field decoding so adversarial payloads fail closed in bounded work).
//!   - `MAX_SETTINGS_STRING_BYTES` (`4_096_usize`, bounding any individual JSON string value and `CiphertextStoreRoot` byte length so oversized path or spelling strings fail closed before allocation).
//!   - `MAX_SETTINGS_ARRAY_LEN` (`64_usize`, bounding any JSON array visited during pre-admission traversal).
//!   - `MIN_BANDWIDTH_BYTES_PER_SEC` (`1_024_u64`, `1 KiB/s`, preventing zero or sub-KiB ceilings that alias pause mode) and `MAX_BANDWIDTH_BYTES_PER_SEC` (`10_737_418_240_u64`, `10 GiB/s`, keeping token-bucket rate arithmetic free of `u64` overflow).
//!   - `MIN_IDLE_CPU_PERCENT` (`1_u8`) and `MAX_IDLE_CPU_PERCENT` (`100_u8`, bounding active `RO-07` idle-CPU throttling percentages).
//!   - `MINUTES_PER_DAY` (`1_440_u16`) and `MAX_SCHEDULE_WINDOWS` (`14_usize`, bounding UTC seeding schedule windows to at most two intervals per day of the week).
//!   - `MIN_CALL_DEADLINE_MILLIS` (`100_u64`), `MAX_CALL_DEADLINE_MILLIS` (`300_000_u64`), and `DEFAULT_CALL_DEADLINE_MILLIS` (`30_000_u64`, bounding per-call adapter deadlines).
//!   - `DEFAULT_PAUSE_ON_BATTERY` (`true`) and `DEFAULT_PAUSE_ON_METERED_CONNECTION` (`true`, matching the catalogue defaults so background seeding pauses on battery and metered networks unless explicitly overridden).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`; zero production `Default` derives), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total canonical lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved outside `ALL` so zero-initialized bytes fail closed), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its public named two-arm admission return alias (`Result<<Identifier>, OwnedSeedHostSettingsError>`):
//!   - `OwnedSeedHostSettingsDomain` (`OwnedSeedHostSettingsDomainAdmissionReturn`; `Domain`, `SchemaVersion`, `Field`, `ScheduleDay`, `BandwidthLimitMode`, `IdleCpuLimitMode`, spellings `"domain"`, `"schema_version"`, `"field"`, `"schedule_day"`, `"bandwidth_limit_mode"`, `"idle_cpu_limit_mode"`, wire codes `1_u8..=6_u8`, typing unknown-spelling and unknown-wire-code refusals without carrying closed-set domain names as text).
//!   - `OwnedSeedHostSettingsSchemaVersion` (`OwnedSeedHostSettingsSchemaVersionAdmissionReturn`; `V1`, spelling `"v1"`, wire code `1_u8`, enforcing explicit additive configuration-document versioning).
//!   - `OwnedSeedHostSettingsField` (`OwnedSeedHostSettingsFieldAdmissionReturn`; `SchemaVersion`, `AuthorityScope`, `AdmittedOperations`, `AdmittedObjectRoles`, `AdmittedHoldingKinds`, `MaxCapacityQuota`, `CiphertextStoreRoot`, `CapacityQuota`, `QuotaMode`, `QuotaMaxBytes`, `EvictionPolicy`, `VoluntaryHoldingPolicy`, `DefaultSeedingDirective`, `UploadBandwidthLimit`, `DownloadBandwidthLimit`, `BandwidthMode`, `BandwidthBytesPerSec`, `IdleCpuLimit`, `IdleCpuMode`, `IdleCpuMaxPercent`, `ScheduleWindows`, `ScheduleDays`, `ScheduleStartMinuteUtc`, `ScheduleEndMinuteUtc`, `PauseOnBattery`, `PauseOnMeteredConnection`, `CallDeadlineMillis`, canonical snake-case JSON key spellings, wire codes `1_u8..=27_u8`, typing missing-field, wrong-type, duplicate-element, and bound-violation refusals without carrying field names as text).
//!   - `ScheduleDayOfWeek` (`ScheduleDayOfWeekAdmissionReturn`; `Monday`, `Tuesday`, `Wednesday`, `Thursday`, `Friday`, `Saturday`, `Sunday`, spellings `"monday"`, `"tuesday"`, `"wednesday"`, `"thursday"`, `"friday"`, `"saturday"`, `"sunday"`, wire codes `1_u8..=7_u8`).
//!   - `BandwidthLimitMode` (`BandwidthLimitModeAdmissionReturn`; `Unlimited`, `BoundedBytesPerSec`, spellings `"unlimited"`, `"bounded_bytes_per_sec"`, wire codes `1_u8`, `2_u8`).
//!   - `IdleCpuLimitMode` (`IdleCpuLimitModeAdmissionReturn`; `Unlimited`, `BoundedPercent`, spellings `"unlimited"`, `"bounded_percent"`, wire codes `1_u8`, `2_u8`).
//! - Validated settings value types (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero production `Default` derives):
//!   - `CiphertextStoreRoot` constructed exclusively via `CiphertextStoreRoot::try_new(params: CiphertextStoreRootConstructorParams) -> CiphertextStoreRootTryNewReturn` (`Result<CiphertextStoreRoot, OwnedSeedHostSettingsError>` over `{ pub path: String }`):
//!     Refuses empty paths, paths exceeding `MAX_SETTINGS_STRING_BYTES`, paths containing NUL or ASCII control characters or leading/trailing ASCII whitespace, and paths containing any `..` path segment; exposes `as_str(&self) -> &str`.
//!   - `BandwidthLimit` (`Copy`) constructed exclusively via `BandwidthLimit::try_new(params: BandwidthLimitConstructorParams) -> BandwidthLimitTryNewReturn` (`Result<BandwidthLimit, OwnedSeedHostSettingsError>` over `{ pub field: OwnedSeedHostSettingsField, pub mode: BandwidthLimitMode, pub bytes_per_sec: Option<u64> }`):
//!     Refuses `Some(_)` under `Unlimited` and refuses `None` or values outside `MIN_BANDWIDTH_BYTES_PER_SEC..=MAX_BANDWIDTH_BYTES_PER_SEC` under `BoundedBytesPerSec`; exposes `mode(self) -> BandwidthLimitMode` and `bytes_per_sec(self) -> Option<u64>`.
//!   - `IdleCpuLimit` (`Copy`) constructed exclusively via `IdleCpuLimit::try_new(params: IdleCpuLimitConstructorParams) -> IdleCpuLimitTryNewReturn` (`Result<IdleCpuLimit, OwnedSeedHostSettingsError>` over `{ pub mode: IdleCpuLimitMode, pub max_percent: Option<u8> }`):
//!     Refuses `Some(_)` under `Unlimited` and refuses `None` or values outside `MIN_IDLE_CPU_PERCENT..=MAX_IDLE_CPU_PERCENT` under `BoundedPercent`; exposes `mode(self) -> IdleCpuLimitMode` and `max_percent(self) -> Option<u8>`.
//!   - `SeedingScheduleWindow` constructed exclusively via `SeedingScheduleWindow::try_new(params: SeedingScheduleWindowConstructorParams) -> SeedingScheduleWindowTryNewReturn` (`Result<SeedingScheduleWindow, OwnedSeedHostSettingsError>` over `{ pub days: BTreeSet<ScheduleDayOfWeek>, pub start_minute_utc: u16, pub end_minute_utc: u16 }`):
//!     Refuses empty `days` and refuses `start_minute_utc >= end_minute_utc` or `end_minute_utc > MINUTES_PER_DAY` so every schedule window is a non-empty half-open UTC interval `[start_minute_utc, end_minute_utc)`; exposes borrow/copy accessors.
//!   - `OwnedSeedHostSettings` holding private validated fields exposed through borrow/copy accessors:
//!     `schema_version: OwnedSeedHostSettingsSchemaVersion`, `authority_scope: SeedHostAuthorityScope`, `ciphertext_store_root: CiphertextStoreRoot`, `capacity_quota: SeedHostCapacityQuota`, `eviction_policy: SeedHostEvictionPolicy`, `voluntary_holding_policy: VoluntaryHoldingPolicy`, `default_seeding_directive: ObjectSeedingDirective`, `upload_bandwidth_limit: BandwidthLimit`, `download_bandwidth_limit: BandwidthLimit`, `idle_cpu_limit: IdleCpuLimit`, `schedule_windows: Vec<SeedingScheduleWindow>`, `pause_on_battery: bool`, `pause_on_metered_connection: bool`, and `call_deadline_millis: u64`.
//!     Rationale: `OwnedSeedHostSettings` is constructible exclusively through `admit_owned_seed_host_settings` so downstream `declaration` and `adapter` folders never receive an unvalidated or scope-widening configuration value.
//! - Standalone four-slot validating admission signature and slots (zero production `Default` derives):
//!   - `AdmitOwnedSeedHostSettingsDeps {}` (fieldless; pure pre-fold admission calls no external port).
//!   - `AdmitOwnedSeedHostSettingsParams { pub holder_authority_scope: SeedHostAuthorityScope }` (carrying the composition root's granted least-authority scope ceiling from [`seed_host_port::declaration`]).
//!   - `pub type AdmitOwnedSeedHostSettingsReturn = Result<OwnedSeedHostSettings, OwnedSeedHostSettingsError>;`
//!   - `pub type AdmitOwnedSeedHostSettingsFn = fn(&AdmitOwnedSeedHostSettingsDeps, AdmitOwnedSeedHostSettingsParams, serde_json::Value) -> AdmitOwnedSeedHostSettingsReturn;`
//!   - `pub fn admit_owned_seed_host_settings(deps: &AdmitOwnedSeedHostSettingsDeps, params: AdmitOwnedSeedHostSettingsParams, payload: serde_json::Value) -> AdmitOwnedSeedHostSettingsReturn`.
//!   - Declared defaults applied by `admit_owned_seed_host_settings` when optional keys are omitted from the JSON object:
//!     - `authority_scope`: inherits `params.holder_authority_scope` (when present, narrows operations, object roles, holding kinds, and `max_capacity_quota` while preserving `params.holder_authority_scope.admitted_commitment_schemes()` and verifying `params.holder_authority_scope.admits_subscope(&effective_scope)`).
//!     - `capacity_quota`: `SeedHostQuotaMode::Unbounded` with `max_bytes: None` (still verified via `fits_within(effective_scope.max_capacity_quota())` so a bounded holder ceiling fails closed unless a fitting bounded quota is supplied).
//!     - `eviction_policy`: `SeedHostEvictionPolicy::EvictVoluntaryLru` (`Obligated` holdings remain non-evictable under every admitted policy).
//!     - `voluntary_holding_policy`: `VoluntaryHoldingPolicy::OwnClosure` (`"keep_own_closure"`).
//!     - `default_seeding_directive`: `ObjectSeedingDirective::Seed` (`"seed"`).
//!     - `upload_bandwidth_limit` and `download_bandwidth_limit`: `BandwidthLimitMode::Unlimited` with `bytes_per_sec: None`.
//!     - `idle_cpu_limit`: `IdleCpuLimitMode::Unlimited` with `max_percent: None`.
//!     - `schedule_windows`: empty `Vec` (unrestricted schedule).
//!     - `pause_on_battery`: `DEFAULT_PAUSE_ON_BATTERY` (`true`); `pause_on_metered_connection`: `DEFAULT_PAUSE_ON_METERED_CONNECTION` (`true`).
//!     - `call_deadline_millis`: `DEFAULT_CALL_DEADLINE_MILLIS` (`30_000_u64`).
//! - Distinct pre-fold configuration refusal `OwnedSeedHostSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero shared variant prefix or suffix, separate from runtime `SeedHostError` and `OwnedSeedHostError`):
//!   - `Declaration(SeedHostDeclarationError)` (surfaced unchanged via `std::error::Error::source`).
//!   - `UnknownIdentifierName { domain: OwnedSeedHostSettingsDomain, unrecognized_name: String }`, `UnknownWireCode { domain: OwnedSeedHostSettingsDomain, wire_code: u8 }`.
//!   - `DocumentDepthExceedsMaximum { actual_depth: usize, max_depth: usize }`, `DocumentNodeCountExceedsMaximum { actual_nodes: usize, max_nodes: usize }`, `DocumentStringExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `DocumentArrayExceedsMaximum { actual_len: usize, max_len: usize }`.
//!   - `RootDocumentNotObject`, `UnknownConfigurationKey { key: String }`, `MissingRequiredField { field: OwnedSeedHostSettingsField }`, `UnexpectedFieldType { field: OwnedSeedHostSettingsField }`, `DuplicateScopeSetElement { field: OwnedSeedHostSettingsField }`.
//!   - `EmptyStoreRootPath`, `StoreRootPathExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `StoreRootPathContainsForbiddenCharacter`, `StoreRootPathContainsParentTraversal`.
//!   - `UnboundedBandwidthCarriesRateLimit { field: OwnedSeedHostSettingsField, unexpected_bytes_per_sec: u64 }`, `BandwidthRateOutOfBounds { field: OwnedSeedHostSettingsField, actual_bytes_per_sec: Option<u64>, min_bytes_per_sec: u64, max_bytes_per_sec: u64 }`.
//!   - `UnboundedIdleCpuCarriesPercentLimit { unexpected_percent: u8 }`, `IdleCpuPercentOutOfBounds { actual_percent: Option<u8>, min_percent: u8, max_percent: u8 }`.
//!   - `ScheduleWindowCountExceedsMaximum { actual_count: usize, max_count: usize }`, `EmptyScheduleWindowDays`, `DuplicateScheduleWindowDay { day: ScheduleDayOfWeek }`, `InvalidScheduleWindowRange { start_minute_utc: u16, end_minute_utc: u16, minutes_per_day: u16 }`.
//!   - `CallDeadlineOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`.
//!   - `AuthorityScopeWidensGrantedCeiling`, `CapacityQuotaExceedsAuthorityCeiling`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `AdmitOwnedSeedHostSettingsDeps`, `AdmitOwnedSeedHostSettingsParams`, `CiphertextStoreRoot`, `BandwidthLimit`, `IdleCpuLimit`, `SeedingScheduleWindow`, `OwnedSeedHostSettings`, and valid raw JSON documents (`OwnedSeedHostSettingsDocumentOverrides`, `build_owned_seed_host_settings_document`).
//!   - Multi-sample deterministic seeded valid settings-document strategy (`owned_seed_host_settings_document_strategy`) covering every closed identifier variant, every declared operational bound, and interior ranges via `proptest`.
//!   - Shrinking malformed-settings-document generator (`malformed_owned_seed_host_settings_document_strategy`) emitting depth/node/string/array ceiling violations, unknown keys, wrong types, out-of-bounds limits, invalid schedule ranges, and scope-widening documents that seed the coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` (`fuzz/Cargo.toml`) with persisted regression fixtures replayed ahead of seeded samples in unit tests.
//!
//! Branches (`name` and `std::fmt::Display` on `OwnedSeedHostSettingsDomain`, `OwnedSeedHostSettingsSchemaVersion`, `OwnedSeedHostSettingsField`, `ScheduleDayOfWeek`, `BandwidthLimitMode`, and `IdleCpuLimitMode`):
//! - `BRANCH-IDENTIFIER-CANONICAL-NAME`: Condition: any closed variant of an owned settings identifier enum is queried via `name(self)` or formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling, and `Display::fmt` writes `self.name()` for diagnostic rendering alone.
//!   Dependency: `std::fmt::Formatter::write_str` (on `Display`).
//!   Outcome: returns the variant's distinct `&'static str` spelling from `name`, or `std::fmt::Result` from `Display::fmt`.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` on `OwnedSeedHostSettingsDomain`, `OwnedSeedHostSettingsSchemaVersion`, `OwnedSeedHostSettingsField`, `ScheduleDayOfWeek`, `BandwidthLimitMode`, and `IdleCpuLimitMode`):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one of the canonical spellings in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison across `ALL` selects the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no canonical spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed under the target identifier's `OwnedSeedHostSettingsDomain`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(OwnedSeedHostSettingsError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`wire_code`, `try_from_wire_code`, and `TryFrom<u8>` on `OwnedSeedHostSettingsDomain`, `OwnedSeedHostSettingsSchemaVersion`, `OwnedSeedHostSettingsField`, `ScheduleDayOfWeek`, `BandwidthLimitMode`, and `IdleCpuLimitMode`):
//! - `BRANCH-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of an owned settings identifier enum is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`0_u8` reserved outside `ALL`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: total wire-code comparison across `ALL` selects the owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: boundary wire-code guard fails closed under the target identifier's `OwnedSeedHostSettingsDomain`.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(OwnedSeedHostSettingsError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`CiphertextStoreRoot::try_new` and `as_str`):
//! - `BRANCH-STORE-ROOT-EMPTY-OR-TOO-LONG-REFUSED`: Condition: `params.path.is_empty()` or `params.path.len() > MAX_SETTINGS_STRING_BYTES`.
//!   Decision: rejects empty or over-length ciphertext store root paths before character inspection.
//!   Dependency: none.
//!   Outcome: returns `Err(OwnedSeedHostSettingsError::EmptyStoreRootPath)` or `Err(OwnedSeedHostSettingsError::StoreRootPathExceedsMaximum { actual_bytes, max_bytes: MAX_SETTINGS_STRING_BYTES })`.
//! - `BRANCH-STORE-ROOT-FORBIDDEN-CHAR-OR-TRAVERSAL-REFUSED`: Condition: length is in `1..=MAX_SETTINGS_STRING_BYTES`, and `params.path` contains NUL, any ASCII control character, leading/trailing ASCII whitespace, or a `..` segment split on `/` or `\`.
//!   Decision: refuses control characters, ambiguous surrounding whitespace, and parent-directory traversal segments.
//!   Dependency: none.
//!   Outcome: returns `Err(OwnedSeedHostSettingsError::StoreRootPathContainsForbiddenCharacter)` or `Err(OwnedSeedHostSettingsError::StoreRootPathContainsParentTraversal)`.
//! - `BRANCH-STORE-ROOT-TRY-NEW-VALID`: Condition: `params.path` is non-empty, within `MAX_SETTINGS_STRING_BYTES`, free of forbidden characters/edge whitespace, and free of `..` segments.
//!   Decision: admits `params.path` into `CiphertextStoreRoot` and exposes `as_str(&self)`.
//!   Dependency: none.
//!   Outcome: returns `Ok(CiphertextStoreRoot)`.
//!
//! Branches (`BandwidthLimit::try_new`, `mode`, and `bytes_per_sec`):
//! - `BRANCH-BANDWIDTH-LIMIT-UNBOUNDED-WITH-RATE-REFUSED`: Condition: `params.mode == BandwidthLimitMode::Unlimited` and `params.bytes_per_sec` is `Some(unexpected_bytes_per_sec)`.
//!   Decision: rejects contradictory byte-rate ceiling attached to `Unlimited` bandwidth mode.
//!   Dependency: none.
//!   Outcome: returns `Err(OwnedSeedHostSettingsError::UnboundedBandwidthCarriesRateLimit { field: params.field, unexpected_bytes_per_sec })`.
//! - `BRANCH-BANDWIDTH-LIMIT-OUT-OF-BOUNDS-REFUSED`: Condition: `params.mode == BandwidthLimitMode::BoundedBytesPerSec` and `params.bytes_per_sec` is `None` or `Some(rate)` outside `MIN_BANDWIDTH_BYTES_PER_SEC..=MAX_BANDWIDTH_BYTES_PER_SEC`.
//!   Decision: rejects absent or out-of-range bandwidth ceilings under `BoundedBytesPerSec`.
//!   Dependency: none.
//!   Outcome: returns `Err(OwnedSeedHostSettingsError::BandwidthRateOutOfBounds { field: params.field, actual_bytes_per_sec: params.bytes_per_sec, min_bytes_per_sec: MIN_BANDWIDTH_BYTES_PER_SEC, max_bytes_per_sec: MAX_BANDWIDTH_BYTES_PER_SEC })`.
//! - `BRANCH-BANDWIDTH-LIMIT-TRY-NEW-VALID`: Condition: `params.mode == BandwidthLimitMode::Unlimited` with `params.bytes_per_sec.is_none()`, or `params.mode == BandwidthLimitMode::BoundedBytesPerSec` with `Some(rate)` in `MIN_BANDWIDTH_BYTES_PER_SEC..=MAX_BANDWIDTH_BYTES_PER_SEC`.
//!   Decision: admits the bandwidth limit and exposes `mode(self)` and `bytes_per_sec(self)`.
//!   Dependency: none.
//!   Outcome: returns `Ok(BandwidthLimit)`.
//!
//! Branches (`IdleCpuLimit::try_new`, `mode`, and `max_percent`):
//! - `BRANCH-IDLE-CPU-LIMIT-UNBOUNDED-WITH-PERCENT-REFUSED`: Condition: `params.mode == IdleCpuLimitMode::Unlimited` and `params.max_percent` is `Some(unexpected_percent)`.
//!   Decision: rejects contradictory percentage ceiling attached to `Unlimited` idle-CPU mode.
//!   Dependency: none.
//!   Outcome: returns `Err(OwnedSeedHostSettingsError::UnboundedIdleCpuCarriesPercentLimit { unexpected_percent })`.
//! - `BRANCH-IDLE-CPU-LIMIT-OUT-OF-BOUNDS-REFUSED`: Condition: `params.mode == IdleCpuLimitMode::BoundedPercent` and `params.max_percent` is `None` or `Some(pct)` outside `MIN_IDLE_CPU_PERCENT..=MAX_IDLE_CPU_PERCENT`.
//!   Decision: rejects absent or out-of-range idle-CPU percentage ceilings under `BoundedPercent`.
//!   Dependency: none.
//!   Outcome: returns `Err(OwnedSeedHostSettingsError::IdleCpuPercentOutOfBounds { actual_percent: params.max_percent, min_percent: MIN_IDLE_CPU_PERCENT, max_percent: MAX_IDLE_CPU_PERCENT })`.
//! - `BRANCH-IDLE-CPU-LIMIT-TRY-NEW-VALID`: Condition: `params.mode == IdleCpuLimitMode::Unlimited` with `params.max_percent.is_none()`, or `params.mode == IdleCpuLimitMode::BoundedPercent` with `Some(pct)` in `MIN_IDLE_CPU_PERCENT..=MAX_IDLE_CPU_PERCENT`.
//!   Decision: admits the idle-CPU limit and exposes `mode(self)` and `max_percent(self)`.
//!   Dependency: none.
//!   Outcome: returns `Ok(IdleCpuLimit)`.
//!
//! Branches (`SeedingScheduleWindow::try_new` and accessors):
//! - `BRANCH-SCHEDULE-WINDOW-EMPTY-DAYS-REFUSED`: Condition: `params.days.is_empty()`.
//!   Decision: refuses a schedule window covering zero days of the week.
//!   Dependency: none.
//!   Outcome: returns `Err(OwnedSeedHostSettingsError::EmptyScheduleWindowDays)`.
//! - `BRANCH-SCHEDULE-WINDOW-INVALID-RANGE-REFUSED`: Condition: `params.days` is non-empty, and `params.start_minute_utc >= params.end_minute_utc` or `params.end_minute_utc > MINUTES_PER_DAY`.
//!   Decision: enforces non-empty half-open UTC intervals `[start_minute_utc, end_minute_utc)` within `0..=MINUTES_PER_DAY`.
//!   Dependency: none.
//!   Outcome: returns `Err(OwnedSeedHostSettingsError::InvalidScheduleWindowRange { start_minute_utc: params.start_minute_utc, end_minute_utc: params.end_minute_utc, minutes_per_day: MINUTES_PER_DAY })`.
//! - `BRANCH-SCHEDULE-WINDOW-TRY-NEW-VALID`: Condition: `params.days` is non-empty and `params.start_minute_utc < params.end_minute_utc <= MINUTES_PER_DAY`.
//!   Decision: admits the schedule window and exposes `days(&self)`, `start_minute_utc(&self)`, and `end_minute_utc(&self)`.
//!   Dependency: none.
//!   Outcome: returns `Ok(SeedingScheduleWindow)`.
//!
//! Branches (`admit_owned_seed_host_settings`):
//! - `BRANCH-INTAKE-PRE-ADMISSION-CEILING-EXCEEDED`: Condition: iterative pre-admission traversal of untrusted `payload` encounters nesting depth `> MAX_SETTINGS_JSON_DEPTH`, visited node count `> MAX_SETTINGS_JSON_NODES`, any string byte length `> MAX_SETTINGS_STRING_BYTES`, or any array length `> MAX_SETTINGS_ARRAY_LEN`.
//!   Decision: halts traversal immediately before decoding any field so untrusted payloads fail closed within bounded time and memory.
//!   Dependency: none.
//!   Outcome: returns `Err(DocumentDepthExceedsMaximum)`, `Err(DocumentNodeCountExceedsMaximum)`, `Err(DocumentStringExceedsMaximum)`, or `Err(DocumentArrayExceedsMaximum)`.
//! - `BRANCH-INTAKE-NON-OBJECT-OR-UNKNOWN-KEY-REFUSED`: Condition: pre-admission ceilings hold, and either `payload` is not a JSON object or the root or any nested configuration object contains a key outside its declared `OwnedSeedHostSettingsField` set.
//!   Decision: narrows root to a JSON object and rejects undeclared keys fail-closed (blocking typos and forbidden `ST-08` bypass keys).
//!   Dependency: `OwnedSeedHostSettingsField::try_from_name`.
//!   Outcome: returns `Err(OwnedSeedHostSettingsError::RootDocumentNotObject)` or `Err(OwnedSeedHostSettingsError::UnknownConfigurationKey { key })`.
//! - `BRANCH-INTAKE-SCHEMA-VERSION-REFUSED`: Condition: root is a valid-keyed object, and `schema_version` is absent, not a JSON string, or does not match `OwnedSeedHostSettingsSchemaVersion::V1`.
//!   Decision: enforces explicit versioned configuration admission via `OwnedSeedHostSettingsSchemaVersion::try_from_name`.
//!   Dependency: `OwnedSeedHostSettingsSchemaVersion::try_from_name`.
//!   Outcome: returns `Err(MissingRequiredField { field: SchemaVersion })`, `Err(UnexpectedFieldType { field: SchemaVersion })`, or `Err(UnknownIdentifierName { domain: SchemaVersion, unrecognized_name })`.
//! - `BRANCH-INTAKE-STORE-ROOT-REFUSED`: Condition: `schema_version` is valid, and `ciphertext_store_root` is absent, not a JSON string, or rejected by `CiphertextStoreRoot::try_new`.
//!   Decision: requires an explicit validated ciphertext store root resolved outside the adapter.
//!   Dependency: `CiphertextStoreRoot::try_new`.
//!   Outcome: returns `Err(MissingRequiredField { field: CiphertextStoreRoot })`, `Err(UnexpectedFieldType { field: CiphertextStoreRoot })`, or the `CiphertextStoreRoot` refusal variant.
//! - `BRANCH-INTAKE-AUTHORITY-SCOPE-OR-QUOTA-REFUSED`: Condition: `schema_version` and `ciphertext_store_root` are valid, and optional `authority_scope` or `capacity_quota` carries a missing required nested field, a wrong JSON type, an unknown nested key, a duplicate closed-set element, an invalid identifier/constructor from [`seed_host_port::declaration`], an `effective_scope` failing `params.holder_authority_scope.admits_subscope(&effective_scope)`, or a `capacity_quota` failing `capacity_quota.fits_within(effective_scope.max_capacity_quota())`.
//!   Decision: narrows optional scope and quota sub-objects through `SeedHostOperationKind::try_from_name`, `SeedHostObjectRole::try_from_name`, `SeedHostHoldingKind::try_from_name`, `SeedHostQuotaMode::try_from_name`, `SeedHostCapacityQuota::try_new`, and `SeedHostAuthorityScope::try_new` (inheriting `params.holder_authority_scope.admitted_commitment_schemes()`), then enforces subset containment and quota ceiling containment so configuration never widens granted authority.
//!   Dependency: [`seed_host_port::declaration`] (`SeedHostOperationKind::try_from_name`, `SeedHostObjectRole::try_from_name`, `SeedHostHoldingKind::try_from_name`, `SeedHostQuotaMode::try_from_name`, `SeedHostCapacityQuota::try_new`, `SeedHostCapacityQuota::fits_within`, `SeedHostAuthorityScope::try_new`, `SeedHostAuthorityScope::admits_subscope`).
//!   Outcome: returns `Err(MissingRequiredField)`, `Err(UnexpectedFieldType)`, `Err(UnknownConfigurationKey)`, `Err(DuplicateScopeSetElement)`, `Err(Declaration(SeedHostDeclarationError))`, `Err(AuthorityScopeWidensGrantedCeiling)`, or `Err(CapacityQuotaExceedsAuthorityCeiling)`.
//! - `BRANCH-INTAKE-POLICY-OR-DIRECTIVE-REFUSED`: Condition: scope and quota checks pass, and optional `eviction_policy`, `voluntary_holding_policy`, or `default_seeding_directive` is not a JSON string or fails closed-set admission in [`seed_host_port::declaration`].
//!   Decision: narrows policy and seeding-directive spellings through `SeedHostEvictionPolicy::try_from_name`, `VoluntaryHoldingPolicy::try_from_name`, and `ObjectSeedingDirective::try_from_name`.
//!   Dependency: [`seed_host_port::declaration`] (`SeedHostEvictionPolicy::try_from_name`, `VoluntaryHoldingPolicy::try_from_name`, `ObjectSeedingDirective::try_from_name`).
//!   Outcome: returns `Err(UnexpectedFieldType)` or `Err(Declaration(SeedHostDeclarationError))`.
//! - `BRANCH-INTAKE-BANDWIDTH-OR-CPU-REFUSED`: Condition: policy and directive checks pass, and optional `upload_bandwidth_limit`, `download_bandwidth_limit`, or `idle_cpu_limit` is malformed, carries an unknown nested key or mode spelling, or fails `BandwidthLimit::try_new` or `IdleCpuLimit::try_new`.
//!   Decision: validates active `RO-07` upload/CPU and `ST-06` download limit objects against declared mode and range bounds.
//!   Dependency: `BandwidthLimitMode::try_from_name`, `BandwidthLimit::try_new`, `IdleCpuLimitMode::try_from_name`, `IdleCpuLimit::try_new`.
//!   Outcome: returns `Err(MissingRequiredField)`, `Err(UnexpectedFieldType)`, `Err(UnknownConfigurationKey)`, `Err(UnknownIdentifierName)`, `Err(UnboundedBandwidthCarriesRateLimit)`, `Err(BandwidthRateOutOfBounds)`, `Err(UnboundedIdleCpuCarriesPercentLimit)`, or `Err(IdleCpuPercentOutOfBounds)`.
//! - `BRANCH-INTAKE-SCHEDULE-OR-PAUSE-REFUSED`: Condition: bandwidth and CPU checks pass, and optional `schedule_windows` is not an array, exceeds `MAX_SCHEDULE_WINDOWS`, holds a malformed window object, unknown day spelling, duplicate day within a window, or invalid UTC minute range, or optional `pause_on_battery`/`pause_on_metered_connection` is not a JSON boolean.
//!   Decision: validates every `SeedingScheduleWindow` through `ScheduleDayOfWeek::try_from_name` and `SeedingScheduleWindow::try_new` while rejecting duplicate days in a window's day list, and narrows pause flags to `bool`.
//!   Dependency: `ScheduleDayOfWeek::try_from_name`, `SeedingScheduleWindow::try_new`.
//!   Outcome: returns `Err(MissingRequiredField)`, `Err(UnexpectedFieldType)`, `Err(UnknownConfigurationKey)`, `Err(ScheduleWindowCountExceedsMaximum)`, `Err(UnknownIdentifierName)`, `Err(DuplicateScheduleWindowDay)`, `Err(EmptyScheduleWindowDays)`, or `Err(InvalidScheduleWindowRange)`.
//! - `BRANCH-INTAKE-CALL-DEADLINE-REFUSED`: Condition: schedule and pause checks pass, and optional `call_deadline_millis` is not an unsigned `u64` integer or falls outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`.
//!   Decision: enforces bounded per-call adapter deadlines.
//!   Dependency: none.
//!   Outcome: returns `Err(UnexpectedFieldType { field: CallDeadlineMillis })` or `Err(CallDeadlineOutOfBounds { actual_millis, min_millis: MIN_CALL_DEADLINE_MILLIS, max_millis: MAX_CALL_DEADLINE_MILLIS })`.
//! - `BRANCH-INTAKE-ADMIT-VALID-SETTINGS`: Condition: all pre-admission ceilings, schema version, required `ciphertext_store_root`, optional overrides or declared defaults, operational bounds, and holder-scope containment checks succeed.
//!   Decision: constructs and returns the immutable `OwnedSeedHostSettings` value with every declared default applied for omitted optional fields.
//!   Dependency: `CiphertextStoreRoot::try_new`, `BandwidthLimit::try_new`, `IdleCpuLimit::try_new`, `SeedingScheduleWindow::try_new`, [`seed_host_port::declaration`] (`SeedHostCapacityQuota::try_new`, `SeedHostCapacityQuota::fits_within`, `SeedHostAuthorityScope::try_new`, `SeedHostAuthorityScope::admits_subscope`).
//!   Outcome: returns `Ok(OwnedSeedHostSettings)`.

mod admission;
mod identifiers;
mod interface;
mod interface_error;
mod values;

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_generators;

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admission;
#[cfg(test)]
mod test_admission_valid;

pub use admission::admit_owned_seed_host_settings;
pub use interface::{
    AdmitOwnedSeedHostSettingsDeps, AdmitOwnedSeedHostSettingsFn, AdmitOwnedSeedHostSettingsParams,
    AdmitOwnedSeedHostSettingsReturn, BandwidthLimit, BandwidthLimitConstructorParams,
    BandwidthLimitMode, BandwidthLimitModeAdmissionReturn, BandwidthLimitTryNewReturn,
    CiphertextStoreRoot, CiphertextStoreRootConstructorParams, CiphertextStoreRootTryNewReturn,
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_PAUSE_ON_BATTERY, DEFAULT_PAUSE_ON_METERED_CONNECTION,
    IdleCpuLimit, IdleCpuLimitConstructorParams, IdleCpuLimitMode, IdleCpuLimitModeAdmissionReturn,
    IdleCpuLimitTryNewReturn, MAX_BANDWIDTH_BYTES_PER_SEC, MAX_CALL_DEADLINE_MILLIS,
    MAX_IDLE_CPU_PERCENT, MAX_SCHEDULE_WINDOWS, MAX_SETTINGS_ARRAY_LEN, MAX_SETTINGS_JSON_DEPTH,
    MAX_SETTINGS_JSON_NODES, MAX_SETTINGS_STRING_BYTES, MIN_BANDWIDTH_BYTES_PER_SEC,
    MIN_CALL_DEADLINE_MILLIS, MIN_IDLE_CPU_PERCENT, MINUTES_PER_DAY, OwnedSeedHostSettings,
    OwnedSeedHostSettingsDomain, OwnedSeedHostSettingsDomainAdmissionReturn,
    OwnedSeedHostSettingsError, OwnedSeedHostSettingsField,
    OwnedSeedHostSettingsFieldAdmissionReturn, OwnedSeedHostSettingsSchemaVersion,
    OwnedSeedHostSettingsSchemaVersionAdmissionReturn, ScheduleDayOfWeek,
    ScheduleDayOfWeekAdmissionReturn, SeedingScheduleWindow,
    SeedingScheduleWindowConstructorParams, SeedingScheduleWindowTryNewReturn,
};

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    AdmitOwnedSeedHostSettingsDepsOverrides, AdmitOwnedSeedHostSettingsParamsOverrides,
    BandwidthLimitConstructorParamsOverrides, BandwidthLimitOverrides,
    CiphertextStoreRootConstructorParamsOverrides, CiphertextStoreRootOverrides,
    IdleCpuLimitConstructorParamsOverrides, IdleCpuLimitOverrides,
    OwnedSeedHostSettingsDocumentOverrides, OwnedSeedHostSettingsOverrides,
    SeedingScheduleWindowConstructorParamsOverrides, SeedingScheduleWindowOverrides,
    build_admit_owned_seed_host_settings_deps, build_admit_owned_seed_host_settings_params,
    build_bandwidth_limit, build_bandwidth_limit_constructor_params, build_ciphertext_store_root,
    build_ciphertext_store_root_constructor_params, build_idle_cpu_limit,
    build_idle_cpu_limit_constructor_params, build_owned_seed_host_settings,
    build_owned_seed_host_settings_document, build_seeding_schedule_window,
    build_seeding_schedule_window_constructor_params,
    malformed_owned_seed_host_settings_document_strategy,
    owned_seed_host_settings_document_strategy, owned_seed_host_settings_regression_fixtures,
};
