//! Plaintext CAS root, quota and eviction policy, tarball ceiling, and operational call-deadline settings admission for `adapter-cas-filesystem` over [`cas_port::declaration`].
//!
//! This pre-fold configuration-intake folder narrows untrusted JSON configuration documents (`serde_json::Value` and raw UTF-8 JSON bytes) for `CasIdentifier::Filesystem` ahead of the DAG fold, applying declared bounds and defaults while refusing out-of-bounds values, unknown keys, unsupported schema versions, path-escape attempts, and policy overrides that weaken zero-symlink (`PR-04`), ciphertext-isolation (`PR-05`), or local-only hit-serving (`PR-06`) invariants with a distinct pre-fold configuration refusal (`XA-01`).
//! It owns the `fuzz/fuzz_targets/settings.rs` coverage-guided fuzz boundary seeded from its `test-support` shrinking malformed-settings generators with persisted unit-test regression replay.
//!
//! Dependencies:
//! - [`cas_port::declaration`]
//!
//! Requirements:
//! - `XA-01`
//! - `PR-04`
//! - `PR-05`
//! - `PR-06`
//!
//! Architectural surface and owned types:
//! - Version, intake-ceiling, path, policy-default, and operational-bound constants:
//!   - `FILESYSTEM_CAS_SETTINGS_SCHEMA_VERSION_V1` (`1_u32`): additive configuration document schema version reserving `0_u32` so uninitialized or absent version fields never alias a valid document (`XA-01`).
//!   - `MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES` (`16_384_usize`, `16 KiB`) and `MAX_FILESYSTEM_CAS_SETTINGS_JSON_DEPTH` (`4_usize`): pre-parse byte ceiling and structural nesting-depth ceiling refusing oversized or deeply nested untrusted JSON documents ahead of unbounded parser allocation (`XA-01`; flat key-value settings documents require depth at most `2`, leaving headroom for additive object fields without permitting deep recursion).
//!   - `MIN_CAS_ROOT_PATH_BYTES` (`1_usize`) and `MAX_CAS_ROOT_PATH_BYTES` (`4_096_usize`): byte-length bounds on the holder-scoped plaintext CAS root directory path, bounding host path intake at `PATH_MAX` while refusing empty, relative, NUL-bearing, or parent-traversal (`..`) paths so the adapter stays confined to its holder-scoped plaintext root (`PR-04`, `PR-05`).
//!   - `MIN_CAS_STAGING_SUBDIR_BYTES` (`1_usize`), `MAX_CAS_STAGING_SUBDIR_BYTES` (`64_usize`), and `DEFAULT_CAS_STAGING_SUBDIR_NAME` (`"tmp-staging"`): single-segment subdirectory label within the CAS root for atomic temp-then-rename staging on the same filesystem volume (`PR-04`).
//!   - `DEFAULT_CAS_TARBALL_LIMIT_PRESET` (`CasTarballLimitPreset::StandardPackage64MiB`, `67_108_864_u64`), `DEFAULT_CAS_QUOTA_FORM` (`CasQuotaFormDescriptor::UnboundedRetention`), and `DEFAULT_CAS_EVICTION_FORM` (`CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning`): default per-tarball ceiling, unbounded plaintext retention mode, and unpinned eviction warning policy from [`cas_port::declaration`] (`PR-04`, `PR-05`).
//!   - `MIN_CAS_CALL_DEADLINE_MILLIS` (`100_u64`), `DEFAULT_CAS_CALL_DEADLINE_MILLIS` (`15_000_u64`), and `MAX_CAS_CALL_DEADLINE_MILLIS` (`300_000_u64`): operational call-deadline envelope bounding every process-boundary filesystem, storage, and idempotency call so no caller waits indefinitely while accommodating large verified tarball commits up to `MAX_CAS_TARBALL_BYTE_LENGTH` (`XA-01`, `PR-04`, `PR-06`).
//!   - `MIN_CAS_MAX_CONCURRENT_COMMITS` (`1_u16`), `DEFAULT_CAS_MAX_CONCURRENT_COMMITS` (`8_u16`), and `MAX_CAS_MAX_CONCURRENT_COMMITS` (`64_u16`): concurrent temp-staging commit ceiling preventing unbounded file-descriptor or temp-disk exhaustion on developer hosts (`PR-04`).
//!   - `MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT` (`1_u32`), `DEFAULT_CAS_MAX_PINNED_PROJECTS_PER_ROOT` (`1_024_u32`), and `MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT` (`65_536_u32`): per-artifact live-project pin cardinality ceiling (`PR-05`).
//! - Unit closed-set diagnostic enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str` so configuration refusals carry typed discriminants rather than arbitrary text:
//!   - `FilesystemCasSettingsField`: `SchemaVersion` (`"schema_version"`), `CasRootPath` (`"cas_root_path"`), `StagingSubdirName` (`"staging_subdir_name"`), `QuotaMode` (`"quota_mode"`), `MaxRetainedBytes` (`"max_retained_bytes"`), `EvictionPolicy` (`"eviction_policy"`), `MaxTarballBytes` (`"max_tarball_bytes"`), `CallDeadlineMillis` (`"call_deadline_millis"`), `MaxConcurrentCommits` (`"max_concurrent_commits"`), `MaxPinnedProjectsPerRoot` (`"max_pinned_projects_per_root"`), `SymlinkPolicy` (`"symlink_policy"`), `CiphertextIsolation` (`"ciphertext_isolation"`), and `HitAccessBoundary` (`"hit_access_boundary"`).
//!   - `FilesystemCasJsonExpectedType`: `Object` (`"object"`), `String` (`"string"`), and `UnsignedInteger` (`"unsigned_integer"`).
//!   - `FilesystemCasPathRejectionReason`: `Empty` (`"empty"`), `ExceedsMaxLength` (`"exceeds_max_length"`), `ContainsNulByte` (`"contains_nul_byte"`), `NotAbsolute` (`"not_absolute"`), `ContainsParentTraversal` (`"contains_parent_traversal"`), `ContainsPathSeparator` (`"contains_path_separator"`), and `ReservedDotSegment` (`"reserved_dot_segment"`).
//! - Validated bounded value objects (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private fields, pairing boundary `try_new` validation with typed infallible defaults where applicable):
//!   - `FilesystemCasRootPath`: constructed via `FilesystemCasRootPath::try_new(params: FilesystemCasRootPathParams) -> FilesystemCasRootPathReturn` (`Result<FilesystemCasRootPath, FilesystemCasSettingsError>`), enforcing `[MIN_CAS_ROOT_PATH_BYTES, MAX_CAS_ROOT_PATH_BYTES]`, zero NUL bytes, an absolute platform root prefix (POSIX leading `'/'`, Windows drive prefix `X:\` or `X:/`, or UNC `\\`), and zero parent-traversal (`..`) path segments; exposes `fn as_str(&self) -> &str`.
//!   - `FilesystemCasStagingSubdir`: constructed via `FilesystemCasStagingSubdir::try_new(params: FilesystemCasStagingSubdirParams) -> FilesystemCasStagingSubdirReturn` (`Result<FilesystemCasStagingSubdir, FilesystemCasSettingsError>`) enforcing `[MIN_CAS_STAGING_SUBDIR_BYTES, MAX_CAS_STAGING_SUBDIR_BYTES]`, zero NUL bytes, zero `'/'` or `'\\'` separators, and refusal of `"."` and `".."`, or infallibly via `FilesystemCasStagingSubdir::default_staging() -> Self` (`DEFAULT_CAS_STAGING_SUBDIR_NAME`); exposes `fn as_str(&self) -> &str`.
//!   - `FilesystemCasCallDeadline` (`Copy`): constructed via `FilesystemCasCallDeadline::try_new(params: FilesystemCasCallDeadlineParams) -> FilesystemCasCallDeadlineReturn` enforcing `[MIN_CAS_CALL_DEADLINE_MILLIS, MAX_CAS_CALL_DEADLINE_MILLIS]`, or infallibly via `const fn default_deadline() -> Self`; exposes `const fn as_millis(self) -> u64` and `const fn as_duration(self) -> std::time::Duration`.
//!   - `FilesystemCasConcurrencyLimit` (`Copy`): constructed via `FilesystemCasConcurrencyLimit::try_new(params: FilesystemCasConcurrencyLimitParams) -> FilesystemCasConcurrencyLimitReturn` enforcing `[MIN_CAS_MAX_CONCURRENT_COMMITS, MAX_CAS_MAX_CONCURRENT_COMMITS]`, or infallibly via `const fn default_limit() -> Self`; exposes `const fn get(self) -> u16`.
//!   - `FilesystemCasPinCardinalityLimit` (`Copy`): constructed via `FilesystemCasPinCardinalityLimit::try_new(params: FilesystemCasPinCardinalityLimitParams) -> FilesystemCasPinCardinalityLimitReturn` enforcing `[MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT, MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT]`, or infallibly via `const fn default_limit() -> Self`; exposes `const fn get(self) -> u32`.
//! - Validated aggregate settings object and pre-fold intake entrypoints:
//!   - `FilesystemCasSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private fields `cas_root_path`, `staging_subdir`, `quota_form: CasQuotaFormDescriptor`, `eviction_form: CasEvictionFormDescriptor`, `max_tarball_byte_limit: CasTarballByteLimit`, `call_deadline`, `concurrency_limit`, and `pin_cardinality_limit`):
//!     - Constructed via `FilesystemCasSettings::try_new(params: FilesystemCasSettingsParams) -> FilesystemCasSettingsReturn` (`Result<FilesystemCasSettings, FilesystemCasSettingsError>`) enforcing `max_retained_bytes.get() >= params.max_tarball_byte_limit.get()` whenever `params.quota_form` is `CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes }` (satisfying `CasCrossSlotRelation::BoundedQuotaAdmitsDeclaredTarballCeiling` from [`cas_port::declaration`]), or infallibly via `FilesystemCasSettings::with_defaults_for_root(params: FilesystemCasDefaultsForRootParams) -> Self`.
//!     - Exposes field accessors for every stored field plus fixed architectural invariant accessors `const fn member_identifier(&self) -> CasIdentifier` (`CasIdentifier::Filesystem`), `const fn symlink_policy(&self) -> CasSymlinkPolicyForm` (`CasSymlinkPolicyForm::ZeroSymlinks`), `const fn ciphertext_isolation(&self) -> CasCiphertextIsolationForm` (`CasCiphertextIsolationForm::IndependentFromSeedHostObligations`), and `const fn hit_access_boundary(&self) -> CasHitAccessBoundaryForm` (`CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth`).
//!   - `admit_filesystem_cas_settings_json_bytes(params: FilesystemCasJsonBytesAdmissionParams<'_>) -> FilesystemCasSettingsReturn`: enforces pre-parse `MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES`, decodes UTF-8 JSON via `serde_json::from_slice`, and delegates to `admit_filesystem_cas_settings_value` (entry target for `fuzz/fuzz_targets/settings.rs`).
//!   - `admit_filesystem_cas_settings_value(params: FilesystemCasJsonValueAdmissionParams<'_>) -> FilesystemCasSettingsReturn`: enforces `MAX_FILESYSTEM_CAS_SETTINGS_JSON_DEPTH`, requires a JSON object root with zero unknown keys, validates `schema_version` (`FILESYSTEM_CAS_SETTINGS_SCHEMA_VERSION_V1`) and required `cas_root_path`, applies declared defaults to omitted optional fields, refuses `max_retained_bytes` under `unbounded_retention` and requires it under `bounded_bytes`, refuses non-compliant overrides of `symlink_policy`, `ciphertext_isolation`, or `hit_access_boundary`, and delegates to [`cas_port::declaration`] constructors and `FilesystemCasSettings::try_new`.
//! - Distinct pre-fold configuration refusal error `FilesystemCasSettingsError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, secret-free, zero `Arc`/`Rc` handles, zero arbitrary text):
//!   - Framing and JSON-intake variants: `RawJsonExceedsCeiling { actual_bytes: usize, max_bytes: usize }`, `MalformedJsonSyntax`, `JsonDepthExceedsCeiling { max_depth: usize }`, `UnexpectedJsonType { field: Option<FilesystemCasSettingsField>, expected: FilesystemCasJsonExpectedType }`, `UnknownSettingsKey`, `MissingRequiredField { field: FilesystemCasSettingsField }`, and `UnsupportedSchemaVersion { declared_version: u64, supported_version: u32 }`.
//!   - Path, declaration, policy, and bound variants: `InvalidPath { field: FilesystemCasSettingsField, reason: FilesystemCasPathRejectionReason }`, `Declaration(CasDeclarationError)`, `UnexpectedMaxRetainedBytesForUnboundedQuota`, `MissingMaxRetainedBytesForBoundedQuota`, `BoundedQuotaBelowTarballCeiling { quota_bytes: u64, max_tarball_bytes: u64 }`, `CallDeadlineOutOfBounds { declared_millis: u64, min_millis: u64, max_millis: u64 }`, `ConcurrencyLimitOutOfBounds { declared_limit: u64, min_limit: u16, max_limit: u16 }`, `PinCardinalityLimitOutOfBounds { declared_limit: u64, min_limit: u32, max_limit: u32 }`, and `NonCompliantPolicyOverride { field: FilesystemCasSettingsField }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `<Type>Overrides` and `build_<type>` builders for every owned struct and constructor-params struct (`FilesystemCasRootPathParams`, `FilesystemCasRootPath`, `FilesystemCasStagingSubdirParams`, `FilesystemCasStagingSubdir`, `FilesystemCasCallDeadlineParams`, `FilesystemCasCallDeadline`, `FilesystemCasConcurrencyLimitParams`, `FilesystemCasConcurrencyLimit`, `FilesystemCasPinCardinalityLimitParams`, `FilesystemCasPinCardinalityLimit`, `FilesystemCasSettingsParams`, `FilesystemCasDefaultsForRootParams`, `FilesystemCasSettings`, `FilesystemCasJsonBytesAdmissionParams`, and `FilesystemCasJsonValueAdmissionParams`) with zero builders on closed-set enums.
//!   - Shrinking `proptest` malformed-settings generators (`malformed_filesystem_cas_settings_json_bytes_strategy` and `malformed_filesystem_cas_settings_value_strategy`) seeding `fuzz/fuzz_targets/settings.rs` with persisted unit-test regression replay.
//!
//! Branches (closed-set `Ord`, `ALL`, and `name` across `FilesystemCasSettingsField`, `FilesystemCasJsonExpectedType`, and `FilesystemCasPathRejectionReason`):
//! - `BRANCH-SETTINGS-CLOSED-SET-ORDER-AND-NAME`: Condition: `ALL` and `name(self)` on `FilesystemCasSettingsField`, `FilesystemCasJsonExpectedType`, and `FilesystemCasPathRejectionReason` are queried across every variant and adjacent pair.
//!   Decision: derived `Ord` ranks every `ALL` slice in strictly ascending order and exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and every variant returns its distinct canonical spelling.
//!
//! Branches (`FilesystemCasRootPath::try_new` and `FilesystemCasStagingSubdir::try_new` / `default_staging`):
//! - `BRANCH-ROOT-PATH-REJECT-EMPTY-OR-OVERSIZED`: Condition: `params.raw.is_empty()` or `params.raw.len() > MAX_CAS_ROOT_PATH_BYTES`.
//!   Decision: refuses empty or over-length root path before component inspection (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(FilesystemCasSettingsError::InvalidPath { field: FilesystemCasSettingsField::CasRootPath, reason: Empty | ExceedsMaxLength })`.
//! - `BRANCH-ROOT-PATH-REJECT-NUL-RELATIVE-OR-TRAVERSAL`: Condition: `params.raw` lies within `[MIN_CAS_ROOT_PATH_BYTES, MAX_CAS_ROOT_PATH_BYTES]` and contains `'\0'`, lacks an absolute root prefix (POSIX `'/'`, Windows drive `X:\` / `X:/`, or UNC `\\`), or contains any `".."` path segment separated by `'/'` or `'\\'`.
//!   Decision: refuses NUL-bearing, relative, or parent-traversing paths so holder-scoped plaintext storage cannot escape its configured directory (`PR-04`, `PR-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(FilesystemCasSettingsError::InvalidPath { field: FilesystemCasSettingsField::CasRootPath, reason: ContainsNulByte | NotAbsolute | ContainsParentTraversal })`.
//! - `BRANCH-ROOT-PATH-ADMIT-VALID`: Condition: `params.raw` lies within `[MIN_CAS_ROOT_PATH_BYTES, MAX_CAS_ROOT_PATH_BYTES]`, carries zero NUL bytes, begins with an absolute root prefix, and contains zero `".."` segments.
//!   Decision: admits holder-scoped plaintext CAS root path.
//!   Dependency: none.
//!   Outcome: returns `Ok(FilesystemCasRootPath)` whose `as_str()` exposes `params.raw`.
//! - `BRANCH-STAGING-SUBDIR-REJECT-INVALID`: Condition: `params.name` is empty, exceeds `MAX_CAS_STAGING_SUBDIR_BYTES`, contains `'\0'`, contains `'/'` or `'\\'`, or equals `"."` or `".."`.
//!   Decision: refuses multi-segment, reserved-dot, NUL-bearing, or out-of-bounds staging subdirectory names so temp-then-rename staging remains on the CAS root volume (`PR-04`).
//!   Dependency: none.
//!   Outcome: returns `Err(FilesystemCasSettingsError::InvalidPath { field: FilesystemCasSettingsField::StagingSubdirName, reason })`.
//! - `BRANCH-STAGING-SUBDIR-ADMIT-OR-DEFAULT`: Condition: `params.name` is a single non-empty, non-dot segment within `[MIN_CAS_STAGING_SUBDIR_BYTES, MAX_CAS_STAGING_SUBDIR_BYTES]` containing zero NUL bytes or path separators, or `default_staging()` is called.
//!   Decision: admits validated staging subdirectory name or constructs `DEFAULT_CAS_STAGING_SUBDIR_NAME` infallibly.
//!   Dependency: none.
//!   Outcome: returns `Ok(FilesystemCasStagingSubdir)` or `FilesystemCasStagingSubdir` exposing `as_str()`.
//!
//! Branches (`FilesystemCasCallDeadline`, `FilesystemCasConcurrencyLimit`, and `FilesystemCasPinCardinalityLimit` constructors and defaults):
//! - `BRANCH-CALL-DEADLINE-REJECT-OUT-OF-BOUNDS`: Condition: `params.millis < MIN_CAS_CALL_DEADLINE_MILLIS` or `params.millis > MAX_CAS_CALL_DEADLINE_MILLIS`.
//!   Decision: refuses call deadlines outside `[100, 300_000]` ms (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(FilesystemCasSettingsError::CallDeadlineOutOfBounds { declared_millis: params.millis, min_millis: MIN_CAS_CALL_DEADLINE_MILLIS, max_millis: MAX_CAS_CALL_DEADLINE_MILLIS })`.
//! - `BRANCH-CALL-DEADLINE-ADMIT-OR-DEFAULT`: Condition: `params.millis` lies within `[MIN_CAS_CALL_DEADLINE_MILLIS, MAX_CAS_CALL_DEADLINE_MILLIS]`, or `default_deadline()` is called.
//!   Decision: admits bounded operational call deadline or constructs `DEFAULT_CAS_CALL_DEADLINE_MILLIS` infallibly.
//!   Dependency: none.
//!   Outcome: returns `Ok(FilesystemCasCallDeadline)` or `FilesystemCasCallDeadline` exposing `as_millis()` and `as_duration()`.
//! - `BRANCH-CONCURRENCY-LIMIT-REJECT-OUT-OF-BOUNDS`: Condition: `params.max_concurrent_commits < MIN_CAS_MAX_CONCURRENT_COMMITS` or `params.max_concurrent_commits > MAX_CAS_MAX_CONCURRENT_COMMITS`.
//!   Decision: refuses zero or excessive concurrent staging commit limits (`PR-04`).
//!   Dependency: none.
//!   Outcome: returns `Err(FilesystemCasSettingsError::ConcurrencyLimitOutOfBounds { declared_limit: u64::from(params.max_concurrent_commits), min_limit: MIN_CAS_MAX_CONCURRENT_COMMITS, max_limit: MAX_CAS_MAX_CONCURRENT_COMMITS })`.
//! - `BRANCH-CONCURRENCY-LIMIT-ADMIT-OR-DEFAULT`: Condition: `params.max_concurrent_commits` lies within `[MIN_CAS_MAX_CONCURRENT_COMMITS, MAX_CAS_MAX_CONCURRENT_COMMITS]`, or `default_limit()` is called.
//!   Decision: admits bounded concurrent commit ceiling or constructs `DEFAULT_CAS_MAX_CONCURRENT_COMMITS` infallibly.
//!   Dependency: none.
//!   Outcome: returns `Ok(FilesystemCasConcurrencyLimit)` or `FilesystemCasConcurrencyLimit` exposing `get()`.
//! - `BRANCH-PIN-CARDINALITY-REJECT-OUT-OF-BOUNDS`: Condition: `params.max_pinned_projects_per_root < MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT` or `params.max_pinned_projects_per_root > MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT`.
//!   Decision: refuses zero or excessive per-root live-project pin cardinality limits (`PR-05`).
//!   Dependency: none.
//!   Outcome: returns `Err(FilesystemCasSettingsError::PinCardinalityLimitOutOfBounds { declared_limit: u64::from(params.max_pinned_projects_per_root), min_limit: MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT, max_limit: MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT })`.
//! - `BRANCH-PIN-CARDINALITY-ADMIT-OR-DEFAULT`: Condition: `params.max_pinned_projects_per_root` lies within `[MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT, MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT]`, or `default_limit()` is called.
//!   Decision: admits bounded pin cardinality limit or constructs `DEFAULT_CAS_MAX_PINNED_PROJECTS_PER_ROOT` infallibly.
//!   Dependency: none.
//!   Outcome: returns `Ok(FilesystemCasPinCardinalityLimit)` or `FilesystemCasPinCardinalityLimit` exposing `get()`.
//!
//! Branches (`FilesystemCasSettings::try_new`, `FilesystemCasSettings::with_defaults_for_root`, and invariant accessors):
//! - `BRANCH-SETTINGS-REJECT-QUOTA-BELOW-TARBALL-CEILING`: Condition: `params.quota_form` is `CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes }` with `max_retained_bytes.get() < params.max_tarball_byte_limit.get()`.
//!   Decision: enforces `CasCrossSlotRelation::BoundedQuotaAdmitsDeclaredTarballCeiling` from [`cas_port::declaration`] so a bounded plaintext CAS can retain at least one maximum-sized tarball (`PR-04`, `PR-05`).
//!   Dependency: `CasQuotaBytes::get` and `CasTarballByteLimit::get` from [`cas_port::declaration`].
//!   Outcome: returns `Err(FilesystemCasSettingsError::BoundedQuotaBelowTarballCeiling { quota_bytes: max_retained_bytes.get(), max_tarball_bytes: params.max_tarball_byte_limit.get() })`.
//! - `BRANCH-SETTINGS-TRY-NEW-VALID`: Condition: `params.quota_form` is `CasQuotaFormDescriptor::UnboundedRetention`, or `CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes }` with `max_retained_bytes.get() >= params.max_tarball_byte_limit.get()`.
//!   Decision: admits coherent `FilesystemCasSettings` fixing `CasIdentifier::Filesystem`, `CasSymlinkPolicyForm::ZeroSymlinks`, `CasCiphertextIsolationForm::IndependentFromSeedHostObligations`, and `CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth`.
//!   Dependency: `CasQuotaBytes::get` and `CasTarballByteLimit::get` from [`cas_port::declaration`].
//!   Outcome: returns `Ok(FilesystemCasSettings)` exposing all stored fields and fixed policy invariants via accessors.
//! - `BRANCH-SETTINGS-WITH-DEFAULTS-FOR-ROOT`: Condition: `params.cas_root_path` is a validated `FilesystemCasRootPath`.
//!   Decision: constructs `FilesystemCasSettings` infallibly using `FilesystemCasStagingSubdir::default_staging()`, `DEFAULT_CAS_QUOTA_FORM`, `DEFAULT_CAS_EVICTION_FORM`, `CasTarballByteLimit::from_preset(CasTarballLimitPresetParams { preset: DEFAULT_CAS_TARBALL_LIMIT_PRESET })`, `FilesystemCasCallDeadline::default_deadline()`, `FilesystemCasConcurrencyLimit::default_limit()`, and `FilesystemCasPinCardinalityLimit::default_limit()`.
//!   Dependency: `CasTarballByteLimit::from_preset` from [`cas_port::declaration`].
//!   Outcome: returns `FilesystemCasSettings` carrying every declared default.
//!
//! Branches (`admit_filesystem_cas_settings_json_bytes`):
//! - `BRANCH-ADMIT-BYTES-REJECT-OVERSIZED`: Condition: `params.raw_json.len() > MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES`.
//!   Decision: refuses oversized raw JSON configuration document before calling `serde_json::from_slice` (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(FilesystemCasSettingsError::RawJsonExceedsCeiling { actual_bytes: params.raw_json.len(), max_bytes: MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES })`.
//! - `BRANCH-ADMIT-BYTES-REJECT-MALFORMED-SYNTAX`: Condition: `params.raw_json.len() <= MAX_FILESYSTEM_CAS_SETTINGS_JSON_BYTES` and `serde_json::from_slice::<serde_json::Value>(params.raw_json)` fails.
//!   Decision: refuses malformed UTF-8 or invalid JSON syntax with a secret-free configuration refusal (`XA-01`).
//!   Dependency: `serde_json::from_slice`.
//!   Outcome: returns `Err(FilesystemCasSettingsError::MalformedJsonSyntax)`.
//! - `BRANCH-ADMIT-BYTES-DELEGATE-VALUE`: Condition: `params.raw_json` parses into a `serde_json::Value`.
//!   Decision: delegates parsed value to `admit_filesystem_cas_settings_value`.
//!   Dependency: `serde_json::from_slice` and `admit_filesystem_cas_settings_value`.
//!   Outcome: returns the exact `FilesystemCasSettingsReturn` from `admit_filesystem_cas_settings_value`.
//!
//! Branches (`admit_filesystem_cas_settings_value`):
//! - `BRANCH-ADMIT-VALUE-REJECT-DEPTH-EXCEEDED`: Condition: iterative depth inspection of `params.document` exceeds `MAX_FILESYSTEM_CAS_SETTINGS_JSON_DEPTH` (`4_usize`).
//!   Decision: refuses deeply nested JSON documents without unbounded stack recursion (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(FilesystemCasSettingsError::JsonDepthExceedsCeiling { max_depth: MAX_FILESYSTEM_CAS_SETTINGS_JSON_DEPTH })`.
//! - `BRANCH-ADMIT-VALUE-REJECT-NON-OBJECT-ROOT`: Condition: `params.document` is within depth bounds and is not `serde_json::Value::Object`.
//!   Decision: refuses non-object top-level JSON documents (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(FilesystemCasSettingsError::UnexpectedJsonType { field: None, expected: FilesystemCasJsonExpectedType::Object })`.
//! - `BRANCH-ADMIT-VALUE-REJECT-UNKNOWN-KEY`: Condition: the top-level JSON object contains any key matching none of `FilesystemCasSettingsField::ALL` spellings.
//!   Decision: refuses unrecognized configuration keys fail-closed rather than silently ignoring them (`XA-01`).
//!   Dependency: `FilesystemCasSettingsField::name`.
//!   Outcome: returns `Err(FilesystemCasSettingsError::UnknownSettingsKey)`.
//! - `BRANCH-ADMIT-VALUE-REJECT-SCHEMA-VERSION`: Condition: `schema_version` is absent, is not an unsigned JSON integer (`as_u64()`), or its value differs from `u64::from(FILESYSTEM_CAS_SETTINGS_SCHEMA_VERSION_V1)`.
//!   Decision: enforces explicit versioned configuration intake (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err` carrying `MissingRequiredField { field: SchemaVersion }`, `UnexpectedJsonType { field: Some(SchemaVersion), expected: UnsignedInteger }`, or `UnsupportedSchemaVersion { declared_version, supported_version: FILESYSTEM_CAS_SETTINGS_SCHEMA_VERSION_V1 }`.
//! - `BRANCH-ADMIT-VALUE-REJECT-REQUIRED-OR-TYPED-FIELD`: Condition: required `cas_root_path` is absent, or any present field carries a JSON value whose kind differs from its declared expected type (`String` for `cas_root_path`, `staging_subdir_name`, `quota_mode`, `eviction_policy`, `symlink_policy`, `ciphertext_isolation`, `hit_access_boundary`; `UnsignedInteger` for `max_retained_bytes`, `max_tarball_bytes`, `call_deadline_millis`, `max_concurrent_commits`, `max_pinned_projects_per_root`).
//!   Decision: narrows each untrusted JSON field on entry before domain validation (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err` carrying `MissingRequiredField { field: CasRootPath }` or `UnexpectedJsonType { field: Some(field), expected }`.
//! - `BRANCH-ADMIT-VALUE-REJECT-NON-COMPLIANT-POLICY-OVERRIDE`: Condition: optional `symlink_policy`, `ciphertext_isolation`, or `hit_access_boundary` is present and either fails [`cas_port::declaration`]'s `try_from_name` admission or resolves to `CasSymlinkPolicyForm::SymlinksPermitted`, `CasCiphertextIsolationForm::SharedWithCiphertextStore`, or `CasHitAccessBoundaryForm::RequiresRemoteOrAuthorization`.
//!   Decision: delegates spelling admission to [`cas_port::declaration`] and refuses any policy override that weakens zero-symlink (`PR-04`), ciphertext-isolation (`PR-05`), or local-only hit-serving (`PR-06`) invariants.
//!   Dependency: `CasSymlinkPolicyForm::try_from_name`, `CasCiphertextIsolationForm::try_from_name`, and `CasHitAccessBoundaryForm::try_from_name` from [`cas_port::declaration`].
//!   Outcome: returns `Err(FilesystemCasSettingsError::Declaration(error))` on unknown spelling or `Err(FilesystemCasSettingsError::NonCompliantPolicyOverride { field })` on non-compliant variant.
//! - `BRANCH-ADMIT-VALUE-REJECT-QUOTA-MODE-MISMATCH`: Condition: resolved `quota_mode` is `CasQuotaMode::UnboundedRetention` while `max_retained_bytes` is present, or `CasQuotaMode::BoundedBytes` while `max_retained_bytes` is absent.
//!   Decision: refuses contradictory quota-mode and byte-ceiling combinations (`PR-05`, `XA-01`).
//!   Dependency: `CasQuotaMode::try_from_name` from [`cas_port::declaration`].
//!   Outcome: returns `Err(FilesystemCasSettingsError::UnexpectedMaxRetainedBytesForUnboundedQuota)` or `Err(FilesystemCasSettingsError::MissingMaxRetainedBytesForBoundedQuota)`.
//! - `BRANCH-ADMIT-VALUE-REJECT-DOMAIN-OR-BOUNDS`: Condition: any present field violates its path rule, [`cas_port::declaration`] spelling/bound constructor (`CasQuotaMode::try_from_name`, `CasQuotaBytes::try_new`, `CasEvictionFormDescriptor::try_from_name`, `CasTarballByteLimit::try_new`), operational bound (`FilesystemCasCallDeadline::try_new`, `FilesystemCasConcurrencyLimit::try_new`, `FilesystemCasPinCardinalityLimit::try_new`, including integer narrowing overflow from `u64` into `u16`/`u32`), or cross-field quota-versus-tarball check (`FilesystemCasSettings::try_new`).
//!   Decision: surfaces the exact typed domain, declaration, or bound refusal without mutating any external state (`XA-01`, `PR-04`, `PR-05`, `PR-06`).
//!   Dependency: `FilesystemCasRootPath::try_new`, `FilesystemCasStagingSubdir::try_new`, `FilesystemCasCallDeadline::try_new`, `FilesystemCasConcurrencyLimit::try_new`, `FilesystemCasPinCardinalityLimit::try_new`, `FilesystemCasSettings::try_new`, and [`cas_port::declaration`] admission functions.
//!   Outcome: returns the exact `Err(FilesystemCasSettingsError)` variant.
//! - `BRANCH-ADMIT-VALUE-SUCCESS`: Condition: every required field is present, every present optional field passes type, spelling, policy-invariant, and bound checks, and omitted optional fields resolve to their declared defaults (`DEFAULT_CAS_STAGING_SUBDIR_NAME`, `DEFAULT_CAS_QUOTA_FORM`, `DEFAULT_CAS_EVICTION_FORM`, `DEFAULT_CAS_TARBALL_LIMIT_PRESET`, `DEFAULT_CAS_CALL_DEADLINE_MILLIS`, `DEFAULT_CAS_MAX_CONCURRENT_COMMITS`, `DEFAULT_CAS_MAX_PINNED_PROJECTS_PER_ROOT`).
//!   Decision: assembles and validates `FilesystemCasSettings` via `FilesystemCasSettings::try_new`.
//!   Dependency: `FilesystemCasRootPath::try_new`, `FilesystemCasStagingSubdir::try_new` / `default_staging`, `FilesystemCasCallDeadline::try_new` / `default_deadline`, `FilesystemCasConcurrencyLimit::try_new` / `default_limit`, `FilesystemCasPinCardinalityLimit::try_new` / `default_limit`, `FilesystemCasSettings::try_new`, and [`cas_port::declaration`] constructors.
//!   Outcome: returns `Ok(FilesystemCasSettings)`.
//!
//! Branches (`FilesystemCasSettingsError::fmt` for `std::fmt::Display` and `FilesystemCasSettingsError::source` for `std::error::Error`):
//! - `BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE`: Condition: any `FilesystemCasSettingsError` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` with zero wildcard arms formats a secret-free diagnostic message using numeric bounds and closed-set `.name()` spellings alone and returns `Some(inner)` on `Declaration(inner)` and `None` on every local variant.
//!   Dependency: `FilesystemCasSettingsField::name`, `FilesystemCasJsonExpectedType::name`, `FilesystemCasPathRejectionReason::name`, and `CasDeclarationError::fmt` from [`cas_port::declaration`].
//!   Outcome: writes a secret-free diagnostic string or returns the exact underlying `Option<&(dyn std::error::Error + 'static)>`.

mod admission;
mod diagnostics;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admission;
#[cfg(test)]
mod test_settings;

use std::time::Duration;

use cas_port::declaration::{
    CasCiphertextIsolationForm, CasEvictionFormDescriptor, CasHitAccessBoundaryForm, CasIdentifier,
    CasQuotaFormDescriptor, CasSymlinkPolicyForm, CasTarballByteLimit, CasTarballLimitPresetParams,
};

pub use admission::{
    admit_filesystem_cas_settings_json_bytes, admit_filesystem_cas_settings_value,
};
pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

fn is_absolute_platform_root(raw: &str) -> bool {
    if raw.starts_with('/') || raw.starts_with("\\\\") {
        return true;
    }
    match raw.as_bytes().split_first_chunk::<3>() {
        Some((&[drive, colon, sep], _)) => {
            drive.is_ascii_alphabetic() && colon == b':' && (sep == b'\\' || sep == b'/')
        }
        None => false,
    }
}

impl FilesystemCasRootPath {
    /// Validates and constructs a holder-scoped plaintext CAS root directory path (`PR-04`, `PR-05`).
    pub fn try_new(params: FilesystemCasRootPathParams) -> FilesystemCasRootPathReturn {
        if params.raw.len() < MIN_CAS_ROOT_PATH_BYTES {
            return Err(FilesystemCasSettingsError::InvalidPath {
                field: FilesystemCasSettingsField::CasRootPath,
                reason: FilesystemCasPathRejectionReason::Empty,
            });
        }
        if params.raw.len() > MAX_CAS_ROOT_PATH_BYTES {
            return Err(FilesystemCasSettingsError::InvalidPath {
                field: FilesystemCasSettingsField::CasRootPath,
                reason: FilesystemCasPathRejectionReason::ExceedsMaxLength,
            });
        }
        if params.raw.as_bytes().contains(&0_u8) {
            return Err(FilesystemCasSettingsError::InvalidPath {
                field: FilesystemCasSettingsField::CasRootPath,
                reason: FilesystemCasPathRejectionReason::ContainsNulByte,
            });
        }
        if !is_absolute_platform_root(&params.raw) {
            return Err(FilesystemCasSettingsError::InvalidPath {
                field: FilesystemCasSettingsField::CasRootPath,
                reason: FilesystemCasPathRejectionReason::NotAbsolute,
            });
        }
        if params.raw.split(['/', '\\']).any(|segment| segment == "..") {
            return Err(FilesystemCasSettingsError::InvalidPath {
                field: FilesystemCasSettingsField::CasRootPath,
                reason: FilesystemCasPathRejectionReason::ContainsParentTraversal,
            });
        }
        Ok(Self { raw: params.raw })
    }

    /// Returns the validated CAS root path string slice.
    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

impl FilesystemCasStagingSubdir {
    /// Validates and constructs a single-segment staging subdirectory label (`PR-04`).
    pub fn try_new(params: FilesystemCasStagingSubdirParams) -> FilesystemCasStagingSubdirReturn {
        if params.name.len() < MIN_CAS_STAGING_SUBDIR_BYTES {
            return Err(FilesystemCasSettingsError::InvalidPath {
                field: FilesystemCasSettingsField::StagingSubdirName,
                reason: FilesystemCasPathRejectionReason::Empty,
            });
        }
        if params.name.len() > MAX_CAS_STAGING_SUBDIR_BYTES {
            return Err(FilesystemCasSettingsError::InvalidPath {
                field: FilesystemCasSettingsField::StagingSubdirName,
                reason: FilesystemCasPathRejectionReason::ExceedsMaxLength,
            });
        }
        if params.name.as_bytes().contains(&0_u8) {
            return Err(FilesystemCasSettingsError::InvalidPath {
                field: FilesystemCasSettingsField::StagingSubdirName,
                reason: FilesystemCasPathRejectionReason::ContainsNulByte,
            });
        }
        if params.name.contains(['/', '\\']) {
            return Err(FilesystemCasSettingsError::InvalidPath {
                field: FilesystemCasSettingsField::StagingSubdirName,
                reason: FilesystemCasPathRejectionReason::ContainsPathSeparator,
            });
        }
        if params.name == "." || params.name == ".." {
            return Err(FilesystemCasSettingsError::InvalidPath {
                field: FilesystemCasSettingsField::StagingSubdirName,
                reason: FilesystemCasPathRejectionReason::ReservedDotSegment,
            });
        }
        Ok(Self { name: params.name })
    }

    /// Returns the default staging subdirectory label ([`DEFAULT_CAS_STAGING_SUBDIR_NAME`]).
    pub fn default_staging() -> Self {
        Self {
            name: DEFAULT_CAS_STAGING_SUBDIR_NAME.to_owned(),
        }
    }

    /// Returns the validated staging subdirectory label string slice.
    pub fn as_str(&self) -> &str {
        &self.name
    }
}

impl FilesystemCasCallDeadline {
    /// Validates and constructs an operational call deadline (`XA-01`, `PR-04`, `PR-06`).
    pub fn try_new(params: FilesystemCasCallDeadlineParams) -> FilesystemCasCallDeadlineReturn {
        if params.millis < MIN_CAS_CALL_DEADLINE_MILLIS
            || params.millis > MAX_CAS_CALL_DEADLINE_MILLIS
        {
            return Err(FilesystemCasSettingsError::CallDeadlineOutOfBounds {
                declared_millis: params.millis,
                min_millis: MIN_CAS_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CAS_CALL_DEADLINE_MILLIS,
            });
        }
        Ok(Self {
            millis: params.millis,
        })
    }

    /// Returns the default operational call deadline ([`DEFAULT_CAS_CALL_DEADLINE_MILLIS`]).
    pub const fn default_deadline() -> Self {
        Self {
            millis: DEFAULT_CAS_CALL_DEADLINE_MILLIS,
        }
    }

    /// Returns the deadline in milliseconds.
    pub const fn as_millis(self) -> u64 {
        self.millis
    }

    /// Returns the deadline as a [`Duration`].
    pub const fn as_duration(self) -> Duration {
        Duration::from_millis(self.millis)
    }
}

impl FilesystemCasConcurrencyLimit {
    /// Validates and constructs a concurrent staging commit ceiling (`PR-04`).
    pub fn try_new(
        params: FilesystemCasConcurrencyLimitParams,
    ) -> FilesystemCasConcurrencyLimitReturn {
        if params.max_concurrent_commits < MIN_CAS_MAX_CONCURRENT_COMMITS
            || params.max_concurrent_commits > MAX_CAS_MAX_CONCURRENT_COMMITS
        {
            return Err(FilesystemCasSettingsError::ConcurrencyLimitOutOfBounds {
                declared_limit: u64::from(params.max_concurrent_commits),
                min_limit: MIN_CAS_MAX_CONCURRENT_COMMITS,
                max_limit: MAX_CAS_MAX_CONCURRENT_COMMITS,
            });
        }
        Ok(Self {
            max_concurrent_commits: params.max_concurrent_commits,
        })
    }

    /// Returns the default concurrent staging commit ceiling ([`DEFAULT_CAS_MAX_CONCURRENT_COMMITS`]).
    pub const fn default_limit() -> Self {
        Self {
            max_concurrent_commits: DEFAULT_CAS_MAX_CONCURRENT_COMMITS,
        }
    }

    /// Returns the maximum concurrent staging commits.
    pub const fn get(self) -> u16 {
        self.max_concurrent_commits
    }
}

impl FilesystemCasPinCardinalityLimit {
    /// Validates and constructs a per-artifact live-project pin cardinality ceiling (`PR-05`).
    pub fn try_new(
        params: FilesystemCasPinCardinalityLimitParams,
    ) -> FilesystemCasPinCardinalityLimitReturn {
        if params.max_pinned_projects_per_root < MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT
            || params.max_pinned_projects_per_root > MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT
        {
            return Err(FilesystemCasSettingsError::PinCardinalityLimitOutOfBounds {
                declared_limit: u64::from(params.max_pinned_projects_per_root),
                min_limit: MIN_CAS_MAX_PINNED_PROJECTS_PER_ROOT,
                max_limit: MAX_CAS_MAX_PINNED_PROJECTS_PER_ROOT,
            });
        }
        Ok(Self {
            max_pinned_projects_per_root: params.max_pinned_projects_per_root,
        })
    }

    /// Returns the default per-artifact live-project pin cardinality ceiling ([`DEFAULT_CAS_MAX_PINNED_PROJECTS_PER_ROOT`]).
    pub const fn default_limit() -> Self {
        Self {
            max_pinned_projects_per_root: DEFAULT_CAS_MAX_PINNED_PROJECTS_PER_ROOT,
        }
    }

    /// Returns the maximum pinned projects per root.
    pub const fn get(self) -> u32 {
        self.max_pinned_projects_per_root
    }
}

impl FilesystemCasSettings {
    /// Validates cross-field invariants and constructs [`FilesystemCasSettings`].
    pub fn try_new(params: FilesystemCasSettingsParams) -> FilesystemCasSettingsReturn {
        match params.quota_form {
            CasQuotaFormDescriptor::UnboundedRetention => {}
            CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes } => {
                if max_retained_bytes.get() < params.max_tarball_byte_limit.get() {
                    return Err(
                        FilesystemCasSettingsError::BoundedQuotaBelowTarballCeiling {
                            quota_bytes: max_retained_bytes.get(),
                            max_tarball_bytes: params.max_tarball_byte_limit.get(),
                        },
                    );
                }
            }
        }
        Ok(Self {
            cas_root_path: params.cas_root_path,
            staging_subdir: params.staging_subdir,
            quota_form: params.quota_form,
            eviction_form: params.eviction_form,
            max_tarball_byte_limit: params.max_tarball_byte_limit,
            call_deadline: params.call_deadline,
            concurrency_limit: params.concurrency_limit,
            pin_cardinality_limit: params.pin_cardinality_limit,
        })
    }

    /// Infallibly constructs [`FilesystemCasSettings`] with declared defaults for `params.cas_root_path`.
    pub fn with_defaults_for_root(params: FilesystemCasDefaultsForRootParams) -> Self {
        Self {
            cas_root_path: params.cas_root_path,
            staging_subdir: FilesystemCasStagingSubdir::default_staging(),
            quota_form: DEFAULT_CAS_QUOTA_FORM,
            eviction_form: DEFAULT_CAS_EVICTION_FORM,
            max_tarball_byte_limit: CasTarballByteLimit::from_preset(CasTarballLimitPresetParams {
                preset: DEFAULT_CAS_TARBALL_LIMIT_PRESET,
            }),
            call_deadline: FilesystemCasCallDeadline::default_deadline(),
            concurrency_limit: FilesystemCasConcurrencyLimit::default_limit(),
            pin_cardinality_limit: FilesystemCasPinCardinalityLimit::default_limit(),
        }
    }

    /// Returns the validated holder-scoped plaintext CAS root path.
    pub fn cas_root_path(&self) -> &FilesystemCasRootPath {
        &self.cas_root_path
    }

    /// Returns the validated single-segment staging subdirectory label.
    pub fn staging_subdir(&self) -> &FilesystemCasStagingSubdir {
        &self.staging_subdir
    }

    /// Returns the configured plaintext CAS quota form.
    pub const fn quota_form(&self) -> CasQuotaFormDescriptor {
        self.quota_form
    }

    /// Returns the configured unpinned eviction policy.
    pub const fn eviction_form(&self) -> CasEvictionFormDescriptor {
        self.eviction_form
    }

    /// Returns the configured per-tarball byte ceiling.
    pub const fn max_tarball_byte_limit(&self) -> CasTarballByteLimit {
        self.max_tarball_byte_limit
    }

    /// Returns the configured operational call deadline.
    pub const fn call_deadline(&self) -> FilesystemCasCallDeadline {
        self.call_deadline
    }

    /// Returns the configured concurrent staging commit ceiling.
    pub const fn concurrency_limit(&self) -> FilesystemCasConcurrencyLimit {
        self.concurrency_limit
    }

    /// Returns the configured per-artifact live-project pin cardinality ceiling.
    pub const fn pin_cardinality_limit(&self) -> FilesystemCasPinCardinalityLimit {
        self.pin_cardinality_limit
    }

    /// Returns the fixed CAS family member identifier ([`CasIdentifier::Filesystem`]).
    pub const fn member_identifier(&self) -> CasIdentifier {
        CasIdentifier::Filesystem
    }

    /// Returns the fixed zero-symlink policy invariant (`PR-04`).
    pub const fn symlink_policy(&self) -> CasSymlinkPolicyForm {
        CasSymlinkPolicyForm::ZeroSymlinks
    }

    /// Returns the fixed ciphertext-isolation invariant (`PR-05`).
    pub const fn ciphertext_isolation(&self) -> CasCiphertextIsolationForm {
        CasCiphertextIsolationForm::IndependentFromSeedHostObligations
    }

    /// Returns the fixed local-only hit access boundary invariant (`PR-06`).
    pub const fn hit_access_boundary(&self) -> CasHitAccessBoundaryForm {
        CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth
    }
}
