//! Holder-scoped Windows Task Scheduler task name, folder prefix, lock root, supervisor deadline, and retry-backoff configuration admission narrowing untrusted JSON documents for `LifecycleIdentifier::ScheduledTask` over [`lifecycle_port::declaration`].
//!
//! This plan-only leaf settings folder owns pre-fold configuration admission (`ConfigurationRefusal`) for `adapter-lifecycle-scheduled-task` with zero `Default`, `Arc`, `Rc`, `tracing`, or `unsafe` obligations and zero `bench.rs`.
//! Target platform (`LifecycleHostPlatform::Windows`), privilege scope (`LifecyclePrivilegeScope::UserPersistent`), lock scope (`LifecycleLockScope::UserPrincipalSingleInstance`), and member identifier (`LifecycleIdentifier::ScheduledTask`) are fixed non-configurable adapter constants rather than JSON fields, eliminating cross-OS or privilege-escalation configuration ambiguity.
//! Every untrusted `serde_json::Value` document passes bounded iterative pre-parse depth, node, and serialized-byte checks before key and field validation, and any unrecognized key, missing required field, wrong JSON type, invalid identifier or path, or out-of-range operational bound fails closed with a distinct `ScheduledTaskSettingsError`.
//!
//! Requirements:
//! - `XA-01`
//! - `SI-06@v2`
//! - `IC-03@v2`
//!
//! Architectural surface and owned types:
//! - Non-configurable Windows Task Scheduler adapter identity constants:
//!   - `SCHEDULED_TASK_LIFECYCLE_IDENTIFIER: LifecycleIdentifier = LifecycleIdentifier::ScheduledTask`.
//!   - `SCHEDULED_TASK_HOST_PLATFORM: LifecycleHostPlatform = LifecycleHostPlatform::Windows`.
//!   - `SCHEDULED_TASK_PRIVILEGE_SCOPE: LifecyclePrivilegeScope = LifecyclePrivilegeScope::UserPersistent`.
//!   - `SCHEDULED_TASK_LOCK_SCOPE: LifecycleLockScope = LifecycleLockScope::UserPrincipalSingleInstance`.
//! - Pre-parse JSON intake ceilings, string-width bounds, and fail-closed operational defaults:
//!   - Pre-parse JSON ceilings (`XA-01`): `MAX_SETTINGS_DOCUMENT_BYTES: usize = 4_096` (`4 KiB` serialized UTF-8 byte ceiling), `MAX_SETTINGS_JSON_DEPTH: usize = 4` (nesting depth ceiling with the root object at depth `1`), `MAX_SETTINGS_JSON_NODES: usize = 64` (total JSON value and object-entry node ceiling), and `MAX_SETTINGS_OBJECT_KEYS: usize = 16` (top-level object key ceiling).
//!   - Task folder prefix bounds: `MIN_TASK_FOLDER_PREFIX_BYTES: usize = 2`, `MAX_TASK_FOLDER_PREFIX_BYTES: usize = 128`, and `DEFAULT_SCHEDULED_TASK_FOLDER_PREFIX: &str = "\\ChainTorrent"`.
//!   - Lock root path bounds: `MIN_LOCK_ROOT_BYTES: usize = 4` and `MAX_LOCK_ROOT_BYTES: usize = 240` (reserving headroom below Windows `MAX_PATH` `260` for lock filename suffixes; `lock_root` carries no ambient default and must be supplied explicitly by the composition root or settings catalogue).
//!   - Task name default: `DEFAULT_SCHEDULED_TASK_NAME: &str = "chaintorrent-daemon"` (validated through `LifecycleUnitName::try_new` from [`lifecycle_port::declaration`] within `MIN_LIFECYCLE_UNIT_NAME_BYTES..=MAX_LIFECYCLE_UNIT_NAME_BYTES`, `1..=64`).
//!   - Supervisor deadline and retry-backoff bounds and fail-closed defaults: `DEFAULT_SUPERVISOR_DEADLINE_MILLIS: u64 = 15_000` (bounded inclusively to `MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS`, `500..=300_000`, from [`lifecycle_port::declaration`]), `MIN_RETRY_ATTEMPTS: u32 = 0`, `MAX_RETRY_ATTEMPTS: u32 = 8`, `DEFAULT_MAX_RETRY_ATTEMPTS: u32 = 0` (fail-closed zero retries unless explicitly opted in), `MIN_RETRY_BACKOFF_MILLIS: u64 = 50`, `MAX_RETRY_BACKOFF_MILLIS: u64 = 30_000`, `DEFAULT_INITIAL_RETRY_BACKOFF_MILLIS: u64 = 100`, and `DEFAULT_MAX_RETRY_BACKOFF_MILLIS: u64 = 2_000`.
//! - Closed domain, schema-version, and field identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<<Identifier>, ScheduledTaskSettingsError>`, delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved so zeroed memory never aliases a variant), and `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (`TryFrom<u8>`):
//!   - `ScheduledTaskSettingsDomain` (`ScheduledTaskSettingsDomainAdmissionReturn`; `Domain`, `SchemaVersion`, `Field`, spellings `"domain"`, `"schema_version"`, `"field"`, wire codes `1_u8..=3_u8`) typing unknown-spelling and unknown-wire-code refusals without holding domain names as free text.
//!   - `ScheduledTaskSettingsSchemaVersion` (`ScheduledTaskSettingsSchemaVersionAdmissionReturn`; `V1`, spelling `"v1"`, wire code `1_u8`) identifying the additive-versioned settings document schema.
//!   - `ScheduledTaskSettingsField` (`ScheduledTaskSettingsFieldAdmissionReturn`; `SchemaVersion`, `TaskName`, `TaskFolderPrefix`, `LockRoot`, `SupervisorDeadlineMillis`, `MaxRetryAttempts`, `InitialRetryBackoffMillis`, `MaxRetryBackoffMillis`, snake-case JSON key spellings `"schema_version"`, `"task_name"`, `"task_folder_prefix"`, `"lock_root"`, `"supervisor_deadline_millis"`, `"max_retry_attempts"`, `"initial_retry_backoff_millis"`, `"max_retry_backoff_millis"`, wire codes `1_u8..=8_u8`).
//! - Validated value objects (private fields, zero `Default`, zero `Arc`/`Rc`, `Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `ScheduledTaskFolderPrefix` (`Display`): constructed via `ScheduledTaskFolderPrefix::try_new(params: ScheduledTaskFolderPrefixConstructorParams) -> ScheduledTaskFolderPrefixTryNewReturn` (`ScheduledTaskFolderPrefixConstructorParams { pub prefix: String }`), requiring byte length in `MIN_TASK_FOLDER_PREFIX_BYTES..=MAX_TASK_FOLDER_PREFIX_BYTES` (`2..=128`), a leading backslash `\` (`0x5C`), no trailing backslash, no `\\` or `..` sequences, no ASCII control characters, and non-empty backslash-delimited segments composed strictly of ASCII `[A-Za-z0-9._-]`; exposes `as_str(&self) -> &str` and `as_bytes(&self) -> &[u8]`.
//!   - `ScheduledTaskLockRoot` (`Display`): constructed via `ScheduledTaskLockRoot::try_new(params: ScheduledTaskLockRootConstructorParams) -> ScheduledTaskLockRootTryNewReturn` (`ScheduledTaskLockRootConstructorParams { pub root: String }`), requiring byte length in `MIN_LOCK_ROOT_BYTES..=MAX_LOCK_ROOT_BYTES` (`4..=240`), an ASCII drive-letter absolute root prefix `[A-Za-z]:\` followed by at least one named subdirectory segment, no trailing backslash, no `\\`, `.`, or `..` path segments, no forward slashes `/`, no UNC or device prefix (`\\server`, `\\?\`, `\\.\`), no ASCII control characters, and no Windows reserved characters (`:`, `*`, `?`, `"`, `<`, `>`, `|`) outside the drive prefix; exposes `as_str(&self) -> &str` and `as_bytes(&self) -> &[u8]`.
//!   - Rationale: constraining `ScheduledTaskFolderPrefix` to Task Scheduler folder syntax and `ScheduledTaskLockRoot` to a local drive subdirectory prevents XML/COM task-path injection, cross-principal lock hijacking, and network-share or device-namespace redirection.
//!   - `ScheduledTaskLifecycleSettings`: private validated holder for `schema_version: ScheduledTaskSettingsSchemaVersion`, `task_name: LifecycleUnitName`, `task_folder_prefix: ScheduledTaskFolderPrefix`, `lock_root: ScheduledTaskLockRoot`, `supervisor_deadline_millis: u64`, `max_retry_attempts: u32`, `initial_retry_backoff_millis: u64`, and `max_retry_backoff_millis: u64`.
//!     Exposes fixed-identity accessors `const fn lifecycle_identifier(&self) -> LifecycleIdentifier`, `const fn host_platform(&self) -> LifecycleHostPlatform`, `const fn privilege_scope(&self) -> LifecyclePrivilegeScope`, and `const fn lock_scope(&self) -> LifecycleLockScope`, plus admitted-field accessors `const fn schema_version(&self) -> ScheduledTaskSettingsSchemaVersion`, `fn task_name(&self) -> &LifecycleUnitName`, `fn task_folder_prefix(&self) -> &ScheduledTaskFolderPrefix`, `fn lock_root(&self) -> &ScheduledTaskLockRoot`, `const fn supervisor_deadline_millis(&self) -> u64`, `const fn max_retry_attempts(&self) -> u32`, `const fn initial_retry_backoff_millis(&self) -> u64`, and `const fn max_retry_backoff_millis(&self) -> u64`.
//! - Strict four-slot validating standalone settings admission:
//!   - `ScheduledTaskSettingsAdmissionDeps {}` (fieldless, `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero `Default`, zero port collaborators).
//!   - `ScheduledTaskSettingsAdmissionParams {}` (fieldless, `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero `Default`; all bounds and Windows Task Scheduler constants are compile-time constants).
//!   - `ScheduledTaskSettingsAdmissionSuccessReturn = ScheduledTaskLifecycleSettings`, `ScheduledTaskSettingsAdmissionErrorReturn = ScheduledTaskSettingsError`, `ScheduledTaskSettingsAdmissionReturn = Result<ScheduledTaskSettingsAdmissionSuccessReturn, ScheduledTaskSettingsAdmissionErrorReturn>`, and `ScheduledTaskSettingsAdmissionFn = fn(&ScheduledTaskSettingsAdmissionDeps, ScheduledTaskSettingsAdmissionParams, serde_json::Value) -> ScheduledTaskSettingsAdmissionReturn`.
//!   - Primary function `pub fn admit_scheduled_task_settings(deps: &ScheduledTaskSettingsAdmissionDeps, params: ScheduledTaskSettingsAdmissionParams, payload: serde_json::Value) -> ScheduledTaskSettingsAdmissionReturn`.
//! - Distinct pre-fold configuration refusal error `ScheduledTaskSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero secret bytes, separate from `LifecycleError` and `ScheduledTaskLifecycleError`):
//!   - `DocumentExceedsMaxDepth { actual_depth: usize, max_depth: usize }`
//!   - `DocumentExceedsMaxNodes { actual_nodes: usize, max_nodes: usize }`
//!   - `DocumentExceedsMaxBytes { actual_bytes: usize, max_bytes: usize }`
//!   - `DocumentNotObject`
//!   - `ObjectExceedsMaxKeys { actual_keys: usize, max_keys: usize }`
//!   - `UnknownField { field: String }`
//!   - `MissingRequiredField { field: ScheduledTaskSettingsField }`
//!   - `InvalidFieldType { field: ScheduledTaskSettingsField }`
//!   - `UnknownIdentifierName { domain: ScheduledTaskSettingsDomain, unrecognized_name: String }`
//!   - `UnknownWireCode { domain: ScheduledTaskSettingsDomain, wire_code: u8 }`
//!   - `InvalidTaskName(LifecycleDeclarationError)` (preserving `LifecycleDeclarationError` from [`lifecycle_port::declaration`] unchanged)
//!   - `InvalidTaskFolderPrefix { byte_length: usize }`
//!   - `InvalidLockRoot { byte_length: usize }`
//!   - `SupervisorDeadlineOutOfBounds { supervisor_deadline_millis: u64, min_millis: u64, max_millis: u64 }`
//!   - `RetryAttemptsOutOfBounds { max_retry_attempts: u64, max_allowed: u32 }`
//!   - `RetryBackoffOutOfBounds { field: ScheduledTaskSettingsField, backoff_millis: u64, min_millis: u64, max_millis: u64 }`
//!   - `BackoffRangeInverted { initial_retry_backoff_millis: u64, max_retry_backoff_millis: u64 }`
//!   - `BackoffExceedsSupervisorDeadline { max_retry_backoff_millis: u64, supervisor_deadline_millis: u64 }`
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders for `ScheduledTaskSettingsAdmissionDeps`, `ScheduledTaskSettingsAdmissionParams`, `ScheduledTaskFolderPrefixConstructorParams` (`build_scheduled_task_folder_prefix`), `ScheduledTaskLockRootConstructorParams` (`build_scheduled_task_lock_root`), valid JSON configuration documents (`ScheduledTaskSettingsDocumentOverrides`, `build_valid_scheduled_task_settings_document`), and admitted `ScheduledTaskLifecycleSettings` (`build_scheduled_task_lifecycle_settings`).
//!   - Multi-sample seeded `proptest` generator `arb_valid_scheduled_task_settings_document` covering minimal required-only default documents, explicit override documents, and exact boundary extremes across every field.
//!   - Shrinking malformed-settings `proptest` generator `arb_malformed_scheduled_task_settings_document` covering depth, node, byte, and key-count ceiling breaches, non-object documents, unknown fields (including non-configurable platform or privilege keys), missing required fields, wrong JSON types, unknown schema versions, invalid task names, invalid folder prefixes, invalid/UNC/traversal/bare-drive lock roots, out-of-range deadlines/retries/backoffs, inverted backoff ranges, and backoffs exceeding the supervisor deadline.
//!   - Persisted regression fixture type `ScheduledTaskSettingsRegressionCase` replayed by `src/settings/test.rs`.
//! - Coverage-guided fuzz target contract (`fuzz/fuzz_targets/settings.rs` in `packages/adapter-lifecycle-scheduled-task/fuzz`, `fuzz/Cargo.toml`):
//!   - Exercises only the public and `test-support` surface across `admit_scheduled_task_settings` (decoding arbitrary input bytes through `serde_json::from_slice::<serde_json::Value>` and invoking `admit_scheduled_task_settings`), `ScheduledTaskFolderPrefix::try_new`, `ScheduledTaskLockRoot::try_new`, and every closed identifier's `try_from_name` and `try_from_wire_code` (`ScheduledTaskSettingsDomain`, `ScheduledTaskSettingsSchemaVersion`, `ScheduledTaskSettingsField`) with zero panics.
//!   - Fuzz configuration sets `MAX_FUZZ_INPUT_BYTES: usize = 8_192` (strictly greater than `MAX_SETTINGS_DOCUMENT_BYTES = 4_096` so oversized pre-parse ceiling refusals are exercised alongside valid and near-ceiling inputs) and bounds each execution to at most `50_000` runs or `30` seconds (`-max_len=8192 -runs=50000 -max_total_time=30`).
//!   - Dispatched exclusively by `orchestrate` through `run-checks` on every `settings` folder change and release gate, seeded from `arb_malformed_scheduled_task_settings_document`, with every reduced failing input persisted as a `ScheduledTaskSettingsRegressionCase` fixture replayed by the unit tests.
//!
//! Branches (canonical closed-set ordering across `ScheduledTaskSettingsDomain`, `ScheduledTaskSettingsSchemaVersion`, and `ScheduledTaskSettingsField`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members of `ScheduledTaskSettingsDomain::ALL`, `ScheduledTaskSettingsSchemaVersion::ALL`, or `ScheduledTaskSettingsField::ALL` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending declaration and `wire_code` order matching `ALL`.
//!   Dependency: `Ord::cmp` and each identifier's `wire_code`.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord` and `wire_code`, and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.
//!
//! Branches (closed-set `name`, `try_from_name`, `wire_code`, and `try_from_wire_code` across `ScheduledTaskSettingsDomain`, `ScheduledTaskSettingsSchemaVersion`, and `ScheduledTaskSettingsField`):
//! - `BRANCH-IDENTIFIER-SPELLING`:
//!   Condition: any closed variant of `ScheduledTaskSettingsDomain`, `ScheduledTaskSettingsSchemaVersion`, or `ScheduledTaskSettingsField` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`:
//!   Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison across `ALL` locates the unique owning variant.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed at the text boundary.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(ScheduledTaskSettingsError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-WIRE-CODE`:
//!   Condition: any closed variant of `ScheduledTaskSettingsDomain`, `ScheduledTaskSettingsSchemaVersion`, or `ScheduledTaskSettingsField` is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`1_u8..=N_u8`).
//!   Dependency: none.
//!   Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: total wire-code check across `ALL` selects the owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (`0_u8` or out-of-range code).
//!   Decision: wire-code check rejects unrecognized or zero wire code fail-closed.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(ScheduledTaskSettingsError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`ScheduledTaskFolderPrefix::try_new`, `as_str`, `as_bytes`, and `std::fmt::Display`):
//! - `BRANCH-TASK-FOLDER-PREFIX-INVALID`:
//!   Condition: `params.prefix` has byte length outside `MIN_TASK_FOLDER_PREFIX_BYTES..=MAX_TASK_FOLDER_PREFIX_BYTES` (`2..=128`), lacks a leading `\`, ends with `\`, contains `\\` or `..`, contains an ASCII control character, or contains a segment with any byte outside ASCII `[A-Za-z0-9._-]`.
//!   Decision: rejects malformed, oversized, traversal-capable, or non-canonical Task Scheduler folder prefix before sealing into `ScheduledTaskFolderPrefix`.
//!   Dependency: none.
//!   Outcome: returns `Err(ScheduledTaskSettingsError::InvalidTaskFolderPrefix { byte_length: params.prefix.len() })`.
//! - `BRANCH-TASK-FOLDER-PREFIX-VALID-AND-PROJECTIONS`:
//!   Condition: `params.prefix` has byte length in `2..=128`, starts with `\`, does not end with `\`, contains no `\\` or `..`, and every backslash-delimited segment is non-empty ASCII `[A-Za-z0-9._-]`.
//!   Decision: seals `params.prefix` into `ScheduledTaskFolderPrefix`, borrowing `&str` on `as_str`, `&[u8]` on `as_bytes`, and writing `self.as_str()` in `Display::fmt`.
//!   Dependency: `std::fmt::Formatter::write_str` on `Display::fmt`.
//!   Outcome: returns `Ok(ScheduledTaskFolderPrefix)` and canonical borrowed projections.
//!
//! Branches (`ScheduledTaskLockRoot::try_new`, `as_str`, `as_bytes`, and `std::fmt::Display`):
//! - `BRANCH-LOCK-ROOT-INVALID`:
//!   Condition: `params.root` has byte length outside `MIN_LOCK_ROOT_BYTES..=MAX_LOCK_ROOT_BYTES` (`4..=240`), lacks an ASCII drive-letter prefix `[A-Za-z]:\` followed by at least one named subdirectory segment, ends with `\`, contains `\\`, `/`, `.`, or `..` segments, starts with a UNC or device prefix, contains ASCII control characters, or contains Windows reserved characters (`:`, `*`, `?`, `"`, `<`, `>`, `|`) outside the drive prefix.
//!   Decision: rejects relative, bare-drive, UNC/device, traversal-capable, oversized, or syntactically invalid Windows lock root paths before sealing into `ScheduledTaskLockRoot`.
//!   Dependency: none.
//!   Outcome: returns `Err(ScheduledTaskSettingsError::InvalidLockRoot { byte_length: params.root.len() })`.
//! - `BRANCH-LOCK-ROOT-VALID-AND-PROJECTIONS`:
//!   Condition: `params.root` has byte length in `4..=240`, begins with `[A-Za-z]:\` followed by one or more valid non-traversal subdirectory segments separated by single `\`, and contains no trailing `\`, control bytes, or reserved characters.
//!   Decision: seals `params.root` into `ScheduledTaskLockRoot`, borrowing `&str` on `as_str`, `&[u8]` on `as_bytes`, and writing `self.as_str()` in `Display::fmt`.
//!   Dependency: `std::fmt::Formatter::write_str` on `Display::fmt`.
//!   Outcome: returns `Ok(ScheduledTaskLockRoot)` and canonical borrowed projections.
//!
//! Branches (`admit_scheduled_task_settings` and `ScheduledTaskLifecycleSettings` accessors):
//! - `BRANCH-ADMIT-REFUSE-DOCUMENT-EXCEEDS-MAX-DEPTH`:
//!   Condition: iterative stack-bounded traversal of `payload` encounters nesting depth strictly greater than `MAX_SETTINGS_JSON_DEPTH` (`4`).
//!   Decision: aborts traversal before field parsing to bound CPU and memory work on deeply nested untrusted JSON.
//!   Dependency: none.
//!   Outcome: returns `Err(ScheduledTaskSettingsError::DocumentExceedsMaxDepth { actual_depth, max_depth: MAX_SETTINGS_JSON_DEPTH })`.
//! - `BRANCH-ADMIT-REFUSE-DOCUMENT-EXCEEDS-MAX-NODES`:
//!   Condition: iterative traversal of `payload` visits strictly more than `MAX_SETTINGS_JSON_NODES` (`64`) JSON nodes while within depth bounds.
//!   Decision: aborts traversal before field parsing to bound fan-out on wide untrusted JSON trees.
//!   Dependency: none.
//!   Outcome: returns `Err(ScheduledTaskSettingsError::DocumentExceedsMaxNodes { actual_nodes, max_nodes: MAX_SETTINGS_JSON_NODES })`.
//! - `BRANCH-ADMIT-REFUSE-DOCUMENT-EXCEEDS-MAX-BYTES`:
//!   Condition: iterative traversal of `payload` accumulates a serialized JSON byte length strictly greater than `MAX_SETTINGS_DOCUMENT_BYTES` (`4_096`) while within depth and node bounds.
//!   Decision: aborts admission ahead of field validation to enforce the pre-parse `XA-01` byte ceiling without allocating a full serialized buffer.
//!   Dependency: none.
//!   Outcome: returns `Err(ScheduledTaskSettingsError::DocumentExceedsMaxBytes { actual_bytes, max_bytes: MAX_SETTINGS_DOCUMENT_BYTES })`.
//! - `BRANCH-ADMIT-REFUSE-NON-OBJECT-DOCUMENT`:
//!   Condition: bounded `payload` is not `serde_json::Value::Object`.
//!   Decision: refuses scalar, null, or array root documents at the configuration boundary.
//!   Dependency: none.
//!   Outcome: returns `Err(ScheduledTaskSettingsError::DocumentNotObject)`.
//! - `BRANCH-ADMIT-REFUSE-OBJECT-EXCEEDS-MAX-KEYS`:
//!   Condition: top-level JSON object holds strictly more than `MAX_SETTINGS_OBJECT_KEYS` (`16`) keys.
//!   Decision: refuses oversized top-level key maps ahead of field lookup.
//!   Dependency: none.
//!   Outcome: returns `Err(ScheduledTaskSettingsError::ObjectExceedsMaxKeys { actual_keys, max_keys: MAX_SETTINGS_OBJECT_KEYS })`.
//! - `BRANCH-ADMIT-REFUSE-UNKNOWN-FIELD`:
//!   Condition: top-level JSON object contains at least one key not admitted by `ScheduledTaskSettingsField::try_from_name` (including any attempt to pass non-configurable keys such as `host_platform` or `privilege_scope`).
//!   Decision: scans top-level keys in deterministic sorted order and fails closed on the first unrecognized key.
//!   Dependency: `ScheduledTaskSettingsField::try_from_name`.
//!   Outcome: returns `Err(ScheduledTaskSettingsError::UnknownField { field })`.
//! - `BRANCH-ADMIT-REFUSE-MISSING-REQUIRED-FIELD`:
//!   Condition: required key `"schema_version"` or `"lock_root"` is absent from the top-level JSON object.
//!   Decision: enforces mandatory schema-version and holder-scoped lock-root declarations with zero hidden defaults.
//!   Dependency: none.
//!   Outcome: returns `Err(ScheduledTaskSettingsError::MissingRequiredField { field })`.
//! - `BRANCH-ADMIT-REFUSE-INVALID-FIELD-TYPE`:
//!   Condition: any present recognized field holds a JSON value whose kind disagrees with its declared type (non-string for string fields, or non-unsigned-integer such as boolean, string, float, negative integer, array, object, or null for `u64`/`u32` integer fields).
//!   Decision: rejects mismatched JSON value kinds without implicit coercion.
//!   Dependency: none.
//!   Outcome: returns `Err(ScheduledTaskSettingsError::InvalidFieldType { field })`.
//! - `BRANCH-ADMIT-REFUSE-UNSUPPORTED-SCHEMA-VERSION`:
//!   Condition: `"schema_version"` string is not admitted by `ScheduledTaskSettingsSchemaVersion::try_from_name`.
//!   Decision: refuses unknown or unsupported configuration schema versions fail-closed.
//!   Dependency: `ScheduledTaskSettingsSchemaVersion::try_from_name`.
//!   Outcome: returns `Err(ScheduledTaskSettingsError::UnknownIdentifierName { domain: ScheduledTaskSettingsDomain::SchemaVersion, unrecognized_name })`.
//! - `BRANCH-ADMIT-REFUSE-INVALID-TASK-NAME`:
//!   Condition: `"task_name"` string fails `LifecycleUnitName::try_new`.
//!   Decision: delegates task-name validation to [`lifecycle_port::declaration`] and preserves the inner `LifecycleDeclarationError` unchanged.
//!   Dependency: `LifecycleUnitName::try_new` from [`lifecycle_port::declaration`].
//!   Outcome: returns `Err(ScheduledTaskSettingsError::InvalidTaskName(LifecycleDeclarationError))`.
//! - `BRANCH-ADMIT-REFUSE-INVALID-TASK-FOLDER-PREFIX`:
//!   Condition: `"task_folder_prefix"` string fails `ScheduledTaskFolderPrefix::try_new`.
//!   Decision: delegates folder-prefix validation and propagates its typed refusal.
//!   Dependency: `ScheduledTaskFolderPrefix::try_new`.
//!   Outcome: returns `Err(ScheduledTaskSettingsError::InvalidTaskFolderPrefix { byte_length })`.
//! - `BRANCH-ADMIT-REFUSE-INVALID-LOCK-ROOT`:
//!   Condition: `"lock_root"` string fails `ScheduledTaskLockRoot::try_new`.
//!   Decision: delegates lock-root path validation and propagates its typed refusal.
//!   Dependency: `ScheduledTaskLockRoot::try_new`.
//!   Outcome: returns `Err(ScheduledTaskSettingsError::InvalidLockRoot { byte_length })`.
//! - `BRANCH-ADMIT-REFUSE-SUPERVISOR-DEADLINE-OUT-OF-BOUNDS`:
//!   Condition: `"supervisor_deadline_millis"` integer falls outside `MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS` (`500..=300_000`) from [`lifecycle_port::declaration`].
//!   Decision: refuses supervisor deadlines below the local IPC floor or above the five-minute ceiling.
//!   Dependency: none.
//!   Outcome: returns `Err(ScheduledTaskSettingsError::SupervisorDeadlineOutOfBounds { supervisor_deadline_millis, min_millis: MIN_LIFECYCLE_DEADLINE_MILLIS, max_millis: MAX_LIFECYCLE_DEADLINE_MILLIS })`.
//! - `BRANCH-ADMIT-REFUSE-RETRY-ATTEMPTS-OUT-OF-BOUNDS`:
//!   Condition: `"max_retry_attempts"` unsigned integer exceeds `MAX_RETRY_ATTEMPTS` (`8`, checked without lossy narrowing casts).
//!   Decision: refuses unbounded or excessive supervisor retry counts.
//!   Dependency: none.
//!   Outcome: returns `Err(ScheduledTaskSettingsError::RetryAttemptsOutOfBounds { max_retry_attempts, max_allowed: MAX_RETRY_ATTEMPTS })`.
//! - `BRANCH-ADMIT-REFUSE-RETRY-BACKOFF-OUT-OF-BOUNDS`:
//!   Condition: `"initial_retry_backoff_millis"` or `"max_retry_backoff_millis"` falls outside `MIN_RETRY_BACKOFF_MILLIS..=MAX_RETRY_BACKOFF_MILLIS` (`50..=30_000`).
//!   Decision: refuses sub-floor spin loops or excessive backoff sleeps.
//!   Dependency: none.
//!   Outcome: returns `Err(ScheduledTaskSettingsError::RetryBackoffOutOfBounds { field, backoff_millis, min_millis: MIN_RETRY_BACKOFF_MILLIS, max_millis: MAX_RETRY_BACKOFF_MILLIS })`.
//! - `BRANCH-ADMIT-REFUSE-BACKOFF-RANGE-INVERTED`:
//!   Condition: `max_retry_backoff_millis < initial_retry_backoff_millis` after individual field bounds pass.
//!   Decision: enforces monotonic exponential-backoff bounds.
//!   Dependency: none.
//!   Outcome: returns `Err(ScheduledTaskSettingsError::BackoffRangeInverted { initial_retry_backoff_millis, max_retry_backoff_millis })`.
//! - `BRANCH-ADMIT-REFUSE-BACKOFF-EXCEEDS-SUPERVISOR-DEADLINE`:
//!   Condition: `max_retry_backoff_millis > supervisor_deadline_millis` after individual field and range checks pass.
//!   Decision: guarantees no single retry backoff sleep can exceed the bounded supervisor call deadline.
//!   Dependency: none.
//!   Outcome: returns `Err(ScheduledTaskSettingsError::BackoffExceedsSupervisorDeadline { max_retry_backoff_millis, supervisor_deadline_millis })`.
//! - `BRANCH-ADMIT-SUCCESS-WITH-DEFAULTS`:
//!   Condition: bounded JSON object supplies valid required `"schema_version": "v1"` and `"lock_root"`, omits one or more optional fields, and the resulting defaulted plus supplied values satisfy all individual and cross-field bounds.
//!   Decision: populates omitted optional fields with `DEFAULT_SCHEDULED_TASK_NAME` (`"chaintorrent-daemon"`), `DEFAULT_SCHEDULED_TASK_FOLDER_PREFIX` (`"\\ChainTorrent"`), `DEFAULT_SUPERVISOR_DEADLINE_MILLIS` (`15_000`), `DEFAULT_MAX_RETRY_ATTEMPTS` (`0`), `DEFAULT_INITIAL_RETRY_BACKOFF_MILLIS` (`100`), and `DEFAULT_MAX_RETRY_BACKOFF_MILLIS` (`2_000`) and seals `ScheduledTaskLifecycleSettings`.
//!   Dependency: `ScheduledTaskSettingsSchemaVersion::try_from_name`, `LifecycleUnitName::try_new` from [`lifecycle_port::declaration`], `ScheduledTaskFolderPrefix::try_new`, and `ScheduledTaskLockRoot::try_new`.
//!   Outcome: returns `Ok(ScheduledTaskLifecycleSettings)` exposing fixed Windows `UserPersistent` constants and admitted fields via accessors.
//! - `BRANCH-ADMIT-SUCCESS-WITH-EXPLICIT-OVERRIDES`:
//!   Condition: bounded JSON object supplies valid values for every recognized field (`"schema_version"`, `"task_name"`, `"task_folder_prefix"`, `"lock_root"`, `"supervisor_deadline_millis"`, `"max_retry_attempts"`, `"initial_retry_backoff_millis"`, `"max_retry_backoff_millis"`) satisfying all individual and cross-field bounds.
//!   Decision: validates every supplied field without invoking defaults and seals `ScheduledTaskLifecycleSettings`.
//!   Dependency: `ScheduledTaskSettingsSchemaVersion::try_from_name`, `LifecycleUnitName::try_new` from [`lifecycle_port::declaration`], `ScheduledTaskFolderPrefix::try_new`, and `ScheduledTaskLockRoot::try_new`.
//!   Outcome: returns `Ok(ScheduledTaskLifecycleSettings)` exposing fixed Windows `UserPersistent` constants and all explicitly admitted fields via accessors.

mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_generators;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admission;
mod validation;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock_generators::*;

use std::fmt;

use lifecycle_port::declaration::{
    LifecycleHostPlatform, LifecycleIdentifier, LifecycleLockScope, LifecyclePrivilegeScope,
    LifecycleUnitName,
};

impl ScheduledTaskFolderPrefix {
    /// Validates and seals a candidate Windows Task Scheduler folder prefix.
    pub fn try_new(
        params: ScheduledTaskFolderPrefixConstructorParams,
    ) -> ScheduledTaskFolderPrefixTryNewReturn {
        if !validation::validate_task_folder_prefix(&params.prefix) {
            return Err(ScheduledTaskSettingsError::InvalidTaskFolderPrefix {
                byte_length: params.prefix.len(),
            });
        }
        Ok(Self {
            prefix: params.prefix,
        })
    }

    /// Borrows the validated Task Scheduler folder prefix string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.prefix.as_str()
    }

    /// Borrows the validated Task Scheduler folder prefix UTF-8 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.prefix.as_bytes()
    }
}

impl fmt::Display for ScheduledTaskFolderPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ScheduledTaskLockRoot {
    /// Validates and seals a candidate local Windows drive-rooted lock directory path.
    pub fn try_new(
        params: ScheduledTaskLockRootConstructorParams,
    ) -> ScheduledTaskLockRootTryNewReturn {
        if !validation::validate_lock_root(&params.root) {
            return Err(ScheduledTaskSettingsError::InvalidLockRoot {
                byte_length: params.root.len(),
            });
        }
        Ok(Self { root: params.root })
    }

    /// Borrows the validated local Windows lock root path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.root.as_str()
    }

    /// Borrows the validated local Windows lock root path UTF-8 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.root.as_bytes()
    }
}

impl fmt::Display for ScheduledTaskLockRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ScheduledTaskLifecycleSettings {
    /// Returns the non-configurable [`LifecycleIdentifier::ScheduledTask`] constant.
    #[must_use]
    pub const fn lifecycle_identifier(&self) -> LifecycleIdentifier {
        SCHEDULED_TASK_LIFECYCLE_IDENTIFIER
    }

    /// Returns the non-configurable [`LifecycleHostPlatform::Windows`] constant.
    #[must_use]
    pub const fn host_platform(&self) -> LifecycleHostPlatform {
        SCHEDULED_TASK_HOST_PLATFORM
    }

    /// Returns the non-configurable [`LifecyclePrivilegeScope::UserPersistent`] constant.
    #[must_use]
    pub const fn privilege_scope(&self) -> LifecyclePrivilegeScope {
        SCHEDULED_TASK_PRIVILEGE_SCOPE
    }

    /// Returns the non-configurable [`LifecycleLockScope::UserPrincipalSingleInstance`] constant.
    #[must_use]
    pub const fn lock_scope(&self) -> LifecycleLockScope {
        SCHEDULED_TASK_LOCK_SCOPE
    }

    /// Returns the admitted configuration schema version.
    #[must_use]
    pub const fn schema_version(&self) -> ScheduledTaskSettingsSchemaVersion {
        self.schema_version
    }

    /// Returns the validated Task Scheduler task name.
    #[must_use]
    pub fn task_name(&self) -> &LifecycleUnitName {
        &self.task_name
    }

    /// Returns the validated Task Scheduler folder prefix.
    #[must_use]
    pub fn task_folder_prefix(&self) -> &ScheduledTaskFolderPrefix {
        &self.task_folder_prefix
    }

    /// Returns the validated holder-scoped local Windows lock root directory.
    #[must_use]
    pub fn lock_root(&self) -> &ScheduledTaskLockRoot {
        &self.lock_root
    }

    /// Returns the bounded supervisor IPC deadline in milliseconds.
    #[must_use]
    pub const fn supervisor_deadline_millis(&self) -> u64 {
        self.supervisor_deadline_millis
    }

    /// Returns the bounded supervisor retry attempt count.
    #[must_use]
    pub const fn max_retry_attempts(&self) -> u32 {
        self.max_retry_attempts
    }

    /// Returns the bounded initial retry backoff in milliseconds.
    #[must_use]
    pub const fn initial_retry_backoff_millis(&self) -> u64 {
        self.initial_retry_backoff_millis
    }

    /// Returns the bounded maximum retry backoff in milliseconds.
    #[must_use]
    pub const fn max_retry_backoff_millis(&self) -> u64 {
        self.max_retry_backoff_millis
    }
}

/// Admits an untrusted JSON configuration document into a validated [`ScheduledTaskLifecycleSettings`].
pub fn admit_scheduled_task_settings(
    _deps: &ScheduledTaskSettingsAdmissionDeps,
    _params: ScheduledTaskSettingsAdmissionParams,
    payload: serde_json::Value,
) -> ScheduledTaskSettingsAdmissionReturn {
    validation::admit_document(payload)
}
