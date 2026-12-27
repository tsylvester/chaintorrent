//! macOS `launchd` label namespace, plist and lock roots, supervisor deadline, and retry-backoff settings admission for `LifecycleIdentifier::Launchd` over [`lifecycle_port::declaration`].
//!
//! This leaf adapter-settings folder narrows untrusted configuration documents (`&[u8]` and `serde_json::Value`) into validated, immutable, secret-free `LaunchdLifecycleSettings` during pre-fold configuration intake before any `launchd` property-list write, `launchctl` invocation, or filesystem side effect occurs.
//! Member identity (`LifecycleIdentifier::Launchd`) and host platform (`LifecycleHostPlatform::MacOs`) are fixed non-configurable constants anchored to [`lifecycle_port::declaration`], eliminating unreachable OS-refusal branches and guaranteeing macOS `launchd` binding by construction.
//! Every configurable field carries an explicit fail-closed default when omitted from a valid JSON object; no production type in this folder implements `Default`.
//!
//! Requirements:
//! - `XA-01`
//! - `SI-06@v2`
//! - `IC-03@v2`
//!
//! Architectural surface and owned types:
//! - Fixed non-configurable member and platform constants:
//!   - `LAUNCHD_MEMBER_IDENTIFIER: LifecycleIdentifier = LifecycleIdentifier::Launchd` and `LAUNCHD_HOST_PLATFORM: LifecycleHostPlatform = LifecycleHostPlatform::MacOs` from [`lifecycle_port::declaration`].
//! - Pre-parse document, namespace, path, deadline, lease, and retry-backoff bounds and fail-closed defaults:
//!   - Pre-parse intake ceilings (`XA-01`): `MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES` (`16_384`, bounding untrusted raw byte slices and serialized `serde_json::Value` payloads before full admission), `MAX_LAUNCHD_SETTINGS_JSON_DEPTH` (`4`, preventing deep-nesting stack exhaustion via iterative depth inspection), and `MAX_LAUNCHD_SETTINGS_OBJECT_KEYS` (`16`, bounding top-level object cardinality above the `11` declared keys).
//!   - Label namespace bounds and default: `MIN_LAUNCHD_LABEL_NAMESPACE_BYTES` (`3`, minimal reverse-DNS form `"a.b"`), `MAX_LAUNCHD_LABEL_NAMESPACE_BYTES` (`48`, preserving at least `16` bytes of unit-suffix headroom inside `MAX_LIFECYCLE_UNIT_NAME_BYTES` = `64` from [`lifecycle_port::declaration`]), and `DEFAULT_LAUNCHD_LABEL_NAMESPACE` (`"org.chaintorrent.daemon"`, lowercase ASCII `[a-z0-9.-]` starting and ending with `[a-z0-9]`, containing at least one `.` separator, zero `..` sequences, and zero path separators or whitespace).
//!   - Plist and lock root path bounds and defaults: `MIN_LAUNCHD_ROOT_PATH_BYTES` (`2`, rejecting bare `"/"`), `MAX_LAUNCHD_ROOT_PATH_BYTES` (`512`, staying well below macOS `PATH_MAX` `1024` after appending `<label>.plist` or `<unit>.lock`), `DEFAULT_LAUNCHD_PLIST_ROOT` (`"/Library/LaunchAgents"`), and `DEFAULT_LAUNCHD_LOCK_ROOT` (`"/var/run/chaintorrent/launchd/locks"`). Both roots must be canonical POSIX absolute paths beginning with `'/'`, without trailing `'/'`, NUL, ASCII control bytes, `'\\'`, `"//"`, `"."`, or `".."` segments, and must never coincide or nest one inside the other.
//!   - Supervisor deadline and lease TTL bounds and defaults anchored directly to [`lifecycle_port::declaration`]: `MIN_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS` (`MIN_LIFECYCLE_DEADLINE_MILLIS`, `500`), `MAX_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS` (`MAX_LIFECYCLE_DEADLINE_MILLIS`, `300_000`), `DEFAULT_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS` (`15_000`), `MIN_LAUNCHD_LOCK_LEASE_TTL_MILLIS` (`MIN_LIFECYCLE_LEASE_TTL_MILLIS`, `1_000`), `MAX_LAUNCHD_LOCK_LEASE_TTL_MILLIS` (`MAX_LIFECYCLE_LEASE_TTL_MILLIS`, `86_400_000`), and `DEFAULT_LAUNCHD_LOCK_LEASE_TTL_MILLIS` (`30_000`).
//!   - Retry-backoff bounds and defaults: `DEFAULT_LAUNCHD_SETTINGS_SCHEMA_VERSION` (`LaunchdSettingsSchemaVersion::V1`), `DEFAULT_LAUNCHD_DOMAIN_TARGET` (`LaunchdDomainTarget::UserAgent`, least-authority elevation-free LaunchAgent persistence by default per `SI-06@v2`), `DEFAULT_LAUNCHD_RETRY_BACKOFF_MODE` (`LaunchdRetryBackoffMode::BoundedExponential`), `MIN_LAUNCHD_RETRY_MAX_ATTEMPTS` (`0`), `MAX_LAUNCHD_RETRY_MAX_ATTEMPTS` (`8`), `DEFAULT_LAUNCHD_RETRY_MAX_ATTEMPTS` (`3`, or `0` when `retry_backoff_mode` is explicitly `Disabled` and `retry_max_attempts` is omitted), `MIN_LAUNCHD_RETRY_BACKOFF_MILLIS` (`50`), `MAX_LAUNCHD_RETRY_BACKOFF_MILLIS` (`30_000`), `DEFAULT_LAUNCHD_RETRY_INITIAL_BACKOFF_MILLIS` (`250`), and `DEFAULT_LAUNCHD_RETRY_MAX_BACKOFF_MILLIS` (`5_000`).
//! - Closed wire-coded identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero `Default` impls), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> Result<Self, LaunchdSettingsError>` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved), and `try_from_wire_code(wire_code: u8) -> Result<Self, LaunchdSettingsError>` (delegated by `TryFrom<u8>`):
//!   - `LaunchdSettingsDomain` (`Domain`, `SchemaVersion`, `DomainTarget`, `RetryBackoffMode`, `SettingField`; spellings `"domain"`, `"schema_version"`, `"domain_target"`, `"retry_backoff_mode"`, `"setting_field"`; wire codes `1_u8..=5_u8`) typing unknown-spelling and unknown-wire-code refusals without holding domain names as text.
//!   - `LaunchdSettingsSchemaVersion` (`V1`; spelling `"v1"`; wire code `1_u8`) identifying the additive JSON settings document schema version.
//!   - `LaunchdDomainTarget` (`SystemDaemon`, `UserAgent`, `SystemDaemonAndUserAgent`; spellings `"system_daemon"`, `"user_agent"`, `"system_daemon_and_user_agent"`; wire codes `1_u8..=3_u8`), exposing `const fn privilege_scope_admission(self) -> LifecyclePrivilegeScopeAdmission` (`SystemElevatedOnly`, `UserPersistentOnly`, `SystemElevatedAndUserPersistent`) and `const fn admits_privilege_scope(self, scope: LifecyclePrivilegeScope) -> bool`.
//!   - `LaunchdRetryBackoffMode` (`BoundedExponential`, `Disabled`; spellings `"bounded_exponential"`, `"disabled"`; wire codes `1_u8`, `2_u8`).
//!   - `LaunchdSettingField` (`SchemaVersion`, `DomainTarget`, `LabelNamespace`, `PlistRoot`, `LockRoot`, `SupervisorDeadlineMillis`, `LockLeaseTtlMillis`, `RetryBackoffMode`, `RetryMaxAttempts`, `RetryInitialBackoffMillis`, `RetryMaxBackoffMillis`; snake-case spellings matching the exact `11` JSON object keys; wire codes `1_u8..=11_u8`).
//! - Validated settings value object `LaunchdLifecycleSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private fields; zero production `Default` impl), constructed in production exclusively by `admit_launchd_settings_value` and `admit_launchd_settings_bytes`, exposing read-only projections:
//!   - `const fn member_identifier(&self) -> LifecycleIdentifier` (always `LAUNCHD_MEMBER_IDENTIFIER`), `const fn host_platform(&self) -> LifecycleHostPlatform` (always `LAUNCHD_HOST_PLATFORM`), `const fn schema_version(&self) -> LaunchdSettingsSchemaVersion`, `const fn domain_target(&self) -> LaunchdDomainTarget`, `const fn privilege_scope_admission(&self) -> LifecyclePrivilegeScopeAdmission`, `fn label_namespace(&self) -> &str`, `fn plist_root(&self) -> &str`, `fn lock_root(&self) -> &str`, `const fn supervisor_deadline_millis(&self) -> u64`, `const fn lock_lease_ttl_millis(&self) -> u64`, `const fn retry_backoff_mode(&self) -> LaunchdRetryBackoffMode`, `const fn retry_max_attempts(&self) -> u32`, `const fn retry_initial_backoff_millis(&self) -> u64`, and `const fn retry_max_backoff_millis(&self) -> u64`.
//! - Strict four-slot validating standalone functions (`deps`, fieldless `params`, untrusted `payload`, `*Fn` aliases, two-arm `Result` returns):
//!   - `AdmitLaunchdSettingsValueDeps {}`, `AdmitLaunchdSettingsValueParams {}`, `AdmitLaunchdSettingsValueReturn = Result<LaunchdLifecycleSettings, LaunchdSettingsError>`, `AdmitLaunchdSettingsValueFn = fn(&AdmitLaunchdSettingsValueDeps, AdmitLaunchdSettingsValueParams, serde_json::Value) -> AdmitLaunchdSettingsValueReturn`, and `pub fn admit_launchd_settings_value(deps: &AdmitLaunchdSettingsValueDeps, params: AdmitLaunchdSettingsValueParams, payload: serde_json::Value) -> AdmitLaunchdSettingsValueReturn`.
//!   - `AdmitLaunchdSettingsBytesDeps {}`, `AdmitLaunchdSettingsBytesParams {}`, `AdmitLaunchdSettingsBytesReturn = Result<LaunchdLifecycleSettings, LaunchdSettingsError>`, `AdmitLaunchdSettingsBytesFn = fn(&AdmitLaunchdSettingsBytesDeps, AdmitLaunchdSettingsBytesParams, &[u8]) -> AdmitLaunchdSettingsBytesReturn`, and `pub fn admit_launchd_settings_bytes(deps: &AdmitLaunchdSettingsBytesDeps, params: AdmitLaunchdSettingsBytesParams, payload: &[u8]) -> AdmitLaunchdSettingsBytesReturn`.
//! - Secret-free uniquely owned thread-safe configuration refusal `LaunchdSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc` handles):
//!   - Identifier boundary variants: `UnknownIdentifierName { domain: LaunchdSettingsDomain, unrecognized_name: String }`, `UnknownWireCode { domain: LaunchdSettingsDomain, wire_code: u8 }`.
//!   - Pre-parse and structural variants: `DocumentExceedsMaximumBytes { actual_bytes: usize, max_bytes: usize }`, `MalformedJsonDocument`, `DocumentExceedsMaximumDepth { actual_depth: usize, max_depth: usize }`, `RootDocumentNotObject`, `DocumentExceedsMaximumKeys { actual_keys: usize, max_keys: usize }`, `UnknownSettingKey { key: String }`, `InvalidFieldType { field: LaunchdSettingField }`.
//!   - Domain-value and cross-field variants: `InvalidLabelNamespace { byte_length: usize }`, `InvalidPlistRoot { byte_length: usize }`, `InvalidLockRoot { byte_length: usize }`, `CoincidingPlistAndLockRoots`, `SupervisorDeadlineOutOfBounds { supervisor_deadline_millis: u64 }`, `LockLeaseTtlOutOfBounds { lock_lease_ttl_millis: u64 }`, `RetryMaxAttemptsOutOfBounds { retry_max_attempts: u64 }`, `InconsistentRetryModeAndAttempts { mode: LaunchdRetryBackoffMode, retry_max_attempts: u32 }`, `RetryBackoffOutOfBounds { field: LaunchdSettingField, backoff_millis: u64 }`, `InvertedRetryBackoffBounds { initial_backoff_millis: u64, max_backoff_millis: u64 }`, and `RetryBackoffExceedsSupervisorDeadline { max_backoff_millis: u64, supervisor_deadline_millis: u64 }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` structs and `build_*` builders (`build_admit_launchd_settings_value_deps`, `build_admit_launchd_settings_value_params`, `build_admit_launchd_settings_bytes_deps`, `build_admit_launchd_settings_bytes_params`, `build_launchd_lifecycle_settings`, `build_valid_launchd_settings_json_value`, `build_valid_launchd_settings_json_bytes`).
//!   - Seeded `proptest` valid settings generators (`arb_launchd_settings_json_value`, `arb_launchd_settings_json_bytes`) covering every `LaunchdDomainTarget` and `LaunchdRetryBackoffMode` variant, boundary extremes, and omitted-field default admission.
//!   - Shrinking malformed-settings `proptest` generators (`arb_malformed_launchd_settings_json_value`, `arb_malformed_launchd_settings_json_bytes`) synthesizing every refusal class above, plus persisted `LaunchdSettingsRegressionCase` fixtures replayed deterministically by unit tests in `src/settings/test.rs`.
//! - Coverage-guided fuzz target (`packages/adapter-lifecycle-launchd/fuzz/Cargo.toml` and `packages/adapter-lifecycle-launchd/fuzz/fuzz_targets/settings.rs`):
//!   - Manifest `fuzz/Cargo.toml` (`publish = false`, `[package.metadata] cargo-fuzz = true`) depends on `libfuzzer-sys`, `serde_json`, and `adapter-lifecycle-launchd` (`features = ["test-support"]`).
//!   - Target `fuzz/fuzz_targets/settings.rs` exercises exclusively the public and `test-support` surface across both `admit_launchd_settings_bytes` and `admit_launchd_settings_value` AND `try_from_name` and `try_from_wire_code` on every closed enum (`LaunchdSettingsDomain`, `LaunchdSettingsSchemaVersion`, `LaunchdDomainTarget`, `LaunchdRetryBackoffMode`, `LaunchdSettingField`).
//!   - Target configuration fixes maximum input length at `32_768` bytes (`-max_len=32768`, strictly exceeding `MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES` = `16_384` B so oversized-document refusals are exercised), bounded run count `-runs=100_000` or duration `-max_total_time=60` seconds per run, seeded from `arb_malformed_launchd_settings_json_bytes` and `arb_malformed_launchd_settings_json_value` with reduced failing inputs persisted as `LaunchdSettingsRegressionCase` fixtures replayed by unit tests.
//!   - Scheduled cadence is owned exclusively by `orchestrate`-dispatched `run-checks` on every `adapter-lifecycle-launchd/settings` change, pre-merge validation gate, and scheduled nightly fuzz sweep.
//!
//! Branches (canonical closed-set ordering across all settings identifiers):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members of `LaunchdSettingsDomain`, `LaunchdSettingsSchemaVersion`, `LaunchdDomainTarget`, `LaunchdRetryBackoffMode`, or `LaunchdSettingField` (`ALL`) are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks every closed set in strictly ascending declaration and `wire_code` order matching `ALL`.
//!   Dependency: `Ord::cmp` and each identifier's `wire_code`.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord` and `wire_code`, and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.
//!
//! Branches (closed-set `name`, `try_from_name`, `wire_code`, and `try_from_wire_code` across all five closed enums):
//! - `BRANCH-IDENTIFIER-SPELLING`:
//!   Condition: any closed variant of `LaunchdSettingsDomain`, `LaunchdSettingsSchemaVersion`, `LaunchdDomainTarget`, `LaunchdRetryBackoffMode`, or `LaunchdSettingField` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`:
//!   Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling scan across `ALL` locates the unique owning variant.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed at the text boundary.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(LaunchdSettingsError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-WIRE-CODE`:
//!   Condition: any closed variant of the five closed identifiers is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`1_u8..=N_u8`).
//!   Dependency: none.
//!   Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: total wire-code scan across `ALL` selects the owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (`0_u8` or out-of-range code).
//!   Decision: wire-code scan rejects unrecognized or zero wire code fail-closed.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(LaunchdSettingsError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`LaunchdDomainTarget::privilege_scope_admission` and `LaunchdDomainTarget::admits_privilege_scope`):
//! - `BRANCH-DOMAIN-TARGET-PRIVILEGE-MAPPING`:
//!   Condition: any `LaunchdDomainTarget` variant is queried for `privilege_scope_admission` or tested against a `LifecyclePrivilegeScope` from [`lifecycle_port::declaration`] via `admits_privilege_scope`.
//!   Decision: exhaustive `match` maps `SystemDaemon` to `LifecyclePrivilegeScopeAdmission::SystemElevatedOnly`, `UserAgent` to `LifecyclePrivilegeScopeAdmission::UserPersistentOnly`, and `SystemDaemonAndUserAgent` to `LifecyclePrivilegeScopeAdmission::SystemElevatedAndUserPersistent`, and checks membership exhaustively against `LifecyclePrivilegeScope::SystemElevated` and `LifecyclePrivilegeScope::UserPersistent`.
//!   Dependency: none.
//!   Outcome: returns the exact `LifecyclePrivilegeScopeAdmission` or `bool` admission verdict.
//!
//! Branches (`admit_launchd_settings_bytes`):
//! - `BRANCH-BYTES-EXCEEDS-MAX`:
//!   Condition: `payload.len() > MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES` (`16_384`).
//!   Decision: pre-parse byte-length guard refuses oversized raw configuration buffers before invoking `serde_json::from_slice`.
//!   Dependency: none.
//!   Outcome: returns `Err(LaunchdSettingsError::DocumentExceedsMaximumBytes { actual_bytes: payload.len(), max_bytes: MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES })`.
//! - `BRANCH-BYTES-MALFORMED-JSON`:
//!   Condition: `payload.len() <= MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES` and `serde_json::from_slice::<serde_json::Value>(payload)` fails due to invalid UTF-8 or malformed JSON syntax.
//!   Decision: parser failure maps to the secret-free syntax refusal without exposing raw payload content.
//!   Dependency: `serde_json::from_slice`.
//!   Outcome: returns `Err(LaunchdSettingsError::MalformedJsonDocument)`.
//! - `BRANCH-BYTES-DELEGATE-VALUE`:
//!   Condition: `payload.len() <= MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES` and `serde_json::from_slice::<serde_json::Value>(payload)` succeeds.
//!   Decision: forwards the parsed `serde_json::Value` directly to `admit_launchd_settings_value` with fieldless deps and params.
//!   Dependency: `admit_launchd_settings_value`.
//!   Outcome: returns the exact `AdmitLaunchdSettingsValueReturn` (`Ok(LaunchdLifecycleSettings)` or `Err(LaunchdSettingsError)`).
//!
//! Branches (`admit_launchd_settings_value`):
//! - `BRANCH-VALUE-EXCEEDS-MAX-DEPTH`:
//!   Condition: iterative nesting depth of `payload` exceeds `MAX_LAUNCHD_SETTINGS_JSON_DEPTH` (`4`).
//!   Decision: explicit stack-based depth guard halts immediately upon exceeding depth `4` without recursion.
//!   Dependency: none.
//!   Outcome: returns `Err(LaunchdSettingsError::DocumentExceedsMaximumDepth { actual_depth, max_depth: MAX_LAUNCHD_SETTINGS_JSON_DEPTH })`.
//! - `BRANCH-VALUE-EXCEEDS-MAX-BYTES`:
//!   Condition: depth is within `MAX_LAUNCHD_SETTINGS_JSON_DEPTH` and bounded JSON serialization byte count of `payload` exceeds `MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES` (`16_384`).
//!   Decision: bounded byte-counting writer aborts as soon as serialized bytes surpass `16_384` without heap-allocating the full serialized string.
//!   Dependency: `serde_json::to_writer`.
//!   Outcome: returns `Err(LaunchdSettingsError::DocumentExceedsMaximumBytes { actual_bytes, max_bytes: MAX_LAUNCHD_SETTINGS_DOCUMENT_BYTES })`.
//! - `BRANCH-VALUE-ROOT-NOT-OBJECT`:
//!   Condition: depth and serialized byte count are within bounds, and `payload` is not `serde_json::Value::Object`.
//!   Decision: narrows root JSON value on entry and rejects arrays, scalars, and `null`.
//!   Dependency: none.
//!   Outcome: returns `Err(LaunchdSettingsError::RootDocumentNotObject)`.
//! - `BRANCH-VALUE-EXCEEDS-MAX-KEYS`:
//!   Condition: root object contains strictly more than `MAX_LAUNCHD_SETTINGS_OBJECT_KEYS` (`16`) keys.
//!   Decision: key-count guard refuses oversized objects prior to key lookup.
//!   Dependency: none.
//!   Outcome: returns `Err(LaunchdSettingsError::DocumentExceedsMaximumKeys { actual_keys, max_keys: MAX_LAUNCHD_SETTINGS_OBJECT_KEYS })`.
//! - `BRANCH-VALUE-UNKNOWN-SETTING-KEY`:
//!   Condition: root object contains any key for which `LaunchdSettingField::try_from_name` returns `Err`.
//!   Decision: closed-key admission refuses every unrecognized configuration key fail-closed instead of silently ignoring extra keys.
//!   Dependency: `LaunchdSettingField::try_from_name`.
//!   Outcome: returns `Err(LaunchdSettingsError::UnknownSettingKey { key })`.
//! - `BRANCH-VALUE-INVALID-FIELD-TYPE`:
//!   Condition: any recognized key holds a JSON value whose type disagrees with its declared field type (non-string for `schema_version`, `domain_target`, `label_namespace`, `plist_root`, `lock_root`, or `retry_backoff_mode`; non-unsigned-integer for `supervisor_deadline_millis`, `lock_lease_ttl_millis`, `retry_max_attempts`, `retry_initial_backoff_millis`, or `retry_max_backoff_millis`).
//!   Decision: strict per-field JSON type narrowing rejects mismatched types without coercion.
//!   Dependency: none.
//!   Outcome: returns `Err(LaunchdSettingsError::InvalidFieldType { field })`.
//! - `BRANCH-VALUE-UNKNOWN-ENUM-SPELLING`:
//!   Condition: `schema_version`, `domain_target`, or `retry_backoff_mode` holds a JSON string unrecognized by `LaunchdSettingsSchemaVersion::try_from_name`, `LaunchdDomainTarget::try_from_name`, or `LaunchdRetryBackoffMode::try_from_name`.
//!   Decision: delegates text-to-identifier admission to the owning closed enum and propagates its typed refusal unchanged.
//!   Dependency: `LaunchdSettingsSchemaVersion::try_from_name`, `LaunchdDomainTarget::try_from_name`, or `LaunchdRetryBackoffMode::try_from_name`.
//!   Outcome: returns `Err(LaunchdSettingsError::UnknownIdentifierName { domain, unrecognized_name })`.
//! - `BRANCH-VALUE-INVALID-LABEL-NAMESPACE`:
//!   Condition: supplied `label_namespace` has byte length outside `MIN_LAUNCHD_LABEL_NAMESPACE_BYTES..=MAX_LAUNCHD_LABEL_NAMESPACE_BYTES` (`3..=48`), lacks a `'.'` dot separator, fails to start and end with ASCII `[a-z0-9]`, contains any byte outside `[a-z0-9.-]`, or contains `".."` or `".-"` or `"-."`.
//!   Decision: enforces canonical reverse-DNS `launchd` label namespace syntax so composed `<namespace>.<unit>` labels remain valid inside `MAX_LIFECYCLE_UNIT_NAME_BYTES` (`64`).
//!   Dependency: none.
//!   Outcome: returns `Err(LaunchdSettingsError::InvalidLabelNamespace { byte_length })`.
//! - `BRANCH-VALUE-INVALID-PLIST-ROOT`:
//!   Condition: supplied `plist_root` has byte length outside `MIN_LAUNCHD_ROOT_PATH_BYTES..=MAX_LAUNCHD_ROOT_PATH_BYTES` (`2..=512`), does not start with `'/'`, ends with `'/'`, or contains NUL, ASCII control bytes, `'\\'`, `"//"`, or `"."` / `".."` path segments.
//!   Decision: enforces canonical macOS POSIX absolute directory syntax ahead of plist path construction.
//!   Dependency: none.
//!   Outcome: returns `Err(LaunchdSettingsError::InvalidPlistRoot { byte_length })`.
//! - `BRANCH-VALUE-INVALID-LOCK-ROOT`:
//!   Condition: supplied `lock_root` has byte length outside `MIN_LAUNCHD_ROOT_PATH_BYTES..=MAX_LAUNCHD_ROOT_PATH_BYTES` (`2..=512`), does not start with `'/'`, ends with `'/'`, or contains NUL, ASCII control bytes, `'\\'`, `"//"`, or `"."` / `".."` path segments.
//!   Decision: enforces canonical macOS POSIX absolute directory syntax ahead of single-instance lock path construction.
//!   Dependency: none.
//!   Outcome: returns `Err(LaunchdSettingsError::InvalidLockRoot { byte_length })`.
//! - `BRANCH-VALUE-COINCIDING-ROOTS`:
//!   Condition: validated `plist_root` and `lock_root` are equal, or either path is a path-segment prefix of the other (`a == b`, `a.starts_with(b + "/")`, or `b.starts_with(a + "/")`).
//!   Decision: enforces strict directory-tree separation between `launchd` plist files and single-instance lock custody files.
//!   Dependency: none.
//!   Outcome: returns `Err(LaunchdSettingsError::CoincidingPlistAndLockRoots)`.
//! - `BRANCH-VALUE-DEADLINE-OUT-OF-BOUNDS`:
//!   Condition: `supervisor_deadline_millis` lies outside `MIN_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS..=MAX_LAUNCHD_SUPERVISOR_DEADLINE_MILLIS` (`500..=300_000`).
//!   Decision: enforces the `lifecycle-port` supervisor IPC deadline envelope without silent clamping.
//!   Dependency: none.
//!   Outcome: returns `Err(LaunchdSettingsError::SupervisorDeadlineOutOfBounds { supervisor_deadline_millis })`.
//! - `BRANCH-VALUE-LEASE-TTL-OUT-OF-BOUNDS`:
//!   Condition: `lock_lease_ttl_millis` lies outside `MIN_LAUNCHD_LOCK_LEASE_TTL_MILLIS..=MAX_LAUNCHD_LOCK_LEASE_TTL_MILLIS` (`1_000..=86_400_000`).
//!   Decision: enforces the `lifecycle-port` single-instance lock lease TTL envelope without silent clamping.
//!   Dependency: none.
//!   Outcome: returns `Err(LaunchdSettingsError::LockLeaseTtlOutOfBounds { lock_lease_ttl_millis })`.
//! - `BRANCH-VALUE-RETRY-ATTEMPTS-OUT-OF-BOUNDS`:
//!   Condition: supplied `retry_max_attempts` (`u64`) exceeds `MAX_LAUNCHD_RETRY_MAX_ATTEMPTS as u64` (`8`).
//!   Decision: refuses unbounded retry counts before narrowing to `u32`.
//!   Dependency: none.
//!   Outcome: returns `Err(LaunchdSettingsError::RetryMaxAttemptsOutOfBounds { retry_max_attempts })`.
//! - `BRANCH-VALUE-INCONSISTENT-RETRY-MODE`:
//!   Condition: (`retry_backoff_mode == LaunchdRetryBackoffMode::Disabled` and `retry_max_attempts != 0`) or (`retry_backoff_mode == LaunchdRetryBackoffMode::BoundedExponential` and `retry_max_attempts == 0`).
//!   Decision: enforces exact coherence between retry-backoff mode and attempt budget so disabled retry never silently carries nonzero attempts and exponential retry never silently executes zero attempts.
//!   Dependency: none.
//!   Outcome: returns `Err(LaunchdSettingsError::InconsistentRetryModeAndAttempts { mode, retry_max_attempts })`.
//! - `BRANCH-VALUE-RETRY-BACKOFF-OUT-OF-BOUNDS`:
//!   Condition: `retry_initial_backoff_millis` or `retry_max_backoff_millis` lies outside `MIN_LAUNCHD_RETRY_BACKOFF_MILLIS..=MAX_LAUNCHD_RETRY_BACKOFF_MILLIS` (`50..=30_000`).
//!   Decision: refuses zero, sub-50 ms, or excessive retry backoff intervals with the offending `LaunchdSettingField`.
//!   Dependency: none.
//!   Outcome: returns `Err(LaunchdSettingsError::RetryBackoffOutOfBounds { field, backoff_millis })`.
//! - `BRANCH-VALUE-INVERTED-RETRY-BACKOFF`:
//!   Condition: `retry_initial_backoff_millis > retry_max_backoff_millis`.
//!   Decision: refuses inverted exponential backoff bounds rather than swapping or clamping them.
//!   Dependency: none.
//!   Outcome: returns `Err(LaunchdSettingsError::InvertedRetryBackoffBounds { initial_backoff_millis, max_backoff_millis })`.
//! - `BRANCH-VALUE-BACKOFF-EXCEEDS-DEADLINE`:
//!   Condition: `retry_max_backoff_millis > supervisor_deadline_millis`.
//!   Decision: guarantees every individual retry sleep fits within the configured supervisor operation deadline.
//!   Dependency: none.
//!   Outcome: returns `Err(LaunchdSettingsError::RetryBackoffExceedsSupervisorDeadline { max_backoff_millis, supervisor_deadline_millis })`.
//! - `BRANCH-VALUE-ADMIT-VALID`:
//!   Condition: every structural, identifier, path, non-coincidence, bound, and cross-field check succeeds (with omitted fields materialized from their declared fail-closed defaults).
//!   Decision: seals private fields into immutable `LaunchdLifecycleSettings` bound to `LAUNCHD_MEMBER_IDENTIFIER` and `LAUNCHD_HOST_PLATFORM`.
//!   Dependency: none.
//!   Outcome: returns `Ok(LaunchdLifecycleSettings)`.

mod admission;
mod identifiers;
mod interface;

pub use admission::{admit_launchd_settings_bytes, admit_launchd_settings_value};
pub use interface::*;

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_identifiers;
