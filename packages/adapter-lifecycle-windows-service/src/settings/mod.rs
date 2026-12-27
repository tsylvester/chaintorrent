//! Windows Service Control Manager (SCM) service name prefix, lock root, lock scope, supervisor deadline, and retry-backoff settings admission over [`lifecycle_port::declaration`].
//!
//! This folder sits at the entry of `adapter-lifecycle-windows-service` with zero Win32 SCM handles, `sc.exe` child processes, or runtime I/O dependencies and narrows untrusted JSON configuration documents (`&[u8]` or `&serde_json::Value`) into validated `WindowsServiceLifecycleSettings` ahead of the pre-run DAG fold.
//! Every admitted settings instance binds strictly to `LifecycleIdentifier::WindowsService`, `LifecycleHostPlatform::Windows`, and `LifecyclePrivilegeScope::SystemElevated` as non-configurable constants alongside fixed non-widening Windows SCM service-hardening invariants (non-interactive Session 0 service type, quoted executable path, and direct exec-only invocation without shell wrapping) that configuration can never weaken.
//! Admission validates `LifecycleUnitName` service-name prefix bounds, canonical Windows absolute lock root path, non-empty lock scope set, restart policy, lease TTL, supervisor deadline, shutdown grace period, and coherent retry-backoff bounds, surfacing failures exclusively through the distinct pre-fold configuration refusal type `WindowsServiceLifecycleSettingsError` (separate from `LifecycleError` and runtime `ValueRefusal`).
//! Untrusted byte intake enforces a hard `16 KiB` pre-parse document ceiling ahead of JSON parsing and is exercised by the coverage-guided fuzz target declared in `fuzz/Cargo.toml` and `fuzz/fuzz_targets/settings.rs`, seeded from this folder's shrinking malformed-settings generators with persisted unit-test regression replay.
//!
//! Requirements:
//! - `XA-01`
//! - `SI-06@v2`
//! - `IC-03@v2`
//!
//! Architectural surface and owned types (zero production `Default` impls across all settings, parameter, dependency, and error types):
//! - Fixed Windows-only SCM member, platform, privilege-scope, schema-version, and non-widening hardening constants (`SI-06@v2`, `IC-03@v2`):
//!   - `WINDOWS_SERVICE_SETTINGS_SCHEMA_VERSION: &str = "v1"` — closed admitted configuration document schema version (`XA-01`).
//!   - `WINDOWS_SERVICE_LIFECYCLE_MEMBER_IDENTIFIER: LifecycleIdentifier = LifecycleIdentifier::WindowsService`, `WINDOWS_SERVICE_LIFECYCLE_HOST_PLATFORM: LifecycleHostPlatform = LifecycleHostPlatform::Windows`, and `WINDOWS_SERVICE_LIFECYCLE_PRIVILEGE_SCOPE: LifecyclePrivilegeScope = LifecyclePrivilegeScope::SystemElevated` — non-configurable member, OS platform, and privilege-scope bindings from [`lifecycle_port::declaration`].
//!   - Rationale: `adapter-lifecycle-windows-service` targets elevated Windows Service Control Manager services exclusively (elevation-free Windows `UserPersistent` execution lives in `adapter-lifecycle-scheduled-task`); fixing `LifecycleIdentifier::WindowsService`, `LifecycleHostPlatform::Windows`, and `LifecyclePrivilegeScope::SystemElevated` as constants rather than configurable fields keeps platform and privilege binding static and eliminates unreachable cross-OS or privilege-scope refusal branches.
//!   - `WINDOWS_SERVICE_FORBID_INTERACTIVE_DESKTOP: bool = true`, `WINDOWS_SERVICE_REQUIRE_QUOTED_BINARY_PATH: bool = true`, and `WINDOWS_SERVICE_FORBID_SHELL_EXECUTION: bool = true` — non-widening Windows SCM service-hardening posture fixed as constants so configuration cannot enable `SERVICE_INTERACTIVE_PROCESS`, register unquoted executable paths, or invoke `cmd.exe`/PowerShell wrappers (`SI-06@v2`, `IC-03@v2`).
//! - Pre-parse document ceiling, service-name prefix, Windows lock-root path, lease, deadline, shutdown-grace, and retry-backoff bound and default constants:
//!   - `MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES: usize = 16_384` (`16 KiB`) — pre-parse raw JSON document ceiling enforced strictly before `serde_json::from_slice` so untrusted configuration bytes cannot trigger unbounded parser allocation (`XA-01`).
//!   - `MAX_WINDOWS_SERVICE_NAME_PREFIX_BYTES: usize = 32` and `DEFAULT_WINDOWS_SERVICE_NAME_PREFIX: &str = "chaintorrent"` — service-name prefix ceiling strictly inside `MIN_LIFECYCLE_UNIT_NAME_BYTES..=MAX_LIFECYCLE_UNIT_NAME_BYTES` (`1..=64` from [`lifecycle_port::declaration`]) so derived Windows SCM service and lock names retain headroom for principal and role suffixes within `64` bytes.
//!   - `MIN_WINDOWS_LOCK_ROOT_BYTES: usize = 4`, `MAX_WINDOWS_LOCK_ROOT_BYTES: usize = 200`, and `DEFAULT_WINDOWS_SERVICE_LOCK_ROOT_DIR: &str = r"C:\ProgramData\ChainTorrent\locks"` — bounded canonical Windows absolute directory path (leading uppercase ASCII drive prefix `[A-Z]:\`, remainder ASCII `[a-zA-Z0-9._\-]`, zero `'\0'`, zero `'/'`, zero `\\`, zero trailing `\`, zero `.` or `..` segments, zero trailing `.` on any segment, refusing bare drive roots, UNC/device prefixes, and Windows reserved DOS device names `CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9` case-insensitively with or without extension).
//!   - Rationale: Windows SCM stores service registrations in the SCM registry database rather than a unit-file directory, so this adapter owns a single `lock_root_dir` path bounded to `200` bytes to preserve headroom below `MAX_PATH` (`260`) for lock subdirectories and files.
//!   - `DEFAULT_WINDOWS_SERVICE_LOCK_LEASE_TTL_MILLIS: u64 = 30_000` (`30 s`, inside `MIN_LIFECYCLE_LEASE_TTL_MILLIS..=MAX_LIFECYCLE_LEASE_TTL_MILLIS`, `1_000..=86_400_000` from [`lifecycle_port::declaration`]) and `DEFAULT_WINDOWS_SERVICE_SUPERVISOR_DEADLINE_MILLIS: u64 = 10_000` (`10 s`, inside `MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS`, `500..=300_000` from [`lifecycle_port::declaration`]).
//!   - `MIN_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS: u64 = 500`, `MAX_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS: u64 = 60_000`, and `DEFAULT_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS: u64 = 5_000` (`5 s`, additionally constrained to `<= supervisor_deadline_millis` so SCM `SERVICE_CONTROL_STOP` shutdown grace never outlives the outer supervisor call deadline).
//!   - `MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS: u8 = 3` and `DEFAULT_WINDOWS_SERVICE_RETRY_ATTEMPTS: u8 = 0` (fail-closed zero retries by default; admitted range `0..=3`), plus `MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS: u64 = 50`, `MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS: u64 = 5_000`, `DEFAULT_WINDOWS_SERVICE_RETRY_BASE_BACKOFF_MILLIS: u64 = 100`, and `DEFAULT_WINDOWS_SERVICE_RETRY_MAX_BACKOFF_MILLIS: u64 = 1_000` (present iff `max_retry_attempts > 0`, with `retry_base_backoff_millis <= retry_max_backoff_millis <= supervisor_deadline_millis`).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero shared prefix or suffix across any enum's variants), each declaring `ALL` in strictly ascending `Ord` and `wire_code` order, total canonical lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `WindowsServiceSettingsDomain` (`WindowsServiceSettingsDomainAdmissionReturn`, `ALL: [Self; 4]`, wire codes `1_u8..=4_u8`): `Domain` (`"domain"`, `1_u8`), `SchemaVersion` (`"schema_version"`, `2_u8`), `SettingField` (`"setting_field"`, `3_u8`), and `ValueKind` (`"value_kind"`, `4_u8`) typing unknown-name and unknown-wire-code refusals without echoing untrusted text.
//!   - `WindowsServiceSettingsSchemaVersion` (`WindowsServiceSettingsSchemaVersionAdmissionReturn`, `ALL: [Self; 1]`, wire code `1_u8`): `V1` (`"v1"`, `1_u8`).
//!   - `WindowsServiceSettingsField` (`WindowsServiceSettingsFieldAdmissionReturn`, `ALL: [Self; 11]`, wire codes `1_u8..=11_u8`):
//!     - Prefix, root, scope, and policy keys: `SchemaVersion` (`"schema_version"`, `1_u8`), `ServiceNamePrefix` (`"service_name_prefix"`, `2_u8`), `LockRootDir` (`"lock_root_dir"`, `3_u8`), `AllowedLockScopes` (`"allowed_lock_scopes"`, `4_u8`), and `DefaultRestartPolicy` (`"default_restart_policy"`, `5_u8`).
//!     - Lease, deadline, shutdown-grace, and retry keys: `LockLeaseTtlMillis` (`"lock_lease_ttl_millis"`, `6_u8`), `SupervisorDeadlineMillis` (`"supervisor_deadline_millis"`, `7_u8`), `ShutdownGraceMillis` (`"scm_shutdown_grace_millis"`, `8_u8`), `MaxRetryAttempts` (`"max_retry_attempts"`, `9_u8`), `RetryBaseBackoffMillis` (`"retry_base_backoff_millis"`, `10_u8`), and `RetryMaxBackoffMillis` (`"retry_max_backoff_millis"`, `11_u8`).
//!   - `WindowsServiceSettingsValueKind` (`WindowsServiceSettingsValueKindAdmissionReturn`, `ALL: [Self; 4]`, wire codes `1_u8..=4_u8`): `Object` (`"object"`, `1_u8`), `String` (`"string"`, `2_u8`), `UnsignedInteger` (`"unsigned_integer"`, `3_u8`), and `StringArray` (`"string_array"`, `4_u8`).
//! - Validated settings product and constructor/return types (zero `Default` impls, deterministic `BTreeSet` collections):
//!   - `WindowsServiceLifecycleSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`, private validated fields): holds `schema_version: WindowsServiceSettingsSchemaVersion`, `service_name_prefix: LifecycleUnitName`, `lock_root_dir: String`, `allowed_lock_scopes: BTreeSet<LifecycleLockScope>`, `default_restart_policy: LifecycleRestartPolicy`, `lock_lease_ttl_millis: u64`, `supervisor_deadline_millis: u64`, `scm_shutdown_grace_millis: u64`, `max_retry_attempts: u8`, `retry_base_backoff_millis: Option<u64>`, and `retry_max_backoff_millis: Option<u64>`.
//!     Constructed exclusively via `WindowsServiceLifecycleSettings::try_new`, `admit_windows_service_lifecycle_settings`, or `admit_windows_service_lifecycle_settings_bytes`, and exposing read-only accessors `member_id`, `host_platform`, `privilege_scope`, `forbid_interactive_desktop`, `require_quoted_binary_path`, `forbid_shell_execution`, `schema_version`, `service_name_prefix`, `lock_root_dir`, `allowed_lock_scopes`, `default_restart_policy`, `lock_lease_ttl_millis`, `supervisor_deadline_millis`, `scm_shutdown_grace_millis`, `max_retry_attempts`, `retry_base_backoff_millis`, and `retry_max_backoff_millis`.
//!   - `WindowsServiceLifecycleSettingsConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, all fields `pub`): `schema_version: WindowsServiceSettingsSchemaVersion`, `service_name_prefix: String`, `lock_root_dir: String`, `allowed_lock_scopes: BTreeSet<LifecycleLockScope>`, `default_restart_policy: LifecycleRestartPolicy`, `lock_lease_ttl_millis: u64`, `supervisor_deadline_millis: u64`, `scm_shutdown_grace_millis: u64`, `max_retry_attempts: u8`, `retry_base_backoff_millis: Option<u64>`, and `retry_max_backoff_millis: Option<u64>`.
//!   - Strict four-slot validating standalone admission signatures with fieldless `Deps` / `Params` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero `Default` impls) and untrusted boundary `payload` (no blobbed structs):
//!     - `AdmitWindowsServiceLifecycleSettingsDeps {}`, `AdmitWindowsServiceLifecycleSettingsParams {}`, `AdmitWindowsServiceLifecycleSettingsFn = fn(&AdmitWindowsServiceLifecycleSettingsDeps, AdmitWindowsServiceLifecycleSettingsParams, &serde_json::Value) -> WindowsServiceLifecycleSettingsReturn`, and `pub fn admit_windows_service_lifecycle_settings(deps: &AdmitWindowsServiceLifecycleSettingsDeps, params: AdmitWindowsServiceLifecycleSettingsParams, payload: &serde_json::Value) -> WindowsServiceLifecycleSettingsReturn`.
//!     - `AdmitWindowsServiceLifecycleSettingsBytesDeps {}`, `AdmitWindowsServiceLifecycleSettingsBytesParams {}`, `AdmitWindowsServiceLifecycleSettingsBytesFn = fn(&AdmitWindowsServiceLifecycleSettingsBytesDeps, AdmitWindowsServiceLifecycleSettingsBytesParams, &[u8]) -> WindowsServiceLifecycleSettingsReturn`, and `pub fn admit_windows_service_lifecycle_settings_bytes(deps: &AdmitWindowsServiceLifecycleSettingsBytesDeps, params: AdmitWindowsServiceLifecycleSettingsBytesParams, payload: &[u8]) -> WindowsServiceLifecycleSettingsReturn`.
//!   - Explicit return aliases: `WindowsServiceLifecycleSettingsReturn = Result<WindowsServiceLifecycleSettings, WindowsServiceLifecycleSettingsError>`, `WindowsServiceSettingsDomainAdmissionReturn = Result<WindowsServiceSettingsDomain, WindowsServiceLifecycleSettingsError>`, `WindowsServiceSettingsSchemaVersionAdmissionReturn = Result<WindowsServiceSettingsSchemaVersion, WindowsServiceLifecycleSettingsError>`, `WindowsServiceSettingsFieldAdmissionReturn = Result<WindowsServiceSettingsField, WindowsServiceLifecycleSettingsError>`, and `WindowsServiceSettingsValueKindAdmissionReturn = Result<WindowsServiceSettingsValueKind, WindowsServiceLifecycleSettingsError>`.
//! - Distinct pre-fold configuration refusal error `WindowsServiceLifecycleSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc`, zero raw untrusted input echoes, separate from `LifecycleError` and runtime value refusals):
//!   - Document intake, closed-set admission, and schema conformance: `EmptySettingsDocument`, `SettingsDocumentExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `MalformedJsonDocument`, `RootMustBeJsonObject`, `UnknownIdentifierName { domain: WindowsServiceSettingsDomain }`, `UnknownWireCode { domain: WindowsServiceSettingsDomain, wire_code: u8 }`, `MissingRequiredField { field: WindowsServiceSettingsField }`, `InvalidFieldType { field: WindowsServiceSettingsField, expected: WindowsServiceSettingsValueKind }`, `IntegerOutOfTypeRange { field: WindowsServiceSettingsField }`, and `DuplicateListEntry { field: WindowsServiceSettingsField }`.
//!   - Adapter-owned service-name prefix, Windows lock-root path, lock-scope, lease, deadline, and shutdown-grace conformance: `ServiceNamePrefixExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `InvalidWindowsLockRootPath`, `EmptyAllowedLockScopes`, `LockLeaseTtlOutOfRange { millis: u64, min_millis: u64, max_millis: u64 }`, `SupervisorDeadlineOutOfRange { millis: u64, min_millis: u64, max_millis: u64 }`, `ShutdownGraceOutOfRange { millis: u64, min_millis: u64, max_millis: u64 }`, and `ShutdownGraceExceedsSupervisorDeadline { grace_millis: u64, deadline_millis: u64 }`.
//!   - Adapter-owned retry-backoff conformance: `RetryAttemptsOutOfRange { attempts: u8, max_attempts: u8 }`, `UnexpectedRetryBackoffWithoutRetries`, `MissingRetryBackoffForRetries { field: WindowsServiceSettingsField }`, `RetryBaseBackoffOutOfRange { millis: u64, min_millis: u64, max_millis: u64 }`, `RetryMaxBackoffOutOfRange { millis: u64, min_millis: u64, max_millis: u64 }`, `RetryMaxBackoffPrecedesBase { base_millis: u64, max_millis: u64 }`, and `RetryMaxBackoffExceedsSupervisorDeadline { max_backoff_millis: u64, deadline_millis: u64 }`.
//!   - Upstream `lifecycle-port/declaration` error propagation (preserving upstream `LifecycleDeclarationError` unchanged via `std::error::Error::source`): `Declaration(LifecycleDeclarationError)`.
//! - `#[cfg(any(test, feature = "test-support"))]` builders, shrinking `proptest` malformed-settings generators, persisted regression replay in `test.rs`, and coverage-guided `fuzz/Cargo.toml` + `fuzz/fuzz_targets/settings.rs`:
//!   - Owned-object builders with `Option`-override structs for `WindowsServiceLifecycleSettingsConstructorParams` and `WindowsServiceLifecycleSettings`, plus valid JSON settings document builders across both lock scopes, all three `LifecycleRestartPolicy` variants, and both zero-retry and bounded-retry profiles (zero enum builders on closed sets, zero `Default` bounds).
//!   - Shrinking `proptest` malformed-settings generators emitting corrupt raw byte slices and `serde_json::Value` documents covering every document-intake, closed-set identifier, wire-code, missing-field, type-mismatch, integer-range, duplicate-entry, service-name prefix, Windows lock-root path (relative, UNC, device prefix, forward slash, traversal, reserved DOS device name, trailing dot, oversized), empty-lock-scope, lease-TTL, supervisor-deadline, shutdown-grace, and retry-backoff refusal, with persisted minimal regression fixtures replayed ahead of seeded generation in `test.rs`.
//!   - Implementation files for this unit include `src/settings/interface.rs`, `src/settings/mock.rs`, `src/settings/test.rs`, `src/settings/mod.rs`, `fuzz/Cargo.toml`, and `fuzz/fuzz_targets/settings.rs`.
//!   - Coverage-guided fuzz target declared in `packages/adapter-lifecycle-windows-service/fuzz/Cargo.toml` and `packages/adapter-lifecycle-windows-service/fuzz/fuzz_targets/settings.rs` (`XA-01`):
//!     - Configures maximum input length `65_536` bytes (exceeding `MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES = 16_384` to exercise pre-parse size refusal) and bounded run count/duration, with scheduled cadence owned exclusively by `orchestrate`-dispatched `run-checks`.
//!     - Exercises `admit_windows_service_lifecycle_settings_bytes`, `admit_windows_service_lifecycle_settings`, AND both `try_from_name` and `try_from_wire_code` across every closed enum (`WindowsServiceSettingsDomain`, `WindowsServiceSettingsSchemaVersion`, `WindowsServiceSettingsField`, `WindowsServiceSettingsValueKind`), seeded from this folder's shrinking malformed-settings generators and asserting zero panics and bounded typed `Result` outcomes with reduced failing inputs persisted as unit-test regression fixtures.
//!
//! Branches (canonical `Ord`, `ALL`, `name`, `try_from_name` / `TryFrom<&str>`, `wire_code`, and `try_from_wire_code` / `TryFrom<u8>` across `WindowsServiceSettingsDomain`, `WindowsServiceSettingsSchemaVersion`, `WindowsServiceSettingsField`, and `WindowsServiceSettingsValueKind`):
//! - `BRANCH-SETTINGS-CLOSED-SET-ORDER-AND-NAME`: Condition: `ALL`, `name(self)`, and `wire_code(self)` are inspected across `WindowsServiceSettingsDomain`, `WindowsServiceSettingsSchemaVersion`, `WindowsServiceSettingsField`, and `WindowsServiceSettingsValueKind`.
//!   Decision: derived `Ord` ranks every closed set in strictly ascending `ALL` and nonzero `wire_code` (`1_u8..=N_u8`) order, and exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and nonzero `u8` wire code.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and `name` / `wire_code` return each variant's exact spelling and nonzero wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: `try_from_name(text)` (or `TryFrom<&str>::try_from`) on `WindowsServiceSettingsDomain`, `WindowsServiceSettingsSchemaVersion`, `WindowsServiceSettingsField`, or `WindowsServiceSettingsValueKind` receives an exact canonical spelling present in the enum's `ALL` slice.
//!   Decision: total spelling scan across `ALL` locates the unique owning variant.
//!   Dependency: `<ClosedSet>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: `try_from_name(text)` on `WindowsServiceSettingsDomain`, `WindowsServiceSettingsSchemaVersion`, `WindowsServiceSettingsField`, or `WindowsServiceSettingsValueKind` receives any empty, mistyped, differently cased, whitespace-padded, or unrecognized spelling.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed without echoing untrusted text (`XA-01`).
//!   Dependency: `<ClosedSet>::name`.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::UnknownIdentifierName { domain })`.
//! - `BRANCH-WIRE-CODE-ADMIT-KNOWN`: Condition: `try_from_wire_code(wire_code)` (or `TryFrom<u8>::try_from`) on `WindowsServiceSettingsDomain`, `WindowsServiceSettingsSchemaVersion`, `WindowsServiceSettingsField`, or `WindowsServiceSettingsValueKind` receives a nonzero `u8` matching a variant in `ALL`.
//!   Decision: exhaustive `match` maps `wire_code` to its owning variant.
//!   Dependency: `<ClosedSet>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-WIRE-CODE-REFUSE-UNKNOWN`: Condition: `try_from_wire_code(wire_code)` on `WindowsServiceSettingsDomain`, `WindowsServiceSettingsSchemaVersion`, `WindowsServiceSettingsField`, or `WindowsServiceSettingsValueKind` receives `0_u8` or any out-of-range `u8`.
//!   Decision: boundary check fails closed on reserved zero or unrecognized wire code (`XA-01`).
//!   Dependency: `<ClosedSet>::wire_code`.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`WindowsServiceLifecycleSettings::try_new` and read-only accessors):
//! - `BRANCH-TRY-NEW-DECLARATION-REFUSAL`: Condition: `LifecycleUnitName::try_new` refuses `params.service_name_prefix` (empty, `> 64` bytes, non-alphanumeric leading byte, disallowed character outside `[a-z0-9._-]`, or `".."`).
//!   Decision: delegates unit-name syntax validation to [`lifecycle_port::declaration`] and wraps the returned `LifecycleDeclarationError` unchanged (`XA-01`, `SI-06@v2`).
//!   Dependency: `LifecycleUnitName::try_new`.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::Declaration(err))`.
//! - `BRANCH-TRY-NEW-SERVICE-NAME-PREFIX-TOO-LONG`: Condition: `LifecycleUnitName::try_new` succeeds and `service_name_prefix.as_str().len() > MAX_WINDOWS_SERVICE_NAME_PREFIX_BYTES` (`32`).
//!   Decision: enforces the `32`-byte service-name prefix ceiling so derived Windows SCM service and lock names retain headroom within `MAX_LIFECYCLE_UNIT_NAME_BYTES` (`64`, `SI-06@v2`).
//!   Dependency: `LifecycleUnitName::as_str`.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::ServiceNamePrefixExceedsMaximum { actual_bytes, max_bytes: MAX_WINDOWS_SERVICE_NAME_PREFIX_BYTES })`.
//! - `BRANCH-TRY-NEW-INVALID-WINDOWS-LOCK-ROOT-PATH`: Condition: `params.lock_root_dir` has length outside `MIN_WINDOWS_LOCK_ROOT_BYTES..=MAX_WINDOWS_LOCK_ROOT_BYTES` (`4..=200`), lacks leading uppercase ASCII drive prefix `[A-Z]:\`, ends with `\`, contains `\\`, contains any byte outside `[a-zA-Z0-9._\-]` after the drive prefix, contains any `.` or `..` segment or segment ending with `.`, or contains any segment whose stem matches a reserved Windows DOS device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`, ASCII case-insensitive).
//!   Decision: validates canonical Windows absolute directory syntax fail-closed to prevent relative, UNC, device-namespace, traversal, or reserved-name lock-root paths (`XA-01`, `SI-06@v2`, `IC-03@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::InvalidWindowsLockRootPath)`.
//! - `BRANCH-TRY-NEW-EMPTY-ALLOWED-LOCK-SCOPES`: Condition: `params.allowed_lock_scopes` is empty.
//!   Decision: refuses an empty lock-scope set fail-closed (`SI-06@v2`, `IC-03@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::EmptyAllowedLockScopes)`.
//! - `BRANCH-TRY-NEW-LOCK-LEASE-TTL-OUT-OF-RANGE`: Condition: `params.lock_lease_ttl_millis` lies outside `MIN_LIFECYCLE_LEASE_TTL_MILLIS..=MAX_LIFECYCLE_LEASE_TTL_MILLIS` (`1_000..=86_400_000`).
//!   Decision: enforces upstream [`lifecycle_port::declaration`] single-instance lock lease bounds fail-closed (`IC-03@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::LockLeaseTtlOutOfRange { millis, min_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS, max_millis: MAX_LIFECYCLE_LEASE_TTL_MILLIS })`.
//! - `BRANCH-TRY-NEW-SUPERVISOR-DEADLINE-OUT-OF-RANGE`: Condition: `params.supervisor_deadline_millis` lies outside `MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS` (`500..=300_000`).
//!   Decision: enforces upstream [`lifecycle_port::declaration`] supervisor IPC deadline bounds fail-closed (`XA-01`, `SI-06@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::SupervisorDeadlineOutOfRange { millis, min_millis: MIN_LIFECYCLE_DEADLINE_MILLIS, max_millis: MAX_LIFECYCLE_DEADLINE_MILLIS })`.
//! - `BRANCH-TRY-NEW-SHUTDOWN-GRACE-OUT-OF-RANGE`: Condition: `params.scm_shutdown_grace_millis` lies outside `MIN_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS..=MAX_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS` (`500..=60_000`).
//!   Decision: enforces bounded Windows SCM graceful stop interval fail-closed (`SI-06@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::ShutdownGraceOutOfRange { millis, min_millis: MIN_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS, max_millis: MAX_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS })`.
//! - `BRANCH-TRY-NEW-SHUTDOWN-GRACE-EXCEEDS-DEADLINE`: Condition: `supervisor_deadline_millis` and `scm_shutdown_grace_millis` are individually in range and `params.scm_shutdown_grace_millis > params.supervisor_deadline_millis`.
//!   Decision: refuses shutdown grace periods that exceed the outer supervisor call deadline (`SI-06@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::ShutdownGraceExceedsSupervisorDeadline { grace_millis, deadline_millis })`.
//! - `BRANCH-TRY-NEW-RETRY-ATTEMPTS-OUT-OF-RANGE`: Condition: `params.max_retry_attempts > MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS` (`3`).
//!   Decision: refuses unbounded retry counts fail-closed (`XA-01`, `SI-06@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::RetryAttemptsOutOfRange { attempts, max_attempts: MAX_WINDOWS_SERVICE_RETRY_ATTEMPTS })`.
//! - `BRANCH-TRY-NEW-UNEXPECTED-RETRY-BACKOFF`: Condition: `params.max_retry_attempts == 0` and either `params.retry_base_backoff_millis` or `params.retry_max_backoff_millis` is `Some(_)`.
//!   Decision: refuses dead backoff configuration on zero-retry profiles fail-closed (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::UnexpectedRetryBackoffWithoutRetries)`.
//! - `BRANCH-TRY-NEW-MISSING-RETRY-BACKOFF`: Condition: `params.max_retry_attempts > 0` and either `params.retry_base_backoff_millis` (`RetryBaseBackoffMillis`) or `params.retry_max_backoff_millis` (`RetryMaxBackoffMillis`) is `None`.
//!   Decision: requires explicit backoff bounds whenever retries are enabled (`XA-01`, `SI-06@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::MissingRetryBackoffForRetries { field })`.
//! - `BRANCH-TRY-NEW-RETRY-BASE-BACKOFF-OUT-OF-RANGE`: Condition: `params.max_retry_attempts > 0` and `retry_base_backoff_millis` is `Some(millis)` outside `MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS..=MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS` (`50..=5_000`).
//!   Decision: enforces bounded initial retry backoff fail-closed (`XA-01`, `SI-06@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::RetryBaseBackoffOutOfRange { millis, min_millis: MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS, max_millis: MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS })`.
//! - `BRANCH-TRY-NEW-RETRY-MAX-BACKOFF-OUT-OF-RANGE`: Condition: `params.max_retry_attempts > 0`, `retry_base_backoff_millis` is in range, and `retry_max_backoff_millis` is `Some(millis)` outside `MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS..=MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS` (`50..=5_000`).
//!   Decision: enforces bounded maximum retry backoff fail-closed (`XA-01`, `SI-06@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::RetryMaxBackoffOutOfRange { millis, min_millis: MIN_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS, max_millis: MAX_WINDOWS_SERVICE_RETRY_BACKOFF_MILLIS })`.
//! - `BRANCH-TRY-NEW-RETRY-MAX-PRECEDES-BASE`: Condition: `params.max_retry_attempts > 0`, both backoff values are in range, and `max_millis < base_millis`.
//!   Decision: refuses inverted retry-backoff intervals fail-closed (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::RetryMaxBackoffPrecedesBase { base_millis, max_millis })`.
//! - `BRANCH-TRY-NEW-RETRY-MAX-EXCEEDS-DEADLINE`: Condition: `params.max_retry_attempts > 0`, both backoff values are ordered and in range, and `max_backoff_millis > params.supervisor_deadline_millis`.
//!   Decision: refuses retry backoff ceilings that exceed the per-call supervisor deadline (`SI-06@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::RetryMaxBackoffExceedsSupervisorDeadline { max_backoff_millis, deadline_millis })`.
//! - `BRANCH-TRY-NEW-VALID`: Condition: all service-name prefix, Windows lock-root path, lock-scope set, lease-TTL, supervisor-deadline, shutdown-grace, and retry-backoff checks succeed.
//!   Decision: seals validated fields into private `WindowsServiceLifecycleSettings` storage with read-only accessors returning exact admitted values alongside fixed `LifecycleIdentifier::WindowsService`, `LifecycleHostPlatform::Windows`, `LifecyclePrivilegeScope::SystemElevated`, `forbid_interactive_desktop == true`, `require_quoted_binary_path == true`, and `forbid_shell_execution == true`.
//!   Dependency: `LifecycleUnitName::try_new`.
//!   Outcome: returns `Ok(WindowsServiceLifecycleSettings)`.
//!
//! Branches (`admit_windows_service_lifecycle_settings(deps: &AdmitWindowsServiceLifecycleSettingsDeps, params: AdmitWindowsServiceLifecycleSettingsParams, payload: &serde_json::Value) -> WindowsServiceLifecycleSettingsReturn`):
//! - `BRANCH-ADMIT-ROOT-NOT-OBJECT`: Condition: `payload` is not `serde_json::Value::Object`.
//!   Decision: refuses non-object JSON roots (null, bool, number, string, array) fail-closed before reading any key (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::RootMustBeJsonObject)`.
//! - `BRANCH-ADMIT-UNKNOWN-FIELD`: Condition: `payload` root JSON object contains any key for which `WindowsServiceSettingsField::try_from_name(key)` returns `Err(UnknownIdentifierName { domain: SettingField })`.
//!   Decision: iterates keys in deterministic order and refuses extra or unrecognized keys fail-closed before field decoding (`XA-01`).
//!   Dependency: `WindowsServiceSettingsField::try_from_name`.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::UnknownIdentifierName { domain: WindowsServiceSettingsDomain::SettingField })`.
//! - `BRANCH-ADMIT-MISSING-SCHEMA-VERSION`: Condition: `"schema_version"` is absent from the root JSON object.
//!   Decision: requires an explicit schema version on every configuration document (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::MissingRequiredField { field: WindowsServiceSettingsField::SchemaVersion })`.
//! - `BRANCH-ADMIT-UNSUPPORTED-SCHEMA-VERSION`: Condition: `"schema_version"` is a JSON string failing `WindowsServiceSettingsSchemaVersion::try_from_name`.
//!   Decision: refuses unsupported schema versions fail-closed without echoing untrusted text (`XA-01`).
//!   Dependency: `WindowsServiceSettingsSchemaVersion::try_from_name`.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::UnknownIdentifierName { domain: WindowsServiceSettingsDomain::SchemaVersion })`.
//! - `BRANCH-ADMIT-INVALID-FIELD-TYPE`: Condition: any present field in `payload` carries the wrong JSON value kind (non-string for string/identifier fields, non-number for unsigned integer fields, non-array or non-string element for `allowed_lock_scopes`).
//!   Decision: refuses JSON value-kind mismatches fail-closed without lossy coercion (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::InvalidFieldType { field, expected })`.
//! - `BRANCH-ADMIT-INTEGER-OUT-OF-RANGE`: Condition: any present unsigned-integer field carries a JSON number that is negative, fractional, or overflows its exact Rust target width (`u8` for `max_retry_attempts`, `u64` for millisecond fields).
//!   Decision: narrows JSON numbers strictly via `as_u64` and `u8::try_from` without lossy casts (`XA-01`).
//!   Dependency: `u8::try_from`.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::IntegerOutOfTypeRange { field })`.
//! - `BRANCH-ADMIT-DECLARATION-IDENTIFIER-REFUSAL`: Condition: `default_restart_policy` or any element of `allowed_lock_scopes` fails its [`lifecycle_port::declaration`] `try_from_name` admission.
//!   Decision: admits closed lifecycle spellings strictly through [`lifecycle_port::declaration`] and wraps the returned `LifecycleDeclarationError` unchanged (`XA-01`, `SI-06@v2`, `IC-03@v2`).
//!   Dependency: `LifecycleLockScope::try_from_name` and `LifecycleRestartPolicy::try_from_name`.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::Declaration(err))`.
//! - `BRANCH-ADMIT-DUPLICATE-LIST-ENTRY`: Condition: `allowed_lock_scopes` repeats a canonical lock-scope spelling.
//!   Decision: checks `BTreeSet::insert` return value and refuses duplicate list entries fail-closed (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::DuplicateListEntry { field: WindowsServiceSettingsField::AllowedLockScopes })`.
//! - `BRANCH-ADMIT-DEFAULTS-AND-DELEGATE`: Condition: all present keys in `payload` are recognized, typed, unique, and narrowed to exact Rust types.
//!   Decision: fills omitted optional fields with exact fail-closed defaults (`service_name_prefix = DEFAULT_WINDOWS_SERVICE_NAME_PREFIX`, `lock_root_dir = DEFAULT_WINDOWS_SERVICE_LOCK_ROOT_DIR`, `allowed_lock_scopes = {LifecycleLockScope::MachineSingleInstance}`, `default_restart_policy = LifecycleRestartPolicy::OnFailure`, `lock_lease_ttl_millis = DEFAULT_WINDOWS_SERVICE_LOCK_LEASE_TTL_MILLIS`, `supervisor_deadline_millis = DEFAULT_WINDOWS_SERVICE_SUPERVISOR_DEADLINE_MILLIS`, `scm_shutdown_grace_millis = DEFAULT_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS`, and `max_retry_attempts = DEFAULT_WINDOWS_SERVICE_RETRY_ATTEMPTS`).
//!   When resolved `max_retry_attempts == 0`, omitted backoff fields remain `None`; when resolved `max_retry_attempts > 0`, omitted `retry_base_backoff_millis` defaults to `Some(DEFAULT_WINDOWS_SERVICE_RETRY_BASE_BACKOFF_MILLIS)` and omitted `retry_max_backoff_millis` defaults to `Some(DEFAULT_WINDOWS_SERVICE_RETRY_MAX_BACKOFF_MILLIS)`; constructs `WindowsServiceLifecycleSettingsConstructorParams` and delegates complete validation to `WindowsServiceLifecycleSettings::try_new`.
//!   Dependency: `WindowsServiceLifecycleSettings::try_new`.
//!   Outcome: returns `Ok(WindowsServiceLifecycleSettings)` or propagates `Err(WindowsServiceLifecycleSettingsError)` from `try_new`.
//!
//! Branches (`admit_windows_service_lifecycle_settings_bytes(deps: &AdmitWindowsServiceLifecycleSettingsBytesDeps, params: AdmitWindowsServiceLifecycleSettingsBytesParams, payload: &[u8]) -> WindowsServiceLifecycleSettingsReturn`):
//! - `BRANCH-ADMIT-BYTES-EMPTY`: Condition: `payload.is_empty()`.
//!   Decision: refuses empty raw byte buffers before JSON parsing (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::EmptySettingsDocument)`.
//! - `BRANCH-ADMIT-BYTES-EXCEEDS-MAXIMUM`: Condition: `payload.len() > MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES` (`16_384`).
//!   Decision: enforces the pre-parse byte ceiling strictly BEFORE calling `serde_json::from_slice` (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::SettingsDocumentExceedsMaximum { actual_bytes: payload.len(), max_bytes: MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES })`.
//! - `BRANCH-ADMIT-BYTES-MALFORMED-JSON`: Condition: `1 <= payload.len() <= 16_384` and `serde_json::from_slice::<serde_json::Value>(payload)` fails on invalid UTF-8 or malformed JSON syntax.
//!   Decision: confines `serde_json::Error` locally and refuses without echoing untrusted input bytes (`XA-01`).
//!   Dependency: `serde_json::from_slice`.
//!   Outcome: returns `Err(WindowsServiceLifecycleSettingsError::MalformedJsonDocument)`.
//! - `BRANCH-ADMIT-BYTES-DELEGATED`: Condition: `serde_json::from_slice::<serde_json::Value>(payload)` succeeds on a bounded byte slice.
//!   Decision: delegates semantic narrowing and validation to `admit_windows_service_lifecycle_settings(&AdmitWindowsServiceLifecycleSettingsDeps {}, AdmitWindowsServiceLifecycleSettingsParams {}, &value)`.
//!   Dependency: `serde_json::from_slice` and `admit_windows_service_lifecycle_settings`.
//!   Outcome: returns `Ok(WindowsServiceLifecycleSettings)` or `Err(WindowsServiceLifecycleSettingsError)`.
//!
//! Branches (`WindowsServiceLifecycleSettingsError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE`: Condition: any closed `WindowsServiceLifecycleSettingsError` variant is formatted through `std::fmt::Display` or inspected through `std::error::Error::source`.
//!   Decision: exhaustive `match` renders a secret-free diagnostic summary carrying canonical domain/field/kind names and numeric bounds alone (never untrusted JSON text or raw bytes), while `source` returns `Some(inner)` for `Declaration(inner)` and `None` for direct variants.
//!   Dependency: each closed-set identifier's `name` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free `Display` output or returns the underlying `Option<&(dyn std::error::Error + 'static)>`.

mod admission;
mod error_impl;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_regressions;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admit;
#[cfg(test)]
mod test_try_new;
mod types_impl;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock_proptest::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock_regressions::*;

use serde_json::Value;

use admission::{decode_json_object, validate_constructor_params};

impl WindowsServiceLifecycleSettings {
    /// Validates and seals [`WindowsServiceLifecycleSettingsConstructorParams`] into an immutable [`WindowsServiceLifecycleSettings`] record (`XA-01`, `SI-06@v2`, `IC-03@v2`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-TRY-NEW-VALID, BRANCH-TRY-NEW-INVALID-WINDOWS-LOCK-ROOT-PATH
    /// // Contract: WindowsServiceLifecycleSettings::try_new admits canonical Windows lock roots with fixed Windows/SystemElevated invariants and refuses non-canonical paths.
    /// // Arrange: valid default constructor params and params with a reserved DOS device lock root path.
    /// // Act: invoke WindowsServiceLifecycleSettings::try_new on both parameter sets.
    /// // Assert: valid params return Ok with Windows/SystemElevated/WindowsService invariants and invalid path returns InvalidWindowsLockRootPath.
    /// use std::collections::BTreeSet;
    /// use adapter_lifecycle_windows_service::settings::{
    ///     DEFAULT_WINDOWS_SERVICE_LOCK_LEASE_TTL_MILLIS, DEFAULT_WINDOWS_SERVICE_LOCK_ROOT_DIR,
    ///     DEFAULT_WINDOWS_SERVICE_NAME_PREFIX, DEFAULT_WINDOWS_SERVICE_RETRY_ATTEMPTS,
    ///     DEFAULT_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS,
    ///     DEFAULT_WINDOWS_SERVICE_SUPERVISOR_DEADLINE_MILLIS, WindowsServiceLifecycleSettings,
    ///     WindowsServiceLifecycleSettingsConstructorParams, WindowsServiceLifecycleSettingsError,
    ///     WindowsServiceSettingsSchemaVersion,
    /// };
    /// use lifecycle_port::declaration::{
    ///     LifecycleHostPlatform, LifecycleIdentifier, LifecycleLockScope,
    ///     LifecyclePrivilegeScope, LifecycleRestartPolicy,
    /// };
    ///
    /// // Arrange
    /// let valid_params = WindowsServiceLifecycleSettingsConstructorParams {
    ///     schema_version: WindowsServiceSettingsSchemaVersion::V1,
    ///     service_name_prefix: DEFAULT_WINDOWS_SERVICE_NAME_PREFIX.to_owned(),
    ///     lock_root_dir: DEFAULT_WINDOWS_SERVICE_LOCK_ROOT_DIR.to_owned(),
    ///     allowed_lock_scopes: BTreeSet::from([LifecycleLockScope::MachineSingleInstance]),
    ///     default_restart_policy: LifecycleRestartPolicy::OnFailure,
    ///     lock_lease_ttl_millis: DEFAULT_WINDOWS_SERVICE_LOCK_LEASE_TTL_MILLIS,
    ///     supervisor_deadline_millis: DEFAULT_WINDOWS_SERVICE_SUPERVISOR_DEADLINE_MILLIS,
    ///     scm_shutdown_grace_millis: DEFAULT_WINDOWS_SERVICE_SHUTDOWN_GRACE_MILLIS,
    ///     max_retry_attempts: DEFAULT_WINDOWS_SERVICE_RETRY_ATTEMPTS,
    ///     retry_base_backoff_millis: None,
    ///     retry_max_backoff_millis: None,
    /// };
    /// let mut invalid = valid_params.clone();
    /// invalid.lock_root_dir = r"C:\ProgramData\NUL.lock".to_owned();
    ///
    /// // Act
    /// let admitted = WindowsServiceLifecycleSettings::try_new(valid_params)?;
    /// let refused = WindowsServiceLifecycleSettings::try_new(invalid);
    ///
    /// // Assert
    /// assert_eq!(admitted.member_id(), LifecycleIdentifier::WindowsService);
    /// assert_eq!(admitted.host_platform(), LifecycleHostPlatform::Windows);
    /// assert_eq!(
    ///     admitted.privilege_scope(),
    ///     LifecyclePrivilegeScope::SystemElevated
    /// );
    /// assert_eq!(
    ///     refused,
    ///     Err(WindowsServiceLifecycleSettingsError::InvalidWindowsLockRootPath)
    /// );
    /// # Ok::<(), WindowsServiceLifecycleSettingsError>(())
    /// ```
    pub fn try_new(
        params: WindowsServiceLifecycleSettingsConstructorParams,
    ) -> WindowsServiceLifecycleSettingsReturn {
        validate_constructor_params(params)
    }
}

/// Admits an untrusted `&serde_json::Value` document into validated [`WindowsServiceLifecycleSettings`] with fail-closed defaults (`XA-01`, `SI-06@v2`, `IC-03@v2`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-ADMIT-DEFAULTS-AND-DELEGATE, BRANCH-ADMIT-UNKNOWN-FIELD
/// // Contract: admit_windows_service_lifecycle_settings admits minimal v1 JSON objects with fail-closed defaults and refuses unknown keys.
/// // Arrange: minimal {"schema_version":"v1"} object and an object containing an unknown key.
/// // Act: call admit_windows_service_lifecycle_settings on both JSON values.
/// // Assert: minimal object admits with zero retries and unknown key yields UnknownIdentifierName for SettingField.
/// use adapter_lifecycle_windows_service::settings::{
///     AdmitWindowsServiceLifecycleSettingsDeps, AdmitWindowsServiceLifecycleSettingsParams,
///     WindowsServiceLifecycleSettingsError, WindowsServiceSettingsDomain,
///     admit_windows_service_lifecycle_settings,
/// };
/// use serde_json::json;
///
/// // Arrange
/// let deps = AdmitWindowsServiceLifecycleSettingsDeps {};
/// let params = AdmitWindowsServiceLifecycleSettingsParams {};
/// let minimal = json!({ "schema_version": "v1" });
/// let unknown = json!({ "schema_version": "v1", "extra": 1 });
///
/// // Act
/// let ok = admit_windows_service_lifecycle_settings(&deps, params, &minimal)?;
/// let err = admit_windows_service_lifecycle_settings(&deps, params, &unknown);
///
/// // Assert
/// assert_eq!(ok.max_retry_attempts(), 0);
/// assert_eq!(
///     err,
///     Err(WindowsServiceLifecycleSettingsError::UnknownIdentifierName {
///         domain: WindowsServiceSettingsDomain::SettingField,
///     })
/// );
/// # Ok::<(), WindowsServiceLifecycleSettingsError>(())
/// ```
pub fn admit_windows_service_lifecycle_settings(
    _deps: &AdmitWindowsServiceLifecycleSettingsDeps,
    _params: AdmitWindowsServiceLifecycleSettingsParams,
    payload: &Value,
) -> WindowsServiceLifecycleSettingsReturn {
    let Value::Object(map) = payload else {
        return Err(WindowsServiceLifecycleSettingsError::RootMustBeJsonObject);
    };
    let params = decode_json_object(map)?;
    WindowsServiceLifecycleSettings::try_new(params)
}

/// Admits an untrusted raw UTF-8 JSON byte slice into validated [`WindowsServiceLifecycleSettings`], enforcing the `16 KiB` pre-parse ceiling before JSON parsing (`XA-01`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-ADMIT-BYTES-EMPTY, BRANCH-ADMIT-BYTES-DELEGATED
/// // Contract: admit_windows_service_lifecycle_settings_bytes refuses empty slices ahead of parsing and delegates bounded valid JSON slices.
/// // Arrange: empty byte slice and minimal valid v1 JSON byte slice.
/// // Act: invoke admit_windows_service_lifecycle_settings_bytes on both slices.
/// // Assert: empty slice returns EmptySettingsDocument and valid JSON returns Ok.
/// use adapter_lifecycle_windows_service::settings::{
///     AdmitWindowsServiceLifecycleSettingsBytesDeps,
///     AdmitWindowsServiceLifecycleSettingsBytesParams, WindowsServiceLifecycleSettingsError,
///     admit_windows_service_lifecycle_settings_bytes,
/// };
///
/// // Arrange
/// let deps = AdmitWindowsServiceLifecycleSettingsBytesDeps {};
/// let params = AdmitWindowsServiceLifecycleSettingsBytesParams {};
///
/// // Act
/// let empty = admit_windows_service_lifecycle_settings_bytes(&deps, params, b"");
/// let admitted = admit_windows_service_lifecycle_settings_bytes(
///     &deps,
///     params,
///     br#"{"schema_version":"v1"}"#,
/// )?;
///
/// // Assert
/// assert_eq!(
///     empty,
///     Err(WindowsServiceLifecycleSettingsError::EmptySettingsDocument)
/// );
/// assert_eq!(admitted.service_name_prefix().as_str(), "chaintorrent");
/// # Ok::<(), WindowsServiceLifecycleSettingsError>(())
/// ```
pub fn admit_windows_service_lifecycle_settings_bytes(
    _deps: &AdmitWindowsServiceLifecycleSettingsBytesDeps,
    _params: AdmitWindowsServiceLifecycleSettingsBytesParams,
    payload: &[u8],
) -> WindowsServiceLifecycleSettingsReturn {
    if payload.is_empty() {
        return Err(WindowsServiceLifecycleSettingsError::EmptySettingsDocument);
    }
    if payload.len() > MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES {
        return Err(
            WindowsServiceLifecycleSettingsError::SettingsDocumentExceedsMaximum {
                actual_bytes: payload.len(),
                max_bytes: MAX_WINDOWS_SERVICE_SETTINGS_JSON_BYTES,
            },
        );
    }
    let Ok(value) = serde_json::from_slice::<Value>(payload) else {
        return Err(WindowsServiceLifecycleSettingsError::MalformedJsonDocument);
    };
    admit_windows_service_lifecycle_settings(
        &AdmitWindowsServiceLifecycleSettingsDeps {},
        AdmitWindowsServiceLifecycleSettingsParams {},
        &value,
    )
}
