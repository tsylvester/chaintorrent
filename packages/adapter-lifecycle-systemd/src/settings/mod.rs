//! Linux `systemd` unit namespace, lock and unit-file roots, privilege and lock scopes, supervisor deadline, and retry-backoff settings admission over [`lifecycle_port::declaration`].
//!
//! This folder sits at the entry of `adapter-lifecycle-systemd` with zero Linux `systemd` D-Bus handles, `systemctl` child processes, or runtime I/O dependencies and narrows untrusted JSON configuration documents (`&[u8]` or `&serde_json::Value`) into validated `SystemdLifecycleSettings` ahead of the pre-run DAG fold.
//! Every admitted settings instance binds strictly to `LifecycleIdentifier::Systemd` and `LifecycleHostPlatform::Linux` as non-configurable constants alongside fixed non-widening Linux `systemd` unit-isolation invariants (`PrivateTmp=yes`, `NoNewPrivileges=yes`, and direct exec-only invocation without shell wrapping) that configuration can never weaken.
//! Admission validates `LifecycleUnitName` namespace bounds, distinct non-coincident POSIX absolute lock and unit-file roots, non-empty privilege and lock scope sets, restart policy, lease TTL, supervisor deadline, shutdown grace period, and coherent retry-backoff bounds, surfacing failures exclusively through the distinct pre-fold configuration refusal type `SystemdLifecycleSettingsError` (separate from `LifecycleError` and runtime `ValueRefusal`).
//! Untrusted byte intake enforces a hard `16 KiB` pre-parse document ceiling ahead of JSON parsing and is exercised by the coverage-guided fuzz target declared in `fuzz/Cargo.toml` and `fuzz/fuzz_targets/settings.rs`, seeded from this folder's shrinking malformed-settings generators with persisted unit-test regression replay.
//!
//! Requirements:
//! - `XA-01`
//! - `SI-06@v2`
//! - `IC-03@v2`
//!
//! Architectural surface and owned types (zero production `Default` impls across all settings, parameter, dependency, and error types):
//! - Fixed Linux-only `systemd` member, platform, schema-version, and non-widening isolation constants (`SI-06@v2`, `IC-03@v2`):
//!   - `SYSTEMD_SETTINGS_SCHEMA_VERSION: &str = "v1"` — closed admitted configuration document schema version (`XA-01`).
//!   - `SYSTEMD_LIFECYCLE_MEMBER_IDENTIFIER: LifecycleIdentifier = LifecycleIdentifier::Systemd` and `SYSTEMD_LIFECYCLE_HOST_PLATFORM: LifecycleHostPlatform = LifecycleHostPlatform::Linux` — non-configurable member and OS platform bindings from [`lifecycle_port::declaration`].
//!   - Rationale: `adapter-lifecycle-systemd` targets Linux `systemd` exclusively; fixing `LifecycleIdentifier::Systemd` and `LifecycleHostPlatform::Linux` as constants rather than configurable fields keeps platform binding static and eliminates unreachable cross-OS configuration refusal branches.
//!   - `SYSTEMD_REQUIRE_PRIVATE_TMP: bool = true`, `SYSTEMD_REQUIRE_NO_NEW_PRIVILEGES: bool = true`, and `SYSTEMD_FORBID_SHELL_UNIT_EXECUTION: bool = true` — non-widening Linux `systemd` service-hardening posture fixed as constants so configuration cannot disable `PrivateTmp`, permit privilege escalation across `execve`, or invoke shell wrappers (`SI-06@v2`, `IC-03@v2`).
//! - Pre-parse document ceiling, unit-namespace, POSIX root-path, lease, deadline, shutdown-grace, and retry-backoff bound and default constants:
//!   - `MAX_SYSTEMD_SETTINGS_JSON_BYTES: usize = 16_384` (`16 KiB`) — pre-parse raw JSON document ceiling enforced strictly before `serde_json::from_slice` so untrusted configuration bytes cannot trigger unbounded parser allocation (`XA-01`).
//!   - `MAX_SYSTEMD_UNIT_NAMESPACE_BYTES: usize = 32` and `DEFAULT_SYSTEMD_UNIT_NAMESPACE: &str = "chaintorrent"` — unit-namespace prefix ceiling strictly inside `MIN_LIFECYCLE_UNIT_NAME_BYTES..=MAX_LIFECYCLE_UNIT_NAME_BYTES` (`1..=64` from [`lifecycle_port::declaration`]) so derived `systemd` unit and lock names retain headroom for principal and role suffixes within `64` bytes.
//!   - `MIN_SYSTEMD_POSIX_ROOT_BYTES: usize = 2`, `MAX_SYSTEMD_POSIX_ROOT_BYTES: usize = 256`, `DEFAULT_SYSTEMD_LOCK_ROOT_DIR: &str = "/run/chaintorrent/locks"`, and `DEFAULT_SYSTEMD_UNIT_FILE_ROOT_DIR: &str = "/etc/systemd/system"` — bounded canonical POSIX absolute directory paths (leading `'/'`, ASCII `[a-zA-Z0-9._/-]`, zero `'\0'`, zero `".."`, zero `"//"`, zero trailing `'/'`, refusing bare `"/"` and refusing coincident lock and unit-file roots).
//!   - `DEFAULT_SYSTEMD_LOCK_LEASE_TTL_MILLIS: u64 = 30_000` (`30 s`, inside `MIN_LIFECYCLE_LEASE_TTL_MILLIS..=MAX_LIFECYCLE_LEASE_TTL_MILLIS`, `1_000..=86_400_000` from [`lifecycle_port::declaration`]) and `DEFAULT_SYSTEMD_SUPERVISOR_DEADLINE_MILLIS: u64 = 10_000` (`10 s`, inside `MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS`, `500..=300_000` from [`lifecycle_port::declaration`]).
//!   - `MIN_SYSTEMD_SHUTDOWN_GRACE_MILLIS: u64 = 500`, `MAX_SYSTEMD_SHUTDOWN_GRACE_MILLIS: u64 = 60_000`, and `DEFAULT_SYSTEMD_SHUTDOWN_GRACE_MILLIS: u64 = 5_000` (`5 s`, additionally constrained to `<= supervisor_deadline_millis` so `TimeoutStopSec` never outlives the outer supervisor call deadline).
//!   - `MAX_SYSTEMD_RETRY_ATTEMPTS: u8 = 3` and `DEFAULT_SYSTEMD_RETRY_ATTEMPTS: u8 = 0` (fail-closed zero retries by default; admitted range `0..=3`), plus `MIN_SYSTEMD_RETRY_BACKOFF_MILLIS: u64 = 50`, `MAX_SYSTEMD_RETRY_BACKOFF_MILLIS: u64 = 5_000`, `DEFAULT_SYSTEMD_RETRY_BASE_BACKOFF_MILLIS: u64 = 100`, and `DEFAULT_SYSTEMD_RETRY_MAX_BACKOFF_MILLIS: u64 = 1_000` (present iff `max_retry_attempts > 0`, with `retry_base_backoff_millis <= retry_max_backoff_millis <= supervisor_deadline_millis`).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero shared prefix or suffix across any enum's variants), each declaring `ALL` in strictly ascending `Ord` and `wire_code` order, total canonical lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `SystemdSettingsDomain` (`SystemdSettingsDomainAdmissionReturn`, `ALL: [Self; 4]`, wire codes `1_u8..=4_u8`): `Domain` (`"domain"`, `1_u8`), `SchemaVersion` (`"schema_version"`, `2_u8`), `SettingField` (`"setting_field"`, `3_u8`), and `ValueKind` (`"value_kind"`, `4_u8`) typing unknown-name and unknown-wire-code refusals without echoing untrusted text.
//!   - `SystemdSettingsSchemaVersion` (`SystemdSettingsSchemaVersionAdmissionReturn`, `ALL: [Self; 1]`, wire code `1_u8`): `V1` (`"v1"`, `1_u8`).
//!   - `SystemdSettingsField` (`SystemdSettingsFieldAdmissionReturn`, `ALL: [Self; 13]`, wire codes `1_u8..=13_u8`):
//!     - Namespace, root, scope, and policy keys: `SchemaVersion` (`"schema_version"`, `1_u8`), `UnitNamespace` (`"unit_namespace"`, `2_u8`), `LockRootDir` (`"lock_root_dir"`, `3_u8`), `UnitFileRootDir` (`"unit_file_root_dir"`, `4_u8`), `AllowedPrivilegeScopes` (`"allowed_privilege_scopes"`, `5_u8`), `AllowedLockScopes` (`"allowed_lock_scopes"`, `6_u8`), and `DefaultRestartPolicy` (`"default_restart_policy"`, `7_u8`).
//!     - Lease, deadline, shutdown-grace, and retry keys: `LockLeaseTtlMillis` (`"lock_lease_ttl_millis"`, `8_u8`), `SupervisorDeadlineMillis` (`"supervisor_deadline_millis"`, `9_u8`), `ShutdownGraceMillis` (`"systemctl_shutdown_grace_millis"`, `10_u8`), `MaxRetryAttempts` (`"max_retry_attempts"`, `11_u8`), `RetryBaseBackoffMillis` (`"retry_base_backoff_millis"`, `12_u8`), and `RetryMaxBackoffMillis` (`"retry_max_backoff_millis"`, `13_u8`).
//!   - `SystemdSettingsValueKind` (`SystemdSettingsValueKindAdmissionReturn`, `ALL: [Self; 4]`, wire codes `1_u8..=4_u8`): `Object` (`"object"`, `1_u8`), `String` (`"string"`, `2_u8`), `UnsignedInteger` (`"unsigned_integer"`, `3_u8`), and `StringArray` (`"string_array"`, `4_u8`).
//! - Validated settings product and constructor/return types (zero `Default` impls, deterministic `BTreeSet` collections):
//!   - `SystemdLifecycleSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`, private validated fields): holds `schema_version: SystemdSettingsSchemaVersion`, `unit_namespace: LifecycleUnitName`, `lock_root_dir: String`, `unit_file_root_dir: String`, `allowed_privilege_scopes: BTreeSet<LifecyclePrivilegeScope>`, `allowed_lock_scopes: BTreeSet<LifecycleLockScope>`, `default_restart_policy: LifecycleRestartPolicy`, `lock_lease_ttl_millis: u64`, `supervisor_deadline_millis: u64`, `systemctl_shutdown_grace_millis: u64`, `max_retry_attempts: u8`, `retry_base_backoff_millis: Option<u64>`, and `retry_max_backoff_millis: Option<u64>`.
//!     Constructed exclusively via `SystemdLifecycleSettings::try_new`, `admit_systemd_lifecycle_settings`, or `admit_systemd_lifecycle_settings_bytes`, and exposing read-only accessors `member_id`, `host_platform`, `require_private_tmp`, `require_no_new_privileges`, `forbid_shell_unit_execution`, `schema_version`, `unit_namespace`, `lock_root_dir`, `unit_file_root_dir`, `allowed_privilege_scopes`, `allowed_lock_scopes`, `default_restart_policy`, `lock_lease_ttl_millis`, `supervisor_deadline_millis`, `systemctl_shutdown_grace_millis`, `max_retry_attempts`, `retry_base_backoff_millis`, and `retry_max_backoff_millis`.
//!   - `SystemdLifecycleSettingsConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, all fields `pub`): `schema_version`, `unit_namespace: String`, `lock_root_dir: String`, `unit_file_root_dir: String`, `allowed_privilege_scopes: BTreeSet<LifecyclePrivilegeScope>`, `allowed_lock_scopes: BTreeSet<LifecycleLockScope>`, `default_restart_policy: LifecycleRestartPolicy`, `lock_lease_ttl_millis: u64`, `supervisor_deadline_millis: u64`, `systemctl_shutdown_grace_millis: u64`, `max_retry_attempts: u8`, `retry_base_backoff_millis: Option<u64>`, and `retry_max_backoff_millis: Option<u64>`.
//!   - Strict four-slot validating standalone admission signatures with fieldless `Deps` / `Params` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero `Default` impls) and untrusted boundary `payload` (no blobbed structs):
//!     - `AdmitSystemdLifecycleSettingsDeps {}`, `AdmitSystemdLifecycleSettingsParams {}`, `AdmitSystemdLifecycleSettingsFn = fn(&AdmitSystemdLifecycleSettingsDeps, AdmitSystemdLifecycleSettingsParams, &serde_json::Value) -> SystemdLifecycleSettingsReturn`, and `pub fn admit_systemd_lifecycle_settings(deps: &AdmitSystemdLifecycleSettingsDeps, params: AdmitSystemdLifecycleSettingsParams, payload: &serde_json::Value) -> SystemdLifecycleSettingsReturn`.
//!     - `AdmitSystemdLifecycleSettingsBytesDeps {}`, `AdmitSystemdLifecycleSettingsBytesParams {}`, `AdmitSystemdLifecycleSettingsBytesFn = fn(&AdmitSystemdLifecycleSettingsBytesDeps, AdmitSystemdLifecycleSettingsBytesParams, &[u8]) -> SystemdLifecycleSettingsReturn`, and `pub fn admit_systemd_lifecycle_settings_bytes(deps: &AdmitSystemdLifecycleSettingsBytesDeps, params: AdmitSystemdLifecycleSettingsBytesParams, payload: &[u8]) -> SystemdLifecycleSettingsReturn`.
//!   - Explicit return aliases: `SystemdLifecycleSettingsReturn = Result<SystemdLifecycleSettings, SystemdLifecycleSettingsError>`, `SystemdSettingsDomainAdmissionReturn = Result<SystemdSettingsDomain, SystemdLifecycleSettingsError>`, `SystemdSettingsSchemaVersionAdmissionReturn = Result<SystemdSettingsSchemaVersion, SystemdLifecycleSettingsError>`, `SystemdSettingsFieldAdmissionReturn = Result<SystemdSettingsField, SystemdLifecycleSettingsError>`, and `SystemdSettingsValueKindAdmissionReturn = Result<SystemdSettingsValueKind, SystemdLifecycleSettingsError>`.
//! - Distinct pre-fold configuration refusal error `SystemdLifecycleSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc`, zero raw untrusted input echoes, separate from `LifecycleError` and runtime value refusals):
//!   - Document intake, closed-set admission, and schema conformance: `EmptySettingsDocument`, `SettingsDocumentExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `MalformedJsonDocument`, `RootMustBeJsonObject`, `UnknownIdentifierName { domain: SystemdSettingsDomain }`, `UnknownWireCode { domain: SystemdSettingsDomain, wire_code: u8 }`, `MissingRequiredField { field: SystemdSettingsField }`, `InvalidFieldType { field: SystemdSettingsField, expected: SystemdSettingsValueKind }`, `IntegerOutOfTypeRange { field: SystemdSettingsField }`, and `DuplicateListEntry { field: SystemdSettingsField }`.
//!   - Adapter-owned namespace, path, scope, lease, deadline, and shutdown-grace conformance: `UnitNamespaceExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `InvalidPosixRootPath { field: SystemdSettingsField }`, `CoincidentRootPaths`, `EmptyAllowedSet { field: SystemdSettingsField }`, `LockLeaseTtlOutOfRange { millis: u64, min_millis: u64, max_millis: u64 }`, `SupervisorDeadlineOutOfRange { millis: u64, min_millis: u64, max_millis: u64 }`, `ShutdownGraceOutOfRange { millis: u64, min_millis: u64, max_millis: u64 }`, and `ShutdownGraceExceedsSupervisorDeadline { grace_millis: u64, deadline_millis: u64 }`.
//!   - Adapter-owned retry-backoff conformance: `RetryAttemptsOutOfRange { attempts: u8, max_attempts: u8 }`, `UnexpectedRetryBackoffWithoutRetries`, `MissingRetryBackoffForRetries { field: SystemdSettingsField }`, `RetryBaseBackoffOutOfRange { millis: u64, min_millis: u64, max_millis: u64 }`, `RetryMaxBackoffOutOfRange { millis: u64, min_millis: u64, max_millis: u64 }`, `RetryMaxBackoffPrecedesBase { base_millis: u64, max_millis: u64 }`, and `RetryMaxBackoffExceedsSupervisorDeadline { max_backoff_millis: u64, deadline_millis: u64 }`.
//!   - Upstream `lifecycle-port/declaration` error propagation (preserving upstream `LifecycleDeclarationError` unchanged via `std::error::Error::source`): `Declaration(LifecycleDeclarationError)`.
//! - `#[cfg(any(test, feature = "test-support"))]` builders, shrinking `proptest` malformed-settings generators, persisted regression replay in `test.rs`, and coverage-guided `fuzz/Cargo.toml` + `fuzz/fuzz_targets/settings.rs`:
//!   - Owned-object builders with `Option`-override structs for `SystemdLifecycleSettingsConstructorParams` and `SystemdLifecycleSettings`, plus valid JSON settings document builders across both privilege scopes, both lock scopes, all three `LifecycleRestartPolicy` variants, and both zero-retry and bounded-retry profiles (zero enum builders on closed sets, zero `Default` bounds).
//!   - Shrinking `proptest` malformed-settings generators emitting corrupt raw byte slices and `serde_json::Value` documents covering every document-intake, closed-set identifier, wire-code, missing-field, type-mismatch, integer-range, duplicate-entry, unit-namespace, POSIX root-path, coincident-path, empty-allowed-set, lease-TTL, supervisor-deadline, shutdown-grace, and retry-backoff refusal, with persisted minimal regression fixtures replayed ahead of seeded generation in `test.rs`.
//!   - Implementation files for this unit include `src/settings/interface.rs`, `src/settings/mock.rs`, `src/settings/test.rs`, `src/settings/mod.rs`, `fuzz/Cargo.toml`, and `fuzz/fuzz_targets/settings.rs`.
//!   - Coverage-guided fuzz target declared in `packages/adapter-lifecycle-systemd/fuzz/Cargo.toml` and `packages/adapter-lifecycle-systemd/fuzz/fuzz_targets/settings.rs` (`XA-01`):
//!     - Configures maximum input length `65_536` bytes (exceeding `MAX_SYSTEMD_SETTINGS_JSON_BYTES = 16_384` to exercise pre-parse size refusal) and bounded run count/duration, with scheduled cadence owned exclusively by `orchestrate`-dispatched `run-checks`.
//!     - Exercises `admit_systemd_lifecycle_settings_bytes`, `admit_systemd_lifecycle_settings`, AND both `try_from_name` and `try_from_wire_code` across every closed enum (`SystemdSettingsDomain`, `SystemdSettingsSchemaVersion`, `SystemdSettingsField`, `SystemdSettingsValueKind`), seeded from this folder's shrinking malformed-settings generators and asserting zero panics and bounded typed `Result` outcomes with reduced failing inputs persisted as unit-test regression fixtures.
//!
//! Branches (canonical `Ord`, `ALL`, `name`, `try_from_name` / `TryFrom<&str>`, `wire_code`, and `try_from_wire_code` / `TryFrom<u8>` across `SystemdSettingsDomain`, `SystemdSettingsSchemaVersion`, `SystemdSettingsField`, and `SystemdSettingsValueKind`):
//! - `BRANCH-SETTINGS-CLOSED-SET-ORDER-AND-NAME`: Condition: `ALL`, `name(self)`, and `wire_code(self)` are inspected across `SystemdSettingsDomain`, `SystemdSettingsSchemaVersion`, `SystemdSettingsField`, and `SystemdSettingsValueKind`.
//!   Decision: derived `Ord` ranks every closed set in strictly ascending `ALL` and nonzero `wire_code` (`1_u8..=N_u8`) order, and exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and nonzero `u8` wire code.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and `name` / `wire_code` return each variant's exact spelling and nonzero wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: `try_from_name(text)` (or `TryFrom<&str>::try_from`) on `SystemdSettingsDomain`, `SystemdSettingsSchemaVersion`, `SystemdSettingsField`, or `SystemdSettingsValueKind` receives an exact canonical spelling present in the enum's `ALL` slice.
//!   Decision: total spelling scan across `ALL` locates the unique owning variant.
//!   Dependency: `<ClosedSet>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: `try_from_name(text)` on `SystemdSettingsDomain`, `SystemdSettingsSchemaVersion`, `SystemdSettingsField`, or `SystemdSettingsValueKind` receives any empty, mistyped, differently cased, whitespace-padded, or unrecognized spelling.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed without echoing untrusted text (`XA-01`).
//!   Dependency: `<ClosedSet>::name`.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::UnknownIdentifierName { domain })`.
//! - `BRANCH-WIRE-CODE-ADMIT-KNOWN`: Condition: `try_from_wire_code(wire_code)` (or `TryFrom<u8>::try_from`) on `SystemdSettingsDomain`, `SystemdSettingsSchemaVersion`, `SystemdSettingsField`, or `SystemdSettingsValueKind` receives a nonzero `u8` matching a variant in `ALL`.
//!   Decision: exhaustive `match` maps `wire_code` to its owning variant.
//!   Dependency: `<ClosedSet>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-WIRE-CODE-REFUSE-UNKNOWN`: Condition: `try_from_wire_code(wire_code)` on `SystemdSettingsDomain`, `SystemdSettingsSchemaVersion`, `SystemdSettingsField`, or `SystemdSettingsValueKind` receives `0_u8` or any out-of-range `u8`.
//!   Decision: boundary check fails closed on reserved zero or unrecognized wire code (`XA-01`).
//!   Dependency: `<ClosedSet>::wire_code`.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`SystemdLifecycleSettings::try_new` and read-only accessors):
//! - `BRANCH-TRY-NEW-DECLARATION-REFUSAL`: Condition: `LifecycleUnitName::try_new` refuses `params.unit_namespace` (empty, `> 64` bytes, non-alphanumeric leading byte, disallowed character outside `[a-z0-9._-]`, or `".."`).
//!   Decision: delegates unit-name syntax validation to [`lifecycle_port::declaration`] and wraps the returned `LifecycleDeclarationError` unchanged (`XA-01`, `SI-06@v2`).
//!   Dependency: `LifecycleUnitName::try_new`.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::Declaration(err))`.
//! - `BRANCH-TRY-NEW-UNIT-NAMESPACE-TOO-LONG`: Condition: `LifecycleUnitName::try_new` succeeds and `unit_namespace.as_str().len() > MAX_SYSTEMD_UNIT_NAMESPACE_BYTES` (`32`).
//!   Decision: enforces the `32`-byte namespace ceiling so derived `systemd` unit and lock names retain headroom within `MAX_LIFECYCLE_UNIT_NAME_BYTES` (`64`, `SI-06@v2`).
//!   Dependency: `LifecycleUnitName::as_str`.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::UnitNamespaceExceedsMaximum { actual_bytes, max_bytes: MAX_SYSTEMD_UNIT_NAMESPACE_BYTES })`.
//! - `BRANCH-TRY-NEW-INVALID-POSIX-ROOT-PATH`: Condition: `params.lock_root_dir` or `params.unit_file_root_dir` has length outside `MIN_SYSTEMD_POSIX_ROOT_BYTES..=MAX_SYSTEMD_POSIX_ROOT_BYTES` (`2..=256`), lacks leading `'/'`, ends with `'/'`, contains `"//"` or `".."`, or contains any byte outside `[a-zA-Z0-9._/-]`.
//!   Decision: validates `lock_root_dir` then `unit_file_root_dir` in deterministic field order and refuses non-canonical or traversal-capable paths fail-closed (`XA-01`, `SI-06@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::InvalidPosixRootPath { field })`.
//! - `BRANCH-TRY-NEW-COINCIDENT-ROOT-PATHS`: Condition: both POSIX root paths are valid and `params.lock_root_dir == params.unit_file_root_dir`.
//!   Decision: refuses colliding lock and `systemd` unit-file directories fail-closed so lock files and unit definitions stay isolated (`SI-06@v2`, `IC-03@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::CoincidentRootPaths)`.
//! - `BRANCH-TRY-NEW-EMPTY-ALLOWED-SET`: Condition: `params.allowed_privilege_scopes` or `params.allowed_lock_scopes` is empty.
//!   Decision: refuses empty scope sets fail-closed in deterministic field order (`AllowedPrivilegeScopes`, `AllowedLockScopes`, `SI-06@v2`, `IC-03@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::EmptyAllowedSet { field })`.
//! - `BRANCH-TRY-NEW-LOCK-LEASE-TTL-OUT-OF-RANGE`: Condition: `params.lock_lease_ttl_millis` lies outside `MIN_LIFECYCLE_LEASE_TTL_MILLIS..=MAX_LIFECYCLE_LEASE_TTL_MILLIS` (`1_000..=86_400_000`).
//!   Decision: enforces upstream [`lifecycle_port::declaration`] single-instance lock lease bounds fail-closed (`IC-03@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::LockLeaseTtlOutOfRange { millis, min_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS, max_millis: MAX_LIFECYCLE_LEASE_TTL_MILLIS })`.
//! - `BRANCH-TRY-NEW-SUPERVISOR-DEADLINE-OUT-OF-RANGE`: Condition: `params.supervisor_deadline_millis` lies outside `MIN_LIFECYCLE_DEADLINE_MILLIS..=MAX_LIFECYCLE_DEADLINE_MILLIS` (`500..=300_000`).
//!   Decision: enforces upstream [`lifecycle_port::declaration`] supervisor IPC deadline bounds fail-closed (`XA-01`, `SI-06@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::SupervisorDeadlineOutOfRange { millis, min_millis: MIN_LIFECYCLE_DEADLINE_MILLIS, max_millis: MAX_LIFECYCLE_DEADLINE_MILLIS })`.
//! - `BRANCH-TRY-NEW-SHUTDOWN-GRACE-OUT-OF-RANGE`: Condition: `params.systemctl_shutdown_grace_millis` lies outside `MIN_SYSTEMD_SHUTDOWN_GRACE_MILLIS..=MAX_SYSTEMD_SHUTDOWN_GRACE_MILLIS` (`500..=60_000`).
//!   Decision: enforces bounded `systemd` graceful stop interval fail-closed (`SI-06@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::ShutdownGraceOutOfRange { millis, min_millis: MIN_SYSTEMD_SHUTDOWN_GRACE_MILLIS, max_millis: MAX_SYSTEMD_SHUTDOWN_GRACE_MILLIS })`.
//! - `BRANCH-TRY-NEW-SHUTDOWN-GRACE-EXCEEDS-DEADLINE`: Condition: `supervisor_deadline_millis` and `systemctl_shutdown_grace_millis` are individually in range and `params.systemctl_shutdown_grace_millis > params.supervisor_deadline_millis`.
//!   Decision: refuses shutdown grace periods that exceed the outer supervisor call deadline (`SI-06@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::ShutdownGraceExceedsSupervisorDeadline { grace_millis, deadline_millis })`.
//! - `BRANCH-TRY-NEW-RETRY-ATTEMPTS-OUT-OF-RANGE`: Condition: `params.max_retry_attempts > MAX_SYSTEMD_RETRY_ATTEMPTS` (`3`).
//!   Decision: refuses unbounded retry counts fail-closed (`XA-01`, `SI-06@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::RetryAttemptsOutOfRange { attempts, max_attempts: MAX_SYSTEMD_RETRY_ATTEMPTS })`.
//! - `BRANCH-TRY-NEW-UNEXPECTED-RETRY-BACKOFF`: Condition: `params.max_retry_attempts == 0` and either `params.retry_base_backoff_millis` or `params.retry_max_backoff_millis` is `Some(_)`.
//!   Decision: refuses dead backoff configuration on zero-retry profiles fail-closed (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::UnexpectedRetryBackoffWithoutRetries)`.
//! - `BRANCH-TRY-NEW-MISSING-RETRY-BACKOFF`: Condition: `params.max_retry_attempts > 0` and either `params.retry_base_backoff_millis` (`RetryBaseBackoffMillis`) or `params.retry_max_backoff_millis` (`RetryMaxBackoffMillis`) is `None`.
//!   Decision: requires explicit backoff bounds whenever retries are enabled (`XA-01`, `SI-06@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::MissingRetryBackoffForRetries { field })`.
//! - `BRANCH-TRY-NEW-RETRY-BASE-BACKOFF-OUT-OF-RANGE`: Condition: `params.max_retry_attempts > 0` and `retry_base_backoff_millis` is `Some(millis)` outside `MIN_SYSTEMD_RETRY_BACKOFF_MILLIS..=MAX_SYSTEMD_RETRY_BACKOFF_MILLIS` (`50..=5_000`).
//!   Decision: enforces bounded initial retry backoff fail-closed (`XA-01`, `SI-06@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::RetryBaseBackoffOutOfRange { millis, min_millis: MIN_SYSTEMD_RETRY_BACKOFF_MILLIS, max_millis: MAX_SYSTEMD_RETRY_BACKOFF_MILLIS })`.
//! - `BRANCH-TRY-NEW-RETRY-MAX-BACKOFF-OUT-OF-RANGE`: Condition: `params.max_retry_attempts > 0`, `retry_base_backoff_millis` is in range, and `retry_max_backoff_millis` is `Some(millis)` outside `MIN_SYSTEMD_RETRY_BACKOFF_MILLIS..=MAX_SYSTEMD_RETRY_BACKOFF_MILLIS` (`50..=5_000`).
//!   Decision: enforces bounded maximum retry backoff fail-closed (`XA-01`, `SI-06@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::RetryMaxBackoffOutOfRange { millis, min_millis: MIN_SYSTEMD_RETRY_BACKOFF_MILLIS, max_millis: MAX_SYSTEMD_RETRY_BACKOFF_MILLIS })`.
//! - `BRANCH-TRY-NEW-RETRY-MAX-PRECEDES-BASE`: Condition: `params.max_retry_attempts > 0`, both backoff values are in range, and `max_millis < base_millis`.
//!   Decision: refuses inverted retry-backoff intervals fail-closed (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::RetryMaxBackoffPrecedesBase { base_millis, max_millis })`.
//! - `BRANCH-TRY-NEW-RETRY-MAX-EXCEEDS-DEADLINE`: Condition: `params.max_retry_attempts > 0`, both backoff values are ordered and in range, and `max_backoff_millis > params.supervisor_deadline_millis`.
//!   Decision: refuses retry backoff ceilings that exceed the per-call supervisor deadline (`SI-06@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::RetryMaxBackoffExceedsSupervisorDeadline { max_backoff_millis, deadline_millis })`.
//! - `BRANCH-TRY-NEW-VALID`: Condition: all unit-namespace, POSIX root-path, scope-set, lease-TTL, supervisor-deadline, shutdown-grace, and retry-backoff checks succeed.
//!   Decision: seals validated fields into private `SystemdLifecycleSettings` storage with read-only accessors returning exact admitted values alongside fixed `LifecycleIdentifier::Systemd`, `LifecycleHostPlatform::Linux`, `require_private_tmp == true`, `require_no_new_privileges == true`, and `forbid_shell_unit_execution == true`.
//!   Dependency: `LifecycleUnitName::try_new`.
//!   Outcome: returns `Ok(SystemdLifecycleSettings)`.
//!
//! Branches (`admit_systemd_lifecycle_settings(deps: &AdmitSystemdLifecycleSettingsDeps, params: AdmitSystemdLifecycleSettingsParams, payload: &serde_json::Value) -> SystemdLifecycleSettingsReturn`):
//! - `BRANCH-ADMIT-ROOT-NOT-OBJECT`: Condition: `payload` is not `serde_json::Value::Object`.
//!   Decision: refuses non-object JSON roots (null, bool, number, string, array) fail-closed before reading any key (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::RootMustBeJsonObject)`.
//! - `BRANCH-ADMIT-UNKNOWN-FIELD`: Condition: `payload` root JSON object contains any key for which `SystemdSettingsField::try_from_name(key)` returns `Err(UnknownIdentifierName { domain: SettingField })`.
//!   Decision: iterates keys in deterministic order and refuses extra or unrecognized keys fail-closed before field decoding (`XA-01`).
//!   Dependency: `SystemdSettingsField::try_from_name`.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::UnknownIdentifierName { domain: SystemdSettingsDomain::SettingField })`.
//! - `BRANCH-ADMIT-MISSING-SCHEMA-VERSION`: Condition: `"schema_version"` is absent from the root JSON object.
//!   Decision: requires an explicit schema version on every configuration document (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::MissingRequiredField { field: SystemdSettingsField::SchemaVersion })`.
//! - `BRANCH-ADMIT-UNSUPPORTED-SCHEMA-VERSION`: Condition: `"schema_version"` is a JSON string failing `SystemdSettingsSchemaVersion::try_from_name`.
//!   Decision: refuses unsupported schema versions fail-closed without echoing untrusted text (`XA-01`).
//!   Dependency: `SystemdSettingsSchemaVersion::try_from_name`.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::UnknownIdentifierName { domain: SystemdSettingsDomain::SchemaVersion })`.
//! - `BRANCH-ADMIT-INVALID-FIELD-TYPE`: Condition: any present field in `payload` carries the wrong JSON value kind (non-string for string/identifier fields, non-number for unsigned integer fields, non-array or non-string element for `allowed_privilege_scopes` or `allowed_lock_scopes`).
//!   Decision: refuses JSON value-kind mismatches fail-closed without lossy coercion (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::InvalidFieldType { field, expected })`.
//! - `BRANCH-ADMIT-INTEGER-OUT-OF-RANGE`: Condition: any present unsigned-integer field carries a JSON number that is negative, fractional, or overflows its exact Rust target width (`u8` for `max_retry_attempts`, `u64` for millisecond fields).
//!   Decision: narrows JSON numbers strictly via `as_u64` and `u8::try_from` without lossy casts (`XA-01`).
//!   Dependency: `u8::try_from`.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::IntegerOutOfTypeRange { field })`.
//! - `BRANCH-ADMIT-DECLARATION-IDENTIFIER-REFUSAL`: Condition: `default_restart_policy`, any element of `allowed_privilege_scopes`, or any element of `allowed_lock_scopes` fails its [`lifecycle_port::declaration`] `try_from_name` admission.
//!   Decision: admits closed lifecycle spellings strictly through [`lifecycle_port::declaration`] and wraps the returned `LifecycleDeclarationError` unchanged (`XA-01`, `SI-06@v2`, `IC-03@v2`).
//!   Dependency: `LifecyclePrivilegeScope::try_from_name`, `LifecycleLockScope::try_from_name`, and `LifecycleRestartPolicy::try_from_name`.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::Declaration(err))`.
//! - `BRANCH-ADMIT-DUPLICATE-LIST-ENTRY`: Condition: `allowed_privilege_scopes` or `allowed_lock_scopes` repeats a canonical scope spelling.
//!   Decision: checks `BTreeSet::insert` return value and refuses duplicate list entries fail-closed (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::DuplicateListEntry { field })`.
//! - `BRANCH-ADMIT-DEFAULTS-AND-DELEGATE`: Condition: all present keys in `payload` are recognized, typed, unique, and narrowed to exact Rust types.
//!   Decision: fills omitted optional fields with exact fail-closed defaults (`unit_namespace = DEFAULT_SYSTEMD_UNIT_NAMESPACE`, `lock_root_dir = DEFAULT_SYSTEMD_LOCK_ROOT_DIR`, `unit_file_root_dir = DEFAULT_SYSTEMD_UNIT_FILE_ROOT_DIR`, `allowed_privilege_scopes = {LifecyclePrivilegeScope::UserPersistent}`, `allowed_lock_scopes = {LifecycleLockScope::UserPrincipalSingleInstance}`, `default_restart_policy = LifecycleRestartPolicy::OnFailure`, `lock_lease_ttl_millis = DEFAULT_SYSTEMD_LOCK_LEASE_TTL_MILLIS`, `supervisor_deadline_millis = DEFAULT_SYSTEMD_SUPERVISOR_DEADLINE_MILLIS`, `systemctl_shutdown_grace_millis = DEFAULT_SYSTEMD_SHUTDOWN_GRACE_MILLIS`, and `max_retry_attempts = DEFAULT_SYSTEMD_RETRY_ATTEMPTS`).
//!   When resolved `max_retry_attempts == 0`, omitted backoff fields remain `None`; when resolved `max_retry_attempts > 0`, omitted `retry_base_backoff_millis` defaults to `Some(DEFAULT_SYSTEMD_RETRY_BASE_BACKOFF_MILLIS)` and omitted `retry_max_backoff_millis` defaults to `Some(DEFAULT_SYSTEMD_RETRY_MAX_BACKOFF_MILLIS)`; constructs `SystemdLifecycleSettingsConstructorParams` and delegates complete validation to `SystemdLifecycleSettings::try_new`.
//!   Dependency: `SystemdLifecycleSettings::try_new`.
//!   Outcome: returns `Ok(SystemdLifecycleSettings)` or propagates `Err(SystemdLifecycleSettingsError)` from `try_new`.
//!
//! Branches (`admit_systemd_lifecycle_settings_bytes(deps: &AdmitSystemdLifecycleSettingsBytesDeps, params: AdmitSystemdLifecycleSettingsBytesParams, payload: &[u8]) -> SystemdLifecycleSettingsReturn`):
//! - `BRANCH-ADMIT-BYTES-EMPTY`: Condition: `payload.is_empty()`.
//!   Decision: refuses empty raw byte buffers before JSON parsing (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::EmptySettingsDocument)`.
//! - `BRANCH-ADMIT-BYTES-EXCEEDS-MAXIMUM`: Condition: `payload.len() > MAX_SYSTEMD_SETTINGS_JSON_BYTES` (`16_384`).
//!   Decision: enforces the pre-parse byte ceiling strictly BEFORE calling `serde_json::from_slice` (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::SettingsDocumentExceedsMaximum { actual_bytes: payload.len(), max_bytes: MAX_SYSTEMD_SETTINGS_JSON_BYTES })`.
//! - `BRANCH-ADMIT-BYTES-MALFORMED-JSON`: Condition: `1 <= payload.len() <= 16_384` and `serde_json::from_slice::<serde_json::Value>(payload)` fails on invalid UTF-8 or malformed JSON syntax.
//!   Decision: confines `serde_json::Error` locally and refuses without echoing untrusted input bytes (`XA-01`).
//!   Dependency: `serde_json::from_slice`.
//!   Outcome: returns `Err(SystemdLifecycleSettingsError::MalformedJsonDocument)`.
//! - `BRANCH-ADMIT-BYTES-DELEGATED`: Condition: `serde_json::from_slice::<serde_json::Value>(payload)` succeeds on a bounded byte slice.
//!   Decision: delegates semantic narrowing and validation to `admit_systemd_lifecycle_settings(&AdmitSystemdLifecycleSettingsDeps {}, AdmitSystemdLifecycleSettingsParams {}, &value)`.
//!   Dependency: `serde_json::from_slice` and `admit_systemd_lifecycle_settings`.
//!   Outcome: returns `Ok(SystemdLifecycleSettings)` or `Err(SystemdLifecycleSettingsError)`.
//!
//! Branches (`SystemdLifecycleSettingsError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE`: Condition: any closed `SystemdLifecycleSettingsError` variant is formatted through `std::fmt::Display` or inspected through `std::error::Error::source`.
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

impl SystemdLifecycleSettings {
    /// Validates and seals [`SystemdLifecycleSettingsConstructorParams`] into an immutable [`SystemdLifecycleSettings`] record (`XA-01`, `SI-06@v2`, `IC-03@v2`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: XA-01, SI-06@v2, IC-03@v2, BRANCH-TRY-NEW-VALID, BRANCH-TRY-NEW-COINCIDENT-ROOT-PATHS
    /// // Contract: SystemdLifecycleSettings::try_new admits distinct canonical POSIX roots and refuses coincident lock and unit-file roots.
    /// // Arrange: valid default constructor params and params with identical lock_root_dir and unit_file_root_dir.
    /// // Act: invoke SystemdLifecycleSettings::try_new on both parameter sets.
    /// // Assert: valid params return Ok with Linux/Systemd invariants and coincident roots return CoincidentRootPaths.
    /// use std::collections::BTreeSet;
    /// use adapter_lifecycle_systemd::settings::{
    ///     DEFAULT_SYSTEMD_LOCK_LEASE_TTL_MILLIS, DEFAULT_SYSTEMD_LOCK_ROOT_DIR,
    ///     DEFAULT_SYSTEMD_RETRY_ATTEMPTS, DEFAULT_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
    ///     DEFAULT_SYSTEMD_SUPERVISOR_DEADLINE_MILLIS, DEFAULT_SYSTEMD_UNIT_FILE_ROOT_DIR,
    ///     DEFAULT_SYSTEMD_UNIT_NAMESPACE, SystemdLifecycleSettings,
    ///     SystemdLifecycleSettingsConstructorParams, SystemdLifecycleSettingsError,
    ///     SystemdSettingsSchemaVersion,
    /// };
    /// use lifecycle_port::declaration::{
    ///     LifecycleHostPlatform, LifecycleIdentifier, LifecycleLockScope,
    ///     LifecyclePrivilegeScope, LifecycleRestartPolicy,
    /// };
    ///
    /// // Arrange
    /// let valid_params = SystemdLifecycleSettingsConstructorParams {
    ///     schema_version: SystemdSettingsSchemaVersion::V1,
    ///     unit_namespace: DEFAULT_SYSTEMD_UNIT_NAMESPACE.to_owned(),
    ///     lock_root_dir: DEFAULT_SYSTEMD_LOCK_ROOT_DIR.to_owned(),
    ///     unit_file_root_dir: DEFAULT_SYSTEMD_UNIT_FILE_ROOT_DIR.to_owned(),
    ///     allowed_privilege_scopes: BTreeSet::from([LifecyclePrivilegeScope::UserPersistent]),
    ///     allowed_lock_scopes: BTreeSet::from([LifecycleLockScope::UserPrincipalSingleInstance]),
    ///     default_restart_policy: LifecycleRestartPolicy::OnFailure,
    ///     lock_lease_ttl_millis: DEFAULT_SYSTEMD_LOCK_LEASE_TTL_MILLIS,
    ///     supervisor_deadline_millis: DEFAULT_SYSTEMD_SUPERVISOR_DEADLINE_MILLIS,
    ///     systemctl_shutdown_grace_millis: DEFAULT_SYSTEMD_SHUTDOWN_GRACE_MILLIS,
    ///     max_retry_attempts: DEFAULT_SYSTEMD_RETRY_ATTEMPTS,
    ///     retry_base_backoff_millis: None,
    ///     retry_max_backoff_millis: None,
    /// };
    /// let mut colliding = valid_params.clone();
    /// colliding.unit_file_root_dir = colliding.lock_root_dir.clone();
    ///
    /// // Act
    /// let admitted = SystemdLifecycleSettings::try_new(valid_params)?;
    /// let refused = SystemdLifecycleSettings::try_new(colliding);
    ///
    /// // Assert
    /// assert_eq!(admitted.member_id(), LifecycleIdentifier::Systemd);
    /// assert_eq!(admitted.host_platform(), LifecycleHostPlatform::Linux);
    /// assert_eq!(refused, Err(SystemdLifecycleSettingsError::CoincidentRootPaths));
    /// # Ok::<(), SystemdLifecycleSettingsError>(())
    /// ```
    pub fn try_new(
        params: SystemdLifecycleSettingsConstructorParams,
    ) -> SystemdLifecycleSettingsReturn {
        validate_constructor_params(params)
    }
}

/// Admits an untrusted `&serde_json::Value` document into validated [`SystemdLifecycleSettings`] with fail-closed defaults (`XA-01`, `SI-06@v2`, `IC-03@v2`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-ADMIT-DEFAULTS-AND-DELEGATE, BRANCH-ADMIT-UNKNOWN-FIELD
/// // Contract: admit_systemd_lifecycle_settings admits minimal v1 JSON objects with fail-closed defaults and refuses unknown keys.
/// // Arrange: minimal {"schema_version":"v1"} object and an object containing an unknown key.
/// // Act: call admit_systemd_lifecycle_settings on both JSON values.
/// // Assert: minimal object admits with zero retries and unknown key yields UnknownIdentifierName for SettingField.
/// use adapter_lifecycle_systemd::settings::{
///     AdmitSystemdLifecycleSettingsDeps, AdmitSystemdLifecycleSettingsParams,
///     SystemdLifecycleSettingsError, SystemdSettingsDomain, admit_systemd_lifecycle_settings,
/// };
/// use serde_json::json;
///
/// // Arrange
/// let deps = AdmitSystemdLifecycleSettingsDeps {};
/// let params = AdmitSystemdLifecycleSettingsParams {};
/// let minimal = json!({ "schema_version": "v1" });
/// let unknown = json!({ "schema_version": "v1", "extra": 1 });
///
/// // Act
/// let ok = admit_systemd_lifecycle_settings(&deps, params, &minimal)?;
/// let err = admit_systemd_lifecycle_settings(&deps, params, &unknown);
///
/// // Assert
/// assert_eq!(ok.max_retry_attempts(), 0);
/// assert_eq!(
///     err,
///     Err(SystemdLifecycleSettingsError::UnknownIdentifierName {
///         domain: SystemdSettingsDomain::SettingField,
///     })
/// );
/// # Ok::<(), SystemdLifecycleSettingsError>(())
/// ```
pub fn admit_systemd_lifecycle_settings(
    _deps: &AdmitSystemdLifecycleSettingsDeps,
    _params: AdmitSystemdLifecycleSettingsParams,
    payload: &Value,
) -> SystemdLifecycleSettingsReturn {
    let Value::Object(map) = payload else {
        return Err(SystemdLifecycleSettingsError::RootMustBeJsonObject);
    };
    let params = decode_json_object(map)?;
    SystemdLifecycleSettings::try_new(params)
}

/// Admits an untrusted raw UTF-8 JSON byte slice into validated [`SystemdLifecycleSettings`], enforcing the `16 KiB` pre-parse ceiling before JSON parsing (`XA-01`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-ADMIT-BYTES-EMPTY, BRANCH-ADMIT-BYTES-DELEGATED
/// // Contract: admit_systemd_lifecycle_settings_bytes refuses empty slices ahead of parsing and delegates bounded valid JSON slices.
/// // Arrange: empty byte slice and minimal valid v1 JSON byte slice.
/// // Act: invoke admit_systemd_lifecycle_settings_bytes on both slices.
/// // Assert: empty slice returns EmptySettingsDocument and valid JSON returns Ok.
/// use adapter_lifecycle_systemd::settings::{
///     AdmitSystemdLifecycleSettingsBytesDeps, AdmitSystemdLifecycleSettingsBytesParams,
///     SystemdLifecycleSettingsError, admit_systemd_lifecycle_settings_bytes,
/// };
///
/// // Arrange
/// let deps = AdmitSystemdLifecycleSettingsBytesDeps {};
/// let params = AdmitSystemdLifecycleSettingsBytesParams {};
///
/// // Act
/// let empty = admit_systemd_lifecycle_settings_bytes(&deps, params, b"");
/// let admitted =
///     admit_systemd_lifecycle_settings_bytes(&deps, params, br#"{"schema_version":"v1"}"#)?;
///
/// // Assert
/// assert_eq!(empty, Err(SystemdLifecycleSettingsError::EmptySettingsDocument));
/// assert_eq!(admitted.unit_namespace().as_str(), "chaintorrent");
/// # Ok::<(), SystemdLifecycleSettingsError>(())
/// ```
pub fn admit_systemd_lifecycle_settings_bytes(
    _deps: &AdmitSystemdLifecycleSettingsBytesDeps,
    _params: AdmitSystemdLifecycleSettingsBytesParams,
    payload: &[u8],
) -> SystemdLifecycleSettingsReturn {
    if payload.is_empty() {
        return Err(SystemdLifecycleSettingsError::EmptySettingsDocument);
    }
    if payload.len() > MAX_SYSTEMD_SETTINGS_JSON_BYTES {
        return Err(
            SystemdLifecycleSettingsError::SettingsDocumentExceedsMaximum {
                actual_bytes: payload.len(),
                max_bytes: MAX_SYSTEMD_SETTINGS_JSON_BYTES,
            },
        );
    }
    let Ok(value) = serde_json::from_slice::<Value>(payload) else {
        return Err(SystemdLifecycleSettingsError::MalformedJsonDocument);
    };
    admit_systemd_lifecycle_settings(
        &AdmitSystemdLifecycleSettingsDeps {},
        AdmitSystemdLifecycleSettingsParams {},
        &value,
    )
}
