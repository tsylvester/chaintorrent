//! Holder-scoped `FilesystemHolderScope` root-directory, operational call-deadline, and max-I/O configuration admission narrowing untrusted JSON documents over [`filesystem_port::declaration`].
//!
//! This leaf folder of `adapter-filesystem-os` narrows untrusted `serde_json::Value` configuration documents into validated `OsFilesystemSettings` before the composition root constructs `adapter-filesystem-os/declaration` or `adapter-filesystem-os/adapter`. It holds zero operating-system I/O, zero process-environment reads, and zero inner family ports, surfacing every violation as a distinct pre-fold configuration refusal (`OsFilesystemSettingsError`) separate from `FilesystemDeclarationError` and `FilesystemError`.
//!
//! Dependencies:
//! - [`filesystem_port::declaration`]
//!
//! Requirements:
//! - `SI-05`
//! - `PR-04`
//!
//! Architectural surface and owned types:
//! - Configuration schema, operational defaults, path, diagnostic, and fuzzing constants:
//!   - `OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION` (`1_u32`): sole admitted configuration document schema version; every other version is refused as a configuration refusal so schema evolution remains strictly additive.
//!   - `DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS` (`30_000_u64`, `30` seconds): shipped operational process-boundary call-deadline default applied when `"call_deadline_millis"` is omitted, lying within `MIN_FILESYSTEM_CALL_DEADLINE_MILLIS..=MAX_FILESYSTEM_CALL_DEADLINE_MILLIS` (`1..=300_000` ms from [`filesystem_port::declaration`]); long enough for multi-megabyte atomic flush and parent-directory sync under local disk contention while surfacing stalled filesystems promptly below the `5`-minute ceiling.
//!   - `DEFAULT_FILESYSTEM_MAX_IO_BYTES` (`67_108_864_u64`, `64 MiB`): shipped per-call I/O byte ceiling applied when `"max_io_bytes"` is omitted, lying within `MIN_ATOMIC_WRITE_MAX_BYTES..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES` (`1..=268_435_456` bytes from [`filesystem_port::declaration`]); accommodates typical tarballs, Merkle outboards, and database or custody snapshots without granting the full `256 MiB` family ceiling unless explicitly configured.
//!   - `MIN_ROOT_DIRECTORY_BYTE_LENGTH` (`1_usize`) and `MAX_ROOT_DIRECTORY_BYTE_LENGTH` (`1_024_usize`): UTF-8 byte bounds on `"root_directory"` keeping combined `{holder_root}/{relative_path}` and `{holder_root}/tmp/<staging_file>` paths within cross-platform OS limits ahead of `MAX_SCOPED_RELATIVE_PATH_BYTE_LENGTH` (`1_024` from [`filesystem_port::declaration`]).
//!   - `MAX_SETTINGS_KEY_BYTE_LENGTH` (`64_usize`) and `MAX_HOLDER_SCOPE_NAME_BYTE_LENGTH` (`64_usize`): pre-allocation ceilings on untrusted JSON object keys and `"holder_scope"` strings (longest valid spelling is `"package_manager_config_scope"` at `28` bytes), preventing adversarial fuzz or configuration documents from allocating unbounded diagnostic strings.
//!   - `SAME_VOLUME_STAGING_DIR_NAME` (`"tmp"`): single-segment child directory beneath `root_directory` (`{holder_root}/tmp/`) on the committed target's volume so atomic temp-then-rename staging (`.tmp`) and provisional backups (`.bak`) never degrade to non-atomic cross-volume copy-and-unlink (`PR-04`).
//!   - `MAX_SETTINGS_FUZZ_INPUT_BYTES` (`4_096_usize`): maximum raw byte input length accepted by `fuzz/fuzz_targets/settings.rs` before `serde_json::from_slice` parsing into `serde_json::Value`.
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str`:
//!   - `OsFilesystemSettingsField` (`OsFilesystemSettingsFieldAdmissionReturn = Result<OsFilesystemSettingsField, OsFilesystemSettingsError>`; variants `SchemaVersion`, `HolderScope`, `RootDirectory`, `CallDeadlineMillis`, `MaxIoBytes`, spellings `"schema_version"`, `"holder_scope"`, `"root_directory"`, `"call_deadline_millis"`, `"max_io_bytes"`, exposing `try_from_name(name: &str) -> OsFilesystemSettingsFieldAdmissionReturn` delegated by `TryFrom<&str>`) typing every known configuration key in admission checks and error variants without storing closed-set field names as raw text.
//!   - `SettingsJsonValueKind` (variants `Null`, `Bool`, `Number`, `String`, `Array`, `Object`, spellings `"null"`, `"bool"`, `"number"`, `"string"`, `"array"`, `"object"`, exposing `fn from_json_value(value: &serde_json::Value) -> SettingsJsonValueKind`) typing observed and expected JSON value kinds in configuration refusals.
//! - Validating four-slot standalone function signature and admitted settings value:
//!   - `AdmitOsFilesystemSettingsDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; fieldless struct holding zero external port handles because settings admission is pure and performs zero OS I/O).
//!   - `AdmitOsFilesystemSettingsParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; fieldless struct because every configuration input arrives in the untrusted `serde_json::Value` payload slot).
//!   - `OsFilesystemSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), constructed exclusively by `admit_os_filesystem_settings`, holding private `schema_version: u32`, `holder_scope: FilesystemHolderScope` (from [`filesystem_port::declaration`]), `root_directory: std::path::PathBuf`, `staging_temp_directory: std::path::PathBuf` (`root_directory.join(SAME_VOLUME_STAGING_DIR_NAME)`), `call_deadline_millis: u64`, and `max_io_bytes: u64`, with read-only accessors `const fn schema_version(&self) -> u32`, `const fn holder_scope(&self) -> FilesystemHolderScope`, `fn root_directory(&self) -> &std::path::Path`, `fn staging_temp_directory(&self) -> &std::path::Path`, `const fn call_deadline_millis(&self) -> u64`, and `const fn max_io_bytes(&self) -> u64`.
//!   - `pub type AdmitOsFilesystemSettingsReturn = Result<OsFilesystemSettings, OsFilesystemSettingsError>;`
//!   - `pub type AdmitOsFilesystemSettingsFn = fn(&AdmitOsFilesystemSettingsDeps, AdmitOsFilesystemSettingsParams, serde_json::Value) -> AdmitOsFilesystemSettingsReturn;`
//!   - `pub fn admit_os_filesystem_settings(deps: &AdmitOsFilesystemSettingsDeps, params: AdmitOsFilesystemSettingsParams, payload: serde_json::Value) -> AdmitOsFilesystemSettingsReturn`
//! - Distinct pre-fold configuration refusal `OsFilesystemSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc` or `Rc` handles and zero secrets; zero shared variant prefix or suffix):
//!   - Document, key, type, and schema-version variants: `DocumentNotObject { actual_kind: SettingsJsonValueKind }`, `OversizedFieldName { actual_bytes: usize, max_bytes: usize }`, `UnknownField { field_name: String }`, `MissingRequiredField { field: OsFilesystemSettingsField }`, `UnexpectedValueKind { field: OsFilesystemSettingsField, expected_kind: SettingsJsonValueKind, actual_kind: SettingsJsonValueKind }`, `InvalidIntegerRepresentation { field: OsFilesystemSettingsField }`, and `UnsupportedSchemaVersion { actual_version: u32, supported_version: u32 }`.
//!   - Holder-scope variants: `OversizedHolderScopeName { actual_bytes: usize, max_bytes: usize }` and `FilesystemDeclaration(FilesystemDeclarationError)` (carrying `FilesystemDeclarationError` from [`filesystem_port::declaration`] unchanged via `std::error::Error::source`).
//!   - Root-directory and operational-bound variants: `EmptyRootDirectory`, `RootDirectoryTooLong { actual_bytes: usize, max_bytes: usize }`, `RootDirectoryControlCharacter`, `RootDirectoryNotAbsolute`, `RootDirectoryNonCanonicalSegment`, `RootDirectoryMissingDirectorySegment`, `RootDirectorySegmentTooLong { actual_bytes: usize, max_bytes: usize }`, `CallDeadlineOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, and `MaxIoBytesOutOfBounds { actual_bytes: u64, min_bytes: u64, max_bytes: u64 }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (`mock.rs`, re-exported from `mod.rs`):
//!   - Builders: `AdmitOsFilesystemSettingsDepsOverrides` + `build_admit_os_filesystem_settings_deps`, `AdmitOsFilesystemSettingsParamsOverrides` + `build_admit_os_filesystem_settings_params`, and `OsFilesystemSettingsOverrides` + `build_os_filesystem_settings` (constructing valid `OsFilesystemSettings` through `admit_os_filesystem_settings` with deterministic host-absolute default root path, `FilesystemHolderScope::PlaintextCasStore`, `DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS`, and `DEFAULT_FILESYSTEM_MAX_IO_BYTES`).
//!   - Invalidator and function mock: `OsFilesystemSettingsCorruptions` + `invalidate_os_filesystem_settings(corruptions: OsFilesystemSettingsCorruptions) -> serde_json::Value` (producing untrusted corrupted settings JSON documents without exposing invalid `OsFilesystemSettings` values) and `mock_admit_os_filesystem_settings` (implementing `AdmitOsFilesystemSettingsFn` and returning built defaults via `Ok(build_os_filesystem_settings(Default::default()))`).
//!   - Seeded multi-sample valid and malformed generators: `arb_os_filesystem_settings_document`, `arb_os_filesystem_settings`, `arb_malformed_os_filesystem_settings_document`, and `malformed_os_filesystem_settings_seed_corpus` covering all `FilesystemHolderScope::ALL` variants, default-versus-explicit optional keys, deadline and byte-ceiling boundary extremes, interior ranges, and every `OsFilesystemSettingsError` refusal class.
//! - Coverage-guided fuzz target (`fuzz/fuzz_targets/settings.rs` under `packages/adapter-filesystem-os/fuzz/Cargo.toml`):
//!   - Consumes untrusted raw byte slices bounded by `MAX_SETTINGS_FUZZ_INPUT_BYTES`, parses valid UTF-8 JSON into `serde_json::Value`, invokes `admit_os_filesystem_settings` via the public and `test-support` surface only, asserts total panic-free admission or typed `OsFilesystemSettingsError` refusal (and accessor/invariant agreement on `Ok`), is seeded from `malformed_os_filesystem_settings_seed_corpus`, and persists shrunk failing cases replayed by `test.rs` ahead of fresh seeded runs.
//!
//! Branches (`OsFilesystemSettingsField::{name, try_from_name}`, `TryFrom<&str>`, and `SettingsJsonValueKind::{name, from_json_value}`):
//! - `BRANCH-SETTINGS-FIELD-NAME`: Condition: any closed variant of `OsFilesystemSettingsField` is queried via `name(self)`. Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct lowercase snake-case `&'static str` spelling (`"schema_version"`, `"holder_scope"`, `"root_directory"`, `"call_deadline_millis"`, `"max_io_bytes"`). Dependency: none. Outcome: returns the variant's canonical static spelling.
//! - `BRANCH-SETTINGS-FIELD-REFUSE-OVERSIZED`: Condition: `try_from_name(name)` receives `name.len() > MAX_SETTINGS_KEY_BYTE_LENGTH` (`64`). Decision: rejects oversized untrusted key text before allocating a diagnostic copy or scanning `ALL`. Dependency: none. Outcome: returns `Err(OsFilesystemSettingsError::OversizedFieldName { actual_bytes: name.len(), max_bytes: MAX_SETTINGS_KEY_BYTE_LENGTH })`.
//! - `BRANCH-SETTINGS-FIELD-ADMIT-KNOWN`: Condition: `try_from_name(name)` receives `name.len() <= MAX_SETTINGS_KEY_BYTE_LENGTH` matching `variant.name()` for a member of `OsFilesystemSettingsField::ALL`. Decision: total scan over `ALL` selects the unique matching `OsFilesystemSettingsField` variant. Dependency: `OsFilesystemSettingsField::name`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-SETTINGS-FIELD-REFUSE-UNKNOWN`: Condition: `try_from_name(name)` receives `name.len() <= MAX_SETTINGS_KEY_BYTE_LENGTH` matching no member of `OsFilesystemSettingsField::ALL`. Decision: scan exhausts `ALL` without match and fails closed on the unrecognized field key. Dependency: `OsFilesystemSettingsField::name`. Outcome: returns `Err(OsFilesystemSettingsError::UnknownField { field_name: name.to_owned() })`.
//! - `BRANCH-JSON-VALUE-KIND-CLASSIFY-AND-NAME`: Condition: any `&serde_json::Value` is classified via `SettingsJsonValueKind::from_json_value` or any `SettingsJsonValueKind` variant is queried via `name(self)`. Decision: exhaustive `match` maps `Null`, `Bool`, `Number`, `String`, `Array`, and `Object` to their corresponding `SettingsJsonValueKind` variant and lowercase static spelling (`"null"`, `"bool"`, `"number"`, `"string"`, `"array"`, `"object"`). Dependency: none. Outcome: returns `SettingsJsonValueKind` or `&'static str`.
//!
//! Branches (`admit_os_filesystem_settings`):
//! - `BRANCH-ADMIT-DOCUMENT-NOT-OBJECT`: Condition: `payload` is not `serde_json::Value::Object`. Decision: classifies `payload` through `SettingsJsonValueKind::from_json_value` and refuses non-object configuration documents before field inspection. Dependency: `SettingsJsonValueKind::from_json_value`. Outcome: returns `Err(OsFilesystemSettingsError::DocumentNotObject { actual_kind })`.
//! - `BRANCH-ADMIT-UNKNOWN-OR-OVERSIZED-FIELD`: Condition: `payload` is a JSON object containing any key rejected by `OsFilesystemSettingsField::try_from_name` (`key.len() > MAX_SETTINGS_KEY_BYTE_LENGTH` or unrecognized spelling). Decision: inspects object keys in deterministic map order via `OsFilesystemSettingsField::try_from_name` and refuses the earliest invalid key fail-closed within bounded iterations (`<= OsFilesystemSettingsField::ALL.len() + 1`). Dependency: `OsFilesystemSettingsField::try_from_name`. Outcome: returns `Err(OsFilesystemSettingsError::OversizedFieldName { actual_bytes, max_bytes: MAX_SETTINGS_KEY_BYTE_LENGTH })` or `Err(OsFilesystemSettingsError::UnknownField { field_name })`.
//! - `BRANCH-ADMIT-SCHEMA-VERSION-INVALID`: Condition: all keys are recognized, and `"schema_version"` is absent, is not a JSON `Number`, is not representable as `u32` (negative, fractional, or `> u32::MAX`), or differs from `OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION` (`1_u32`).
//!   Decision: requires an explicit `"schema_version"` integer equal to `OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION` via `serde_json::Value::as_u64` and `u32::try_from` without bare numeric casts or silent defaulting.
//!   Dependency: `SettingsJsonValueKind::from_json_value` and `u32::try_from`.
//!   Outcome: returns `Err(OsFilesystemSettingsError)` (`MissingRequiredField`, `UnexpectedValueKind`, `InvalidIntegerRepresentation`, or `UnsupportedSchemaVersion { actual_version, supported_version: OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION }`).
//! - `BRANCH-ADMIT-HOLDER-SCOPE-INVALID`: Condition: `"schema_version"` equals `1_u32`, and `"holder_scope"` is absent, is not a JSON `String`, exceeds `MAX_HOLDER_SCOPE_NAME_BYTE_LENGTH` (`64`), or is rejected by `FilesystemHolderScope::try_from_name`.
//!   Decision: enforces explicit least-authority `FilesystemHolderScope` admission (`SI-05`), refusing missing, wrong-typed, oversized, or unrecognized scope spellings and preserving `FilesystemDeclarationError` unchanged on unrecognized names.
//!   Dependency: `SettingsJsonValueKind::from_json_value` and `FilesystemHolderScope::try_from_name` from [`filesystem_port::declaration`].
//!   Outcome: returns `Err(OsFilesystemSettingsError)` (`MissingRequiredField`, `UnexpectedValueKind`, `OversizedHolderScopeName { actual_bytes, max_bytes: MAX_HOLDER_SCOPE_NAME_BYTE_LENGTH }`, or `FilesystemDeclaration(error)`).
//! - `BRANCH-ADMIT-ROOT-DIRECTORY-MISSING-OR-WRONG-KIND`: Condition: `"schema_version"` and `"holder_scope"` are valid, and `"root_directory"` is absent or is not a JSON `String`. Decision: requires an explicit string `"root_directory"` (`SI-05`) without synthesizing a default path from ambient process environment state. Dependency: `SettingsJsonValueKind::from_json_value`. Outcome: returns `Err(OsFilesystemSettingsError::MissingRequiredField { field: OsFilesystemSettingsField::RootDirectory })` or `Err(OsFilesystemSettingsError::UnexpectedValueKind { field: OsFilesystemSettingsField::RootDirectory, expected_kind: SettingsJsonValueKind::String, actual_kind })`.
//! - `BRANCH-ADMIT-ROOT-DIRECTORY-PATH-INVALID`: Condition: `"root_directory"` is a JSON `String` that is empty (`0` bytes), exceeds `MAX_ROOT_DIRECTORY_BYTE_LENGTH` (`1_024` bytes), contains `'\0'` or any character satisfying `char::is_control`, fails `path.is_absolute()` or lacks `std::path::Component::RootDir`, contains any `"."` or `".."` raw segment (split on `'/'` or `'\\'`) or `Component::CurDir` / `Component::ParentDir`, contains zero `Component::Normal` segments (bare OS root), or contains any `Component::Normal` segment with encoded byte length exceeding `MAX_PATH_SEGMENT_BYTE_LENGTH` (`255` from [`filesystem_port::declaration`]).
//!   Decision: validates non-empty, bounded, control-free, canonical-form host-absolute store root paths anchored beneath at least one normal directory segment (`SI-05`, `PR-04`) so principal-permissioned stores and `{holder_root}/tmp/` same-volume staging never target relative paths, traversal segments, device namespaces, or bare volume roots.
//!   Dependency: `std::path::Path::{is_absolute, components}` and `MAX_PATH_SEGMENT_BYTE_LENGTH` from [`filesystem_port::declaration`].
//!   Outcome: returns `Err(OsFilesystemSettingsError)` (`EmptyRootDirectory`, `RootDirectoryTooLong`, `RootDirectoryControlCharacter`, `RootDirectoryNotAbsolute`, `RootDirectoryNonCanonicalSegment`, `RootDirectoryMissingDirectorySegment`, or `RootDirectorySegmentTooLong`).
//! - `BRANCH-ADMIT-CALL-DEADLINE-INVALID`: Condition: `"schema_version"`, `"holder_scope"`, and `"root_directory"` are valid, and `"call_deadline_millis"` is present in the object and is not a JSON `Number` (including explicit `null`), is not representable as `u64`, or lies outside `MIN_FILESYSTEM_CALL_DEADLINE_MILLIS..=MAX_FILESYSTEM_CALL_DEADLINE_MILLIS` (`1..=300_000` from [`filesystem_port::declaration`]).
//!   Decision: refuses wrong-typed, explicit-`null`, negative/fractional/overflowing, or out-of-bounds call deadlines without silently falling back to `DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS`.
//!   Dependency: `SettingsJsonValueKind::from_json_value`, `MIN_FILESYSTEM_CALL_DEADLINE_MILLIS`, and `MAX_FILESYSTEM_CALL_DEADLINE_MILLIS` from [`filesystem_port::declaration`].
//!   Outcome: returns `Err(OsFilesystemSettingsError)` (`UnexpectedValueKind`, `InvalidIntegerRepresentation`, or `CallDeadlineOutOfBounds { actual_millis, min_millis: MIN_FILESYSTEM_CALL_DEADLINE_MILLIS, max_millis: MAX_FILESYSTEM_CALL_DEADLINE_MILLIS }`).
//! - `BRANCH-ADMIT-MAX-IO-BYTES-INVALID`: Condition: prior fields are valid, and `"max_io_bytes"` is present in the object and is not a JSON `Number` (including explicit `null`), is not representable as `u64`, or lies outside `MIN_ATOMIC_WRITE_MAX_BYTES..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES` (`1..=268_435_456` from [`filesystem_port::declaration`]).
//!   Decision: refuses wrong-typed, explicit-`null`, negative/fractional/overflowing, or out-of-bounds I/O ceilings without silently falling back to `DEFAULT_FILESYSTEM_MAX_IO_BYTES`.
//!   Dependency: `SettingsJsonValueKind::from_json_value`, `MIN_ATOMIC_WRITE_MAX_BYTES`, and `MAX_ATOMIC_WRITE_PAYLOAD_BYTES` from [`filesystem_port::declaration`].
//!   Outcome: returns `Err(OsFilesystemSettingsError)` (`UnexpectedValueKind`, `InvalidIntegerRepresentation`, or `MaxIoBytesOutOfBounds { actual_bytes, min_bytes: MIN_ATOMIC_WRITE_MAX_BYTES, max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES }`).
//! - `BRANCH-ADMIT-SUCCESS-WITH-DEFAULTS`: Condition: `"schema_version"` equals `1_u32`, `"holder_scope"` admits a valid `FilesystemHolderScope`, `"root_directory"` passes all path invariants, at least one of `"call_deadline_millis"` or `"max_io_bytes"` is omitted, and any supplied optional field lies within declared bounds.
//!   Decision: applies `DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS` (`30_000`) when `"call_deadline_millis"` is absent and `DEFAULT_FILESYSTEM_MAX_IO_BYTES` (`67_108_864`) when `"max_io_bytes"` is absent, and derives `staging_temp_directory` as `root_directory.join(SAME_VOLUME_STAGING_DIR_NAME)` (`{holder_root}/tmp/`).
//!   Dependency: `FilesystemHolderScope::try_from_name` from [`filesystem_port::declaration`] and `std::path::PathBuf::join`.
//!   Outcome: returns `Ok(OsFilesystemSettings)` with declared operational defaults applied and `{holder_root}/tmp/` staging path derived.
//! - `BRANCH-ADMIT-SUCCESS-EXPLICIT`: Condition: all five keys (`"schema_version"`, `"holder_scope"`, `"root_directory"`, `"call_deadline_millis"`, and `"max_io_bytes"`) are present and satisfy every type, scope, path, deadline, and max-I/O bound.
//!   Decision: constructs `OsFilesystemSettings` carrying the explicitly supplied `call_deadline_millis` and `max_io_bytes` and deriving `staging_temp_directory` as `root_directory.join(SAME_VOLUME_STAGING_DIR_NAME)` (`{holder_root}/tmp/`).
//!   Dependency: `FilesystemHolderScope::try_from_name` from [`filesystem_port::declaration`] and `std::path::PathBuf::join`.
//!   Outcome: returns `Ok(OsFilesystemSettings)`.
//!
//! Branches (`OsFilesystemSettings` read-only accessors):
//! - `BRANCH-SETTINGS-ACCESSORS`: Condition: `schema_version`, `holder_scope`, `root_directory`, `staging_temp_directory`, `call_deadline_millis`, or `max_io_bytes` is called on a validated `OsFilesystemSettings`. Decision: exposes the private admitted field value or borrowed `&std::path::Path` without mutation or OS I/O. Dependency: none. Outcome: returns `u32`, `FilesystemHolderScope`, `&std::path::Path`, or `u64` matching the admitted configuration and `{holder_root}/tmp/` staging path.
//!
//! Branches (`OsFilesystemSettingsError::fmt` for `std::fmt::Display` and `OsFilesystemSettingsError::source` for `std::error::Error`):
//! - `BRANCH-SETTINGS-ERROR-DISPLAY-SECRET-FREE`: Condition: any `OsFilesystemSettingsError` variant is formatted via `std::fmt::Display`. Decision: exhaustive `match` writes canonical identifier spellings (`OsFilesystemSettingsField::name`, `SettingsJsonValueKind::name`), numeric bounds, bounded diagnostic field names, or inner `FilesystemDeclarationError` diagnostics without exposing secrets. Dependency: `OsFilesystemSettingsField::name`, `SettingsJsonValueKind::name`, and `FilesystemDeclarationError::fmt` from [`filesystem_port::declaration`]. Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-SETTINGS-ERROR-SOURCE-DELEGATE`: Condition: `self` is `OsFilesystemSettingsError::FilesystemDeclaration(inner)` queried via `std::error::Error::source`. Decision: exhaustive `match` exposes the carried `FilesystemDeclarationError` reference unchanged as the underlying cause. Dependency: none. Outcome: returns `Some(inner)`.
//! - `BRANCH-SETTINGS-ERROR-SOURCE-NONE`: Condition: `self` is any local configuration-refusal variant of `OsFilesystemSettingsError` queried via `std::error::Error::source`. Decision: exhaustive `match` reports no lower error source. Dependency: none. Outcome: returns `None`.
//!
//! Branches (canonical closed-set ordering across `OsFilesystemSettingsField`, `SettingsJsonValueKind`, and `OsFilesystemSettings`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set identifiers (`OsFilesystemSettingsField`, `SettingsJsonValueKind`) or admitted `OsFilesystemSettings` values are compared via `PartialOrd` or `Ord` or collected into `BTreeSet`. Decision: derived `Ord` (with zero hand-written `Ord` implementations) orders `OsFilesystemSettingsField` and `SettingsJsonValueKind` strictly ascending over `ALL` in declared variant order and orders `OsFilesystemSettings` lexicographically by declared field order. Dependency: `Ord::cmp`. Outcome: returns deterministic `std::cmp::Ordering`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` builders, invalidator, function mock, and seeded valid/malformed generators):
//! - `BRANCH-TEST-SUPPORT-BUILDERS-INVALIDATOR-AND-GENERATORS`: Condition: unit tests, `fuzz/fuzz_targets/settings.rs`, or downstream `test-support` consumers invoke `build_admit_os_filesystem_settings_deps`, `build_admit_os_filesystem_settings_params`, `build_os_filesystem_settings`, `invalidate_os_filesystem_settings`, `mock_admit_os_filesystem_settings`, `arb_os_filesystem_settings_document`, `arb_os_filesystem_settings`, `arb_malformed_os_filesystem_settings_document`, or `malformed_os_filesystem_settings_seed_corpus`.
//!   Decision: constructs valid `OsFilesystemSettings` exclusively through `admit_os_filesystem_settings`, produces corrupted untrusted `serde_json::Value` documents via `invalidate_os_filesystem_settings`, returns built defaults `Ok(build_os_filesystem_settings(Default::default()))` from `mock_admit_os_filesystem_settings`, and yields deterministic seeded `proptest` strategies and fuzz seed corpora covering every `FilesystemHolderScope::ALL` variant, default-versus-explicit optional keys, boundary extremes, interior ranges, and every `OsFilesystemSettingsError` refusal class.
//!   Dependency: `admit_os_filesystem_settings` and `FilesystemHolderScope::ALL` from [`filesystem_port::declaration`].
//!   Outcome: returns valid owned instances, `AdmitOsFilesystemSettingsReturn` built defaults, untrusted corrupted `serde_json::Value` documents, `proptest::strategy::BoxedStrategy` generators, or deterministic fuzz seed byte vectors.

mod error_fmt;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admit;
#[cfg(test)]
mod test_admit_root_and_success;

use std::path::{Component, Path, PathBuf};

use filesystem_port::declaration::{
    FilesystemHolderScope, FilesystemIdentifier, MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
    MAX_FILESYSTEM_CALL_DEADLINE_MILLIS, MAX_PATH_SEGMENT_BYTE_LENGTH, MIN_ATOMIC_WRITE_MAX_BYTES,
    MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
};

pub use interface::{
    AdmitOsFilesystemSettingsDeps, AdmitOsFilesystemSettingsFn, AdmitOsFilesystemSettingsParams,
    AdmitOsFilesystemSettingsReturn, DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS,
    DEFAULT_FILESYSTEM_MAX_IO_BYTES, MAX_HOLDER_SCOPE_NAME_BYTE_LENGTH,
    MAX_ROOT_DIRECTORY_BYTE_LENGTH, MAX_SETTINGS_FUZZ_INPUT_BYTES, MAX_SETTINGS_KEY_BYTE_LENGTH,
    MIN_ROOT_DIRECTORY_BYTE_LENGTH, OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION, OsFilesystemSettings,
    OsFilesystemSettingsError, OsFilesystemSettingsField, OsFilesystemSettingsFieldAdmissionReturn,
    SAME_VOLUME_STAGING_DIR_NAME, SettingsJsonValueKind,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    AdmitOsFilesystemSettingsDepsOverrides, AdmitOsFilesystemSettingsParamsOverrides,
    OsFilesystemSettingsCorruptions, OsFilesystemSettingsOverrides,
    arb_malformed_os_filesystem_settings_document, arb_os_filesystem_settings,
    arb_os_filesystem_settings_document, build_admit_os_filesystem_settings_deps,
    build_admit_os_filesystem_settings_params, build_os_filesystem_settings,
    invalidate_os_filesystem_settings, malformed_os_filesystem_settings_seed_corpus,
    mock_admit_os_filesystem_settings,
};

impl OsFilesystemSettingsField {
    /// Complete ordered array of all five [`OsFilesystemSettingsField`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::SchemaVersion,
        Self::HolderScope,
        Self::RootDirectory,
        Self::CallDeadlineMillis,
        Self::MaxIoBytes,
    ];

    /// Returns the total canonical lowercase snake-case JSON key spelling for this field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchemaVersion => "schema_version",
            Self::HolderScope => "holder_scope",
            Self::RootDirectory => "root_directory",
            Self::CallDeadlineMillis => "call_deadline_millis",
            Self::MaxIoBytes => "max_io_bytes",
        }
    }

    /// Admits an untrusted JSON object key into [`OsFilesystemSettingsField`], refusing oversized (`> 64` bytes) or unrecognized keys fail-closed.
    pub fn try_from_name(name: &str) -> OsFilesystemSettingsFieldAdmissionReturn {
        if name.len() > MAX_SETTINGS_KEY_BYTE_LENGTH {
            return Err(OsFilesystemSettingsError::OversizedFieldName {
                actual_bytes: name.len(),
                max_bytes: MAX_SETTINGS_KEY_BYTE_LENGTH,
            });
        }
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(OsFilesystemSettingsError::UnknownField {
            field_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for OsFilesystemSettingsField {
    type Error = OsFilesystemSettingsError;

    fn try_from(value: &str) -> OsFilesystemSettingsFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SettingsJsonValueKind {
    /// Complete ordered array of all six [`SettingsJsonValueKind`] variants in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::Null,
        Self::Bool,
        Self::Number,
        Self::String,
        Self::Array,
        Self::Object,
    ];

    /// Returns the total canonical lowercase JSON value kind spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool => "bool",
            Self::Number => "number",
            Self::String => "string",
            Self::Array => "array",
            Self::Object => "object",
        }
    }

    /// Classifies any [`serde_json::Value`] into its closed [`SettingsJsonValueKind`] variant.
    #[must_use]
    pub fn from_json_value(value: &serde_json::Value) -> Self {
        match value {
            serde_json::Value::Null => Self::Null,
            serde_json::Value::Bool(_) => Self::Bool,
            serde_json::Value::Number(_) => Self::Number,
            serde_json::Value::String(_) => Self::String,
            serde_json::Value::Array(_) => Self::Array,
            serde_json::Value::Object(_) => Self::Object,
        }
    }
}

impl OsFilesystemSettings {
    /// Returns the admitted configuration document schema version (`1_u32`).
    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Returns the least-authority [`FilesystemHolderScope`] bound to this settings instance (`SI-05`).
    #[must_use]
    pub const fn holder_scope(&self) -> FilesystemHolderScope {
        self.holder_scope
    }

    /// Returns the validated canonical-form host-absolute holder root directory (`SI-05`).
    #[must_use]
    pub fn root_directory(&self) -> &Path {
        self.root_directory.as_path()
    }

    /// Returns the derived same-volume staging directory `{holder_root}/tmp/` (`PR-04`).
    #[must_use]
    pub fn staging_temp_directory(&self) -> &Path {
        self.staging_temp_directory.as_path()
    }

    /// Returns the admitted process-boundary operational call deadline in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Returns the admitted per-call maximum I/O byte ceiling.
    #[must_use]
    pub const fn max_io_bytes(&self) -> u64 {
        self.max_io_bytes
    }
}

fn admit_u64_value(
    field: OsFilesystemSettingsField,
    value: &serde_json::Value,
) -> Result<u64, OsFilesystemSettingsError> {
    match value {
        serde_json::Value::Number(number) => number
            .as_u64()
            .ok_or(OsFilesystemSettingsError::InvalidIntegerRepresentation { field }),
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::String(_)
        | serde_json::Value::Array(_)
        | serde_json::Value::Object(_) => Err(OsFilesystemSettingsError::UnexpectedValueKind {
            field,
            expected_kind: SettingsJsonValueKind::Number,
            actual_kind: SettingsJsonValueKind::from_json_value(value),
        }),
    }
}

fn admit_string_value(
    field: OsFilesystemSettingsField,
    value: &serde_json::Value,
) -> Result<&str, OsFilesystemSettingsError> {
    match value {
        serde_json::Value::String(text) => Ok(text.as_str()),
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::Array(_)
        | serde_json::Value::Object(_) => Err(OsFilesystemSettingsError::UnexpectedValueKind {
            field,
            expected_kind: SettingsJsonValueKind::String,
            actual_kind: SettingsJsonValueKind::from_json_value(value),
        }),
    }
}

fn admit_schema_version(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Result<u32, OsFilesystemSettingsError> {
    let Some(value) = map.get(OsFilesystemSettingsField::SchemaVersion.name()) else {
        return Err(OsFilesystemSettingsError::MissingRequiredField {
            field: OsFilesystemSettingsField::SchemaVersion,
        });
    };
    let as_u64 = admit_u64_value(OsFilesystemSettingsField::SchemaVersion, value)?;
    let version = u32::try_from(as_u64).map_err(|_| {
        OsFilesystemSettingsError::InvalidIntegerRepresentation {
            field: OsFilesystemSettingsField::SchemaVersion,
        }
    })?;
    if version != OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION {
        return Err(OsFilesystemSettingsError::UnsupportedSchemaVersion {
            actual_version: version,
            supported_version: OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION,
        });
    }
    Ok(version)
}

fn admit_holder_scope(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Result<FilesystemHolderScope, OsFilesystemSettingsError> {
    let Some(value) = map.get(OsFilesystemSettingsField::HolderScope.name()) else {
        return Err(OsFilesystemSettingsError::MissingRequiredField {
            field: OsFilesystemSettingsField::HolderScope,
        });
    };
    let raw_scope = admit_string_value(OsFilesystemSettingsField::HolderScope, value)?;
    if raw_scope.len() > MAX_HOLDER_SCOPE_NAME_BYTE_LENGTH {
        return Err(OsFilesystemSettingsError::OversizedHolderScopeName {
            actual_bytes: raw_scope.len(),
            max_bytes: MAX_HOLDER_SCOPE_NAME_BYTE_LENGTH,
        });
    }
    FilesystemHolderScope::try_from_name(raw_scope)
        .map_err(OsFilesystemSettingsError::FilesystemDeclaration)
}

fn admit_root_directory(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Result<PathBuf, OsFilesystemSettingsError> {
    let Some(value) = map.get(OsFilesystemSettingsField::RootDirectory.name()) else {
        return Err(OsFilesystemSettingsError::MissingRequiredField {
            field: OsFilesystemSettingsField::RootDirectory,
        });
    };
    let raw_root = admit_string_value(OsFilesystemSettingsField::RootDirectory, value)?;

    if raw_root.len() < MIN_ROOT_DIRECTORY_BYTE_LENGTH {
        return Err(OsFilesystemSettingsError::EmptyRootDirectory);
    }
    if raw_root.len() > MAX_ROOT_DIRECTORY_BYTE_LENGTH {
        return Err(OsFilesystemSettingsError::RootDirectoryTooLong {
            actual_bytes: raw_root.len(),
            max_bytes: MAX_ROOT_DIRECTORY_BYTE_LENGTH,
        });
    }
    if raw_root.chars().any(|ch| ch == '\0' || ch.is_control()) {
        return Err(OsFilesystemSettingsError::RootDirectoryControlCharacter);
    }

    let path = Path::new(raw_root);
    let mut has_root_dir = false;
    let mut has_non_canonical_component = false;
    let mut has_normal_segment = false;
    let mut oversized_segment_bytes: Option<usize> = None;

    for component in path.components() {
        match component {
            Component::Prefix(_) => {}
            Component::RootDir => {
                has_root_dir = true;
            }
            Component::CurDir | Component::ParentDir => {
                has_non_canonical_component = true;
            }
            Component::Normal(segment) => {
                has_normal_segment = true;
                let encoded_len = segment.as_encoded_bytes().len();
                if encoded_len > MAX_PATH_SEGMENT_BYTE_LENGTH && oversized_segment_bytes.is_none() {
                    oversized_segment_bytes = Some(encoded_len);
                }
            }
        }
    }

    if !path.is_absolute() || !has_root_dir {
        return Err(OsFilesystemSettingsError::RootDirectoryNotAbsolute);
    }
    let has_raw_non_canonical = raw_root
        .split(['/', '\\'])
        .any(|segment| segment == "." || segment == "..");
    if has_raw_non_canonical || has_non_canonical_component {
        return Err(OsFilesystemSettingsError::RootDirectoryNonCanonicalSegment);
    }
    if !has_normal_segment {
        return Err(OsFilesystemSettingsError::RootDirectoryMissingDirectorySegment);
    }
    if let Some(actual_bytes) = oversized_segment_bytes {
        return Err(OsFilesystemSettingsError::RootDirectorySegmentTooLong {
            actual_bytes,
            max_bytes: MAX_PATH_SEGMENT_BYTE_LENGTH,
        });
    }

    Ok(PathBuf::from(raw_root))
}

fn admit_call_deadline_millis(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Result<u64, OsFilesystemSettingsError> {
    let Some(value) = map.get(OsFilesystemSettingsField::CallDeadlineMillis.name()) else {
        return Ok(DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS);
    };
    let millis = admit_u64_value(OsFilesystemSettingsField::CallDeadlineMillis, value)?;
    if !(MIN_FILESYSTEM_CALL_DEADLINE_MILLIS..=MAX_FILESYSTEM_CALL_DEADLINE_MILLIS)
        .contains(&millis)
    {
        return Err(OsFilesystemSettingsError::CallDeadlineOutOfBounds {
            actual_millis: millis,
            min_millis: MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
            max_millis: MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
        });
    }
    Ok(millis)
}

fn admit_max_io_bytes(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Result<u64, OsFilesystemSettingsError> {
    let Some(value) = map.get(OsFilesystemSettingsField::MaxIoBytes.name()) else {
        return Ok(DEFAULT_FILESYSTEM_MAX_IO_BYTES);
    };
    let max_bytes = admit_u64_value(OsFilesystemSettingsField::MaxIoBytes, value)?;
    if !(MIN_ATOMIC_WRITE_MAX_BYTES..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES).contains(&max_bytes) {
        return Err(OsFilesystemSettingsError::MaxIoBytesOutOfBounds {
            actual_bytes: max_bytes,
            min_bytes: MIN_ATOMIC_WRITE_MAX_BYTES,
            max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
        });
    }
    Ok(max_bytes)
}

/// Narrows an untrusted [`serde_json::Value`] configuration document into validated holder-scoped [`OsFilesystemSettings`] with zero OS I/O and zero process-environment reads (`SI-05`, `PR-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-05, PR-04, BRANCH-ADMIT-SUCCESS-WITH-DEFAULTS, BRANCH-ADMIT-SUCCESS-EXPLICIT, BRANCH-SETTINGS-ACCESSORS, BRANCH-ADMIT-DOCUMENT-NOT-OBJECT
/// // Contract: admit_os_filesystem_settings admits valid documents applying operational defaults when optional keys are omitted, preserves explicit values, derives {holder_root}/tmp, and refuses non-object JSON documents.
/// // Arrange: fieldless deps/params, a defaults document, an explicit document, and a non-object JSON array.
/// // Act: invoke admit_os_filesystem_settings on all three documents.
/// // Assert: defaults document applies 30_000 ms and 64 MiB defaults with {holder_root}/tmp staging; explicit document preserves explicit bounds; array returns DocumentNotObject(Array).
/// use std::path::PathBuf;
/// use adapter_filesystem_os::settings::{
///     AdmitOsFilesystemSettingsDeps, AdmitOsFilesystemSettingsParams,
///     DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS, DEFAULT_FILESYSTEM_MAX_IO_BYTES,
///     OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION, OsFilesystemSettingsError,
///     SAME_VOLUME_STAGING_DIR_NAME, SettingsJsonValueKind, admit_os_filesystem_settings,
/// };
/// use filesystem_port::declaration::FilesystemHolderScope;
///
/// // Arrange
/// let deps = AdmitOsFilesystemSettingsDeps {};
/// let params = AdmitOsFilesystemSettingsParams {};
/// let root_text = if cfg!(windows) {
///     r"C:\chaintorrent\cas"
/// } else {
///     "/var/lib/chaintorrent/cas"
/// };
/// let expected_root = PathBuf::from(root_text);
/// let expected_staging = expected_root.join(SAME_VOLUME_STAGING_DIR_NAME);
///
/// // Act
/// let with_defaults = admit_os_filesystem_settings(
///     &deps,
///     params,
///     serde_json::json!({
///         "schema_version": OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION,
///         "holder_scope": FilesystemHolderScope::PlaintextCasStore.name(),
///         "root_directory": root_text,
///     }),
/// )?;
/// let with_explicit = admit_os_filesystem_settings(
///     &deps,
///     params,
///     serde_json::json!({
///         "schema_version": OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION,
///         "holder_scope": FilesystemHolderScope::CustodyKeyringStore.name(),
///         "root_directory": root_text,
///         "call_deadline_millis": 5_000_u64,
///         "max_io_bytes": 1_048_576_u64,
///     }),
/// )?;
/// let refused_array =
///     admit_os_filesystem_settings(&deps, params, serde_json::Value::Array(Vec::new()));
///
/// // Assert
/// assert_eq!(with_defaults.schema_version(), OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION);
/// assert_eq!(with_defaults.holder_scope(), FilesystemHolderScope::PlaintextCasStore);
/// assert_eq!(with_defaults.root_directory(), expected_root.as_path());
/// assert_eq!(with_defaults.staging_temp_directory(), expected_staging.as_path());
/// assert_eq!(with_defaults.call_deadline_millis(), DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS);
/// assert_eq!(with_defaults.max_io_bytes(), DEFAULT_FILESYSTEM_MAX_IO_BYTES);
/// assert_eq!(with_explicit.holder_scope(), FilesystemHolderScope::CustodyKeyringStore);
/// assert_eq!(with_explicit.call_deadline_millis(), 5_000_u64);
/// assert_eq!(with_explicit.max_io_bytes(), 1_048_576_u64);
/// assert_eq!(
///     refused_array,
///     Err(OsFilesystemSettingsError::DocumentNotObject {
///         actual_kind: SettingsJsonValueKind::Array,
///     })
/// );
/// Ok::<(), OsFilesystemSettingsError>(())
/// ```
pub fn admit_os_filesystem_settings(
    deps: &AdmitOsFilesystemSettingsDeps,
    params: AdmitOsFilesystemSettingsParams,
    payload: serde_json::Value,
) -> AdmitOsFilesystemSettingsReturn {
    let &AdmitOsFilesystemSettingsDeps {} = deps;
    let AdmitOsFilesystemSettingsParams {} = params;

    let span = tracing::info_span!(
        "admit_os_filesystem_settings",
        member = FilesystemIdentifier::Os.name(),
    );
    let _entered = span.enter();

    let result = admit_os_filesystem_settings_inner(payload);
    match &result {
        Ok(settings) => {
            tracing::debug!(
                member = FilesystemIdentifier::Os.name(),
                schema_version = settings.schema_version(),
                holder_scope = settings.holder_scope().name(),
                call_deadline_millis = settings.call_deadline_millis(),
                max_io_bytes = settings.max_io_bytes(),
                "admitted OS filesystem settings configuration document"
            );
        }
        Err(refusal) => {
            tracing::warn!(
                member = FilesystemIdentifier::Os.name(),
                refusal = %refusal,
                "refused OS filesystem settings configuration document"
            );
        }
    }
    result
}

fn admit_os_filesystem_settings_inner(
    payload: serde_json::Value,
) -> AdmitOsFilesystemSettingsReturn {
    let map = match payload {
        serde_json::Value::Object(map) => map,
        ref other @ (serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_)
        | serde_json::Value::Array(_)) => {
            return Err(OsFilesystemSettingsError::DocumentNotObject {
                actual_kind: SettingsJsonValueKind::from_json_value(other),
            });
        }
    };

    for key in map.keys() {
        let _admitted_field = OsFilesystemSettingsField::try_from_name(key)?;
    }

    let schema_version = admit_schema_version(&map)?;
    let holder_scope = admit_holder_scope(&map)?;
    let root_directory = admit_root_directory(&map)?;
    let call_deadline_millis = admit_call_deadline_millis(&map)?;
    let max_io_bytes = admit_max_io_bytes(&map)?;
    let staging_temp_directory = root_directory.join(SAME_VOLUME_STAGING_DIR_NAME);

    Ok(OsFilesystemSettings {
        schema_version,
        holder_scope,
        root_directory,
        staging_temp_directory,
        call_deadline_millis,
        max_io_bytes,
    })
}
