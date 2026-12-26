//! Pre-fold holder-scoped `StorageRootIdentifier` set, repointable database path, page-cache size, and operational call-deadline settings admission narrowing untrusted `serde_json::Value` documents for `StorageIdentifier::Redb` over [`storage_port::declaration`].
//!
//! This leaf adapter-settings folder sits at the entry of `adapter-storage-redb` with zero `redb` vendor leakage, zero OS filesystem or clock I/O during admission, and zero sibling concrete or adapter dependencies.
//! Composition roots invoke `admit_redb_storage_settings` during pre-fold configuration intake ahead of `adapter-storage-redb/declaration`, returning a distinct pre-fold configuration refusal (`RedbStorageSettingsError`) separate from `StorageError`, composition refusals, and runtime value refusals.
//!
//! Requirements:
//! - `XA-01`
//! - `XA-03@v2`
//! - `ST-02`
//!
//! Architectural surface and owned types:
//! - Declared intake, path, cache, and call-deadline bounds and defaults:
//!   - `MAX_SETTINGS_DOCUMENT_BYTES` (`16_384`, `16 KiB` pre-parse ceiling on serialized untrusted settings JSON bounding memory and CPU work before inspecting object entries under `XA-01`).
//!   - `MAX_DATABASE_PATH_BYTES` (`4_096`, `4 KiB` syntactic ceiling on UTF-8 `database_path` strings preventing unbounded path allocation).
//!   - `MIN_REDB_CACHE_SIZE_BYTES` (`1_048_576`, `1 MiB`), `DEFAULT_REDB_CACHE_SIZE_BYTES` (`16_777_216`, `16 MiB`), and `MAX_REDB_CACHE_SIZE_BYTES` (`1_073_741_824`, `1 GiB`) bounding `redb` page-cache memory allocation to prevent OOM while keeping transactional B-tree reads responsive.
//!   - `MIN_REDB_CALL_DEADLINE_MILLIS` (`50`, `50 ms`), `DEFAULT_REDB_CALL_DEADLINE_MILLIS` (`5_000`, `5 s`), and `MAX_REDB_CALL_DEADLINE_MILLIS` (`60_000`, `60 s`) bounding every transactional and checkpoint call against indefinite hangs while accommodating crash-consistent `fsync` and checkpoint verification under `XA-03@v2`.
//! - Closed identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str`:
//!   - `RedbStorageSettingKey` (`ScopedStoreRoots`, `DatabasePath`, `CacheSizeBytes`, `CallDeadlineMillis`; spellings `"scoped_store_roots"`, `"database_path"`, `"cache_size_bytes"`, `"call_deadline_millis"`), also exposing `try_from_name(name: &str) -> RedbStorageSettingKeyAdmissionReturn` (`Result<RedbStorageSettingKey, RedbStorageSettingsError>`, delegated by `TryFrom<&str>`) so closed setting-key diagnostics never carry raw key literals.
//!   - `DatabasePathRefusalReason` (`Empty`, `ExceedsMaximumBytes`, `ContainsNulOrControlChar`, `ContainsParentTraversal`, `EndsWithPathSeparator`; spellings `"empty"`, `"exceeds_maximum_bytes"`, `"contains_nul_or_control_char"`, `"contains_parent_traversal"`, `"ends_with_path_separator"`) typing syntactic `database_path` refusals without raw prose strings.
//! - Admitted operational settings `RedbStorageSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Keeps all fields private (`scoped_store_roots: BTreeSet<StorageRootIdentifier>`, `database_path: String`, `cache_size_bytes: u64`, `call_deadline_millis: u64`) so valid instances exist strictly as outputs of `admit_redb_storage_settings` (correctness by construction).
//!   - Exposes read-only accessors: `member_id(&self) -> StorageIdentifier` (always `StorageIdentifier::Redb`), `scoped_store_roots(&self) -> &BTreeSet<StorageRootIdentifier>`, `database_path(&self) -> &str`, `cache_size_bytes(&self) -> u64`, and `call_deadline_millis(&self) -> u64`.
//!   - Rationale for requiring `scoped_store_roots` explicitly: holder-scoped least authority under `ST-02` forbids silently widening an adapter instance to all six `StorageRootIdentifier` roots when a caller omits the field.
//!   - Rationale for syntactic-only `database_path` validation: pre-fold settings admission performs zero OS filesystem I/O, deferring path resolution and file operations exclusively to `adapter-storage-redb/adapter` through injected `filesystem-port` calls under the admitted store roots.
//! - Standalone four-slot validating admission function and signature aliases:
//!   - `AdmitRedbStorageSettingsDeps {}` (fieldless struct because pre-fold settings admission invokes zero external ports).
//!   - `AdmitRedbStorageSettingsParams {}` (fieldless struct because all bounds and defaults are statically declared constants).
//!   - `AdmitRedbStorageSettingsSuccessReturn { pub settings: RedbStorageSettings }` (`Clone`, `Debug`, `PartialEq`, `Eq`).
//!   - `AdmitRedbStorageSettingsReturn = Result<AdmitRedbStorageSettingsSuccessReturn, RedbStorageSettingsError>`.
//!   - `AdmitRedbStorageSettingsFn = fn(&AdmitRedbStorageSettingsDeps, AdmitRedbStorageSettingsParams, serde_json::Value) -> AdmitRedbStorageSettingsReturn`.
//!   - `admit_redb_storage_settings(deps: &AdmitRedbStorageSettingsDeps, params: AdmitRedbStorageSettingsParams, payload: serde_json::Value) -> AdmitRedbStorageSettingsReturn`.
//! - Distinct pre-fold configuration refusal `RedbStorageSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero `redb` vendor types, and zero raw secret bytes):
//!   - Variants: `DocumentExceedsMaximumBytes { actual_bytes: usize, max_bytes: usize }`, `ExpectedJsonObject`, `UnknownSettingKey { key: String }`, `MissingRequiredSetting { key: RedbStorageSettingKey }`, `InvalidSettingType { key: RedbStorageSettingKey }`, `EmptyScopedStoreRoots`, `ScopedStoreRootsExceedMaximum { actual_count: usize, max_count: usize }`, `StorageDeclaration(StorageDeclarationError)` (surfacing `StorageDeclarationError` unchanged via `std::error::Error::source`), `DuplicateScopedStoreRoot { store_root: StorageRootIdentifier }`, `InvalidDatabasePath { reason: DatabasePathRefusalReason }`, and `SettingOutOfBounds { key: RedbStorageSettingKey, actual_value: u64, min_value: u64, max_value: u64 }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for `AdmitRedbStorageSettingsDeps`, `AdmitRedbStorageSettingsParams`, `RedbStorageSettings`, and `AdmitRedbStorageSettingsSuccessReturn`, plus `mock_admit_redb_storage_settings` over `AdmitRedbStorageSettingsFn`.
//!   - Deterministic seeded `proptest` valid-settings generator `arb_valid_redb_storage_settings_json` and shrinking malformed-settings generator `arb_malformed_redb_storage_settings_json` (covering oversized documents, non-object JSON values, unknown keys, missing required keys, wrong JSON field types, empty/over-maximum/duplicate/unrecognized `scoped_store_roots`, invalid `database_path` cases across all `DatabasePathRefusalReason::ALL` variants, and out-of-bounds `cache_size_bytes` and `call_deadline_millis`), plus persisted `RedbStorageSettingsRegressionCase` fixtures replayed by unit tests.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/adapter-storage-redb/fuzz` (`XA-01`, `XA-03@v2`, `ST-02`):
//!   - Exercises only the public and `test-support` surface (`admit_redb_storage_settings` over untrusted `serde_json::Value` parsed from fuzzer bytes, seeded from `arb_malformed_redb_storage_settings_json` and `arb_valid_redb_storage_settings_json`), bounded by configured maximum input length and run count/duration, with reduced failing inputs persisted as `RedbStorageSettingsRegressionCase` fixtures replayed by unit tests.
//!
//! Branches (`RedbStorageSettingKey::name`, `RedbStorageSettingKey::try_from_name`, `TryFrom<&str>`, and `DatabasePathRefusalReason::name`):
//! - `BRANCH-SETTING-KEY-SPELLING`: Condition: any closed variant of `RedbStorageSettingKey` or `DatabasePathRefusalReason` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-SETTING-KEY-ADMIT-KNOWN`: Condition: boundary `name` matches a spelling in `RedbStorageSettingKey::ALL`.
//!   Decision: total spelling comparison across `ALL` locates the unique variant owning `name`. Dependency: `RedbStorageSettingKey::name`.
//!   Outcome: returns `Ok(key)`.
//! - `BRANCH-SETTING-KEY-REFUSE-UNKNOWN`: Condition: boundary `name` matches no spelling in `RedbStorageSettingKey::ALL`.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed at the configuration boundary. Dependency: `RedbStorageSettingKey::name`.
//!   Outcome: returns `Err(RedbStorageSettingsError::UnknownSettingKey { key: name.to_owned() })`.
//!
//! Branches (`admit_redb_storage_settings`):
//! - `BRANCH-DOCUMENT-EXCEEDS-MAX-BYTES`: Condition: serialized byte length of untrusted `payload` exceeds `MAX_SETTINGS_DOCUMENT_BYTES`.
//!   Decision: enforces pre-parse document byte ceiling before inspecting object entries (`XA-01`). Dependency: none.
//!   Outcome: returns `Err(RedbStorageSettingsError::DocumentExceedsMaximumBytes { actual_bytes, max_bytes: MAX_SETTINGS_DOCUMENT_BYTES })`.
//! - `BRANCH-NON-OBJECT-PAYLOAD`: Condition: untrusted `payload` is not a `serde_json::Value::Object`.
//!   Decision: narrows untrusted JSON on entry and refuses non-object documents (`XA-01`). Dependency: none.
//!   Outcome: returns `Err(RedbStorageSettingsError::ExpectedJsonObject)`.
//! - `BRANCH-UNKNOWN-SETTING-KEY`: Condition: the JSON object contains any key not admitted by `RedbStorageSettingKey::try_from_name`.
//!   Decision: fails closed on extra or unrecognized setting keys (`XA-01`). Dependency: `RedbStorageSettingKey::try_from_name`.
//!   Outcome: returns `Err(RedbStorageSettingsError::UnknownSettingKey { key })`.
//! - `BRANCH-MISSING-REQUIRED-SETTING`: Condition: required key `scoped_store_roots` or `database_path` is absent from the JSON object.
//!   Decision: refuses incomplete configuration documents before applying optional defaults (`ST-02`). Dependency: none.
//!   Outcome: returns `Err(RedbStorageSettingsError::MissingRequiredSetting { key })`.
//! - `BRANCH-INVALID-SCOPED-STORE-ROOTS`: Condition: `scoped_store_roots` is not a JSON array of strings, is empty, exceeds `StorageRootIdentifier::ALL.len()`, contains a spelling refused by `StorageRootIdentifier::try_from_name`, or repeats a `StorageRootIdentifier`.
//!   Decision: validates array shape, `1..=6` cardinality, upstream `StorageRootIdentifier` admission, and uniqueness for holder-scoped least authority (`ST-02`, `XA-01`). Dependency: `StorageRootIdentifier::try_from_name` from [`storage_port::declaration`].
//!   Outcome: returns `Err(RedbStorageSettingsError::InvalidSettingType { key: RedbStorageSettingKey::ScopedStoreRoots })`, `Err(RedbStorageSettingsError::EmptyScopedStoreRoots)`, `Err(RedbStorageSettingsError::ScopedStoreRootsExceedMaximum { actual_count, max_count })`, `Err(RedbStorageSettingsError::StorageDeclaration(source))`, or `Err(RedbStorageSettingsError::DuplicateScopedStoreRoot { store_root })`.
//! - `BRANCH-INVALID-DATABASE-PATH`: Condition: `database_path` is not a JSON string, is empty, exceeds `MAX_DATABASE_PATH_BYTES`, contains NUL (`\0`) or ASCII control characters, contains a parent-directory traversal segment (`..`), or ends with a path separator (`/` or `\`).
//!   Decision: validates repointable `database_path` syntactically without OS filesystem I/O (`XA-01`, `ST-02`). Dependency: none.
//!   Outcome: returns `Err(RedbStorageSettingsError::InvalidSettingType { key: RedbStorageSettingKey::DatabasePath })` or `Err(RedbStorageSettingsError::InvalidDatabasePath { reason })`.
//! - `BRANCH-INVALID-CACHE-SIZE`: Condition: `cache_size_bytes` is present and is not an unsigned JSON integer (`u64`) or falls outside `MIN_REDB_CACHE_SIZE_BYTES..=MAX_REDB_CACHE_SIZE_BYTES`.
//!   Decision: checks JSON unsigned integer type and bounded page-cache range (`XA-01`). Dependency: none.
//!   Outcome: returns `Err(RedbStorageSettingsError::InvalidSettingType { key: RedbStorageSettingKey::CacheSizeBytes })` or `Err(RedbStorageSettingsError::SettingOutOfBounds { key: RedbStorageSettingKey::CacheSizeBytes, actual_value, min_value: MIN_REDB_CACHE_SIZE_BYTES, max_value: MAX_REDB_CACHE_SIZE_BYTES })`.
//! - `BRANCH-INVALID-CALL-DEADLINE`: Condition: `call_deadline_millis` is present and is not an unsigned JSON integer (`u64`) or falls outside `MIN_REDB_CALL_DEADLINE_MILLIS..=MAX_REDB_CALL_DEADLINE_MILLIS`.
//!   Decision: checks JSON unsigned integer type and bounded operational call-deadline range (`XA-01`, `XA-03@v2`). Dependency: none.
//!   Outcome: returns `Err(RedbStorageSettingsError::InvalidSettingType { key: RedbStorageSettingKey::CallDeadlineMillis })` or `Err(RedbStorageSettingsError::SettingOutOfBounds { key: RedbStorageSettingKey::CallDeadlineMillis, actual_value, min_value: MIN_REDB_CALL_DEADLINE_MILLIS, max_value: MAX_REDB_CALL_DEADLINE_MILLIS })`.
//! - `BRANCH-ADMIT-VALID-WITH-DEFAULTS`: Condition: `payload` is a valid JSON object within `MAX_SETTINGS_DOCUMENT_BYTES` containing valid `scoped_store_roots` and `database_path`, with one or both of `cache_size_bytes` and `call_deadline_millis` omitted.
//!   Decision: fills omitted operational bounds with `DEFAULT_REDB_CACHE_SIZE_BYTES` and/or `DEFAULT_REDB_CALL_DEADLINE_MILLIS` and constructs `RedbStorageSettings` bound to `StorageIdentifier::Redb`. Dependency: `StorageRootIdentifier::try_from_name` from [`storage_port::declaration`].
//!   Outcome: returns `Ok(AdmitRedbStorageSettingsSuccessReturn { settings })`.
//! - `BRANCH-ADMIT-VALID-EXPLICIT`: Condition: `payload` is a valid JSON object within `MAX_SETTINGS_DOCUMENT_BYTES` containing valid `scoped_store_roots`, `database_path`, and explicit in-bounds `cache_size_bytes` and `call_deadline_millis`.
//!   Decision: admits every explicit setting unchanged and constructs `RedbStorageSettings` bound to `StorageIdentifier::Redb`. Dependency: `StorageRootIdentifier::try_from_name` from [`storage_port::declaration`].
//!   Outcome: returns `Ok(AdmitRedbStorageSettingsSuccessReturn { settings })`.

mod impls;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admission;
#[cfg(test)]
mod test_proptest;

use std::collections::BTreeSet;
use std::io;

use storage_port::declaration::StorageRootIdentifier;

pub use self::interface::{
    AdmitRedbStorageSettingsDeps, AdmitRedbStorageSettingsFn, AdmitRedbStorageSettingsParams,
    AdmitRedbStorageSettingsReturn, AdmitRedbStorageSettingsSuccessReturn,
    DEFAULT_REDB_CACHE_SIZE_BYTES, DEFAULT_REDB_CALL_DEADLINE_MILLIS, DatabasePathRefusalReason,
    MAX_DATABASE_PATH_BYTES, MAX_REDB_CACHE_SIZE_BYTES, MAX_REDB_CALL_DEADLINE_MILLIS,
    MAX_SETTINGS_DOCUMENT_BYTES, MIN_REDB_CACHE_SIZE_BYTES, MIN_REDB_CALL_DEADLINE_MILLIS,
    RedbStorageSettingKey, RedbStorageSettingKeyAdmissionReturn, RedbStorageSettings,
    RedbStorageSettingsError,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AdmitRedbStorageSettingsDepsOverrides, AdmitRedbStorageSettingsParamsOverrides,
    AdmitRedbStorageSettingsSuccessReturnOverrides, RedbStorageSettingsOverrides,
    RedbStorageSettingsRegressionCase, build_admit_redb_storage_settings_deps,
    build_admit_redb_storage_settings_params, build_admit_redb_storage_settings_success_return,
    build_redb_storage_settings, mock_admit_redb_storage_settings,
    persisted_redb_storage_settings_regression_cases,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    RedbStorageSettingsFuzzSeedCorpus, RedbStorageSettingsFuzzSeedEntry,
    arb_malformed_redb_storage_settings_json, arb_valid_redb_storage_settings_json,
    build_redb_storage_settings_fuzz_seed_corpus, settings_proptest_config,
};

struct SerializedByteCounter {
    bytes: usize,
}

impl io::Write for SerializedByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes = self.bytes.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn measure_serialized_json_bytes(payload: &serde_json::Value) -> usize {
    let mut counter = SerializedByteCounter { bytes: 0 };
    let _ = serde_json::to_writer(&mut counter, payload);
    counter.bytes
}

fn validate_scoped_store_roots(
    value: &serde_json::Value,
) -> Result<BTreeSet<StorageRootIdentifier>, RedbStorageSettingsError> {
    let Some(entries) = value.as_array() else {
        return Err(RedbStorageSettingsError::InvalidSettingType {
            key: RedbStorageSettingKey::ScopedStoreRoots,
        });
    };
    if entries.is_empty() {
        return Err(RedbStorageSettingsError::EmptyScopedStoreRoots);
    }
    let max_count = StorageRootIdentifier::ALL.len();
    if entries.len() > max_count {
        return Err(RedbStorageSettingsError::ScopedStoreRootsExceedMaximum {
            actual_count: entries.len(),
            max_count,
        });
    }
    let mut roots = BTreeSet::new();
    for entry in entries {
        let Some(spelling) = entry.as_str() else {
            return Err(RedbStorageSettingsError::InvalidSettingType {
                key: RedbStorageSettingKey::ScopedStoreRoots,
            });
        };
        let store_root = StorageRootIdentifier::try_from_name(spelling)?;
        if !roots.insert(store_root) {
            return Err(RedbStorageSettingsError::DuplicateScopedStoreRoot { store_root });
        }
    }
    Ok(roots)
}

fn validate_database_path(value: &serde_json::Value) -> Result<String, RedbStorageSettingsError> {
    let Some(path) = value.as_str() else {
        return Err(RedbStorageSettingsError::InvalidSettingType {
            key: RedbStorageSettingKey::DatabasePath,
        });
    };
    if path.is_empty() {
        return Err(RedbStorageSettingsError::InvalidDatabasePath {
            reason: DatabasePathRefusalReason::Empty,
        });
    }
    if path.len() > MAX_DATABASE_PATH_BYTES {
        return Err(RedbStorageSettingsError::InvalidDatabasePath {
            reason: DatabasePathRefusalReason::ExceedsMaximumBytes,
        });
    }
    if path.chars().any(|ch| ch == '\0' || ch.is_ascii_control()) {
        return Err(RedbStorageSettingsError::InvalidDatabasePath {
            reason: DatabasePathRefusalReason::ContainsNulOrControlChar,
        });
    }
    if path.split(['/', '\\']).any(|segment| segment == "..") {
        return Err(RedbStorageSettingsError::InvalidDatabasePath {
            reason: DatabasePathRefusalReason::ContainsParentTraversal,
        });
    }
    if path.ends_with('/') || path.ends_with('\\') {
        return Err(RedbStorageSettingsError::InvalidDatabasePath {
            reason: DatabasePathRefusalReason::EndsWithPathSeparator,
        });
    }
    Ok(path.to_owned())
}

fn validate_optional_bounded_u64(
    map: &serde_json::Map<String, serde_json::Value>,
    key: RedbStorageSettingKey,
    default_value: u64,
    min_value: u64,
    max_value: u64,
) -> Result<u64, RedbStorageSettingsError> {
    let Some(value) = map.get(key.name()) else {
        return Ok(default_value);
    };
    let Some(actual_value) = value.as_u64() else {
        return Err(RedbStorageSettingsError::InvalidSettingType { key });
    };
    if !(min_value..=max_value).contains(&actual_value) {
        return Err(RedbStorageSettingsError::SettingOutOfBounds {
            key,
            actual_value,
            min_value,
            max_value,
        });
    }
    Ok(actual_value)
}

/// Narrows an untrusted [`serde_json::Value`] configuration document into validated holder-scoped [`RedbStorageSettings`] for `StorageIdentifier::Redb` with zero OS filesystem or clock I/O.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-03@v2, ST-02, BRANCH-ADMIT-VALID-WITH-DEFAULTS, BRANCH-ADMIT-VALID-EXPLICIT, BRANCH-MISSING-REQUIRED-SETTING, BRANCH-INVALID-DATABASE-PATH
/// // Contract: admit_redb_storage_settings applies shipped defaults for omitted optional bounds, preserves explicit in-bounds values, and refuses missing required keys or parent-traversal paths.
/// // Arrange: fieldless deps and params, a minimal valid document, an explicit document, a document omitting scoped_store_roots, and a document with a parent-traversal database_path.
/// // Act: invoke admit_redb_storage_settings on all four documents.
/// // Assert: minimal valid document uses defaults, explicit document preserves overrides, missing key fails with MissingRequiredSetting, and traversal path fails with InvalidDatabasePath(ContainsParentTraversal).
/// use adapter_storage_redb::settings::{
///     AdmitRedbStorageSettingsDeps, AdmitRedbStorageSettingsParams,
///     DEFAULT_REDB_CACHE_SIZE_BYTES, DEFAULT_REDB_CALL_DEADLINE_MILLIS,
///     DatabasePathRefusalReason, MIN_REDB_CACHE_SIZE_BYTES, MIN_REDB_CALL_DEADLINE_MILLIS,
///     RedbStorageSettingKey, RedbStorageSettingsError, admit_redb_storage_settings,
/// };
/// use storage_port::declaration::StorageIdentifier;
///
/// // Arrange
/// let deps = AdmitRedbStorageSettingsDeps {};
/// let params = AdmitRedbStorageSettingsParams {};
/// let minimal_doc = serde_json::json!({
///     "scoped_store_roots": ["job_store"],
///     "database_path": "var/lib/chaintorrent/storage.redb"
/// });
/// let explicit_doc = serde_json::json!({
///     "scoped_store_roots": ["configuration", "job_store"],
///     "database_path": "var/lib/chaintorrent/explicit.redb",
///     "cache_size_bytes": MIN_REDB_CACHE_SIZE_BYTES,
///     "call_deadline_millis": MIN_REDB_CALL_DEADLINE_MILLIS
/// });
/// let missing_roots = serde_json::json!({
///     "database_path": "var/lib/chaintorrent/storage.redb"
/// });
/// let traversal_path = serde_json::json!({
///     "scoped_store_roots": ["job_store"],
///     "database_path": "var/../escape.redb"
/// });
///
/// // Act
/// let minimal = admit_redb_storage_settings(&deps, params, minimal_doc)?;
/// let explicit = admit_redb_storage_settings(&deps, params, explicit_doc)?;
/// let missing_err = admit_redb_storage_settings(&deps, params, missing_roots);
/// let traversal_err = admit_redb_storage_settings(&deps, params, traversal_path);
///
/// // Assert
/// assert_eq!(minimal.settings.member_id(), StorageIdentifier::Redb);
/// assert_eq!(minimal.settings.cache_size_bytes(), DEFAULT_REDB_CACHE_SIZE_BYTES);
/// assert_eq!(minimal.settings.call_deadline_millis(), DEFAULT_REDB_CALL_DEADLINE_MILLIS);
/// assert_eq!(explicit.settings.cache_size_bytes(), MIN_REDB_CACHE_SIZE_BYTES);
/// assert_eq!(explicit.settings.call_deadline_millis(), MIN_REDB_CALL_DEADLINE_MILLIS);
/// assert_eq!(
///     missing_err,
///     Err(RedbStorageSettingsError::MissingRequiredSetting {
///         key: RedbStorageSettingKey::ScopedStoreRoots,
///     })
/// );
/// assert_eq!(
///     traversal_err,
///     Err(RedbStorageSettingsError::InvalidDatabasePath {
///         reason: DatabasePathRefusalReason::ContainsParentTraversal,
///     })
/// );
/// # Ok::<(), RedbStorageSettingsError>(())
/// ```
pub fn admit_redb_storage_settings(
    deps: &AdmitRedbStorageSettingsDeps,
    params: AdmitRedbStorageSettingsParams,
    payload: serde_json::Value,
) -> AdmitRedbStorageSettingsReturn {
    let AdmitRedbStorageSettingsDeps {} = *deps;
    let AdmitRedbStorageSettingsParams {} = params;

    let actual_bytes = measure_serialized_json_bytes(&payload);
    if actual_bytes > MAX_SETTINGS_DOCUMENT_BYTES {
        return Err(RedbStorageSettingsError::DocumentExceedsMaximumBytes {
            actual_bytes,
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        });
    }

    let serde_json::Value::Object(map) = payload else {
        return Err(RedbStorageSettingsError::ExpectedJsonObject);
    };

    for key in map.keys() {
        let _recognized = RedbStorageSettingKey::try_from_name(key)?;
    }

    for required_key in [
        RedbStorageSettingKey::ScopedStoreRoots,
        RedbStorageSettingKey::DatabasePath,
    ] {
        if !map.contains_key(required_key.name()) {
            return Err(RedbStorageSettingsError::MissingRequiredSetting { key: required_key });
        }
    }

    let Some(roots_value) = map.get(RedbStorageSettingKey::ScopedStoreRoots.name()) else {
        return Err(RedbStorageSettingsError::MissingRequiredSetting {
            key: RedbStorageSettingKey::ScopedStoreRoots,
        });
    };
    let scoped_store_roots = validate_scoped_store_roots(roots_value)?;

    let Some(path_value) = map.get(RedbStorageSettingKey::DatabasePath.name()) else {
        return Err(RedbStorageSettingsError::MissingRequiredSetting {
            key: RedbStorageSettingKey::DatabasePath,
        });
    };
    let database_path = validate_database_path(path_value)?;

    let cache_size_bytes = validate_optional_bounded_u64(
        &map,
        RedbStorageSettingKey::CacheSizeBytes,
        DEFAULT_REDB_CACHE_SIZE_BYTES,
        MIN_REDB_CACHE_SIZE_BYTES,
        MAX_REDB_CACHE_SIZE_BYTES,
    )?;

    let call_deadline_millis = validate_optional_bounded_u64(
        &map,
        RedbStorageSettingKey::CallDeadlineMillis,
        DEFAULT_REDB_CALL_DEADLINE_MILLIS,
        MIN_REDB_CALL_DEADLINE_MILLIS,
        MAX_REDB_CALL_DEADLINE_MILLIS,
    )?;

    Ok(AdmitRedbStorageSettingsSuccessReturn {
        settings: RedbStorageSettings {
            scoped_store_roots,
            database_path,
            cache_size_bytes,
            call_deadline_millis,
        },
    })
}
