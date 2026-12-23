//! Strict zero-setting configuration admission refusing extra configuration keys for classical `BLAKE3` keyed derivation over [`kdf_port::declaration`].
//!
//! This leaf concrete folder admits untrusted `serde_json::Value` configuration documents for `KdfIdentifier::Blake3Keyed` before the DAG fold, enforcing strict zero-setting confinement with zero process-boundary dependencies, zero concrete cryptographic or vendor types on the public surface, and zero hidden defaults.
//! Classical `BLAKE3` keyed derivation is a pure in-process cryptographic concrete whose behavior is determined solely by `KdfMemberDeclaration` and plan parameters in [`kdf_port::declaration`]; it exposes zero operational knobs, so only an empty JSON object `{}` is admitted and every non-object value or non-empty object fails closed with a distinct pre-fold configuration refusal separate from `kdf-port` family errors, composition refusals, service-declaration refusals, and runtime value refusals.
//!
//! Requirements:
//! - `CR-05`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Diagnostic capture bounds (declarative rationale: bounding rejected key capture keeps configuration-refusal payloads small and deterministic under hostile or fuzz-generated JSON objects while preserving the exact rejected key count):
//!   - `MAX_REPORTED_UNEXPECTED_KEYS: usize` (`16`) — maximum number of lexicographically smallest unexpected key names retained in `Blake3KeyedSettingsError::UnexpectedKeys`.
//!   - `MAX_REPORTED_KEY_NAME_BYTES: usize` (`128`) — maximum UTF-8 scalar-boundary byte length retained per unexpected key name in `Blake3KeyedSettingsError::UnexpectedKeys`.
//! - Closed non-object JSON value classifier `UnexpectedSettingsValueKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Variants: `Null`, `Boolean`, `Number`, `String`, `Array` (omits `Object` by construction so an `Object` value cannot populate `Blake3KeyedSettingsError::NonObjectDocument`).
//!   - Exposes `pub const ALL: [Self; 5]` in strictly ascending `Ord` order and total lowercase snake-case `pub const fn name(self) -> &'static str` (`"null"`, `"boolean"`, `"number"`, `"string"`, `"array"`).
//! - Admitted settings value object `Blake3KeyedSettings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Holds private `member: KdfIdentifier` pinned strictly to `KdfIdentifier::Blake3Keyed` from [`kdf_port::declaration`] (constructed exclusively by `admit_settings` so unadmitted struct-literal construction is unrepresentable outside boundary intake and member identity stays typed rather than textual).
//!   - Exposes `pub const fn member(self) -> KdfIdentifier` returning `KdfIdentifier::Blake3Keyed`.
//! - Standalone four-slot validating admission signature:
//!   - `AdmitSettingsDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) — fieldless because pure zero-setting admission invokes no injected port.
//!   - `AdmitSettingsParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) — fieldless because `KdfIdentifier::Blake3Keyed` accepts zero operational parameters.
//!   - `AdmitSettingsSuccessReturn { pub settings: Blake3KeyedSettings }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `Blake3KeyedSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc` handles, secret-free, and distinct from `kdf-port` family errors, composition refusals, service-declaration refusals, and runtime value refusals):
//!     - `NonObjectDocument { member: KdfIdentifier, actual_kind: UnexpectedSettingsValueKind }` — refuses non-object JSON roots (`Null`, `Boolean`, `Number`, `String`, `Array`) fail-closed rather than defaulting missing or malformed documents to `{}`.
//!     - `UnexpectedKeys { member: KdfIdentifier, unexpected_key_count: usize, reported_keys: BTreeSet<String> }` — refuses any non-empty JSON object (`unexpected_key_count >= 1`), capturing deterministic lexicographically smallest key names bounded by `MAX_REPORTED_UNEXPECTED_KEYS` and `MAX_REPORTED_KEY_NAME_BYTES` while never inspecting, retaining, or rendering any JSON value so accidentally supplied secrets never enter errors or diagnostics.
//!     - Exposes `pub const fn member(&self) -> KdfIdentifier` returning `KdfIdentifier::Blake3Keyed`.
//!   - `pub type AdmitSettingsErrorReturn = Blake3KeyedSettingsError;`, `pub type AdmitSettingsReturn = Result<AdmitSettingsSuccessReturn, AdmitSettingsErrorReturn>;`, and `pub type AdmitSettingsFn = fn(&AdmitSettingsDeps, AdmitSettingsParams, serde_json::Value) -> AdmitSettingsReturn;`.
//!   - Primary exported function `pub fn admit_settings(deps: &AdmitSettingsDeps, params: AdmitSettingsParams, payload: serde_json::Value) -> AdmitSettingsReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object overrides and builders: `AdmitSettingsDepsOverrides`, `build_admit_settings_deps`, `AdmitSettingsParamsOverrides`, `build_admit_settings_params`, `Blake3KeyedSettingsOverrides`, `build_blake3_keyed_settings`, `AdmitSettingsSuccessReturnOverrides`, and `build_admit_settings_success_return`.
//!   - Untrusted settings-document invalidator: `Blake3KeyedSettingsCorruptions` and `invalidate_blake3_keyed_settings` returning untrusted `serde_json::Value` documents carrying extra keys or non-object JSON roots.
//!   - Production-typed function mock: `mock_admit_settings` conforming to `AdmitSettingsFn`.
//!   - Seeded malformed-settings `proptest` generator (`malformed_settings_document_strategy` and `build_malformed_settings_documents`) with shrinking and persisted regression replay in `test.rs`, seeding the package's coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` (`fuzz/Cargo.toml`, configured with bounded maximum input length and run/duration budget).
//!
//! Branches (`UnexpectedSettingsValueKind::name`):
//! - `BRANCH-VALUE-KIND-SPELLING`: Condition: `self` is any closed variant of `UnexpectedSettingsValueKind` (`Null`, `Boolean`, `Number`, `String`, or `Array`).
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"null"`, `"boolean"`, `"number"`, `"string"`, or `"array"`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//!
//! Branches (`admit_settings`):
//! - `BRANCH-SETTINGS-NON-OBJECT-DOCUMENT`: Condition: `payload` is a non-object `serde_json::Value` (`Null`, `Bool`, `Number`, `String`, or `Array`).
//!   Decision: exhaustive `match` classifies `payload` into `UnexpectedSettingsValueKind` and refuses the configuration document fail-closed without applying hidden defaults or retaining raw payload contents.
//!   Dependency: none.
//!   Outcome: returns `Err(Blake3KeyedSettingsError::NonObjectDocument { member: KdfIdentifier::Blake3Keyed, actual_kind })`, a distinct pre-fold configuration refusal whose `member()` is `KdfIdentifier::Blake3Keyed`.
//! - `BRANCH-SETTINGS-UNEXPECTED-KEYS`: Condition: `payload` is `serde_json::Value::Object(entries)` with `!entries.is_empty()`.
//!   Decision: strict zero-setting guard refuses every extra configuration key for `KdfIdentifier::Blake3Keyed`, records exact `unexpected_key_count = entries.len()`, and collects up to `MAX_REPORTED_UNEXPECTED_KEYS` (`16`) lexicographically smallest key names each truncated on a UTF-8 scalar boundary to at most `MAX_REPORTED_KEY_NAME_BYTES` (`128`) bytes into `BTreeSet<String>` while discarding all JSON values.
//!   Dependency: none.
//!   Outcome: returns `Err(Blake3KeyedSettingsError::UnexpectedKeys { member: KdfIdentifier::Blake3Keyed, unexpected_key_count, reported_keys })`, a distinct pre-fold configuration refusal whose `member()` is `KdfIdentifier::Blake3Keyed` and whose retained fields carry zero raw JSON values.
//! - `BRANCH-SETTINGS-EMPTY-OBJECT-ADMITTED`: Condition: `payload` is `serde_json::Value::Object(entries)` with `entries.is_empty()`.
//!   Decision: strict zero-setting check confirms zero extra configuration keys are present and constructs private-field `Blake3KeyedSettings` pinned to `KdfIdentifier::Blake3Keyed`.
//!   Dependency: none.
//!   Outcome: returns `Ok(AdmitSettingsSuccessReturn { settings })` where `settings.member() == KdfIdentifier::Blake3Keyed`.
