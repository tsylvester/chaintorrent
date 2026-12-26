//! Strict zero-setting configuration admission refusing extra configuration keys for classical `BLAKE3` keyed derivation over [`kdf_port::declaration`].
//!
//! This leaf concrete folder admits untrusted `serde_json::Value` configuration documents for `KdfIdentifier::Blake3Keyed` before the DAG fold, enforcing strict zero-setting confinement with zero process-boundary dependencies, zero concrete cryptographic or vendor types on the public surface, and zero hidden defaults.
//! Classical `BLAKE3` keyed derivation is a pure in-process cryptographic concrete whose behavior is determined solely by `KdfMemberDeclaration` and plan parameters in [`kdf_port::declaration`]; it exposes zero operational knobs, so only an empty JSON object `{}` is admitted and every non-object value or non-empty object fails closed with a distinct pre-fold configuration refusal separate from `kdf-port` family errors, composition refusals, service-declaration refusals, and runtime value refusals.
//!
//! Requirements:
//! - `CR-05@v2`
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

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

use std::collections::BTreeSet;
use std::fmt;

use kdf_port::declaration::KdfIdentifier;

pub use interface::{
    AdmitSettingsDeps, AdmitSettingsErrorReturn, AdmitSettingsFn, AdmitSettingsParams,
    AdmitSettingsReturn, AdmitSettingsSuccessReturn, Blake3KeyedSettings, Blake3KeyedSettingsError,
    MAX_REPORTED_KEY_NAME_BYTES, MAX_REPORTED_UNEXPECTED_KEYS, UnexpectedSettingsValueKind,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    AdmitSettingsDepsOverrides, AdmitSettingsParamsOverrides, AdmitSettingsSuccessReturnOverrides,
    Blake3KeyedSettingsCorruptions, Blake3KeyedSettingsOverrides, build_admit_settings_deps,
    build_admit_settings_params, build_admit_settings_success_return, build_blake3_keyed_settings,
    build_malformed_settings_documents, invalidate_blake3_keyed_settings,
    malformed_settings_document_strategy, mock_admit_settings,
};

impl UnexpectedSettingsValueKind {
    /// All closed non-object JSON value kinds in strictly ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::Null,
        Self::Boolean,
        Self::Number,
        Self::String,
        Self::Array,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this non-object JSON kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Boolean => "boolean",
            Self::Number => "number",
            Self::String => "string",
            Self::Array => "array",
        }
    }
}

impl Blake3KeyedSettings {
    /// Returns the fixed `kdf-port` member identifier ([`KdfIdentifier::Blake3Keyed`]) admitted by
    /// this zero-setting configuration value.
    #[must_use]
    pub const fn member(self) -> KdfIdentifier {
        self.member
    }
}

impl Blake3KeyedSettingsError {
    /// Returns the fixed `kdf-port` member identifier ([`KdfIdentifier::Blake3Keyed`]) for this
    /// configuration refusal.
    #[must_use]
    pub const fn member(&self) -> KdfIdentifier {
        match self {
            Self::NonObjectDocument { member, .. } | Self::UnexpectedKeys { member, .. } => *member,
        }
    }
}

impl fmt::Display for Blake3KeyedSettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonObjectDocument {
                member,
                actual_kind,
            } => write!(
                f,
                "configuration document for `{}` must be an empty JSON object `{{}}`, got non-object `{}`",
                member.name(),
                actual_kind.name()
            ),
            Self::UnexpectedKeys {
                member,
                unexpected_key_count,
                reported_keys,
            } => {
                let joined_keys: Vec<&str> = reported_keys.iter().map(String::as_str).collect();
                write!(
                    f,
                    "configuration document for `{}` refuses unexpected configuration keys (unexpected_key_count={unexpected_key_count}; reported_keys=[{}])",
                    member.name(),
                    joined_keys.join(", ")
                )
            }
        }
    }
}

impl std::error::Error for Blake3KeyedSettingsError {}

fn truncate_key_utf8(key: &str, max_bytes: usize) -> String {
    if key.len() <= max_bytes {
        return key.to_owned();
    }
    let boundary = key.floor_char_boundary(max_bytes);
    key.get(..boundary).unwrap_or("").to_owned()
}

fn refuse_non_object(actual_kind: UnexpectedSettingsValueKind) -> AdmitSettingsReturn {
    tracing::warn!(
        member = KdfIdentifier::Blake3Keyed.name(),
        outcome = "refused_non_object",
        actual_kind = actual_kind.name(),
        "refused non-object BLAKE3 keyed KDF settings document"
    );
    Err(Blake3KeyedSettingsError::NonObjectDocument {
        member: KdfIdentifier::Blake3Keyed,
        actual_kind,
    })
}

/// Admits an untrusted JSON configuration document for [`KdfIdentifier::Blake3Keyed`], accepting
/// only an empty JSON object (`{}`) and refusing every non-object value or non-empty object
/// fail-closed with a bounded, secret-free [`Blake3KeyedSettingsError`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-SETTINGS-EMPTY-OBJECT-ADMITTED, BRANCH-SETTINGS-NON-OBJECT-DOCUMENT, BRANCH-SETTINGS-UNEXPECTED-KEYS
/// // Contract: admit_settings admits {}, refuses non-object roots with NonObjectDocument, refuses small extra-key objects with exact sorted keys, and caps wide objects to MAX_REPORTED_UNEXPECTED_KEYS lexicographically smallest keys.
/// // Arrange: fieldless deps/params, {}, null, a 1-key object, and a 20-key object exceeding MAX_REPORTED_UNEXPECTED_KEYS.
/// // Act: invoke admit_settings on all four JSON payloads.
/// // Assert: {} admits KdfIdentifier::Blake3Keyed; null returns NonObjectDocument(Null); 1-key returns count 1 and its key; 20-key returns count 20 with the 16 lexicographically smallest keys.
/// use std::collections::BTreeSet;
/// use concrete_kdf_blake3_keyed::settings::{
///     AdmitSettingsDeps, AdmitSettingsParams, Blake3KeyedSettingsError,
///     MAX_REPORTED_UNEXPECTED_KEYS, UnexpectedSettingsValueKind, admit_settings,
/// };
/// use kdf_port::declaration::KdfIdentifier;
///
/// // Arrange
/// let deps = AdmitSettingsDeps {};
/// let params = AdmitSettingsParams {};
/// let mut wide_entries = serde_json::Map::new();
/// for idx in 0_usize..20_usize {
///     wide_entries.insert(format!("k_{idx:02}"), serde_json::Value::Bool(true));
/// }
///
/// // Act
/// let admitted = admit_settings(&deps, params, serde_json::json!({}))?;
/// let null_outcome = admit_settings(&deps, params, serde_json::Value::Null);
/// let single_outcome = admit_settings(&deps, params, serde_json::json!({ "threads": 4 }));
/// let wide_outcome = admit_settings(&deps, params, serde_json::Value::Object(wide_entries));
///
/// // Assert
/// assert_eq!(admitted.settings.member(), KdfIdentifier::Blake3Keyed);
/// assert_eq!(
///     null_outcome,
///     Err(Blake3KeyedSettingsError::NonObjectDocument {
///         member: KdfIdentifier::Blake3Keyed,
///         actual_kind: UnexpectedSettingsValueKind::Null,
///     })
/// );
/// assert_eq!(
///     single_outcome,
///     Err(Blake3KeyedSettingsError::UnexpectedKeys {
///         member: KdfIdentifier::Blake3Keyed,
///         unexpected_key_count: 1,
///         reported_keys: BTreeSet::from([String::from("threads")]),
///     })
/// );
/// let expected_wide_keys: BTreeSet<String> = (0_usize..MAX_REPORTED_UNEXPECTED_KEYS)
///     .map(|idx| format!("k_{idx:02}"))
///     .collect();
/// assert_eq!(
///     wide_outcome,
///     Err(Blake3KeyedSettingsError::UnexpectedKeys {
///         member: KdfIdentifier::Blake3Keyed,
///         unexpected_key_count: 20,
///         reported_keys: expected_wide_keys,
///     })
/// );
/// # Ok::<(), Blake3KeyedSettingsError>(())
/// ```
pub fn admit_settings(
    deps: &AdmitSettingsDeps,
    params: AdmitSettingsParams,
    payload: serde_json::Value,
) -> AdmitSettingsReturn {
    let AdmitSettingsDeps {} = *deps;
    let AdmitSettingsParams {} = params;
    let span = tracing::debug_span!("admit_settings", member = KdfIdentifier::Blake3Keyed.name());
    let _entered = span.enter();

    match payload {
        serde_json::Value::Null => refuse_non_object(UnexpectedSettingsValueKind::Null),
        serde_json::Value::Bool(_) => refuse_non_object(UnexpectedSettingsValueKind::Boolean),
        serde_json::Value::Number(_) => refuse_non_object(UnexpectedSettingsValueKind::Number),
        serde_json::Value::String(raw) => {
            drop(raw);
            refuse_non_object(UnexpectedSettingsValueKind::String)
        }
        serde_json::Value::Array(items) => {
            drop(items);
            refuse_non_object(UnexpectedSettingsValueKind::Array)
        }
        serde_json::Value::Object(entries) => {
            if entries.is_empty() {
                tracing::debug!(
                    member = KdfIdentifier::Blake3Keyed.name(),
                    outcome = "admitted",
                    "admitted empty BLAKE3 keyed KDF settings document"
                );
                return Ok(AdmitSettingsSuccessReturn {
                    settings: Blake3KeyedSettings {
                        member: KdfIdentifier::Blake3Keyed,
                    },
                });
            }

            let unexpected_key_count = entries.len();
            let mut smallest_keys: BTreeSet<&str> = BTreeSet::new();
            for key in entries.keys() {
                let key_str = key.as_str();
                if smallest_keys.len() < MAX_REPORTED_UNEXPECTED_KEYS {
                    smallest_keys.insert(key_str);
                } else if let Some(&largest_retained) = smallest_keys.last()
                    && key_str < largest_retained
                {
                    let _evicted = smallest_keys.pop_last();
                    smallest_keys.insert(key_str);
                }
            }
            let reported_keys: BTreeSet<String> = smallest_keys
                .into_iter()
                .map(|key| truncate_key_utf8(key, MAX_REPORTED_KEY_NAME_BYTES))
                .collect();
            drop(entries);

            tracing::warn!(
                member = KdfIdentifier::Blake3Keyed.name(),
                outcome = "refused_unexpected_keys",
                unexpected_key_count,
                reported_key_count = reported_keys.len(),
                "refused BLAKE3 keyed KDF settings document with unexpected keys"
            );

            Err(Blake3KeyedSettingsError::UnexpectedKeys {
                member: KdfIdentifier::Blake3Keyed,
                unexpected_key_count,
                reported_keys,
            })
        }
    }
}
