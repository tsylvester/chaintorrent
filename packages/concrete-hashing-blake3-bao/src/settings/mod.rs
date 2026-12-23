//! Strict zero-setting configuration admission refusing non-object JSON documents and extra configuration keys for classical `BLAKE3`/`Bao` hashing over [`hashing_port::declaration`].
//!
//! This leaf concrete-settings folder sits at the bottom of `concrete-hashing-blake3-bao` with zero sibling or process-boundary dependencies and owns pre-fold configuration admission for `HashingIdentifier::Blake3Bao` (`BLAKE3`/`Bao` `1 KiB`-leaf classical `Base` hashing concrete), narrowing untrusted `serde_json::Value` documents on entry and refusing any non-object document or unexpected configuration key as a distinct configuration refusal separate from `HashingError`, `Blake3BaoError`, composition refusals, service-declaration refusals, and runtime value refusals.
//!
//! Requirements:
//! - `CR-02`
//!
//! Architectural surface and owned types:
//! - Diagnostic and fuzz bounds:
//!   - `MAX_UNEXPECTED_KEY_NAMES_REPORTED` (`16`, `usize`): caps the number of lexicographically smallest unexpected keys retained in `Blake3BaoSettingsError::UnexpectedSettingsKeys` so adversarial untrusted JSON objects with many keys cannot induce unbounded error memory allocation while `total_unexpected_key_count` still reports the exact count.
//!   - `MAX_UNEXPECTED_KEY_NAME_BYTES` (`128`, `usize`): caps each retained unexpected key name in bytes on a valid UTF-8 character boundary so oversized untrusted keys cannot bloat error allocations or diagnostic events.
//!   - `MAX_SETTINGS_FUZZ_INPUT_BYTES` (`4_096`, `usize`): caps raw fuzz-target input length (`4 KiB`) while encompassing multi-key JSON objects exceeding `MAX_UNEXPECTED_KEY_NAMES_REPORTED` and keys exceeding `MAX_UNEXPECTED_KEY_NAME_BYTES`.
//! - Closed non-object JSON kind identifier:
//!   - `Blake3BaoSettingsJsonKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) with variants `Null`, `Bool`, `Number`, `String`, and `Array` in declared ascending `Ord` order, exposing `ALL: [Self; 5]` in strictly ascending `Ord` order and total `name(self) -> &'static str` (`"null"`, `"bool"`, `"number"`, `"string"`, `"array"`). Omitting `Object` makes reporting an object document as a `NonObjectDocument` refusal unrepresentable.
//! - Admitted zero-setting configuration value:
//!   - `Blake3BaoSettings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting `Default`) holding private `member_identifier: HashingIdentifier` fixed to `HashingIdentifier::Blake3Bao` and exposing `member_identifier(&self) -> HashingIdentifier`. Keeping `member_identifier` private and omitting `Default` enforces construction exclusively through `admit_blake3_bao_settings` so unvalidated settings cannot reach `declaration` or `concrete`, while carrying `HashingIdentifier::Blake3Bao` as a typed identifier rather than text.
//! - Distinct pre-fold configuration refusal error:
//!   - `Blake3BaoSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, uniquely owned with zero `Arc`/`Rc`, secret-free, `Send + Sync + 'static`), separate from `HashingError`, `Blake3BaoError`, composition refusals, service-declaration refusals, and runtime value refusals:
//!     - `NonObjectDocument { member_identifier: HashingIdentifier, actual_kind: Blake3BaoSettingsJsonKind }`
//!     - `UnexpectedSettingsKeys { member_identifier: HashingIdentifier, total_unexpected_key_count: usize, reported_unexpected_keys: BTreeSet<String> }`
//!   - Exposes `member_identifier(&self) -> HashingIdentifier`. Retaining only bounded lexicographically sorted key names (ordered via `BTreeSet` independently of `serde_json` map-order features) and total count while discarding all associated JSON values preserves deterministic equality, bounded diagnostic memory, and secret safety.
//! - Standalone four-slot validating function surface:
//!   - `AdmitBlake3BaoSettingsDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; fieldless because pure in-process zero-setting admission invokes zero injected ports or inner family calls).
//!   - `AdmitBlake3BaoSettingsParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; fieldless because this per-identifier concrete package fixes `HashingIdentifier::Blake3Bao` statically, making a wrong-identifier runtime parameter unrepresentable).
//!   - `AdmitBlake3BaoSettingsSuccessReturn { settings: Blake3BaoSettings }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `AdmitBlake3BaoSettingsErrorReturn = Blake3BaoSettingsError`, `AdmitBlake3BaoSettingsReturn = Result<AdmitBlake3BaoSettingsSuccessReturn, AdmitBlake3BaoSettingsErrorReturn>`, and `AdmitBlake3BaoSettingsFn = fn(&AdmitBlake3BaoSettingsDeps, AdmitBlake3BaoSettingsParams, serde_json::Value) -> AdmitBlake3BaoSettingsReturn`.
//!   - `admit_blake3_bao_settings(deps: &AdmitBlake3BaoSettingsDeps, params: AdmitBlake3BaoSettingsParams, payload: serde_json::Value) -> AdmitBlake3BaoSettingsReturn`, emitting secret-free direct `tracing` span and outcome events carrying `HashingIdentifier::Blake3Bao.name()` and outcome metadata (`actual_kind.name()` or `total_unexpected_key_count`) without logging untrusted JSON values.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`Default`) and `build_<type>` builders for `AdmitBlake3BaoSettingsDeps`, `AdmitBlake3BaoSettingsParams`, `Blake3BaoSettings` (constructed via `admit_blake3_bao_settings` over `{}`), and `AdmitBlake3BaoSettingsSuccessReturn`, plus `build_valid_blake3_bao_settings_document() -> serde_json::Value` returning `{}` and `mock_admit_blake3_bao_settings` matching `AdmitBlake3BaoSettingsFn`.
//!   - Deterministic seeded shrinking `proptest` generator `arb_malformed_blake3_bao_settings_document() -> BoxedStrategy<serde_json::Value>` generating all five non-object JSON kinds (`Null`, `Bool`, `Number`, `String`, `Array`) and non-empty JSON objects spanning `1` through past `MAX_UNEXPECTED_KEY_NAMES_REPORTED` keys, empty-string keys, multi-byte UTF-8 keys, keys exceeding `MAX_UNEXPECTED_KEY_NAME_BYTES`, and arbitrary nested JSON values, with shrinking and `FileFailurePersistence::SourceParallel("proptest-regressions")` fixtures replayed ahead of new seeded cases.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/concrete-hashing-blake3-bao/fuzz`:
//!   - Exercises `admit_blake3_bao_settings` over raw untrusted JSON bytes bounded by `MAX_SETTINGS_FUZZ_INPUT_BYTES` (with explicit configured maximum input length and maximum run count or duration) through the public and `test-support` surface alone, seeded from `arb_malformed_blake3_bao_settings_document` and `build_valid_blake3_bao_settings_document` with every reduced failing input persisted as a regression fixture replayed by the unit tests.
//!
//! Branches (`Blake3BaoSettingsJsonKind::name`):
//! - `BRANCH-JSON-KIND-NAME`: Condition: `self` is any closed variant of `Blake3BaoSettingsJsonKind` (`Null`, `Bool`, `Number`, `String`, or `Array`).
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase `&'static str` spelling (`"null"`, `"bool"`, `"number"`, `"string"`, or `"array"`).
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`Blake3BaoSettings::member_identifier`):
//! - `BRANCH-SETTINGS-MEMBER-IDENTIFIER`: Condition: receiver is any admitted `Blake3BaoSettings` value.
//!   Decision: reads the private fixed `member_identifier` field.
//!   Dependency: none.
//!   Outcome: returns `HashingIdentifier::Blake3Bao`.
//!
//! Branches (`Blake3BaoSettingsError::member_identifier`):
//! - `BRANCH-SETTINGS-ERROR-MEMBER-IDENTIFIER`: Condition: receiver is either `Blake3BaoSettingsError::NonObjectDocument` or `Blake3BaoSettingsError::UnexpectedSettingsKeys`.
//!   Decision: exhaustive `match` extracts the `member_identifier` field carried by the error variant.
//!   Dependency: none.
//!   Outcome: returns the carried `HashingIdentifier` (`HashingIdentifier::Blake3Bao`).
//!
//! Branches (`admit_blake3_bao_settings`):
//! - `BRANCH-ADMIT-EMPTY-OBJECT`: Condition: `payload` is `serde_json::Value::Object(map)` with `map.is_empty()`.
//!   Decision: confirms the untrusted configuration document is an empty JSON object with zero keys, constructs `Blake3BaoSettings` fixed to `HashingIdentifier::Blake3Bao`, and emits a secret-free `tracing` admission event carrying `HashingIdentifier::Blake3Bao.name()`.
//!   Dependency: none.
//!   Outcome: returns `Ok(AdmitBlake3BaoSettingsSuccessReturn { settings })` where `settings.member_identifier() == HashingIdentifier::Blake3Bao`.
//! - `BRANCH-REFUSE-NON-OBJECT-DOCUMENT`: Condition: `payload` is `serde_json::Value::Null`, `serde_json::Value::Bool(_)`, `serde_json::Value::Number(_)`, `serde_json::Value::String(_)`, or `serde_json::Value::Array(_)`.
//!   Decision: exhaustive `match` maps the non-object `serde_json::Value` variant to its `Blake3BaoSettingsJsonKind` without retaining or formatting the document's value, emits a secret-free `tracing` refusal event carrying `HashingIdentifier::Blake3Bao.name()` and `actual_kind.name()`, and fails closed before the DAG fold.
//!   Dependency: none.
//!   Outcome: returns `Err(Blake3BaoSettingsError::NonObjectDocument { member_identifier: HashingIdentifier::Blake3Bao, actual_kind })`.
//! - `BRANCH-REFUSE-UNEXPECTED-SETTINGS-KEYS`: Condition: `payload` is `serde_json::Value::Object(map)` with `1..=MAX_UNEXPECTED_KEY_NAMES_REPORTED` keys and every key's UTF-8 byte length is at most `MAX_UNEXPECTED_KEY_NAME_BYTES`.
//!   Decision: counts `total_unexpected_key_count = map.len()`, discards all associated JSON values without retaining or formatting them, collects all key names into `reported_unexpected_keys: BTreeSet<String>` in deterministic lexicographical order, emits a secret-free `tracing` refusal event carrying `HashingIdentifier::Blake3Bao.name()` and `total_unexpected_key_count`, and fails closed before the DAG fold.
//!   Dependency: none.
//!   Outcome: returns `Err(Blake3BaoSettingsError::UnexpectedSettingsKeys { member_identifier: HashingIdentifier::Blake3Bao, total_unexpected_key_count, reported_unexpected_keys })` where `reported_unexpected_keys.len() == total_unexpected_key_count`.
//! - `BRANCH-REFUSE-BOUNDED-UNEXPECTED-KEYS`: Condition: `payload` is `serde_json::Value::Object(map)` with more than `MAX_UNEXPECTED_KEY_NAMES_REPORTED` keys, or with at least one key whose UTF-8 byte length exceeds `MAX_UNEXPECTED_KEY_NAME_BYTES`.
//!   Decision: counts `total_unexpected_key_count = map.len()`, discards all associated JSON values without retaining or formatting them, sorts key names lexicographically via an ordered set independently of `serde_json` map-order features, selects up to `MAX_UNEXPECTED_KEY_NAMES_REPORTED` smallest keys, truncates each key exceeding `MAX_UNEXPECTED_KEY_NAME_BYTES` to the longest valid UTF-8 character boundary at or below `MAX_UNEXPECTED_KEY_NAME_BYTES` into `reported_unexpected_keys: BTreeSet<String>`, emits a secret-free `tracing` refusal event carrying `HashingIdentifier::Blake3Bao.name()` and `total_unexpected_key_count`, and fails closed before the DAG fold.
//!   Dependency: none.
//!   Outcome: returns `Err(Blake3BaoSettingsError::UnexpectedSettingsKeys { member_identifier: HashingIdentifier::Blake3Bao, total_unexpected_key_count, reported_unexpected_keys })` where `reported_unexpected_keys.len() <= MAX_UNEXPECTED_KEY_NAMES_REPORTED` and every element's UTF-8 byte length is at most `MAX_UNEXPECTED_KEY_NAME_BYTES`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

use std::collections::BTreeSet;
use std::fmt;

use hashing_port::declaration::HashingIdentifier;

pub use interface::{
    AdmitBlake3BaoSettingsDeps, AdmitBlake3BaoSettingsErrorReturn, AdmitBlake3BaoSettingsFn,
    AdmitBlake3BaoSettingsParams, AdmitBlake3BaoSettingsReturn,
    AdmitBlake3BaoSettingsSuccessReturn, Blake3BaoSettings, Blake3BaoSettingsError,
    Blake3BaoSettingsJsonKind, MAX_SETTINGS_FUZZ_INPUT_BYTES, MAX_UNEXPECTED_KEY_NAME_BYTES,
    MAX_UNEXPECTED_KEY_NAMES_REPORTED,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    AdmitBlake3BaoSettingsDepsOverrides, AdmitBlake3BaoSettingsParamsOverrides,
    AdmitBlake3BaoSettingsSuccessReturnOverrides, Blake3BaoSettingsOverrides,
    arb_malformed_blake3_bao_settings_document, build_admit_blake3_bao_settings_deps,
    build_admit_blake3_bao_settings_params, build_admit_blake3_bao_settings_success_return,
    build_blake3_bao_settings, build_valid_blake3_bao_settings_document,
    mock_admit_blake3_bao_settings,
};

impl Blake3BaoSettingsJsonKind {
    /// Complete ordered list of all closed [`Blake3BaoSettingsJsonKind`] variants in strictly
    /// ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::Null,
        Self::Bool,
        Self::Number,
        Self::String,
        Self::Array,
    ];

    /// Returns the total canonical lowercase spelling for this non-object JSON value kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool => "bool",
            Self::Number => "number",
            Self::String => "string",
            Self::Array => "array",
        }
    }
}

impl Blake3BaoSettings {
    /// Returns the fixed [`HashingIdentifier`] (`HashingIdentifier::Blake3Bao`) proven at
    /// zero-setting boundary admission.
    #[must_use]
    pub const fn member_identifier(&self) -> HashingIdentifier {
        self.member_identifier
    }
}

impl Blake3BaoSettingsError {
    /// Returns the [`HashingIdentifier`] carried by this configuration refusal
    /// (`HashingIdentifier::Blake3Bao`).
    #[must_use]
    pub const fn member_identifier(&self) -> HashingIdentifier {
        match self {
            Self::NonObjectDocument {
                member_identifier, ..
            }
            | Self::UnexpectedSettingsKeys {
                member_identifier, ..
            } => *member_identifier,
        }
    }
}

impl fmt::Display for Blake3BaoSettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonObjectDocument {
                member_identifier,
                actual_kind,
            } => write!(
                f,
                "configuration document for `{}` must be an empty JSON object `{{}}`, got non-object `{}`",
                member_identifier.name(),
                actual_kind.name()
            ),
            Self::UnexpectedSettingsKeys {
                member_identifier,
                total_unexpected_key_count,
                reported_unexpected_keys,
            } => {
                let joined_keys: Vec<&str> = reported_unexpected_keys
                    .iter()
                    .map(String::as_str)
                    .collect();
                write!(
                    f,
                    "configuration document for `{}` refuses unexpected settings keys (total_unexpected_key_count={total_unexpected_key_count}; reported_keys=[{}])",
                    member_identifier.name(),
                    joined_keys.join(", ")
                )
            }
        }
    }
}

impl std::error::Error for Blake3BaoSettingsError {}

fn truncate_key_utf8(key: &str, max_bytes: usize) -> String {
    if key.len() <= max_bytes {
        return key.to_owned();
    }
    let boundary = key.floor_char_boundary(max_bytes);
    key.get(..boundary).unwrap_or("").to_owned()
}

fn refuse_non_object(actual_kind: Blake3BaoSettingsJsonKind) -> AdmitBlake3BaoSettingsReturn {
    tracing::warn!(
        member = HashingIdentifier::Blake3Bao.name(),
        outcome = "refused_non_object",
        actual_kind = actual_kind.name(),
        "refused non-object BLAKE3/Bao settings document"
    );
    Err(Blake3BaoSettingsError::NonObjectDocument {
        member_identifier: HashingIdentifier::Blake3Bao,
        actual_kind,
    })
}

/// Admits an untrusted JSON configuration document for [`HashingIdentifier::Blake3Bao`],
/// accepting only an empty JSON object (`{}`) and refusing any non-object document or unexpected
/// configuration key with a bounded, secret-free [`Blake3BaoSettingsError`].
///
/// # Examples
///
/// ```
/// // Covers: CR-02, BRANCH-ADMIT-EMPTY-OBJECT, BRANCH-REFUSE-NON-OBJECT-DOCUMENT, BRANCH-REFUSE-UNEXPECTED-SETTINGS-KEYS, BRANCH-REFUSE-BOUNDED-UNEXPECTED-KEYS
/// // Contract: admit_blake3_bao_settings admits {}, refuses non-object documents with NonObjectDocument, refuses small extra-key objects with exact sorted keys, and caps wide objects to MAX_UNEXPECTED_KEY_NAMES_REPORTED smallest keys.
/// // Arrange: fieldless deps/params, {}, null, a 1-key object, and a 20-key object exceeding MAX_UNEXPECTED_KEY_NAMES_REPORTED.
/// // Act: invoke admit_blake3_bao_settings on all four payloads.
/// // Assert: {} admits Blake3Bao; null returns NonObjectDocument(Null); 1-key returns exact count 1 and key; 20-key returns count 20 with 16 lexicographically smallest keys.
/// use std::collections::BTreeSet;
/// use concrete_hashing_blake3_bao::settings::{
///     AdmitBlake3BaoSettingsDeps, AdmitBlake3BaoSettingsParams, Blake3BaoSettingsError,
///     Blake3BaoSettingsJsonKind, MAX_UNEXPECTED_KEY_NAMES_REPORTED, admit_blake3_bao_settings,
/// };
/// use hashing_port::declaration::HashingIdentifier;
///
/// // Arrange
/// let deps = AdmitBlake3BaoSettingsDeps {};
/// let params = AdmitBlake3BaoSettingsParams {};
/// let mut wide = serde_json::Map::new();
/// for idx in 0_usize..20_usize {
///     wide.insert(format!("k_{idx:02}"), serde_json::Value::Bool(true));
/// }
///
/// // Act
/// let admitted = admit_blake3_bao_settings(&deps, params, serde_json::json!({}))?;
/// let null_err = admit_blake3_bao_settings(&deps, params, serde_json::Value::Null);
/// let single_err = admit_blake3_bao_settings(&deps, params, serde_json::json!({ "threads": 4 }));
/// let wide_err = admit_blake3_bao_settings(&deps, params, serde_json::Value::Object(wide));
///
/// // Assert
/// assert_eq!(admitted.settings.member_identifier(), HashingIdentifier::Blake3Bao);
/// assert_eq!(
///     null_err,
///     Err(Blake3BaoSettingsError::NonObjectDocument {
///         member_identifier: HashingIdentifier::Blake3Bao,
///         actual_kind: Blake3BaoSettingsJsonKind::Null,
///     })
/// );
/// assert_eq!(
///     single_err,
///     Err(Blake3BaoSettingsError::UnexpectedSettingsKeys {
///         member_identifier: HashingIdentifier::Blake3Bao,
///         total_unexpected_key_count: 1,
///         reported_unexpected_keys: BTreeSet::from([String::from("threads")]),
///     })
/// );
/// let expected_wide_keys: BTreeSet<String> = (0_usize..MAX_UNEXPECTED_KEY_NAMES_REPORTED)
///     .map(|idx| format!("k_{idx:02}"))
///     .collect();
/// assert_eq!(
///     wide_err,
///     Err(Blake3BaoSettingsError::UnexpectedSettingsKeys {
///         member_identifier: HashingIdentifier::Blake3Bao,
///         total_unexpected_key_count: 20,
///         reported_unexpected_keys: expected_wide_keys,
///     })
/// );
/// # Ok::<(), Blake3BaoSettingsError>(())
/// ```
pub fn admit_blake3_bao_settings(
    deps: &AdmitBlake3BaoSettingsDeps,
    params: AdmitBlake3BaoSettingsParams,
    payload: serde_json::Value,
) -> AdmitBlake3BaoSettingsReturn {
    let AdmitBlake3BaoSettingsDeps {} = *deps;
    let AdmitBlake3BaoSettingsParams {} = params;
    let span = tracing::debug_span!(
        "admit_blake3_bao_settings",
        member = HashingIdentifier::Blake3Bao.name()
    );
    let _entered = span.enter();

    match payload {
        serde_json::Value::Null => refuse_non_object(Blake3BaoSettingsJsonKind::Null),
        serde_json::Value::Bool(_) => refuse_non_object(Blake3BaoSettingsJsonKind::Bool),
        serde_json::Value::Number(_) => refuse_non_object(Blake3BaoSettingsJsonKind::Number),
        serde_json::Value::String(raw) => {
            drop(raw);
            refuse_non_object(Blake3BaoSettingsJsonKind::String)
        }
        serde_json::Value::Array(items) => {
            drop(items);
            refuse_non_object(Blake3BaoSettingsJsonKind::Array)
        }
        serde_json::Value::Object(map) => {
            if map.is_empty() {
                tracing::debug!(
                    member = HashingIdentifier::Blake3Bao.name(),
                    outcome = "admitted",
                    "admitted empty BLAKE3/Bao settings document"
                );
                return Ok(AdmitBlake3BaoSettingsSuccessReturn {
                    settings: Blake3BaoSettings {
                        member_identifier: HashingIdentifier::Blake3Bao,
                    },
                });
            }

            let total_unexpected_key_count = map.len();
            let mut smallest_keys: BTreeSet<&str> = BTreeSet::new();
            for key in map.keys() {
                let key_str = key.as_str();
                if smallest_keys.len() < MAX_UNEXPECTED_KEY_NAMES_REPORTED {
                    smallest_keys.insert(key_str);
                } else if let Some(&largest_retained) = smallest_keys.last()
                    && key_str < largest_retained
                {
                    let _evicted = smallest_keys.pop_last();
                    smallest_keys.insert(key_str);
                }
            }
            let reported_unexpected_keys: BTreeSet<String> = smallest_keys
                .into_iter()
                .map(|key| truncate_key_utf8(key, MAX_UNEXPECTED_KEY_NAME_BYTES))
                .collect();
            drop(map);

            tracing::warn!(
                member = HashingIdentifier::Blake3Bao.name(),
                outcome = "refused_unexpected_keys",
                total_unexpected_key_count,
                reported_unexpected_key_count = reported_unexpected_keys.len(),
                "refused BLAKE3/Bao settings document with unexpected keys"
            );

            Err(Blake3BaoSettingsError::UnexpectedSettingsKeys {
                member_identifier: HashingIdentifier::Blake3Bao,
                total_unexpected_key_count,
                reported_unexpected_keys,
            })
        }
    }
}
