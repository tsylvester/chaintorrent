//! Zero-setting configuration admission refusing extra configuration keys for the `CT-MERKLE-512-4K-V1` member over [`hashing_port::declaration`].
//!
//! This leaf configuration-intake folder sits at the bottom of `concrete-hashing-ct-merkle` with zero sibling-folder or process-boundary dependencies and binds the package's pre-fold settings admission and post-fold constructor token to `HashingIdentifier::CtMerkle` (`"ct_merkle"`) from [`hashing_port::declaration`].
//! Rationale: every cryptographic and structural parameter of `CT-MERKLE-512-4K-V1` — `4 KiB` leaf granularity, `64`-byte `cSHAKE256-512` chaining and root width, `3.125%` outboard geometry, `u64le(i)` leaf-index binding, `u64le(total_len)` root-node length binding, `0`-byte root-leaf verification, Option C1 `Public`, `Keyed`, and `Absent` plaintext-root disclosure modes, and `SHAKE256` extendable-output derivation — is protocol-fixed by the deployment specification and hashing form descriptors rather than operational configuration, so the member declares zero configurable settings, never heals `null` or scalar inputs into `{}`, and refuses any non-object JSON document or any extra configuration key as a distinct pre-run configuration refusal ahead of declaration folding and post-fold concrete construction.
//!
//! Requirements:
//! - `CR-02`
//!
//! Architectural surface and owned types:
//! - Constants:
//!   - `CT_MERKLE_MEMBER_IDENTIFIER` (`HashingIdentifier::CtMerkle`, canonical spelling `"ct_merkle"` from [`hashing_port::declaration`], shared by sibling `concrete-hashing-ct-merkle` folders).
//!   - `MAX_REPORTED_UNEXPECTED_SETTING_KEYS` (`16_usize`, bounding the deterministic `BTreeSet<String>` of unexpected key names retained on `CtMerkleSettingsConfigurationRefusal::UnexpectedConfigurationKeys` while `total_unexpected_key_count` reports the exact rejected key count; rationale: bounds error memory retention against arbitrarily wide untrusted `serde_json::Value::Object` maps without truncating or altering retained key spellings).
//! - Closed non-object JSON value-kind identifier and boundary-spelling refusal:
//!   - `CtMerkleNonObjectJsonKind` (`Null`, `Bool`, `Number`, `String`, `Array`; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting `Object` so non-object refusals make an object kind unrepresentable by type), exposing `ALL: [Self; 5]` in strictly ascending `Ord` order, total canonical spelling `name(self) -> &'static str` (`"null"`, `"bool"`, `"number"`, `"string"`, `"array"`), `try_from_name(name: &str) -> CtMerkleNonObjectJsonKindAdmitReturn`, and `TryFrom<&str, Error = CtMerkleJsonKindNameError>`.
//!   - `CtMerkleJsonKindNameErrorConstructorParams { pub unrecognized_name: String }` (`Clone`, `Debug`, `PartialEq`, `Eq`), `CtMerkleJsonKindNameError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`) holding private `unrecognized_name: String`, constructed via `CtMerkleJsonKindNameError::new(params: CtMerkleJsonKindNameErrorConstructorParams) -> Self` and exposing `unrecognized_name(&self) -> &str`, and `CtMerkleNonObjectJsonKindAdmitReturn = Result<CtMerkleNonObjectJsonKind, CtMerkleJsonKindNameError>`.
//! - Sealed zero-setting operational configuration token (implementing zero `Default` trait in production code):
//!   - `CtMerkleSettingsConstructorParams { pub raw_settings: serde_json::Value }` (`Clone`, `Debug`, `PartialEq`, `Eq`) and `CtMerkleSettingsTryNewReturn = Result<CtMerkleSettings, CtMerkleSettingsConfigurationRefusal>`.
//!   - `CtMerkleSettings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding private `member_identifier: HashingIdentifier` fixed to `CT_MERKLE_MEMBER_IDENTIFIER`, constructed exclusively via `CtMerkleSettings::try_new(params: CtMerkleSettingsConstructorParams) -> CtMerkleSettingsTryNewReturn` so post-fold concrete construction holds proof of zero-setting boundary admission, and exposing `member_identifier(&self) -> HashingIdentifier`.
//! - Secret-free distinct pre-run configuration refusal (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, distinct from `HashingError`, runtime member value refusals, pre-fold service-declaration refusals, and DAG fold composition refusals, with zero shared prefix or suffix across variants):
//!   - `CtMerkleSettingsConfigurationRefusal`:
//!     - `MemberIdentifierMismatch { expected: HashingIdentifier, actual: HashingIdentifier }` when `AdmitCtMerkleSettingsParams::member_identifier` does not equal `CT_MERKLE_MEMBER_IDENTIFIER`.
//!     - `NonObjectDocument { actual_kind: CtMerkleNonObjectJsonKind }` when the untrusted settings document is `null`, a boolean, a number, a string, or an array rather than `{}` (rationale: records only the closed `CtMerkleNonObjectJsonKind` identifier and drops the raw payload so misconfigured secret values never enter error or diagnostic state).
//!     - `UnexpectedConfigurationKeys { total_unexpected_key_count: usize, unexpected_keys: BTreeSet<String> }` when the untrusted settings JSON object contains one or more keys (`total_unexpected_key_count >= 1`), retaining the lexicographically smallest `min(total_unexpected_key_count, MAX_REPORTED_UNEXPECTED_SETTING_KEYS)` key names in `unexpected_keys` invariant to JSON key insertion order while dropping all property values uninspected so misconfigured secrets are never retained or formatted.
//!     - Exposes `member_identifier(&self) -> HashingIdentifier` returning `CT_MERKLE_MEMBER_IDENTIFIER`.
//! - Primary four-slot validating admission function:
//!   - `AdmitCtMerkleSettingsDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless collaborator struct holding zero port handles under least authority), `AdmitCtMerkleSettingsParams { pub member_identifier: HashingIdentifier }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `AdmitCtMerkleSettingsSuccessReturn { pub settings: CtMerkleSettings }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `AdmitCtMerkleSettingsReturn = Result<AdmitCtMerkleSettingsSuccessReturn, CtMerkleSettingsConfigurationRefusal>`, and `AdmitCtMerkleSettingsFn = fn(&AdmitCtMerkleSettingsDeps, AdmitCtMerkleSettingsParams, serde_json::Value) -> AdmitCtMerkleSettingsReturn`.
//!   - `admit_ct_merkle_settings(deps: &AdmitCtMerkleSettingsDeps, params: AdmitCtMerkleSettingsParams, payload: serde_json::Value) -> AdmitCtMerkleSettingsReturn`, executing inside a structured `tracing` span carrying `member = CT_MERKLE_MEMBER_IDENTIFIER.name()`, enforcing `params.member_identifier == CT_MERKLE_MEMBER_IDENTIFIER`, narrowing `payload` via `CtMerkleSettings::try_new`, and emitting secret-free structured `tracing` events carrying only closed identifier spellings or unexpected-key counts.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Builders (`#[derive(Default)]` strictly on `*Overrides` structs): `AdmitCtMerkleSettingsDepsOverrides` + `build_admit_ct_merkle_settings_deps`, `AdmitCtMerkleSettingsParamsOverrides` (`pub member_identifier: Option<HashingIdentifier>`) + `build_admit_ct_merkle_settings_params` (defaulting to `CT_MERKLE_MEMBER_IDENTIFIER`), `CtMerkleSettingsConstructorParamsOverrides` (`pub raw_settings: Option<serde_json::Value>`) + `build_ct_merkle_settings_constructor_params` (defaulting to `{}`) + `build_ct_merkle_settings` (constructing a real `CtMerkleSettings` via `CtMerkleSettings::try_new`), `AdmitCtMerkleSettingsSuccessReturnOverrides` (`pub settings: Option<CtMerkleSettings>`) + `build_admit_ct_merkle_settings_success_return`, and `CtMerkleJsonKindNameErrorConstructorParamsOverrides` (`pub unrecognized_name: Option<String>`) + `build_ct_merkle_json_kind_name_error_constructor_params` + `build_ct_merkle_json_kind_name_error`.
//!   - Untrusted settings-document invalidator: `CtMerkleSettingsConstructorParamsCorruptions` (`#[derive(Default)]`, `pub non_object_value: Option<serde_json::Value>`, `pub extra_keys: Option<BTreeMap<String, serde_json::Value>>`) and `invalidate_ct_merkle_settings_constructor_params(corruptions: CtMerkleSettingsConstructorParamsCorruptions) -> serde_json::Value` (returning `non_object_value` when supplied or serializing `{}` and inserting every `(key, value)` entry from `extra_keys`).
//!   - Standalone function mock: `mock_admit_ct_merkle_settings` implementing `AdmitCtMerkleSettingsFn` with identical signature and zero extra parameters, returning `Ok(build_admit_ct_merkle_settings_success_return(Default::default()))`.
//!   - Shrinking malformed-settings `proptest` generator: `arb_malformed_ct_merkle_settings_json` composing non-object JSON payloads across every `CtMerkleNonObjectJsonKind` variant (`Null`, `Bool`, `Number`, `String`, `Array`) and non-empty JSON objects (`1..=32` keys, including empty-string keys, Unicode keys, nested containers, and key counts above `MAX_REPORTED_UNEXPECTED_SETTING_KEYS`).
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/concrete-hashing-ct-merkle/fuzz` (`CR-02`):
//!   Exercises `admit_ct_merkle_settings`, `CtMerkleSettings::try_new`, and `CtMerkleNonObjectJsonKind::try_from_name` through the public and `test-support` surface alone, seeded from `arb_malformed_ct_merkle_settings_json` with every reduced failing input persisted as a regression fixture replayed by the unit tests.
//!
//! Branches (`CtMerkleNonObjectJsonKind::name`, `try_from_name`, `TryFrom<&str>`, `Ord`, and `CtMerkleJsonKindNameError` `new`, `unrecognized_name`, and `Display`):
//! - `BRANCH-JSON-KIND-SPELLING-AND-ORDER`: Condition: `CtMerkleNonObjectJsonKind::name` is called on any variant of `CtMerkleNonObjectJsonKind`, or closed-set values of `CtMerkleNonObjectJsonKind` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: exhaustive `match` maps `Null`, `Bool`, `Number`, `String`, and `Array` to their distinct canonical spellings (`"null"`, `"bool"`, `"number"`, `"string"`, `"array"`), and derived `Ord` orders variants strictly in `CtMerkleNonObjectJsonKind::ALL` declaration order.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling or `std::cmp::Ordering` with `CtMerkleNonObjectJsonKind::ALL` strictly ascending.
//! - `BRANCH-JSON-KIND-ADMIT-KNOWN-NAME`: Condition: boundary `name` passed to `CtMerkleNonObjectJsonKind::try_from_name` (or `TryFrom<&str>`) matches `variant.name()` for a variant in `CtMerkleNonObjectJsonKind::ALL`.
//!   Decision: compares `name` against `CtMerkleNonObjectJsonKind::name` across `CtMerkleNonObjectJsonKind::ALL`.
//!   Dependency: `CtMerkleNonObjectJsonKind::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-JSON-KIND-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` passed to `CtMerkleNonObjectJsonKind::try_from_name` (or `TryFrom<&str>`) matches no spelling in `CtMerkleNonObjectJsonKind::ALL` (including `"object"` or unrecognized text).
//!   Decision: exhausts `CtMerkleNonObjectJsonKind::ALL` without match and constructs `CtMerkleJsonKindNameError` via `CtMerkleJsonKindNameError::new` (whose `unrecognized_name` accessor and `Display` render the unrecognized spelling).
//!   Dependency: `CtMerkleNonObjectJsonKind::name`, `CtMerkleJsonKindNameError::new`.
//!   Outcome: returns `Err(CtMerkleJsonKindNameError)` with `unrecognized_name()` equal to `name`.
//!
//! Branches (`CtMerkleSettings::try_new`, `member_identifier`, and `Ord`):
//! - `BRANCH-SETTINGS-TRY-NEW-NON-OBJECT-REFUSAL`: Condition: `CtMerkleSettings::try_new` receives `params.raw_settings` matching `serde_json::Value::Null`, `Bool`, `Number`, `String`, or `Array`.
//!   Decision: exhaustive `match` maps the non-object JSON variant onto its narrowed `CtMerkleNonObjectJsonKind` without healing `null` or coercing scalar or array payloads into `{}` and drops the raw `serde_json::Value` payload without retaining or formatting its content.
//!   Dependency: none.
//!   Outcome: returns `Err(CtMerkleSettingsConfigurationRefusal::NonObjectDocument { actual_kind })`.
//! - `BRANCH-SETTINGS-TRY-NEW-EXTRA-KEYS-REFUSAL`: Condition: `CtMerkleSettings::try_new` receives `params.raw_settings` matching `serde_json::Value::Object(map)` with `!map.is_empty()`.
//!   Decision: records `total_unexpected_key_count = map.len()`, retains the lexicographically smallest `min(total_unexpected_key_count, MAX_REPORTED_UNEXPECTED_SETTING_KEYS)` key names by move in a bounded `BTreeSet<String>` invariant to JSON key insertion order, and drops every rejected property `serde_json::Value` uninspected.
//!   Dependency: none.
//!   Outcome: returns `Err(CtMerkleSettingsConfigurationRefusal::UnexpectedConfigurationKeys { total_unexpected_key_count, unexpected_keys })`.
//! - `BRANCH-SETTINGS-TRY-NEW-EMPTY-OBJECT-ADMITTED`: Condition: `CtMerkleSettings::try_new` receives `params.raw_settings` matching `serde_json::Value::Object(map)` with `map.is_empty()`.
//!   Decision: admits the zero-setting configuration document and constructs `CtMerkleSettings` sealing `member_identifier: CT_MERKLE_MEMBER_IDENTIFIER` (`HashingIdentifier::CtMerkle`, ordered deterministically by derived `Ord`).
//!   Dependency: none.
//!   Outcome: returns `Ok(CtMerkleSettings)` whose `member_identifier()` returns `HashingIdentifier::CtMerkle`.
//!
//! Branches (`admit_ct_merkle_settings`):
//! - `BRANCH-ADMIT-SETTINGS-MEMBER-MISMATCH`: Condition: `params.member_identifier != CT_MERKLE_MEMBER_IDENTIFIER` (such as `HashingIdentifier::Blake3Bao`).
//!   Decision: enters the `admit_ct_merkle_settings` `tracing` span carrying `member = CT_MERKLE_MEMBER_IDENTIFIER.name()`, refuses the mismatched member identifier ahead of JSON inspection while dropping `payload` uninspected, and emits a secret-free structured refusal event carrying expected and actual canonical `HashingIdentifier::name` spellings.
//!   Dependency: `HashingIdentifier::name`.
//!   Outcome: returns `Err(CtMerkleSettingsConfigurationRefusal::MemberIdentifierMismatch { expected: CT_MERKLE_MEMBER_IDENTIFIER, actual: params.member_identifier })`.
//! - `BRANCH-ADMIT-SETTINGS-NON-OBJECT-REFUSAL`: Condition: `params.member_identifier == CT_MERKLE_MEMBER_IDENTIFIER` and `payload` is a non-object `serde_json::Value` (`Null`, `Bool`, `Number`, `String`, or `Array`).
//!   Decision: enters the `admit_ct_merkle_settings` `tracing` span carrying `member = CT_MERKLE_MEMBER_IDENTIFIER.name()`, delegates `payload` validation to `CtMerkleSettings::try_new`, emits a secret-free structured refusal event carrying `actual_kind.name()`, and surfaces the distinct pre-run configuration refusal unchanged.
//!   Dependency: `CtMerkleSettings::try_new`, `HashingIdentifier::name`, `CtMerkleNonObjectJsonKind::name`.
//!   Outcome: returns `Err(CtMerkleSettingsConfigurationRefusal::NonObjectDocument { actual_kind })`.
//! - `BRANCH-ADMIT-SETTINGS-EXTRA-KEYS-REFUSAL`: Condition: `params.member_identifier == CT_MERKLE_MEMBER_IDENTIFIER` and `payload` is a non-empty `serde_json::Value::Object`.
//!   Decision: enters the `admit_ct_merkle_settings` `tracing` span carrying `member = CT_MERKLE_MEMBER_IDENTIFIER.name()`, delegates `payload` validation to `CtMerkleSettings::try_new`, emits a secret-free structured refusal event carrying `total_unexpected_key_count` without raw property values, and surfaces the distinct pre-run configuration refusal unchanged.
//!   Dependency: `CtMerkleSettings::try_new`, `HashingIdentifier::name`.
//!   Outcome: returns `Err(CtMerkleSettingsConfigurationRefusal::UnexpectedConfigurationKeys { total_unexpected_key_count, unexpected_keys })`.
//! - `BRANCH-ADMIT-SETTINGS-EMPTY-OBJECT-SUCCESS`: Condition: `params.member_identifier == CT_MERKLE_MEMBER_IDENTIFIER` and `payload` is an empty `serde_json::Value::Object` (`{}`).
//!   Decision: enters the `admit_ct_merkle_settings` `tracing` span carrying `member = CT_MERKLE_MEMBER_IDENTIFIER.name()`, delegates `payload` validation to `CtMerkleSettings::try_new`, emits a structured admission event for `CT_MERKLE_MEMBER_IDENTIFIER.name()`, and wraps the validated `CtMerkleSettings` in `AdmitCtMerkleSettingsSuccessReturn`.
//!   Dependency: `CtMerkleSettings::try_new`, `HashingIdentifier::name`.
//!   Outcome: returns `Ok(AdmitCtMerkleSettingsSuccessReturn { settings })` with `settings.member_identifier() == HashingIdentifier::CtMerkle`.
//!
//! Branches (`CtMerkleSettingsConfigurationRefusal::member_identifier` and `std::fmt::Display`):
//! - `BRANCH-REFUSAL-DISPLAY-AND-MEMBER-IDENTIFIER`: Condition: `CtMerkleSettingsConfigurationRefusal::member_identifier` or `std::fmt::Display::fmt` is invoked on `MemberIdentifierMismatch`, `NonObjectDocument`, or `UnexpectedConfigurationKeys`.
//!   Decision: `member_identifier` returns `CT_MERKLE_MEMBER_IDENTIFIER`, and exhaustive `match` in `Display::fmt` renders canonical `HashingIdentifier::name` spellings, `CtMerkleNonObjectJsonKind::name` spellings, or `total_unexpected_key_count` and comma-joined `unexpected_keys` in deterministic `BTreeSet` order with zero raw JSON property values.
//!   Dependency: `HashingIdentifier::name`, `CtMerkleNonObjectJsonKind::name`, `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `HashingIdentifier::CtMerkle` or writes a deterministic secret-free diagnostic message and returns `std::fmt::Result`.

use std::collections::BTreeSet;
use std::fmt;

use hashing_port::declaration::HashingIdentifier;

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admit_and_refusal;

pub use self::interface::{
    AdmitCtMerkleSettingsDeps, AdmitCtMerkleSettingsFn, AdmitCtMerkleSettingsParams,
    AdmitCtMerkleSettingsReturn, AdmitCtMerkleSettingsSuccessReturn, CT_MERKLE_MEMBER_IDENTIFIER,
    CtMerkleJsonKindNameError, CtMerkleJsonKindNameErrorConstructorParams,
    CtMerkleNonObjectJsonKind, CtMerkleNonObjectJsonKindAdmitReturn, CtMerkleSettings,
    CtMerkleSettingsConfigurationRefusal, CtMerkleSettingsConstructorParams,
    CtMerkleSettingsTryNewReturn, MAX_REPORTED_UNEXPECTED_SETTING_KEYS,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AdmitCtMerkleSettingsDepsOverrides, AdmitCtMerkleSettingsParamsOverrides,
    AdmitCtMerkleSettingsSuccessReturnOverrides,
    CtMerkleJsonKindNameErrorConstructorParamsOverrides,
    CtMerkleSettingsConstructorParamsCorruptions, CtMerkleSettingsConstructorParamsOverrides,
    arb_malformed_ct_merkle_settings_json, build_admit_ct_merkle_settings_deps,
    build_admit_ct_merkle_settings_params, build_admit_ct_merkle_settings_success_return,
    build_ct_merkle_json_kind_name_error, build_ct_merkle_json_kind_name_error_constructor_params,
    build_ct_merkle_settings, build_ct_merkle_settings_constructor_params,
    invalidate_ct_merkle_settings_constructor_params, mock_admit_ct_merkle_settings,
};

impl CtMerkleNonObjectJsonKind {
    /// Complete ordered list of all closed [`CtMerkleNonObjectJsonKind`] variants in strictly ascending `Ord`
    /// order.
    pub const ALL: [Self; 5] = [
        Self::Null,
        Self::Bool,
        Self::Number,
        Self::String,
        Self::Array,
    ];

    /// Returns the total canonical snake-case spelling for this non-object JSON value kind.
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

    /// Admits boundary text into [`CtMerkleNonObjectJsonKind`] by comparing against [`Self::ALL`].
    pub fn try_from_name(name: &str) -> CtMerkleNonObjectJsonKindAdmitReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(CtMerkleJsonKindNameError::new(
            CtMerkleJsonKindNameErrorConstructorParams {
                unrecognized_name: name.to_owned(),
            },
        ))
    }
}

impl TryFrom<&str> for CtMerkleNonObjectJsonKind {
    type Error = CtMerkleJsonKindNameError;

    fn try_from(value: &str) -> CtMerkleNonObjectJsonKindAdmitReturn {
        Self::try_from_name(value)
    }
}

impl CtMerkleJsonKindNameError {
    /// Constructs a [`CtMerkleJsonKindNameError`] recording the unrecognized boundary spelling.
    #[must_use]
    pub fn new(params: CtMerkleJsonKindNameErrorConstructorParams) -> Self {
        Self {
            unrecognized_name: params.unrecognized_name,
        }
    }

    /// Returns the unrecognized boundary spelling that matched no [`CtMerkleNonObjectJsonKind`] variant.
    #[must_use]
    pub fn unrecognized_name(&self) -> &str {
        &self.unrecognized_name
    }
}

impl fmt::Display for CtMerkleJsonKindNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unrecognized CT-Merkle non-object JSON kind `{}`",
            self.unrecognized_name
        )
    }
}

impl std::error::Error for CtMerkleJsonKindNameError {}

impl CtMerkleSettings {
    /// Validates that `params.raw_settings` is an empty JSON object (`{}`) with zero configuration keys and
    /// constructs the sealed [`CtMerkleSettings`] token.
    pub fn try_new(params: CtMerkleSettingsConstructorParams) -> CtMerkleSettingsTryNewReturn {
        match params.raw_settings {
            serde_json::Value::Null => {
                Err(CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
                    actual_kind: CtMerkleNonObjectJsonKind::Null,
                })
            }
            serde_json::Value::Bool(_) => {
                Err(CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
                    actual_kind: CtMerkleNonObjectJsonKind::Bool,
                })
            }
            serde_json::Value::Number(_) => {
                Err(CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
                    actual_kind: CtMerkleNonObjectJsonKind::Number,
                })
            }
            serde_json::Value::String(raw) => {
                drop(raw);
                Err(CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
                    actual_kind: CtMerkleNonObjectJsonKind::String,
                })
            }
            serde_json::Value::Array(items) => {
                drop(items);
                Err(CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
                    actual_kind: CtMerkleNonObjectJsonKind::Array,
                })
            }
            serde_json::Value::Object(map) => {
                if map.is_empty() {
                    return Ok(Self {
                        member_identifier: CT_MERKLE_MEMBER_IDENTIFIER,
                    });
                }
                let total_unexpected_key_count = map.len();
                let mut unexpected_keys = BTreeSet::new();
                for (key, value) in map {
                    drop(value);
                    if unexpected_keys.len() < MAX_REPORTED_UNEXPECTED_SETTING_KEYS {
                        unexpected_keys.insert(key);
                    } else if let Some(largest_retained) = unexpected_keys.last()
                        && key.as_str() < largest_retained.as_str()
                    {
                        let _evicted = unexpected_keys.pop_last();
                        unexpected_keys.insert(key);
                    }
                }
                Err(
                    CtMerkleSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
                        total_unexpected_key_count,
                        unexpected_keys,
                    },
                )
            }
        }
    }

    /// Returns the sealed [`HashingIdentifier`] (`HashingIdentifier::CtMerkle`) proven at boundary admission.
    #[must_use]
    pub const fn member_identifier(&self) -> HashingIdentifier {
        self.member_identifier
    }
}

impl CtMerkleSettingsConfigurationRefusal {
    /// Returns [`CT_MERKLE_MEMBER_IDENTIFIER`] (`HashingIdentifier::CtMerkle`) for this settings refusal.
    #[must_use]
    pub const fn member_identifier(&self) -> HashingIdentifier {
        match self {
            Self::MemberIdentifierMismatch { .. }
            | Self::NonObjectDocument { .. }
            | Self::UnexpectedConfigurationKeys { .. } => CT_MERKLE_MEMBER_IDENTIFIER,
        }
    }
}

impl fmt::Display for CtMerkleSettingsConfigurationRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MemberIdentifierMismatch { expected, actual } => write!(
                f,
                "CT-Merkle settings member identifier mismatch: expected `{}`, got `{}`",
                expected.name(),
                actual.name()
            ),
            Self::NonObjectDocument { actual_kind } => write!(
                f,
                "CT-Merkle settings document must be an empty JSON object `{{}}`, got non-object `{}`",
                actual_kind.name()
            ),
            Self::UnexpectedConfigurationKeys {
                total_unexpected_key_count,
                unexpected_keys,
            } => {
                let joined_keys: Vec<&str> = unexpected_keys.iter().map(String::as_str).collect();
                write!(
                    f,
                    "CT-Merkle settings refuses extra configuration keys (total unexpected key count: {total_unexpected_key_count}; keys: [{}])",
                    joined_keys.join(", ")
                )
            }
        }
    }
}

impl std::error::Error for CtMerkleSettingsConfigurationRefusal {}

/// Validates pre-fold zero-setting configuration admission for `CT-MERKLE-512-4K-V1` over
/// [`hashing_port::declaration`].
///
/// # Examples
///
/// ```
/// // Covers: CR-02, BRANCH-ADMIT-SETTINGS-EMPTY-OBJECT-SUCCESS, BRANCH-ADMIT-SETTINGS-MEMBER-MISMATCH, BRANCH-ADMIT-SETTINGS-NON-OBJECT-REFUSAL, BRANCH-ADMIT-SETTINGS-EXTRA-KEYS-REFUSAL
/// // Contract: admit_ct_merkle_settings admits {} for HashingIdentifier::CtMerkle and refuses mismatched member identifiers, non-object JSON documents, and extra configuration keys.
/// // Arrange: fieldless AdmitCtMerkleSettingsDeps, CtMerkle and Blake3Bao params, empty object {}, string scalar, and extra-key object payloads.
/// // Act: invoke admit_ct_merkle_settings across all four inputs.
/// // Assert: {} succeeds with HashingIdentifier::CtMerkle while mismatch, non-object, and extra-key inputs return their distinct configuration refusals.
/// use std::collections::BTreeSet;
/// use concrete_hashing_ct_merkle::settings::{
///     AdmitCtMerkleSettingsDeps, AdmitCtMerkleSettingsParams, CT_MERKLE_MEMBER_IDENTIFIER,
///     CtMerkleNonObjectJsonKind, CtMerkleSettingsConfigurationRefusal,
///     admit_ct_merkle_settings,
/// };
/// use hashing_port::declaration::HashingIdentifier;
///
/// // Arrange
/// let deps = AdmitCtMerkleSettingsDeps {};
/// let ct_params = AdmitCtMerkleSettingsParams {
///     member_identifier: CT_MERKLE_MEMBER_IDENTIFIER,
/// };
/// let wrong_params = AdmitCtMerkleSettingsParams {
///     member_identifier: HashingIdentifier::Blake3Bao,
/// };
///
/// // Act
/// let admitted = admit_ct_merkle_settings(&deps, ct_params, serde_json::json!({}))?;
/// let mismatch = admit_ct_merkle_settings(&deps, wrong_params, serde_json::json!({}));
/// let non_object = admit_ct_merkle_settings(&deps, ct_params, serde_json::json!("not-an-object"));
/// let extra_keys = admit_ct_merkle_settings(&deps, ct_params, serde_json::json!({ "threads": 4 }));
///
/// // Assert
/// assert_eq!(admitted.settings.member_identifier(), HashingIdentifier::CtMerkle);
/// assert_eq!(
///     mismatch,
///     Err(CtMerkleSettingsConfigurationRefusal::MemberIdentifierMismatch {
///         expected: HashingIdentifier::CtMerkle,
///         actual: HashingIdentifier::Blake3Bao,
///     })
/// );
/// assert_eq!(
///     non_object,
///     Err(CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
///         actual_kind: CtMerkleNonObjectJsonKind::String,
///     })
/// );
/// assert_eq!(
///     extra_keys,
///     Err(CtMerkleSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
///         total_unexpected_key_count: 1,
///         unexpected_keys: BTreeSet::from([String::from("threads")]),
///     })
/// );
/// # Ok::<(), CtMerkleSettingsConfigurationRefusal>(())
/// ```
pub fn admit_ct_merkle_settings(
    deps: &AdmitCtMerkleSettingsDeps,
    params: AdmitCtMerkleSettingsParams,
    payload: serde_json::Value,
) -> AdmitCtMerkleSettingsReturn {
    let _deps = deps;
    let span = tracing::info_span!(
        "admit_ct_merkle_settings",
        member = CT_MERKLE_MEMBER_IDENTIFIER.name(),
    );
    let _entered = span.enter();

    if params.member_identifier != CT_MERKLE_MEMBER_IDENTIFIER {
        drop(payload);
        tracing::warn!(
            expected_member = CT_MERKLE_MEMBER_IDENTIFIER.name(),
            actual_member = params.member_identifier.name(),
            "refused CT-Merkle settings admission due to member identifier mismatch"
        );
        return Err(
            CtMerkleSettingsConfigurationRefusal::MemberIdentifierMismatch {
                expected: CT_MERKLE_MEMBER_IDENTIFIER,
                actual: params.member_identifier,
            },
        );
    }

    match CtMerkleSettings::try_new(CtMerkleSettingsConstructorParams {
        raw_settings: payload,
    }) {
        Ok(settings) => {
            tracing::info!(
                member = CT_MERKLE_MEMBER_IDENTIFIER.name(),
                "admitted zero-setting CT-Merkle configuration"
            );
            Ok(AdmitCtMerkleSettingsSuccessReturn { settings })
        }
        Err(refusal) => {
            match &refusal {
                CtMerkleSettingsConfigurationRefusal::NonObjectDocument { actual_kind } => {
                    tracing::warn!(
                        member = CT_MERKLE_MEMBER_IDENTIFIER.name(),
                        actual_kind = actual_kind.name(),
                        "refused non-object CT-Merkle settings document"
                    );
                }
                CtMerkleSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
                    total_unexpected_key_count,
                    ..
                } => {
                    tracing::warn!(
                        member = CT_MERKLE_MEMBER_IDENTIFIER.name(),
                        total_unexpected_key_count = *total_unexpected_key_count,
                        "refused CT-Merkle settings document with unexpected configuration keys"
                    );
                }
                CtMerkleSettingsConfigurationRefusal::MemberIdentifierMismatch {
                    expected,
                    actual,
                } => {
                    tracing::warn!(
                        expected_member = expected.name(),
                        actual_member = actual.name(),
                        "refused CT-Merkle settings admission due to member identifier mismatch"
                    );
                }
            }
            Err(refusal)
        }
    }
}
