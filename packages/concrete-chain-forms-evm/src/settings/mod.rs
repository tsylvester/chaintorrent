//! Strict zero-setting configuration admission refusing extra configuration keys for Stage-1 `Base` EVM chain forms over [`chain_forms_port::declaration`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! This leaf concrete folder narrows untrusted pre-fold `serde_json::Value` configuration documents for `ChainFormsIdentifier::Evm` (`EvmWords256` layout, `20`-byte `EvmBytes20` principal addressing, `eip155:<chain_id>` explicit-`IntentNonce` intents, and EVM delivery/PoP transcripts) from [`chain_forms_port::declaration`].
//! Pure in-process Stage-1 `Base` EVM chain-forms transforms expose zero operational settings, so only an empty JSON object (`{}`) targeted at `ChainFormsIdentifier::Evm` is admitted; any non-`Evm` member routing, non-object JSON value (including `null`, preventing hidden production defaults), or JSON object carrying one or more keys fails closed with a distinct pre-fold configuration refusal separate from family runtime errors, composition refusals, and service-declaration refusals.
//!
//! Requirements:
//! - `CR-09`
//! - `LC-13`
//!
//! Architectural surface and owned types:
//! - Refusal diagnostic bounds constants: `MAX_REPORTED_UNEXPECTED_KEYS: usize` (`16`) and `MAX_REPORTED_KEY_BYTES: usize` (`128`), bounding unexpected-key collection to `O(1)` memory regardless of adversarial JSON key counts or key lengths while never recursing into or retaining JSON property values (preventing stack exhaustion on deeply nested untrusted payloads and preventing accidental secrets placed in extraneous keys from entering errors or telemetry).
//! - Closed classification enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` order and exhaustive total `const fn name(self) -> &'static str` with distinct lowercase snake-case spellings and zero shared prefix or suffix across variants:
//!   - `NonObjectJsonKind`: `Null`, `Bool`, `Number`, `String`, `Array` (`ALL` of length `5`; spellings `"null"`, `"bool"`, `"number"`, `"string"`, `"array"`), excluding JSON objects so a `NonObjectDocument` refusal can never represent an object.
//!   - `EvmChainFormsSettingsRefusalKind`: `MemberMismatch`, `NonObjectDocument`, `UnexpectedKeys` (`ALL` of length `3`; spellings `"member_mismatch"`, `"non_object_document"`, `"unexpected_keys"`), classifying pre-fold configuration refusals for structured `tracing` events without relying on `Debug` or `Display` text.
//! - Owned admitted zero-setting value `EvmChainFormsSettings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) with private fields fixing `ChainFormsIdentifier::Evm` and `ChainWordLayout::EvmWords256` from [`chain_forms_port::declaration`] and holding zero operational knobs, zero hidden defaults, and zero concrete I/O or vendor types:
//!   - Infallible constructor `EvmChainFormsSettings::new(params: EvmChainFormsSettingsConstructorParams) -> Self` taking fieldless typed `EvmChainFormsSettingsConstructorParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), constructing the single admitted Stage-1 `Base` EVM zero-setting inhabitant with zero runtime checks, `unwrap`, `expect`, or `panic!`.
//!   - Pure projections `const fn member_identifier(self) -> ChainFormsIdentifier` (`ChainFormsIdentifier::Evm`) and `const fn word_layout(self) -> ChainWordLayout` (`ChainWordLayout::EvmWords256`).
//! - Distinct pre-fold configuration refusal `EvmChainFormsSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc` handles and zero raw secret bytes, carrying zero dependency on `chain-forms-port/error` because pre-fold configuration refusals are separate from family runtime errors):
//!   - `MemberMismatch { actual: ChainFormsIdentifier }` (carrying the routed non-`Evm` identifier while `expected_member(&self)` returns `ChainFormsIdentifier::Evm`, making a non-`Evm` expected identifier unrepresentable).
//!   - `NonObjectDocument { actual_kind: NonObjectJsonKind }` (making an object discriminant unrepresentable).
//!   - `UnexpectedKeys { reported_keys: BTreeSet<String>, total_key_count: NonZeroUsize, truncated_key_names: bool }` (making zero unexpected keys unrepresentable via `NonZeroUsize`, storing up to `MAX_REPORTED_UNEXPECTED_KEYS` lexicographically smallest distinct top-level key names truncated at `MAX_REPORTED_KEY_BYTES` on a valid UTF-8 character boundary so key selection stays deterministic even under `serde_json/preserve_order` feature unification, and never storing JSON property values).
//!   - Accessors `const fn kind(&self) -> EvmChainFormsSettingsRefusalKind` and `const fn expected_member(&self) -> ChainFormsIdentifier` (`ChainFormsIdentifier::Evm`).
//! - Validating standalone four-slot settings admission entrypoint:
//!   - `EvmChainFormsSettingsDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) — fieldless dependency struct supplying the four-slot `deps` slot while holding zero collaborators because pure in-process zero-setting admission invokes no port or inner family call.
//!   - `EvmChainFormsSettingsParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) carrying `expected_member: ChainFormsIdentifier` from [`chain_forms_port::declaration`] to fail closed at the routing boundary if a composition root routes a non-`Evm` member into Stage-1 `Base` EVM settings admission.
//!   - Named two-arm return alias `EvmChainFormsSettingsReturn = Result<EvmChainFormsSettings, EvmChainFormsSettingsError>` and named function type `AdmitEvmChainFormsSettingsFn = fn(&EvmChainFormsSettingsDeps, EvmChainFormsSettingsParams, serde_json::Value) -> EvmChainFormsSettingsReturn`.
//!   - Standalone function `admit_evm_chain_forms_settings(deps: &EvmChainFormsSettingsDeps, params: EvmChainFormsSettingsParams, payload: serde_json::Value) -> EvmChainFormsSettingsReturn`, emitting secret-free direct `tracing` span and outcome events naming `ChainFormsIdentifier::name` and `EvmChainFormsSettingsRefusalKind::name`.
//! - Test-support and fuzzing surface behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `Option`-override builders (`EvmChainFormsSettingsDepsOverrides`, `build_evm_chain_forms_settings_deps`, `EvmChainFormsSettingsParamsOverrides`, `build_evm_chain_forms_settings_params`, `EvmChainFormsSettingsConstructorParamsOverrides`, `build_evm_chain_forms_settings_constructor_params`, `EvmChainFormsSettingsOverrides`, `build_evm_chain_forms_settings`, and `build_valid_evm_chain_forms_settings_document`), untrusted-document invalidator (`EvmChainFormsSettingsDocumentCorruptions`, `invalidate_evm_chain_forms_settings_document`), and standalone function mock (`mock_admit_evm_chain_forms_settings`).
//!   - `proptest` deterministic seeded malformed-settings generator `malformed_evm_chain_forms_settings_strategy` (`MalformedEvmChainFormsSettingsStrategy`) covering all `5` `NonObjectJsonKind` variants and non-empty JSON objects across `1..=MAX_REPORTED_UNEXPECTED_KEYS + 8` keys (including empty keys, multi-byte UTF-8 keys exceeding `MAX_REPORTED_KEY_BYTES`, and nested JSON values), with automatic shrinking and persisted regression fixtures (`EvmChainFormsSettingsRegressionCase`, `EvmChainFormsSettingsRegressionCaseOverrides`, `build_evm_chain_forms_settings_regression_case`, `persisted_evm_chain_forms_settings_regression_cases`) replayed before seeded cases.
//!   - Four-slot conformance runner `run_evm_chain_forms_settings_conformance` (`RunEvmChainFormsSettingsConformanceFn`, `EvmChainFormsSettingsConformanceCheck`, `EvmChainFormsSettingsConformanceError`, `EvmChainFormsSettingsConformanceReturn`, and the four-slot types and `Option`-override builders `EvmChainFormsSettingsConformance{Deps,Params,Payload,SuccessReturn}`, `EvmChainFormsSettingsConformance{Deps,Params,Payload,SuccessReturn}Overrides`, and `build_evm_chain_forms_settings_conformance_{deps,params,payload,success_return}`).
//!   - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` (`fuzz/Cargo.toml`) seeded from `malformed_evm_chain_forms_settings_strategy` with declared maximum input length and run cadence.
//!
//! Branches (`NonObjectJsonKind::name` and `EvmChainFormsSettingsRefusalKind::name`):
//! - `BRANCH-SETTINGS-CLOSED-KIND-NAME`:
//!   Condition: any closed variant of `NonObjectJsonKind` (`Null`, `Bool`, `Number`, `String`, `Array`) or `EvmChainFormsSettingsRefusalKind` (`MemberMismatch`, `NonObjectDocument`, `UnexpectedKeys`) is queried via `name(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"null"`, `"bool"`, `"number"`, `"string"`, `"array"` and `"member_mismatch"`, `"non_object_document"`, `"unexpected_keys"`).
//!   Dependency: none.
//!   Outcome: returns the variant's exact `&'static str` spelling.
//!
//! Branches (`EvmChainFormsSettings::new`, `EvmChainFormsSettings::member_identifier`, and `EvmChainFormsSettings::word_layout`):
//! - `BRANCH-EVM-SETTINGS-CONSTRUCT-AND-PROJECT`:
//!   Condition: `EvmChainFormsSettings::new(EvmChainFormsSettingsConstructorParams {})` is called, or an admitted `EvmChainFormsSettings` value is queried via `member_identifier(self)` or `word_layout(self)`.
//!   Decision: constructs the unique zero-setting Stage-1 `Base` EVM settings value with zero runtime checks, `unwrap`, `expect`, or `panic!`, and projects its fixed `ChainFormsIdentifier::Evm` and `ChainWordLayout::EvmWords256` properties.
//!   Dependency: `ChainFormsIdentifier` and `ChainWordLayout` from [`chain_forms_port::declaration`].
//!   Outcome: returns the admitted `EvmChainFormsSettings` value, `ChainFormsIdentifier::Evm`, or `ChainWordLayout::EvmWords256`.
//!
//! Branches (`EvmChainFormsSettingsError::kind`, `EvmChainFormsSettingsError::expected_member`, and `Display`):
//! - `BRANCH-EVM-SETTINGS-ERROR-CLASSIFY-AND-RENDER`:
//!   Condition: any variant of `EvmChainFormsSettingsError` (`MemberMismatch`, `NonObjectDocument`, `UnexpectedKeys`) is queried via `kind(&self)`, `expected_member(&self)`, or formatted via `Display`.
//!   Decision: exhaustive `match` maps each refusal variant to its matching `EvmChainFormsSettingsRefusalKind`, reports `ChainFormsIdentifier::Evm` as `expected_member`, and renders secret-free diagnostic text carrying only typed spellings (`ChainFormsIdentifier::name`, `NonObjectJsonKind::name`, `EvmChainFormsSettingsRefusalKind::name`), `total_key_count`, and bounded `reported_keys` (never JSON property values).
//!   Dependency: `ChainFormsIdentifier::name` from [`chain_forms_port::declaration`], `NonObjectJsonKind::name`, and `EvmChainFormsSettingsRefusalKind::name`.
//!   Outcome: returns the matching `EvmChainFormsSettingsRefusalKind`, `ChainFormsIdentifier::Evm`, or secret-free `fmt::Result`.
//!
//! Branches (`admit_evm_chain_forms_settings`):
//! - `BRANCH-ADMIT-SETTINGS-REFUSE-NON-EVM-MEMBER`:
//!   Condition: `params.expected_member` is not `ChainFormsIdentifier::Evm` (`ChainFormsIdentifier::Pq`, matched exhaustively over `ChainFormsIdentifier`).
//!   Decision: exhaustive `match` on `params.expected_member` refuses the mismatched member identifier ahead of inspecting `payload`, emits a secret-free direct `tracing` outcome event naming `ChainFormsIdentifier::Evm.name()`, `params.expected_member.name()`, and `EvmChainFormsSettingsRefusalKind::MemberMismatch.name()`, and fails closed (`CR-09`, `LC-13`).
//!   Dependency: `ChainFormsIdentifier` from [`chain_forms_port::declaration`] and direct `tracing` span/event emission.
//!   Outcome: returns `Err(EvmChainFormsSettingsError::MemberMismatch { actual: params.expected_member })`.
//! - `BRANCH-ADMIT-SETTINGS-REFUSE-NON-OBJECT-DOCUMENT`:
//!   Condition: `params.expected_member == ChainFormsIdentifier::Evm` and `payload` is a non-object `serde_json::Value` (`Null`, `Bool`, `Number`, `String`, or `Array`).
//!   Decision: exhaustive `match` on `payload` narrows the top-level JSON discriminant to its `NonObjectJsonKind` variant without recursing into nested values and without silently defaulting `Null` to `{}` (`CR-09`, `LC-13`), emits a secret-free direct `tracing` outcome event naming `ChainFormsIdentifier::Evm.name()`, `EvmChainFormsSettingsRefusalKind::NonObjectDocument.name()`, and `actual_kind.name()`, and fails closed.
//!   Dependency: `ChainFormsIdentifier` from [`chain_forms_port::declaration`], `NonObjectJsonKind::name`, and direct `tracing` span/event emission.
//!   Outcome: returns `Err(EvmChainFormsSettingsError::NonObjectDocument { actual_kind })`.
//! - `BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS`:
//!   Condition: `params.expected_member == ChainFormsIdentifier::Evm` and `payload` is `serde_json::Value::Object(map)` with `1 <= map.len() <= MAX_REPORTED_UNEXPECTED_KEYS` and every top-level key having `key.len() <= MAX_REPORTED_KEY_BYTES`.
//!   Decision: converts `map.len()` via `NonZeroUsize::new`, collects every top-level key name into a deterministic lexicographic `BTreeSet<String>` without inspecting or retaining JSON property values, sets `truncated_key_names = false`, emits a secret-free direct `tracing` outcome event naming `ChainFormsIdentifier::Evm.name()`, `EvmChainFormsSettingsRefusalKind::UnexpectedKeys.name()`, and `total_key_count`, and fails closed (`CR-09`, `LC-13`).
//!   Dependency: `ChainFormsIdentifier` from [`chain_forms_port::declaration`] and direct `tracing` span/event emission.
//!   Outcome: returns `Err(EvmChainFormsSettingsError::UnexpectedKeys { reported_keys, total_key_count, truncated_key_names: false })`.
//! - `BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS-BOUNDED`:
//!   Condition: `params.expected_member == ChainFormsIdentifier::Evm` and `payload` is `serde_json::Value::Object(map)` with `map.len() > MAX_REPORTED_UNEXPECTED_KEYS` or at least one top-level key having `key.len() > MAX_REPORTED_KEY_BYTES`.
//!   Decision: converts `map.len()` via `NonZeroUsize::new`, scans top-level keys without inspecting JSON property values while maintaining a bounded `BTreeSet<String>` of at most `MAX_REPORTED_UNEXPECTED_KEYS` lexicographically smallest distinct keys (truncating each key exceeding `MAX_REPORTED_KEY_BYTES` at a valid UTF-8 character boundary and setting `truncated_key_names = true` whenever any reported key was truncated, keeping selection deterministic even under `serde_json/preserve_order`), emits a secret-free direct `tracing` outcome event naming `ChainFormsIdentifier::Evm.name()`, `EvmChainFormsSettingsRefusalKind::UnexpectedKeys.name()`, and `total_key_count`, and fails closed (`CR-09`, `LC-13`).
//!   Dependency: `ChainFormsIdentifier` from [`chain_forms_port::declaration`] and direct `tracing` span/event emission.
//!   Outcome: returns `Err(EvmChainFormsSettingsError::UnexpectedKeys { reported_keys, total_key_count, truncated_key_names })`.
//! - `BRANCH-ADMIT-SETTINGS-ACCEPT-EMPTY-OBJECT`:
//!   Condition: `params.expected_member == ChainFormsIdentifier::Evm` and `payload` is `serde_json::Value::Object(map)` with `map.is_empty()`.
//!   Decision: verifies zero unexpected configuration keys are present, constructs `EvmChainFormsSettings::new(EvmChainFormsSettingsConstructorParams {})`, and emits a secret-free direct `tracing` admission event naming `ChainFormsIdentifier::Evm.name()` (`CR-09`, `LC-13`).
//!   Dependency: `EvmChainFormsSettings::new`, `ChainFormsIdentifier` from [`chain_forms_port::declaration`], and direct `tracing` span/event emission.
//!   Outcome: returns `Ok(EvmChainFormsSettings)` bound to `ChainFormsIdentifier::Evm` and `ChainWordLayout::EvmWords256`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_extra_keys_and_conformance;

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::num::NonZeroUsize;

use chain_forms_port::declaration::{ChainFormsIdentifier, ChainWordLayout};

pub use interface::{
    AdmitEvmChainFormsSettingsFn, EvmChainFormsSettings, EvmChainFormsSettingsConstructorParams,
    EvmChainFormsSettingsDeps, EvmChainFormsSettingsError, EvmChainFormsSettingsParams,
    EvmChainFormsSettingsRefusalKind, EvmChainFormsSettingsReturn, MAX_REPORTED_KEY_BYTES,
    MAX_REPORTED_UNEXPECTED_KEYS, NonObjectJsonKind,
};
#[cfg(any(test, feature = "test-support"))]
pub use interface::{
    EvmChainFormsSettingsConformanceCheck, EvmChainFormsSettingsConformanceDeps,
    EvmChainFormsSettingsConformanceError, EvmChainFormsSettingsConformanceParams,
    EvmChainFormsSettingsConformancePayload, EvmChainFormsSettingsConformanceReturn,
    EvmChainFormsSettingsConformanceSuccessReturn, EvmChainFormsSettingsRegressionCase,
    MalformedEvmChainFormsSettingsStrategy, RunEvmChainFormsSettingsConformanceFn,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    EvmChainFormsSettingsConformanceParamsOverrides,
    EvmChainFormsSettingsConformancePayloadOverrides,
    EvmChainFormsSettingsConformanceSuccessReturnOverrides,
    EvmChainFormsSettingsConstructorParamsOverrides, EvmChainFormsSettingsDepsOverrides,
    EvmChainFormsSettingsDocumentCorruptions, EvmChainFormsSettingsOverrides,
    EvmChainFormsSettingsParamsOverrides, EvmChainFormsSettingsRegressionCaseOverrides,
    build_evm_chain_forms_settings, build_evm_chain_forms_settings_conformance_params,
    build_evm_chain_forms_settings_conformance_payload,
    build_evm_chain_forms_settings_conformance_success_return,
    build_evm_chain_forms_settings_constructor_params, build_evm_chain_forms_settings_deps,
    build_evm_chain_forms_settings_params, build_evm_chain_forms_settings_regression_case,
    build_valid_evm_chain_forms_settings_document, invalidate_evm_chain_forms_settings_document,
    malformed_evm_chain_forms_settings_strategy, mock_admit_evm_chain_forms_settings,
    persisted_evm_chain_forms_settings_regression_cases,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock_conformance::{
    EvmChainFormsSettingsConformanceDepsOverrides, build_evm_chain_forms_settings_conformance_deps,
    run_evm_chain_forms_settings_conformance,
};

impl NonObjectJsonKind {
    /// Complete ordered array of all `5` closed [`NonObjectJsonKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::Null,
        Self::Bool,
        Self::Number,
        Self::String,
        Self::Array,
    ];

    /// Exhaustive total canonical lowercase snake-case spelling for this non-object JSON value kind (`CR-09`, `LC-13`).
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

impl EvmChainFormsSettingsRefusalKind {
    /// Complete ordered array of all `3` closed [`EvmChainFormsSettingsRefusalKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::MemberMismatch,
        Self::NonObjectDocument,
        Self::UnexpectedKeys,
    ];

    /// Exhaustive total canonical lowercase snake-case spelling for this pre-fold settings refusal kind (`CR-09`, `LC-13`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MemberMismatch => "member_mismatch",
            Self::NonObjectDocument => "non_object_document",
            Self::UnexpectedKeys => "unexpected_keys",
        }
    }
}

impl EvmChainFormsSettings {
    /// Infallibly constructs the unique Stage-1 `Base` EVM zero-setting configuration inhabitant bound to [`ChainFormsIdentifier::Evm`] and [`ChainWordLayout::EvmWords256`] (`CR-09`, `LC-13`).
    #[must_use]
    pub const fn new(params: EvmChainFormsSettingsConstructorParams) -> Self {
        let EvmChainFormsSettingsConstructorParams {} = params;
        Self {
            member_identifier: ChainFormsIdentifier::Evm,
            word_layout: ChainWordLayout::EvmWords256,
        }
    }

    /// Projects the fixed [`ChainFormsIdentifier::Evm`] member identifier (`CR-09`, `LC-13`).
    #[must_use]
    pub const fn member_identifier(self) -> ChainFormsIdentifier {
        self.member_identifier
    }

    /// Projects the fixed [`ChainWordLayout::EvmWords256`] canonical word layout (`CR-09`, `LC-13`).
    #[must_use]
    pub const fn word_layout(self) -> ChainWordLayout {
        self.word_layout
    }
}

impl EvmChainFormsSettingsError {
    /// Classifies this pre-fold refusal into its closed [`EvmChainFormsSettingsRefusalKind`] variant (`CR-09`, `LC-13`).
    #[must_use]
    pub const fn kind(&self) -> EvmChainFormsSettingsRefusalKind {
        match self {
            Self::MemberMismatch { .. } => EvmChainFormsSettingsRefusalKind::MemberMismatch,
            Self::NonObjectDocument { .. } => EvmChainFormsSettingsRefusalKind::NonObjectDocument,
            Self::UnexpectedKeys { .. } => EvmChainFormsSettingsRefusalKind::UnexpectedKeys,
        }
    }

    /// Returns the fixed expected chain-forms member identifier ([`ChainFormsIdentifier::Evm`]), making a non-`Evm` expected member unrepresentable (`CR-09`, `LC-13`).
    #[must_use]
    pub const fn expected_member(&self) -> ChainFormsIdentifier {
        ChainFormsIdentifier::Evm
    }
}

impl fmt::Display for EvmChainFormsSettingsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MemberMismatch { actual } => write!(
                formatter,
                "{}: expected chain-forms member {}, got {}",
                self.kind().name(),
                self.expected_member().name(),
                actual.name(),
            ),
            Self::NonObjectDocument { actual_kind } => write!(
                formatter,
                "{}: {} settings document must be an empty JSON object {{}}, got {}",
                self.kind().name(),
                self.expected_member().name(),
                actual_kind.name(),
            ),
            Self::UnexpectedKeys {
                reported_keys,
                total_key_count,
                truncated_key_names,
            } => {
                write!(
                    formatter,
                    "{}: {} settings document refuses {total_key_count} unexpected key(s) [",
                    self.kind().name(),
                    self.expected_member().name(),
                )?;
                for (index, key) in reported_keys.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(", ")?;
                    }
                    formatter.write_str(key)?;
                }
                if *truncated_key_names {
                    formatter.write_str("] (truncated)")
                } else {
                    formatter.write_str("]")
                }
            }
        }
    }
}

impl Error for EvmChainFormsSettingsError {}

fn truncate_key_on_char_boundary(key: &str) -> (&str, bool) {
    if key.len() <= MAX_REPORTED_KEY_BYTES {
        return (key, false);
    }
    let boundary = key.floor_char_boundary(MAX_REPORTED_KEY_BYTES);
    (key.get(..boundary).unwrap_or(""), true)
}

fn collect_bounded_unexpected_keys(
    map: serde_json::Map<String, serde_json::Value>,
) -> (BTreeSet<String>, bool) {
    let mut bounded: BTreeMap<String, bool> = BTreeMap::new();
    for (key, value) in map {
        drop(value);
        let (truncated, was_truncated) = truncate_key_on_char_boundary(&key);
        if let Some(existing_flag) = bounded.get_mut(truncated) {
            *existing_flag |= was_truncated;
        } else if bounded.len() < MAX_REPORTED_UNEXPECTED_KEYS {
            bounded.insert(truncated.to_owned(), was_truncated);
        } else if let Some((largest_key, _)) = bounded.last_key_value()
            && truncated < largest_key.as_str()
        {
            let _ = bounded.pop_last();
            bounded.insert(truncated.to_owned(), was_truncated);
        }
    }
    let truncated_key_names = bounded.values().any(|&was_truncated| was_truncated);
    let reported_keys: BTreeSet<String> = bounded.into_keys().collect();
    (reported_keys, truncated_key_names)
}

/// Validates and admits an untrusted pre-fold `serde_json::Value` configuration document for Stage-1 `Base` EVM chain forms (`ChainFormsIdentifier::Evm`), accepting solely `{}` and failing closed on non-`Evm` routing, non-object documents, or any unexpected configuration keys (`CR-09`, `LC-13`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, LC-13, BRANCH-ADMIT-SETTINGS-REFUSE-NON-EVM-MEMBER, BRANCH-ADMIT-SETTINGS-REFUSE-NON-OBJECT-DOCUMENT, BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS, BRANCH-ADMIT-SETTINGS-REFUSE-EXTRA-KEYS-BOUNDED, BRANCH-ADMIT-SETTINGS-ACCEPT-EMPTY-OBJECT
/// // Contract: admit_evm_chain_forms_settings accepts {} for Evm, refuses Pq with MemberMismatch, refuses non-object JSON values with NonObjectDocument, refuses small extra-key objects with exact keys and truncated_key_names == false, and bounds wide or overlong-key objects to MAX_REPORTED_UNEXPECTED_KEYS keys and MAX_REPORTED_KEY_BYTES bytes.
/// // Arrange: fieldless deps, Evm and Pq params, {}, null, {"rpc_url": "secret"}, and an overlong 200-byte key object.
/// // Act: invoke admit_evm_chain_forms_settings over each case.
/// // Assert: {} returns Ok projecting Evm/EvmWords256, Pq returns MemberMismatch, null returns NonObjectDocument(Null), {"rpc_url": ...} returns UnexpectedKeys with truncated_key_names == false, and the overlong key returns UnexpectedKeys with truncated_key_names == true and key length <= MAX_REPORTED_KEY_BYTES.
/// use std::collections::BTreeSet;
/// use std::num::NonZeroUsize;
///
/// use chain_forms_port::declaration::{ChainFormsIdentifier, ChainWordLayout};
/// use concrete_chain_forms_evm::settings::{
///     EvmChainFormsSettingsDeps, EvmChainFormsSettingsError, EvmChainFormsSettingsParams,
///     MAX_REPORTED_KEY_BYTES, NonObjectJsonKind, admit_evm_chain_forms_settings,
/// };
///
/// // Arrange
/// let deps = EvmChainFormsSettingsDeps {};
/// let evm_params = EvmChainFormsSettingsParams {
///     expected_member: ChainFormsIdentifier::Evm,
/// };
/// let pq_params = EvmChainFormsSettingsParams {
///     expected_member: ChainFormsIdentifier::Pq,
/// };
/// let long_key = "k".repeat(200);
/// let mut long_map = serde_json::Map::new();
/// long_map.insert(long_key, serde_json::json!("secret_value"));
///
/// // Act
/// let accepted = admit_evm_chain_forms_settings(&deps, evm_params, serde_json::json!({}))?;
/// let wrong_member = admit_evm_chain_forms_settings(&deps, pq_params, serde_json::json!({}));
/// let non_object = admit_evm_chain_forms_settings(&deps, evm_params, serde_json::Value::Null);
/// let extra_key = admit_evm_chain_forms_settings(
///     &deps,
///     evm_params,
///     serde_json::json!({ "rpc_url": "secret_value" }),
/// );
/// let bounded_key = admit_evm_chain_forms_settings(
///     &deps,
///     evm_params,
///     serde_json::Value::Object(long_map),
/// );
///
/// // Assert
/// assert_eq!(accepted.member_identifier(), ChainFormsIdentifier::Evm);
/// assert_eq!(accepted.word_layout(), ChainWordLayout::EvmWords256);
/// assert_eq!(
///     wrong_member,
///     Err(EvmChainFormsSettingsError::MemberMismatch {
///         actual: ChainFormsIdentifier::Pq,
///     }),
/// );
/// assert_eq!(
///     non_object,
///     Err(EvmChainFormsSettingsError::NonObjectDocument {
///         actual_kind: NonObjectJsonKind::Null,
///     }),
/// );
/// assert_eq!(
///     extra_key,
///     Err(EvmChainFormsSettingsError::UnexpectedKeys {
///         reported_keys: BTreeSet::from(["rpc_url".to_owned()]),
///         total_key_count: NonZeroUsize::MIN,
///         truncated_key_names: false,
///     }),
/// );
/// assert_eq!(
///     bounded_key,
///     Err(EvmChainFormsSettingsError::UnexpectedKeys {
///         reported_keys: BTreeSet::from(["k".repeat(MAX_REPORTED_KEY_BYTES)]),
///         total_key_count: NonZeroUsize::MIN,
///         truncated_key_names: true,
///     }),
/// );
/// # Ok::<(), EvmChainFormsSettingsError>(())
/// ```
pub fn admit_evm_chain_forms_settings(
    deps: &EvmChainFormsSettingsDeps,
    params: EvmChainFormsSettingsParams,
    payload: serde_json::Value,
) -> EvmChainFormsSettingsReturn {
    let EvmChainFormsSettingsDeps {} = *deps;
    let span = tracing::debug_span!(
        "admit_evm_chain_forms_settings",
        expected_member = ChainFormsIdentifier::Evm.name(),
        routed_member = params.expected_member.name(),
    );
    let _entered = span.enter();

    match params.expected_member {
        ChainFormsIdentifier::Evm => {}
        ChainFormsIdentifier::Pq => {
            tracing::warn!(
                expected_member = ChainFormsIdentifier::Evm.name(),
                actual_member = ChainFormsIdentifier::Pq.name(),
                refusal_kind = EvmChainFormsSettingsRefusalKind::MemberMismatch.name(),
                "refused non-evm chain-forms member routed to Stage-1 Base EVM settings admission",
            );
            return Err(EvmChainFormsSettingsError::MemberMismatch {
                actual: ChainFormsIdentifier::Pq,
            });
        }
    }

    match payload {
        serde_json::Value::Null => refuse_non_object(NonObjectJsonKind::Null),
        serde_json::Value::Bool(_) => refuse_non_object(NonObjectJsonKind::Bool),
        serde_json::Value::Number(_) => refuse_non_object(NonObjectJsonKind::Number),
        serde_json::Value::String(_) => refuse_non_object(NonObjectJsonKind::String),
        serde_json::Value::Array(_) => refuse_non_object(NonObjectJsonKind::Array),
        serde_json::Value::Object(map) => match NonZeroUsize::new(map.len()) {
            None => {
                let settings =
                    EvmChainFormsSettings::new(EvmChainFormsSettingsConstructorParams {});
                tracing::debug!(
                    member = settings.member_identifier().name(),
                    word_layout = settings.word_layout().name(),
                    "admitted empty-object Stage-1 Base EVM chain-forms settings document",
                );
                Ok(settings)
            }
            Some(total_key_count) => {
                let (reported_keys, truncated_key_names) = collect_bounded_unexpected_keys(map);
                tracing::warn!(
                    expected_member = ChainFormsIdentifier::Evm.name(),
                    refusal_kind = EvmChainFormsSettingsRefusalKind::UnexpectedKeys.name(),
                    total_key_count = total_key_count.get(),
                    reported_key_count = reported_keys.len(),
                    truncated_key_names,
                    "refused non-empty JSON settings object for Stage-1 Base EVM chain-forms",
                );
                Err(EvmChainFormsSettingsError::UnexpectedKeys {
                    reported_keys,
                    total_key_count,
                    truncated_key_names,
                })
            }
        },
    }
}

fn refuse_non_object(actual_kind: NonObjectJsonKind) -> EvmChainFormsSettingsReturn {
    tracing::warn!(
        expected_member = ChainFormsIdentifier::Evm.name(),
        refusal_kind = EvmChainFormsSettingsRefusalKind::NonObjectDocument.name(),
        actual_kind = actual_kind.name(),
        "refused non-object JSON settings document for Stage-1 Base EVM chain-forms",
    );
    Err(EvmChainFormsSettingsError::NonObjectDocument { actual_kind })
}

const _: AdmitEvmChainFormsSettingsFn = admit_evm_chain_forms_settings;
