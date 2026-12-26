//! Zero-setting pre-fold configuration admission for `concrete-chain-forms-pq` refusing extra configuration keys over [`chain_forms_port::declaration`].
//!
//! This leaf concrete folder admits operational configuration documents for the Stage-2 `Chain_PQ` `IChainFormsPort` concrete (`ChainFormsIdentifier::Pq`, `64`-byte `bytes64` native principals `LC04`, `512`-bit `QRVM` `PqWords512` word layout, `chainpq:<chain_id>` `ML-DSA-87` explicit-`IntentNonce` signed intents `LC-13`, and `UnchainedLnp22`/`AlternativeDConjunctive` delivery-proof transcripts `CR-09`).
//! Because `concrete-chain-forms-pq` is a pure in-process cryptographic chain-forms concrete with zero operational knobs, it declares zero settings, emits zero telemetry or tracing spans, carries zero process-boundary dependencies, and refuses every non-object document or extra configuration key as a distinct pre-fold configuration refusal before DAG fold admission.
//!
//! Requirements:
//! - `CR-09`
//! - `LC-13`
//! - `LC04`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across closed-enum variants):
//! - Diagnostic bound constant:
//!   - `MAX_REPORTED_UNEXPECTED_KEYS: usize` (`16`), bounding the number of unexpected top-level key names copied into an error diagnostic while still recording exact `total_unexpected_keys: usize` so adversarial documents with many keys never cause unbounded error formatting.
//! - Closed JSON kind classifier (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `SettingsJsonValueKind` (`Null`, `Boolean`, `Number`, `Text`, `Array`, `Object`), exposing `ALL` in strictly ascending `Ord` order and total lowercase `const fn name(self) -> &'static str` (`"null"`, `"boolean"`, `"number"`, `"text"`, `"array"`, `"object"`).
//! - Admitted zero-setting witness (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `PqChainFormsSettings`, keeping `member_identifier: ChainFormsIdentifier` private so values can be obtained exclusively through `admit_pq_chain_forms_settings` (guaranteeing pre-fold admission by construction) and exposing `pub const fn member_identifier(self) -> ChainFormsIdentifier`.
//! - Standalone four-slot validating function and slot types:
//!   - `AdmitPqChainFormsSettingsDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), fieldless because pure zero-setting admission invokes zero collaborators.
//!   - `AdmitPqChainFormsSettingsParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), carrying `member_identifier: ChainFormsIdentifier` from [`chain_forms_port::declaration`].
//!   - `AdmitPqChainFormsSettingsSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), carrying `settings: PqChainFormsSettings`.
//!   - `AdmitPqChainFormsSettingsReturn = Result<AdmitPqChainFormsSettingsSuccessReturn, PqChainFormsSettingsConfigurationRefusal>`.
//!   - `AdmitPqChainFormsSettingsFn = fn(&AdmitPqChainFormsSettingsDeps, AdmitPqChainFormsSettingsParams, serde_json::Value) -> AdmitPqChainFormsSettingsReturn`.
//!   - `pub fn admit_pq_chain_forms_settings(deps: &AdmitPqChainFormsSettingsDeps, params: AdmitPqChainFormsSettingsParams, payload: serde_json::Value) -> AdmitPqChainFormsSettingsReturn`.
//! - Distinct pre-fold configuration refusal (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc` handles and zero raw secret bytes, separate from `ChainFormsError` and runtime value refusals):
//!   - `PqChainFormsSettingsConfigurationRefusal`:
//!     - `UnexpectedMemberIdentifier { expected_member: ChainFormsIdentifier, actual_member: ChainFormsIdentifier }`
//!     - `NonObjectDocument { actual_kind: SettingsJsonValueKind }`
//!     - `UnexpectedConfigurationKeys { member_identifier: ChainFormsIdentifier, unexpected_keys: Vec<String>, total_unexpected_keys: usize }`
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, `Option`-override builders (`*Overrides`, `build_*`) for `AdmitPqChainFormsSettingsDeps`, `AdmitPqChainFormsSettingsParams`, `AdmitPqChainFormsSettingsSuccessReturn`, `PqChainFormsSettings`, and `PqChainFormsSettingsRegressionCase` (`PqChainFormsSettingsRegressionCaseOverrides`, `build_pq_chain_forms_settings_regression_case`), function mock `mock_admit_pq_chain_forms_settings`, shrinking `proptest` malformed-settings strategy alias `MalformedPqChainFormsSettingsDocumentStrategy` and generator `arb_malformed_pq_chain_forms_settings_document` (covering all non-object JSON kinds and non-empty objects including documents exceeding `MAX_REPORTED_UNEXPECTED_KEYS` keys), persisted unit-test regression fixtures `persisted_pq_chain_forms_settings_regression_cases`, and coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` (`fuzz/Cargo.toml`).
//!
//! Branches (`admit_pq_chain_forms_settings`):
//! - `BRANCH-SETTINGS-REFUSE-WRONG-MEMBER-IDENTIFIER`:
//!   Condition: `params.member_identifier != ChainFormsIdentifier::Pq`.
//!   Decision: refuses admission before inspecting `payload` so settings intended for another chain-forms member (`ChainFormsIdentifier::Evm`) never initialize `concrete-chain-forms-pq`.
//!   Dependency: `ChainFormsIdentifier` from [`chain_forms_port::declaration`].
//!   Outcome: returns `Err(PqChainFormsSettingsConfigurationRefusal::UnexpectedMemberIdentifier { expected_member: ChainFormsIdentifier::Pq, actual_member: params.member_identifier })`.
//! - `BRANCH-SETTINGS-REFUSE-NON-OBJECT-DOCUMENT`:
//!   Condition: `params.member_identifier == ChainFormsIdentifier::Pq` and `payload` is not `serde_json::Value::Object(_)` (`Null`, `Bool`, `Number`, `String`, or `Array`).
//!   Decision: narrows untrusted `serde_json::Value` on entry, classifies the top-level JSON variant into `SettingsJsonValueKind`, and fails closed with a distinct pre-fold configuration refusal.
//!   Dependency: `SettingsJsonValueKind`.
//!   Outcome: returns `Err(PqChainFormsSettingsConfigurationRefusal::NonObjectDocument { actual_kind })`.
//! - `BRANCH-SETTINGS-REFUSE-EXTRA-KEYS`:
//!   Condition: `params.member_identifier == ChainFormsIdentifier::Pq` and `payload` is `serde_json::Value::Object(map)` with `!map.is_empty()`.
//!   Decision: enforces strict zero-setting admission by collecting top-level keys in deterministic ascending lexicographic order, taking at most `MAX_REPORTED_UNEXPECTED_KEYS` keys alongside exact `total_unexpected_keys = map.len()`, and refusing the document as a distinct pre-fold configuration refusal.
//!   Dependency: none.
//!   Outcome: returns `Err(PqChainFormsSettingsConfigurationRefusal::UnexpectedConfigurationKeys { member_identifier: ChainFormsIdentifier::Pq, unexpected_keys, total_unexpected_keys })`.
//! - `BRANCH-SETTINGS-ADMIT-EMPTY-OBJECT`:
//!   Condition: `params.member_identifier == ChainFormsIdentifier::Pq` and `payload` is an empty JSON object (`serde_json::Value::Object(map)` with `map.is_empty()`).
//!   Decision: admits the zero-setting configuration document and constructs `PqChainFormsSettings` bound to `ChainFormsIdentifier::Pq` with zero side effects.
//!   Dependency: `ChainFormsIdentifier` from [`chain_forms_port::declaration`].
//!   Outcome: returns `Ok(AdmitPqChainFormsSettingsSuccessReturn { settings })` where `settings.member_identifier() == ChainFormsIdentifier::Pq`.
//!
//! Branches (`PqChainFormsSettings::member_identifier`):
//! - `BRANCH-SETTINGS-MEMBER-IDENTIFIER-READ`:
//!   Condition: `PqChainFormsSettings::member_identifier(self)` is called on an admitted `PqChainFormsSettings`.
//!   Decision: returns the privately bound `ChainFormsIdentifier::Pq`.
//!   Dependency: `ChainFormsIdentifier` from [`chain_forms_port::declaration`].
//!   Outcome: returns `ChainFormsIdentifier::Pq`.
//!
//! Branches (`SettingsJsonValueKind::name` and canonical closed-set ordering):
//! - `BRANCH-SETTINGS-JSON-KIND-NAME-AND-ORDER`:
//!   Condition: any `SettingsJsonValueKind` variant is queried via `name(self)`, compared via `PartialOrd`/`Ord`, or collected into `BTreeSet`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its canonical lowercase spelling (`"null"`, `"boolean"`, `"number"`, `"text"`, `"array"`, `"object"`), and derived `Ord` matches `SettingsJsonValueKind::ALL` in strictly ascending order.
//!   Dependency: none.
//!   Outcome: returns the exact `&'static str` spelling and preserves strictly ascending `ALL` order.
//!
//! Branches (`Display` and `std::error::Error::source` on `PqChainFormsSettingsConfigurationRefusal`):
//! - `BRANCH-SETTINGS-REFUSAL-DISPLAY-AND-SOURCE`:
//!   Condition: any `PqChainFormsSettingsConfigurationRefusal` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free diagnostic details using `ChainFormsIdentifier::name`, `SettingsJsonValueKind::name`, and bounded sorted unexpected key names, and returns `None` from `Error::source`.
//!   Dependency: `ChainFormsIdentifier::name` from [`chain_forms_port::declaration`], `SettingsJsonValueKind::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message (`std::fmt::Result`) or returns `None`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

pub use interface::{
    AdmitPqChainFormsSettingsDeps, AdmitPqChainFormsSettingsFn, AdmitPqChainFormsSettingsParams,
    AdmitPqChainFormsSettingsReturn, AdmitPqChainFormsSettingsSuccessReturn,
    MAX_REPORTED_UNEXPECTED_KEYS, PqChainFormsSettings, PqChainFormsSettingsConfigurationRefusal,
    SettingsJsonValueKind,
};
#[cfg(any(test, feature = "test-support"))]
pub use interface::{
    MalformedPqChainFormsSettingsDocumentStrategy, PqChainFormsSettingsRegressionCase,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    AdmitPqChainFormsSettingsDepsOverrides, AdmitPqChainFormsSettingsParamsOverrides,
    AdmitPqChainFormsSettingsSuccessReturnOverrides, PqChainFormsSettingsOverrides,
    PqChainFormsSettingsRegressionCaseOverrides, arb_malformed_pq_chain_forms_settings_document,
    build_admit_pq_chain_forms_settings_deps, build_admit_pq_chain_forms_settings_params,
    build_admit_pq_chain_forms_settings_success_return, build_pq_chain_forms_settings,
    build_pq_chain_forms_settings_regression_case, mock_admit_pq_chain_forms_settings,
    persisted_pq_chain_forms_settings_regression_cases,
};

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use chain_forms_port::declaration::ChainFormsIdentifier;

impl SettingsJsonValueKind {
    /// Complete ordered array of all `6` closed [`SettingsJsonValueKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::Null,
        Self::Boolean,
        Self::Number,
        Self::Text,
        Self::Array,
        Self::Object,
    ];

    /// Exhaustive total canonical lowercase spelling for this top-level JSON value kind (`CR-09`, `LC-13`, `LC04`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Boolean => "boolean",
            Self::Number => "number",
            Self::Text => "text",
            Self::Array => "array",
            Self::Object => "object",
        }
    }
}

impl PqChainFormsSettings {
    /// Projects the privately bound [`ChainFormsIdentifier::Pq`] member identifier (`CR-09`, `LC-13`, `LC04`).
    #[must_use]
    pub const fn member_identifier(self) -> ChainFormsIdentifier {
        self.member_identifier
    }
}

impl fmt::Display for PqChainFormsSettingsConfigurationRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedMemberIdentifier {
                expected_member,
                actual_member,
            } => write!(
                formatter,
                "unexpected chain-forms member identifier: expected {}, got {}",
                expected_member.name(),
                actual_member.name(),
            ),
            Self::NonObjectDocument { actual_kind } => write!(
                formatter,
                "pq chain-forms settings document must be an empty JSON object {{}}, got {}",
                actual_kind.name(),
            ),
            Self::UnexpectedConfigurationKeys {
                member_identifier,
                unexpected_keys,
                total_unexpected_keys,
            } => {
                write!(
                    formatter,
                    "{} chain-forms settings document refuses {total_unexpected_keys} unexpected configuration key(s) [",
                    member_identifier.name(),
                )?;
                for (index, key) in unexpected_keys.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(", ")?;
                    }
                    formatter.write_str(key)?;
                }
                if *total_unexpected_keys > unexpected_keys.len() {
                    formatter.write_str("] (bounded)")
                } else {
                    formatter.write_str("]")
                }
            }
        }
    }
}

impl Error for PqChainFormsSettingsConfigurationRefusal {}

fn collect_bounded_unexpected_keys(map: serde_json::Map<String, serde_json::Value>) -> Vec<String> {
    let mut bounded: BTreeSet<String> = BTreeSet::new();
    for (key, value) in map {
        drop(value);
        if bounded.len() < MAX_REPORTED_UNEXPECTED_KEYS {
            bounded.insert(key);
        } else if let Some(largest_key) = bounded.last()
            && key.as_str() < largest_key.as_str()
        {
            let _ = bounded.pop_last();
            bounded.insert(key);
        }
    }
    bounded.into_iter().collect()
}

fn refuse_non_object(actual_kind: SettingsJsonValueKind) -> AdmitPqChainFormsSettingsReturn {
    Err(PqChainFormsSettingsConfigurationRefusal::NonObjectDocument { actual_kind })
}

/// Validates and admits an untrusted pre-fold `serde_json::Value` configuration document for Stage-2 `Chain_PQ` chain forms (`ChainFormsIdentifier::Pq`), accepting solely `{}` and failing closed on non-`Pq` routing, non-object documents, or any unexpected configuration keys (`CR-09`, `LC-13`, `LC04`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, LC-13, LC04, BRANCH-SETTINGS-REFUSE-WRONG-MEMBER-IDENTIFIER, BRANCH-SETTINGS-REFUSE-NON-OBJECT-DOCUMENT, BRANCH-SETTINGS-REFUSE-EXTRA-KEYS, BRANCH-SETTINGS-ADMIT-EMPTY-OBJECT
/// // Contract: admit_pq_chain_forms_settings accepts {} for Pq, refuses Evm with UnexpectedMemberIdentifier, refuses non-object JSON values with NonObjectDocument, and refuses non-empty objects with bounded ascending UnexpectedConfigurationKeys.
/// // Arrange: fieldless deps, Pq and Evm params, {}, null, and {"zeta": 1, "alpha": 2}.
/// // Act: invoke admit_pq_chain_forms_settings over each case.
/// // Assert: {} succeeds with Pq, Evm returns UnexpectedMemberIdentifier, null returns NonObjectDocument(Null), and {"zeta": 1, "alpha": 2} returns UnexpectedConfigurationKeys with ["alpha", "zeta"] and total 2.
/// use chain_forms_port::declaration::ChainFormsIdentifier;
/// use concrete_chain_forms_pq::settings::{
///     AdmitPqChainFormsSettingsDeps, AdmitPqChainFormsSettingsParams,
///     PqChainFormsSettingsConfigurationRefusal, SettingsJsonValueKind,
///     admit_pq_chain_forms_settings,
/// };
///
/// // Arrange
/// let deps = AdmitPqChainFormsSettingsDeps {};
/// let pq_params = AdmitPqChainFormsSettingsParams {
///     member_identifier: ChainFormsIdentifier::Pq,
/// };
/// let evm_params = AdmitPqChainFormsSettingsParams {
///     member_identifier: ChainFormsIdentifier::Evm,
/// };
///
/// // Act
/// let admitted = admit_pq_chain_forms_settings(&deps, pq_params, serde_json::json!({}))?;
/// let wrong_member = admit_pq_chain_forms_settings(&deps, evm_params, serde_json::json!({}));
/// let non_object = admit_pq_chain_forms_settings(&deps, pq_params, serde_json::Value::Null);
/// let extra_keys = admit_pq_chain_forms_settings(
///     &deps,
///     pq_params,
///     serde_json::json!({ "zeta": 1, "alpha": 2 }),
/// );
///
/// // Assert
/// assert_eq!(admitted.settings.member_identifier(), ChainFormsIdentifier::Pq);
/// assert_eq!(
///     wrong_member,
///     Err(PqChainFormsSettingsConfigurationRefusal::UnexpectedMemberIdentifier {
///         expected_member: ChainFormsIdentifier::Pq,
///         actual_member: ChainFormsIdentifier::Evm,
///     }),
/// );
/// assert_eq!(
///     non_object,
///     Err(PqChainFormsSettingsConfigurationRefusal::NonObjectDocument {
///         actual_kind: SettingsJsonValueKind::Null,
///     }),
/// );
/// assert_eq!(
///     extra_keys,
///     Err(PqChainFormsSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
///         member_identifier: ChainFormsIdentifier::Pq,
///         unexpected_keys: vec!["alpha".to_owned(), "zeta".to_owned()],
///         total_unexpected_keys: 2,
///     }),
/// );
/// # Ok::<(), PqChainFormsSettingsConfigurationRefusal>(())
/// ```
pub fn admit_pq_chain_forms_settings(
    deps: &AdmitPqChainFormsSettingsDeps,
    params: AdmitPqChainFormsSettingsParams,
    payload: serde_json::Value,
) -> AdmitPqChainFormsSettingsReturn {
    let AdmitPqChainFormsSettingsDeps {} = *deps;

    match params.member_identifier {
        ChainFormsIdentifier::Pq => {}
        ChainFormsIdentifier::Evm => {
            return Err(
                PqChainFormsSettingsConfigurationRefusal::UnexpectedMemberIdentifier {
                    expected_member: ChainFormsIdentifier::Pq,
                    actual_member: ChainFormsIdentifier::Evm,
                },
            );
        }
    }

    match payload {
        serde_json::Value::Null => refuse_non_object(SettingsJsonValueKind::Null),
        serde_json::Value::Bool(_) => refuse_non_object(SettingsJsonValueKind::Boolean),
        serde_json::Value::Number(_) => refuse_non_object(SettingsJsonValueKind::Number),
        serde_json::Value::String(_) => refuse_non_object(SettingsJsonValueKind::Text),
        serde_json::Value::Array(_) => refuse_non_object(SettingsJsonValueKind::Array),
        serde_json::Value::Object(map) => {
            if map.is_empty() {
                Ok(AdmitPqChainFormsSettingsSuccessReturn {
                    settings: PqChainFormsSettings {
                        member_identifier: ChainFormsIdentifier::Pq,
                    },
                })
            } else {
                let total_unexpected_keys = map.len();
                let unexpected_keys = collect_bounded_unexpected_keys(map);
                Err(
                    PqChainFormsSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
                        member_identifier: ChainFormsIdentifier::Pq,
                        unexpected_keys,
                        total_unexpected_keys,
                    },
                )
            }
        }
    }
}

const _: AdmitPqChainFormsSettingsFn = admit_pq_chain_forms_settings;
