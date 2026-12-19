//! Zero-setting configuration admission refusing extra configuration keys for Category 5 `FIPS 204` `ML-DSA-87` over [`signature_port::declaration`].
//!
//! This leaf concrete-settings folder validates the untrusted `serde_json::Value` configuration sub-document for `SignatureIdentifier::MlDsa87` from [`signature_port::declaration`] during pre-fold configuration intake and seals the zero-setting `MlDsa87Settings` value handed to post-fold `concrete-signature-ml-dsa-87` construction.
//! Because every Category 5 `FIPS 204` `ML-DSA-87` parameter — key and signature byte widths, single-octet domain-separation context ceiling (`255 B`), and fixed inner hedged randomness collaborator selection — is fixed by protocol specification rather than user or deployment configuration, operational settings admission accepts only an empty JSON object (`{}`) without healing `null` or non-object JSON values into defaults and fails closed on any extra configuration key (`CR-03`).
//! Refusals return a dedicated pre-run `MlDsa87SettingsConfigurationRefusal` distinct from family runtime `SignatureError`, member `MlDsa87Error`, pre-fold service-declaration refusals, and DAG fold composition refusals, retaining only unexpected key names and discarding raw `serde_json::Value` field payloads so secret material accidentally supplied under an unknown key never persists in error values or `tracing` diagnostics.
//!
//! Requirements:
//! - `CR-03`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero `Default` derives on production types):
//! - Fixed member-identifier binding `pub const ML_DSA_87_MEMBER_IDENTIFIER: SignatureIdentifier = SignatureIdentifier::MlDsa87` from [`signature_port::declaration`], naming this concrete package's single signature family member across settings values, pre-run configuration refusals, and `tracing` events.
//! - Closed non-object JSON value-kind identifier `MlDsa87SettingsUnexpectedJsonKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; variants `Null`, `Bool`, `Number`, `String`, `Array`, omitting `Object` so non-object configuration refusals cannot represent a JSON object):
//!   Exposes `pub const ALL: [Self; 5]` in declaration order, total lowercase spelling `pub const fn name(self) -> &'static str` (`"null"`, `"bool"`, `"number"`, `"string"`, `"array"`), and boundary text admission `pub fn try_from_name(name: &str) -> MlDsa87SettingsUnexpectedJsonKindAdmissionReturn` (`TryFrom<&str>`, `Result<MlDsa87SettingsUnexpectedJsonKind, UnknownUnexpectedJsonKindNameError>`).
//!   Pairs with owned boundary error `UnknownUnexpectedJsonKindNameError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; private `unrecognized_name: String`, constructed infallibly via `pub fn new(params: UnknownUnexpectedJsonKindNameErrorParams) -> Self` over `UnknownUnexpectedJsonKindNameErrorParams { pub unrecognized_name: String }` deriving `Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, and exposing `pub fn unrecognized_name(&self) -> &str`).
//! - Owned zero-setting operational configuration value `MlDsa87Settings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private unit seal preventing struct-literal construction outside this module):
//!   Constructed infallibly with zero runtime checks via `pub const fn new(params: MlDsa87SettingsParams) -> Self` (`MlDsa87SettingsParams {}` deriving `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), and exposing `pub const fn member_identifier(self) -> SignatureIdentifier` returning `ML_DSA_87_MEMBER_IDENTIFIER`.
//! - Owned non-empty unexpected-key collection `UnexpectedConfigurationKeys` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private `keys: BTreeSet<String>` making an empty unexpected-key refusal unrepresentable and guaranteeing deterministic lexicographic iteration):
//!   Constructed infallibly with zero runtime checks via `pub fn new(params: UnexpectedConfigurationKeysParams) -> Self` (`UnexpectedConfigurationKeysParams { pub primary_key: String, pub additional_keys: BTreeSet<String> }` deriving `Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, inserting `params.primary_key` into `params.additional_keys`), and exposing `pub const fn keys(&self) -> &BTreeSet<String>` and `pub fn into_keys(self) -> BTreeSet<String>`.
//! - Uniquely owned thread-safe pre-run configuration refusal `MlDsa87SettingsConfigurationRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw JSON field values, with `std::error::Error::source` returning `None`):
//!   - `NonObjectDocument { actual_kind: MlDsa87SettingsUnexpectedJsonKind }` when the untrusted configuration sub-document is `Null`, `Bool`, `Number`, `String`, or `Array` rather than a JSON object;
//!   - `ExtraConfigurationKeys { unexpected_keys: UnexpectedConfigurationKeys }` when the JSON object supplies one or more unrecognized configuration keys;
//!   - Exposes `pub const fn member_identifier(&self) -> SignatureIdentifier` returning `ML_DSA_87_MEMBER_IDENTIFIER`, rendering `self.member_identifier().name()` (`"ml_dsa_87"`) alongside `actual_kind.name()` or the lexicographically ordered key names in `unexpected_keys.keys()` at the `Display` boundary without exposing raw JSON values.
//! - Standalone validating settings-admission function `pub fn admit_ml_dsa_87_settings(deps: &AdmitMlDsa87SettingsDeps, params: AdmitMlDsa87SettingsParams, payload: serde_json::Value) -> AdmitMlDsa87SettingsReturn` (`AdmitMlDsa87SettingsFn = fn(&AdmitMlDsa87SettingsDeps, AdmitMlDsa87SettingsParams, serde_json::Value) -> AdmitMlDsa87SettingsReturn`):
//!   Takes fieldless `AdmitMlDsa87SettingsDeps {}` and `AdmitMlDsa87SettingsParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) and untrusted `serde_json::Value`, returning two-arm `AdmitMlDsa87SettingsReturn = Result<AdmitMlDsa87SettingsSuccessReturn, MlDsa87SettingsConfigurationRefusal>` over `AdmitMlDsa87SettingsSuccessReturn { pub settings: MlDsa87Settings }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) and emitting structured `tracing` events via the direct workspace instrumentation facade.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `MlDsa87SettingsParams` + `build_ml_dsa_87_settings`, `UnexpectedConfigurationKeysParams` + `build_unexpected_configuration_keys`, `UnknownUnexpectedJsonKindNameErrorParams` + `build_unknown_unexpected_json_kind_name_error`, `AdmitMlDsa87SettingsDeps`, `AdmitMlDsa87SettingsParams`, `AdmitMlDsa87SettingsSuccessReturn`, and `MlDsa87SettingsFuzzRegressionCase`;
//!   - Standalone function mock `mock_admit_ml_dsa_87_settings` implementing `AdmitMlDsa87SettingsFn` and returning `Ok(build_admit_ml_dsa_87_settings_success_return(Default::default()))`;
//!   - Valid empty-object JSON builder `build_valid_ml_dsa_87_settings_value() -> serde_json::Value`, named strategy alias `MalformedMlDsa87SettingsValueStrategy` (`proptest::strategy::BoxedStrategy<serde_json::Value>`), shrinking malformed-settings `proptest` generator `arb_malformed_ml_dsa_87_settings_value() -> MalformedMlDsa87SettingsValueStrategy` covering every non-object `serde_json::Value` variant and non-empty JSON objects with arbitrary extra keys and nested values, and persisted regression fixture `MlDsa87SettingsFuzzRegressionCase { pub raw_json_bytes: Vec<u8> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) replayed ahead of seeded `proptest` samples on every test run.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/concrete-signature-ml-dsa-87/fuzz` exercising only the public and `test-support` surface across `admit_ml_dsa_87_settings` and `MlDsa87SettingsUnexpectedJsonKind::try_from_name`, seeded from `arb_malformed_ml_dsa_87_settings_value` with reduced failing inputs persisted as `MlDsa87SettingsFuzzRegressionCase` fixtures replayed by the unit tests (`CR-03`).
//!
//! Branches (`admit_ml_dsa_87_settings`):
//! - `BRANCH-SETTINGS-ADMIT-EMPTY-OBJECT`: Condition: `payload` is `serde_json::Value::Object(entries)` where `entries` holds zero keys (`{}`).
//!   Decision: exhaustive `match` on `payload` (naming every `serde_json::Value` variant without a wildcard arm) confirms an object document and `entries.into_iter().next()` yields `None`, admitting the zero-setting configuration without applying hidden defaults (`CR-03`).
//!   Dependency: `MlDsa87Settings::new` and `SignatureIdentifier::name`.
//!   Outcome: emits a structured `tracing` admission event carrying `ML_DSA_87_MEMBER_IDENTIFIER.name()` (`"ml_dsa_87"`) and returns `Ok(AdmitMlDsa87SettingsSuccessReturn { settings })` with `settings.member_identifier() == SignatureIdentifier::MlDsa87`.
//! - `BRANCH-SETTINGS-REFUSE-NON-OBJECT`: Condition: `payload` is `serde_json::Value::Null`, `serde_json::Value::Bool(_)`, `serde_json::Value::Number(_)`, `serde_json::Value::String(_)`, or `serde_json::Value::Array(_)`.
//!   Decision: exhaustive `match` on `payload` maps each non-object `serde_json::Value` variant to its corresponding `MlDsa87SettingsUnexpectedJsonKind` variant (`Null`, `Bool`, `Number`, `String`, or `Array`) and fails closed without healing `null` or non-object JSON into `{}` (`CR-03`).
//!   Dependency: `MlDsa87SettingsUnexpectedJsonKind::name` and `SignatureIdentifier::name`.
//!   Outcome: emits a structured `tracing` configuration-refusal event carrying `ML_DSA_87_MEMBER_IDENTIFIER.name()` and `actual_kind.name()` without raw payload values, and returns `Err(MlDsa87SettingsConfigurationRefusal::NonObjectDocument { actual_kind })`.
//! - `BRANCH-SETTINGS-REFUSE-EXTRA-KEYS`: Condition: `payload` is `serde_json::Value::Object(entries)` holding one or more configuration keys (`entries.into_iter().next()` yields `Some((primary_key, _))`).
//!   Decision: discards all raw JSON field values so secret material accidentally placed under an unknown key is never retained or logged, collects remaining keys into `additional_keys: BTreeSet<String>`, seals `UnexpectedConfigurationKeys::new(UnexpectedConfigurationKeysParams { primary_key, additional_keys })`, and refuses extra configuration keys closed because Category 5 `FIPS 204` `ML-DSA-87` fixes every parameter in protocol specification (`CR-03`).
//!   Dependency: `UnexpectedConfigurationKeys::new` and `SignatureIdentifier::name`.
//!   Outcome: emits a structured `tracing` configuration-refusal event carrying `ML_DSA_87_MEMBER_IDENTIFIER.name()` and the unexpected key count without raw JSON field values, and returns `Err(MlDsa87SettingsConfigurationRefusal::ExtraConfigurationKeys { unexpected_keys })`.
//!
//! Branches (`MlDsa87Settings::new`, `MlDsa87Settings::member_identifier`, `MlDsa87SettingsConfigurationRefusal::member_identifier`, `UnexpectedConfigurationKeys::new`, `UnexpectedConfigurationKeys::keys`, `UnexpectedConfigurationKeys::into_keys`):
//! - `BRANCH-SETTINGS-VALUE-CONSTRUCT-AND-MEMBER-ID`: Condition: `MlDsa87Settings::new(params)` is evaluated over `MlDsa87SettingsParams {}`, or `member_identifier` is evaluated on `MlDsa87Settings` or `MlDsa87SettingsConfigurationRefusal`.
//!   Decision: constructs `MlDsa87Settings` directly with zero runtime checks, `unwrap`, `expect`, or `panic!`, and projects `ML_DSA_87_MEMBER_IDENTIFIER` (`SignatureIdentifier::MlDsa87` from [`signature_port::declaration`]).
//!   Dependency: none.
//!   Outcome: `MlDsa87Settings::new` returns `MlDsa87Settings`, and `member_identifier` returns `SignatureIdentifier::MlDsa87`.
//! - `BRANCH-UNEXPECTED-KEYS-CONSTRUCT-AND-PROJECT`: Condition: `UnexpectedConfigurationKeys::new(params)` is evaluated over `UnexpectedConfigurationKeysParams { primary_key, additional_keys }`, or `keys(&self)` / `into_keys(self)` is evaluated on `UnexpectedConfigurationKeys`.
//!   Decision: inserts `params.primary_key` into `params.additional_keys` (`BTreeSet<String>`) with zero runtime checks so non-emptiness and canonical lexicographic ordering hold regardless of input ordering or overlap between `primary_key` and `additional_keys`; `keys` borrows `&BTreeSet<String>` and `into_keys` moves `BTreeSet<String>`.
//!   Dependency: none.
//!   Outcome: `new` returns non-empty `UnexpectedConfigurationKeys`, `keys` returns `&BTreeSet<String>`, and `into_keys` returns `BTreeSet<String>`.
//!
//! Branches (`MlDsa87SettingsUnexpectedJsonKind::name`, `MlDsa87SettingsUnexpectedJsonKind::try_from_name`, `UnknownUnexpectedJsonKindNameError::new`, `UnknownUnexpectedJsonKindNameError::unrecognized_name`):
//! - `BRANCH-JSON-KIND-SPELLING`: Condition: any closed variant of `MlDsa87SettingsUnexpectedJsonKind` (`Null`, `Bool`, `Number`, `String`, `Array`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct static lowercase `&'static str` spelling (`"null"`, `"bool"`, `"number"`, `"string"`, `"array"`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct `&'static str` spelling.
//! - `BRANCH-JSON-KIND-ADMIT-KNOWN-NAME`: Condition: boundary `name` in `MlDsa87SettingsUnexpectedJsonKind::try_from_name(name)` (`TryFrom<&str>`) matches one spelling in `MlDsa87SettingsUnexpectedJsonKind::ALL`.
//!   Decision: total spelling scan over `MlDsa87SettingsUnexpectedJsonKind::ALL` locates the unique variant owning `name`.
//!   Dependency: `MlDsa87SettingsUnexpectedJsonKind::name`.
//!   Outcome: returns `Ok(kind)`.
//! - `BRANCH-JSON-KIND-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` in `MlDsa87SettingsUnexpectedJsonKind::try_from_name(name)` (`TryFrom<&str>`) matches no spelling in `MlDsa87SettingsUnexpectedJsonKind::ALL` (including `"object"` and unrecognized text), or `UnknownUnexpectedJsonKindNameError::new` / `unrecognized_name` is evaluated.
//!   Decision: spelling scan exhausts `MlDsa87SettingsUnexpectedJsonKind::ALL` without a match and seals `UnknownUnexpectedJsonKindNameError::new(UnknownUnexpectedJsonKindNameErrorParams { unrecognized_name: name.to_owned() })`, with `unrecognized_name(&self)` borrowing `&str`.
//!   Dependency: `MlDsa87SettingsUnexpectedJsonKind::name` and `UnknownUnexpectedJsonKindNameError::new`.
//!   Outcome: `try_from_name` returns `Err(UnknownUnexpectedJsonKindNameError)`, `new` returns `UnknownUnexpectedJsonKindNameError`, and `unrecognized_name` returns `&str`.
//!
//! Branches (canonical closed-set and value ordering across `MlDsa87SettingsUnexpectedJsonKind`, `UnknownUnexpectedJsonKindNameErrorParams`, `MlDsa87SettingsParams`, `MlDsa87Settings`, `UnexpectedConfigurationKeysParams`, `UnexpectedConfigurationKeys`, `AdmitMlDsa87SettingsDeps`, `AdmitMlDsa87SettingsParams`, `AdmitMlDsa87SettingsSuccessReturn`, and `#[cfg(any(test, feature = "test-support"))]` `MlDsa87SettingsFuzzRegressionCase`):
//! - `BRANCH-CLOSED-SET-AND-VALUE-ORDER`: Condition: closed-set or ordered struct values in `settings` are compared through `PartialOrd` or `Ord` across distinct variants and single-field variations or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders `MlDsa87SettingsUnexpectedJsonKind` strictly in declaration order matching `MlDsa87SettingsUnexpectedJsonKind::ALL` (`Null < Bool < Number < String < Array`) and orders struct values by their declared fields in declared order.
//!   Dependency: none.
//!   Outcome: returns `std::cmp::Ordering` with `MlDsa87SettingsUnexpectedJsonKind::ALL` and `BTreeSet` iteration strictly ascending.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use signature_port::declaration::SignatureIdentifier;

pub use self::interface::{
    AdmitMlDsa87SettingsDeps, AdmitMlDsa87SettingsFn, AdmitMlDsa87SettingsParams,
    AdmitMlDsa87SettingsReturn, AdmitMlDsa87SettingsSuccessReturn, ML_DSA_87_MEMBER_IDENTIFIER,
    MlDsa87Settings, MlDsa87SettingsConfigurationRefusal, MlDsa87SettingsParams,
    MlDsa87SettingsUnexpectedJsonKind, MlDsa87SettingsUnexpectedJsonKindAdmissionReturn,
    UnexpectedConfigurationKeys, UnexpectedConfigurationKeysParams,
    UnknownUnexpectedJsonKindNameError, UnknownUnexpectedJsonKindNameErrorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    MalformedMlDsa87SettingsValueStrategy, MlDsa87SettingsFuzzRegressionCase,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AdmitMlDsa87SettingsDepsOverrides, AdmitMlDsa87SettingsParamsOverrides,
    AdmitMlDsa87SettingsSuccessReturnOverrides, MlDsa87SettingsFuzzRegressionCaseOverrides,
    MlDsa87SettingsParamsOverrides, UnexpectedConfigurationKeysParamsOverrides,
    UnknownUnexpectedJsonKindNameErrorParamsOverrides, arb_malformed_ml_dsa_87_settings_value,
    build_admit_ml_dsa_87_settings_deps, build_admit_ml_dsa_87_settings_params,
    build_admit_ml_dsa_87_settings_success_return, build_ml_dsa_87_settings,
    build_ml_dsa_87_settings_fuzz_regression_case, build_ml_dsa_87_settings_params,
    build_unexpected_configuration_keys, build_unexpected_configuration_keys_params,
    build_unknown_unexpected_json_kind_name_error,
    build_unknown_unexpected_json_kind_name_error_params, build_valid_ml_dsa_87_settings_value,
    mock_admit_ml_dsa_87_settings,
};

impl MlDsa87SettingsUnexpectedJsonKind {
    /// Complete ordered array of all five closed non-object JSON value-kind variants.
    pub const ALL: [Self; 5] = [
        Self::Null,
        Self::Bool,
        Self::Number,
        Self::String,
        Self::Array,
    ];

    /// Total canonical lowercase spelling for this non-object JSON value kind.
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

    /// Admits boundary text into its owning [`MlDsa87SettingsUnexpectedJsonKind`] variant, refusing `"object"` and unrecognized names.
    pub fn try_from_name(name: &str) -> MlDsa87SettingsUnexpectedJsonKindAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(UnknownUnexpectedJsonKindNameError::new(
            UnknownUnexpectedJsonKindNameErrorParams {
                unrecognized_name: name.to_owned(),
            },
        ))
    }
}

impl TryFrom<&str> for MlDsa87SettingsUnexpectedJsonKind {
    type Error = UnknownUnexpectedJsonKindNameError;

    fn try_from(value: &str) -> MlDsa87SettingsUnexpectedJsonKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl UnknownUnexpectedJsonKindNameError {
    /// Constructs [`UnknownUnexpectedJsonKindNameError`] infallibly from [`UnknownUnexpectedJsonKindNameErrorParams`].
    #[must_use]
    pub fn new(params: UnknownUnexpectedJsonKindNameErrorParams) -> Self {
        Self {
            unrecognized_name: params.unrecognized_name,
        }
    }

    /// Borrows the rejected non-object JSON value-kind name.
    #[must_use]
    pub fn unrecognized_name(&self) -> &str {
        &self.unrecognized_name
    }
}

impl fmt::Display for UnknownUnexpectedJsonKindNameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "unrecognized {} non-object JSON value kind name '{}'",
            ML_DSA_87_MEMBER_IDENTIFIER.name(),
            self.unrecognized_name,
        )
    }
}

impl Error for UnknownUnexpectedJsonKindNameError {}

impl MlDsa87Settings {
    /// Constructs the sealed zero-setting [`MlDsa87Settings`] value infallibly with zero runtime checks.
    #[must_use]
    pub const fn new(params: MlDsa87SettingsParams) -> Self {
        let MlDsa87SettingsParams {} = params;
        Self { _seal: () }
    }

    /// Projects [`ML_DSA_87_MEMBER_IDENTIFIER`] (`SignatureIdentifier::MlDsa87`).
    #[must_use]
    pub const fn member_identifier(self) -> SignatureIdentifier {
        ML_DSA_87_MEMBER_IDENTIFIER
    }
}

impl UnexpectedConfigurationKeys {
    /// Constructs non-empty [`UnexpectedConfigurationKeys`] infallibly in canonical lexicographic order.
    #[must_use]
    pub fn new(params: UnexpectedConfigurationKeysParams) -> Self {
        let mut keys = params.additional_keys;
        keys.insert(params.primary_key);
        Self { keys }
    }

    /// Borrows the non-empty lexicographically ordered unexpected configuration key names.
    #[must_use]
    pub const fn keys(&self) -> &BTreeSet<String> {
        &self.keys
    }

    /// Consumes `self` and returns the non-empty lexicographically ordered unexpected configuration key names.
    #[must_use]
    pub fn into_keys(self) -> BTreeSet<String> {
        self.keys
    }
}

impl MlDsa87SettingsConfigurationRefusal {
    /// Projects [`ML_DSA_87_MEMBER_IDENTIFIER`] (`SignatureIdentifier::MlDsa87`).
    #[must_use]
    pub const fn member_identifier(&self) -> SignatureIdentifier {
        ML_DSA_87_MEMBER_IDENTIFIER
    }
}

impl fmt::Display for MlDsa87SettingsConfigurationRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let member_name = self.member_identifier().name();
        match self {
            Self::NonObjectDocument { actual_kind } => write!(
                formatter,
                "{member_name} settings configuration sub-document must be an empty JSON object, got {}",
                actual_kind.name(),
            ),
            Self::ExtraConfigurationKeys { unexpected_keys } => {
                write!(
                    formatter,
                    "{member_name} settings configuration refuses unexpected keys [",
                )?;
                for (index, key) in unexpected_keys.keys().iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(", ")?;
                    }
                    formatter.write_str(key)?;
                }
                formatter.write_str("]")
            }
        }
    }
}

impl Error for MlDsa87SettingsConfigurationRefusal {}

fn refuse_non_object_document(
    actual_kind: MlDsa87SettingsUnexpectedJsonKind,
) -> AdmitMlDsa87SettingsReturn {
    tracing::warn!(
        member_identifier = ML_DSA_87_MEMBER_IDENTIFIER.name(),
        actual_kind = actual_kind.name(),
        disposition = "non_object_document",
        "refused non-object ml_dsa_87 settings configuration sub-document"
    );
    Err(MlDsa87SettingsConfigurationRefusal::NonObjectDocument { actual_kind })
}

/// Validates an untrusted `serde_json::Value` configuration sub-document for Category 5 `FIPS 204` `ML-DSA-87`, admitting only `{}` (`CR-03`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03, BRANCH-SETTINGS-ADMIT-EMPTY-OBJECT
/// // Contract: admit_ml_dsa_87_settings admits an empty JSON object {} and returns the sealed MlDsa87Settings value bound to SignatureIdentifier::MlDsa87.
/// // Arrange: fieldless AdmitMlDsa87SettingsDeps {} and AdmitMlDsa87SettingsParams {} with empty JSON object {}.
/// // Act: invoke admit_ml_dsa_87_settings.
/// // Assert: returns Ok(AdmitMlDsa87SettingsSuccessReturn) whose settings.member_identifier() equals SignatureIdentifier::MlDsa87.
/// use concrete_signature_ml_dsa_87::settings::{
///     AdmitMlDsa87SettingsDeps, AdmitMlDsa87SettingsParams,
///     MlDsa87SettingsConfigurationRefusal, admit_ml_dsa_87_settings,
/// };
/// use signature_port::declaration::SignatureIdentifier;
///
/// // Arrange
/// let deps = AdmitMlDsa87SettingsDeps {};
/// let params = AdmitMlDsa87SettingsParams {};
///
/// // Act
/// let admitted = admit_ml_dsa_87_settings(&deps, params, serde_json::json!({}))?;
///
/// // Assert
/// assert_eq!(admitted.settings.member_identifier(), SignatureIdentifier::MlDsa87);
/// # Ok::<(), MlDsa87SettingsConfigurationRefusal>(())
/// ```
pub fn admit_ml_dsa_87_settings(
    deps: &AdmitMlDsa87SettingsDeps,
    params: AdmitMlDsa87SettingsParams,
    payload: serde_json::Value,
) -> AdmitMlDsa87SettingsReturn {
    let AdmitMlDsa87SettingsDeps {} = deps;
    let AdmitMlDsa87SettingsParams {} = params;

    match payload {
        serde_json::Value::Null => {
            refuse_non_object_document(MlDsa87SettingsUnexpectedJsonKind::Null)
        }
        serde_json::Value::Bool(_) => {
            refuse_non_object_document(MlDsa87SettingsUnexpectedJsonKind::Bool)
        }
        serde_json::Value::Number(_) => {
            refuse_non_object_document(MlDsa87SettingsUnexpectedJsonKind::Number)
        }
        serde_json::Value::String(_) => {
            refuse_non_object_document(MlDsa87SettingsUnexpectedJsonKind::String)
        }
        serde_json::Value::Array(_) => {
            refuse_non_object_document(MlDsa87SettingsUnexpectedJsonKind::Array)
        }
        serde_json::Value::Object(entries) => {
            let mut key_iter = entries.into_iter().map(|(key, _value)| key);
            match key_iter.next() {
                None => {
                    let settings = MlDsa87Settings::new(MlDsa87SettingsParams {});
                    tracing::debug!(
                        member_identifier = ML_DSA_87_MEMBER_IDENTIFIER.name(),
                        "admitted empty-object ml_dsa_87 settings configuration sub-document"
                    );
                    Ok(AdmitMlDsa87SettingsSuccessReturn { settings })
                }
                Some(primary_key) => {
                    let additional_keys: BTreeSet<String> = key_iter.collect();
                    let unexpected_keys =
                        UnexpectedConfigurationKeys::new(UnexpectedConfigurationKeysParams {
                            primary_key,
                            additional_keys,
                        });
                    tracing::warn!(
                        member_identifier = ML_DSA_87_MEMBER_IDENTIFIER.name(),
                        unexpected_key_count = unexpected_keys.keys().len(),
                        disposition = "extra_configuration_keys",
                        "refused ml_dsa_87 settings configuration sub-document with extra keys"
                    );
                    Err(
                        MlDsa87SettingsConfigurationRefusal::ExtraConfigurationKeys {
                            unexpected_keys,
                        },
                    )
                }
            }
        }
    }
}
