//! Public settings types, closed unexpected JSON kind identifier, pre-run configuration refusal, and four-slot settings-admission signature for [`super`] (`CR-03`).

use std::collections::BTreeSet;

#[cfg(any(test, feature = "test-support"))]
use proptest::strategy::BoxedStrategy;
use signature_port::declaration::SignatureIdentifier;

/// Fixed member-identifier binding naming this concrete package's single signature family member (`CR-03`).
pub const ML_DSA_87_MEMBER_IDENTIFIER: SignatureIdentifier = SignatureIdentifier::MlDsa87;

/// Closed non-object JSON value-kind identifier omitting `Object` so non-object configuration refusals cannot represent a JSON object (`CR-03`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v2, BRANCH-JSON-KIND-SPELLING, BRANCH-JSON-KIND-ADMIT-KNOWN-NAME, BRANCH-JSON-KIND-REFUSE-UNKNOWN-NAME, BRANCH-CLOSED-SET-AND-VALUE-ORDER
/// // Contract: MlDsa87SettingsUnexpectedJsonKind::ALL orders strictly ascending under Ord, maps each variant to its distinct lowercase spelling, admits known spellings round-trip, and refuses "object" with UnknownUnexpectedJsonKindNameError.
/// // Arrange: MlDsa87SettingsUnexpectedJsonKind::ALL, known boundary name "array", and disallowed object kind name "object".
/// // Act: inspect ALL ordering and spellings, admit "array", and refuse "object" via try_from_name.
/// // Assert: ALL is strictly ascending, spellings match ["null", "bool", "number", "string", "array"], "array" admits Array, and "object" returns UnknownUnexpectedJsonKindNameError borrowing "object".
/// use concrete_signature_ml_dsa_87::settings::{
///     MlDsa87SettingsUnexpectedJsonKind, UnknownUnexpectedJsonKindNameError,
///     UnknownUnexpectedJsonKindNameErrorParams,
/// };
///
/// // Arrange
/// let all = MlDsa87SettingsUnexpectedJsonKind::ALL;
///
/// // Act
/// let spellings: Vec<&'static str> = all.into_iter().map(MlDsa87SettingsUnexpectedJsonKind::name).collect();
/// let admitted = MlDsa87SettingsUnexpectedJsonKind::try_from_name("array")?;
/// let refused = MlDsa87SettingsUnexpectedJsonKind::try_from_name("object");
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(spellings, vec!["null", "bool", "number", "string", "array"]);
/// assert_eq!(admitted, MlDsa87SettingsUnexpectedJsonKind::Array);
/// let expected_err = UnknownUnexpectedJsonKindNameError::new(
///     UnknownUnexpectedJsonKindNameErrorParams {
///         unrecognized_name: "object".to_owned(),
///     },
/// );
/// assert_eq!(refused, Err(expected_err));
/// # Ok::<(), UnknownUnexpectedJsonKindNameError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlDsa87SettingsUnexpectedJsonKind {
    /// JSON `null` sub-document (`"null"`).
    Null,
    /// JSON boolean sub-document (`"bool"`).
    Bool,
    /// JSON number sub-document (`"number"`).
    Number,
    /// JSON string sub-document (`"string"`).
    String,
    /// JSON array sub-document (`"array"`).
    Array,
}

/// Two-arm boundary text-admission return type for [`MlDsa87SettingsUnexpectedJsonKind::try_from_name`].
pub type MlDsa87SettingsUnexpectedJsonKindAdmissionReturn =
    Result<MlDsa87SettingsUnexpectedJsonKind, UnknownUnexpectedJsonKindNameError>;

/// Infallible constructor parameters for [`UnknownUnexpectedJsonKindNameError::new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnknownUnexpectedJsonKindNameErrorParams {
    /// Unrecognized non-object JSON value-kind name rejected at the text boundary.
    pub unrecognized_name: String,
}

/// Owned thread-safe boundary refusal returned when text matches no [`MlDsa87SettingsUnexpectedJsonKind`] spelling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownUnexpectedJsonKindNameError {
    pub(super) unrecognized_name: String,
}

/// Fieldless infallible constructor parameters for [`MlDsa87Settings::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlDsa87SettingsParams {}

/// Owned zero-setting operational configuration value for Category 5 `FIPS 204` `ML-DSA-87` (`CR-03`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v2, BRANCH-SETTINGS-VALUE-CONSTRUCT-AND-MEMBER-ID
/// // Contract: MlDsa87Settings::new constructs the sealed zero-setting configuration value infallibly and projects SignatureIdentifier::MlDsa87.
/// // Arrange: MlDsa87SettingsParams {}.
/// // Act: construct MlDsa87Settings::new and query member_identifier.
/// // Assert: settings.member_identifier() equals ML_DSA_87_MEMBER_IDENTIFIER and SignatureIdentifier::MlDsa87.
/// use concrete_signature_ml_dsa_87::settings::{
///     ML_DSA_87_MEMBER_IDENTIFIER, MlDsa87Settings, MlDsa87SettingsParams,
/// };
/// use signature_port::declaration::SignatureIdentifier;
///
/// // Arrange
/// let params = MlDsa87SettingsParams {};
///
/// // Act
/// let settings = MlDsa87Settings::new(params);
/// let member_id = settings.member_identifier();
///
/// // Assert
/// assert_eq!(member_id, ML_DSA_87_MEMBER_IDENTIFIER);
/// assert_eq!(member_id, SignatureIdentifier::MlDsa87);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlDsa87Settings {
    pub(super) _seal: (),
}

/// Infallible constructor parameters guaranteeing non-emptiness for [`UnexpectedConfigurationKeys::new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnexpectedConfigurationKeysParams {
    /// Required first unexpected configuration key name guaranteeing non-emptiness.
    pub primary_key: String,
    /// Zero or more additional unexpected configuration key names merged into canonical lexicographic order.
    pub additional_keys: BTreeSet<String>,
}

/// Owned non-empty lexicographically ordered unexpected configuration key collection (`CR-03`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v2, BRANCH-UNEXPECTED-KEYS-CONSTRUCT-AND-PROJECT
/// // Contract: UnexpectedConfigurationKeys::new merges primary_key into additional_keys infallibly in canonical lexicographic order and projects borrowed and owned non-empty BTreeSet views.
/// // Arrange: primary_key "zeta_key" with overlapping and out-of-order additional_keys {"beta_key", "zeta_key", "alpha_key"}.
/// // Act: construct UnexpectedConfigurationKeys::new, inspect keys(), and consume into_keys().
/// // Assert: keys() is non-empty and iterates in canonical order ["alpha_key", "beta_key", "zeta_key"], and into_keys() yields the identical set.
/// use std::collections::BTreeSet;
///
/// use concrete_signature_ml_dsa_87::settings::{
///     UnexpectedConfigurationKeys, UnexpectedConfigurationKeysParams,
/// };
///
/// // Arrange
/// let params = UnexpectedConfigurationKeysParams {
///     primary_key: "zeta_key".to_owned(),
///     additional_keys: BTreeSet::from([
///         "beta_key".to_owned(),
///         "zeta_key".to_owned(),
///         "alpha_key".to_owned(),
///     ]),
/// };
///
/// // Act
/// let unexpected = UnexpectedConfigurationKeys::new(params);
/// let borrowed_order: Vec<String> = unexpected.keys().iter().cloned().collect();
/// let owned_set = unexpected.into_keys();
///
/// // Assert
/// assert_eq!(
///     borrowed_order,
///     vec![
///         "alpha_key".to_owned(),
///         "beta_key".to_owned(),
///         "zeta_key".to_owned(),
///     ],
/// );
/// assert_eq!(
///     owned_set,
///     BTreeSet::from([
///         "alpha_key".to_owned(),
///         "beta_key".to_owned(),
///         "zeta_key".to_owned(),
///     ]),
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnexpectedConfigurationKeys {
    pub(super) keys: BTreeSet<String>,
}

/// Uniquely owned thread-safe pre-run configuration refusal for `ML-DSA-87` settings admission (`CR-03`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v2, BRANCH-SETTINGS-ADMIT-EMPTY-OBJECT@v2, BRANCH-SETTINGS-REFUSE-NON-OBJECT@v2, BRANCH-SETTINGS-REFUSE-EXTRA-KEYS@v2
/// // Contract: admit_ml_dsa_87_settings admits only an empty JSON object {}, refuses non-object JSON without healing null into {}, and refuses extra keys while discarding raw JSON field payloads.
/// // Arrange: fieldless AdmitMlDsa87SettingsDeps and AdmitMlDsa87SettingsParams alongside {}, null, and {"api_secret": "sensitive_raw_value"}.
/// // Act: evaluate admit_ml_dsa_87_settings over each JSON document.
/// // Assert: {} admits MlDsa87Settings, null refuses with NonObjectDocument { actual_kind: Null }, and {"api_secret": ...} refuses with ExtraConfigurationKeys naming "api_secret" while omitting "sensitive_raw_value" from Display.
/// use std::collections::BTreeSet;
///
/// use concrete_signature_ml_dsa_87::settings::{
///     AdmitMlDsa87SettingsDeps, AdmitMlDsa87SettingsParams, AdmitMlDsa87SettingsSuccessReturn,
///     MlDsa87Settings, MlDsa87SettingsConfigurationRefusal, MlDsa87SettingsParams,
///     MlDsa87SettingsUnexpectedJsonKind, UnexpectedConfigurationKeys,
///     UnexpectedConfigurationKeysParams, admit_ml_dsa_87_settings,
/// };
/// use signature_port::declaration::SignatureIdentifier;
///
/// // Arrange
/// let deps = AdmitMlDsa87SettingsDeps {};
/// let params = AdmitMlDsa87SettingsParams {};
///
/// // Act
/// let admitted = admit_ml_dsa_87_settings(&deps, params, serde_json::json!({}));
/// let refused_null = admit_ml_dsa_87_settings(&deps, params, serde_json::Value::Null);
/// let refused_extra = admit_ml_dsa_87_settings(
///     &deps,
///     params,
///     serde_json::json!({"api_secret": "sensitive_raw_value"}),
/// );
///
/// // Assert
/// assert_eq!(
///     admitted,
///     Ok(AdmitMlDsa87SettingsSuccessReturn {
///         settings: MlDsa87Settings::new(MlDsa87SettingsParams {}),
///     }),
/// );
/// assert_eq!(
///     refused_null,
///     Err(MlDsa87SettingsConfigurationRefusal::NonObjectDocument {
///         actual_kind: MlDsa87SettingsUnexpectedJsonKind::Null,
///     }),
/// );
/// let expected_extra = MlDsa87SettingsConfigurationRefusal::ExtraConfigurationKeys {
///     unexpected_keys: UnexpectedConfigurationKeys::new(UnexpectedConfigurationKeysParams {
///         primary_key: "api_secret".to_owned(),
///         additional_keys: BTreeSet::new(),
///     }),
/// };
/// assert_eq!(refused_extra, Err(expected_extra.clone()));
/// assert_eq!(expected_extra.member_identifier(), SignatureIdentifier::MlDsa87);
/// let rendered = expected_extra.to_string();
/// assert!(rendered.contains("ml_dsa_87"));
/// assert!(rendered.contains("api_secret"));
/// assert!(!rendered.contains("sensitive_raw_value"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MlDsa87SettingsConfigurationRefusal {
    /// Configuration sub-document was a non-object JSON value rather than `{}`.
    NonObjectDocument {
        /// Closed non-object JSON value kind observed at the intake boundary.
        actual_kind: MlDsa87SettingsUnexpectedJsonKind,
    },
    /// Configuration JSON object supplied one or more unrecognized configuration keys.
    ExtraConfigurationKeys {
        /// Non-empty sorted unexpected key names with raw JSON field payloads discarded.
        unexpected_keys: UnexpectedConfigurationKeys,
    },
}

/// Fieldless collaborator dependencies for [`super::admit_ml_dsa_87_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitMlDsa87SettingsDeps {}

/// Fieldless trusted caller parameters for [`super::admit_ml_dsa_87_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitMlDsa87SettingsParams {}

/// Success arm returned by [`super::admit_ml_dsa_87_settings`] carrying the sealed [`MlDsa87Settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitMlDsa87SettingsSuccessReturn {
    /// Sealed zero-setting operational `ML-DSA-87` settings value.
    pub settings: MlDsa87Settings,
}

/// Two-arm return type for [`super::admit_ml_dsa_87_settings`].
pub type AdmitMlDsa87SettingsReturn =
    Result<AdmitMlDsa87SettingsSuccessReturn, MlDsa87SettingsConfigurationRefusal>;

/// Standalone four-slot validating function signature for [`super::admit_ml_dsa_87_settings`].
pub type AdmitMlDsa87SettingsFn = fn(
    &AdmitMlDsa87SettingsDeps,
    AdmitMlDsa87SettingsParams,
    serde_json::Value,
) -> AdmitMlDsa87SettingsReturn;

/// Boxed `proptest` strategy producing shrinking malformed `serde_json::Value` `ML-DSA-87` settings documents.
#[cfg(any(test, feature = "test-support"))]
pub type MalformedMlDsa87SettingsValueStrategy = BoxedStrategy<serde_json::Value>;

/// Persisted reduced raw-JSON fuzz regression fixture replayed ahead of seeded `proptest` samples (`CR-03`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlDsa87SettingsFuzzRegressionCase {
    /// Reduced UTF-8 JSON bytes replayed against [`super::admit_ml_dsa_87_settings`].
    pub raw_json_bytes: Vec<u8>,
}
