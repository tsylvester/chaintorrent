//! Public constants, closed JSON document-kind identifier, narrowed payload and settings value objects, standalone admission signature types, and secret-free configuration refusal for [`super`].

use std::collections::BTreeSet;

use kdf_port::declaration::KdfIdentifier;

/// Canonical `kdf-port` member identifier owned by `concrete-kdf-kmac256` ([`KdfIdentifier::Kmac256`]).
pub const KMAC256_MEMBER_IDENTIFIER: KdfIdentifier = KdfIdentifier::Kmac256;

/// Number of operational configuration settings declared by `concrete-kdf-kmac256` (`0_usize`).
pub const KMAC256_DECLARED_SETTING_COUNT: usize = 0_usize;

/// Closed structural JSON document-kind identifier classifying untrusted configuration documents without retaining untrusted values (`CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, BRANCH-JSON-KIND-SPELLING, BRANCH-JSON-KIND-WIRE-CODE, BRANCH-JSON-KIND-FROM-VALUE, BRANCH-JSON-KIND-ADMIT-KNOWN-NAME, BRANCH-JSON-KIND-REFUSE-UNKNOWN-NAME, BRANCH-JSON-KIND-ADMIT-KNOWN-WIRE-CODE, BRANCH-JSON-KIND-REFUSE-UNKNOWN-WIRE-CODE
/// // Contract: Kmac256SettingsJsonKind classifies serde_json::Value instances without retaining payload data, projects distinct lowercase spellings and nonzero wire codes across 1..=6, admits valid names and codes, and refuses unknown names and reserved 0_u8 codes.
/// // Arrange: an empty JSON object, a JSON array, canonical "object" spelling, wire code 6_u8, unrecognized "dict" spelling, and reserved 0_u8 wire code.
/// // Act: classify the JSON values and admit both valid and invalid spellings and wire codes.
/// // Assert: object and array classify accurately, valid name and wire code round-trip to Object, and unknown name and reserved 0_u8 fail closed with typed refusals.
/// use concrete_kdf_kmac256::settings::{
///     Kmac256SettingsConfigurationRefusal, Kmac256SettingsJsonKind,
/// };
///
/// // Arrange
/// let empty_object = serde_json::Value::Object(serde_json::Map::new());
/// let empty_array = serde_json::Value::Array(Vec::new());
///
/// // Act
/// let object_kind = Kmac256SettingsJsonKind::from_json_value(&empty_object);
/// let array_kind = Kmac256SettingsJsonKind::from_json_value(&empty_array);
/// let admitted_by_name = Kmac256SettingsJsonKind::try_from_name("object");
/// let admitted_by_code = Kmac256SettingsJsonKind::try_from_wire_code(6_u8);
/// let refused_name = Kmac256SettingsJsonKind::try_from_name("dict");
/// let refused_zero_code = Kmac256SettingsJsonKind::try_from_wire_code(0_u8);
///
/// // Assert
/// assert_eq!(object_kind, Kmac256SettingsJsonKind::Object);
/// assert_eq!(object_kind.name(), "object");
/// assert_eq!(object_kind.wire_code(), 6_u8);
/// assert_eq!(array_kind, Kmac256SettingsJsonKind::Array);
/// assert_eq!(admitted_by_name, Ok(Kmac256SettingsJsonKind::Object));
/// assert_eq!(admitted_by_code, Ok(Kmac256SettingsJsonKind::Object));
/// assert_eq!(
///     refused_name,
///     Err(Kmac256SettingsConfigurationRefusal::UnrecognizedJsonKindName {
///         unrecognized_name: "dict".to_owned(),
///     })
/// );
/// assert_eq!(
///     refused_zero_code,
///     Err(Kmac256SettingsConfigurationRefusal::InvalidJsonKindWireCode { wire_code: 0_u8 })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kmac256SettingsJsonKind {
    /// JSON `null` literal (`"null"`, wire code `1_u8`).
    Null,
    /// JSON boolean scalar (`"bool"`, wire code `2_u8`).
    Bool,
    /// JSON numeric scalar (`"number"`, wire code `3_u8`).
    Number,
    /// JSON string scalar (`"string"`, wire code `4_u8`).
    String,
    /// JSON ordered sequence (`"array"`, wire code `5_u8`).
    Array,
    /// JSON key-value map (`"object"`, wire code `6_u8`).
    Object,
}

/// Two-arm return type for [`Kmac256SettingsJsonKind`] boundary name and wire-code admissions.
pub type Kmac256SettingsJsonKindAdmissionReturn =
    Result<Kmac256SettingsJsonKind, Kmac256SettingsConfigurationRefusal>;

/// Typed empty-object constructor parameters for [`AdmitKmac256SettingsPayload::from_empty_object`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitKmac256SettingsEmptyObjectParams {}

/// Untrusted JSON constructor parameters for [`AdmitKmac256SettingsPayload::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitKmac256SettingsPayloadConstructorParams {
    /// Raw untrusted configuration JSON document to validate as an empty JSON object (`{}`).
    pub document: serde_json::Value,
}

/// Two-arm return type for [`AdmitKmac256SettingsPayload::try_new`].
pub type AdmitKmac256SettingsPayloadTryNewReturn =
    Result<AdmitKmac256SettingsPayload, Kmac256SettingsConfigurationRefusal>;

/// Narrowed zero-setting configuration payload proven to represent an empty JSON object (`{}`) (`CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, BRANCH-PAYLOAD-NON-OBJECT-DOCUMENT, BRANCH-PAYLOAD-UNEXPECTED-KEYS, BRANCH-PAYLOAD-EMPTY-OBJECT-ADMITTED
/// // Contract: AdmitKmac256SettingsPayload admits an empty JSON object, matches its infallible constructor, and refuses non-object documents and extra keys.
/// // Arrange: an empty JSON object, a JSON boolean literal, and a non-empty JSON object containing an unexpected key.
/// // Act: call AdmitKmac256SettingsPayload::try_new on all three documents and AdmitKmac256SettingsPayload::from_empty_object.
/// // Assert: empty object equals the infallible empty-object payload, boolean is refused with NonObjectDocument, and extra key is refused with UnexpectedKeys.
/// use std::collections::BTreeSet;
///
/// use concrete_kdf_kmac256::settings::{
///     AdmitKmac256SettingsEmptyObjectParams, AdmitKmac256SettingsPayload,
///     AdmitKmac256SettingsPayloadConstructorParams, Kmac256SettingsConfigurationRefusal,
///     Kmac256SettingsJsonKind,
/// };
/// use kdf_port::declaration::KdfIdentifier;
///
/// // Arrange
/// let empty_doc = serde_json::Value::Object(serde_json::Map::new());
/// let non_object_doc = serde_json::Value::Bool(true);
/// let mut extra_map = serde_json::Map::new();
/// extra_map.insert(
///     "customization".to_owned(),
///     serde_json::Value::String("override".to_owned()),
/// );
/// let extra_doc = serde_json::Value::Object(extra_map);
///
/// // Act
/// let admitted = AdmitKmac256SettingsPayload::try_new(
///     AdmitKmac256SettingsPayloadConstructorParams { document: empty_doc },
/// );
/// let typed_empty = AdmitKmac256SettingsPayload::from_empty_object(
///     AdmitKmac256SettingsEmptyObjectParams {},
/// );
/// let refused_non_object = AdmitKmac256SettingsPayload::try_new(
///     AdmitKmac256SettingsPayloadConstructorParams {
///         document: non_object_doc,
///     },
/// );
/// let refused_extra = AdmitKmac256SettingsPayload::try_new(
///     AdmitKmac256SettingsPayloadConstructorParams {
///         document: extra_doc,
///     },
/// );
///
/// // Assert
/// assert_eq!(admitted, Ok(typed_empty));
/// assert_eq!(
///     refused_non_object,
///     Err(Kmac256SettingsConfigurationRefusal::NonObjectDocument {
///         member: KdfIdentifier::Kmac256,
///         actual_kind: Kmac256SettingsJsonKind::Bool,
///     })
/// );
/// assert_eq!(
///     refused_extra,
///     Err(Kmac256SettingsConfigurationRefusal::UnexpectedKeys {
///         member: KdfIdentifier::Kmac256,
///         unexpected_keys: BTreeSet::from(["customization".to_owned()]),
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitKmac256SettingsPayload {
    pub(super) admitted_empty_object: (),
}

/// Validated payload constructor parameters for [`Kmac256Settings::from_admitted_payload`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256SettingsAdmittedParams {
    /// Previously admitted empty-object payload proof.
    pub payload: AdmitKmac256SettingsPayload,
}

/// Untrusted JSON constructor parameters for [`Kmac256Settings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kmac256SettingsConstructorParams {
    /// Raw untrusted configuration JSON document to validate as an empty JSON object (`{}`).
    pub document: serde_json::Value,
}

/// Two-arm return type for [`Kmac256Settings::try_new`].
pub type Kmac256SettingsTryNewReturn = Result<Kmac256Settings, Kmac256SettingsConfigurationRefusal>;

/// Admitted zero-setting operational configuration value object for [`KdfIdentifier::Kmac256`] (`CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, BRANCH-PAYLOAD-EMPTY-OBJECT-ADMITTED, BRANCH-ADMIT-SETTINGS-EMPTY-OBJECT@v2, BRANCH-ADMIT-SETTINGS-MEMBER-MISMATCH@v2
/// // Contract: Kmac256Settings and admit_kmac256_settings admit an empty JSON object for KdfIdentifier::Kmac256 with zero declared settings and refuse mismatched KdfIdentifier::Blake3Keyed selection.
/// // Arrange: fieldless AdmitKmac256SettingsDeps, KdfIdentifier::Kmac256 and KdfIdentifier::Blake3Keyed parameters, and empty JSON objects.
/// // Act: invoke admit_kmac256_settings for both member identifiers and inspect admitted settings projections.
/// // Assert: Kmac256 admission succeeds with member() == KdfIdentifier::Kmac256 and declared_setting_count() == 0, and Blake3Keyed fails closed with MemberMismatch.
/// use concrete_kdf_kmac256::settings::{
///     AdmitKmac256SettingsDeps, AdmitKmac256SettingsParams, AdmitKmac256SettingsSuccessReturn,
///     KMAC256_DECLARED_SETTING_COUNT, KMAC256_MEMBER_IDENTIFIER, Kmac256Settings,
///     Kmac256SettingsConfigurationRefusal, Kmac256SettingsConstructorParams,
///     admit_kmac256_settings,
/// };
/// use kdf_port::declaration::KdfIdentifier;
///
/// // Arrange
/// let deps = AdmitKmac256SettingsDeps {};
/// let kmac_params = AdmitKmac256SettingsParams {
///     member: KdfIdentifier::Kmac256,
/// };
/// let blake3_params = AdmitKmac256SettingsParams {
///     member: KdfIdentifier::Blake3Keyed,
/// };
///
/// // Act
/// let direct_settings = Kmac256Settings::try_new(Kmac256SettingsConstructorParams {
///     document: serde_json::Value::Object(serde_json::Map::new()),
/// });
/// let admitted = admit_kmac256_settings(
///     &deps,
///     kmac_params,
///     serde_json::Value::Object(serde_json::Map::new()),
/// );
/// let mismatched = admit_kmac256_settings(
///     &deps,
///     blake3_params,
///     serde_json::Value::Object(serde_json::Map::new()),
/// );
///
/// // Assert
/// let expected_settings = direct_settings.unwrap();
/// assert_eq!(expected_settings.member(), KMAC256_MEMBER_IDENTIFIER);
/// assert_eq!(
///     expected_settings.declared_setting_count(),
///     KMAC256_DECLARED_SETTING_COUNT
/// );
/// assert_eq!(
///     admitted,
///     Ok(AdmitKmac256SettingsSuccessReturn {
///         settings: expected_settings,
///     })
/// );
/// assert_eq!(
///     mismatched,
///     Err(Kmac256SettingsConfigurationRefusal::MemberMismatch {
///         expected_member: KdfIdentifier::Kmac256,
///         actual_member: KdfIdentifier::Blake3Keyed,
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256Settings {
    pub(super) payload: AdmitKmac256SettingsPayload,
}

/// Fieldless collaborator slot for [`super::admit_kmac256_settings`], holding zero unused handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitKmac256SettingsDeps {}

/// Trusted caller parameters for [`super::admit_kmac256_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitKmac256SettingsParams {
    /// Selected `kdf-port` member identifier that must equal [`KdfIdentifier::Kmac256`].
    pub member: KdfIdentifier,
}

/// Success arm wrapper returned by [`super::admit_kmac256_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitKmac256SettingsSuccessReturn {
    /// Admitted zero-setting configuration record for [`KdfIdentifier::Kmac256`].
    pub settings: Kmac256Settings,
}

/// Error arm alias returned by [`super::admit_kmac256_settings`].
pub type AdmitKmac256SettingsErrorReturn = Kmac256SettingsConfigurationRefusal;

/// Two-arm outcome returned by [`super::admit_kmac256_settings`].
pub type AdmitKmac256SettingsReturn =
    Result<AdmitKmac256SettingsSuccessReturn, AdmitKmac256SettingsErrorReturn>;

/// Standalone validating function pointer signature for [`super::admit_kmac256_settings`].
pub type AdmitKmac256SettingsFn = fn(
    &AdmitKmac256SettingsDeps,
    AdmitKmac256SettingsParams,
    serde_json::Value,
) -> AdmitKmac256SettingsReturn;

/// Uniquely owned, secret-free, thread-safe pre-run configuration refusal for `concrete-kdf-kmac256` settings intake (`CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, BRANCH-ADMIT-SETTINGS-EXTRA-KEYS@v2, BRANCH-SETTINGS-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-SETTINGS-CLOSED-SET-ORDER
/// // Contract: Kmac256SettingsConfigurationRefusal drops untrusted JSON values, formats secret-free Display diagnostics with None Error::source, and orders closed sets strictly along ALL.
/// // Arrange: a JSON object carrying an unexpected key with a sentinel secret value, and Kmac256SettingsJsonKind::ALL.
/// // Act: refuse the non-empty settings document via admit_kmac256_settings, format the refusal via Display, query Error::source, and check Kmac256SettingsJsonKind::ALL ordering.
/// // Assert: Display names the canonical member spelling and key name while omitting the sentinel value, Error::source is None, and ALL is strictly ascending.
/// use std::error::Error;
///
/// use concrete_kdf_kmac256::settings::{
///     AdmitKmac256SettingsDeps, AdmitKmac256SettingsParams, Kmac256SettingsJsonKind,
///     admit_kmac256_settings,
/// };
/// use kdf_port::declaration::KdfIdentifier;
///
/// // Arrange
/// let deps = AdmitKmac256SettingsDeps {};
/// let params = AdmitKmac256SettingsParams {
///     member: KdfIdentifier::Kmac256,
/// };
/// let mut raw_map = serde_json::Map::new();
/// raw_map.insert(
///     "secret_key".to_owned(),
///     serde_json::Value::String("SENTINEL_RAW_SECRET".to_owned()),
/// );
///
/// // Act
/// let refusal = admit_kmac256_settings(&deps, params, serde_json::Value::Object(raw_map))
///     .unwrap_err();
/// let rendered = refusal.to_string();
///
/// // Assert
/// assert!(rendered.contains("kmac256"));
/// assert!(rendered.contains("secret_key"));
/// assert!(!rendered.contains("SENTINEL_RAW_SECRET"));
/// assert!(refusal.source().is_none());
/// assert!(Kmac256SettingsJsonKind::ALL.windows(2).all(|pair| pair[0] < pair[1]));
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kmac256SettingsConfigurationRefusal {
    /// Boundary JSON document-kind spelling did not match any variant in [`Kmac256SettingsJsonKind::ALL`].
    UnrecognizedJsonKindName {
        /// Raw unrecognized boundary spelling rejected at intake.
        unrecognized_name: String,
    },
    /// Boundary JSON document-kind `u8` wire code was `0_u8` or outside `1_u8..=6_u8`.
    InvalidJsonKindWireCode {
        /// Raw unrecognized or reserved `u8` wire code rejected at intake.
        wire_code: u8,
    },
    /// Configuration JSON document was not a JSON object (`{}`).
    NonObjectDocument {
        /// Owning `kdf-port` member identifier ([`KdfIdentifier::Kmac256`]).
        member: KdfIdentifier,
        /// Structural JSON kind of the rejected non-object document.
        actual_kind: Kmac256SettingsJsonKind,
    },
    /// Configuration JSON object contained one or more unexpected setting keys on the zero-setting `KMAC256` member.
    UnexpectedKeys {
        /// Owning `kdf-port` member identifier ([`KdfIdentifier::Kmac256`]).
        member: KdfIdentifier,
        /// Canonically ordered set of unexpected setting key names (with all untrusted JSON values dropped).
        unexpected_keys: BTreeSet<String>,
    },
    /// Caller requested `concrete-kdf-kmac256` settings admission for a non-`Kmac256` family member selection.
    MemberMismatch {
        /// Expected member identifier ([`KdfIdentifier::Kmac256`]).
        expected_member: KdfIdentifier,
        /// Actual non-`Kmac256` member identifier supplied in [`AdmitKmac256SettingsParams`].
        actual_member: KdfIdentifier,
    },
}
