//! Closed non-object JSON value classifier, standalone four-slot settings-admission types,
//! admitted zero-setting value object, and distinct pre-fold configuration refusal for [`super`]
//! (`CR-01`).

use std::collections::BTreeSet;

use cipher_port::declaration::CipherIdentifier;
#[cfg(any(test, feature = "test-support"))]
use proptest::strategy::BoxedStrategy;

/// Closed-set untrusted JSON value classifier in strictly ascending derived `Ord` order, omitting
/// JSON objects so non-object configuration refusals carry a typed closed-set identifier rather
/// than text or raw untrusted JSON values (`CR-01`).
///
/// # Examples
///
/// ```
/// // Covers: CR-01, BRANCH-JSON-VALUE-KIND-NAME
/// // Contract: UnexpectedJsonValueKind::ALL enumerates all five non-object JSON kinds in strictly ascending Ord order and name() maps each variant to its distinct lowercase snake-case spelling.
/// // Arrange: UnexpectedJsonValueKind::ALL.
/// // Act: project name() across every variant in ALL and verify adjacent Ord ordering.
/// // Assert: spellings equal ["null", "boolean", "number", "text", "array"] and every adjacent pair satisfies left < right.
/// use concrete_cipher_aes_256_ctr::settings::UnexpectedJsonValueKind;
///
/// // Arrange
/// let all_kinds = UnexpectedJsonValueKind::ALL;
///
/// // Act
/// let spellings = all_kinds.map(UnexpectedJsonValueKind::name);
/// let strictly_ascending = all_kinds.windows(2).all(|pair| pair[0] < pair[1]);
///
/// // Assert
/// assert_eq!(spellings, ["null", "boolean", "number", "text", "array"]);
/// assert!(strictly_ascending);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnexpectedJsonValueKind {
    /// JSON `null` literal (`"null"`).
    Null,
    /// JSON boolean literal (`"boolean"`).
    Boolean,
    /// JSON numeric literal (`"number"`).
    Number,
    /// JSON string literal (`"text"`).
    Text,
    /// JSON array container (`"array"`).
    Array,
}

/// Fieldless collaborator slot for [`super::admit_settings`], empty because zero-setting
/// admission is a pure synchronous in-memory check calling no ports or inner families (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdmitSettingsDeps {}

/// Fieldless trusted parameter slot for [`super::admit_settings`], empty because this package
/// binds [`CipherIdentifier::Aes256Ctr`] directly (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdmitSettingsParams {}

/// Narrowed boundary payload target representing an admitted empty JSON object (`{}`), serving
/// via `TryFrom<serde_json::Value>` as the single source of truth for untrusted JSON shape
/// narrowing (`CR-01`).
///
/// # Examples
///
/// ```
/// // Covers: CR-01, BRANCH-PAYLOAD-ADMIT-EMPTY-OBJECT, BRANCH-PAYLOAD-REFUSE-NON-OBJECT, BRANCH-PAYLOAD-REFUSE-EXTRA-KEYS
/// // Contract: AdmitSettingsPayload::try_from admits an empty JSON object {}, refuses non-object JSON values with NonObjectDocument, and refuses non-empty JSON objects with UnexpectedKeys in ascending BTreeSet order.
/// // Arrange: an empty JSON object {}, a JSON string holding a sentinel value, and a non-empty JSON object carrying out-of-order extra keys.
/// // Act: call AdmitSettingsPayload::try_from on each JSON value.
/// // Assert: {} returns Ok(AdmitSettingsPayload {}), string returns NonObjectDocument with UnexpectedJsonValueKind::Text, and extra keys return UnexpectedKeys with sorted key names.
/// use std::collections::BTreeSet;
///
/// use cipher_port::declaration::CipherIdentifier;
/// use concrete_cipher_aes_256_ctr::settings::{
///     AdmitSettingsPayload, Aes256CtrSettingsRefusal, UnexpectedJsonValueKind,
/// };
///
/// // Arrange
/// let empty_object = serde_json::json!({});
/// let text_value = serde_json::json!("SENTINEL_TEXT_SECRET");
/// let extra_keys_object = serde_json::json!({
///     "key_bytes": 32,
///     "block_bytes": 16
/// });
///
/// // Act
/// let admitted = AdmitSettingsPayload::try_from(empty_object);
/// let non_object = AdmitSettingsPayload::try_from(text_value);
/// let extra_keys = AdmitSettingsPayload::try_from(extra_keys_object);
///
/// // Assert
/// assert_eq!(admitted, Ok(AdmitSettingsPayload {}));
/// assert_eq!(
///     non_object,
///     Err(Aes256CtrSettingsRefusal::NonObjectDocument {
///         member: CipherIdentifier::Aes256Ctr,
///         actual_kind: UnexpectedJsonValueKind::Text,
///     })
/// );
/// assert_eq!(
///     extra_keys,
///     Err(Aes256CtrSettingsRefusal::UnexpectedKeys {
///         member: CipherIdentifier::Aes256Ctr,
///         unexpected_keys: BTreeSet::from([
///             String::from("block_bytes"),
///             String::from("key_bytes"),
///         ]),
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdmitSettingsPayload {}

/// Admitted zero-setting configuration value object holding private `member` fixed to
/// [`CipherIdentifier::Aes256Ctr`], omitting `Default` and public constructors so downstream
/// `declaration` and `concrete` folders receive settings exclusively through pre-fold
/// [`super::admit_settings`] (`CR-01`).
///
/// # Examples
///
/// ```
/// // Covers: CR-01, BRANCH-ADMIT-EMPTY-SETTINGS, BRANCH-SETTINGS-MEMBER-ACCESSOR
/// // Contract: admit_settings admits an empty JSON object {} and returns an Aes256CtrSettings whose member() returns CipherIdentifier::Aes256Ctr.
/// // Arrange: fieldless AdmitSettingsDeps, AdmitSettingsParams, and empty JSON object {}.
/// // Act: invoke admit_settings(&deps, params, payload) and read settings.member().
/// // Assert: admission succeeds and settings.member() equals CipherIdentifier::Aes256Ctr ("aes_256_ctr").
/// use cipher_port::declaration::CipherIdentifier;
/// use concrete_cipher_aes_256_ctr::settings::{
///     AdmitSettingsDeps, AdmitSettingsParams, Aes256CtrSettingsRefusal, admit_settings,
/// };
///
/// // Arrange
/// let deps = AdmitSettingsDeps {};
/// let params = AdmitSettingsParams {};
/// let payload = serde_json::json!({});
///
/// // Act
/// let outcome = admit_settings(&deps, params, payload)?;
/// let member = outcome.settings.member();
///
/// // Assert
/// assert_eq!(member, CipherIdentifier::Aes256Ctr);
/// assert_eq!(member.name(), "aes_256_ctr");
/// # Ok::<(), Aes256CtrSettingsRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Aes256CtrSettings {
    pub(super) member: CipherIdentifier,
}

/// Named success arm returned by [`super::admit_settings`] carrying the admitted
/// [`Aes256CtrSettings`] value (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSettingsSuccessReturn {
    /// Admitted zero-setting value object fixed to [`CipherIdentifier::Aes256Ctr`].
    pub settings: Aes256CtrSettings,
}

/// Distinct, uniquely owned, secret-free, thread-safe pre-fold configuration refusal for
/// `AES-256-CTR` zero-setting admission (`CR-01`).
///
/// # Examples
///
/// ```
/// // Covers: CR-01, BRANCH-REFUSE-NON-OBJECT-SETTINGS, BRANCH-REFUSE-EXTRA-KEYS-SETTINGS, BRANCH-SETTINGS-MEMBER-ACCESSOR
/// // Contract: admit_settings refuses non-object JSON values with NonObjectDocument and non-empty JSON objects with UnexpectedKeys in ascending BTreeSet order, exposing CipherIdentifier::Aes256Ctr via member() with None Error::source and secret-free Display.
/// // Arrange: fieldless deps/params, a JSON array holding a sentinel secret, and an object carrying out-of-order extra keys with sentinel secret values.
/// // Act: invoke admit_settings on both invalid documents and inspect member(), Error::source(), and Display output.
/// // Assert: each returns the exact expected Aes256CtrSettingsRefusal variant, member() equals CipherIdentifier::Aes256Ctr, source() is None, and Display names "aes_256_ctr" and metadata while omitting sentinel secret values.
/// use std::collections::BTreeSet;
/// use std::error::Error;
///
/// use cipher_port::declaration::CipherIdentifier;
/// use concrete_cipher_aes_256_ctr::settings::{
///     AdmitSettingsDeps, AdmitSettingsParams, Aes256CtrSettingsRefusal, UnexpectedJsonValueKind,
///     admit_settings,
/// };
///
/// // Arrange
/// let deps = AdmitSettingsDeps {};
/// let params = AdmitSettingsParams {};
///
/// // Act
/// let array_outcome = admit_settings(&deps, params, serde_json::json!(["SENTINEL_ARRAY_SECRET"]));
/// let extra_outcome = admit_settings(
///     &deps,
///     params,
///     serde_json::json!({
///         "counter_layout": "96/32",
///         "block_bytes": "SENTINEL_KEY_SECRET"
///     }),
/// );
///
/// // Assert
/// let expected_array = Aes256CtrSettingsRefusal::NonObjectDocument {
///     member: CipherIdentifier::Aes256Ctr,
///     actual_kind: UnexpectedJsonValueKind::Array,
/// };
/// let expected_extra = Aes256CtrSettingsRefusal::UnexpectedKeys {
///     member: CipherIdentifier::Aes256Ctr,
///     unexpected_keys: BTreeSet::from([
///         String::from("block_bytes"),
///         String::from("counter_layout"),
///     ]),
/// };
/// assert_eq!(array_outcome, Err(expected_array.clone()));
/// assert_eq!(extra_outcome, Err(expected_extra.clone()));
/// assert_eq!(expected_array.member(), CipherIdentifier::Aes256Ctr);
/// assert_eq!(expected_extra.member(), CipherIdentifier::Aes256Ctr);
/// assert!(expected_array.source().is_none());
/// assert!(expected_extra.source().is_none());
/// let array_display = expected_array.to_string();
/// let extra_display = expected_extra.to_string();
/// assert!(array_display.contains("aes_256_ctr"));
/// assert!(array_display.contains("array"));
/// assert!(!array_display.contains("SENTINEL_ARRAY_SECRET"));
/// assert!(extra_display.contains("aes_256_ctr"));
/// assert!(extra_display.contains("block_bytes, counter_layout"));
/// assert!(!extra_display.contains("SENTINEL_KEY_SECRET"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Aes256CtrSettingsRefusal {
    /// Untrusted configuration value was not a JSON object (`{}`).
    NonObjectDocument {
        /// Fixed payload-cipher member identifier ([`CipherIdentifier::Aes256Ctr`]).
        member: CipherIdentifier,
        /// Closed non-object JSON value kind observed before discarding the raw JSON value.
        actual_kind: UnexpectedJsonValueKind,
    },
    /// Untrusted configuration JSON object carried one or more extra keys.
    UnexpectedKeys {
        /// Fixed payload-cipher member identifier ([`CipherIdentifier::Aes256Ctr`]).
        member: CipherIdentifier,
        /// Deterministic ascending set of extra key names with every associated JSON value
        /// discarded.
        unexpected_keys: BTreeSet<String>,
    },
}

/// Named error arm alias returned by [`super::admit_settings`] (`CR-01`).
pub type AdmitSettingsErrorReturn = Aes256CtrSettingsRefusal;

/// Named two-arm outcome returned by [`super::admit_settings`] (`CR-01`).
pub type AdmitSettingsReturn = Result<AdmitSettingsSuccessReturn, AdmitSettingsErrorReturn>;

/// Named four-slot validating function pointer signature for [`super::admit_settings`] (`CR-01`).
pub type AdmitSettingsFn =
    fn(&AdmitSettingsDeps, AdmitSettingsParams, serde_json::Value) -> AdmitSettingsReturn;

/// Named shrinking `proptest` strategy producing malformed [`serde_json::Value`] configuration
/// documents refused by [`super::admit_settings`] (`CR-01`).
#[cfg(any(test, feature = "test-support"))]
pub type MalformedSettingsDocumentStrategy = BoxedStrategy<serde_json::Value>;

/// Persisted reduced raw-JSON regression fixture replayed ahead of newly generated seeded
/// `proptest` samples (`CR-01`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsRegressionCase {
    /// Stable descriptive identifier for this persisted regression fixture.
    pub case_name: &'static str,
    /// Reduced UTF-8 JSON document replayed against [`super::AdmitSettingsPayload::try_from`] and
    /// [`super::admit_settings`].
    pub raw_json: &'static str,
}
