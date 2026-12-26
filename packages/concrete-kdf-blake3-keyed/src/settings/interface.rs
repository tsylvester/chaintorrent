//! Diagnostic capture bounds, closed non-object JSON value classifier, admitted zero-setting
//! value object, distinct pre-fold configuration refusal error, and standalone four-slot
//! admission signature types for [`super`].

use std::collections::BTreeSet;

use kdf_port::declaration::KdfIdentifier;

/// Maximum number of lexicographically smallest unexpected key names retained in
/// [`Blake3KeyedSettingsError::UnexpectedKeys`] (`16`).
pub const MAX_REPORTED_UNEXPECTED_KEYS: usize = 16;

/// Maximum UTF-8 scalar-boundary byte length retained per unexpected key name in
/// [`Blake3KeyedSettingsError::UnexpectedKeys`] (`128`).
pub const MAX_REPORTED_KEY_NAME_BYTES: usize = 128;

const _: () = assert!(MAX_REPORTED_UNEXPECTED_KEYS > 0);
const _: () = assert!(MAX_REPORTED_KEY_NAME_BYTES >= 4);

/// Closed non-object JSON value classifier in strictly ascending `Ord` order, omitting `Object`
/// by construction so an `Object` value cannot populate
/// [`Blake3KeyedSettingsError::NonObjectDocument`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, BRANCH-VALUE-KIND-SPELLING
/// // Contract: UnexpectedSettingsValueKind::ALL enumerates all five non-object JSON kinds in strictly ascending Ord order and name() maps each closed variant to its distinct canonical lowercase snake-case spelling.
/// // Arrange: UnexpectedSettingsValueKind::ALL.
/// // Act: project name() across every variant in ALL and check adjacent Ord ordering.
/// // Assert: spellings equal ["null", "boolean", "number", "string", "array"] and every adjacent pair satisfies left < right.
/// use concrete_kdf_blake3_keyed::settings::UnexpectedSettingsValueKind;
///
/// // Arrange
/// let all_kinds = UnexpectedSettingsValueKind::ALL;
///
/// // Act
/// let spellings = all_kinds.map(UnexpectedSettingsValueKind::name);
/// let strictly_ascending = all_kinds.windows(2).all(|pair| pair[0] < pair[1]);
///
/// // Assert
/// assert_eq!(
///     spellings,
///     ["null", "boolean", "number", "string", "array"]
/// );
/// assert!(strictly_ascending);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnexpectedSettingsValueKind {
    /// JSON `null` literal (`"null"`).
    Null,
    /// JSON boolean literal (`"boolean"`).
    Boolean,
    /// JSON numeric literal (`"number"`).
    Number,
    /// JSON string literal (`"string"`).
    String,
    /// JSON array container (`"array"`).
    Array,
}

/// Admitted zero-setting configuration value object pinned strictly to
/// [`KdfIdentifier::Blake3Keyed`], omitting `Default` so values are constructed exclusively by
/// [`super::admit_settings`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, BRANCH-SETTINGS-EMPTY-OBJECT-ADMITTED
/// // Contract: admit_settings admits an empty JSON object {} and constructs a Blake3KeyedSettings whose member() returns KdfIdentifier::Blake3Keyed.
/// // Arrange: fieldless AdmitSettingsDeps, AdmitSettingsParams, and an empty JSON object {}.
/// // Act: call admit_settings(&deps, params, payload) and read settings.member().
/// // Assert: admission succeeds and settings.member() equals KdfIdentifier::Blake3Keyed.
/// use concrete_kdf_blake3_keyed::settings::{
///     AdmitSettingsDeps, AdmitSettingsParams, Blake3KeyedSettingsError, admit_settings,
/// };
/// use kdf_port::declaration::KdfIdentifier;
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
/// assert_eq!(member, KdfIdentifier::Blake3Keyed);
/// # Ok::<(), Blake3KeyedSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Blake3KeyedSettings {
    pub(super) member: KdfIdentifier,
}

/// Fieldless collaborator slot for [`super::admit_settings`], holding zero injected ports because
/// pure zero-setting admission invokes no external port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitSettingsDeps {}

/// Fieldless trusted parameter slot for [`super::admit_settings`] because
/// [`KdfIdentifier::Blake3Keyed`] accepts zero operational parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitSettingsParams {}

/// Success arm wrapper returned by [`super::admit_settings`] carrying the admitted
/// [`Blake3KeyedSettings`] token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSettingsSuccessReturn {
    /// Admitted zero-setting configuration value pinned to [`KdfIdentifier::Blake3Keyed`].
    pub settings: Blake3KeyedSettings,
}

/// Distinct, uniquely owned, secret-free, thread-safe pre-fold configuration refusal for
/// classical `BLAKE3` keyed derivation zero-setting admission.
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, BRANCH-SETTINGS-NON-OBJECT-DOCUMENT, BRANCH-SETTINGS-UNEXPECTED-KEYS
/// // Contract: admit_settings refuses non-object JSON roots with NonObjectDocument and non-empty JSON objects with bounded UnexpectedKeys carrying KdfIdentifier::Blake3Keyed without retaining or rendering raw JSON values.
/// // Arrange: fieldless deps/params, a JSON array carrying a sentinel secret element, a single-key object carrying a sentinel secret value, and an overlong-key object exceeding MAX_REPORTED_KEY_NAME_BYTES.
/// // Act: invoke admit_settings on each invalid payload and inspect member(), Error::source(), and Display text.
/// // Assert: each call returns the exact expected Blake3KeyedSettingsError variant with member() == KdfIdentifier::Blake3Keyed, source().is_none(), truncated key within MAX_REPORTED_KEY_NAME_BYTES, and secret values omitted from Display.
/// use std::collections::BTreeSet;
/// use std::error::Error;
/// use concrete_kdf_blake3_keyed::settings::{
///     AdmitSettingsDeps, AdmitSettingsParams, Blake3KeyedSettingsError,
///     MAX_REPORTED_KEY_NAME_BYTES, UnexpectedSettingsValueKind, admit_settings,
/// };
/// use kdf_port::declaration::KdfIdentifier;
///
/// // Arrange
/// let deps = AdmitSettingsDeps {};
/// let params = AdmitSettingsParams {};
/// let overlong_key = "k".repeat(MAX_REPORTED_KEY_NAME_BYTES + 12);
/// let mut overlong_entries = serde_json::Map::new();
/// overlong_entries.insert(
///     overlong_key,
///     serde_json::Value::String(String::from("SENTINEL_SECRET_VALUE")),
/// );
///
/// // Act
/// let non_object_err = admit_settings(
///     &deps,
///     params,
///     serde_json::json!(["SENTINEL_ARRAY_SECRET"]),
/// )
/// .expect_err("non-object array must be refused");
/// let extra_key_err = admit_settings(
///     &deps,
///     params,
///     serde_json::json!({ "extra_knob": "SENTINEL_SECRET_VALUE" }),
/// )
/// .expect_err("non-empty object must be refused");
/// let overlong_err = admit_settings(
///     &deps,
///     params,
///     serde_json::Value::Object(overlong_entries),
/// )
/// .expect_err("overlong key object must be refused");
///
/// // Assert
/// assert_eq!(
///     non_object_err,
///     Blake3KeyedSettingsError::NonObjectDocument {
///         member: KdfIdentifier::Blake3Keyed,
///         actual_kind: UnexpectedSettingsValueKind::Array,
///     }
/// );
/// assert_eq!(
///     extra_key_err,
///     Blake3KeyedSettingsError::UnexpectedKeys {
///         member: KdfIdentifier::Blake3Keyed,
///         unexpected_key_count: 1,
///         reported_keys: BTreeSet::from([String::from("extra_knob")]),
///     }
/// );
/// assert_eq!(
///     overlong_err,
///     Blake3KeyedSettingsError::UnexpectedKeys {
///         member: KdfIdentifier::Blake3Keyed,
///         unexpected_key_count: 1,
///         reported_keys: BTreeSet::from(["k".repeat(MAX_REPORTED_KEY_NAME_BYTES)]),
///     }
/// );
/// assert_eq!(non_object_err.member(), KdfIdentifier::Blake3Keyed);
/// assert_eq!(extra_key_err.member(), KdfIdentifier::Blake3Keyed);
/// assert_eq!(overlong_err.member(), KdfIdentifier::Blake3Keyed);
/// assert!(non_object_err.source().is_none());
/// assert!(extra_key_err.source().is_none());
/// assert!(overlong_err.source().is_none());
/// assert!(!non_object_err.to_string().contains("SENTINEL_ARRAY_SECRET"));
/// assert!(!extra_key_err.to_string().contains("SENTINEL_SECRET_VALUE"));
/// assert!(!overlong_err.to_string().contains("SENTINEL_SECRET_VALUE"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Blake3KeyedSettingsError {
    /// Configuration JSON root was not a JSON object (`{}`).
    NonObjectDocument {
        /// Fixed member identifier ([`KdfIdentifier::Blake3Keyed`]).
        member: KdfIdentifier,
        /// Closed non-object JSON value kind observed before discarding raw payload contents.
        actual_kind: UnexpectedSettingsValueKind,
    },
    /// Configuration JSON object carried one or more unexpected keys (`unexpected_key_count >= 1`).
    UnexpectedKeys {
        /// Fixed member identifier ([`KdfIdentifier::Blake3Keyed`]).
        member: KdfIdentifier,
        /// Exact total count of unexpected keys present in the refused JSON object.
        unexpected_key_count: usize,
        /// Deterministic lexicographically smallest unexpected key names, bounded by
        /// [`MAX_REPORTED_UNEXPECTED_KEYS`] entries and [`MAX_REPORTED_KEY_NAME_BYTES`] bytes per
        /// key on a UTF-8 scalar boundary, with all JSON values discarded.
        reported_keys: BTreeSet<String>,
    },
}

/// Error arm alias returned by [`super::admit_settings`].
pub type AdmitSettingsErrorReturn = Blake3KeyedSettingsError;

/// Two-arm return alias for [`super::admit_settings`].
pub type AdmitSettingsReturn = Result<AdmitSettingsSuccessReturn, AdmitSettingsErrorReturn>;

/// Standalone four-slot validating function-pointer signature for [`super::admit_settings`].
pub type AdmitSettingsFn =
    fn(&AdmitSettingsDeps, AdmitSettingsParams, serde_json::Value) -> AdmitSettingsReturn;
