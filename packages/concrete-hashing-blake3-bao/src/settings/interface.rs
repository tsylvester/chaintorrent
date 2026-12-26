//! Diagnostic and fuzz bounds, closed non-object JSON kind identifier, admitted zero-setting value,
//! distinct pre-fold configuration refusal error, and standalone four-slot admission signature
//! types for [`super`].

use std::collections::BTreeSet;

use hashing_port::declaration::HashingIdentifier;

/// Maximum number of lexicographically smallest unexpected keys retained in
/// [`Blake3BaoSettingsError::UnexpectedSettingsKeys`] (`16`).
pub const MAX_UNEXPECTED_KEY_NAMES_REPORTED: usize = 16;

/// Maximum UTF-8 byte length of each unexpected key name retained in
/// [`Blake3BaoSettingsError::UnexpectedSettingsKeys`] (`128`), truncated on a valid UTF-8
/// character boundary.
pub const MAX_UNEXPECTED_KEY_NAME_BYTES: usize = 128;

/// Maximum raw byte length admitted by the `settings` fuzz target (`4_096`, `4 KiB`).
pub const MAX_SETTINGS_FUZZ_INPUT_BYTES: usize = 4_096;

const _: () = assert!(MAX_UNEXPECTED_KEY_NAMES_REPORTED > 0);
const _: () = assert!(MAX_UNEXPECTED_KEY_NAME_BYTES >= 4);
const _: () = assert!(MAX_SETTINGS_FUZZ_INPUT_BYTES > MAX_UNEXPECTED_KEY_NAME_BYTES);

/// Closed non-object JSON value-kind identifier in declared ascending `Ord` order, omitting
/// `Object` so reporting a JSON object as [`Blake3BaoSettingsError::NonObjectDocument`] is
/// unrepresentable.
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v2, BRANCH-JSON-KIND-NAME
/// // Contract: Blake3BaoSettingsJsonKind::ALL enumerates all five non-object JSON kinds in strictly ascending Ord order and name() maps each variant to its canonical lowercase spelling.
/// // Arrange: Blake3BaoSettingsJsonKind::ALL.
/// // Act: project name() across every variant in ALL and check adjacent Ord ordering.
/// // Assert: spellings equal ["null", "bool", "number", "string", "array"] and every adjacent pair satisfies left < right.
/// use concrete_hashing_blake3_bao::settings::Blake3BaoSettingsJsonKind;
///
/// // Arrange
/// let all_kinds = Blake3BaoSettingsJsonKind::ALL;
///
/// // Act
/// let spellings = all_kinds.map(Blake3BaoSettingsJsonKind::name);
/// let strictly_ascending = all_kinds.windows(2).all(|pair| pair[0] < pair[1]);
///
/// // Assert
/// assert_eq!(spellings, ["null", "bool", "number", "string", "array"]);
/// assert!(strictly_ascending);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Blake3BaoSettingsJsonKind {
    /// JSON `null` literal (`"null"`).
    Null,
    /// JSON boolean literal (`"bool"`).
    Bool,
    /// JSON numeric literal (`"number"`).
    Number,
    /// JSON string literal (`"string"`).
    String,
    /// JSON array container (`"array"`).
    Array,
}

/// Admitted zero-setting configuration token fixed to [`HashingIdentifier::Blake3Bao`], omitting
/// `Default` so values are constructed exclusively through [`super::admit_blake3_bao_settings`].
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v2, BRANCH-ADMIT-EMPTY-OBJECT@v2, BRANCH-SETTINGS-MEMBER-IDENTIFIER
/// // Contract: admit_blake3_bao_settings admits an empty JSON object {} and returns a Blake3BaoSettings token whose member_identifier() is HashingIdentifier::Blake3Bao.
/// // Arrange: fieldless AdmitBlake3BaoSettingsDeps, AdmitBlake3BaoSettingsParams, and empty JSON object {}.
/// // Act: call admit_blake3_bao_settings(&deps, params, payload) and read member_identifier().
/// // Assert: admission succeeds and settings.member_identifier() equals HashingIdentifier::Blake3Bao.
/// use concrete_hashing_blake3_bao::settings::{
///     AdmitBlake3BaoSettingsDeps, AdmitBlake3BaoSettingsParams, Blake3BaoSettingsError,
///     admit_blake3_bao_settings,
/// };
/// use hashing_port::declaration::HashingIdentifier;
///
/// // Arrange
/// let deps = AdmitBlake3BaoSettingsDeps {};
/// let params = AdmitBlake3BaoSettingsParams {};
/// let payload = serde_json::json!({});
///
/// // Act
/// let outcome = admit_blake3_bao_settings(&deps, params, payload)?;
/// let member = outcome.settings.member_identifier();
///
/// // Assert
/// assert_eq!(member, HashingIdentifier::Blake3Bao);
/// # Ok::<(), Blake3BaoSettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Blake3BaoSettings {
    pub(super) member_identifier: HashingIdentifier,
}

/// Distinct, uniquely owned, secret-free, thread-safe pre-fold configuration refusal for
/// `BLAKE3`/`Bao` zero-setting admission.
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v2, BRANCH-REFUSE-NON-OBJECT-DOCUMENT@v2, BRANCH-REFUSE-UNEXPECTED-SETTINGS-KEYS@v2, BRANCH-REFUSE-BOUNDED-UNEXPECTED-KEYS@v2, BRANCH-SETTINGS-ERROR-MEMBER-IDENTIFIER
/// // Contract: admit_blake3_bao_settings refuses non-object documents and unexpected keys (bounded by count and UTF-8 byte length) with Blake3BaoSettingsError carrying HashingIdentifier::Blake3Bao without leaking JSON values.
/// // Arrange: fieldless deps/params, a JSON array with a secret element, a single-key object with a secret value, and an overlong-key object.
/// // Act: invoke admit_blake3_bao_settings on each invalid document and inspect member_identifier() and Display output.
/// // Assert: each call returns the exact expected Blake3BaoSettingsError variant reporting HashingIdentifier::Blake3Bao, truncating overlong keys to MAX_UNEXPECTED_KEY_NAME_BYTES, and omitting secret values from Display.
/// use std::collections::BTreeSet;
/// use concrete_hashing_blake3_bao::settings::{
///     AdmitBlake3BaoSettingsDeps, AdmitBlake3BaoSettingsParams, Blake3BaoSettingsError,
///     Blake3BaoSettingsJsonKind, MAX_UNEXPECTED_KEY_NAME_BYTES, admit_blake3_bao_settings,
/// };
/// use hashing_port::declaration::HashingIdentifier;
///
/// // Arrange
/// let deps = AdmitBlake3BaoSettingsDeps {};
/// let params = AdmitBlake3BaoSettingsParams {};
/// let overlong_key = "k".repeat(MAX_UNEXPECTED_KEY_NAME_BYTES + 10);
/// let mut overlong_map = serde_json::Map::new();
/// overlong_map.insert(overlong_key, serde_json::Value::String(String::from("secret-val")));
///
/// // Act
/// let non_obj_err = admit_blake3_bao_settings(&deps, params, serde_json::json!(["secret-item"]))
///     .expect_err("non-object array must be refused");
/// let extra_key_err = admit_blake3_bao_settings(&deps, params, serde_json::json!({ "extra": "secret-val" }))
///     .expect_err("extra key must be refused");
/// let bounded_err = admit_blake3_bao_settings(&deps, params, serde_json::Value::Object(overlong_map))
///     .expect_err("overlong key must be refused");
///
/// // Assert
/// assert_eq!(
///     non_obj_err,
///     Blake3BaoSettingsError::NonObjectDocument {
///         member_identifier: HashingIdentifier::Blake3Bao,
///         actual_kind: Blake3BaoSettingsJsonKind::Array,
///     }
/// );
/// assert_eq!(
///     extra_key_err,
///     Blake3BaoSettingsError::UnexpectedSettingsKeys {
///         member_identifier: HashingIdentifier::Blake3Bao,
///         total_unexpected_key_count: 1,
///         reported_unexpected_keys: BTreeSet::from([String::from("extra")]),
///     }
/// );
/// assert_eq!(
///     bounded_err,
///     Blake3BaoSettingsError::UnexpectedSettingsKeys {
///         member_identifier: HashingIdentifier::Blake3Bao,
///         total_unexpected_key_count: 1,
///         reported_unexpected_keys: BTreeSet::from(["k".repeat(MAX_UNEXPECTED_KEY_NAME_BYTES)]),
///     }
/// );
/// assert_eq!(non_obj_err.member_identifier(), HashingIdentifier::Blake3Bao);
/// assert_eq!(extra_key_err.member_identifier(), HashingIdentifier::Blake3Bao);
/// assert_eq!(bounded_err.member_identifier(), HashingIdentifier::Blake3Bao);
/// assert!(!non_obj_err.to_string().contains("secret-item"));
/// assert!(!extra_key_err.to_string().contains("secret-val"));
/// assert!(!bounded_err.to_string().contains("secret-val"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Blake3BaoSettingsError {
    /// Untrusted configuration document was a non-object JSON value rather than `{}`.
    NonObjectDocument {
        /// Fixed member identifier ([`HashingIdentifier::Blake3Bao`]).
        member_identifier: HashingIdentifier,
        /// Closed non-object JSON kind observed before discarding the raw document.
        actual_kind: Blake3BaoSettingsJsonKind,
    },
    /// Untrusted configuration JSON object contained one or more unexpected keys.
    UnexpectedSettingsKeys {
        /// Fixed member identifier ([`HashingIdentifier::Blake3Bao`]).
        member_identifier: HashingIdentifier,
        /// Exact total count of unexpected keys present in the refused JSON object.
        total_unexpected_key_count: usize,
        /// Up to [`MAX_UNEXPECTED_KEY_NAMES_REPORTED`] lexicographically smallest unexpected key
        /// names, each truncated to at most [`MAX_UNEXPECTED_KEY_NAME_BYTES`] bytes on a valid
        /// UTF-8 character boundary.
        reported_unexpected_keys: BTreeSet<String>,
    },
}

/// Fieldless collaborator slot for [`super::admit_blake3_bao_settings`] holding zero injected ports
/// because zero-setting admission is pure and in-process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitBlake3BaoSettingsDeps {}

/// Fieldless trusted parameter slot for [`super::admit_blake3_bao_settings`] because this
/// per-identifier concrete package fixes [`HashingIdentifier::Blake3Bao`] statically.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitBlake3BaoSettingsParams {}

/// Success arm returned by [`super::admit_blake3_bao_settings`] carrying the admitted
/// [`Blake3BaoSettings`] token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitBlake3BaoSettingsSuccessReturn {
    /// Admitted zero-setting configuration token fixed to [`HashingIdentifier::Blake3Bao`].
    pub settings: Blake3BaoSettings,
}

/// Error arm alias returned by [`super::admit_blake3_bao_settings`].
pub type AdmitBlake3BaoSettingsErrorReturn = Blake3BaoSettingsError;

/// Two-arm return alias for [`super::admit_blake3_bao_settings`].
pub type AdmitBlake3BaoSettingsReturn =
    Result<AdmitBlake3BaoSettingsSuccessReturn, AdmitBlake3BaoSettingsErrorReturn>;

/// Standalone four-slot validating function-pointer signature for
/// [`super::admit_blake3_bao_settings`].
pub type AdmitBlake3BaoSettingsFn = fn(
    &AdmitBlake3BaoSettingsDeps,
    AdmitBlake3BaoSettingsParams,
    serde_json::Value,
) -> AdmitBlake3BaoSettingsReturn;
