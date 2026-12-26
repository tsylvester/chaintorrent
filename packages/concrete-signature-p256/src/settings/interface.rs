//! Public settings types, closed non-object JSON value-kind identifier, distinct pre-fold
//! configuration refusal, and standalone four-slot settings-admission signature for [`super`]
//! (`CR-03`, `LC08`).

use std::collections::BTreeSet;

#[cfg(any(test, feature = "test-support"))]
use proptest::strategy::BoxedStrategy;
#[cfg(doc)]
use signature_port::declaration::SignatureIdentifier;

/// Fieldless collaborator slot for [`super::admit_p256_settings`], empty because pre-fold
/// zero-setting admission is pure in-process validation calling zero external ports or inner
/// families while supplying every standalone four-slot parameter (`CR-03`, `LC08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitP256SettingsDeps {}

/// Fieldless parameter slot for [`super::admit_p256_settings`], empty because deterministic
/// `RFC 6979` `ECDSA P-256` declares zero operational defaults or tunable bounds and binds
/// unconditionally to [`SignatureIdentifier::P256`] (`CR-03`, `LC08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitP256SettingsParams {}

/// Narrowed empty-object configuration payload produced at entry from untrusted
/// [`serde_json::Value`] (`CR-03`, `LC08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitP256SettingsPayload {}

/// Admitted zero-setting configuration token bound unconditionally to
/// [`SignatureIdentifier::P256`], omitting [`Default`] and sealing its field so downstream
/// `declaration` and `concrete` callers cannot forge admitted settings without passing
/// [`super::admit_p256_settings`] (`CR-03`, `LC08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v2, LC08, BRANCH-ADMIT-EMPTY-OBJECT, BRANCH-MEMBER-IDENTIFIER-P256
/// // Contract: admit_p256_settings admits {} into P256Settings whose member_identifier() projects SignatureIdentifier::P256.
/// // Arrange: fieldless AdmitP256SettingsDeps and AdmitP256SettingsParams with an empty JSON object {}.
/// // Act: call admit_p256_settings(&deps, params, serde_json::json!({})) and read member_identifier().
/// // Assert: returns Ok(settings) whose member_identifier() equals SignatureIdentifier::P256 ("p256").
/// use concrete_signature_p256::settings::{
///     AdmitP256SettingsDeps, AdmitP256SettingsParams, P256SettingsError, admit_p256_settings,
/// };
/// use signature_port::declaration::SignatureIdentifier;
///
/// // Arrange
/// let deps = AdmitP256SettingsDeps {};
/// let params = AdmitP256SettingsParams {};
/// let payload = serde_json::json!({});
///
/// // Act
/// let settings = admit_p256_settings(&deps, params, payload)?;
/// let member = settings.member_identifier();
///
/// // Assert
/// assert_eq!(member, SignatureIdentifier::P256);
/// assert_eq!(member.name(), "p256");
/// # Ok::<(), P256SettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct P256Settings {
    pub(super) _seal: (),
}

/// Closed non-object JSON value-kind classification omitting `Object` so an invalid
/// [`P256SettingsError::ExpectedEmptyObject`] refusal is unrepresentable by construction
/// (`CR-03`, `LC08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v2, LC08, BRANCH-NON-OBJECT-JSON-KIND-NAME
/// // Contract: P256NonObjectJsonKind::ALL enumerates all five closed non-object JSON kinds in strictly ascending Ord order and name() maps each variant to its distinct static lowercase spelling.
/// // Arrange: P256NonObjectJsonKind::ALL.
/// // Act: map name() across every variant in ALL and check adjacent Ord comparisons.
/// // Assert: spellings equal ["null", "bool", "number", "string", "array"] and every adjacent pair satisfies left < right.
/// use concrete_signature_p256::settings::P256NonObjectJsonKind;
///
/// // Arrange
/// let all = P256NonObjectJsonKind::ALL;
///
/// // Act
/// let spellings = all.map(P256NonObjectJsonKind::name);
/// let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
///
/// // Assert
/// assert_eq!(spellings, ["null", "bool", "number", "string", "array"]);
/// assert!(strictly_ascending);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum P256NonObjectJsonKind {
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

/// Distinct, uniquely owned, secret-free, thread-safe pre-fold configuration refusal for
/// deterministic `ECDSA P-256` zero-setting admission (`CR-03`, `LC08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v2, LC08, BRANCH-REFUSE-NON-OBJECT, BRANCH-REFUSE-EXTRA-KEYS, BRANCH-MEMBER-IDENTIFIER-P256
/// // Contract: admit_p256_settings refuses non-object JSON values with ExpectedEmptyObject and non-empty JSON objects with UnexpectedConfigurationKeys in ascending BTreeSet order, projecting SignatureIdentifier::P256 and never rendering JSON values.
/// // Arrange: fieldless deps and params with null, a string holding secret-like text, and an object holding out-of-order extra keys with secret-like values.
/// // Act: invoke admit_p256_settings on each invalid document, inspect member_identifier(), source(), and Display.
/// // Assert: each returns its exact P256SettingsError variant, member_identifier() is SignatureIdentifier::P256, source() is None, and Display contains "p256" and metadata while omitting raw JSON values.
/// use std::collections::BTreeSet;
/// use std::error::Error;
/// use concrete_signature_p256::settings::{
///     AdmitP256SettingsDeps, AdmitP256SettingsParams, P256NonObjectJsonKind,
///     P256SettingsError, admit_p256_settings,
/// };
/// use signature_port::declaration::SignatureIdentifier;
///
/// // Arrange
/// let deps = AdmitP256SettingsDeps {};
/// let params = AdmitP256SettingsParams {};
///
/// // Act
/// let null_outcome = admit_p256_settings(&deps, params, serde_json::Value::Null);
/// let string_outcome = admit_p256_settings(
///     &deps,
///     params,
///     serde_json::Value::String(String::from("RAW_SECRET_SCALAR")),
/// );
/// let extra_outcome = admit_p256_settings(
///     &deps,
///     params,
///     serde_json::json!({ "zeta": "RAW_SECRET_VALUE", "alpha": 1 }),
/// );
///
/// // Assert
/// let expected_null = P256SettingsError::ExpectedEmptyObject {
///     actual_kind: P256NonObjectJsonKind::Null,
/// };
/// let expected_string = P256SettingsError::ExpectedEmptyObject {
///     actual_kind: P256NonObjectJsonKind::String,
/// };
/// let expected_extra = P256SettingsError::UnexpectedConfigurationKeys {
///     unexpected_keys: BTreeSet::from([String::from("alpha"), String::from("zeta")]),
/// };
/// assert_eq!(null_outcome, Err(expected_null.clone()));
/// assert_eq!(string_outcome, Err(expected_string.clone()));
/// assert_eq!(extra_outcome, Err(expected_extra.clone()));
/// assert_eq!(expected_null.member_identifier(), SignatureIdentifier::P256);
/// assert_eq!(expected_extra.member_identifier(), SignatureIdentifier::P256);
/// assert!(expected_null.source().is_none());
/// assert!(expected_extra.source().is_none());
/// let string_display = expected_string.to_string();
/// let extra_display = expected_extra.to_string();
/// assert!(string_display.contains("p256"));
/// assert!(string_display.contains("string"));
/// assert!(!string_display.contains("RAW_SECRET_SCALAR"));
/// assert!(extra_display.contains("p256"));
/// assert!(extra_display.contains("alpha, zeta"));
/// assert!(!extra_display.contains("RAW_SECRET_VALUE"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P256SettingsError {
    /// Untrusted configuration document was a non-object JSON value rather than `{}`.
    ExpectedEmptyObject {
        /// Closed non-object JSON value kind observed before discarding the raw value.
        actual_kind: P256NonObjectJsonKind,
    },
    /// Untrusted configuration JSON object contained one or more unexpected configuration keys.
    UnexpectedConfigurationKeys {
        /// Deterministic ascending set of unrecognized configuration key names with all
        /// associated JSON values discarded.
        unexpected_keys: BTreeSet<String>,
    },
}

/// Success arm returned by [`super::admit_p256_settings`].
pub type AdmitP256SettingsSuccessReturn = P256Settings;

/// Error arm returned by [`super::admit_p256_settings`].
pub type AdmitP256SettingsErrorReturn = P256SettingsError;

/// Two-arm return type for [`super::admit_p256_settings`].
pub type AdmitP256SettingsReturn =
    Result<AdmitP256SettingsSuccessReturn, AdmitP256SettingsErrorReturn>;

/// Standalone four-slot validating function signature for [`super::admit_p256_settings`].
pub type AdmitP256SettingsFn = fn(
    &AdmitP256SettingsDeps,
    AdmitP256SettingsParams,
    serde_json::Value,
) -> AdmitP256SettingsReturn;

/// Named shrinking `proptest` strategy producing malformed [`serde_json::Value`] settings
/// documents for `ECDSA P-256` (`CR-03`, `LC08`).
#[cfg(any(test, feature = "test-support"))]
pub type P256MalformedSettingsStrategy = BoxedStrategy<serde_json::Value>;

/// Persisted reduced raw-JSON fuzz regression fixture replayed by unit tests ahead of newly
/// generated seeded `proptest` samples (`CR-03`, `LC08`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct P256SettingsFuzzRegressionCase {
    /// Stable label identifying this persisted regression fixture.
    pub name: &'static str,
    /// Reduced UTF-8 JSON bytes replayed against [`super::admit_p256_settings`].
    pub raw_json_bytes: &'static [u8],
}
