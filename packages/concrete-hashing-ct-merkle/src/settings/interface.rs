//! Public constants, closed non-object JSON value-kind identifier, zero-setting token, pre-run configuration
//! refusal, and four-slot validating admission signature types for [`super`].

use std::collections::BTreeSet;

use hashing_port::declaration::HashingIdentifier;

/// Canonical [`HashingIdentifier`] (`"ct_merkle"`) bound to `concrete-hashing-ct-merkle` across sibling folders.
pub const CT_MERKLE_MEMBER_IDENTIFIER: HashingIdentifier = HashingIdentifier::CtMerkle;

/// Maximum count of lexicographically smallest unexpected setting key names retained on
/// [`CtMerkleSettingsConfigurationRefusal::UnexpectedConfigurationKeys`] (`16`).
pub const MAX_REPORTED_UNEXPECTED_SETTING_KEYS: usize = 16;

/// Closed non-object JSON value-kind identifier making an object kind unrepresentable on non-object settings
/// refusals.
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v2, BRANCH-JSON-KIND-SPELLING-AND-ORDER, BRANCH-JSON-KIND-ADMIT-KNOWN-NAME, BRANCH-JSON-KIND-REFUSE-UNKNOWN-NAME
/// // Contract: CtMerkleNonObjectJsonKind maps all five ordered non-object JSON kinds to canonical spellings, admits known names, and refuses "object".
/// // Arrange: CtMerkleNonObjectJsonKind::ALL and expected CtMerkleJsonKindNameError for boundary text "object".
/// // Act: project canonical spellings across ALL, admit each spelling via try_from_name, and attempt try_from_name("object").
/// // Assert: spellings equal ["null", "bool", "number", "string", "array"], ALL is strictly ascending under Ord, every variant round-trips, and "object" returns Err(expected_refusal).
/// use concrete_hashing_ct_merkle::settings::{
///     CtMerkleJsonKindNameError, CtMerkleJsonKindNameErrorConstructorParams,
///     CtMerkleNonObjectJsonKind,
/// };
///
/// // Arrange
/// let all_kinds = CtMerkleNonObjectJsonKind::ALL;
/// let expected_refusal = CtMerkleJsonKindNameError::new(
///     CtMerkleJsonKindNameErrorConstructorParams {
///         unrecognized_name: String::from("object"),
///     },
/// );
///
/// // Act
/// let spellings = all_kinds.map(CtMerkleNonObjectJsonKind::name);
/// let round_tripped = spellings
///     .into_iter()
///     .map(CtMerkleNonObjectJsonKind::try_from_name)
///     .collect::<Result<Vec<CtMerkleNonObjectJsonKind>, CtMerkleJsonKindNameError>>()?;
/// let object_refusal = CtMerkleNonObjectJsonKind::try_from_name("object");
///
/// // Assert
/// assert_eq!(spellings, ["null", "bool", "number", "string", "array"]);
/// assert!(all_kinds.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(round_tripped, all_kinds);
/// assert_eq!(object_refusal, Err(expected_refusal));
/// # Ok::<(), CtMerkleJsonKindNameError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CtMerkleNonObjectJsonKind {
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

/// Constructor parameters for [`CtMerkleJsonKindNameError::new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtMerkleJsonKindNameErrorConstructorParams {
    /// Unrecognized boundary spelling that matched no variant in [`CtMerkleNonObjectJsonKind::ALL`].
    pub unrecognized_name: String,
}

/// Boundary-spelling refusal returned when text matches no variant in [`CtMerkleNonObjectJsonKind::ALL`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtMerkleJsonKindNameError {
    pub(super) unrecognized_name: String,
}

/// Two-arm return alias for [`CtMerkleNonObjectJsonKind::try_from_name`] and `TryFrom<&str>`.
pub type CtMerkleNonObjectJsonKindAdmitReturn =
    Result<CtMerkleNonObjectJsonKind, CtMerkleJsonKindNameError>;

/// Constructor parameters for [`CtMerkleSettings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtMerkleSettingsConstructorParams {
    /// Untrusted raw JSON settings document required to be an empty JSON object (`{}`).
    pub raw_settings: serde_json::Value,
}

/// Two-arm return alias for [`CtMerkleSettings::try_new`].
pub type CtMerkleSettingsTryNewReturn =
    Result<CtMerkleSettings, CtMerkleSettingsConfigurationRefusal>;

/// Sealed zero-setting operational configuration token proving zero-setting boundary admission for
/// `CT-MERKLE-512-4K-V1`.
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v2, BRANCH-SETTINGS-TRY-NEW-EMPTY-OBJECT-ADMITTED, BRANCH-SETTINGS-TRY-NEW-NON-OBJECT-REFUSAL
/// // Contract: CtMerkleSettings::try_new admits an empty JSON object {} and refuses null without healing.
/// // Arrange: empty JSON object {} and JSON null constructor params.
/// // Act: invoke CtMerkleSettings::try_new on both payloads.
/// // Assert: {} seals HashingIdentifier::CtMerkle and null returns NonObjectDocument(Null).
/// use concrete_hashing_ct_merkle::settings::{
///     CtMerkleNonObjectJsonKind, CtMerkleSettings, CtMerkleSettingsConfigurationRefusal,
///     CtMerkleSettingsConstructorParams,
/// };
/// use hashing_port::declaration::HashingIdentifier;
///
/// // Arrange
/// let valid_params = CtMerkleSettingsConstructorParams {
///     raw_settings: serde_json::json!({}),
/// };
/// let null_params = CtMerkleSettingsConstructorParams {
///     raw_settings: serde_json::Value::Null,
/// };
///
/// // Act
/// let settings = CtMerkleSettings::try_new(valid_params)?;
/// let null_refusal = CtMerkleSettings::try_new(null_params);
///
/// // Assert
/// assert_eq!(settings.member_identifier(), HashingIdentifier::CtMerkle);
/// assert_eq!(
///     null_refusal,
///     Err(CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
///         actual_kind: CtMerkleNonObjectJsonKind::Null,
///     })
/// );
/// # Ok::<(), CtMerkleSettingsConfigurationRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CtMerkleSettings {
    pub(super) member_identifier: HashingIdentifier,
}

/// Secret-free distinct pre-run configuration refusal for `CT-MERKLE-512-4K-V1` settings admission.
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v2, BRANCH-SETTINGS-TRY-NEW-EXTRA-KEYS-REFUSAL, BRANCH-REFUSAL-DISPLAY-AND-MEMBER-IDENTIFIER
/// // Contract: CtMerkleSettingsConfigurationRefusal reports HashingIdentifier::CtMerkle and formats unexpected key names without property values.
/// // Arrange: CtMerkleSettingsConstructorParams carrying an unexpected key with a secret string value and the expected UnexpectedConfigurationKeys refusal.
/// // Act: refuse via CtMerkleSettings::try_new and format Display text.
/// // Assert: refusal equals UnexpectedConfigurationKeys with total_unexpected_key_count == 1 and unexpected_keys {"api_secret"}, member_identifier() equals CtMerkle, and Display includes "api_secret" while omitting the secret property value.
/// use std::collections::BTreeSet;
/// use concrete_hashing_ct_merkle::settings::{
///     CtMerkleSettings, CtMerkleSettingsConfigurationRefusal,
///     CtMerkleSettingsConstructorParams,
/// };
/// use hashing_port::declaration::HashingIdentifier;
///
/// // Arrange
/// let params = CtMerkleSettingsConstructorParams {
///     raw_settings: serde_json::json!({ "api_secret": "do-not-leak-value" }),
/// };
/// let expected_refusal = CtMerkleSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
///     total_unexpected_key_count: 1,
///     unexpected_keys: BTreeSet::from([String::from("api_secret")]),
/// };
///
/// // Act
/// let refusal = CtMerkleSettings::try_new(params).expect_err("extra key must be refused");
/// let rendered = refusal.to_string();
///
/// // Assert
/// assert_eq!(refusal, expected_refusal);
/// assert_eq!(refusal.member_identifier(), HashingIdentifier::CtMerkle);
/// assert!(rendered.contains("api_secret"));
/// assert!(!rendered.contains("do-not-leak-value"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CtMerkleSettingsConfigurationRefusal {
    /// Caller supplied a [`HashingIdentifier`] other than [`CT_MERKLE_MEMBER_IDENTIFIER`].
    MemberIdentifierMismatch {
        /// Expected [`CT_MERKLE_MEMBER_IDENTIFIER`] (`HashingIdentifier::CtMerkle`).
        expected: HashingIdentifier,
        /// Actual mismatched [`HashingIdentifier`] supplied in [`AdmitCtMerkleSettingsParams`].
        actual: HashingIdentifier,
    },
    /// Untrusted settings document was a non-object JSON value rather than `{}`.
    NonObjectDocument {
        /// Closed non-object JSON value kind observed before dropping the raw payload.
        actual_kind: CtMerkleNonObjectJsonKind,
    },
    /// Untrusted settings JSON object contained one or more unexpected configuration keys.
    UnexpectedConfigurationKeys {
        /// Exact total count of unexpected keys present in the rejected JSON object (`>= 1`).
        total_unexpected_key_count: usize,
        /// Lexicographically smallest `min(total_unexpected_key_count, MAX_REPORTED_UNEXPECTED_SETTING_KEYS)`
        /// unexpected key names retained invariant to JSON key insertion order.
        unexpected_keys: BTreeSet<String>,
    },
}

/// Fieldless collaborator struct for [`super::admit_ct_merkle_settings`] holding zero port handles under least
/// authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitCtMerkleSettingsDeps {}

/// In-process trusted parameters for [`super::admit_ct_merkle_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitCtMerkleSettingsParams {
    /// Target hashing member identifier required to equal [`CT_MERKLE_MEMBER_IDENTIFIER`].
    pub member_identifier: HashingIdentifier,
}

/// Success arm returned by [`super::admit_ct_merkle_settings`] carrying the validated [`CtMerkleSettings`] token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitCtMerkleSettingsSuccessReturn {
    /// Validated zero-setting [`CtMerkleSettings`] token for post-fold construction.
    pub settings: CtMerkleSettings,
}

/// Two-arm return alias for [`super::admit_ct_merkle_settings`].
pub type AdmitCtMerkleSettingsReturn =
    Result<AdmitCtMerkleSettingsSuccessReturn, CtMerkleSettingsConfigurationRefusal>;

/// Function-pointer signature alias for [`super::admit_ct_merkle_settings`].
pub type AdmitCtMerkleSettingsFn = fn(
    &AdmitCtMerkleSettingsDeps,
    AdmitCtMerkleSettingsParams,
    serde_json::Value,
) -> AdmitCtMerkleSettingsReturn;
