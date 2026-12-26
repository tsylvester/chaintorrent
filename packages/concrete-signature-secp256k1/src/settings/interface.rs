//! Public diagnostic bound constants, closed non-object JSON classifier, boundary narrowing document, admitted zero-setting configuration value, pre-fold configuration refusal, and four-slot settings-admission signature for [`super`] (`CR-03`, `X33`).

use std::collections::BTreeSet;
use std::num::NonZeroUsize;

#[cfg(any(test, feature = "test-support"))]
use proptest::strategy::BoxedStrategy;
use signature_port::declaration::{SignatureCollaboratorSet, SignatureIdentifier};

/// Maximum number of top-level unexpected configuration key names recorded in [`Secp256k1SettingsError::UnexpectedKeys`] (`16`, `CR-03`, `X33`).
pub const MAX_REPORTED_EXTRA_KEYS: usize = 16;

/// Maximum UTF-8 byte length of each unexpected configuration key name recorded in [`Secp256k1SettingsError::UnexpectedKeys`] (`128`, `CR-03`, `X33`).
pub const MAX_REPORTED_EXTRA_KEY_BYTES: usize = 128;

/// Closed non-object JSON value-kind classifier omitting `Object` so non-object configuration refusals cannot represent a JSON object (`CR-03`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v2, X33, BRANCH-NON-OBJECT-KIND-SPELLING
/// // Contract: Secp256k1SettingsNonObjectKind::ALL is ordered strictly ascending under Ord and name(self) maps each closed variant to its distinct lowercase snake-case spelling.
/// // Arrange: Secp256k1SettingsNonObjectKind::ALL covering Null, Bool, Number, String, and Array.
/// // Act: collect name(self) across Secp256k1SettingsNonObjectKind::ALL and check adjacent Ord comparisons.
/// // Assert: ALL is strictly ascending and spellings equal ["null", "bool", "number", "string", "array"].
/// use concrete_signature_secp256k1::settings::Secp256k1SettingsNonObjectKind;
///
/// // Arrange
/// let all = Secp256k1SettingsNonObjectKind::ALL;
///
/// // Act
/// let spellings: Vec<&'static str> = all
///     .into_iter()
///     .map(Secp256k1SettingsNonObjectKind::name)
///     .collect();
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(spellings, vec!["null", "bool", "number", "string", "array"]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Secp256k1SettingsNonObjectKind {
    /// JSON `null` document (`"null"`).
    Null,
    /// JSON boolean document (`"bool"`).
    Bool,
    /// JSON number document (`"number"`).
    Number,
    /// JSON string document (`"string"`).
    String,
    /// JSON array document (`"array"`).
    Array,
}

/// Narrowed empty-object configuration document admitted exclusively through [`TryFrom<serde_json::Value>`] (`CR-03`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v2, X33, BRANCH-DOCUMENT-ADMIT-EMPTY-OBJECT, BRANCH-DOCUMENT-REFUSE-NON-OBJECT, BRANCH-DOCUMENT-REFUSE-EXTRA-KEYS
/// // Contract: Secp256k1SettingsDocument::try_from admits only an empty JSON object {}, refuses non-object JSON values with NonObjectDocument, and refuses non-empty JSON objects with UnexpectedKeys carrying NonZeroUsize count and sorted bounded keys without field values.
/// // Arrange: empty JSON object {}, non-object JSON value null, and non-empty object {"entropy": "secret_value"}.
/// // Act: narrow each JSON value through Secp256k1SettingsDocument::try_from.
/// // Assert: {} returns Ok, null returns Err(NonObjectDocument { Secp256k1, Null }), and {"entropy": ...} returns Err(UnexpectedKeys { Secp256k1, 1, {"entropy"} }) whose Display contains "secp256k1" and "entropy" and omits "secret_value".
/// use std::collections::BTreeSet;
/// use std::num::NonZeroUsize;
///
/// use concrete_signature_secp256k1::settings::{
///     Secp256k1SettingsDocument, Secp256k1SettingsError, Secp256k1SettingsNonObjectKind,
/// };
/// use signature_port::declaration::SignatureIdentifier;
///
/// // Arrange
/// let empty_object = serde_json::json!({});
/// let null_value = serde_json::Value::Null;
/// let extra_key_object = serde_json::json!({ "entropy": "secret_value" });
///
/// // Act
/// let admitted = Secp256k1SettingsDocument::try_from(empty_object);
/// let refused_null = Secp256k1SettingsDocument::try_from(null_value);
/// let refused_extra = Secp256k1SettingsDocument::try_from(extra_key_object);
///
/// // Assert
/// assert!(admitted.is_ok());
/// assert_eq!(
///     refused_null,
///     Err(Secp256k1SettingsError::NonObjectDocument {
///         member_identifier: SignatureIdentifier::Secp256k1,
///         actual_kind: Secp256k1SettingsNonObjectKind::Null,
///     }),
/// );
/// let expected_extra = Secp256k1SettingsError::UnexpectedKeys {
///     member_identifier: SignatureIdentifier::Secp256k1,
///     extra_key_count: NonZeroUsize::MIN,
///     reported_keys: BTreeSet::from(["entropy".to_owned()]),
/// };
/// assert_eq!(refused_extra, Err(expected_extra.clone()));
/// let rendered = expected_extra.to_string();
/// assert!(rendered.contains("secp256k1"));
/// assert!(rendered.contains("entropy"));
/// assert!(!rendered.contains("secret_value"));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Secp256k1SettingsDocument {
    pub(super) _admitted: (),
}

/// Admitted zero-setting configuration value for deterministic `RFC 6979` `secp256k1`, constructed exclusively from an admitted [`Secp256k1SettingsDocument`] inside [`super::admit_secp256k1_settings`] (`CR-03`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: CR-03@v2, X33, BRANCH-SETTINGS-IDENTITY-AND-COLLABORATOR-PROJECTION, BRANCH-ADMIT-SECP256K1-SETTINGS-SUCCESS@v2
/// // Contract: admitted Secp256k1Settings projects SignatureIdentifier::Secp256k1 from member_identifier(self) and SignatureCollaboratorSet::None from collaborator_set(self).
/// // Arrange: fieldless AdmitSecp256k1SettingsDeps {} and AdmitSecp256k1SettingsParams {} with empty JSON object {}.
/// // Act: admit settings via admit_secp256k1_settings and query member_identifier() and collaborator_set().
/// // Assert: member_identifier() equals SignatureIdentifier::Secp256k1 and collaborator_set() equals SignatureCollaboratorSet::None.
/// use concrete_signature_secp256k1::settings::{
///     AdmitSecp256k1SettingsDeps, AdmitSecp256k1SettingsParams, Secp256k1SettingsError,
///     admit_secp256k1_settings,
/// };
/// use signature_port::declaration::{SignatureCollaboratorSet, SignatureIdentifier};
///
/// // Arrange
/// let deps = AdmitSecp256k1SettingsDeps {};
/// let params = AdmitSecp256k1SettingsParams {};
///
/// // Act
/// let outcome = admit_secp256k1_settings(&deps, params, serde_json::json!({}))?;
/// let member_id = outcome.settings.member_identifier();
/// let collaborator_set = outcome.settings.collaborator_set();
///
/// // Assert
/// assert_eq!(member_id, SignatureIdentifier::Secp256k1);
/// assert_eq!(collaborator_set, SignatureCollaboratorSet::None);
/// # Ok::<(), Secp256k1SettingsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Secp256k1Settings {
    pub(super) member_identifier: SignatureIdentifier,
    pub(super) collaborator_set: SignatureCollaboratorSet,
}

/// Uniquely owned thread-safe pre-fold configuration refusal for deterministic `RFC 6979` `secp256k1` settings admission (`CR-03`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Secp256k1SettingsError {
    /// Configuration document was a non-object JSON value rather than `{}`.
    NonObjectDocument {
        /// Fixed signature family member identifier (`SignatureIdentifier::Secp256k1`).
        member_identifier: SignatureIdentifier,
        /// Closed non-object JSON value kind observed at the intake boundary.
        actual_kind: Secp256k1SettingsNonObjectKind,
    },
    /// Configuration JSON object carried one or more unexpected configuration keys.
    UnexpectedKeys {
        /// Fixed signature family member identifier (`SignatureIdentifier::Secp256k1`).
        member_identifier: SignatureIdentifier,
        /// Exact total number of top-level unexpected keys observed in the JSON object.
        extra_key_count: NonZeroUsize,
        /// Up to [`MAX_REPORTED_EXTRA_KEYS`] lexicographically smallest top-level keys, each truncated at the largest valid UTF-8 character boundary not exceeding [`MAX_REPORTED_EXTRA_KEY_BYTES`].
        reported_keys: BTreeSet<String>,
    },
}

/// Fieldless collaborator dependencies for [`super::admit_secp256k1_settings`] (`CR-03`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSecp256k1SettingsDeps {}

/// Fieldless trusted caller parameters for [`super::admit_secp256k1_settings`] (`CR-03`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSecp256k1SettingsParams {}

/// Success arm returned by [`super::admit_secp256k1_settings`] carrying the admitted [`Secp256k1Settings`] (`CR-03`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitSecp256k1SettingsSuccessReturn {
    /// Admitted zero-setting configuration value bound to `SignatureIdentifier::Secp256k1` and `SignatureCollaboratorSet::None`.
    pub settings: Secp256k1Settings,
}

/// Error arm returned by [`super::admit_secp256k1_settings`].
pub type AdmitSecp256k1SettingsErrorReturn = Secp256k1SettingsError;

/// Two-arm return type for [`super::admit_secp256k1_settings`].
pub type AdmitSecp256k1SettingsReturn =
    Result<AdmitSecp256k1SettingsSuccessReturn, AdmitSecp256k1SettingsErrorReturn>;

/// Standalone four-slot validating function signature for [`super::admit_secp256k1_settings`].
pub type AdmitSecp256k1SettingsFn = fn(
    &AdmitSecp256k1SettingsDeps,
    AdmitSecp256k1SettingsParams,
    serde_json::Value,
) -> AdmitSecp256k1SettingsReturn;

/// Persisted reduced raw-JSON fuzz regression fixture replayed ahead of new seeded samples on every unit-test run (`CR-03`, `X33`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Secp256k1SettingsFuzzRegressionCase {
    /// Reduced UTF-8 JSON bytes replayed against [`super::admit_secp256k1_settings`] and [`Secp256k1SettingsDocument::try_from`].
    pub raw_json_bytes: Vec<u8>,
}

/// Named `proptest` boxed strategy alias producing shrinking malformed `serde_json::Value` `secp256k1` settings documents (`CR-03`, `X33`).
#[cfg(any(test, feature = "test-support"))]
pub type MalformedSecp256k1SettingsStrategy = BoxedStrategy<serde_json::Value>;
