//! Public constants, closed domain and JSON value-kind identifiers, validated zero-setting configuration types, standalone admission signature types, and secret-free configuration-refusal errors for [`super`].

use std::collections::BTreeSet;

use kem_port::declaration::KemIdentifier;

/// Fixed `kem-port` member identifier bound to `concrete-kem-c12-mp-cat5` (`CR-08`).
pub const C12_MP_CAT5_MEMBER_IDENTIFIER: KemIdentifier = KemIdentifier::C12MpCat5;

/// Fixed number of runtime-tunable settings declared by `KemIdentifier::C12MpCat5` (`CR-08`).
pub const C12_MP_CAT5_DECLARED_SETTING_COUNT: usize = 0;

/// Maximum number of lexicographically smallest unexpected configuration key names retained in [`C12MpCat5SettingsConfigurationError::UnexpectedConfigurationKeys`].
pub const MAX_REPORTED_UNEXPECTED_SETTINGS_KEYS: usize = 16;

/// Closed identifier naming every identifier domain in [`super`] for typed boundary refusals (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum C12MpCat5SettingsDomain {
    /// Settings domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// JSON value-kind classification set (`"json_value_kind"`, wire code `2_u8`).
    JsonValueKind,
}

/// Two-arm boundary admission return type for [`C12MpCat5SettingsDomain`].
pub type C12MpCat5SettingsDomainAdmissionReturn =
    Result<C12MpCat5SettingsDomain, C12MpCat5SettingsConfigurationError>;

/// Closed identifier classifying top-level JSON value kinds encountered during settings admission (`1_u8..=6_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum C12MpCat5SettingsJsonValueKind {
    /// JSON `null` literal (`"null"`, wire code `1_u8`).
    Null,
    /// JSON boolean scalar (`"bool"`, wire code `2_u8`).
    Bool,
    /// JSON numeric scalar (`"number"`, wire code `3_u8`).
    Number,
    /// JSON string scalar (`"text"`, wire code `4_u8`).
    Text,
    /// JSON array sequence (`"array"`, wire code `5_u8`).
    Array,
    /// JSON key-value object (`"object"`, wire code `6_u8`).
    Object,
}

/// Two-arm boundary admission return type for [`C12MpCat5SettingsJsonValueKind`].
pub type C12MpCat5SettingsJsonValueKindAdmissionReturn =
    Result<C12MpCat5SettingsJsonValueKind, C12MpCat5SettingsConfigurationError>;

/// Boundary constructor parameters for [`C12MpCat5Settings::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct C12MpCat5SettingsConstructorParams {
    /// Plan-selected `kem-port` member identifier expected to match [`C12_MP_CAT5_MEMBER_IDENTIFIER`].
    pub expected_member: KemIdentifier,
    /// Untrusted member settings JSON sub-document expected to be an empty JSON object (`{}`).
    pub raw_document: serde_json::Value,
}

/// Validated zero-setting configuration token for `KemIdentifier::C12MpCat5` (`CR-08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-TRY-NEW-ADMIT-EMPTY-OBJECT, BRANCH-TRY-NEW-REFUSE-UNEXPECTED-KEYS, BRANCH-SETTINGS-ACCESSORS-AND-CANONICAL-JSON
/// // Contract: C12MpCat5Settings::try_new admits an empty JSON object for KemIdentifier::C12MpCat5, exposes canonical zero-setting accessors, and refuses unexpected configuration keys closed.
/// // Arrange: an empty JSON object constructor-params payload and a constructor-params payload carrying an extra "gaussian_sigma" setting key.
/// // Act: call C12MpCat5Settings::try_new on both payloads and query accessors on the admitted settings value.
/// // Assert: empty object returns Ok with member_identifier C12MpCat5, declared_setting_count 0, and canonical JSON {}; extra key fails with UnexpectedConfigurationKeys.
/// use std::collections::BTreeSet;
///
/// use concrete_kem_c12_mp_cat5::settings::{
///     C12_MP_CAT5_DECLARED_SETTING_COUNT, C12_MP_CAT5_MEMBER_IDENTIFIER, C12MpCat5Settings,
///     C12MpCat5SettingsConfigurationError, C12MpCat5SettingsConstructorParams,
/// };
/// use kem_port::declaration::KemIdentifier;
///
/// // Arrange
/// let valid_params = C12MpCat5SettingsConstructorParams {
///     expected_member: KemIdentifier::C12MpCat5,
///     raw_document: serde_json::json!({}),
/// };
/// let extra_key_params = C12MpCat5SettingsConstructorParams {
///     expected_member: KemIdentifier::C12MpCat5,
///     raw_document: serde_json::json!({ "gaussian_sigma": 32 }),
/// };
///
/// // Act
/// let admitted = C12MpCat5Settings::try_new(valid_params)?;
/// let refused = C12MpCat5Settings::try_new(extra_key_params);
///
/// // Assert
/// assert_eq!(admitted.member_identifier(), C12_MP_CAT5_MEMBER_IDENTIFIER);
/// assert_eq!(admitted.declared_setting_count(), C12_MP_CAT5_DECLARED_SETTING_COUNT);
/// assert_eq!(admitted.to_canonical_json_object(), serde_json::json!({}));
/// assert_eq!(
///     refused,
///     Err(C12MpCat5SettingsConfigurationError::UnexpectedConfigurationKeys {
///         member: KemIdentifier::C12MpCat5,
///         unexpected_key_count: 1,
///         reported_keys: BTreeSet::from([String::from("gaussian_sigma")]),
///     })
/// );
/// # Ok::<(), C12MpCat5SettingsConfigurationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct C12MpCat5Settings {
    /// Validated `KemIdentifier::C12MpCat5` member field kept private behind [`C12MpCat5Settings::try_new`].
    pub(super) member: KemIdentifier,
}

/// Two-arm construction return type for [`C12MpCat5Settings::try_new`].
pub type C12MpCat5SettingsConstructReturn =
    Result<C12MpCat5Settings, C12MpCat5SettingsConfigurationError>;

/// Collaborator dependencies for [`super::admit_c12_mp_cat5_settings`], holding zero handles because zero-setting admission runs purely in-process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitC12MpCat5SettingsDeps {}

/// Trusted control parameters for [`super::admit_c12_mp_cat5_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitC12MpCat5SettingsParams {
    /// Plan-selected `kem-port` member identifier expected to match [`C12_MP_CAT5_MEMBER_IDENTIFIER`].
    pub expected_member: KemIdentifier,
}

/// Success arm of [`AdmitC12MpCat5SettingsReturn`] carrying the validated [`C12MpCat5Settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitC12MpCat5SettingsSuccessReturn {
    /// Validated zero-setting configuration value for `KemIdentifier::C12MpCat5`.
    pub settings: C12MpCat5Settings,
}

/// Error arm of [`AdmitC12MpCat5SettingsReturn`].
pub type AdmitC12MpCat5SettingsErrorReturn = C12MpCat5SettingsConfigurationError;

/// Two-arm return type for [`super::admit_c12_mp_cat5_settings`].
pub type AdmitC12MpCat5SettingsReturn =
    Result<AdmitC12MpCat5SettingsSuccessReturn, AdmitC12MpCat5SettingsErrorReturn>;

/// Standalone validating function pointer signature for [`super::admit_c12_mp_cat5_settings`].
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-ADMIT-EMPTY-OBJECT, BRANCH-ADMIT-REFUSE-NON-OBJECT-PAYLOAD, BRANCH-ADMIT-REFUSE-MEMBER-IDENTIFIER-MISMATCH
/// // Contract: admit_c12_mp_cat5_settings conforms to AdmitC12MpCat5SettingsFn, admits an empty JSON object for KemIdentifier::C12MpCat5, refuses non-object payloads, and refuses foreign member identifiers.
/// // Arrange: AdmitC12MpCat5SettingsDeps, params for C12MpCat5 and C12MpCat3, an empty JSON object, and a JSON null value.
/// // Act: invoke admit_c12_mp_cat5_settings via an AdmitC12MpCat5SettingsFn binding across all three inputs.
/// // Assert: empty object returns Ok with member_identifier C12MpCat5, JSON null returns Err(NonObjectDocument), and C12MpCat3 returns Err(MemberIdentifierMismatch).
/// use concrete_kem_c12_mp_cat5::settings::{
///     AdmitC12MpCat5SettingsDeps, AdmitC12MpCat5SettingsFn, AdmitC12MpCat5SettingsParams,
///     C12MpCat5SettingsConfigurationError, C12MpCat5SettingsJsonValueKind,
///     admit_c12_mp_cat5_settings,
/// };
/// use kem_port::declaration::KemIdentifier;
///
/// // Arrange
/// let admit: AdmitC12MpCat5SettingsFn = admit_c12_mp_cat5_settings;
/// let deps = AdmitC12MpCat5SettingsDeps {};
/// let cat5_params = AdmitC12MpCat5SettingsParams {
///     expected_member: KemIdentifier::C12MpCat5,
/// };
/// let cat3_params = AdmitC12MpCat5SettingsParams {
///     expected_member: KemIdentifier::C12MpCat3,
/// };
///
/// // Act
/// let admitted = admit(&deps, cat5_params, serde_json::json!({}))?;
/// let non_object = admit(&deps, cat5_params, serde_json::Value::Null);
/// let mismatch = admit(&deps, cat3_params, serde_json::json!({}));
///
/// // Assert
/// assert_eq!(admitted.settings.member_identifier(), KemIdentifier::C12MpCat5);
/// assert_eq!(
///     non_object,
///     Err(C12MpCat5SettingsConfigurationError::NonObjectDocument {
///         member: KemIdentifier::C12MpCat5,
///         expected_kind: C12MpCat5SettingsJsonValueKind::Object,
///         actual_kind: C12MpCat5SettingsJsonValueKind::Null,
///     })
/// );
/// assert_eq!(
///     mismatch,
///     Err(C12MpCat5SettingsConfigurationError::MemberIdentifierMismatch {
///         expected: KemIdentifier::C12MpCat5,
///         actual: KemIdentifier::C12MpCat3,
///     })
/// );
/// # Ok::<(), C12MpCat5SettingsConfigurationError>(())
/// ```
pub type AdmitC12MpCat5SettingsFn = fn(
    &AdmitC12MpCat5SettingsDeps,
    AdmitC12MpCat5SettingsParams,
    serde_json::Value,
) -> AdmitC12MpCat5SettingsReturn;

/// Secret-free distinct pre-fold configuration-refusal error for `concrete-kem-c12-mp-cat5` zero-setting admission (`CR-08`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum C12MpCat5SettingsConfigurationError {
    /// Boundary text matched no closed variant spelling in `domain`.
    UnknownIdentifierName {
        /// Identifier domain whose closed spelling scan refused `unrecognized_name`.
        domain: C12MpCat5SettingsDomain,
        /// Unrecognized boundary spelling text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain` (`0_u8` reserved outside `ALL`).
    UnknownWireCode {
        /// Identifier domain whose closed wire-code scan refused `wire_code`.
        domain: C12MpCat5SettingsDomain,
        /// Unrecognized or reserved zero `u8` wire code.
        wire_code: u8,
    },
    /// Caller requested settings admission for a foreign `kem-port` member other than `KemIdentifier::C12MpCat5`.
    MemberIdentifierMismatch {
        /// Fixed member identifier owned by this concrete (`KemIdentifier::C12MpCat5`).
        expected: KemIdentifier,
        /// Mismatched member identifier supplied by the caller.
        actual: KemIdentifier,
    },
    /// Untrusted settings sub-document was not a JSON object (`{}`).
    NonObjectDocument {
        /// Target member identifier (`KemIdentifier::C12MpCat5`).
        member: KemIdentifier,
        /// Required JSON value kind (`C12MpCat5SettingsJsonValueKind::Object`).
        expected_kind: C12MpCat5SettingsJsonValueKind,
        /// Actual non-object JSON value kind observed at the boundary.
        actual_kind: C12MpCat5SettingsJsonValueKind,
    },
    /// Untrusted JSON object carried one or more extra configuration keys (`CR-08`).
    UnexpectedConfigurationKeys {
        /// Target member identifier (`KemIdentifier::C12MpCat5`).
        member: KemIdentifier,
        /// Exact total count of unexpected keys present on the untrusted JSON object.
        unexpected_key_count: usize,
        /// At most [`MAX_REPORTED_UNEXPECTED_SETTINGS_KEYS`] lexicographically smallest key names, with zero untrusted JSON field values retained.
        reported_keys: BTreeSet<String>,
    },
}
