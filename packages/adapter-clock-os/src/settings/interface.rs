//! Named retry-wait call-deadline bounds, shipped defaults, pre-scan intake limits, closed setting-key identifier, narrowed JSON payload, holder-scoped settings value, configuration refusal error, and four-slot admission signature types for [`super`].

#[cfg(doc)]
use clock_port::declaration::ClockIdentifier;
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationError, MAX_REPRESENTABLE_CLOCK_MILLIS,
    MAX_RETRY_CEILING_MILLIS, MIN_RETRY_DELAY_MILLIS,
};

/// Inclusive minimum retry-wait call deadline in milliseconds (`1` ms, anchored to [`MIN_RETRY_DELAY_MILLIS`]), forbidding zero-millisecond deadlines that fail every `IClockPort::wait_retry` wait immediately.
pub const MIN_CALL_DEADLINE_MILLIS: u64 = MIN_RETRY_DELAY_MILLIS;

/// Inclusive maximum retry-wait call deadline in milliseconds (`3_600_000` ms, one hour, anchored to [`MAX_RETRY_CEILING_MILLIS`] and strictly `<= MAX_REPRESENTABLE_CLOCK_MILLIS`), bounding every `XA-10` retry-backoff wait (`IClockPort::wait_retry`) to the maximum single retry-backoff wait ceiling.
pub const MAX_CALL_DEADLINE_MILLIS: u64 = MAX_RETRY_CEILING_MILLIS;

/// Shipped default retry-wait call deadline in milliseconds (`5_000` ms, five seconds, within `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`), applied exclusively by [`super::admit_os_clock_settings`] when `"call_deadline_millis"` is omitted from the JSON object to bound `IClockPort::wait_retry` while direct OS time reads carry no call deadline.
pub const DEFAULT_CALL_DEADLINE_MILLIS: u64 = 5_000_u64;

/// Pre-scan ceiling on JSON object keys (`2`, matching [`OsClockSettingKey::ALL`]), bounding object inspection to constant time ahead of key iteration.
pub const MAX_SETTINGS_OBJECT_KEYS: usize = 2_usize;

/// Pre-admission byte-length cap (`64` bytes) on `"authority_scope"` text before identifier lookup, leaving fixed headroom above the `32`-byte `"wall_and_monotonic_read_and_wait"` spelling for additive future scopes.
pub const MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH: usize = 64_usize;

const _: () = assert!(MAX_CALL_DEADLINE_MILLIS <= MAX_REPRESENTABLE_CLOCK_MILLIS);
const _: () = assert!(
    DEFAULT_CALL_DEADLINE_MILLIS >= MIN_CALL_DEADLINE_MILLIS
        && DEFAULT_CALL_DEADLINE_MILLIS <= MAX_CALL_DEADLINE_MILLIS
);

/// Closed setting-key identifier for `adapter-clock-os` configuration objects, omitting [`std::fmt::Display`] so boundary rendering routes exclusively through [`OsClockSettingKey::name`].
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, XA-10@v3, BRANCH-SETTING-KEY-SPELLING, BRANCH-SETTING-KEY-FROM-NAME-VALID, BRANCH-SETTING-KEY-FROM-NAME-UNKNOWN, BRANCH-CLOSED-SET-ORDER
/// // Contract: OsClockSettingKey::name renders canonical spellings, from_name admits known spellings and refuses unknown spellings, and ALL is strictly ascending under Ord.
/// // Arrange: OsClockSettingKey::ALL and an unrecognized key spelling "timeout_ms".
/// // Act: inspect name(), call from_name() on both canonical spellings and "timeout_ms", and collect reversed ALL into BTreeSet.
/// // Assert: spellings round-trip, "timeout_ms" returns UnknownSettingKey, and BTreeSet reproduces ALL.
/// use std::collections::BTreeSet;
/// use adapter_clock_os::settings::{OsClockConfigurationRefusal, OsClockSettingKey};
///
/// // Arrange
/// let all = OsClockSettingKey::ALL;
/// let unknown = "timeout_ms";
///
/// // Act
/// let scope_name = OsClockSettingKey::AuthorityScope.name();
/// let deadline_name = OsClockSettingKey::CallDeadlineMillis.name();
/// let admitted_scope = OsClockSettingKey::from_name(scope_name)?;
/// let admitted_deadline = OsClockSettingKey::from_name(deadline_name)?;
/// let rejected = OsClockSettingKey::from_name(unknown);
/// let ordered: Vec<OsClockSettingKey> = all.iter().rev().copied().collect::<BTreeSet<_>>().into_iter().collect();
///
/// // Assert
/// assert_eq!(scope_name, "authority_scope");
/// assert_eq!(deadline_name, "call_deadline_millis");
/// assert_eq!(admitted_scope, OsClockSettingKey::AuthorityScope);
/// assert_eq!(admitted_deadline, OsClockSettingKey::CallDeadlineMillis);
/// assert_eq!(rejected, Err(OsClockConfigurationRefusal::UnknownSettingKey));
/// assert_eq!(ordered, all);
/// Ok::<(), OsClockConfigurationRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OsClockSettingKey {
    /// Required holder-scoped clock authority key (`"authority_scope"`).
    AuthorityScope,
    /// Optional retry-wait call-deadline key in milliseconds (`"call_deadline_millis"`, governing `IClockPort::wait_retry` only).
    CallDeadlineMillis,
}

/// Narrowed untrusted-input configuration payload constructed from untrusted [`serde_json::Value`] via [`TryFrom<serde_json::Value>`].
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, XA-10@v3, BRANCH-PAYLOAD-EXPECTED-JSON-OBJECT, BRANCH-PAYLOAD-TOO-MANY-KEYS, BRANCH-PAYLOAD-UNKNOWN-KEY, BRANCH-PAYLOAD-MISSING-AUTHORITY-SCOPE, BRANCH-PAYLOAD-INVALID-AUTHORITY-SCOPE-TYPE, BRANCH-PAYLOAD-AUTHORITY-SCOPE-TOO-LONG, BRANCH-PAYLOAD-UNKNOWN-AUTHORITY-SCOPE, BRANCH-PAYLOAD-INVALID-CALL-DEADLINE-TYPE, BRANCH-PAYLOAD-VALID
/// // Contract: OsClockSettingsPayload::try_from narrows valid JSON objects into typed scope and optional u64 deadline while refusing malformed JSON fail-closed.
/// // Arrange: valid JSON object and representative malformed documents covering every payload refusal branch.
/// // Act: invoke OsClockSettingsPayload::try_from across the valid document and malformed documents.
/// // Assert: valid document returns Ok with typed fields; each malformed document returns its exact OsClockConfigurationRefusal variant.
/// use adapter_clock_os::settings::{
///     MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH, MAX_SETTINGS_OBJECT_KEYS,
///     OsClockConfigurationRefusal, OsClockSettingKey, OsClockSettingsPayload,
/// };
/// use clock_port::declaration::{ClockAuthorityScope, ClockDeclarationError};
///
/// // Arrange
/// let valid = serde_json::json!({
///     "authority_scope": "wall_and_monotonic_read_only",
///     "call_deadline_millis": 1500
/// });
/// let overlong = "a".repeat(MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH + 1);
///
/// // Act
/// let narrowed = OsClockSettingsPayload::try_from(valid)?;
/// let non_obj = OsClockSettingsPayload::try_from(serde_json::Value::Null);
/// let too_many = OsClockSettingsPayload::try_from(serde_json::json!({ "a": 1, "b": 2, "c": 3 }));
/// let unknown_key = OsClockSettingsPayload::try_from(serde_json::json!({ "unknown": 1 }));
/// let missing_scope = OsClockSettingsPayload::try_from(serde_json::json!({}));
/// let bad_scope_ty = OsClockSettingsPayload::try_from(serde_json::json!({ "authority_scope": 1 }));
/// let too_long = OsClockSettingsPayload::try_from(serde_json::json!({ "authority_scope": overlong }));
/// let bad_scope = OsClockSettingsPayload::try_from(serde_json::json!({ "authority_scope": "nope" }));
/// let bad_deadline = OsClockSettingsPayload::try_from(serde_json::json!({
///     "authority_scope": "wall_clock_read_only",
///     "call_deadline_millis": "5000"
/// }));
///
/// // Assert
/// assert_eq!(
///     narrowed,
///     OsClockSettingsPayload {
///         authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
///         call_deadline_millis: Some(1500),
///     }
/// );
/// assert_eq!(non_obj, Err(OsClockConfigurationRefusal::ExpectedJsonObject));
/// assert_eq!(
///     too_many,
///     Err(OsClockConfigurationRefusal::TooManySettingKeys {
///         actual_key_count: 3,
///         max_key_count: MAX_SETTINGS_OBJECT_KEYS,
///     })
/// );
/// assert_eq!(unknown_key, Err(OsClockConfigurationRefusal::UnknownSettingKey));
/// assert_eq!(
///     missing_scope,
///     Err(OsClockConfigurationRefusal::MissingRequiredSetting {
///         setting: OsClockSettingKey::AuthorityScope,
///     })
/// );
/// assert_eq!(
///     bad_scope_ty,
///     Err(OsClockConfigurationRefusal::InvalidSettingValueType {
///         setting: OsClockSettingKey::AuthorityScope,
///     })
/// );
/// assert_eq!(
///     too_long,
///     Err(OsClockConfigurationRefusal::AuthorityScopeSpellingTooLong {
///         actual_byte_length: 65,
///         max_byte_length: MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH,
///     })
/// );
/// assert_eq!(
///     bad_scope,
///     Err(OsClockConfigurationRefusal::ClockDeclaration(
///         ClockDeclarationError::UnknownClockAuthorityScopeName,
///     ))
/// );
/// assert_eq!(
///     bad_deadline,
///     Err(OsClockConfigurationRefusal::InvalidSettingValueType {
///         setting: OsClockSettingKey::CallDeadlineMillis,
///     })
/// );
/// Ok::<(), OsClockConfigurationRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OsClockSettingsPayload {
    /// Admitted holder-scoped [`ClockAuthorityScope`] requested by the configuration document.
    pub authority_scope: ClockAuthorityScope,
    /// Optional explicit operational call deadline in milliseconds (`None` when omitted).
    pub call_deadline_millis: Option<u64>,
}

/// Fieldless collaborator slot for [`super::admit_os_clock_settings`], holding zero collaborators because pre-fold settings admission is pure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitOsClockSettingsDeps {}

/// Trusted composition-root caller parameters for [`super::admit_os_clock_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitOsClockSettingsParams {
    /// Holder-scoped least-authority [`ClockAuthorityScope`] ceiling supplied by the composition root from the holder's declaration.
    pub holder_scope_ceiling: ClockAuthorityScope,
}

/// Validated holder-scoped operational settings for [`ClockIdentifier::OsClock`], constructed solely by [`super::admit_os_clock_settings`] so unadmitted scopes and out-of-range deadlines are unrepresentable.
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, XA-10@v3, BRANCH-ADMIT-DEFAULT-CALL-DEADLINE, BRANCH-ADMIT-EXPLICIT-CALL-DEADLINE, BRANCH-SETTINGS-INSPECT-AUTHORITY-SCOPE, BRANCH-SETTINGS-INSPECT-CALL-DEADLINE
/// // Contract: OsClockSettings is constructed via admit_os_clock_settings and exposes read-only authority_scope() and call_deadline_millis() accessors for both omitted-default and explicit deadlines.
/// // Arrange: fieldless deps, WallAndMonotonicReadOnly holder ceiling, an omitted-deadline document, and an explicit-deadline document.
/// // Act: admit both JSON documents via admit_os_clock_settings and inspect authority_scope() and call_deadline_millis().
/// // Assert: omitted deadline admits DEFAULT_CALL_DEADLINE_MILLIS (5_000) and explicit deadline admits 2_500 with the narrowed scope.
/// use adapter_clock_os::settings::{
///     AdmitOsClockSettingsDeps, AdmitOsClockSettingsParams, DEFAULT_CALL_DEADLINE_MILLIS,
///     OsClockConfigurationRefusal, admit_os_clock_settings,
/// };
/// use clock_port::declaration::ClockAuthorityScope;
///
/// // Arrange
/// let deps = AdmitOsClockSettingsDeps {};
/// let params = AdmitOsClockSettingsParams {
///     holder_scope_ceiling: ClockAuthorityScope::WallAndMonotonicReadOnly,
/// };
///
/// // Act
/// let defaulted = admit_os_clock_settings(
///     &deps,
///     params,
///     serde_json::json!({ "authority_scope": "wall_clock_read_only" }),
/// )?;
/// let explicit = admit_os_clock_settings(
///     &deps,
///     params,
///     serde_json::json!({
///         "authority_scope": "monotonic_read_only",
///         "call_deadline_millis": 2500
///     }),
/// )?;
///
/// // Assert
/// assert_eq!(defaulted.authority_scope(), ClockAuthorityScope::WallClockReadOnly);
/// assert_eq!(defaulted.call_deadline_millis(), DEFAULT_CALL_DEADLINE_MILLIS);
/// assert_eq!(explicit.authority_scope(), ClockAuthorityScope::MonotonicReadOnly);
/// assert_eq!(explicit.call_deadline_millis(), 2_500);
/// Ok::<(), OsClockConfigurationRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OsClockSettings {
    pub(super) authority_scope: ClockAuthorityScope,
    pub(super) call_deadline_millis: u64,
}

/// Secret-free, heap-free, thread-safe pre-fold configuration refusal owned by [`super`], distinct from runtime clock errors and composition or declaration refusals.
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, XA-10@v3, BRANCH-CONFIG-REFUSAL-DISPLAY, BRANCH-CONFIG-REFUSAL-SOURCE-CLOCK-DECLARATION, BRANCH-CONFIG-REFUSAL-SOURCE-NONE
/// // Contract: OsClockConfigurationRefusal formats secret-free diagnostics, downcasts ClockDeclaration via Error::source, and returns None on local refusal variants.
/// // Arrange: ExpectedJsonObject local refusal and ClockDeclaration(UnknownClockAuthorityScopeName) refusal.
/// // Act: format both refusals via Display and inspect std::error::Error::source.
/// // Assert: ExpectedJsonObject renders "JSON object" with source() == None, and ClockDeclaration downcasts source() to ClockDeclarationError::UnknownClockAuthorityScopeName.
/// use std::error::Error;
/// use adapter_clock_os::settings::OsClockConfigurationRefusal;
/// use clock_port::declaration::ClockDeclarationError;
///
/// // Arrange
/// let local_refusal = OsClockConfigurationRefusal::ExpectedJsonObject;
/// let declaration_refusal = OsClockConfigurationRefusal::ClockDeclaration(
///     ClockDeclarationError::UnknownClockAuthorityScopeName,
/// );
///
/// // Act
/// let local_text = format!("{local_refusal}");
/// let local_has_no_source = local_refusal.source().is_none();
/// let recovered = declaration_refusal
///     .source()
///     .and_then(|source| source.downcast_ref::<ClockDeclarationError>())
///     .copied();
///
/// // Assert
/// assert!(local_text.contains("JSON object"));
/// assert!(local_has_no_source);
/// assert_eq!(
///     recovered,
///     Some(ClockDeclarationError::UnknownClockAuthorityScopeName)
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OsClockConfigurationRefusal {
    /// Untrusted JSON configuration document was not a JSON object.
    ExpectedJsonObject,
    /// Untrusted JSON object held more than [`MAX_SETTINGS_OBJECT_KEYS`] keys.
    TooManySettingKeys {
        /// Actual number of keys present in the rejected JSON object.
        actual_key_count: usize,
        /// Maximum admitted object key count ([`MAX_SETTINGS_OBJECT_KEYS`]).
        max_key_count: usize,
    },
    /// Configuration key spelling matched no closed [`OsClockSettingKey`] variant.
    UnknownSettingKey,
    /// Required configuration setting key was absent from the JSON object.
    MissingRequiredSetting {
        /// Closed identifier of the missing required setting.
        setting: OsClockSettingKey,
    },
    /// Configuration setting value had an invalid JSON type for its key.
    InvalidSettingValueType {
        /// Closed identifier of the setting with the invalid JSON value type.
        setting: OsClockSettingKey,
    },
    /// `"authority_scope"` string exceeded [`MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH`] bytes before identifier lookup.
    AuthorityScopeSpellingTooLong {
        /// Actual UTF-8 byte length of the rejected spelling.
        actual_byte_length: usize,
        /// Pre-admission byte-length cap ([`MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH`]).
        max_byte_length: usize,
    },
    /// Upstream [`clock_port::declaration`] refusal propagated unchanged from [`ClockAuthorityScope::from_name`].
    ClockDeclaration(ClockDeclarationError),
    /// Requested `"authority_scope"` widened beyond the composition root's `holder_scope_ceiling`.
    AuthorityScopeExceedsHolderCeiling {
        /// Holder-scoped authority ceiling declared by the composition root.
        holder_scope_ceiling: ClockAuthorityScope,
        /// Requested authority scope refused for exceeding `holder_scope_ceiling`.
        requested_scope: ClockAuthorityScope,
    },
    /// Explicit `"call_deadline_millis"` lay outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`.
    CallDeadlineOutOfBounds {
        /// Rejected operational call deadline in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum admitted call deadline ([`MIN_CALL_DEADLINE_MILLIS`]).
        min_millis: u64,
        /// Inclusive maximum admitted call deadline ([`MAX_CALL_DEADLINE_MILLIS`]).
        max_millis: u64,
    },
}

/// Two-arm outcome returned by [`OsClockSettingKey::from_name`].
pub type OsClockSettingKeyReturn = Result<OsClockSettingKey, OsClockConfigurationRefusal>;

/// Two-arm outcome returned by [`OsClockSettingsPayload::try_from`].
pub type OsClockSettingsPayloadReturn = Result<OsClockSettingsPayload, OsClockConfigurationRefusal>;

/// Two-arm outcome returned by [`super::admit_os_clock_settings`].
pub type AdmitOsClockSettingsReturn = Result<OsClockSettings, OsClockConfigurationRefusal>;

/// Named four-slot validating function signature for [`super::admit_os_clock_settings`].
pub type AdmitOsClockSettingsFn = fn(
    &AdmitOsClockSettingsDeps,
    AdmitOsClockSettingsParams,
    serde_json::Value,
) -> AdmitOsClockSettingsReturn;
