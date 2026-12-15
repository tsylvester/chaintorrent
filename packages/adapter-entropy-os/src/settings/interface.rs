//! Public draw-width constants, closed non-object JSON kind identifier, pre-fold configuration-refusal error, narrowed zero-setting boundary payload, holder-scoped settings value object, and four-slot admission signature types for [`super`].

use std::collections::BTreeSet;

#[cfg(doc)]
use entropy_port::declaration::EntropyIdentifier;
use entropy_port::declaration::{
    EntropyDeclarationError, EntropyDrawBounds, EntropyHandleScope, MAX_ENTROPY_DRAW_BYTE_LENGTH,
    MIN_ENTROPY_DRAW_BYTE_LENGTH,
};

/// Inclusive minimum draw byte width supported by the operating-system entropy adapter (`1`).
pub const OS_ENTROPY_MIN_DRAW_BYTE_LENGTH: usize = MIN_ENTROPY_DRAW_BYTE_LENGTH;

/// Inclusive maximum draw byte width supported by the operating-system entropy adapter (`4096`, `4 KiB`).
pub const OS_ENTROPY_MAX_DRAW_BYTE_LENGTH: usize = MAX_ENTROPY_DRAW_BYTE_LENGTH;

/// Closed identifier enumerating non-object JSON value kinds refused during pre-fold settings admission.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-JSON-VALUE-KIND-SPELLING, BRANCH-JSON-VALUE-KIND-ADMIT-KNOWN-SPELLING, BRANCH-JSON-VALUE-KIND-REFUSE-UNKNOWN-SPELLING, BRANCH-JSON-VALUE-KIND-DISPLAY
/// // Contract: OsEntropyJsonValueKind::name and Display emit canonical spellings, try_from_name admits known spellings, and unmapped text returns UnknownJsonValueKindSpelling.
/// // Arrange: canonical spelling "boolean" and unmapped spelling "object".
/// // Act: inspect Bool.name(), format Bool via Display, and evaluate try_from_name on both boundary strings.
/// // Assert: Bool renders "boolean", "boolean" admits Ok(Bool), and "object" returns Err(UnknownJsonValueKindSpelling).
/// use adapter_entropy_os::settings::{OsEntropyConfigurationRefusal, OsEntropyJsonValueKind};
///
/// // Arrange
/// let valid_spelling = "boolean";
/// let unmapped_spelling = "object";
///
/// // Act
/// let name = OsEntropyJsonValueKind::Bool.name();
/// let displayed = format!("{}", OsEntropyJsonValueKind::Bool);
/// let admitted = OsEntropyJsonValueKind::try_from_name(valid_spelling);
/// let refused = OsEntropyJsonValueKind::try_from_name(unmapped_spelling);
///
/// // Assert
/// assert_eq!(name, "boolean");
/// assert_eq!(displayed, "boolean");
/// assert_eq!(admitted, Ok(OsEntropyJsonValueKind::Bool));
/// assert_eq!(
///     refused,
///     Err(OsEntropyConfigurationRefusal::UnknownJsonValueKindSpelling)
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OsEntropyJsonValueKind {
    /// JSON `null` value (`"null"`).
    Null,
    /// JSON boolean scalar (`"boolean"`).
    Bool,
    /// JSON numeric scalar (`"number"`).
    Number,
    /// JSON string scalar (`"string"`).
    String,
    /// JSON array value (`"array"`).
    Array,
}

/// Secret-free pre-fold configuration-refusal error returned when [`EntropyIdentifier::Os`] settings intake or holder handle-scope admission fails.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-REFUSAL-SOURCE-DECLARATION, BRANCH-REFUSAL-SOURCE-LOCAL
/// // Contract: OsEntropyConfigurationRefusal formats secret-free diagnostics, exposes None on local variants, and downcasts Declaration via Error::source.
/// // Arrange: local NonObjectDocument refusal and Declaration(ZeroMinDrawByteLength) refusal.
/// // Act: format both refusals with Display and query std::error::Error::source.
/// // Assert: local refusal has source() == None and mentions "null"; Declaration refusal downcasts source() to &EntropyDeclarationError::ZeroMinDrawByteLength.
/// use std::error::Error;
/// use adapter_entropy_os::settings::{OsEntropyConfigurationRefusal, OsEntropyJsonValueKind};
/// use entropy_port::declaration::EntropyDeclarationError;
///
/// // Arrange
/// let local_refusal = OsEntropyConfigurationRefusal::NonObjectDocument {
///     actual_kind: OsEntropyJsonValueKind::Null,
/// };
/// let declaration_refusal =
///     OsEntropyConfigurationRefusal::Declaration(EntropyDeclarationError::ZeroMinDrawByteLength);
///
/// // Act
/// let local_text = format!("{local_refusal}");
/// let local_source_is_none = local_refusal.source().is_none();
/// let recovered_declaration = declaration_refusal
///     .source()
///     .and_then(|source| source.downcast_ref::<EntropyDeclarationError>())
///     .copied();
///
/// // Assert
/// assert!(local_text.contains("null"));
/// assert!(local_source_is_none);
/// assert_eq!(
///     recovered_declaration,
///     Some(EntropyDeclarationError::ZeroMinDrawByteLength)
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OsEntropyConfigurationRefusal {
    /// Untrusted settings document was a non-object JSON value rather than `{}`.
    NonObjectDocument {
        /// Closed kind of the rejected non-object JSON value.
        actual_kind: OsEntropyJsonValueKind,
    },
    /// Untrusted settings JSON object contained one or more unrecognized or forbidden keys.
    UnexpectedKeys {
        /// Non-empty lexicographically ordered set of rejected object keys.
        unexpected_keys: BTreeSet<String>,
    },
    /// Boundary text matched no closed [`OsEntropyJsonValueKind`] canonical spelling.
    UnknownJsonValueKindSpelling,
    /// Holder draw-width bounds or handle-scope narrowing failed [`entropy_port::declaration`] validation.
    Declaration(EntropyDeclarationError),
}

/// Verified zero-key boundary payload constructed from untrusted JSON solely through [`AdmitOsEntropySettingsPayload::try_from_json`] or [`TryFrom<serde_json::Value>`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-PAYLOAD-REFUSE-NON-OBJECT, BRANCH-PAYLOAD-REFUSE-UNEXPECTED-KEYS, BRANCH-PAYLOAD-ADMIT-EMPTY-OBJECT
/// // Contract: AdmitOsEntropySettingsPayload::try_from_json admits only {} and refuses non-object documents and extra keys.
/// // Arrange: empty JSON object {}, JSON null, and JSON object {"seed": 1}.
/// // Act: evaluate AdmitOsEntropySettingsPayload::try_from_json on all three documents.
/// // Assert: {} returns Ok, null returns NonObjectDocument(Null), and {"seed": 1} returns UnexpectedKeys({"seed"}).
/// use std::collections::BTreeSet;
/// use adapter_entropy_os::settings::{
///     AdmitOsEntropySettingsPayload, OsEntropyConfigurationRefusal, OsEntropyJsonValueKind,
/// };
///
/// // Arrange
/// let empty_object = serde_json::json!({});
/// let null_doc = serde_json::Value::Null;
/// let extra_key_doc = serde_json::json!({ "seed": 1 });
///
/// // Act
/// let admitted = AdmitOsEntropySettingsPayload::try_from_json(empty_object);
/// let non_object = AdmitOsEntropySettingsPayload::try_from_json(null_doc);
/// let unexpected = AdmitOsEntropySettingsPayload::try_from_json(extra_key_doc);
///
/// // Assert
/// assert!(admitted.is_ok());
/// assert_eq!(
///     non_object,
///     Err(OsEntropyConfigurationRefusal::NonObjectDocument {
///         actual_kind: OsEntropyJsonValueKind::Null,
///     })
/// );
/// assert_eq!(
///     unexpected,
///     Err(OsEntropyConfigurationRefusal::UnexpectedKeys {
///         unexpected_keys: BTreeSet::from([String::from("seed")]),
///     })
/// );
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitOsEntropySettingsPayload {}

/// Constructor input declaring a holder's inclusive `[min_draw_byte_length, max_draw_byte_length]` draw-width interval for [`OsEntropySettings::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OsEntropySettingsConstructorParams {
    /// Inclusive lower draw byte length bound (`>= OS_ENTROPY_MIN_DRAW_BYTE_LENGTH`).
    pub min_draw_byte_length: usize,
    /// Inclusive upper draw byte length bound (`<= OS_ENTROPY_MAX_DRAW_BYTE_LENGTH`).
    pub max_draw_byte_length: usize,
}

/// Holder-scoped admitted settings value object binding [`EntropyIdentifier::Os`] outer draw bounds (`1..=4096`) to a monotonic [`EntropyHandleScope`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-SETTINGS-VALID, BRANCH-SETTINGS-INSPECT-IDENTIFIER, BRANCH-SETTINGS-INSPECT-ALLOWED-DRAW-BOUNDS, BRANCH-SETTINGS-ADMITS-DRAW-WIDTH, BRANCH-SETTINGS-REJECTS-DRAW-WIDTH, BRANCH-SETTINGS-NARROW-WIDENING-REFUSED, BRANCH-SETTINGS-NARROW-VALID
/// // Contract: OsEntropySettings::try_new binds holder-scoped draw bounds within 1..=4096 and try_narrow_handle_scope narrows monotonically while refusing widening.
/// // Arrange: initial holder bounds 32..=64, narrower sub-interval 40..=48, and widening interval 16..=64.
/// // Act: construct OsEntropySettings for 32..=64, narrow to 40..=48, and attempt widening to 16..=64.
/// // Assert: identifier is EntropyIdentifier::Os, narrowed settings admit 44 and reject 32, and widening fails with HandleScopeExceedsBounds.
/// use adapter_entropy_os::settings::{
///     OsEntropyConfigurationRefusal, OsEntropySettings, OsEntropySettingsConstructorParams,
/// };
/// use entropy_port::declaration::{
///     EntropyDeclarationError, EntropyDrawBounds, EntropyDrawBoundsConstructorParams,
///     EntropyIdentifier,
/// };
///
/// // Arrange
/// let narrower_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: 40,
///     max_draw_byte_length: 48,
/// })
/// .map_err(OsEntropyConfigurationRefusal::Declaration)?;
/// let wider_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: 16,
///     max_draw_byte_length: 64,
/// })
/// .map_err(OsEntropyConfigurationRefusal::Declaration)?;
///
/// // Act
/// let settings = OsEntropySettings::try_new(OsEntropySettingsConstructorParams {
///     min_draw_byte_length: 32,
///     max_draw_byte_length: 64,
/// })?;
/// let narrowed = settings.try_narrow_handle_scope(narrower_bounds)?;
/// let widening = settings.try_narrow_handle_scope(wider_bounds);
///
/// // Assert
/// assert_eq!(settings.identifier(), EntropyIdentifier::Os);
/// assert_eq!(narrowed.allowed_draw_bounds(), narrower_bounds);
/// assert!(narrowed.admits_draw_byte_length(44));
/// assert!(!narrowed.admits_draw_byte_length(32));
/// assert_eq!(
///     widening,
///     Err(OsEntropyConfigurationRefusal::Declaration(
///         EntropyDeclarationError::HandleScopeExceedsBounds {
///             allowed_bounds: settings.allowed_draw_bounds(),
///             requested_bounds: wider_bounds,
///         }
///     ))
/// );
/// Ok::<(), OsEntropyConfigurationRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OsEntropySettings {
    pub(super) member_draw_bounds: EntropyDrawBounds,
    pub(super) handle_scope: EntropyHandleScope,
}

/// Collaborator dependency slot for [`super::admit_os_entropy_settings`] (fieldless because pre-fold settings admission is pure).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdmitOsEntropySettingsDeps {}

/// Trusted composition-root holder draw-width parameters for [`super::admit_os_entropy_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdmitOsEntropySettingsParams {
    /// Inclusive lower draw byte length declared by the handle's holder.
    pub min_draw_byte_length: usize,
    /// Inclusive upper draw byte length declared by the handle's holder.
    pub max_draw_byte_length: usize,
}

/// Admitted holder-scoped settings outcome returned on the `Ok` arm of [`super::admit_os_entropy_settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdmitOsEntropySettingsSuccessReturn {
    /// Validated holder-scoped [`OsEntropySettings`].
    pub settings: OsEntropySettings,
}

/// Two-arm outcome returned by [`OsEntropyJsonValueKind::try_from_name`] and [`TryFrom<&str>`] for [`OsEntropyJsonValueKind`].
pub type OsEntropyJsonValueKindReturn =
    Result<OsEntropyJsonValueKind, OsEntropyConfigurationRefusal>;

/// Two-arm outcome returned by [`AdmitOsEntropySettingsPayload::try_from_json`] and [`TryFrom<serde_json::Value>`] for [`AdmitOsEntropySettingsPayload`].
pub type AdmitOsEntropySettingsPayloadReturn =
    Result<AdmitOsEntropySettingsPayload, OsEntropyConfigurationRefusal>;

/// Two-arm outcome returned by [`OsEntropySettings::try_new`] and [`OsEntropySettings::try_narrow_handle_scope`].
pub type OsEntropySettingsReturn = Result<OsEntropySettings, OsEntropyConfigurationRefusal>;

/// Two-arm outcome returned by [`super::admit_os_entropy_settings`].
pub type AdmitOsEntropySettingsReturn =
    Result<AdmitOsEntropySettingsSuccessReturn, OsEntropyConfigurationRefusal>;

/// Named four-slot validating function signature for [`super::admit_os_entropy_settings`].
pub type AdmitOsEntropySettingsFn = fn(
    &AdmitOsEntropySettingsDeps,
    AdmitOsEntropySettingsParams,
    serde_json::Value,
) -> AdmitOsEntropySettingsReturn;
