//! Public diagnostic bound constant, closed JSON kind classifier, admitted zero-setting witness, four-slot admission types, pre-fold configuration refusal, and `test-support` strategy alias for [`super`] (`CR-09`, `LC-13`, `LC04`).

use chain_forms_port::declaration::ChainFormsIdentifier;
#[cfg(any(test, feature = "test-support"))]
use proptest::strategy::BoxedStrategy;

/// Maximum number of lexicographically ascending unexpected top-level key names copied into [`PqChainFormsSettingsConfigurationRefusal::UnexpectedConfigurationKeys`] (`16`, `CR-09`, `LC-13`, `LC04`).
pub const MAX_REPORTED_UNEXPECTED_KEYS: usize = 16;

/// Closed top-level JSON value classifier for pre-fold Stage-2 `Chain_PQ` chain-forms settings admission (`CR-09`, `LC-13`, `LC04`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, LC-13, LC04, BRANCH-SETTINGS-JSON-KIND-NAME-AND-ORDER
/// // Contract: SettingsJsonValueKind::ALL enumerates Null, Boolean, Number, Text, Array, and Object in strictly ascending Ord order and name(self) returns canonical lowercase spellings.
/// // Arrange: SettingsJsonValueKind::ALL.
/// // Act: check adjacent Ord comparisons and map each variant through name(self).
/// // Assert: ALL is strictly ascending under Ord and spellings equal ["null", "boolean", "number", "text", "array", "object"].
/// use std::collections::BTreeSet;
///
/// use concrete_chain_forms_pq::settings::SettingsJsonValueKind;
///
/// // Arrange
/// let all = SettingsJsonValueKind::ALL;
///
/// // Act
/// let sorted: Vec<SettingsJsonValueKind> = all
///     .into_iter()
///     .rev()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
/// let spellings: Vec<&'static str> = all.into_iter().map(SettingsJsonValueKind::name).collect();
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(sorted, all.to_vec());
/// assert_eq!(
///     spellings,
///     vec!["null", "boolean", "number", "text", "array", "object"],
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsJsonValueKind {
    /// JSON `null` value (`"null"`).
    Null,
    /// JSON boolean value (`"boolean"`).
    Boolean,
    /// JSON numeric value (`"number"`).
    Number,
    /// JSON string value (`"text"`).
    Text,
    /// JSON array value (`"array"`).
    Array,
    /// JSON object value (`"object"`).
    Object,
}

/// Admitted zero-setting witness for Stage-2 `Chain_PQ` `IChainFormsPort` concrete initialization, obtainable exclusively through [`super::admit_pq_chain_forms_settings`] (`CR-09`, `LC-13`, `LC04`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, LC-13, LC04, BRANCH-SETTINGS-ADMIT-EMPTY-OBJECT, BRANCH-SETTINGS-MEMBER-IDENTIFIER-READ
/// // Contract: admit_pq_chain_forms_settings admits {} for ChainFormsIdentifier::Pq and PqChainFormsSettings::member_identifier returns ChainFormsIdentifier::Pq.
/// // Arrange: fieldless deps, params with member_identifier = ChainFormsIdentifier::Pq, and empty JSON object {}.
/// // Act: call admit_pq_chain_forms_settings and inspect settings.member_identifier().
/// // Assert: admission succeeds and member_identifier() equals ChainFormsIdentifier::Pq.
/// use chain_forms_port::declaration::ChainFormsIdentifier;
/// use concrete_chain_forms_pq::settings::{
///     AdmitPqChainFormsSettingsDeps, AdmitPqChainFormsSettingsParams,
///     PqChainFormsSettingsConfigurationRefusal, admit_pq_chain_forms_settings,
/// };
///
/// // Arrange
/// let deps = AdmitPqChainFormsSettingsDeps {};
/// let params = AdmitPqChainFormsSettingsParams {
///     member_identifier: ChainFormsIdentifier::Pq,
/// };
///
/// // Act
/// let admitted = admit_pq_chain_forms_settings(&deps, params, serde_json::json!({}))?;
/// let member = admitted.settings.member_identifier();
///
/// // Assert
/// assert_eq!(member, ChainFormsIdentifier::Pq);
/// # Ok::<(), PqChainFormsSettingsConfigurationRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PqChainFormsSettings {
    pub(super) member_identifier: ChainFormsIdentifier,
}

/// Fieldless collaborator dependencies for [`super::admit_pq_chain_forms_settings`], holding zero collaborators because pure zero-setting admission invokes no port or inner family call (`CR-09`, `LC-13`, `LC04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitPqChainFormsSettingsDeps {}

/// Trusted routing parameters for [`super::admit_pq_chain_forms_settings`] (`CR-09`, `LC-13`, `LC04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitPqChainFormsSettingsParams {
    /// Chain-forms member identifier routed to Stage-2 `Chain_PQ` settings admission (must be [`ChainFormsIdentifier::Pq`]).
    pub member_identifier: ChainFormsIdentifier,
}

/// Success return carrier for [`super::admit_pq_chain_forms_settings`] holding the admitted [`PqChainFormsSettings`] witness (`CR-09`, `LC-13`, `LC04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmitPqChainFormsSettingsSuccessReturn {
    /// Admitted zero-setting witness bound to [`ChainFormsIdentifier::Pq`].
    pub settings: PqChainFormsSettings,
}

/// Distinct uniquely owned secret-free thread-safe pre-fold configuration refusal for Stage-2 `Chain_PQ` chain-forms settings admission, separate from `ChainFormsError` and runtime value refusals (`CR-09`, `LC-13`, `LC04`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, LC-13, LC04, BRANCH-SETTINGS-REFUSAL-DISPLAY-AND-SOURCE
/// // Contract: Display renders secret-free diagnostic details using ChainFormsIdentifier::name, SettingsJsonValueKind::name, and bounded sorted unexpected key names, and std::error::Error::source returns None.
/// // Arrange: UnexpectedMemberIdentifier, NonObjectDocument, and UnexpectedConfigurationKeys refusal variants.
/// // Act: format each variant via Display and query std::error::Error::source().
/// // Assert: Display includes expected canonical spellings and key counts/names, and source() is None for every variant.
/// use std::error::Error;
///
/// use chain_forms_port::declaration::ChainFormsIdentifier;
/// use concrete_chain_forms_pq::settings::{
///     PqChainFormsSettingsConfigurationRefusal, SettingsJsonValueKind,
/// };
///
/// // Arrange
/// let wrong_member = PqChainFormsSettingsConfigurationRefusal::UnexpectedMemberIdentifier {
///     expected_member: ChainFormsIdentifier::Pq,
///     actual_member: ChainFormsIdentifier::Evm,
/// };
/// let non_object = PqChainFormsSettingsConfigurationRefusal::NonObjectDocument {
///     actual_kind: SettingsJsonValueKind::Null,
/// };
/// let extra_keys = PqChainFormsSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
///     member_identifier: ChainFormsIdentifier::Pq,
///     unexpected_keys: vec!["alpha".to_owned(), "beta".to_owned()],
///     total_unexpected_keys: 2,
/// };
///
/// // Act
/// let wrong_member_text = wrong_member.to_string();
/// let non_object_text = non_object.to_string();
/// let extra_keys_text = extra_keys.to_string();
///
/// // Assert
/// assert!(wrong_member_text.contains("pq"));
/// assert!(wrong_member_text.contains("evm"));
/// assert!(wrong_member.source().is_none());
/// assert!(non_object_text.contains("null"));
/// assert!(non_object.source().is_none());
/// assert!(extra_keys_text.contains("pq"));
/// assert!(extra_keys_text.contains("2"));
/// assert!(extra_keys_text.contains("alpha"));
/// assert!(extra_keys_text.contains("beta"));
/// assert!(extra_keys.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqChainFormsSettingsConfigurationRefusal {
    /// A non-`Pq` [`ChainFormsIdentifier`] was routed into Stage-2 `Chain_PQ` settings admission.
    UnexpectedMemberIdentifier {
        /// Expected chain-forms member identifier ([`ChainFormsIdentifier::Pq`]).
        expected_member: ChainFormsIdentifier,
        /// Actual chain-forms member identifier supplied in parameters.
        actual_member: ChainFormsIdentifier,
    },
    /// Untrusted configuration document was not a JSON object.
    NonObjectDocument {
        /// Closed top-level JSON kind observed instead of an object.
        actual_kind: SettingsJsonValueKind,
    },
    /// Untrusted JSON object carried one or more unexpected top-level configuration keys.
    UnexpectedConfigurationKeys {
        /// Chain-forms member identifier whose strict zero-setting admission refused extra keys ([`ChainFormsIdentifier::Pq`]).
        member_identifier: ChainFormsIdentifier,
        /// At most [`MAX_REPORTED_UNEXPECTED_KEYS`] unexpected top-level key names in deterministic ascending lexicographic order.
        unexpected_keys: Vec<String>,
        /// Exact total number of unexpected top-level keys present in the JSON object.
        total_unexpected_keys: usize,
    },
}

/// Named two-arm return alias for [`super::admit_pq_chain_forms_settings`] (`CR-09`, `LC-13`, `LC04`).
pub type AdmitPqChainFormsSettingsReturn =
    Result<AdmitPqChainFormsSettingsSuccessReturn, PqChainFormsSettingsConfigurationRefusal>;

/// Named standalone four-slot function signature for [`super::admit_pq_chain_forms_settings`] (`CR-09`, `LC-13`, `LC04`).
pub type AdmitPqChainFormsSettingsFn = fn(
    &AdmitPqChainFormsSettingsDeps,
    AdmitPqChainFormsSettingsParams,
    serde_json::Value,
) -> AdmitPqChainFormsSettingsReturn;

/// Named `proptest` boxed strategy alias producing deterministic shrinking malformed `serde_json::Value` settings documents (`CR-09`, `LC-13`, `LC04`).
#[cfg(any(test, feature = "test-support"))]
pub type MalformedPqChainFormsSettingsDocumentStrategy = BoxedStrategy<serde_json::Value>;

/// Persisted reduced regression fixture replayed by unit tests against [`super::admit_pq_chain_forms_settings`] (`CR-09`, `LC-13`, `LC04`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PqChainFormsSettingsRegressionCase {
    /// Chain-forms member identifier routed to settings admission for this regression case.
    pub member_identifier: ChainFormsIdentifier,
    /// Reduced UTF-8 JSON document bytes replayed against settings admission.
    pub raw_json_bytes: Vec<u8>,
}
