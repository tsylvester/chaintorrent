//! Public diagnostic bound constants, closed classification enums, admitted zero-setting value, pre-fold configuration refusal, four-slot admission types, and `test-support` conformance types for [`super`] (`CR-09`, `LC-13`).

use std::collections::BTreeSet;
use std::num::NonZeroUsize;

use chain_forms_port::declaration::{ChainFormsIdentifier, ChainWordLayout};
#[cfg(any(test, feature = "test-support"))]
use proptest::strategy::BoxedStrategy;

/// Maximum number of lexicographically smallest top-level unexpected configuration key names retained in [`EvmChainFormsSettingsError::UnexpectedKeys`] (`16`, `CR-09`, `LC-13`).
pub const MAX_REPORTED_UNEXPECTED_KEYS: usize = 16;

/// Maximum UTF-8 byte length of each unexpected configuration key name retained in [`EvmChainFormsSettingsError::UnexpectedKeys`] (`128`, `CR-09`, `LC-13`).
pub const MAX_REPORTED_KEY_BYTES: usize = 128;

/// Closed classifier for non-object JSON values observed at pre-fold settings admission, excluding JSON objects so [`EvmChainFormsSettingsError::NonObjectDocument`] can never represent an object (`CR-09`, `LC-13`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, LC-13, BRANCH-SETTINGS-CLOSED-KIND-NAME
/// // Contract: NonObjectJsonKind::ALL enumerates Null, Bool, Number, String, and Array in strictly ascending Ord order and name(self) maps each variant to its distinct canonical lowercase snake-case spelling.
/// // Arrange: NonObjectJsonKind::ALL.
/// // Act: check adjacent Ord comparisons and collect name(self) across NonObjectJsonKind::ALL.
/// // Assert: ALL is strictly ascending and spellings equal ["null", "bool", "number", "string", "array"].
/// use concrete_chain_forms_evm::settings::NonObjectJsonKind;
///
/// // Arrange
/// let all = NonObjectJsonKind::ALL;
///
/// // Act
/// let spellings: Vec<&'static str> = all.into_iter().map(NonObjectJsonKind::name).collect();
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(spellings, vec!["null", "bool", "number", "string", "array"]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NonObjectJsonKind {
    /// JSON `null` value (`"null"`).
    Null,
    /// JSON boolean value (`"bool"`).
    Bool,
    /// JSON numeric value (`"number"`).
    Number,
    /// JSON string value (`"string"`).
    String,
    /// JSON array value (`"array"`).
    Array,
}

/// Closed classifier for pre-fold Stage-1 `Base` EVM chain-forms configuration refusals used in structured `tracing` events without depending on `Debug` or `Display` text (`CR-09`, `LC-13`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, LC-13, BRANCH-SETTINGS-CLOSED-KIND-NAME
/// // Contract: EvmChainFormsSettingsRefusalKind::ALL enumerates MemberMismatch, NonObjectDocument, and UnexpectedKeys in strictly ascending Ord order and name(self) maps each variant to its distinct canonical lowercase snake-case spelling.
/// // Arrange: EvmChainFormsSettingsRefusalKind::ALL.
/// // Act: check adjacent Ord comparisons and collect name(self) across EvmChainFormsSettingsRefusalKind::ALL.
/// // Assert: ALL is strictly ascending and spellings equal ["member_mismatch", "non_object_document", "unexpected_keys"].
/// use concrete_chain_forms_evm::settings::EvmChainFormsSettingsRefusalKind;
///
/// // Arrange
/// let all = EvmChainFormsSettingsRefusalKind::ALL;
///
/// // Act
/// let spellings: Vec<&'static str> = all
///     .into_iter()
///     .map(EvmChainFormsSettingsRefusalKind::name)
///     .collect();
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(
///     spellings,
///     vec!["member_mismatch", "non_object_document", "unexpected_keys"],
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvmChainFormsSettingsRefusalKind {
    /// Non-`Evm` chain-forms member routed into Stage-1 `Base` EVM settings admission (`"member_mismatch"`).
    MemberMismatch,
    /// Non-object JSON settings document (`"non_object_document"`).
    NonObjectDocument,
    /// JSON settings object carrying one or more unexpected keys (`"unexpected_keys"`).
    UnexpectedKeys,
}

/// Fieldless typed constructor parameters for [`EvmChainFormsSettings::new`] (`CR-09`, `LC-13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsSettingsConstructorParams {}

/// Owned admitted zero-setting configuration value for Stage-1 `Base` EVM chain forms fixing [`ChainFormsIdentifier::Evm`] and [`ChainWordLayout::EvmWords256`] with zero operational knobs or hidden defaults (`CR-09`, `LC-13`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, LC-13, BRANCH-EVM-SETTINGS-CONSTRUCT-AND-PROJECT
/// // Contract: EvmChainFormsSettings::new constructs the unique Stage-1 Base EVM zero-setting inhabitant projecting ChainFormsIdentifier::Evm and ChainWordLayout::EvmWords256.
/// // Arrange: fieldless EvmChainFormsSettingsConstructorParams {}.
/// // Act: construct EvmChainFormsSettings::new and query member_identifier() and word_layout().
/// // Assert: member_identifier() equals ChainFormsIdentifier::Evm and word_layout() equals ChainWordLayout::EvmWords256.
/// use chain_forms_port::declaration::{ChainFormsIdentifier, ChainWordLayout};
/// use concrete_chain_forms_evm::settings::{
///     EvmChainFormsSettings, EvmChainFormsSettingsConstructorParams,
/// };
///
/// // Arrange
/// let constructor_params = EvmChainFormsSettingsConstructorParams {};
///
/// // Act
/// let settings = EvmChainFormsSettings::new(constructor_params);
/// let member = settings.member_identifier();
/// let layout = settings.word_layout();
///
/// // Assert
/// assert_eq!(member, ChainFormsIdentifier::Evm);
/// assert_eq!(layout, ChainWordLayout::EvmWords256);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsSettings {
    pub(super) member_identifier: ChainFormsIdentifier,
    pub(super) word_layout: ChainWordLayout,
}

/// Distinct uniquely owned thread-safe pre-fold configuration refusal for Stage-1 `Base` EVM chain-forms settings admission, carrying zero JSON property values and zero dependency on `chain-forms-port/error` (`CR-09`, `LC-13`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, LC-13, BRANCH-EVM-SETTINGS-ERROR-CLASSIFY-AND-RENDER
/// // Contract: EvmChainFormsSettingsError::kind maps each variant to its EvmChainFormsSettingsRefusalKind, expected_member returns ChainFormsIdentifier::Evm, and Display renders secret-free typed spellings, total_key_count, and bounded reported_keys.
/// // Arrange: one MemberMismatch, one NonObjectDocument, and one UnexpectedKeys refusal.
/// // Act: call kind(), expected_member(), and to_string() on each variant.
/// // Assert: each variant matches its refusal kind, expects Evm, and Display includes the refusal kind spelling, expected member spelling, actual member or non-object kind spelling, total_key_count, and bounded reported_keys.
/// use std::collections::BTreeSet;
/// use std::num::NonZeroUsize;
///
/// use chain_forms_port::declaration::ChainFormsIdentifier;
/// use concrete_chain_forms_evm::settings::{
///     EvmChainFormsSettingsError, EvmChainFormsSettingsRefusalKind, NonObjectJsonKind,
/// };
///
/// // Arrange
/// let mismatch = EvmChainFormsSettingsError::MemberMismatch {
///     actual: ChainFormsIdentifier::Pq,
/// };
/// let non_object = EvmChainFormsSettingsError::NonObjectDocument {
///     actual_kind: NonObjectJsonKind::Null,
/// };
/// let unexpected = EvmChainFormsSettingsError::UnexpectedKeys {
///     reported_keys: BTreeSet::from(["rpc_url".to_owned()]),
///     total_key_count: NonZeroUsize::MIN,
///     truncated_key_names: false,
/// };
///
/// // Act
/// let mismatch_text = mismatch.to_string();
/// let non_object_text = non_object.to_string();
/// let unexpected_text = unexpected.to_string();
///
/// // Assert
/// assert_eq!(mismatch.kind(), EvmChainFormsSettingsRefusalKind::MemberMismatch);
/// assert_eq!(mismatch.expected_member(), ChainFormsIdentifier::Evm);
/// assert!(mismatch_text.contains("member_mismatch"));
/// assert!(mismatch_text.contains("evm"));
/// assert!(mismatch_text.contains("pq"));
/// assert_eq!(non_object.kind(), EvmChainFormsSettingsRefusalKind::NonObjectDocument);
/// assert_eq!(non_object.expected_member(), ChainFormsIdentifier::Evm);
/// assert!(non_object_text.contains("non_object_document"));
/// assert!(non_object_text.contains("evm"));
/// assert!(non_object_text.contains("null"));
/// assert_eq!(unexpected.kind(), EvmChainFormsSettingsRefusalKind::UnexpectedKeys);
/// assert_eq!(unexpected.expected_member(), ChainFormsIdentifier::Evm);
/// assert!(unexpected_text.contains("unexpected_keys"));
/// assert!(unexpected_text.contains("evm"));
/// assert!(unexpected_text.contains("1"));
/// assert!(unexpected_text.contains("rpc_url"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvmChainFormsSettingsError {
    /// A non-`Evm` [`ChainFormsIdentifier`] was routed into Stage-1 `Base` EVM settings admission.
    MemberMismatch {
        /// Routed non-`Evm` chain-forms member identifier.
        actual: ChainFormsIdentifier,
    },
    /// Untrusted configuration document was a non-object JSON value rather than `{}`.
    NonObjectDocument {
        /// Closed non-object JSON value kind observed at top level.
        actual_kind: NonObjectJsonKind,
    },
    /// Untrusted configuration JSON object carried one or more unexpected top-level keys.
    UnexpectedKeys {
        /// Up to [`MAX_REPORTED_UNEXPECTED_KEYS`] lexicographically smallest distinct top-level key names, each truncated at [`MAX_REPORTED_KEY_BYTES`] on a valid UTF-8 character boundary.
        reported_keys: BTreeSet<String>,
        /// Exact non-zero count of top-level keys observed in the JSON object.
        total_key_count: NonZeroUsize,
        /// `true` whenever at least one reported key name was truncated to [`MAX_REPORTED_KEY_BYTES`].
        truncated_key_names: bool,
    },
}

/// Fieldless collaborator dependencies for [`super::admit_evm_chain_forms_settings`] holding zero collaborators because pure in-process zero-setting admission invokes no port or inner family call (`CR-09`, `LC-13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvmChainFormsSettingsDeps {}

/// Trusted routing parameters for [`super::admit_evm_chain_forms_settings`] failing closed if a composition root routes a non-`Evm` member (`CR-09`, `LC-13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsSettingsParams {
    /// Chain-forms member identifier routed to Stage-1 `Base` EVM settings admission (must be [`ChainFormsIdentifier::Evm`]).
    pub expected_member: ChainFormsIdentifier,
}

/// Named two-arm return alias for [`super::admit_evm_chain_forms_settings`] (`CR-09`, `LC-13`).
pub type EvmChainFormsSettingsReturn = Result<EvmChainFormsSettings, EvmChainFormsSettingsError>;

/// Named standalone four-slot function signature for [`super::admit_evm_chain_forms_settings`] (`CR-09`, `LC-13`).
pub type AdmitEvmChainFormsSettingsFn = fn(
    &EvmChainFormsSettingsDeps,
    EvmChainFormsSettingsParams,
    serde_json::Value,
) -> EvmChainFormsSettingsReturn;

/// Named `proptest` boxed strategy alias producing deterministic shrinking malformed `serde_json::Value` documents for Stage-1 `Base` EVM chain-forms settings admission (`CR-09`, `LC-13`).
#[cfg(any(test, feature = "test-support"))]
pub type MalformedEvmChainFormsSettingsStrategy = BoxedStrategy<serde_json::Value>;

/// Closed check classifier for [`super::run_evm_chain_forms_settings_conformance`] (`CR-09`, `LC-13`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvmChainFormsSettingsConformanceCheck {
    /// Empty JSON object `{}` routed to `ChainFormsIdentifier::Evm` (`"empty_object"`).
    EmptyObject,
    /// Non-`Evm` member routing refusal (`"member_mismatch"`).
    MemberMismatch,
    /// Non-object JSON document refusal (`"non_object_document"`).
    NonObjectDocument,
    /// Non-empty JSON object unexpected-keys refusal (`"unexpected_keys"`).
    UnexpectedKeys,
}

/// Persisted reduced regression fixture replayed ahead of new seeded `proptest` cases by [`super::run_evm_chain_forms_settings_conformance`] and unit tests (`CR-09`, `LC-13`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsSettingsRegressionCase {
    /// Chain-forms member identifier routed to admission for this regression case.
    pub expected_member: ChainFormsIdentifier,
    /// Reduced UTF-8 JSON document bytes replayed against settings admission.
    pub raw_json_bytes: Vec<u8>,
}

/// Four-slot collaborator dependencies for [`super::run_evm_chain_forms_settings_conformance`] (`CR-09`, `LC-13`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug)]
pub struct EvmChainFormsSettingsConformanceDeps {
    /// Settings admission entrypoint under conformance verification.
    pub admit_settings: AdmitEvmChainFormsSettingsFn,
}

/// Four-slot deterministic execution parameters for [`super::run_evm_chain_forms_settings_conformance`] (`CR-09`, `LC-13`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsSettingsConformanceParams {
    /// Number of deterministic seeded `proptest` malformed-document cases executed after replaying persisted regressions.
    pub seeded_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Four-slot regression payload for [`super::run_evm_chain_forms_settings_conformance`] (`CR-09`, `LC-13`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmChainFormsSettingsConformancePayload {
    /// Persisted regression fixtures replayed strictly ahead of newly generated seeded cases.
    pub regression_cases: Vec<EvmChainFormsSettingsRegressionCase>,
}

/// Success summary returned by [`super::run_evm_chain_forms_settings_conformance`] (`CR-09`, `LC-13`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsSettingsConformanceSuccessReturn {
    /// Total count of regression, boundary, and seeded malformed cases verified.
    pub cases_verified: usize,
}

/// Typed conformance failure surfaced by [`super::run_evm_chain_forms_settings_conformance`] (`CR-09`, `LC-13`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvmChainFormsSettingsConformanceError {
    /// Persisted regression case bytes failed UTF-8 JSON parsing.
    InvalidRegressionJson {
        /// Zero-based index of the unparseable regression case.
        case_index: usize,
    },
    /// Valid empty JSON object `{}` routed to `ChainFormsIdentifier::Evm` was rejected.
    ValidEmptyObjectRejected {
        /// Underlying settings refusal returned for `{}`.
        source: EvmChainFormsSettingsError,
    },
    /// Admitted [`EvmChainFormsSettings`] projected an unexpected member identifier or word layout.
    AdmittedSettingsInvariantViolated {
        /// Member identifier projected by the admitted settings value.
        actual_member: ChainFormsIdentifier,
        /// Word layout projected by the admitted settings value.
        actual_layout: ChainWordLayout,
    },
    /// A malformed or non-`Evm` document was unexpectedly accepted.
    MalformedDocumentAccepted {
        /// Conformance check that expected refusal.
        check: EvmChainFormsSettingsConformanceCheck,
        /// Routed member identifier for the offending case.
        expected_member: ChainFormsIdentifier,
    },
    /// Admission refused a malformed or non-`Evm` document with an error that disagreed with the contract.
    RefusalMismatch {
        /// Conformance check that detected the mismatch.
        check: EvmChainFormsSettingsConformanceCheck,
        /// Exact contract-expected settings refusal.
        expected: EvmChainFormsSettingsError,
        /// Actual settings refusal returned by the entrypoint under test.
        actual: EvmChainFormsSettingsError,
    },
    /// Checked verified-case counter overflowed `usize`.
    CaseCountOverflow {
        /// Accumulated verified case count prior to addition.
        accumulated_cases: usize,
        /// Increment whose addition overflowed.
        added_cases: usize,
    },
}

/// Two-arm return alias for [`super::run_evm_chain_forms_settings_conformance`] (`CR-09`, `LC-13`).
#[cfg(any(test, feature = "test-support"))]
pub type EvmChainFormsSettingsConformanceReturn =
    Result<EvmChainFormsSettingsConformanceSuccessReturn, EvmChainFormsSettingsConformanceError>;

/// Standalone four-slot function signature for [`super::run_evm_chain_forms_settings_conformance`] (`CR-09`, `LC-13`).
#[cfg(any(test, feature = "test-support"))]
pub type RunEvmChainFormsSettingsConformanceFn = fn(
    &EvmChainFormsSettingsConformanceDeps,
    EvmChainFormsSettingsConformanceParams,
    EvmChainFormsSettingsConformancePayload,
) -> EvmChainFormsSettingsConformanceReturn;
