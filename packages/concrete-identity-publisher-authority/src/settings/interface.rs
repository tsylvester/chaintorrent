//! Public constants, closed JSON value-kind identifier, four-slot settings-admission types, admitted settings wrapper, return/function aliases, pre-fold error enum, and `test-support` strategy/regression types for [`super`].

use std::collections::BTreeSet;

use identity_port::declaration::IdentityIdentifier;
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;

/// Pre-parse and bounded-sink byte ceiling (`4_096` bytes / `4 KiB`) for zero-setting JSON configuration documents (`XA-01`).
pub const MAX_SETTINGS_DOCUMENT_BYTES: usize = 4_096;

/// Closed identifier classifying the top-level JSON value kind of an untrusted settings document (`XA-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsJsonValueKind {
    /// JSON `null` literal (`"null"`).
    Null,
    /// JSON boolean literal (`"bool"`).
    Bool,
    /// JSON numeric literal (`"number"`).
    Number,
    /// JSON string literal (`"string"`).
    String,
    /// JSON array literal (`"array"`).
    Array,
    /// JSON object literal (`"object"`).
    Object,
}

/// Two-arm boundary admission return type for [`SettingsJsonValueKind::try_from_name`].
pub type SettingsJsonValueKindAdmissionReturn =
    Result<SettingsJsonValueKind, PublisherAuthorityIdentitySettingsError>;

/// Fieldless dependency struct for standalone four-slot settings admission because zero-setting admission invokes no external port (`XA-01`, `PC-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PublisherAuthorityIdentitySettingsDeps {}

/// Standalone four-slot parameters identifying the routed `identity-port` member for settings admission (`PC-01`, `S42`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherAuthorityIdentitySettingsParams {
    /// Routed `identity-port` member identifier; must equal [`IdentityIdentifier::PublisherAuthority`].
    pub member_identifier: IdentityIdentifier,
}

/// Admitted zero-setting configuration for `concrete-identity-publisher-authority`, constructed exclusively through [`super::admit_publisher_authority_identity_settings`] or [`PublisherAuthorityIdentitySettings::try_from_json_bytes`] (`XA-01`, `IW-01`, `IW-03`, `PC-01`, `S42`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublisherAuthorityIdentitySettings {
    pub(super) member_identifier: IdentityIdentifier,
}

/// Distinct pre-fold configuration refusal error for `concrete-identity-publisher-authority` settings admission, separate from every family error and runtime value refusal (`XA-01`, `IW-01`, `IW-03`, `PC-01`, `S42`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublisherAuthorityIdentitySettingsError {
    /// Routed member identifier did not match [`IdentityIdentifier::PublisherAuthority`].
    UnexpectedMemberIdentifier {
        /// Expected member identifier ([`IdentityIdentifier::PublisherAuthority`]).
        expected: IdentityIdentifier,
        /// Actual routed member identifier received at settings admission.
        actual: IdentityIdentifier,
    },
    /// Raw JSON byte slice or bounded-sink serialized JSON value exceeded [`MAX_SETTINGS_DOCUMENT_BYTES`].
    SettingsDocumentExceedsMaxBytes {
        /// Observed byte count that exceeded the configured ceiling.
        actual_bytes: usize,
        /// Configured inclusive maximum byte ceiling ([`MAX_SETTINGS_DOCUMENT_BYTES`]).
        max_bytes: usize,
    },
    /// Raw JSON bytes were invalid UTF-8 or malformed JSON syntax (never echoing raw untrusted bytes).
    InvalidSettingsJson,
    /// Parsed JSON root was not a JSON object.
    NonObjectSettingsDocument {
        /// Closed JSON root-kind identifier observed on the untrusted document.
        actual_kind: SettingsJsonValueKind,
    },
    /// Parsed JSON object carried one or more unexpected keys where zero operational settings are admitted.
    UnexpectedSettingsKeys {
        /// Deterministic ascending set of unexpected top-level key names (never carrying JSON values).
        unexpected_keys: BTreeSet<String>,
    },
    /// Boundary text admission of [`SettingsJsonValueKind`] received an unrecognized kind spelling.
    UnknownSettingsValueKindName {
        /// Unrecognized spelling supplied to [`SettingsJsonValueKind::try_from_name`].
        unrecognized_name: String,
    },
}

/// Two-arm settings admission return type for [`super::admit_publisher_authority_identity_settings`] and [`PublisherAuthorityIdentitySettings::try_from_json_bytes`].
pub type PublisherAuthorityIdentitySettingsReturn =
    Result<PublisherAuthorityIdentitySettings, PublisherAuthorityIdentitySettingsError>;

/// Standalone four-slot validating function signature for publisher-authority identity settings admission.
pub type PublisherAuthorityIdentitySettingsFn = fn(
    &PublisherAuthorityIdentitySettingsDeps,
    PublisherAuthorityIdentitySettingsParams,
    serde_json::Value,
) -> PublisherAuthorityIdentitySettingsReturn;

/// Named `proptest` strategy alias generating shrinking malformed raw JSON byte slices for [`PublisherAuthorityIdentitySettings::try_from_json_bytes`] (`XA-01`).
#[cfg(any(test, feature = "test-support"))]
pub type SettingsMalformedJsonBytesStrategy = BoxedStrategy<Vec<u8>>;

/// Named `proptest` strategy alias generating shrinking malformed [`serde_json::Value`] documents for [`super::admit_publisher_authority_identity_settings`] (`XA-01`).
#[cfg(any(test, feature = "test-support"))]
pub type SettingsMalformedJsonValueStrategy = BoxedStrategy<serde_json::Value>;

/// Persisted fuzz/property regression fixture replayed by unit tests ahead of seeded `proptest` samples (`XA-01`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherAuthorityIdentitySettingsRegressionCase {
    /// Human-readable label identifying the persisted regression fixture.
    pub case_name: String,
    /// Raw untrusted byte input replayed through [`PublisherAuthorityIdentitySettings::try_from_json_bytes`].
    pub raw_json_bytes: Vec<u8>,
    /// Exact pre-fold refusal expected when replaying `raw_json_bytes`.
    pub expected_error: PublisherAuthorityIdentitySettingsError,
}
