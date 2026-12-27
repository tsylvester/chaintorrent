//! Strict zero-setting JSON configuration admission for `concrete-identity-publisher-authority` over [`protocol_products::deployment_identity`] and [`identity_port::declaration`].
//!
//! This pre-fold settings folder narrows untrusted `serde_json::Value` configuration documents (and raw JSON byte slices prior to parsing) for `IdentityIdentifier::PublisherAuthority` from [`identity_port::declaration`], enforces an explicit pre-parse byte ceiling, refuses any unknown or extra JSON keys because publisher-authority identity binding carries zero user-configurable operational parameters (keeping `Base` `EvmBytes20` and `Chain_PQ` `ProtocolBytes64` principal widths fixed by [`protocol_products::deployment_identity`]), and returns a distinct pre-fold configuration refusal error without side effects.
//!
//! Requirements:
//! - `XA-01`
//! - `IW-01`
//! - `IW-03`
//! - `PC-01`
//! - `S42`
//!
//! Architectural surface and owned types:
//! - Pre-parse byte ceiling constant: `MAX_SETTINGS_DOCUMENT_BYTES: usize = 4_096`. Rationale: a valid zero-setting JSON object (`{}`) occupies `2` bytes; capping untrusted input at `4_096` bytes (`4 KiB`) bounds pre-parse and bounded-sink memory and CPU work against oversized adversarial documents while accommodating arbitrary whitespace around `{}`.
//! - Closed-set JSON root-kind identifier `SettingsJsonValueKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; variants `Null`, `Bool`, `Number`, `String`, `Array`, `Object` with zero shared prefix or suffix) exposing `ALL: [Self; 6]` in strictly ascending `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str` (`"null"`, `"bool"`, `"number"`, `"string"`, `"array"`, `"object"`), boundary text admission `try_from_name(name: &str) -> SettingsJsonValueKindAdmissionReturn` (delegated by `TryFrom<&str>`), and `const fn from_json_value(value: &serde_json::Value) -> Self`, so non-object document refusals carry a typed identifier rather than raw text.
//! - Standalone four-slot validating settings-admission signature and types:
//!   - `PublisherAuthorityIdentitySettingsDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`), fieldless because zero-setting admission invokes no external port.
//!   - `PublisherAuthorityIdentitySettingsParams { pub member_identifier: IdentityIdentifier }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) over [`identity_port::declaration`].
//!   - `PublisherAuthorityIdentitySettings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private `member_identifier: IdentityIdentifier`), constructed exclusively through `admit_publisher_authority_identity_settings` or `PublisherAuthorityIdentitySettings::try_from_json_bytes`, exposing `const fn member_identifier(self) -> IdentityIdentifier`, `const fn protocol_principal_forms(self) -> [PrincipalIdFormDescriptor; 2]` returning `PrincipalIdFormDescriptor::ALL` (`[EvmBytes20, ProtocolBytes64]`) from [`protocol_products::deployment_identity`], and `fn try_from_json_bytes(raw_json_bytes: &[u8]) -> PublisherAuthorityIdentitySettingsReturn` enforcing `raw_json_bytes.len() <= MAX_SETTINGS_DOCUMENT_BYTES` strictly before `serde_json::from_slice`.
//!   - Named return and function aliases: `SettingsJsonValueKindAdmissionReturn` (`Result<SettingsJsonValueKind, PublisherAuthorityIdentitySettingsError>`), `PublisherAuthorityIdentitySettingsReturn` (`Result<PublisherAuthorityIdentitySettings, PublisherAuthorityIdentitySettingsError>`), and `PublisherAuthorityIdentitySettingsFn` (`fn(&PublisherAuthorityIdentitySettingsDeps, PublisherAuthorityIdentitySettingsParams, serde_json::Value) -> PublisherAuthorityIdentitySettingsReturn`).
//!   - Primary validating function: `admit_publisher_authority_identity_settings(deps: &PublisherAuthorityIdentitySettingsDeps, params: PublisherAuthorityIdentitySettingsParams, payload: serde_json::Value) -> PublisherAuthorityIdentitySettingsReturn`.
//! - Distinct pre-fold configuration refusal error `PublisherAuthorityIdentitySettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw untrusted bytes or secret material, separate from every family error and runtime value refusal):
//!   - `UnexpectedMemberIdentifier { expected: IdentityIdentifier, actual: IdentityIdentifier }`
//!   - `SettingsDocumentExceedsMaxBytes { actual_bytes: usize, max_bytes: usize }`
//!   - `InvalidSettingsJson`
//!   - `NonObjectSettingsDocument { actual_kind: SettingsJsonValueKind }`
//!   - `UnexpectedSettingsKeys { unexpected_keys: BTreeSet<String> }`
//!   - `UnknownSettingsValueKindName { unrecognized_name: String }`
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders for `PublisherAuthorityIdentitySettingsDeps`, `PublisherAuthorityIdentitySettingsParams`, `PublisherAuthorityIdentitySettings`, and `PublisherAuthorityIdentitySettingsRegressionCase`.
//!   - Function mock `mock_admit_publisher_authority_identity_settings` matching `PublisherAuthorityIdentitySettingsFn`.
//!   - Shrinking malformed-settings `proptest` generators (`SettingsMalformedJsonBytesStrategy`, `SettingsMalformedJsonValueStrategy`, `arb_malformed_settings_json_bytes`, `arb_malformed_settings_json_value`) covering oversized raw bytes (`> MAX_SETTINGS_DOCUMENT_BYTES`), invalid UTF-8 and malformed JSON syntax, non-object JSON roots, non-empty JSON objects with arbitrary or protocol-fixed key names, and oversized serialized `serde_json::Value` documents, plus persisted regression replay (`PublisherAuthorityIdentitySettingsRegressionCase`) in the folder's unit tests.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/concrete-identity-publisher-authority/fuzz` exercising `PublisherAuthorityIdentitySettings::try_from_json_bytes` and `admit_publisher_authority_identity_settings` over untrusted byte inputs with configured maximum length and run budget, seeded from `arb_malformed_settings_json_bytes`, with reduced failing inputs persisted as regression fixtures replayed by the unit tests (`XA-01`).
//!
//! Branches (`SettingsJsonValueKind::ALL`, `SettingsJsonValueKind::name`, `SettingsJsonValueKind::try_from_name`, `SettingsJsonValueKind::from_json_value`):
//! - `BRANCH-SETTINGS-JSON-KIND-ORDER`: Condition: `SettingsJsonValueKind::ALL` is inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks all six closed variants (`Null`, `Bool`, `Number`, `String`, `Array`, `Object`) in strictly ascending `ALL` order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically.
//! - `BRANCH-SETTINGS-JSON-KIND-SPELLING`: Condition: any closed variant of `SettingsJsonValueKind` is queried via `name(self)` or any `serde_json::Value` is classified via `from_json_value`.
//!   Decision: exhaustive `match` maps each `serde_json::Value` variant to its `SettingsJsonValueKind` and each kind to its distinct lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the exact `SettingsJsonValueKind` or `&'static str` spelling.
//! - `BRANCH-SETTINGS-JSON-KIND-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in `SettingsJsonValueKind::ALL`.
//!   Decision: total spelling comparison locates the unique variant owning `name`.
//!   Dependency: `SettingsJsonValueKind::name`.
//!   Outcome: returns `Ok(kind)`.
//! - `BRANCH-SETTINGS-JSON-KIND-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in `SettingsJsonValueKind::ALL`.
//!   Decision: spelling scan exhausts `ALL` without a match.
//!   Dependency: `SettingsJsonValueKind::name`.
//!   Outcome: returns `Err(PublisherAuthorityIdentitySettingsError::UnknownSettingsValueKindName { unrecognized_name: name.to_owned() })`.
//!
//! Branches (`admit_publisher_authority_identity_settings`):
//! - `BRANCH-SETTINGS-REFUSE-WRONG-MEMBER-IDENTIFIER`: Condition: `params.member_identifier != IdentityIdentifier::PublisherAuthority`.
//!   Decision: enforces that this settings admission admits configuration solely for `IdentityIdentifier::PublisherAuthority` ahead of inspecting `payload`.
//!   Dependency: `IdentityIdentifier` from [`identity_port::declaration`].
//!   Outcome: returns `Err(PublisherAuthorityIdentitySettingsError::UnexpectedMemberIdentifier { expected: IdentityIdentifier::PublisherAuthority, actual: params.member_identifier })`.
//! - `BRANCH-SETTINGS-REFUSE-VALUE-EXCEEDS-MAX-BYTES`: Condition: `params.member_identifier == IdentityIdentifier::PublisherAuthority` and streaming serialization of `payload` into a bounded byte-counting sink exceeds `MAX_SETTINGS_DOCUMENT_BYTES`.
//!   Decision: aborts serialization immediately once written bytes surpass `MAX_SETTINGS_DOCUMENT_BYTES`, bounding memory and CPU work on oversized documents.
//!   Dependency: `serde_json::to_writer` into a private bounded byte-counting `std::io::Write` sink.
//!   Outcome: returns `Err(PublisherAuthorityIdentitySettingsError::SettingsDocumentExceedsMaxBytes { actual_bytes, max_bytes: MAX_SETTINGS_DOCUMENT_BYTES })`.
//! - `BRANCH-SETTINGS-REFUSE-NON-OBJECT-DOCUMENT`: Condition: `params.member_identifier == IdentityIdentifier::PublisherAuthority`, `payload` fits within `MAX_SETTINGS_DOCUMENT_BYTES`, and `payload` is not `serde_json::Value::Object`.
//!   Decision: narrows untrusted `payload` on entry and classifies its closed `SettingsJsonValueKind`.
//!   Dependency: `SettingsJsonValueKind::from_json_value`.
//!   Outcome: returns `Err(PublisherAuthorityIdentitySettingsError::NonObjectSettingsDocument { actual_kind })`.
//! - `BRANCH-SETTINGS-REFUSE-UNEXPECTED-KEYS`: Condition: `params.member_identifier == IdentityIdentifier::PublisherAuthority`, `payload` fits within `MAX_SETTINGS_DOCUMENT_BYTES`, and `payload` is `serde_json::Value::Object(map)` with `!map.is_empty()`.
//!   Decision: collects every unexpected key into a deterministic `BTreeSet<String>` and fails closed because `concrete-identity-publisher-authority` declares zero operational settings (`XA-01`, `IW-01`, `IW-03`, `PC-01`, `S42`).
//!   Dependency: none.
//!   Outcome: returns `Err(PublisherAuthorityIdentitySettingsError::UnexpectedSettingsKeys { unexpected_keys })`.
//! - `BRANCH-SETTINGS-ADMIT-EMPTY-OBJECT`: Condition: `params.member_identifier == IdentityIdentifier::PublisherAuthority`, `payload` fits within `MAX_SETTINGS_DOCUMENT_BYTES`, and `payload` is an empty `serde_json::Value::Object`.
//!   Decision: admits the zero-setting configuration document with no side effects.
//!   Dependency: none.
//!   Outcome: returns `Ok(PublisherAuthorityIdentitySettings)` bound to `IdentityIdentifier::PublisherAuthority`.
//!
//! Branches (`PublisherAuthorityIdentitySettings::try_from_json_bytes`, `PublisherAuthorityIdentitySettings::member_identifier`, `PublisherAuthorityIdentitySettings::protocol_principal_forms`):
//! - `BRANCH-SETTINGS-BYTES-PRE-PARSE-EXCEEDS-MAX`: Condition: `raw_json_bytes.len() > MAX_SETTINGS_DOCUMENT_BYTES`.
//!   Decision: refuses oversized raw JSON bytes strictly before invoking `serde_json::from_slice`.
//!   Dependency: none.
//!   Outcome: returns `Err(PublisherAuthorityIdentitySettingsError::SettingsDocumentExceedsMaxBytes { actual_bytes: raw_json_bytes.len(), max_bytes: MAX_SETTINGS_DOCUMENT_BYTES })`.
//! - `BRANCH-SETTINGS-BYTES-INVALID-JSON-SYNTAX`: Condition: `raw_json_bytes.len() <= MAX_SETTINGS_DOCUMENT_BYTES` and `serde_json::from_slice::<serde_json::Value>(raw_json_bytes)` fails due to invalid UTF-8 or malformed JSON syntax.
//!   Decision: refuses unparseable bytes fail-closed without echoing raw untrusted input in the error diagnostic.
//!   Dependency: `serde_json::from_slice`.
//!   Outcome: returns `Err(PublisherAuthorityIdentitySettingsError::InvalidSettingsJson)`.
//! - `BRANCH-SETTINGS-BYTES-DELEGATE-ADMISSION`: Condition: `raw_json_bytes.len() <= MAX_SETTINGS_DOCUMENT_BYTES` and `serde_json::from_slice::<serde_json::Value>(raw_json_bytes)` succeeds.
//!   Decision: delegates parsed `serde_json::Value` validation to `admit_publisher_authority_identity_settings` with `IdentityIdentifier::PublisherAuthority`.
//!   Dependency: `admit_publisher_authority_identity_settings`.
//!   Outcome: returns `Ok(PublisherAuthorityIdentitySettings)` for `{}` or the exact `PublisherAuthorityIdentitySettingsError` refusal for non-object or non-empty documents.
//! - `BRANCH-SETTINGS-ACCESSORS`: Condition: `member_identifier(self)` or `protocol_principal_forms(self)` is queried on an admitted `PublisherAuthorityIdentitySettings`.
//!   Decision: returns the stored `IdentityIdentifier::PublisherAuthority` or fixed protocol principal forms `PrincipalIdFormDescriptor::ALL` (`[EvmBytes20, ProtocolBytes64]`).
//!   Dependency: `PrincipalIdFormDescriptor::ALL` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `IdentityIdentifier::PublisherAuthority` or `[PrincipalIdFormDescriptor; 2]`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

pub use self::interface::{
    MAX_SETTINGS_DOCUMENT_BYTES, PublisherAuthorityIdentitySettings,
    PublisherAuthorityIdentitySettingsDeps, PublisherAuthorityIdentitySettingsError,
    PublisherAuthorityIdentitySettingsFn, PublisherAuthorityIdentitySettingsParams,
    PublisherAuthorityIdentitySettingsReturn, SettingsJsonValueKind,
    SettingsJsonValueKindAdmissionReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    PublisherAuthorityIdentitySettingsRegressionCase, SettingsMalformedJsonBytesStrategy,
    SettingsMalformedJsonValueStrategy,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    PublisherAuthorityIdentitySettingsDepsOverrides, PublisherAuthorityIdentitySettingsOverrides,
    PublisherAuthorityIdentitySettingsParamsOverrides,
    PublisherAuthorityIdentitySettingsRegressionCaseOverrides, arb_malformed_settings_json_bytes,
    arb_malformed_settings_json_value, build_publisher_authority_identity_settings,
    build_publisher_authority_identity_settings_deps,
    build_publisher_authority_identity_settings_params,
    build_publisher_authority_identity_settings_regression_case,
    mock_admit_publisher_authority_identity_settings,
    persisted_publisher_authority_identity_settings_regression_cases,
};

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;
use std::io;

use identity_port::declaration::IdentityIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

impl SettingsJsonValueKind {
    /// Complete ordered array of all six closed [`SettingsJsonValueKind`] variants in strictly ascending `Ord` order (`XA-01`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: XA-01, BRANCH-SETTINGS-JSON-KIND-ORDER, BRANCH-SETTINGS-JSON-KIND-SPELLING, BRANCH-SETTINGS-JSON-KIND-ADMIT-KNOWN-NAME, BRANCH-SETTINGS-JSON-KIND-REFUSE-UNKNOWN-NAME
    /// // Contract: SettingsJsonValueKind::ALL is strictly ascending, name() and from_json_value() cover all six JSON kinds, try_from_name admits known spellings, and unknown spellings fail with UnknownSettingsValueKindName.
    /// // Arrange: SettingsJsonValueKind::ALL, serde_json::Value::Null, and an unknown spelling "integer".
    /// // Act: classify Null, round-trip every ALL spelling through try_from_name, and pass "integer" to try_from_name.
    /// // Assert: ALL is strictly ascending, Null classifies to Null with name "null", every known name round-trips, and "integer" returns UnknownSettingsValueKindName.
    /// use concrete_identity_publisher_authority::settings::{
    ///     PublisherAuthorityIdentitySettingsError, SettingsJsonValueKind,
    /// };
    ///
    /// // Arrange
    /// let all = SettingsJsonValueKind::ALL;
    ///
    /// // Act
    /// let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
    /// let null_kind = SettingsJsonValueKind::from_json_value(&serde_json::Value::Null);
    /// let round_tripped = all
    ///     .iter()
    ///     .map(|&kind| SettingsJsonValueKind::try_from_name(kind.name()))
    ///     .collect::<Result<Vec<_>, _>>()?;
    /// let unknown = SettingsJsonValueKind::try_from_name("integer");
    ///
    /// // Assert
    /// assert!(strictly_ascending);
    /// assert_eq!(null_kind, SettingsJsonValueKind::Null);
    /// assert_eq!(null_kind.name(), "null");
    /// assert_eq!(round_tripped, all);
    /// assert_eq!(
    ///     unknown,
    ///     Err(PublisherAuthorityIdentitySettingsError::UnknownSettingsValueKindName {
    ///         unrecognized_name: "integer".to_owned(),
    ///     })
    /// );
    /// # Ok::<(), PublisherAuthorityIdentitySettingsError>(())
    /// ```
    pub const ALL: [Self; 6] = [
        Self::Null,
        Self::Bool,
        Self::Number,
        Self::String,
        Self::Array,
        Self::Object,
    ];

    /// Exhaustive total canonical lowercase snake-case spelling for this JSON value kind (`XA-01`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool => "bool",
            Self::Number => "number",
            Self::String => "string",
            Self::Array => "array",
            Self::Object => "object",
        }
    }

    /// Admits a canonical lowercase snake-case JSON value-kind spelling or fails closed with [`PublisherAuthorityIdentitySettingsError::UnknownSettingsValueKindName`] (`XA-01`).
    pub fn try_from_name(name: &str) -> SettingsJsonValueKindAdmissionReturn {
        for kind in Self::ALL {
            if kind.name() == name {
                return Ok(kind);
            }
        }
        Err(
            PublisherAuthorityIdentitySettingsError::UnknownSettingsValueKindName {
                unrecognized_name: name.to_owned(),
            },
        )
    }

    /// Classifies a [`serde_json::Value`] into its closed [`SettingsJsonValueKind`] variant (`XA-01`).
    #[must_use]
    pub const fn from_json_value(value: &serde_json::Value) -> Self {
        match value {
            serde_json::Value::Null => Self::Null,
            serde_json::Value::Bool(_) => Self::Bool,
            serde_json::Value::Number(_) => Self::Number,
            serde_json::Value::String(_) => Self::String,
            serde_json::Value::Array(_) => Self::Array,
            serde_json::Value::Object(_) => Self::Object,
        }
    }
}

impl TryFrom<&str> for SettingsJsonValueKind {
    type Error = PublisherAuthorityIdentitySettingsError;

    fn try_from(name: &str) -> SettingsJsonValueKindAdmissionReturn {
        Self::try_from_name(name)
    }
}

impl PublisherAuthorityIdentitySettings {
    /// Returns the admitted `identity-port` member identifier ([`IdentityIdentifier::PublisherAuthority`]) (`PC-01`, `S42`).
    #[must_use]
    pub const fn member_identifier(self) -> IdentityIdentifier {
        self.member_identifier
    }

    /// Returns the fixed protocol principal forms (`[EvmBytes20, ProtocolBytes64]`) from [`protocol_products::deployment_identity`] (`IW-01`, `IW-03`, `PC-01`, `S42`).
    #[must_use]
    pub const fn protocol_principal_forms(self) -> [PrincipalIdFormDescriptor; 2] {
        PrincipalIdFormDescriptor::ALL
    }

    /// Admits raw JSON bytes for `IdentityIdentifier::PublisherAuthority`, enforcing `raw_json_bytes.len() <= MAX_SETTINGS_DOCUMENT_BYTES` strictly before `serde_json::from_slice` and delegating parsed validation to [`admit_publisher_authority_identity_settings`] (`XA-01`, `IW-01`, `IW-03`, `PC-01`, `S42`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: XA-01, IW-01, IW-03, PC-01, S42, BRANCH-SETTINGS-BYTES-PRE-PARSE-EXCEEDS-MAX, BRANCH-SETTINGS-BYTES-INVALID-JSON-SYNTAX, BRANCH-SETTINGS-BYTES-DELEGATE-ADMISSION, BRANCH-SETTINGS-ACCESSORS
    /// // Contract: try_from_json_bytes admits {}, refuses oversized bytes before parsing, refuses invalid JSON syntax, and delegates non-object or non-empty JSON objects.
    /// // Arrange: b"{}", oversized byte buffer, malformed syntax b"{", and non-empty object br#"{"k":1}"#.
    /// // Act: invoke PublisherAuthorityIdentitySettings::try_from_json_bytes on each slice and query accessors on the admitted settings.
    /// // Assert: b"{}" returns Ok projecting PublisherAuthority and PrincipalIdFormDescriptor::ALL, oversized returns SettingsDocumentExceedsMaxBytes, b"{" returns InvalidSettingsJson, and br#"{"k":1}"# returns UnexpectedSettingsKeys.
    /// use std::collections::BTreeSet;
    /// use concrete_identity_publisher_authority::settings::{
    ///     MAX_SETTINGS_DOCUMENT_BYTES, PublisherAuthorityIdentitySettings,
    ///     PublisherAuthorityIdentitySettingsError,
    /// };
    /// use identity_port::declaration::IdentityIdentifier;
    /// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
    ///
    /// // Arrange
    /// let oversized = vec![b' '; MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(1)];
    ///
    /// // Act
    /// let admitted = PublisherAuthorityIdentitySettings::try_from_json_bytes(b" {} ")?;
    /// let too_large = PublisherAuthorityIdentitySettings::try_from_json_bytes(&oversized);
    /// let bad_syntax = PublisherAuthorityIdentitySettings::try_from_json_bytes(b"{");
    /// let extra_key = PublisherAuthorityIdentitySettings::try_from_json_bytes(br#"{"k":1}"#);
    ///
    /// // Assert
    /// assert_eq!(admitted.member_identifier(), IdentityIdentifier::PublisherAuthority);
    /// assert_eq!(admitted.protocol_principal_forms(), PrincipalIdFormDescriptor::ALL);
    /// assert_eq!(
    ///     too_large,
    ///     Err(PublisherAuthorityIdentitySettingsError::SettingsDocumentExceedsMaxBytes {
    ///         actual_bytes: MAX_SETTINGS_DOCUMENT_BYTES.saturating_add(1),
    ///         max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
    ///     })
    /// );
    /// assert_eq!(bad_syntax, Err(PublisherAuthorityIdentitySettingsError::InvalidSettingsJson));
    /// assert_eq!(
    ///     extra_key,
    ///     Err(PublisherAuthorityIdentitySettingsError::UnexpectedSettingsKeys {
    ///         unexpected_keys: BTreeSet::from(["k".to_owned()]),
    ///     })
    /// );
    /// # Ok::<(), PublisherAuthorityIdentitySettingsError>(())
    /// ```
    pub fn try_from_json_bytes(raw_json_bytes: &[u8]) -> PublisherAuthorityIdentitySettingsReturn {
        if raw_json_bytes.len() > MAX_SETTINGS_DOCUMENT_BYTES {
            return Err(
                PublisherAuthorityIdentitySettingsError::SettingsDocumentExceedsMaxBytes {
                    actual_bytes: raw_json_bytes.len(),
                    max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
                },
            );
        }

        let parsed: serde_json::Value = match serde_json::from_slice(raw_json_bytes) {
            Ok(value) => value,
            Err(_) => return Err(PublisherAuthorityIdentitySettingsError::InvalidSettingsJson),
        };

        admit_publisher_authority_identity_settings(
            &PublisherAuthorityIdentitySettingsDeps {},
            PublisherAuthorityIdentitySettingsParams {
                member_identifier: IdentityIdentifier::PublisherAuthority,
            },
            parsed,
        )
    }
}

impl fmt::Display for PublisherAuthorityIdentitySettingsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedMemberIdentifier { expected, actual } => write!(
                formatter,
                "unexpected identity member identifier: expected {}, got {}",
                expected.name(),
                actual.name(),
            ),
            Self::SettingsDocumentExceedsMaxBytes {
                actual_bytes,
                max_bytes,
            } => write!(
                formatter,
                "{} settings document size {actual_bytes} bytes exceeds maximum {max_bytes} bytes",
                IdentityIdentifier::PublisherAuthority.name(),
            ),
            Self::InvalidSettingsJson => write!(
                formatter,
                "{} settings document is not valid UTF-8 JSON",
                IdentityIdentifier::PublisherAuthority.name(),
            ),
            Self::NonObjectSettingsDocument { actual_kind } => write!(
                formatter,
                "{} settings document must be an empty JSON object {{}}, got {}",
                IdentityIdentifier::PublisherAuthority.name(),
                actual_kind.name(),
            ),
            Self::UnexpectedSettingsKeys { unexpected_keys } => {
                write!(
                    formatter,
                    "{} settings document refuses unexpected keys [",
                    IdentityIdentifier::PublisherAuthority.name(),
                )?;
                for (index, key) in unexpected_keys.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(", ")?;
                    }
                    formatter.write_str(key)?;
                }
                formatter.write_str("]")
            }
            Self::UnknownSettingsValueKindName { unrecognized_name } => write!(
                formatter,
                "unknown settings JSON value kind name: {unrecognized_name}",
            ),
        }
    }
}

impl Error for PublisherAuthorityIdentitySettingsError {}

struct BoundedByteCountingSink {
    written_bytes: usize,
    max_bytes: usize,
    exceeded_bytes: Option<usize>,
}

impl BoundedByteCountingSink {
    const fn new(max_bytes: usize) -> Self {
        Self {
            written_bytes: 0,
            max_bytes,
            exceeded_bytes: None,
        }
    }
}

impl io::Write for BoundedByteCountingSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next_bytes = self.written_bytes.saturating_add(buf.len());
        if next_bytes > self.max_bytes {
            self.exceeded_bytes = Some(next_bytes);
            return Err(io::Error::other("settings document exceeds max bytes"));
        }
        self.written_bytes = next_bytes;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn check_serialized_value_within_max_bytes(
    payload: &serde_json::Value,
) -> Result<(), PublisherAuthorityIdentitySettingsError> {
    let mut sink = BoundedByteCountingSink::new(MAX_SETTINGS_DOCUMENT_BYTES);
    match serde_json::to_writer(&mut sink, payload) {
        Ok(()) => Ok(()),
        Err(_) => match sink.exceeded_bytes {
            Some(actual_bytes) => Err(
                PublisherAuthorityIdentitySettingsError::SettingsDocumentExceedsMaxBytes {
                    actual_bytes,
                    max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
                },
            ),
            None => Err(PublisherAuthorityIdentitySettingsError::InvalidSettingsJson),
        },
    }
}

/// Validates and admits an untrusted pre-fold [`serde_json::Value`] configuration document for `IdentityIdentifier::PublisherAuthority`, enforcing the bounded byte ceiling and accepting exclusively an empty JSON object (`{}`) (`XA-01`, `IW-01`, `IW-03`, `PC-01`, `S42`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, IW-01, IW-03, PC-01, S42, BRANCH-SETTINGS-REFUSE-WRONG-MEMBER-IDENTIFIER, BRANCH-SETTINGS-REFUSE-VALUE-EXCEEDS-MAX-BYTES, BRANCH-SETTINGS-REFUSE-NON-OBJECT-DOCUMENT, BRANCH-SETTINGS-REFUSE-UNEXPECTED-KEYS, BRANCH-SETTINGS-ADMIT-EMPTY-OBJECT
/// // Contract: admit_publisher_authority_identity_settings refuses wrong member identifiers, refuses oversized serde_json::Value payloads, refuses non-object roots, refuses non-empty objects, and admits {} for PublisherAuthority.
/// // Arrange: fieldless deps, PublisherAuthority and Escrow params, {}, an oversized string, null, and {"priv":"x"}.
/// // Act: invoke admit_publisher_authority_identity_settings over each case.
/// // Assert: {} succeeds, Escrow returns UnexpectedMemberIdentifier, oversized string returns SettingsDocumentExceedsMaxBytes, null returns NonObjectSettingsDocument(Null), and {"priv":"x"} returns UnexpectedSettingsKeys({"priv"}).
/// use std::collections::BTreeSet;
/// use concrete_identity_publisher_authority::settings::{
///     MAX_SETTINGS_DOCUMENT_BYTES, PublisherAuthorityIdentitySettingsDeps,
///     PublisherAuthorityIdentitySettingsError, PublisherAuthorityIdentitySettingsParams,
///     SettingsJsonValueKind, admit_publisher_authority_identity_settings,
/// };
/// use identity_port::declaration::IdentityIdentifier;
///
/// // Arrange
/// let deps = PublisherAuthorityIdentitySettingsDeps {};
/// let pub_params = PublisherAuthorityIdentitySettingsParams {
///     member_identifier: IdentityIdentifier::PublisherAuthority,
/// };
/// let escrow_params = PublisherAuthorityIdentitySettingsParams {
///     member_identifier: IdentityIdentifier::Escrow,
/// };
/// let oversized = serde_json::Value::String("x".repeat(MAX_SETTINGS_DOCUMENT_BYTES));
///
/// // Act
/// let admitted = admit_publisher_authority_identity_settings(&deps, pub_params, serde_json::json!({}))?;
/// let wrong_member = admit_publisher_authority_identity_settings(&deps, escrow_params, serde_json::json!({}));
/// let too_large = admit_publisher_authority_identity_settings(&deps, pub_params, oversized);
/// let non_object = admit_publisher_authority_identity_settings(&deps, pub_params, serde_json::Value::Null);
/// let extra_keys = admit_publisher_authority_identity_settings(&deps, pub_params, serde_json::json!({"priv": "x"}));
///
/// // Assert
/// assert_eq!(admitted.member_identifier(), IdentityIdentifier::PublisherAuthority);
/// assert_eq!(
///     wrong_member,
///     Err(PublisherAuthorityIdentitySettingsError::UnexpectedMemberIdentifier {
///         expected: IdentityIdentifier::PublisherAuthority,
///         actual: IdentityIdentifier::Escrow,
///     })
/// );
/// assert!(matches!(
///     too_large,
///     Err(PublisherAuthorityIdentitySettingsError::SettingsDocumentExceedsMaxBytes {
///         max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
///         ..
///     })
/// ));
/// assert_eq!(
///     non_object,
///     Err(PublisherAuthorityIdentitySettingsError::NonObjectSettingsDocument {
///         actual_kind: SettingsJsonValueKind::Null,
///     })
/// );
/// assert_eq!(
///     extra_keys,
///     Err(PublisherAuthorityIdentitySettingsError::UnexpectedSettingsKeys {
///         unexpected_keys: BTreeSet::from(["priv".to_owned()]),
///     })
/// );
/// # Ok::<(), PublisherAuthorityIdentitySettingsError>(())
/// ```
pub fn admit_publisher_authority_identity_settings(
    deps: &PublisherAuthorityIdentitySettingsDeps,
    params: PublisherAuthorityIdentitySettingsParams,
    payload: serde_json::Value,
) -> PublisherAuthorityIdentitySettingsReturn {
    let PublisherAuthorityIdentitySettingsDeps {} = *deps;

    match params.member_identifier {
        IdentityIdentifier::PublisherAuthority => {}
        IdentityIdentifier::Escrow => {
            return Err(
                PublisherAuthorityIdentitySettingsError::UnexpectedMemberIdentifier {
                    expected: IdentityIdentifier::PublisherAuthority,
                    actual: IdentityIdentifier::Escrow,
                },
            );
        }
    }

    check_serialized_value_within_max_bytes(&payload)?;

    match payload {
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_)
        | serde_json::Value::Array(_) => Err(
            PublisherAuthorityIdentitySettingsError::NonObjectSettingsDocument {
                actual_kind: SettingsJsonValueKind::from_json_value(&payload),
            },
        ),
        serde_json::Value::Object(map) => {
            if map.is_empty() {
                Ok(PublisherAuthorityIdentitySettings {
                    member_identifier: IdentityIdentifier::PublisherAuthority,
                })
            } else {
                let unexpected_keys: BTreeSet<String> =
                    map.into_iter().map(|(key, _value)| key).collect();
                Err(
                    PublisherAuthorityIdentitySettingsError::UnexpectedSettingsKeys {
                        unexpected_keys,
                    },
                )
            }
        }
    }
}

const _: PublisherAuthorityIdentitySettingsFn = admit_publisher_authority_identity_settings;
