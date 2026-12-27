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
