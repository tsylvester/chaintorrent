//! Holder-scoped macOS Keychain namespace, accessibility policy, principal-cardinality ceiling, and call-deadline settings admission narrowing untrusted JSON documents for `CredentialStoreIdentifier::MacosKeychain` over [`credential_store_port::declaration`].
//!
//! This leaf adapter settings folder sits at the entry of `adapter-credential-store-macos-keychain` with zero sibling-folder or process-boundary dependencies. It owns the fixed non-configurable macOS Keychain constants, closed-set schema-version and accessibility-policy identifiers, pre-parse JSON byte/depth/node ceilings, strict four-slot validating admission functions (`admit_macos_keychain_settings_bytes` and `admit_macos_keychain_settings`), owned `MacosKeychainSettings` value type, distinct pre-fold `MacosKeychainSettingsError` configuration refusal, `test-support` builders and shrinking malformed-settings generators, and coverage-guided fuzz target contract (`fuzz/fuzz_targets/settings.rs`).
//!
//! Rationale for holder-scope boundary: this folder depends strictly inward on [`credential_store_port::declaration`] and carries no dependency on `protocol-products`; it admits the `keystore_namespace` (matching `CredentialStoreHolderScope`'s visible-ASCII `1..=128` byte rule) and `max_authorized_principals` ceiling (`1..=64`) that `crate::declaration` and `crate::adapter` pair with runtime `PrincipalId` sets to form `CredentialStoreHolderScope`.
//!
//! Requirements:
//! - `XA-01`
//! - `IW-04`
//! - `CR-07`
//!
//! Architectural surface and owned types:
//! - Non-configurable macOS Keychain constants (fixed by platform and `IW-04` / `CR-07`; never exposed as JSON settings, carrying zero cross-OS refusal branches):
//!   - `MACOS_KEYCHAIN_MEMBER_IDENTIFIER: CredentialStoreIdentifier = CredentialStoreIdentifier::MacosKeychain` (fixed adapter member identifier from [`credential_store_port::declaration`], spelling `"macos_keychain"`, tag `1_u8`).
//!   - `MACOS_KEYCHAIN_SYNCHRONIZABLE: bool = false` (macOS Keychain items are strictly local-only and never synchronized to iCloud Keychain so OS keyrings never act as portable backup).
//!   - `MACOS_KEYCHAIN_PERSISTS_DECRYPTED_MATERIAL: bool = false` (decrypted credentials and piece-group keys remain memory-only and never enter macOS Keychain persistence).
//! - Pre-parse JSON intake ceilings (`XA-01`) and bounded operational defaults (fail-closed):
//!   - `MAX_SETTINGS_JSON_BYTES: usize = 8_192` (pre-parse raw UTF-8 byte ceiling enforced ahead of `serde_json` parsing and structural `serde_json::Value` byte-budget ceiling).
//!   - `MAX_SETTINGS_JSON_DEPTH: usize = 4` (maximum JSON container nesting depth walked before field admission).
//!   - `MAX_SETTINGS_JSON_NODES: usize = 64` (maximum total JSON value nodes visited across the document before field admission).
//!   - `DEFAULT_KEYSTORE_NAMESPACE: &str = "chaintorrent.credential-store.macos-keychain"` (`44` visible ASCII bytes within `MIN_KEYSTORE_NAMESPACE_LABEL_BYTES..=MAX_KEYSTORE_NAMESPACE_LABEL_BYTES` from [`credential_store_port::declaration`]).
//!   - `DEFAULT_MAX_AUTHORIZED_PRINCIPALS: usize = MIN_HOLDER_SCOPE_PRINCIPALS` (`1`, fail-closed least-authority single-holder default, bounded within `MIN_HOLDER_SCOPE_PRINCIPALS..=MAX_HOLDER_SCOPE_PRINCIPALS` = `1..=64` from [`credential_store_port::declaration`]).
//!   - `MIN_CALL_DEADLINE_MILLIS: u64 = 100`, `DEFAULT_CALL_DEADLINE_MILLIS: u64 = 5_000`, and `MAX_CALL_DEADLINE_MILLIS: u64 = 30_000` (bounded per-call macOS Keychain operation deadline in milliseconds).
//!   - `DEFAULT_REQUIRE_USER_PRESENCE_FOR_SENSITIVE_ACCESS: bool = true` (fail-closed default requiring OS user-presence access control on sensitive Keychain reads and mutations).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero `Default` in production), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, and distinct nonzero `const fn wire_code(self) -> u8` (`1_u8..=N_u8`):
//!   - `MacosKeychainSettingsSchemaVersion` (`V1`; `ALL: [Self; 1]`; spelling `"v1"`; wire code `1_u8`), exposing `try_from_name(name: &str) -> Result<Self, MacosKeychainSettingsError>` and `const fn try_from_wire_code(wire_code: u8) -> Result<Self, MacosKeychainSettingsError>`.
//!   - `MacosKeychainAccessibilityPolicy` (`WhenUnlockedThisDeviceOnly`, `AfterFirstUnlockThisDeviceOnly`; `ALL: [Self; 2]`; spellings `"when_unlocked_this_device_only"`, `"after_first_unlock_this_device_only"`; wire codes `1_u8`, `2_u8`), exposing `try_from_name(name: &str) -> Result<Self, MacosKeychainSettingsError>`, `const fn try_from_wire_code(wire_code: u8) -> Result<Self, MacosKeychainSettingsError>`, and `const fn permits_locked_background_daemon_read(self) -> bool` (`false` on `WhenUnlockedThisDeviceOnly`, `true` on `AfterFirstUnlockThisDeviceOnly`). Both variants restrict Keychain items strictly to `ThisDeviceOnly` (non-migratable, zero iCloud sync).
//!   - `MacosKeychainSettingsField` (`SchemaVersion`, `KeystoreNamespace`, `KeychainAccessibility`, `MaxAuthorizedPrincipals`, `CallDeadlineMillis`, `RequireUserPresenceForSensitiveAccess`; `ALL: [Self; 6]`; spellings `"schema_version"`, `"keystore_namespace"`, `"keychain_accessibility"`, `"max_authorized_principals"`, `"call_deadline_millis"`, `"require_user_presence_for_sensitive_access"`; wire codes `1_u8..=6_u8`), exposing `try_from_name(name: &str) -> Result<Self, MacosKeychainSettingsError>` and `const fn try_from_wire_code(wire_code: u8) -> Result<Self, MacosKeychainSettingsError>`.
//!   - `SettingsJsonTypeKind` (`Object`, `String`, `UnsignedInteger`, `Boolean`; `ALL: [Self; 4]`; spellings `"object"`, `"string"`, `"unsigned_integer"`, `"boolean"`; wire codes `1_u8..=4_u8`).
//! - Owned admitted settings type (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero `Default`, `Arc`, `Rc`, `tracing`, or `unsafe`):
//!   - `MacosKeychainSettings` holding private `schema_version: MacosKeychainSettingsSchemaVersion`, `keystore_namespace: String`, `keychain_accessibility: MacosKeychainAccessibilityPolicy`, `max_authorized_principals: usize`, `call_deadline_millis: u64`, and `require_user_presence_for_sensitive_access: bool`.
//!   - Constructed at an unvalidated boundary via `MacosKeychainSettings::try_new(params: MacosKeychainSettingsConstructorParams) -> AdmitMacosKeychainSettingsReturn` (`MacosKeychainSettingsConstructorParams { pub schema_version: MacosKeychainSettingsSchemaVersion, pub keystore_namespace: String, pub keychain_accessibility: MacosKeychainAccessibilityPolicy, pub max_authorized_principals: usize, pub call_deadline_millis: u64, pub require_user_presence_for_sensitive_access: bool }`), enforcing visible-ASCII `0x21..=0x7E` namespace bounds (`MIN_KEYSTORE_NAMESPACE_LABEL_BYTES..=MAX_KEYSTORE_NAMESPACE_LABEL_BYTES`), principal cardinality ceiling (`MIN_HOLDER_SCOPE_PRINCIPALS..=MAX_HOLDER_SCOPE_PRINCIPALS`), and call-deadline bounds (`MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`).
//!   - Exposes `const fn member_identifier(&self) -> CredentialStoreIdentifier` (always returning `MACOS_KEYCHAIN_MEMBER_IDENTIFIER`), `const fn schema_version(&self) -> MacosKeychainSettingsSchemaVersion`, `fn keystore_namespace(&self) -> &str`, `const fn keychain_accessibility(&self) -> MacosKeychainAccessibilityPolicy`, `const fn max_authorized_principals(&self) -> usize`, `const fn call_deadline_millis(&self) -> u64`, and `const fn require_user_presence_for_sensitive_access(&self) -> bool`.
//! - Strict four-slot validating standalone admission surface (`deps`, fieldless `params`, untrusted `payload`, named `*Fn` aliases; zero `Default`, `Arc`, `Rc`, `tracing`, or `unsafe`):
//!   - `AdmitMacosKeychainSettingsReturn = Result<MacosKeychainSettings, MacosKeychainSettingsError>`.
//!   - `AdmitMacosKeychainSettingsBytesDeps {}` (fieldless, `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `AdmitMacosKeychainSettingsBytesParams {}` (fieldless, `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `AdmitMacosKeychainSettingsBytesFn = fn(&AdmitMacosKeychainSettingsBytesDeps, AdmitMacosKeychainSettingsBytesParams, &[u8]) -> AdmitMacosKeychainSettingsReturn`, and `pub fn admit_macos_keychain_settings_bytes(deps: &AdmitMacosKeychainSettingsBytesDeps, params: AdmitMacosKeychainSettingsBytesParams, payload: &[u8]) -> AdmitMacosKeychainSettingsReturn`.
//!   - `AdmitMacosKeychainSettingsDeps {}` (fieldless, `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `AdmitMacosKeychainSettingsParams {}` (fieldless, `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `AdmitMacosKeychainSettingsFn = fn(&AdmitMacosKeychainSettingsDeps, AdmitMacosKeychainSettingsParams, serde_json::Value) -> AdmitMacosKeychainSettingsReturn`, and `pub fn admit_macos_keychain_settings(deps: &AdmitMacosKeychainSettingsDeps, params: AdmitMacosKeychainSettingsParams, payload: serde_json::Value) -> AdmitMacosKeychainSettingsReturn`.
//! - Secret-free uniquely owned pre-fold configuration refusal `MacosKeychainSettingsError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; distinct from `CredentialStoreError` and `MacosKeychainError`, holding zero `Arc` or `Rc` handles, zero vendor `serde_json::Error` types, and zero untrusted raw text echoed into diagnostics so accidental secret keys in malformed documents never leak under `CR-07`):
//!   - Pre-parse and structural intake variants: `SettingsDocumentExceedsMaximumBytes { actual_byte_length: usize, max_byte_length: usize }`, `MalformedJsonDocument`, `JsonDepthExceedsMaximum { max_depth: usize }`, `JsonNodeCountExceedsMaximum { max_nodes: usize }`, `ExpectedJsonObjectRoot`, `UnknownSettingField { field_byte_length: usize }`, `MissingRequiredField { field: MacosKeychainSettingsField }`, and `InvalidFieldType { field: MacosKeychainSettingsField, expected_type: SettingsJsonTypeKind }`.
//!   - Closed-set parsing variants: `UnsupportedSchemaVersionName`, `UnsupportedSchemaVersionWireCode { wire_code: u8 }`, `UnsupportedKeychainAccessibilityName`, `UnsupportedKeychainAccessibilityWireCode { wire_code: u8 }`, `UnsupportedSettingsFieldName`, and `UnsupportedSettingsFieldWireCode { wire_code: u8 }`.
//!   - Value-bound variants: `EmptyKeystoreNamespace`, `KeystoreNamespaceExceedsMaximum { actual_byte_length: usize, max_byte_length: usize }`, `InvalidKeystoreNamespaceByte { byte_offset: usize, offending_byte: u8 }`, `MaxAuthorizedPrincipalsBelowMinimum { actual_count: usize, min_count: usize }`, `MaxAuthorizedPrincipalsExceedsMaximum { actual_count: usize, max_count: usize }`, `CallDeadlineMillisBelowMinimum { actual_millis: u64, min_millis: u64 }`, and `CallDeadlineMillisExceedsMaximum { actual_millis: u64, max_millis: u64 }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `#[derive(Default)]` `MacosKeychainSettingsConstructorParamsOverrides`, `build_macos_keychain_settings_constructor_params`, `build_macos_keychain_settings`, and `build_valid_macos_keychain_settings_json`.
//!   - Shrinking `proptest` malformed-settings byte generator `malformed_macos_keychain_settings_bytes_strategy` covering oversized payloads, malformed JSON, excessive depth/nodes, non-object roots, unknown keys, missing/unsupported schema versions, invalid field types, invalid namespaces, unsupported accessibility spellings, and out-of-range principal and deadline bounds, plus deterministic `malformed_macos_keychain_settings_seed_corpus() -> Vec<Vec<u8>>`.
//! - Coverage-guided fuzz target contract (`fuzz/fuzz_targets/settings.rs`, `fuzz/Cargo.toml`):
//!   - Maximum fuzz input length `MAX_FUZZ_INPUT_BYTES: usize = 16_384` (strictly greater than `MAX_SETTINGS_JSON_BYTES = 8_192` so pre-parse byte-ceiling refusals are exercised alongside parsed documents).
//!   - Bounded run configuration: maximum `100_000` runs or `60` seconds per invocation (`-max_len=16384 -runs=100000 -max_total_time=60`).
//!   - Cadence: dispatched exclusively by `orchestrate` via `run-checks` on settings changes and release gates (never during ordinary package unit-test passes).
//!   - Surface covered: invokes `admit_macos_keychain_settings_bytes` (and transitively `admit_macos_keychain_settings`) on raw fuzz bytes, plus `MacosKeychainSettingsSchemaVersion::try_from_name`, `MacosKeychainSettingsSchemaVersion::try_from_wire_code`, `MacosKeychainAccessibilityPolicy::try_from_name`, `MacosKeychainAccessibilityPolicy::try_from_wire_code`, `MacosKeychainSettingsField::try_from_name`, and `MacosKeychainSettingsField::try_from_wire_code` over sliced fuzz bytes, seeded from `malformed_macos_keychain_settings_seed_corpus()`, asserting zero panics and secret-free `Display` on every `Err`. Every failing input is reduced and persisted as a regression fixture replayed by `#[cfg(test)]` unit tests in this folder.
//!
//! Branches (closed-set canonical `Ord`, `ALL`, `name`, `wire_code`, and `permits_locked_background_daemon_read`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` across `MacosKeychainSettingsSchemaVersion`, `MacosKeychainAccessibilityPolicy`, `MacosKeychainSettingsField`, and `SettingsJsonTypeKind` are compared across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every unit closed-set variant in strictly ascending `ALL` and `wire_code` order (`1_u8..=N_u8`). Dependency: `Ord::cmp` and each closed set's `wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending nonzero `wire_code` values.
//! - `BRANCH-SCHEMA-VERSION-SPELLING-AND-WIRE-CODE`: Condition: any `MacosKeychainSettingsSchemaVersion` variant is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps `V1` to `"v1"` and `1_u8`. Dependency: none.
//!   Outcome: returns the variant's distinct canonical `&'static str` spelling or nonzero `u8` wire code.
//! - `BRANCH-SCHEMA-VERSION-FROM-NAME-VALID`: Condition: `name` equals `"v1"`.
//!   Decision: exhaustive `match` admits the canonical schema-version spelling. Dependency: none.
//!   Outcome: returns `Ok(MacosKeychainSettingsSchemaVersion::V1)`.
//! - `BRANCH-SCHEMA-VERSION-FROM-NAME-UNSUPPORTED`: Condition: `name` does not match any `MacosKeychainSettingsSchemaVersion::name` spelling.
//!   Decision: refuses unknown or unsupported schema-version text fail-closed. Dependency: none.
//!   Outcome: returns `Err(MacosKeychainSettingsError::UnsupportedSchemaVersionName)`.
//! - `BRANCH-SCHEMA-VERSION-FROM-WIRE-CODE-VALID`: Condition: `wire_code` equals `1_u8`.
//!   Decision: exhaustive `match` admits `1_u8` into `MacosKeychainSettingsSchemaVersion::V1`. Dependency: none.
//!   Outcome: returns `Ok(MacosKeychainSettingsSchemaVersion::V1)`.
//! - `BRANCH-SCHEMA-VERSION-FROM-WIRE-CODE-UNSUPPORTED`: Condition: `wire_code` does not equal `1_u8` (including `0_u8`).
//!   Decision: refuses unmapped schema-version wire codes fail-closed. Dependency: none.
//!   Outcome: returns `Err(MacosKeychainSettingsError::UnsupportedSchemaVersionWireCode { wire_code })`.
//! - `BRANCH-ACCESSIBILITY-SPELLING-AND-WIRE-CODE`: Condition: any `MacosKeychainAccessibilityPolicy` variant is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps `WhenUnlockedThisDeviceOnly` to `"when_unlocked_this_device_only"` / `1_u8` and `AfterFirstUnlockThisDeviceOnly` to `"after_first_unlock_this_device_only"` / `2_u8`. Dependency: none.
//!   Outcome: returns the variant's distinct canonical `&'static str` spelling or nonzero `u8` wire code.
//! - `BRANCH-ACCESSIBILITY-FROM-NAME-VALID`: Condition: `name` equals `"when_unlocked_this_device_only"` or `"after_first_unlock_this_device_only"`.
//!   Decision: exhaustive `match` maps each canonical spelling to its unique `MacosKeychainAccessibilityPolicy` variant. Dependency: none.
//!   Outcome: returns `Ok(MacosKeychainAccessibilityPolicy::WhenUnlockedThisDeviceOnly)` or `Ok(MacosKeychainAccessibilityPolicy::AfterFirstUnlockThisDeviceOnly)`.
//! - `BRANCH-ACCESSIBILITY-FROM-NAME-UNSUPPORTED`: Condition: `name` does not match any `MacosKeychainAccessibilityPolicy::name` spelling.
//!   Decision: refuses unmapped or non-`ThisDeviceOnly` accessibility text fail-closed. Dependency: none.
//!   Outcome: returns `Err(MacosKeychainSettingsError::UnsupportedKeychainAccessibilityName)`.
//! - `BRANCH-ACCESSIBILITY-FROM-WIRE-CODE-VALID`: Condition: `wire_code` equals `1_u8` or `2_u8`.
//!   Decision: exhaustive `match` maps `1_u8` to `WhenUnlockedThisDeviceOnly` and `2_u8` to `AfterFirstUnlockThisDeviceOnly`. Dependency: none.
//!   Outcome: returns `Ok(MacosKeychainAccessibilityPolicy)`.
//! - `BRANCH-ACCESSIBILITY-FROM-WIRE-CODE-UNSUPPORTED`: Condition: `wire_code` is neither `1_u8` nor `2_u8` (including `0_u8`).
//!   Decision: refuses unmapped accessibility wire codes fail-closed. Dependency: none.
//!   Outcome: returns `Err(MacosKeychainSettingsError::UnsupportedKeychainAccessibilityWireCode { wire_code })`.
//! - `BRANCH-ACCESSIBILITY-LOCKED-BACKGROUND-READ`: Condition: `MacosKeychainAccessibilityPolicy` is queried via `permits_locked_background_daemon_read(self)`.
//!   Decision: exhaustive `match` returns `false` on `WhenUnlockedThisDeviceOnly` and `true` on `AfterFirstUnlockThisDeviceOnly`. Dependency: none.
//!   Outcome: returns the exact locked-screen background read policy boolean.
//! - `BRANCH-SETTINGS-FIELD-SPELLING-AND-WIRE-CODE`: Condition: any `MacosKeychainSettingsField` or `SettingsJsonTypeKind` variant is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps every variant to its distinct lowercase snake-case `&'static str` spelling and nonzero `u8` wire code. Dependency: none.
//!   Outcome: returns the variant's distinct canonical spelling or nonzero wire code.
//! - `BRANCH-SETTINGS-FIELD-FROM-NAME-VALID`: Condition: `name` matches one of the six `MacosKeychainSettingsField::name` spellings.
//!   Decision: exhaustive `match` maps the canonical JSON key spelling to its `MacosKeychainSettingsField` variant. Dependency: none.
//!   Outcome: returns `Ok(MacosKeychainSettingsField)`.
//! - `BRANCH-SETTINGS-FIELD-FROM-NAME-UNSUPPORTED`: Condition: `name` matches none of the six `MacosKeychainSettingsField::name` spellings.
//!   Decision: refuses unknown JSON field spellings fail-closed. Dependency: none.
//!   Outcome: returns `Err(MacosKeychainSettingsError::UnsupportedSettingsFieldName)`.
//! - `BRANCH-SETTINGS-FIELD-FROM-WIRE-CODE-VALID`: Condition: `wire_code` lies in `1_u8..=6_u8`.
//!   Decision: exhaustive `match` maps `1_u8..=6_u8` to the corresponding `MacosKeychainSettingsField` variant. Dependency: none.
//!   Outcome: returns `Ok(MacosKeychainSettingsField)`.
//! - `BRANCH-SETTINGS-FIELD-FROM-WIRE-CODE-UNSUPPORTED`: Condition: `wire_code` lies outside `1_u8..=6_u8` (including `0_u8`).
//!   Decision: refuses unmapped settings-field wire codes fail-closed. Dependency: none.
//!   Outcome: returns `Err(MacosKeychainSettingsError::UnsupportedSettingsFieldWireCode { wire_code })`.
//!
//! Branches (`MacosKeychainSettings::try_new` and accessors):
//! - `BRANCH-SETTINGS-TRY-NEW-EMPTY-NAMESPACE`: Condition: `params.keystore_namespace.is_empty()`.
//!   Decision: refuses empty macOS Keychain service namespace below `MIN_KEYSTORE_NAMESPACE_LABEL_BYTES` (`1`) from [`credential_store_port::declaration`]. Dependency: none.
//!   Outcome: returns `Err(MacosKeychainSettingsError::EmptyKeystoreNamespace)`.
//! - `BRANCH-SETTINGS-TRY-NEW-NAMESPACE-EXCEEDS-MAXIMUM`: Condition: `params.keystore_namespace.len() > MAX_KEYSTORE_NAMESPACE_LABEL_BYTES` (`128`).
//!   Decision: refuses oversized macOS Keychain service namespace above `MAX_KEYSTORE_NAMESPACE_LABEL_BYTES` from [`credential_store_port::declaration`]. Dependency: none.
//!   Outcome: returns `Err(MacosKeychainSettingsError::KeystoreNamespaceExceedsMaximum { actual_byte_length: params.keystore_namespace.len(), max_byte_length: MAX_KEYSTORE_NAMESPACE_LABEL_BYTES })`.
//! - `BRANCH-SETTINGS-TRY-NEW-INVALID-NAMESPACE-BYTE`: Condition: `params.keystore_namespace.len()` lies within `MIN_KEYSTORE_NAMESPACE_LABEL_BYTES..=MAX_KEYSTORE_NAMESPACE_LABEL_BYTES` and contains any byte outside visible ASCII `0x21..=0x7E`.
//!   Decision: rejects whitespace, control, or non-ASCII bytes at the earliest offending byte offset to preserve `CredentialStoreHolderScope` compatibility (`IW-04`). Dependency: none.
//!   Outcome: returns `Err(MacosKeychainSettingsError::InvalidKeystoreNamespaceByte { byte_offset, offending_byte })`.
//! - `BRANCH-SETTINGS-TRY-NEW-PRINCIPALS-BELOW-MINIMUM`: Condition: `params.keystore_namespace` is valid and `params.max_authorized_principals < MIN_HOLDER_SCOPE_PRINCIPALS` (`1`).
//!   Decision: refuses zero-principal ceiling below `MIN_HOLDER_SCOPE_PRINCIPALS` from [`credential_store_port::declaration`]. Dependency: none.
//!   Outcome: returns `Err(MacosKeychainSettingsError::MaxAuthorizedPrincipalsBelowMinimum { actual_count: params.max_authorized_principals, min_count: MIN_HOLDER_SCOPE_PRINCIPALS })`.
//! - `BRANCH-SETTINGS-TRY-NEW-PRINCIPALS-EXCEEDS-MAXIMUM`: Condition: `params.keystore_namespace` is valid and `params.max_authorized_principals > MAX_HOLDER_SCOPE_PRINCIPALS` (`64`).
//!   Decision: refuses principal cardinality ceiling above `MAX_HOLDER_SCOPE_PRINCIPALS` from [`credential_store_port::declaration`]. Dependency: none.
//!   Outcome: returns `Err(MacosKeychainSettingsError::MaxAuthorizedPrincipalsExceedsMaximum { actual_count: params.max_authorized_principals, max_count: MAX_HOLDER_SCOPE_PRINCIPALS })`.
//! - `BRANCH-SETTINGS-TRY-NEW-DEADLINE-BELOW-MINIMUM`: Condition: namespace and principal ceiling are valid and `params.call_deadline_millis < MIN_CALL_DEADLINE_MILLIS` (`100`).
//!   Decision: refuses sub-minimum call deadline below `MIN_CALL_DEADLINE_MILLIS`. Dependency: none.
//!   Outcome: returns `Err(MacosKeychainSettingsError::CallDeadlineMillisBelowMinimum { actual_millis: params.call_deadline_millis, min_millis: MIN_CALL_DEADLINE_MILLIS })`.
//! - `BRANCH-SETTINGS-TRY-NEW-DEADLINE-EXCEEDS-MAXIMUM`: Condition: namespace and principal ceiling are valid and `params.call_deadline_millis > MAX_CALL_DEADLINE_MILLIS` (`30_000`).
//!   Decision: refuses oversized call deadline above `MAX_CALL_DEADLINE_MILLIS`. Dependency: none.
//!   Outcome: returns `Err(MacosKeychainSettingsError::CallDeadlineMillisExceedsMaximum { actual_millis: params.call_deadline_millis, max_millis: MAX_CALL_DEADLINE_MILLIS })`.
//! - `BRANCH-SETTINGS-TRY-NEW-VALID`: Condition: `params.keystore_namespace` is valid visible ASCII within `1..=128` bytes, `params.max_authorized_principals` lies within `1..=64`, and `params.call_deadline_millis` lies within `100..=30_000`.
//!   Decision: admits all validated fields into private `MacosKeychainSettings` storage. Dependency: none.
//!   Outcome: returns `Ok(MacosKeychainSettings)` whose accessors return `MACOS_KEYCHAIN_MEMBER_IDENTIFIER` (`CredentialStoreIdentifier::MacosKeychain`) and every admitted field unchanged.
//!
//! Branches (`admit_macos_keychain_settings_bytes`):
//! - `BRANCH-ADMIT-BYTES-EXCEEDS-MAXIMUM`: Condition: `payload.len() > MAX_SETTINGS_JSON_BYTES` (`8_192`).
//!   Decision: rejects oversized raw settings documents before invoking `serde_json::from_slice` (`XA-01`). Dependency: none.
//!   Outcome: returns `Err(MacosKeychainSettingsError::SettingsDocumentExceedsMaximumBytes { actual_byte_length: payload.len(), max_byte_length: MAX_SETTINGS_JSON_BYTES })`.
//! - `BRANCH-ADMIT-BYTES-MALFORMED-JSON`: Condition: `payload.len() <= MAX_SETTINGS_JSON_BYTES` and `serde_json::from_slice::<serde_json::Value>(payload)` returns `Err`.
//!   Decision: rejects invalid UTF-8 or malformed JSON syntax without leaking `serde_json::Error` or echoing raw input bytes (`XA-01`, `CR-07`). Dependency: `serde_json::from_slice`.
//!   Outcome: returns `Err(MacosKeychainSettingsError::MalformedJsonDocument)`.
//! - `BRANCH-ADMIT-BYTES-DELEGATE-VALUE`: Condition: `payload.len() <= MAX_SETTINGS_JSON_BYTES` and `serde_json::from_slice::<serde_json::Value>(payload)` succeeds with `value`.
//!   Decision: delegates structural ceiling checks, field validation, and fail-closed default application to `admit_macos_keychain_settings(&AdmitMacosKeychainSettingsDeps {}, AdmitMacosKeychainSettingsParams {}, value)`. Dependency: `serde_json::from_slice` and `admit_macos_keychain_settings`.
//!   Outcome: returns the `AdmitMacosKeychainSettingsReturn` produced by `admit_macos_keychain_settings` unchanged.
//!
//! Branches (`admit_macos_keychain_settings`):
//! - `BRANCH-ADMIT-VALUE-DEPTH-EXCEEDS-MAXIMUM`: Condition: bounded iterative walk over `&payload` encounters a nested JSON array or object at depth strictly greater than `MAX_SETTINGS_JSON_DEPTH` (`4`).
//!   Decision: refuses deeply nested JSON documents before field inspection (`XA-01`). Dependency: none.
//!   Outcome: returns `Err(MacosKeychainSettingsError::JsonDepthExceedsMaximum { max_depth: MAX_SETTINGS_JSON_DEPTH })`.
//! - `BRANCH-ADMIT-VALUE-NODES-EXCEEDS-MAXIMUM`: Condition: bounded iterative walk over `&payload` visits strictly more than `MAX_SETTINGS_JSON_NODES` (`64`) JSON value nodes (checked via `usize::checked_add`).
//!   Decision: refuses excessively wide or complex JSON documents before field inspection (`XA-01`). Dependency: none.
//!   Outcome: returns `Err(MacosKeychainSettingsError::JsonNodeCountExceedsMaximum { max_nodes: MAX_SETTINGS_JSON_NODES })`.
//! - `BRANCH-ADMIT-VALUE-BYTE-BUDGET-EXCEEDS-MAXIMUM`: Condition: bounded iterative walk over `&payload` accumulates structural key/string/scalar byte length strictly greater than `MAX_SETTINGS_JSON_BYTES` (`8_192`, checked via `usize::checked_add`).
//!   Decision: refuses oversized pre-parsed `serde_json::Value` documents before field inspection (`XA-01`). Dependency: none.
//!   Outcome: returns `Err(MacosKeychainSettingsError::SettingsDocumentExceedsMaximumBytes { actual_byte_length, max_byte_length: MAX_SETTINGS_JSON_BYTES })`.
//! - `BRANCH-ADMIT-VALUE-NON-OBJECT-ROOT`: Condition: structural depth, node, and byte ceilings pass and `payload` is not `serde_json::Value::Object`.
//!   Decision: refuses non-object JSON roots (`Null`, `Bool`, `Number`, `String`, `Array`) fail-closed (`XA-01`). Dependency: none.
//!   Outcome: returns `Err(MacosKeychainSettingsError::ExpectedJsonObjectRoot)`.
//! - `BRANCH-ADMIT-VALUE-UNKNOWN-FIELD`: Condition: root JSON object contains any key that `MacosKeychainSettingsField::try_from_name` rejects.
//!   Decision: refuses unknown or extraneous setting keys fail-closed without echoing untrusted key text (`XA-01`, `CR-07`). Dependency: `MacosKeychainSettingsField::try_from_name`.
//!   Outcome: returns `Err(MacosKeychainSettingsError::UnknownSettingField { field_byte_length })`.
//! - `BRANCH-ADMIT-VALUE-MISSING-SCHEMA-VERSION`: Condition: root JSON object contains only recognized keys and omits `"schema_version"`.
//!   Decision: refuses unversioned configuration documents fail-closed (`XA-01`). Dependency: none.
//!   Outcome: returns `Err(MacosKeychainSettingsError::MissingRequiredField { field: MacosKeychainSettingsField::SchemaVersion })`.
//! - `BRANCH-ADMIT-VALUE-INVALID-FIELD-TYPE`: Condition: a recognized field is present with a JSON value type disagreeing with its schema (`schema_version`, `keystore_namespace`, `keychain_accessibility` require `String`; `max_authorized_principals` requires non-negative integer representable in `usize`; `call_deadline_millis` requires non-negative integer representable in `u64`; `require_user_presence_for_sensitive_access` requires `Boolean`).
//!   Decision: refuses mismatched JSON value types naming the typed `MacosKeychainSettingsField` and expected `SettingsJsonTypeKind` (`XA-01`). Dependency: `usize::try_from`.
//!   Outcome: returns `Err(MacosKeychainSettingsError::InvalidFieldType { field, expected_type })`.
//! - `BRANCH-ADMIT-VALUE-UNSUPPORTED-SCHEMA-VERSION`: Condition: `"schema_version"` is a JSON string rejected by `MacosKeychainSettingsSchemaVersion::try_from_name`.
//!   Decision: refuses unsupported schema-version strings fail-closed (`XA-01`). Dependency: `MacosKeychainSettingsSchemaVersion::try_from_name`.
//!   Outcome: returns `Err(MacosKeychainSettingsError::UnsupportedSchemaVersionName)`.
//! - `BRANCH-ADMIT-VALUE-UNSUPPORTED-ACCESSIBILITY`: Condition: `"keychain_accessibility"` is present as a JSON string rejected by `MacosKeychainAccessibilityPolicy::try_from_name`.
//!   Decision: refuses unsupported accessibility-policy strings fail-closed (`XA-01`, `IW-04`). Dependency: `MacosKeychainAccessibilityPolicy::try_from_name`.
//!   Outcome: returns `Err(MacosKeychainSettingsError::UnsupportedKeychainAccessibilityName)`.
//! - `BRANCH-ADMIT-VALUE-DEFAULTS-AND-TRY-NEW`: Condition: root JSON object passes structural ceilings, unknown-key rejection, required `"schema_version"` admission, and field type/closed-set checks.
//!   Decision: fills omitted optional fields with exact fail-closed defaults (`DEFAULT_KEYSTORE_NAMESPACE`, `MacosKeychainAccessibilityPolicy::WhenUnlockedThisDeviceOnly`, `DEFAULT_MAX_AUTHORIZED_PRINCIPALS`, `DEFAULT_CALL_DEADLINE_MILLIS`, `DEFAULT_REQUIRE_USER_PRESENCE_FOR_SENSITIVE_ACCESS`) and delegates value-bound validation to `MacosKeychainSettings::try_new`. Dependency: `MacosKeychainSettings::try_new`.
//!   Outcome: returns the `AdmitMacosKeychainSettingsReturn` produced by `MacosKeychainSettings::try_new` unchanged.
//!
//! Branches (`MacosKeychainSettingsError::fmt` for `std::fmt::Display`):
//! - `BRANCH-SETTINGS-ERROR-DISPLAY-SECRET-FREE`: Condition: any `MacosKeychainSettingsError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats a secret-free diagnostic message from non-secret numeric bounds, wire codes, and closed-set `name()` spellings alone without echoing untrusted JSON text (`CR-07`). Dependency: `MacosKeychainSettingsField::name`, `SettingsJsonTypeKind::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.

mod identifiers;
mod interface;
pub use interface::*;

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admit;
#[cfg(test)]
mod test_try_new;

use credential_store_port::declaration::{
    CredentialStoreIdentifier, MAX_HOLDER_SCOPE_PRINCIPALS, MAX_KEYSTORE_NAMESPACE_LABEL_BYTES,
    MIN_HOLDER_SCOPE_PRINCIPALS,
};
use serde_json::{Map, Value};

impl MacosKeychainSettings {
    /// Validates and admits owned macOS Keychain settings from unvalidated constructor parameters.
    pub fn try_new(
        params: MacosKeychainSettingsConstructorParams,
    ) -> AdmitMacosKeychainSettingsReturn {
        if params.keystore_namespace.is_empty() {
            return Err(MacosKeychainSettingsError::EmptyKeystoreNamespace);
        }
        if params.keystore_namespace.len() > MAX_KEYSTORE_NAMESPACE_LABEL_BYTES {
            return Err(
                MacosKeychainSettingsError::KeystoreNamespaceExceedsMaximum {
                    actual_byte_length: params.keystore_namespace.len(),
                    max_byte_length: MAX_KEYSTORE_NAMESPACE_LABEL_BYTES,
                },
            );
        }
        for (byte_offset, &byte) in params.keystore_namespace.as_bytes().iter().enumerate() {
            if !(0x21_u8..=0x7E_u8).contains(&byte) {
                return Err(MacosKeychainSettingsError::InvalidKeystoreNamespaceByte {
                    byte_offset,
                    offending_byte: byte,
                });
            }
        }
        if params.max_authorized_principals < MIN_HOLDER_SCOPE_PRINCIPALS {
            return Err(
                MacosKeychainSettingsError::MaxAuthorizedPrincipalsBelowMinimum {
                    actual_count: params.max_authorized_principals,
                    min_count: MIN_HOLDER_SCOPE_PRINCIPALS,
                },
            );
        }
        if params.max_authorized_principals > MAX_HOLDER_SCOPE_PRINCIPALS {
            return Err(
                MacosKeychainSettingsError::MaxAuthorizedPrincipalsExceedsMaximum {
                    actual_count: params.max_authorized_principals,
                    max_count: MAX_HOLDER_SCOPE_PRINCIPALS,
                },
            );
        }
        if params.call_deadline_millis < MIN_CALL_DEADLINE_MILLIS {
            return Err(MacosKeychainSettingsError::CallDeadlineMillisBelowMinimum {
                actual_millis: params.call_deadline_millis,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
            });
        }
        if params.call_deadline_millis > MAX_CALL_DEADLINE_MILLIS {
            return Err(
                MacosKeychainSettingsError::CallDeadlineMillisExceedsMaximum {
                    actual_millis: params.call_deadline_millis,
                    max_millis: MAX_CALL_DEADLINE_MILLIS,
                },
            );
        }

        Ok(Self {
            schema_version: params.schema_version,
            keystore_namespace: params.keystore_namespace,
            keychain_accessibility: params.keychain_accessibility,
            max_authorized_principals: params.max_authorized_principals,
            call_deadline_millis: params.call_deadline_millis,
            require_user_presence_for_sensitive_access: params
                .require_user_presence_for_sensitive_access,
        })
    }

    /// Returns the fixed operating-system credential-store member identifier (`MacosKeychain`).
    pub const fn member_identifier(&self) -> CredentialStoreIdentifier {
        MACOS_KEYCHAIN_MEMBER_IDENTIFIER
    }

    /// Returns the admitted settings schema version.
    pub const fn schema_version(&self) -> MacosKeychainSettingsSchemaVersion {
        self.schema_version
    }

    /// Borrows the admitted visible-ASCII macOS Keychain service namespace.
    pub fn keystore_namespace(&self) -> &str {
        &self.keystore_namespace
    }

    /// Returns the admitted `ThisDeviceOnly` macOS Keychain accessibility policy.
    pub const fn keychain_accessibility(&self) -> MacosKeychainAccessibilityPolicy {
        self.keychain_accessibility
    }

    /// Returns the admitted holder principal cardinality ceiling.
    pub const fn max_authorized_principals(&self) -> usize {
        self.max_authorized_principals
    }

    /// Returns the admitted per-call macOS Keychain deadline in milliseconds.
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Returns whether sensitive Keychain operations require OS user-presence access control.
    pub const fn require_user_presence_for_sensitive_access(&self) -> bool {
        self.require_user_presence_for_sensitive_access
    }
}

/// Admits untrusted raw UTF-8 JSON settings bytes into a validated [`MacosKeychainSettings`] value.
pub fn admit_macos_keychain_settings_bytes(
    deps: &AdmitMacosKeychainSettingsBytesDeps,
    params: AdmitMacosKeychainSettingsBytesParams,
    payload: &[u8],
) -> AdmitMacosKeychainSettingsReturn {
    let _ = (deps, params);
    if payload.len() > MAX_SETTINGS_JSON_BYTES {
        return Err(
            MacosKeychainSettingsError::SettingsDocumentExceedsMaximumBytes {
                actual_byte_length: payload.len(),
                max_byte_length: MAX_SETTINGS_JSON_BYTES,
            },
        );
    }
    let value: Value = serde_json::from_slice(payload)
        .map_err(|_| MacosKeychainSettingsError::MalformedJsonDocument)?;
    admit_macos_keychain_settings(
        &AdmitMacosKeychainSettingsDeps {},
        AdmitMacosKeychainSettingsParams {},
        value,
    )
}

/// Admits an untrusted pre-parsed `serde_json::Value` into a validated [`MacosKeychainSettings`] value.
pub fn admit_macos_keychain_settings(
    deps: &AdmitMacosKeychainSettingsDeps,
    params: AdmitMacosKeychainSettingsParams,
    payload: Value,
) -> AdmitMacosKeychainSettingsReturn {
    let _ = (deps, params);
    enforce_json_structural_ceilings(&payload)?;

    let Value::Object(mut map) = payload else {
        return Err(MacosKeychainSettingsError::ExpectedJsonObjectRoot);
    };

    for key in map.keys() {
        if MacosKeychainSettingsField::try_from_name(key).is_err() {
            return Err(MacosKeychainSettingsError::UnknownSettingField {
                field_byte_length: key.len(),
            });
        }
    }

    let schema_version = extract_required_schema_version(&mut map)?;
    let keystore_namespace =
        extract_optional_string(&mut map, MacosKeychainSettingsField::KeystoreNamespace)?
            .unwrap_or_else(|| DEFAULT_KEYSTORE_NAMESPACE.to_owned());
    let keychain_accessibility =
        match extract_optional_string(&mut map, MacosKeychainSettingsField::KeychainAccessibility)?
        {
            Some(raw) => MacosKeychainAccessibilityPolicy::try_from_name(&raw)?,
            None => MacosKeychainAccessibilityPolicy::WhenUnlockedThisDeviceOnly,
        };
    let max_authorized_principals = extract_optional_usize(
        &mut map,
        MacosKeychainSettingsField::MaxAuthorizedPrincipals,
    )?
    .unwrap_or(DEFAULT_MAX_AUTHORIZED_PRINCIPALS);
    let call_deadline_millis =
        extract_optional_u64(&mut map, MacosKeychainSettingsField::CallDeadlineMillis)?
            .unwrap_or(DEFAULT_CALL_DEADLINE_MILLIS);
    let require_user_presence_for_sensitive_access = extract_optional_bool(
        &mut map,
        MacosKeychainSettingsField::RequireUserPresenceForSensitiveAccess,
    )?
    .unwrap_or(DEFAULT_REQUIRE_USER_PRESENCE_FOR_SENSITIVE_ACCESS);

    MacosKeychainSettings::try_new(MacosKeychainSettingsConstructorParams {
        schema_version,
        keystore_namespace,
        keychain_accessibility,
        max_authorized_principals,
        call_deadline_millis,
        require_user_presence_for_sensitive_access,
    })
}

fn add_byte_budget(current: usize, delta: usize) -> Result<usize, MacosKeychainSettingsError> {
    let updated = current.checked_add(delta).ok_or(
        MacosKeychainSettingsError::SettingsDocumentExceedsMaximumBytes {
            actual_byte_length: usize::MAX,
            max_byte_length: MAX_SETTINGS_JSON_BYTES,
        },
    )?;
    if updated > MAX_SETTINGS_JSON_BYTES {
        return Err(
            MacosKeychainSettingsError::SettingsDocumentExceedsMaximumBytes {
                actual_byte_length: updated,
                max_byte_length: MAX_SETTINGS_JSON_BYTES,
            },
        );
    }
    Ok(updated)
}

fn enforce_json_structural_ceilings(root: &Value) -> Result<(), MacosKeychainSettingsError> {
    let mut stack: Vec<(&Value, usize)> = vec![(root, 0_usize)];
    let mut node_count: usize = 0;
    let mut byte_budget: usize = 0;

    while let Some((value, depth)) = stack.pop() {
        node_count = node_count.checked_add(1).ok_or(
            MacosKeychainSettingsError::JsonNodeCountExceedsMaximum {
                max_nodes: MAX_SETTINGS_JSON_NODES,
            },
        )?;
        if node_count > MAX_SETTINGS_JSON_NODES {
            return Err(MacosKeychainSettingsError::JsonNodeCountExceedsMaximum {
                max_nodes: MAX_SETTINGS_JSON_NODES,
            });
        }

        match value {
            Value::Null => {
                byte_budget = add_byte_budget(byte_budget, 4)?;
            }
            Value::Bool(flag) => {
                byte_budget = add_byte_budget(byte_budget, if *flag { 4 } else { 5 })?;
            }
            Value::Number(num) => {
                byte_budget = add_byte_budget(byte_budget, num.to_string().len())?;
            }
            Value::String(text) => {
                byte_budget = add_byte_budget(byte_budget, text.len())?;
            }
            Value::Array(items) => {
                let next_depth = depth.checked_add(1).ok_or(
                    MacosKeychainSettingsError::JsonDepthExceedsMaximum {
                        max_depth: MAX_SETTINGS_JSON_DEPTH,
                    },
                )?;
                if next_depth > MAX_SETTINGS_JSON_DEPTH {
                    return Err(MacosKeychainSettingsError::JsonDepthExceedsMaximum {
                        max_depth: MAX_SETTINGS_JSON_DEPTH,
                    });
                }
                byte_budget = add_byte_budget(byte_budget, 2)?;
                for item in items {
                    stack.push((item, next_depth));
                }
            }
            Value::Object(entries) => {
                let next_depth = depth.checked_add(1).ok_or(
                    MacosKeychainSettingsError::JsonDepthExceedsMaximum {
                        max_depth: MAX_SETTINGS_JSON_DEPTH,
                    },
                )?;
                if next_depth > MAX_SETTINGS_JSON_DEPTH {
                    return Err(MacosKeychainSettingsError::JsonDepthExceedsMaximum {
                        max_depth: MAX_SETTINGS_JSON_DEPTH,
                    });
                }
                byte_budget = add_byte_budget(byte_budget, 2)?;
                for (key, entry_value) in entries {
                    byte_budget = add_byte_budget(byte_budget, key.len())?;
                    stack.push((entry_value, next_depth));
                }
            }
        }
    }

    Ok(())
}

fn extract_required_schema_version(
    map: &mut Map<String, Value>,
) -> Result<MacosKeychainSettingsSchemaVersion, MacosKeychainSettingsError> {
    let field = MacosKeychainSettingsField::SchemaVersion;
    let Some(raw_value) = map.remove(field.name()) else {
        return Err(MacosKeychainSettingsError::MissingRequiredField { field });
    };
    let Value::String(raw_name) = raw_value else {
        return Err(MacosKeychainSettingsError::InvalidFieldType {
            field,
            expected_type: SettingsJsonTypeKind::String,
        });
    };
    MacosKeychainSettingsSchemaVersion::try_from_name(&raw_name)
}

fn extract_optional_string(
    map: &mut Map<String, Value>,
    field: MacosKeychainSettingsField,
) -> Result<Option<String>, MacosKeychainSettingsError> {
    let Some(raw_value) = map.remove(field.name()) else {
        return Ok(None);
    };
    match raw_value {
        Value::String(text) => Ok(Some(text)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
            Err(MacosKeychainSettingsError::InvalidFieldType {
                field,
                expected_type: SettingsJsonTypeKind::String,
            })
        }
    }
}

fn extract_optional_usize(
    map: &mut Map<String, Value>,
    field: MacosKeychainSettingsField,
) -> Result<Option<usize>, MacosKeychainSettingsError> {
    let Some(raw_value) = map.remove(field.name()) else {
        return Ok(None);
    };
    let Value::Number(num) = raw_value else {
        return Err(MacosKeychainSettingsError::InvalidFieldType {
            field,
            expected_type: SettingsJsonTypeKind::UnsignedInteger,
        });
    };
    let Some(as_u64) = num.as_u64() else {
        return Err(MacosKeychainSettingsError::InvalidFieldType {
            field,
            expected_type: SettingsJsonTypeKind::UnsignedInteger,
        });
    };
    let Ok(parsed) = usize::try_from(as_u64) else {
        return Err(MacosKeychainSettingsError::InvalidFieldType {
            field,
            expected_type: SettingsJsonTypeKind::UnsignedInteger,
        });
    };
    Ok(Some(parsed))
}

fn extract_optional_u64(
    map: &mut Map<String, Value>,
    field: MacosKeychainSettingsField,
) -> Result<Option<u64>, MacosKeychainSettingsError> {
    let Some(raw_value) = map.remove(field.name()) else {
        return Ok(None);
    };
    let Value::Number(num) = raw_value else {
        return Err(MacosKeychainSettingsError::InvalidFieldType {
            field,
            expected_type: SettingsJsonTypeKind::UnsignedInteger,
        });
    };
    let Some(parsed) = num.as_u64() else {
        return Err(MacosKeychainSettingsError::InvalidFieldType {
            field,
            expected_type: SettingsJsonTypeKind::UnsignedInteger,
        });
    };
    Ok(Some(parsed))
}

fn extract_optional_bool(
    map: &mut Map<String, Value>,
    field: MacosKeychainSettingsField,
) -> Result<Option<bool>, MacosKeychainSettingsError> {
    let Some(raw_value) = map.remove(field.name()) else {
        return Ok(None);
    };
    match raw_value {
        Value::Bool(flag) => Ok(Some(flag)),
        Value::Null | Value::Number(_) | Value::String(_) | Value::Array(_) | Value::Object(_) => {
            Err(MacosKeychainSettingsError::InvalidFieldType {
                field,
                expected_type: SettingsJsonTypeKind::Boolean,
            })
        }
    }
}
