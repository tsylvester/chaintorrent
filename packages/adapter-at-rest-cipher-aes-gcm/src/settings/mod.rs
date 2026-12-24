//! Holder-scoped `DeviceCustodyRole`, `AtRestCustodyPurpose`, `AtRestCipherOperation`, and operational call-deadline and capacity settings admission narrowing untrusted JSON configuration documents for `AtRestCipherIdentifier::Aes256Gcm`.
//!
//! Cross-references [`at_rest_cipher_port::declaration`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! This leaf adapter settings folder narrows untrusted `serde_json::Value` configuration documents into an immutable, holder-scoped `Aes256GcmAtRestSettings` before the composition-root fold, applying declared operational defaults and bounds and returning a distinct pre-fold configuration refusal (`Aes256GcmAtRestSettingsError`) separate from `AtRestCipherError` and every runtime value refusal.
//! Settings carry zero secret bytes, render closed-set names exclusively through declared identifier spellings, enforce least-authority `DeviceCustodyRole` and `AtRestCustodyPurpose` separation (`IW-05`), and supply bounded deadlines, plaintext ceilings, and managed key-slot capacities measured through setting-named instrumentation events (`CR-07`).
//! `#[cfg(test)]` verification captures every secret-free bound-refusal `tracing::warn!` event of `admit_aes_256_gcm_at_rest_settings` exclusively via `telemetry_capture::capture::arm` against target `"adapter_at_rest_cipher_aes_gcm::settings"` with bounded `max_records` and zero local `tracing::Subscriber`, capture harness, lock, or warm-up call.
//!
//! Requirements:
//! - `CR-07@v2`
//! - `IW-05@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants):
//! - Declared intake, deadline, plaintext, and managed-key-slot constants:
//!   - `MAX_AES_256_GCM_SETTINGS_DOCUMENT_BYTES: usize` (`4_096`), pre-parse configuration-document byte ceiling guarding raw untrusted JSON intake ahead of JSON parsing because valid holder-scoped settings documents hold at most seven short keys and bounded closed-set arrays.
//!   - `MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS: usize` (`7`, equal to `Aes256GcmAtRestSettingsField::ALL.len()`), top-level JSON key-count ceiling refusing oversized objects before iterating entries.
//!   - `MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES: usize` (`64`), byte-length ceiling on any JSON key or boundary identifier string before spelling scan or error capture so hostile input never allocates unbounded error text.
//!   - `MIN_AES_256_GCM_CALL_DEADLINE_MILLIS: u64` (`10`), `DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS: u64` (`5_000`), and `MAX_AES_256_GCM_CALL_DEADLINE_MILLIS: u64` (`60_000`), bounding per-call operational deadlines between `10 ms` (preventing trivially expiring sub-10ms calls across inner entropy/clock calls and `AES-256-GCM`) and `60 s` (bounding drain-to-deadline shutdown), with a `5 s` shipped default adjusted from setting-named elapsed-deadline instrumentation events (`call_deadline_millis`).
//!   - `MIN_AES_256_GCM_MANAGED_KEY_SLOTS: usize` (`1`), `DEFAULT_AES_256_GCM_MANAGED_KEY_SLOTS: usize` (`256`), and `MAX_AES_256_GCM_MANAGED_KEY_SLOTS: usize` (`65_536`), bounding in-memory adapter-managed erasable key slots whenever any `AtRestKeyBindingMode::HolderManagedSlot` purpose is admitted (`0` when `allowed_purposes` admits only `AtRestCustodyPurpose::PairwiseReaderSync` because `Q17g` pairwise sync uses caller-derived `PairwiseSessionDerived` keys exclusively and allocates zero managed key slots), with `256` as the shipped default adjusted from setting-named reached-bound instrumentation events (`max_managed_key_slots`).
//!   - `DEFAULT_AES_256_GCM_MAX_PLAINTEXT_BYTES: usize` (equal to `MAX_AT_REST_PLAINTEXT_BYTES`, `8_388_608`, reusing `MIN_AT_REST_PLAINTEXT_BYTES` (`1`), `MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES` (`262_128`), and `MAX_AT_REST_PLAINTEXT_BYTES` (`8_388_608`) directly from [`at_rest_cipher_port::declaration`] without duplicating upstream bounds).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str`, and boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`) returning its named `*AdmissionReturn` alias:
//!   - `Aes256GcmAtRestSettingsSchemaVersion` (`Aes256GcmSettingsSchemaVersionAdmissionReturn`; `V1`, spelling `"v1"`, `const fn version_number(self) -> u32` returning `1_u32`, `try_from_version_number(version_number: u32)` delegated by `TryFrom<u32>`) identifying the additive settings document schema version; `"schema_version"` is admitted from its exact text spelling `"v1"` at the JSON boundary so every closed-set boundary field uses one uniform spelling mechanism.
//!   - `Aes256GcmAtRestSettingsField` (`Aes256GcmSettingsFieldAdmissionReturn`; `SchemaVersion` `"schema_version"`, `AllowedPurposes` `"allowed_purposes"`, `AllowedDeviceRoles` `"allowed_device_roles"`, `AllowedOperations` `"allowed_operations"`, `CallDeadlineMillis` `"call_deadline_millis"`, `MaxPlaintextBytes` `"max_plaintext_bytes"`, `MaxManagedKeySlots` `"max_managed_key_slots"`) typing every closed JSON configuration key in refusals and setting-named instrumentation events without carrying raw field strings.
//!   - `Aes256GcmAtRestSettingsJsonType` (`Aes256GcmSettingsJsonTypeAdmissionReturn`; `Object` `"object"`, `String` `"string"`, `StringArray` `"string_array"`, `UnsignedInteger` `"unsigned_integer"`) typing expected JSON value kinds in wrong-type configuration refusals.
//! - Immutable admitted settings record `Aes256GcmAtRestSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private validated fields `schema_version`, `allowed_purposes: BTreeSet<AtRestCustodyPurpose>`, `allowed_device_roles: BTreeSet<DeviceCustodyRole>`, `allowed_operations: BTreeSet<AtRestCipherOperation>`, `call_deadline_millis: u64`, `max_plaintext_bytes: usize`, `max_managed_key_slots: usize`, constructed exclusively through `admit_aes_256_gcm_at_rest_settings` so incoherent scopes and out-of-bounds operational settings are unrepresentable):
//!   - Exposes `const fn member_identifier(&self) -> AtRestCipherIdentifier` (always `AtRestCipherIdentifier::Aes256Gcm`), `const fn schema_version(&self) -> Aes256GcmAtRestSettingsSchemaVersion`, `fn allowed_purposes(&self) -> &BTreeSet<AtRestCustodyPurpose>`, `fn allowed_device_roles(&self) -> &BTreeSet<DeviceCustodyRole>`, `fn allowed_operations(&self) -> &BTreeSet<AtRestCipherOperation>`, `const fn call_deadline_millis(&self) -> u64`, `const fn call_deadline(&self) -> Duration`, `const fn max_plaintext_bytes(&self) -> usize`, `const fn max_managed_key_slots(&self) -> usize`, `fn admits_operation(&self, operation: AtRestCipherOperation) -> bool`, `fn admits_context_form(&self, context_form: AtRestContextFormDescriptor) -> bool`, `fn admitted_context_forms(&self) -> BTreeSet<AtRestContextFormDescriptor>`, and `fn has_holder_managed_slot_purpose(&self) -> bool`.
//!   - Holder-scope coherence holds across every admitted instance: `allowed_purposes` and `allowed_operations` are non-empty ordered `BTreeSet`s; `HolderKeyring` requires non-empty `allowed_device_roles`; `PairwiseReaderSync` requires `DeviceCustodyRole::Reader` in `allowed_device_roles`; every role in `allowed_device_roles` is used by at least one admitted purpose (`Root` only when `HolderKeyring` is admitted; `Reader` only when `HolderKeyring` or `PairwiseReaderSync` is admitted), preventing unused ambient role authority (`IW-05`).
//! - Primary validating four-slot standalone admission function `admit_aes_256_gcm_at_rest_settings(deps: &AdmitAes256GcmAtRestSettingsDeps, params: AdmitAes256GcmAtRestSettingsParams, payload: serde_json::Value) -> AdmitAes256GcmAtRestSettingsReturn` (`AdmitAes256GcmAtRestSettingsFn`):
//!   - `AdmitAes256GcmAtRestSettingsDeps` and `AdmitAes256GcmAtRestSettingsParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; fieldless structs supplying the four-slot standalone signature with zero unused collaborator handles and zero production `Default` impls).
//!   - `AdmitAes256GcmAtRestSettingsPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub schema_version: Aes256GcmAtRestSettingsSchemaVersion, pub allowed_purposes: BTreeSet<AtRestCustodyPurpose>, pub allowed_device_roles: Option<BTreeSet<DeviceCustodyRole>>, pub allowed_operations: Option<BTreeSet<AtRestCipherOperation>>, pub call_deadline_millis: Option<u64>, pub max_plaintext_bytes: Option<u64>, pub max_managed_key_slots: Option<u64> }`), the narrowed strong-typed representation produced on entry from untrusted `serde_json::Value` before semantic holder-scope and operational-bound validation.
//!   - `AdmitAes256GcmAtRestSettingsSuccessReturn { pub settings: Aes256GcmAtRestSettings }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), `AdmitAes256GcmAtRestSettingsErrorReturn = Aes256GcmAtRestSettingsError`, and `AdmitAes256GcmAtRestSettingsReturn = Result<AdmitAes256GcmAtRestSettingsSuccessReturn, AdmitAes256GcmAtRestSettingsErrorReturn>`.
//! - Uniquely owned secret-free configuration refusal `Aes256GcmAtRestSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero secret bytes, surfacing `AtRestCipherDeclarationError` from [`at_rest_cipher_port::declaration`] via `std::error::Error::source` on `DeclarationIdentifierRefusal`):
//!   - Closed identifier and JSON-intake variants: `UnknownSchemaVersionName { unrecognized_name: String }`, `UnsupportedSchemaVersionNumber { version_number: u32 }`, `UnknownFieldName { unrecognized_name: String }`, `UnknownJsonTypeName { unrecognized_name: String }`, `RootNotJsonObject`, `TooManySettingKeys { actual_keys: usize, max_keys: usize }`, `IdentifierTextExceedsMaximum { field: Option<Aes256GcmAtRestSettingsField>, actual_bytes: usize, max_bytes: usize }`, `UnknownSettingKey { unrecognized_key: String }`, `MissingRequiredField { field: Aes256GcmAtRestSettingsField }`, `WrongFieldType { field: Aes256GcmAtRestSettingsField, expected_type: Aes256GcmAtRestSettingsJsonType }`, and `ArrayLengthExceedsMaximum { field: Aes256GcmAtRestSettingsField, actual_len: usize, max_len: usize }`.
//!   - Closed set-uniqueness, holder-scope, and operational-bound variants: `DuplicatePurpose { purpose: AtRestCustodyPurpose }`, `DuplicateDeviceRole { role: DeviceCustodyRole }`, `DuplicateOperation { operation: AtRestCipherOperation }`, `DeclarationIdentifierRefusal { field: Aes256GcmAtRestSettingsField, source: AtRestCipherDeclarationError }`, `EmptyAllowedPurposes`, `EmptyAllowedOperations`, `MissingDeviceRoleForPurpose { purpose: AtRestCustodyPurpose }`, `UnusedDeviceRoleForPurposes { role: DeviceCustodyRole }`, `CallDeadlineOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `MaxPlaintextBytesOutOfBounds { actual_bytes: u64, min_bytes: usize, max_bytes: usize }`, `ManagedKeySlotsOutOfBounds { actual_slots: u64, min_slots: usize, max_slots: usize }`, and `ManagedKeySlotsForbiddenForPairwiseOnlyScope { configured_slots: u64 }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `Option`-override builders (`Default`-derived overrides structs + `build_*` functions) for every owned object type: `AdmitAes256GcmAtRestSettingsDepsOverrides` / `build_admit_aes_256_gcm_at_rest_settings_deps`, `AdmitAes256GcmAtRestSettingsParamsOverrides` / `build_admit_aes_256_gcm_at_rest_settings_params`, `AdmitAes256GcmAtRestSettingsPayloadOverrides` / `build_admit_aes_256_gcm_at_rest_settings_payload`, `Aes256GcmAtRestSettingsOverrides` / `build_aes_256_gcm_at_rest_settings`, `AdmitAes256GcmAtRestSettingsSuccessReturnOverrides` / `build_admit_aes_256_gcm_at_rest_settings_success_return`, `build_valid_aes_256_gcm_settings_json`, and typed function mock `mock_admit_aes_256_gcm_at_rest_settings`.
//!   - Per-field JSON invalidator for the untrusted settings-document intake payload: `AdmitAes256GcmAtRestSettingsPayloadCorruptions` (`Default`-derived `Option<serde_json::Value>` field corruptions across all seven `Aes256GcmAtRestSettingsField` keys) and `invalidate_admit_aes_256_gcm_at_rest_settings_payload(corruptions: AdmitAes256GcmAtRestSettingsPayloadCorruptions) -> serde_json::Value`.
//!   - Named `proptest` strategy aliases `Aes256GcmSettingsDocumentStrategy` and `Aes256GcmMalformedSettingsStrategy`, multi-sample seeded valid-document generator `arb_valid_aes_256_gcm_settings_document` covering every valid `(allowed_purposes, allowed_device_roles, allowed_operations)` combination, omitted vs explicit optional fields, bound extremes, and interior ranges, and shrinking malformed-settings generator `arb_malformed_aes_256_gcm_settings_document` covering every refusal class.
//!   - Persisted regression fixture struct `Aes256GcmSettingsRegressionCase { pub case_name: &'static str, pub raw_json: &'static str }` (`Aes256GcmSettingsRegressionCaseOverrides`, `build_aes_256_gcm_settings_regression_case`, `AES_256_GCM_SETTINGS_REGRESSION_CASES: &[Aes256GcmSettingsRegressionCase]`), replayed by unit tests before seeded property generation.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/adapter-at-rest-cipher-aes-gcm/fuzz` (`fuzz/Cargo.toml`) exercising only the public and `test-support` surface over `admit_aes_256_gcm_at_rest_settings` and closed identifier `try_from_name` / `try_from_version_number` admissions, bounded to `MAX_AES_256_GCM_SETTINGS_DOCUMENT_BYTES` (`4_096`), seeded from `arb_malformed_aes_256_gcm_settings_document`, with reduced failing inputs persisted into `AES_256_GCM_SETTINGS_REGRESSION_CASES`.
//!
//! Branches (closed identifier `name`, `try_from_name`, `version_number`, and `try_from_version_number`):
//! - `BRANCH-SETTINGS-IDENTIFIER-SPELLING`: Condition: any closed variant of `Aes256GcmAtRestSettingsSchemaVersion`, `Aes256GcmAtRestSettingsField`, or `Aes256GcmAtRestSettingsJsonType` is queried via `name(self)` (or `version_number(self)` on `Aes256GcmAtRestSettingsSchemaVersion`).
//!   Decision: exhaustive `match` returns the variant's distinct static lowercase snake-case `&'static str` spelling (or `1_u32` for `V1`).
//!   Dependency: none.
//!   Outcome: returns `&'static str` or `u32`.
//! - `BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN`: Condition: boundary `name` has length `<= MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES` (`64`) and matches one variant's spelling in `ALL`, or `version_number == 1_u32` on `Aes256GcmAtRestSettingsSchemaVersion::try_from_version_number`.
//!   Decision: total spelling scan over `ALL` (delegated by `TryFrom<&str>`) or exhaustive `match` (delegated by `TryFrom<u32>`) resolves the unique owning variant.
//!   Dependency: `<Identifier>::name` or `<Identifier>::version_number`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-SETTINGS-IDENTIFIER-REFUSE-OVERSIZED-TEXT`: Condition: boundary `name.len() > MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES` (`64`) on `try_from_name`.
//!   Decision: refuses oversized untrusted text before scanning spellings or copying the text into an error.
//!   Dependency: none.
//!   Outcome: returns `Err(Aes256GcmAtRestSettingsError::IdentifierTextExceedsMaximum { field: None, actual_bytes: name.len(), max_bytes: MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES })`.
//! - `BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN`: Condition: boundary `name.len() <= MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES` matches no spelling in `ALL`, or `version_number != 1_u32` on `try_from_version_number`.
//!   Decision: fails closed on unrecognized spelling or unsupported schema version number.
//!   Dependency: `<Identifier>::name` or `<Identifier>::version_number`.
//!   Outcome: returns `Err(UnknownSchemaVersionName { unrecognized_name })`, `Err(UnsupportedSchemaVersionNumber { version_number })`, `Err(UnknownFieldName { unrecognized_name })`, or `Err(UnknownJsonTypeName { unrecognized_name })`.
//!
//! Branches (`Aes256GcmAtRestSettings` accessors, `admits_operation`, `admits_context_form`, `admitted_context_forms`, and `has_holder_managed_slot_purpose`):
//! - `BRANCH-SETTINGS-ACCESSOR-PROJECTIONS`: Condition: `member_identifier`, `schema_version`, `allowed_purposes`, `allowed_device_roles`, `allowed_operations`, `call_deadline_millis`, `call_deadline`, `max_plaintext_bytes`, `max_managed_key_slots`, `admits_operation`, or `has_holder_managed_slot_purpose` is called on an admitted `Aes256GcmAtRestSettings`.
//!   Decision: projects `AtRestCipherIdentifier::Aes256Gcm`, the validated immutable field, `Duration::from_millis(self.call_deadline_millis)`, membership in `self.allowed_operations`, or whether any purpose in `self.allowed_purposes` has `AtRestKeyBindingMode::HolderManagedSlot`.
//!   Dependency: `AtRestCustodyPurpose::key_binding_mode` in [`at_rest_cipher_port::declaration`].
//!   Outcome: returns the exact narrowed identifier, scalar, `Duration`, `&BTreeSet`, or `bool`.
//! - `BRANCH-SETTINGS-ADMITS-CONTEXT-FORM`: Condition: `admits_context_form(context_form)` or `admitted_context_forms()` is called on an admitted `Aes256GcmAtRestSettings`.
//!   Decision: admits `context_form` if and only if `self.allowed_purposes.contains(&context_form.purpose())` and `context_form.device_role()` is either `None` or `Some(role)` contained in `self.allowed_device_roles`; `admitted_context_forms()` collects every member of `AtRestContextFormDescriptor::ALL` admitted by `admits_context_form` into an ordered `BTreeSet`.
//!   Dependency: `AtRestContextFormDescriptor::ALL`, `AtRestContextFormDescriptor::purpose`, and `AtRestContextFormDescriptor::device_role` in [`at_rest_cipher_port::declaration`].
//!   Outcome: returns `bool` or the non-empty holder-scoped `BTreeSet<AtRestContextFormDescriptor>`.
//!
//! Branches (`Aes256GcmAtRestSettingsError` `Display` and `std::error::Error::source`):
//! - `BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE`: Condition: any `Aes256GcmAtRestSettingsError` variant is formatted via `Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free diagnostics using closed identifier spellings and numeric bounds across all variants, and `Error::source` returns `Some(source)` on `DeclarationIdentifierRefusal` and `None` on all local variants.
//!   Dependency: `Aes256GcmAtRestSettingsField::name`, `Aes256GcmAtRestSettingsJsonType::name`, and `AtRestCustodyPurpose::name` / `DeviceCustodyRole::name` / `AtRestCipherOperation::name` in [`at_rest_cipher_port::declaration`].
//!   Outcome: writes secret-free `Display` output (`std::fmt::Result`) and returns `Option<&(dyn std::error::Error + 'static)>`.
//!
//! Branches (`admit_aes_256_gcm_at_rest_settings`):
//! - `BRANCH-ADMIT-REFUSE-NON-OBJECT-ROOT`: Condition: `payload` is not `serde_json::Value::Object`.
//!   Decision: refuses non-object configuration documents on entry before inspecting fields.
//!   Dependency: none.
//!   Outcome: returns `Err(Aes256GcmAtRestSettingsError::RootNotJsonObject)`.
//! - `BRANCH-ADMIT-REFUSE-TOO-MANY-OR-UNKNOWN-KEYS@v2`: Condition: root JSON object holds more than `MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS` (`7`) keys, any key exceeds `MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES` (`64`), or any key matches no `Aes256GcmAtRestSettingsField` spelling.
//!   Decision: enforces bounded object key count and strict closed-schema unknown-key refusal before parsing field values, emitting a secret-free bound-refusal `tracing` event on key-count or key-length overflow.
//!   Dependency: `Aes256GcmAtRestSettingsField::try_from_name`.
//!   Outcome: returns `Err(TooManySettingKeys { actual_keys, max_keys: MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS })`, `Err(IdentifierTextExceedsMaximum { field: None, actual_bytes, max_bytes: MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES })`, or `Err(UnknownSettingKey { unrecognized_key })`.
//! - `BRANCH-ADMIT-REFUSE-MISSING-REQUIRED-OR-WRONG-TYPE`: Condition: `schema_version` or `allowed_purposes` is absent from the root object, or any present field carries a JSON value kind disagreeing with its expected `Aes256GcmAtRestSettingsJsonType` (including non-string elements inside a string array, or negative/fractional numbers in unsigned-integer fields).
//!   Decision: fails closed on missing required schema or holder-purpose fields and JSON type mismatches without healing or coercion.
//!   Dependency: none.
//!   Outcome: returns `Err(MissingRequiredField { field })` or `Err(WrongFieldType { field, expected_type })`.
//! - `BRANCH-ADMIT-REFUSE-INVALID-SCHEMA-OR-IDENTIFIER@v2`: Condition: `schema_version` or any string element in `allowed_purposes`, `allowed_device_roles`, or `allowed_operations` exceeds `MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES` (`64`), an array exceeds its closed-set cardinality (`AtRestCustodyPurpose::ALL.len()`, `DeviceCustodyRole::ALL.len()`, or `AtRestCipherOperation::ALL.len()`), a string spelling matches no variant, or an array repeats a closed-set member.
//!   Decision: enforces bounded array lengths, bounded identifier text lengths, closed-set spelling admission, and strict duplicate refusal while narrowing untrusted JSON into `AdmitAes256GcmAtRestSettingsPayload`, emitting a secret-free bound-refusal `tracing` event on array-length or text-length overflow.
//!   Dependency: `Aes256GcmAtRestSettingsSchemaVersion::try_from_name`, plus `AtRestCustodyPurpose::try_from_name`, `DeviceCustodyRole::try_from_name`, and `AtRestCipherOperation::try_from_name` in [`at_rest_cipher_port::declaration`].
//!   Outcome: returns `Err(IdentifierTextExceedsMaximum { field: Some(field), .. })`, `Err(ArrayLengthExceedsMaximum { field, .. })`, `Err(UnknownSchemaVersionName { .. })`, `Err(DeclarationIdentifierRefusal { field, source })`, `Err(DuplicatePurpose { .. })`, `Err(DuplicateDeviceRole { .. })`, or `Err(DuplicateOperation { .. })`.
//! - `BRANCH-ADMIT-REFUSE-EMPTY-OR-INCOHERENT-HOLDER-SCOPE`: Condition: `allowed_purposes` is empty; explicitly supplied `allowed_operations` is empty; `allowed_purposes` contains `HolderKeyring` while `allowed_device_roles` is omitted or empty; `allowed_purposes` contains `PairwiseReaderSync` while `allowed_device_roles` is omitted or omits `DeviceCustodyRole::Reader`; `allowed_device_roles` contains `DeviceCustodyRole::Root` while `allowed_purposes` omits `HolderKeyring`; or `allowed_device_roles` contains `DeviceCustodyRole::Reader` while `allowed_purposes` omits both `HolderKeyring` and `PairwiseReaderSync`.
//!   Decision: enforces non-empty purpose and operation scopes, `IW-05` `Root`/`Reader` and `PairwiseReaderSync` role confinement, and zero unused ambient role authority on the narrowed `AdmitAes256GcmAtRestSettingsPayload`.
//!   Dependency: none.
//!   Outcome: returns `Err(EmptyAllowedPurposes)`, `Err(EmptyAllowedOperations)`, `Err(MissingDeviceRoleForPurpose { purpose })`, or `Err(UnusedDeviceRoleForPurposes { role })`.
//! - `BRANCH-ADMIT-REFUSE-OUT-OF-BOUNDS-OPERATIONAL-SETTING@v2`: Condition: supplied `call_deadline_millis` lies outside `MIN_AES_256_GCM_CALL_DEADLINE_MILLIS..=MAX_AES_256_GCM_CALL_DEADLINE_MILLIS` (`10..=60_000`); supplied `max_plaintext_bytes` lies outside `effective_min..=MAX_AT_REST_PLAINTEXT_BYTES` (`MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES..=MAX_AT_REST_PLAINTEXT_BYTES`, `262_128..=8_388_608`, when `allowed_purposes` contains `PairwiseReaderSync`, matching `AtRestCipherDeclaration::try_new`, and `1..=8_388_608` otherwise); supplied `max_managed_key_slots` lies outside `MIN_AES_256_GCM_MANAGED_KEY_SLOTS..=MAX_AES_256_GCM_MANAGED_KEY_SLOTS` (`1..=65_536`) when any `HolderManagedSlot` purpose is admitted; or supplied `max_managed_key_slots > 0` when `allowed_purposes` admits only `PairwiseReaderSync`.
//!   Decision: enforces declared operational deadline, plaintext ceiling, and managed key-slot bounds in `u64` ahead of checked `usize::try_from` conversion and emits a secret-free bound-refusal `tracing` event naming the governing `Aes256GcmAtRestSettingsField`.
//!   Dependency: `AtRestCustodyPurpose::key_binding_mode`, `MIN_AT_REST_PLAINTEXT_BYTES`, `MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES`, and `MAX_AT_REST_PLAINTEXT_BYTES` in [`at_rest_cipher_port::declaration`].
//!   Outcome: returns `Err(CallDeadlineOutOfBounds { .. })`, `Err(MaxPlaintextBytesOutOfBounds { .. })`, `Err(ManagedKeySlotsOutOfBounds { .. })`, or `Err(ManagedKeySlotsForbiddenForPairwiseOnlyScope { .. })`.
//! - `BRANCH-ADMIT-SUCCESS-WITH-EXPLICIT-OR-DEFAULT-SETTINGS`: Condition: narrowed `AdmitAes256GcmAtRestSettingsPayload` satisfies all schema-version, holder-scope, role-coherence, and operational bound checks.
//!   Decision: applies declared shipped defaults for omitted optional fields (`BTreeSet::new()` for `allowed_device_roles`, `BTreeSet::from(AtRestCipherOperation::ALL)` for `allowed_operations`, `DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS` for `call_deadline_millis`, `DEFAULT_AES_256_GCM_MAX_PLAINTEXT_BYTES` for `max_plaintext_bytes`, and `DEFAULT_AES_256_GCM_MANAGED_KEY_SLOTS` when any `HolderManagedSlot` purpose is admitted or `0` for `PairwiseReaderSync`-only scopes), preserves every valid explicit value via checked `usize::try_from`, and constructs immutable `Aes256GcmAtRestSettings`.
//!   Dependency: `AtRestCipherOperation::ALL`, `AtRestCustodyPurpose::key_binding_mode`, and `MAX_AT_REST_PLAINTEXT_BYTES` in [`at_rest_cipher_port::declaration`], plus `usize::try_from`.
//!   Outcome: returns `Ok(AdmitAes256GcmAtRestSettingsSuccessReturn { settings })`.

mod error_fmt;
mod identifiers;
mod intake;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admit_intake;
#[cfg(test)]
mod test_admit_scope_and_bounds;
#[cfg(test)]
mod test_admit_telemetry;
#[cfg(test)]
mod test_error_display;

use std::collections::BTreeSet;
use std::time::Duration;

use at_rest_cipher_port::declaration::{
    AtRestCipherIdentifier, AtRestCipherOperation, AtRestContextFormDescriptor,
    AtRestCustodyPurpose, AtRestKeyBindingMode, DeviceCustodyRole, MAX_AT_REST_PLAINTEXT_BYTES,
    MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES, MIN_AT_REST_PLAINTEXT_BYTES,
};

use self::intake::{checked_usize_in_bounds, narrow_settings_payload};
pub use self::interface::{
    AdmitAes256GcmAtRestSettingsDeps, AdmitAes256GcmAtRestSettingsErrorReturn,
    AdmitAes256GcmAtRestSettingsFn, AdmitAes256GcmAtRestSettingsParams,
    AdmitAes256GcmAtRestSettingsPayload, AdmitAes256GcmAtRestSettingsReturn,
    AdmitAes256GcmAtRestSettingsSuccessReturn, Aes256GcmAtRestSettings,
    Aes256GcmAtRestSettingsError, Aes256GcmAtRestSettingsField, Aes256GcmAtRestSettingsJsonType,
    Aes256GcmAtRestSettingsSchemaVersion, Aes256GcmSettingsFieldAdmissionReturn,
    Aes256GcmSettingsJsonTypeAdmissionReturn, Aes256GcmSettingsSchemaVersionAdmissionReturn,
    DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS, DEFAULT_AES_256_GCM_MANAGED_KEY_SLOTS,
    DEFAULT_AES_256_GCM_MAX_PLAINTEXT_BYTES, MAX_AES_256_GCM_CALL_DEADLINE_MILLIS,
    MAX_AES_256_GCM_MANAGED_KEY_SLOTS, MAX_AES_256_GCM_SETTINGS_DOCUMENT_BYTES,
    MAX_AES_256_GCM_SETTINGS_IDENTIFIER_TEXT_BYTES, MAX_AES_256_GCM_SETTINGS_OBJECT_KEYS,
    MIN_AES_256_GCM_CALL_DEADLINE_MILLIS, MIN_AES_256_GCM_MANAGED_KEY_SLOTS,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    Aes256GcmMalformedSettingsStrategy, Aes256GcmSettingsDocumentStrategy,
    Aes256GcmSettingsRegressionCase,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AES_256_GCM_SETTINGS_REGRESSION_CASES, AdmitAes256GcmAtRestSettingsDepsOverrides,
    AdmitAes256GcmAtRestSettingsParamsOverrides, AdmitAes256GcmAtRestSettingsPayloadCorruptions,
    AdmitAes256GcmAtRestSettingsPayloadOverrides,
    AdmitAes256GcmAtRestSettingsSuccessReturnOverrides, Aes256GcmAtRestSettingsOverrides,
    Aes256GcmSettingsRegressionCaseOverrides, arb_malformed_aes_256_gcm_settings_document,
    arb_valid_aes_256_gcm_settings_document, build_admit_aes_256_gcm_at_rest_settings_deps,
    build_admit_aes_256_gcm_at_rest_settings_params,
    build_admit_aes_256_gcm_at_rest_settings_payload,
    build_admit_aes_256_gcm_at_rest_settings_success_return, build_aes_256_gcm_at_rest_settings,
    build_aes_256_gcm_settings_regression_case, build_valid_aes_256_gcm_settings_json,
    invalidate_admit_aes_256_gcm_at_rest_settings_payload, mock_admit_aes_256_gcm_at_rest_settings,
};

impl Aes256GcmAtRestSettings {
    /// Fixed [`AtRestCipherIdentifier`] implemented by this adapter (`AtRestCipherIdentifier::Aes256Gcm`).
    #[must_use]
    pub const fn member_identifier(&self) -> AtRestCipherIdentifier {
        AtRestCipherIdentifier::Aes256Gcm
    }

    /// Admitted settings-document schema version.
    #[must_use]
    pub const fn schema_version(&self) -> Aes256GcmAtRestSettingsSchemaVersion {
        self.schema_version
    }

    /// Non-empty ordered set of admitted custody purposes.
    #[must_use]
    pub fn allowed_purposes(&self) -> &BTreeSet<AtRestCustodyPurpose> {
        &self.allowed_purposes
    }

    /// Coherent ordered set of admitted device custody roles.
    #[must_use]
    pub fn allowed_device_roles(&self) -> &BTreeSet<DeviceCustodyRole> {
        &self.allowed_device_roles
    }

    /// Non-empty ordered set of admitted cipher operations.
    #[must_use]
    pub fn allowed_operations(&self) -> &BTreeSet<AtRestCipherOperation> {
        &self.allowed_operations
    }

    /// Admitted per-call operational deadline in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Admitted per-call operational deadline as [`Duration`].
    #[must_use]
    pub const fn call_deadline(&self) -> Duration {
        Duration::from_millis(self.call_deadline_millis)
    }

    /// Admitted maximum plaintext byte ceiling.
    #[must_use]
    pub const fn max_plaintext_bytes(&self) -> usize {
        self.max_plaintext_bytes
    }

    /// Admitted maximum in-memory adapter-managed erasable key slots (`0` for `PairwiseReaderSync`-only scopes).
    #[must_use]
    pub const fn max_managed_key_slots(&self) -> usize {
        self.max_managed_key_slots
    }

    /// Reports whether `operation` is admitted by this holder scope.
    #[must_use]
    pub fn admits_operation(&self, operation: AtRestCipherOperation) -> bool {
        self.allowed_operations.contains(&operation)
    }

    /// Reports whether `context_form` is admitted by both `allowed_purposes` and (when applicable) `allowed_device_roles`.
    #[must_use]
    pub fn admits_context_form(&self, context_form: AtRestContextFormDescriptor) -> bool {
        if !self.allowed_purposes.contains(&context_form.purpose()) {
            return false;
        }
        match context_form.device_role() {
            None => true,
            Some(role) => self.allowed_device_roles.contains(&role),
        }
    }

    /// Collects every member of [`AtRestContextFormDescriptor::ALL`] admitted by [`Self::admits_context_form`].
    #[must_use]
    pub fn admitted_context_forms(&self) -> BTreeSet<AtRestContextFormDescriptor> {
        AtRestContextFormDescriptor::ALL
            .into_iter()
            .filter(|&context_form| self.admits_context_form(context_form))
            .collect()
    }

    /// Reports whether any admitted purpose uses [`AtRestKeyBindingMode::HolderManagedSlot`].
    #[must_use]
    pub fn has_holder_managed_slot_purpose(&self) -> bool {
        purposes_require_managed_key_slots(&self.allowed_purposes)
    }
}

fn purposes_require_managed_key_slots(purposes: &BTreeSet<AtRestCustodyPurpose>) -> bool {
    purposes
        .iter()
        .any(|purpose| match purpose.key_binding_mode() {
            AtRestKeyBindingMode::HolderManagedSlot => true,
            AtRestKeyBindingMode::PairwiseSessionDerived => false,
        })
}

/// Narrows an untrusted [`serde_json::Value`] configuration document into an immutable, holder-scoped [`Aes256GcmAtRestSettings`] ahead of the composition-root fold (`CR-07`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, IW-05@v2, BRANCH-ADMIT-SUCCESS-WITH-EXPLICIT-OR-DEFAULT-SETTINGS, BRANCH-ADMIT-REFUSE-EMPTY-OR-INCOHERENT-HOLDER-SCOPE, BRANCH-ADMIT-REFUSE-OUT-OF-BOUNDS-OPERATIONAL-SETTING@v2
/// // Contract: admit_aes_256_gcm_at_rest_settings admits coherent holder scopes with explicit or default bounds while refusing incoherent roles and out-of-bounds settings.
/// // Arrange: a valid Root HolderKeyring document, an incoherent Reader-less PairwiseReaderSync document, and an out-of-bounds call_deadline_millis document.
/// // Act: invoke admit_aes_256_gcm_at_rest_settings on all three documents.
/// // Assert: the coherent document succeeds with shipped defaults while the incoherent and out-of-bounds documents return exact configuration refusals.
/// use adapter_at_rest_cipher_aes_gcm::settings::{
///     AdmitAes256GcmAtRestSettingsDeps, AdmitAes256GcmAtRestSettingsParams,
///     Aes256GcmAtRestSettingsError, DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS,
///     DEFAULT_AES_256_GCM_MANAGED_KEY_SLOTS, MAX_AES_256_GCM_CALL_DEADLINE_MILLIS,
///     MIN_AES_256_GCM_CALL_DEADLINE_MILLIS, admit_aes_256_gcm_at_rest_settings,
/// };
/// use at_rest_cipher_port::declaration::AtRestCustodyPurpose;
///
/// // Arrange
/// let deps = AdmitAes256GcmAtRestSettingsDeps {};
/// let params = AdmitAes256GcmAtRestSettingsParams {};
/// let valid = serde_json::json!({
///     "schema_version": "v1",
///     "allowed_purposes": ["holder_keyring"],
///     "allowed_device_roles": ["root"]
/// });
/// let missing_reader = serde_json::json!({
///     "schema_version": "v1",
///     "allowed_purposes": ["pairwise_reader_sync"]
/// });
/// let bad_deadline = serde_json::json!({
///     "schema_version": "v1",
///     "allowed_purposes": ["in_flight_lease"],
///     "call_deadline_millis": 5
/// });
///
/// // Act
/// let ok = admit_aes_256_gcm_at_rest_settings(&deps, params, valid)?;
/// let err_role = admit_aes_256_gcm_at_rest_settings(&deps, params, missing_reader);
/// let err_deadline = admit_aes_256_gcm_at_rest_settings(&deps, params, bad_deadline);
///
/// // Assert
/// assert_eq!(ok.settings.call_deadline_millis(), DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS);
/// assert_eq!(ok.settings.max_managed_key_slots(), DEFAULT_AES_256_GCM_MANAGED_KEY_SLOTS);
/// assert_eq!(
///     err_role,
///     Err(Aes256GcmAtRestSettingsError::MissingDeviceRoleForPurpose {
///         purpose: AtRestCustodyPurpose::PairwiseReaderSync,
///     })
/// );
/// assert_eq!(
///     err_deadline,
///     Err(Aes256GcmAtRestSettingsError::CallDeadlineOutOfBounds {
///         actual_millis: 5,
///         min_millis: MIN_AES_256_GCM_CALL_DEADLINE_MILLIS,
///         max_millis: MAX_AES_256_GCM_CALL_DEADLINE_MILLIS,
///     })
/// );
/// Ok::<(), Aes256GcmAtRestSettingsError>(())
/// ```
pub fn admit_aes_256_gcm_at_rest_settings(
    deps: &AdmitAes256GcmAtRestSettingsDeps,
    params: AdmitAes256GcmAtRestSettingsParams,
    payload: serde_json::Value,
) -> AdmitAes256GcmAtRestSettingsReturn {
    let AdmitAes256GcmAtRestSettingsDeps {} = deps;
    let AdmitAes256GcmAtRestSettingsParams {} = params;

    let narrowed = narrow_settings_payload(payload)?;

    if narrowed.allowed_purposes.is_empty() {
        return Err(Aes256GcmAtRestSettingsError::EmptyAllowedPurposes);
    }

    let allowed_operations = match narrowed.allowed_operations {
        Some(operations) => {
            if operations.is_empty() {
                return Err(Aes256GcmAtRestSettingsError::EmptyAllowedOperations);
            }
            operations
        }
        None => BTreeSet::from(AtRestCipherOperation::ALL),
    };

    let allowed_device_roles = narrowed.allowed_device_roles.unwrap_or_default();
    let has_keyring = narrowed
        .allowed_purposes
        .contains(&AtRestCustodyPurpose::HolderKeyring);
    let has_pairwise = narrowed
        .allowed_purposes
        .contains(&AtRestCustodyPurpose::PairwiseReaderSync);

    if has_keyring && allowed_device_roles.is_empty() {
        return Err(Aes256GcmAtRestSettingsError::MissingDeviceRoleForPurpose {
            purpose: AtRestCustodyPurpose::HolderKeyring,
        });
    }
    if has_pairwise && !allowed_device_roles.contains(&DeviceCustodyRole::Reader) {
        return Err(Aes256GcmAtRestSettingsError::MissingDeviceRoleForPurpose {
            purpose: AtRestCustodyPurpose::PairwiseReaderSync,
        });
    }
    if allowed_device_roles.contains(&DeviceCustodyRole::Root) && !has_keyring {
        return Err(Aes256GcmAtRestSettingsError::UnusedDeviceRoleForPurposes {
            role: DeviceCustodyRole::Root,
        });
    }
    if allowed_device_roles.contains(&DeviceCustodyRole::Reader) && !has_keyring && !has_pairwise {
        return Err(Aes256GcmAtRestSettingsError::UnusedDeviceRoleForPurposes {
            role: DeviceCustodyRole::Reader,
        });
    }

    let call_deadline_millis = match narrowed.call_deadline_millis {
        Some(actual_millis) => {
            if !(MIN_AES_256_GCM_CALL_DEADLINE_MILLIS..=MAX_AES_256_GCM_CALL_DEADLINE_MILLIS)
                .contains(&actual_millis)
            {
                tracing::warn!(
                    member = AtRestCipherIdentifier::Aes256Gcm.name(),
                    setting = Aes256GcmAtRestSettingsField::CallDeadlineMillis.name(),
                    actual_millis,
                    min_millis = MIN_AES_256_GCM_CALL_DEADLINE_MILLIS,
                    max_millis = MAX_AES_256_GCM_CALL_DEADLINE_MILLIS,
                    "refused out-of-bounds AES-256-GCM call_deadline_millis setting"
                );
                return Err(Aes256GcmAtRestSettingsError::CallDeadlineOutOfBounds {
                    actual_millis,
                    min_millis: MIN_AES_256_GCM_CALL_DEADLINE_MILLIS,
                    max_millis: MAX_AES_256_GCM_CALL_DEADLINE_MILLIS,
                });
            }
            actual_millis
        }
        None => DEFAULT_AES_256_GCM_CALL_DEADLINE_MILLIS,
    };

    let effective_min_plaintext_bytes = if has_pairwise {
        MAX_PAIRWISE_ENVELOPE_SYNC_PLAINTEXT_BYTES
    } else {
        MIN_AT_REST_PLAINTEXT_BYTES
    };
    let max_plaintext_bytes = match narrowed.max_plaintext_bytes {
        Some(actual_bytes) => {
            let Some(admitted_bytes) = checked_usize_in_bounds(
                actual_bytes,
                effective_min_plaintext_bytes,
                MAX_AT_REST_PLAINTEXT_BYTES,
            ) else {
                tracing::warn!(
                    member = AtRestCipherIdentifier::Aes256Gcm.name(),
                    setting = Aes256GcmAtRestSettingsField::MaxPlaintextBytes.name(),
                    actual_bytes,
                    min_bytes = effective_min_plaintext_bytes,
                    max_bytes = MAX_AT_REST_PLAINTEXT_BYTES,
                    "refused out-of-bounds AES-256-GCM max_plaintext_bytes setting"
                );
                return Err(Aes256GcmAtRestSettingsError::MaxPlaintextBytesOutOfBounds {
                    actual_bytes,
                    min_bytes: effective_min_plaintext_bytes,
                    max_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
                });
            };
            admitted_bytes
        }
        None => DEFAULT_AES_256_GCM_MAX_PLAINTEXT_BYTES,
    };

    let requires_managed_slots = purposes_require_managed_key_slots(&narrowed.allowed_purposes);
    let max_managed_key_slots = if requires_managed_slots {
        match narrowed.max_managed_key_slots {
            Some(actual_slots) => {
                let Some(admitted_slots) = checked_usize_in_bounds(
                    actual_slots,
                    MIN_AES_256_GCM_MANAGED_KEY_SLOTS,
                    MAX_AES_256_GCM_MANAGED_KEY_SLOTS,
                ) else {
                    tracing::warn!(
                        member = AtRestCipherIdentifier::Aes256Gcm.name(),
                        setting = Aes256GcmAtRestSettingsField::MaxManagedKeySlots.name(),
                        actual_slots,
                        min_slots = MIN_AES_256_GCM_MANAGED_KEY_SLOTS,
                        max_slots = MAX_AES_256_GCM_MANAGED_KEY_SLOTS,
                        "refused out-of-bounds AES-256-GCM max_managed_key_slots setting"
                    );
                    return Err(Aes256GcmAtRestSettingsError::ManagedKeySlotsOutOfBounds {
                        actual_slots,
                        min_slots: MIN_AES_256_GCM_MANAGED_KEY_SLOTS,
                        max_slots: MAX_AES_256_GCM_MANAGED_KEY_SLOTS,
                    });
                };
                admitted_slots
            }
            None => DEFAULT_AES_256_GCM_MANAGED_KEY_SLOTS,
        }
    } else {
        match narrowed.max_managed_key_slots {
            Some(configured_slots) if configured_slots > 0_u64 => {
                tracing::warn!(
                    member = AtRestCipherIdentifier::Aes256Gcm.name(),
                    setting = Aes256GcmAtRestSettingsField::MaxManagedKeySlots.name(),
                    configured_slots,
                    "refused non-zero AES-256-GCM max_managed_key_slots for pairwise-only scope"
                );
                return Err(
                    Aes256GcmAtRestSettingsError::ManagedKeySlotsForbiddenForPairwiseOnlyScope {
                        configured_slots,
                    },
                );
            }
            Some(_) | None => 0_usize,
        }
    };

    Ok(AdmitAes256GcmAtRestSettingsSuccessReturn {
        settings: Aes256GcmAtRestSettings {
            schema_version: narrowed.schema_version,
            allowed_purposes: narrowed.allowed_purposes,
            allowed_device_roles,
            allowed_operations,
            call_deadline_millis,
            max_plaintext_bytes,
            max_managed_key_slots,
        },
    })
}
