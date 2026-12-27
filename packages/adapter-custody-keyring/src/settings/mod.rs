//! Pre-fold configuration admission for `adapter-custody-keyring` holder-scoped keystore and blob-store bounds, `CustodyBlobVersion`, `CustodyKdfProfile`, `WrappingKeyProtectionKind`, and `CustodyUserPresenceMode` policy, in-place upgrade and recovery ceilings, and process-boundary call deadlines.
//!
//! This leaf folder of `adapter-custody-keyring` sits ahead of `declaration`, `error`, and `adapter` with zero process-boundary dependencies and zero secret custody storage, narrowing untrusted `serde_json::Value` documents and raw UTF-8 JSON byte slices into validated `KeyringCustodySettings` before the composition-root fold.
//! Every production type omits `Default` so shipped defaults are materialized explicitly through `KeyringCustodySettings::shipped_defaults` or omitted optional fields during admission, while `#[derive(Default)]` appears strictly on `#[cfg(any(test, feature = "test-support"))]` `*Overrides` structs.
//! No setting disables `SecretCustodyClass::MemoryOnly` refusal, `Q17g` pairwise refusal, or `IW-02`/`IW-04` re-derived public-key and held-envelope decryption verification before retiring old blobs and wrapping keys.
//!
//! Cross-references:
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`protocol_products::deployment_identity`]
//! - [`protocol_products::key_commitment`]
//! - [`protocol_products::credential_forms`]
//! - [`protocol_products::envelope_and_pop_forms`]
//! - [`custody_port::declaration`]
//!
//! Requirements:
//! - `XA-01`
//! - `IW-02`
//! - `IW-04`
//! - `IW-05`
//! - `CR-07`
//!
//! Architectural surface and owned types:
//! - Document-intake, namespace, blob-store, upgrade, recovery, and deadline constants:
//!   - Document-intake bounds: `MIN_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES` (`2`, shortest JSON object `"{}"`), `DEFAULT_MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES` (`16_384`, `16 KiB` pre-parse intake ceiling), and `MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES` (`65_536`, hard upper ceiling for `AdmitKeyringCustodySettingsBytesParams::max_document_bytes` preventing unbounded untrusted JSON parsing under `XA-01`).
//!   - Keystore and blob-store bounds: `MIN_KEYSTORE_NAMESPACE_BYTES` (`1`), `MAX_KEYSTORE_NAMESPACE_BYTES` (`128`), `DEFAULT_KEYSTORE_SERVICE_NAMESPACE` (`"chaintorrent.custody.keyring"`), `MIN_BLOB_STORE_SUBDIR_BYTES` (`1`), `MAX_BLOB_STORE_SUBDIR_BYTES` (`128`), and `DEFAULT_BLOB_STORE_RELATIVE_SUBDIR` (`"custody/keyring"`).
//!   - Custody blob and holder-envelope ceilings: `MIN_CUSTODY_BLOB_BYTES` (`1_024`, strictly above `CUSTODY_BLOB_HEADER_WIRE_BYTES` from [`custody_port::declaration`] so a header plus encrypted payload fits), `DEFAULT_MAX_CUSTODY_BLOB_BYTES` (`1_048_576`, `1 MiB`), `MAX_CUSTODY_BLOB_BYTES` (`4_194_304`, `4 MiB`, enclosing `C12-MP` issuance-secret and recipient-envelope ciphertexts strictly below `MAX_SECRET_BYTE_LENGTH` from [`boundary_wrappers::secret_wrapper`]), `MIN_ENTITLEMENT_ENVELOPES_PER_HOLDER` (`1`), `DEFAULT_MAX_ENTITLEMENT_ENVELOPES_PER_HOLDER` (`1_024`), and `MAX_ENTITLEMENT_ENVELOPES_PER_HOLDER` (`16_384`).
//!   - Upgrade and recovery ceilings: `MIN_UPGRADE_HELD_ENVELOPE_SUITES` (`1`), `DEFAULT_MAX_UPGRADE_HELD_ENVELOPE_SUITES` (`MAX_CUSTODY_HELD_ENVELOPE_UPGRADE_SUITES` = `7` from [`custody_port::declaration`]), `MIN_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN` (`1`), `DEFAULT_MAX_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN` (`256`), `MAX_UPGRADE_ENTITLEMENT_ENVELOPES_PER_RUN` (`4_096`), `MIN_RECOVERY_ENVELOPES_PER_CALL` (`1`), `DEFAULT_MAX_RECOVERY_ENVELOPES_PER_CALL` (`256`), `MAX_RECOVERY_ENVELOPES_PER_CALL` (`256`, matching the `RecoverRootFromHolderSeed` single-call cap), and `MAX_ALLOWED_IDENTIFIER_SET_ENTRIES` (`16`, pre-parse array-length bound capping untrusted JSON string arrays before identifier admission).
//!   - Process-boundary call deadline and lease bounds (milliseconds): `MIN_CALL_DEADLINE_MILLIS` (`100`), `MAX_CALL_DEADLINE_MILLIS` (`300_000`), `DEFAULT_CREDENTIAL_STORE_CALL_DEADLINE_MILLIS` (`15_000`), `DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS` (`10_000`), `DEFAULT_IDEMPOTENCY_STORE_CALL_DEADLINE_MILLIS` (`10_000`), `DEFAULT_AT_REST_CIPHER_CALL_DEADLINE_MILLIS` (`10_000`), `DEFAULT_CHAIN_READ_CALL_DEADLINE_MILLIS` (`30_000`), `MIN_USER_PRESENCE_DEADLINE_MILLIS` (`1_000`), `DEFAULT_USER_PRESENCE_PROMPT_DEADLINE_MILLIS` (`60_000`), `MAX_USER_PRESENCE_DEADLINE_MILLIS` (`600_000`), `MIN_LEASE_TTL_MILLIS` (`5_000`), `DEFAULT_LEASE_TTL_MILLIS` (`120_000`), and `MAX_LEASE_TTL_MILLIS` (`3_600_000`).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`), each declaring `ALL` in strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str`:
//!   - `KeyringCustodySettingsSchemaVersion` (`V1` at `wire_code = 1_u16`, spelling `"v1"`, `ALL = [Self::V1]`, exposing `const fn wire_code(self) -> u16`, `try_from_wire_code(wire_code: u16) -> KeyringCustodySettingsSchemaVersionAdmissionReturn`, and `try_from_name(name: &str) -> KeyringCustodySettingsSchemaVersionAdmissionReturn`).
//!   - `KeyringCustodySettingsField` (`SchemaVersion`, `DeviceRole`, `MultiDeviceMode`, `AllowRootPublisherSeed`, `KeystoreServiceNamespace`, `BlobStoreRelativeSubdir`, `MaxCustodyBlobBytes`, `MaxEntitlementEnvelopesPerHolder`, `EmittedBlobVersion`, `ReadableBlobVersions`, `DefaultKdfProfile`, `AllowedKdfProfiles`, `DefaultWrappingKeyProtection`, `AllowedWrappingKeyProtections`, `DefaultUserPresenceMode`, `AllowedUserPresenceModes`, `MaxUpgradeHeldEnvelopeSuites`, `MaxUpgradeEntitlementEnvelopesPerRun`, `MaxRecoveryEnvelopesPerCall`, `CredentialStoreCallDeadlineMillis`, `FilesystemCallDeadlineMillis`, `IdempotencyStoreCallDeadlineMillis`, `AtRestCipherCallDeadlineMillis`, `ChainReadCallDeadlineMillis`, `UserPresencePromptDeadlineMillis`, `LeaseTtlMillis`, with `ALL` and `try_from_name(name: &str) -> Option<Self>`), typing every admitted JSON key without holding closed-set names as raw text in errors.
//!   - `KeyringCustodySettingsExpectedType` (`Object`, `UnsignedInteger`, `Boolean`, `String`, `StringArray`, with `ALL` and `const fn name(self) -> &'static str`) typing JSON value-shape refusals without raw strings.
//! - Validated owned settings record `KeyringCustodySettings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`):
//!   - Holds private identity, storage, and policy fields: `schema_version: KeyringCustodySettingsSchemaVersion`, `device_role: DeviceRole`, `multi_device_mode: MultiDeviceCustodyMode`, `allow_root_publisher_seed: bool`, `keystore_service_namespace: String`, `blob_store_relative_subdir: String`, `max_custody_blob_bytes: usize`, `max_entitlement_envelopes_per_holder: usize`, `emitted_blob_version: CustodyBlobVersion`, `readable_blob_versions: BTreeSet<CustodyBlobVersion>`, `default_kdf_profile: CustodyKdfProfile`, `allowed_kdf_profiles: BTreeSet<CustodyKdfProfile>`, `default_wrapping_key_protection: WrappingKeyProtectionKind`, `allowed_wrapping_key_protections: BTreeSet<WrappingKeyProtectionKind>`, `default_user_presence_mode: CustodyUserPresenceMode`, and `allowed_user_presence_modes: BTreeSet<CustodyUserPresenceMode>`.
//!   - Holds private upgrade, recovery, and deadline fields: `max_upgrade_held_envelope_suites: usize`, `max_upgrade_entitlement_envelopes_per_run: usize`, `max_recovery_envelopes_per_call: usize`, `credential_store_call_deadline_millis: u64`, `filesystem_call_deadline_millis: u64`, `idempotency_store_call_deadline_millis: u64`, `at_rest_cipher_call_deadline_millis: u64`, `chain_read_call_deadline_millis: u64`, `user_presence_prompt_deadline_millis: u64`, and `lease_ttl_millis: u64`.
//!   - Exposes `KeyringCustodySettings::shipped_defaults() -> Self`, read-only getters matching every field name (`const fn` for `Copy` fields, `&str` for string fields, and `&BTreeSet<_>` for set fields), and `const fn max_inner_call_deadline_millis(&self) -> u64` returning the maximum of the five inner port call deadlines (`credential_store`, `filesystem`, `idempotency_store`, `at_rest_cipher`, and `chain_read`).
//!   - Constructed in production exclusively via `KeyringCustodySettings::shipped_defaults`, `admit_keyring_custody_settings`, or `admit_keyring_custody_settings_bytes`.
//! - Validating four-slot settings admission functions and signature aliases (all parameter/deps structs omitting production `Default`):
//!   - `admit_keyring_custody_settings(deps: &AdmitKeyringCustodySettingsDeps, params: AdmitKeyringCustodySettingsParams, payload: serde_json::Value) -> AdmitKeyringCustodySettingsReturn` (`Result<KeyringCustodySettings, KeyringCustodySettingsError>`, `AdmitKeyringCustodySettingsFn`, fieldless `AdmitKeyringCustodySettingsDeps {}` and `AdmitKeyringCustodySettingsParams {}`).
//!   - `admit_keyring_custody_settings_bytes(deps: &AdmitKeyringCustodySettingsBytesDeps, params: AdmitKeyringCustodySettingsBytesParams, payload: &[u8]) -> AdmitKeyringCustodySettingsReturn` (`Result<KeyringCustodySettings, KeyringCustodySettingsError>`, `AdmitKeyringCustodySettingsBytesFn`, fieldless `AdmitKeyringCustodySettingsBytesDeps {}` and `AdmitKeyringCustodySettingsBytesParams { pub max_document_bytes: usize }` enforcing `MIN_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES..=MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES` ahead of JSON parsing).
//! - Uniquely owned secret-free configuration refusal error `KeyringCustodySettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero raw secret bytes, and zero raw untrusted JSON values, delegating `std::error::Error::source` solely on `CustodyDeclaration(CustodyDeclarationError)`):
//!   - Document-intake and syntax variants: `InvalidMaxDocumentBytesParam { requested_bytes: usize, min_bytes: usize, max_bytes: usize }`, `EmptySettingsDocument`, `SettingsDocumentExceedsMaxBytes { actual_bytes: usize, max_bytes: usize }`, `MalformedJsonSyntax`, `InvalidDocumentRootType { expected: KeyringCustodySettingsExpectedType }`, `UnknownSettingField { field_name_byte_length: usize }`, `UnsupportedSchemaVersion { version: u64 }`, `UnsupportedSchemaVersionName { byte_length: usize }`, and `WrongFieldType { field: KeyringCustodySettingsField, expected: KeyringCustodySettingsExpectedType }`.
//!   - Bound, path, capability-set, and role-confinement variants: `EmptyIdentifierSet { field: KeyringCustodySettingsField }`, `IdentifierSetExceedsMaxEntries { field: KeyringCustodySettingsField, actual_entries: usize, max_entries: usize }`, `InvalidKeystoreServiceNamespace { byte_length: usize }`, `InvalidBlobStoreRelativeSubdir { byte_length: usize }`, `NumericBoundOutOfRange { field: KeyringCustodySettingsField, actual_value: u64, min_value: u64, max_value: u64 }`, `DefaultNotInAllowedSet { field: KeyringCustodySettingsField }`, `ReaderRoleForbidsSingleRootOnlyMode`, `ReaderRoleForbidsRootPublisherSeed`, `LeaseTtlBelowMaxInnerCallDeadline { lease_ttl_millis: u64, max_inner_call_deadline_millis: u64 }`, and `CustodyDeclaration(CustodyDeclarationError)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `#[derive(Default)]` `*Overrides` structs and `build_*` builders for every owned struct and parameter struct: `AdmitKeyringCustodySettingsDepsOverrides` / `build_admit_keyring_custody_settings_deps`, `AdmitKeyringCustodySettingsParamsOverrides` / `build_admit_keyring_custody_settings_params`, `AdmitKeyringCustodySettingsBytesDepsOverrides` / `build_admit_keyring_custody_settings_bytes_deps`, `AdmitKeyringCustodySettingsBytesParamsOverrides` / `build_admit_keyring_custody_settings_bytes_params`, `KeyringCustodySettingsOverrides` / `build_keyring_custody_settings`, and `KeyringCustodySettingsRegressionCaseOverrides` / `build_keyring_custody_settings_regression_case`.
//!   - Standalone function mocks `mock_admit_keyring_custody_settings` and `mock_admit_keyring_custody_settings_bytes` matching `AdmitKeyringCustodySettingsFn` and `AdmitKeyringCustodySettingsBytesFn`.
//!   - Document invalidator `KeyringCustodySettingsDocumentCorruptions` (`#[derive(Default)]`) and `invalidate_keyring_custody_settings_document(corruptions: KeyringCustodySettingsDocumentCorruptions) -> serde_json::Value`.
//!   - Named `proptest` strategy aliases (`KeyringCustodySettingsStrategy`, `KeyringCustodySettingsBytesStrategy`), multi-sample valid settings generator `arb_keyring_custody_settings`, and shrinking malformed-settings byte generator `arb_malformed_keyring_custody_settings_bytes` (composing empty slices, oversized `> DEFAULT_MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES` slices, invalid JSON syntax, non-object JSON roots, unknown fields, unsupported `schema_version`, wrong field types, unknown `custody-port` identifier spellings, empty or oversized allowed sets, unsafe keystore namespaces and traversal subdirs, out-of-range numeric bounds, defaults absent from allowed sets, `Reader` role with `SingleRootOnly` or `allow_root_publisher_seed: true`, and `lease_ttl_millis` below max inner call deadline), plus persisted `KeyringCustodySettingsRegressionCase` replay in unit tests.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/adapter-custody-keyring/fuzz` exercising only the public and `test-support` surface across `admit_keyring_custody_settings_bytes` and `KeyringCustodySettingsSchemaVersion` boundary admissions, seeded from `arb_malformed_keyring_custody_settings_bytes` with reduced failing inputs persisted as `KeyringCustodySettingsRegressionCase` fixtures replayed by the unit tests (`XA-01`).
//!
//! Branches (closed-set `Ord` and `ALL` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `KeyringCustodySettingsSchemaVersion`, `KeyringCustodySettingsField`, and `KeyringCustodySettingsExpectedType` is compared across adjacent pairs and `BTreeSet` insertion. Decision: derived `Ord` ranks every closed-set variant in strictly ascending `ALL` order (and ascending `wire_code` order on `KeyringCustodySettingsSchemaVersion`). Dependency: `Ord::cmp` and `KeyringCustodySettingsSchemaVersion::wire_code`. Outcome: `ALL` and `BTreeSet` iteration orders match identically.
//!
//! Branches (`KeyringCustodySettingsSchemaVersion`, `KeyringCustodySettingsField`, and `KeyringCustodySettingsExpectedType` boundary spellings and wire codes):
//! - `BRANCH-SCHEMA-VERSION-SPELLING-AND-WIRE-CODE`: Condition: any `KeyringCustodySettingsSchemaVersion` variant is queried via `name(self)` or `wire_code(self)`. Decision: exhaustive `match` maps `V1` to `"v1"` and `1_u16`. Dependency: none. Outcome: returns the variant's distinct static spelling or nonzero `u16` wire code.
//! - `BRANCH-SCHEMA-VERSION-ADMIT-KNOWN`: Condition: boundary `wire_code == 1_u16` or `name == "v1"`. Decision: matches declared `V1` wire code or spelling. Dependency: `KeyringCustodySettingsSchemaVersion::wire_code` or `KeyringCustodySettingsSchemaVersion::name`. Outcome: returns `Ok(KeyringCustodySettingsSchemaVersion::V1)`.
//! - `BRANCH-SCHEMA-VERSION-REFUSE-UNKNOWN`: Condition: boundary `wire_code != 1_u16` (including `0_u16`) or `name != "v1"`. Decision: fails closed on unrecognized schema version without coercion. Dependency: `KeyringCustodySettingsSchemaVersion::wire_code` or `KeyringCustodySettingsSchemaVersion::name`. Outcome: returns `Err(KeyringCustodySettingsError::UnsupportedSchemaVersion { version: u64::from(wire_code) })` on unknown wire code or `Err(KeyringCustodySettingsError::UnsupportedSchemaVersionName { byte_length: name.len() })` on unknown spelling.
//! - `BRANCH-SETTINGS-FIELD-SPELLING-AND-ADMIT`: Condition: any `KeyringCustodySettingsField` variant is queried via `name(self)`, or `try_from_name(name)` receives a declared field spelling, or any `KeyringCustodySettingsExpectedType` variant is queried via `name(self)`. Decision: exhaustive `match` maps each variant to its canonical lowercase snake-case `&'static str` spelling and resolves known field spellings back to `Some(KeyringCustodySettingsField)`. Dependency: none. Outcome: returns the distinct static spelling or `Some(field)`.
//! - `BRANCH-SETTINGS-FIELD-REFUSE-UNKNOWN`: Condition: `KeyringCustodySettingsField::try_from_name(name)` receives an unrecognized field spelling. Decision: spelling scan exhausts `KeyringCustodySettingsField::ALL` without a match. Dependency: `KeyringCustodySettingsField::name`. Outcome: returns `None`.
//!
//! Branches (`KeyringCustodySettings::shipped_defaults`, getters, and `max_inner_call_deadline_millis`):
//! - `BRANCH-SHIPPED-DEFAULTS-AND-GETTERS`: Condition: `KeyringCustodySettings::shipped_defaults()` is called and every field getter plus `max_inner_call_deadline_millis(&self)` is inspected. Decision: constructs the canonical `V1` `DeviceRole::Root` `AccountRegistryPairedReaders` configuration from declared constants with `allow_root_publisher_seed == false` and computes the maximum across the five inner port call deadlines (`credential_store`, `filesystem`, `idempotency_store`, `at_rest_cipher`, and `chain_read`). Dependency: none. Outcome: returns a valid `KeyringCustodySettings` whose getters and `max_inner_call_deadline_millis` match the shipped constants and satisfy every admission invariant.
//!
//! Branches (`admit_keyring_custody_settings_bytes`):
//! - `BRANCH-ADMIT-BYTES-INVALID-PARAM-CEILING`: Condition: `params.max_document_bytes < MIN_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES` or `params.max_document_bytes > MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES`. Decision: refuses invalid pre-parse intake ceiling before inspecting untrusted bytes. Dependency: none. Outcome: returns `Err(KeyringCustodySettingsError::InvalidMaxDocumentBytesParam { requested_bytes: params.max_document_bytes, min_bytes: MIN_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES, max_bytes: MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES })`.
//! - `BRANCH-ADMIT-BYTES-EMPTY`: Condition: `params.max_document_bytes` lies within bounds and `payload.is_empty()`. Decision: refuses empty configuration buffer ahead of JSON parsing. Dependency: none. Outcome: returns `Err(KeyringCustodySettingsError::EmptySettingsDocument)`.
//! - `BRANCH-ADMIT-BYTES-EXCEEDS-MAX`: Condition: `params.max_document_bytes` lies within bounds and `payload.len() > params.max_document_bytes`. Decision: enforces bounded intake ahead of `serde_json::from_slice` so oversized untrusted buffers never allocate a parse tree (`XA-01`). Dependency: none. Outcome: returns `Err(KeyringCustodySettingsError::SettingsDocumentExceedsMaxBytes { actual_bytes: payload.len(), max_bytes: params.max_document_bytes })`.
//! - `BRANCH-ADMIT-BYTES-MALFORMED-JSON`: Condition: `1 <= payload.len() <= params.max_document_bytes` and `serde_json::from_slice::<serde_json::Value>(payload)` fails. Decision: refuses syntactically invalid or non-UTF-8 JSON without echoing raw untrusted bytes. Dependency: `serde_json::from_slice`. Outcome: returns `Err(KeyringCustodySettingsError::MalformedJsonSyntax)`.
//! - `BRANCH-ADMIT-BYTES-DELEGATE-VALUE`: Condition: `1 <= payload.len() <= params.max_document_bytes` and `serde_json::from_slice::<serde_json::Value>(payload)` succeeds. Decision: delegates narrowed `serde_json::Value` admission to `admit_keyring_custody_settings`. Dependency: `serde_json::from_slice` and `admit_keyring_custody_settings`. Outcome: returns `AdmitKeyringCustodySettingsReturn` from `admit_keyring_custody_settings`.
//!
//! Branches (`admit_keyring_custody_settings`):
//! - `BRANCH-ADMIT-INVALID-ROOT-TYPE`: Condition: `payload` is not `serde_json::Value::Object`. Decision: refuses non-object JSON roots (null, boolean, number, string, or array) ahead of field parsing. Dependency: none. Outcome: returns `Err(KeyringCustodySettingsError::InvalidDocumentRootType { expected: KeyringCustodySettingsExpectedType::Object })`.
//! - `BRANCH-ADMIT-UNKNOWN-FIELD`: Condition: `payload` is a JSON object containing any key for which `KeyringCustodySettingsField::try_from_name` returns `None`. Decision: fails closed on unrecognized configuration keys without echoing raw key text (`XA-01`, `CR-07`). Dependency: `KeyringCustodySettingsField::try_from_name`. Outcome: returns `Err(KeyringCustodySettingsError::UnknownSettingField { field_name_byte_length })`.
//! - `BRANCH-ADMIT-SCHEMA-VERSION-REFUSAL`: Condition: `schema_version` is present with a non-unsigned-integer JSON type or a value outside `KeyringCustodySettingsSchemaVersion` (`!= 1`). Decision: enforces exact unsigned-integer typing and supported schema version (`V1`). Dependency: `KeyringCustodySettingsSchemaVersion::try_from_wire_code`. Outcome: returns `Err(KeyringCustodySettingsError::WrongFieldType { field: KeyringCustodySettingsField::SchemaVersion, expected: KeyringCustodySettingsExpectedType::UnsignedInteger })` or `Err(KeyringCustodySettingsError::UnsupportedSchemaVersion { version })`.
//! - `BRANCH-ADMIT-WRONG-FIELD-TYPE`: Condition: any known field carries a JSON value whose kind disagrees with its declared type (non-string for identifier/namespace/subdir fields, non-boolean for `allow_root_publisher_seed`, non-unsigned-integer for byte/count/deadline/TTL fields, or non-array / non-string element for allowed-set fields). Decision: refuses type mismatches with zero implicit coercion. Dependency: none. Outcome: returns `Err(KeyringCustodySettingsError::WrongFieldType { field, expected })`.
//! - `BRANCH-ADMIT-IDENTIFIER-SET-BOUNDS-REFUSAL`: Condition: any array-valued policy field (`readable_blob_versions`, `allowed_kdf_profiles`, `allowed_wrapping_key_protections`, `allowed_user_presence_modes`) is empty or has length `> MAX_ALLOWED_IDENTIFIER_SET_ENTRIES`. Decision: refuses empty or oversized identifier arrays ahead of per-element identifier admission. Dependency: none. Outcome: returns `Err(KeyringCustodySettingsError::EmptyIdentifierSet { field })` or `Err(KeyringCustodySettingsError::IdentifierSetExceedsMaxEntries { field, actual_entries, max_entries: MAX_ALLOWED_IDENTIFIER_SET_ENTRIES })`.
//! - `BRANCH-ADMIT-UNKNOWN-CUSTODY-IDENTIFIER`: Condition: any string identifier field (`device_role`, `multi_device_mode`, `emitted_blob_version`, `readable_blob_versions`, `default_kdf_profile`, `allowed_kdf_profiles`, `default_wrapping_key_protection`, `allowed_wrapping_key_protections`, `default_user_presence_mode`, `allowed_user_presence_modes`) carries a spelling refused by `try_from_name` in [`custody_port::declaration`]. Decision: propagates the upstream `CustodyDeclarationError` unchanged (`IW-02`, `IW-05`). Dependency: `DeviceRole::try_from_name`, `MultiDeviceCustodyMode::try_from_name`, `CustodyBlobVersion::try_from_name`, `CustodyKdfProfile::try_from_name`, `WrappingKeyProtectionKind::try_from_name`, and `CustodyUserPresenceMode::try_from_name` from [`custody_port::declaration`]. Outcome: returns `Err(KeyringCustodySettingsError::CustodyDeclaration(error))`.
//! - `BRANCH-ADMIT-INVALID-NAMESPACE-OR-SUBDIR`: Condition: `keystore_service_namespace` is outside `1..=MAX_KEYSTORE_NAMESPACE_BYTES` or contains characters outside `[a-zA-Z0-9._-]`, or `blob_store_relative_subdir` is outside `1..=MAX_BLOB_STORE_SUBDIR_BYTES`, starts with `/`, contains `\`, `:`, NUL, control characters, empty path segments (`//`), `.`, or `..` segments. Decision: enforces holder-scoped safe keystore naming and traversal-free relative blob-store subdirectories (`XA-01`, `IW-04`). Dependency: none. Outcome: returns `Err(KeyringCustodySettingsError::InvalidKeystoreServiceNamespace { byte_length })` or `Err(KeyringCustodySettingsError::InvalidBlobStoreRelativeSubdir { byte_length })`.
//! - `BRANCH-ADMIT-NUMERIC-BOUND-OUT-OF-RANGE`: Condition: any numeric bound (`max_custody_blob_bytes`, `max_entitlement_envelopes_per_holder`, `max_upgrade_held_envelope_suites`, `max_upgrade_entitlement_envelopes_per_run`, `max_recovery_envelopes_per_call`, any of the five inner call deadlines, `user_presence_prompt_deadline_millis`, or `lease_ttl_millis`) falls below its declared minimum or above its declared maximum (or exceeds `usize::MAX` on 32-bit targets for `usize`-typed ceilings). Decision: refuses out-of-bounds operational ceilings and deadlines (`XA-01`, `IW-02`, `IW-04`, `IW-05`). Dependency: `usize::try_from`. Outcome: returns `Err(KeyringCustodySettingsError::NumericBoundOutOfRange { field, actual_value, min_value, max_value })`.
//! - `BRANCH-ADMIT-DEFAULT-NOT-IN-ALLOWED-SET`: Condition: `emitted_blob_version` is absent from `readable_blob_versions`, `default_kdf_profile` is absent from `allowed_kdf_profiles`, `default_wrapping_key_protection` is absent from `allowed_wrapping_key_protections`, or `default_user_presence_mode` is absent from `allowed_user_presence_modes`. Decision: enforces consistency between each active default and its admitted policy set (`IW-02`). Dependency: `BTreeSet::contains`. Outcome: returns `Err(KeyringCustodySettingsError::DefaultNotInAllowedSet { field })`.
//! - `BRANCH-ADMIT-READER-ROLE-CONFINEMENT-REFUSAL`: Condition: `device_role == DeviceRole::Reader` and either `multi_device_mode == MultiDeviceCustodyMode::SingleRootOnly` or `allow_root_publisher_seed == true`. Decision: refuses `SingleRootOnly` topology and `Root`-confined `PublisherDerivationSeed` enablement on a `Reader` device (`IW-04`, `IW-05`). Dependency: none. Outcome: returns `Err(KeyringCustodySettingsError::ReaderRoleForbidsSingleRootOnlyMode)` or `Err(KeyringCustodySettingsError::ReaderRoleForbidsRootPublisherSeed)`.
//! - `BRANCH-ADMIT-LEASE-TTL-BELOW-CALL-DEADLINE`: Condition: `lease_ttl_millis < max_inner_call_deadline_millis` across the five inner port call deadlines (`credential_store`, `filesystem`, `idempotency_store`, `at_rest_cipher`, and `chain_read`). Decision: refuses lease TTL shorter than an inner process-boundary call deadline so in-flight custody mutations cannot outlive their fencing lease. Dependency: `u64::max`. Outcome: returns `Err(KeyringCustodySettingsError::LeaseTtlBelowMaxInnerCallDeadline { lease_ttl_millis, max_inner_call_deadline_millis })`.
//! - `BRANCH-ADMIT-VALID`: Condition: `payload` is a valid JSON object containing only known fields, all present fields satisfy type, identifier, path, numeric-bound, set-membership, role-confinement, and lease-vs-deadline invariants, and any omitted optional field falls back to `KeyringCustodySettings::shipped_defaults()`. Decision: seals the admitted configuration into private fields of `KeyringCustodySettings`. Dependency: `KeyringCustodySettings::shipped_defaults` and [`custody_port::declaration`] identifier admissions. Outcome: returns `Ok(KeyringCustodySettings)`.
//!
//! Branches (`KeyringCustodySettingsError::fmt` and `std::error::Error::source`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `KeyringCustodySettingsError` variant is formatted via `std::fmt::Display`. Decision: exhaustive `match` formats diagnostic text strictly from typed `KeyringCustodySettingsField::name`, `KeyringCustodySettingsExpectedType::name`, numeric bounds, byte lengths, or `CustodyDeclarationError`'s secret-free `Display`, never rendering raw untrusted JSON content or secret material (`CR-07`). Dependency: `KeyringCustodySettingsField::name`, `KeyringCustodySettingsExpectedType::name`, `CustodyDeclarationError::fmt`, and `std::fmt::Formatter::write_fmt`. Outcome: writes secret-free diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE`: Condition: `KeyringCustodySettingsError` is queried via `std::error::Error::source`. Decision: returns `Some(error)` on `CustodyDeclaration(error)` and `None` on every locally owned variant. Dependency: none. Outcome: returns `Option<&(dyn std::error::Error + 'static)>`.

mod admission;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admit_bytes_and_schema;
#[cfg(test)]
mod test_admit_fields_and_invariants;
#[cfg(test)]
mod test_proptest_and_error;
mod types_impl;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock_proptest::*;

use serde_json::Value;

use admission::{apply_setting_field, validate_cross_field_invariants};

/// Admits an untrusted `serde_json::Value` document into validated [`KeyringCustodySettings`], filling omitted optional fields from [`KeyringCustodySettings::shipped_defaults`] (`XA-01`, `IW-02`, `IW-04`, `IW-05`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, IW-02, BRANCH-ADMIT-VALID, BRANCH-ADMIT-UNKNOWN-FIELD
/// // Contract: admit_keyring_custody_settings admits empty JSON objects as shipped_defaults and refuses unknown keys fail-closed.
/// // Arrange: empty JSON object and JSON object carrying an unrecognized key.
/// // Act: invoke admit_keyring_custody_settings on both payloads.
/// // Assert: empty object yields shipped_defaults and unknown key yields UnknownSettingField with its byte length.
/// use adapter_custody_keyring::settings::{
///     AdmitKeyringCustodySettingsDeps, AdmitKeyringCustodySettingsParams, KeyringCustodySettings,
///     KeyringCustodySettingsError, admit_keyring_custody_settings,
/// };
/// use serde_json::json;
///
/// // Arrange
/// let deps = AdmitKeyringCustodySettingsDeps {};
/// let params = AdmitKeyringCustodySettingsParams {};
///
/// // Act
/// let ok = admit_keyring_custody_settings(&deps, params, json!({}));
/// let err = admit_keyring_custody_settings(&deps, params, json!({ "extra_key": 1 }));
///
/// // Assert
/// assert_eq!(ok, Ok(KeyringCustodySettings::shipped_defaults()));
/// assert_eq!(
///     err,
///     Err(KeyringCustodySettingsError::UnknownSettingField {
///         field_name_byte_length: 9,
///     })
/// );
/// ```
pub fn admit_keyring_custody_settings(
    _deps: &AdmitKeyringCustodySettingsDeps,
    _params: AdmitKeyringCustodySettingsParams,
    payload: Value,
) -> AdmitKeyringCustodySettingsReturn {
    let Value::Object(map) = payload else {
        return Err(KeyringCustodySettingsError::InvalidDocumentRootType {
            expected: KeyringCustodySettingsExpectedType::Object,
        });
    };

    let mut settings = KeyringCustodySettings::shipped_defaults();
    for (key, value) in &map {
        let Some(field) = KeyringCustodySettingsField::try_from_name(key) else {
            return Err(KeyringCustodySettingsError::UnknownSettingField {
                field_name_byte_length: key.len(),
            });
        };
        apply_setting_field(&mut settings, field, value)?;
    }

    validate_cross_field_invariants(&settings)?;
    Ok(settings)
}

/// Admits a bounded raw UTF-8 JSON byte slice into validated [`KeyringCustodySettings`], enforcing `params.max_document_bytes` ahead of JSON parsing (`XA-01`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, CR-07, BRANCH-ADMIT-BYTES-EMPTY, BRANCH-ADMIT-BYTES-DELEGATE-VALUE
/// // Contract: admit_keyring_custody_settings_bytes refuses empty byte slices ahead of parsing and delegates valid JSON bytes to admit_keyring_custody_settings.
/// // Arrange: default max_document_bytes params, empty slice, and "{}" slice.
/// // Act: invoke admit_keyring_custody_settings_bytes on both slices.
/// // Assert: empty slice returns EmptySettingsDocument and "{}" returns shipped_defaults.
/// use adapter_custody_keyring::settings::{
///     AdmitKeyringCustodySettingsBytesDeps, AdmitKeyringCustodySettingsBytesParams,
///     DEFAULT_MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES, KeyringCustodySettings,
///     KeyringCustodySettingsError, admit_keyring_custody_settings_bytes,
/// };
///
/// // Arrange
/// let deps = AdmitKeyringCustodySettingsBytesDeps {};
/// let params = AdmitKeyringCustodySettingsBytesParams {
///     max_document_bytes: DEFAULT_MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES,
/// };
///
/// // Act
/// let empty = admit_keyring_custody_settings_bytes(&deps, params, b"");
/// let admitted = admit_keyring_custody_settings_bytes(&deps, params, b"{}");
///
/// // Assert
/// assert_eq!(empty, Err(KeyringCustodySettingsError::EmptySettingsDocument));
/// assert_eq!(admitted, Ok(KeyringCustodySettings::shipped_defaults()));
/// ```
pub fn admit_keyring_custody_settings_bytes(
    _deps: &AdmitKeyringCustodySettingsBytesDeps,
    params: AdmitKeyringCustodySettingsBytesParams,
    payload: &[u8],
) -> AdmitKeyringCustodySettingsReturn {
    if params.max_document_bytes < MIN_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES
        || params.max_document_bytes > MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES
    {
        return Err(KeyringCustodySettingsError::InvalidMaxDocumentBytesParam {
            requested_bytes: params.max_document_bytes,
            min_bytes: MIN_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES,
            max_bytes: MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES,
        });
    }
    if payload.is_empty() {
        return Err(KeyringCustodySettingsError::EmptySettingsDocument);
    }
    if payload.len() > params.max_document_bytes {
        return Err(
            KeyringCustodySettingsError::SettingsDocumentExceedsMaxBytes {
                actual_bytes: payload.len(),
                max_bytes: params.max_document_bytes,
            },
        );
    }

    let Ok(value) = serde_json::from_slice::<Value>(payload) else {
        return Err(KeyringCustodySettingsError::MalformedJsonSyntax);
    };

    admit_keyring_custody_settings(
        &AdmitKeyringCustodySettingsDeps {},
        AdmitKeyringCustodySettingsParams {},
        value,
    )
}
