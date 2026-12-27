//! Upstream registry URL, tarball ceiling, `IngestCallBudget` deadline and retry bounds, and attestation-scheme policy settings admission for `adapter-ingest-npm` over [`ingest_port::declaration`] and [`package_host_port::declaration`].
//!
//! This pre-fold configuration-intake folder owns the additive-versioned JSON settings admission boundary for `adapter-ingest-npm`, narrowing untrusted raw bytes or `serde_json::Value` documents under explicit pre-parse size, field-count, and depth ceilings (`XA-01`), validating the canonical HTTPS upstream registry host (`FF-01`), enforcing upstream tarball byte ceilings and `IngestCallBudget` deadline/retry/backoff bounds (`FF-01`), and binding the `IngestAttestationSchemePolicy` (`PC-02`, `LC08`, `S30`) into a distinct pre-fold configuration refusal separate from runtime `IngestError` and `IngestDeclarationError`.
//!
//! Requirements:
//! - `XA-01`
//! - `FF-01`
//! - `PC-02`
//! - `LC08`
//! - `S30`
//!
//! Architectural surface and owned types:
//! - Pre-parse ceilings and declared operational defaults:
//!   - `MAX_NPM_INGEST_SETTINGS_JSON_BYTES` (`4_096`, `4 KiB` pre-parse JSON byte ceiling enforced ahead of UTF-8 and JSON parsing so untrusted configuration buffers cannot trigger unbounded allocation; a flat `7`-field JSON document carrying a `<= 256`-byte canonical HTTPS host fits under `1 KiB`, leaving headroom for formatted JSON without permitting unbounded input, `XA-01`).
//!   - `MAX_NPM_INGEST_SETTINGS_JSON_FIELDS` (`7`, exact closed key count matching `NpmIngestSettingsField::ALL.len()`, refusing oversized objects and unrecognized keys fail-closed, `XA-01`).
//!   - `MAX_NPM_INGEST_SETTINGS_JSON_DEPTH` (`2`, root JSON object plus scalar leaf values with zero nested objects or arrays permitted, `XA-01`).
//!   - `DEFAULT_UPSTREAM_REGISTRY_URL` (`"https://registry.npmjs.org"`, canonical npm HTTPS registry host admitted through `CanonicalRegistryHost::try_new` from [`package_host_port::declaration`], `FF-01`, `XA-01`).
//!   - `DEFAULT_TARBALL_CEILING_BYTES` (`MAX_UPSTREAM_TARBALL_CEILING_BYTES` `524_288`, `512 KiB` default upstream tarball byte ceiling within `MIN_UPSTREAM_TARBALL_CEILING_BYTES..=MAX_UPSTREAM_TARBALL_CEILING_BYTES` from [`ingest_port::declaration`], `FF-01`).
//!   - `DEFAULT_INGEST_DEADLINE_MILLIS` (`15_000`, `15 s` default per-call deadline within `MIN_INGEST_DEADLINE_MILLIS..=MAX_INGEST_DEADLINE_MILLIS` `100..=120_000` from [`ingest_port::declaration`], accommodating WebPKI TLS 1.3 handshake and up to `512 KiB` tarball transfer without stalling foreground npm installs, `FF-01`).
//!   - `DEFAULT_INGEST_MAX_RETRY_ATTEMPTS` (`3`, total attempts including the initial try within `1..=MAX_INGEST_RETRY_ATTEMPTS` `1..=5` from [`ingest_port::declaration`], bounding retry amplification on transient upstream failures, `FF-01`).
//!   - `DEFAULT_INGEST_BASE_RETRY_BACKOFF_MILLIS` (`250`, `250 ms` base exponential retry backoff within `MIN_INGEST_RETRY_BACKOFF_MILLIS..=MAX_INGEST_RETRY_BACKOFF_MILLIS` `25..=30_000` and `<= DEFAULT_INGEST_DEADLINE_MILLIS` from [`ingest_port::declaration`], `FF-01`).
//!   - `DEFAULT_ATTESTATION_SCHEME_POLICY` (`IngestAttestationSchemePolicy::EcdsaP256OrP384` from [`ingest_port::declaration`], admitting `ECDSA P-256` on `Base` `RIP-7212` and `{ECDSA P-256, ECDSA P-384}` on `Chain_PQ` `0x0B` while refusing protocol-owned handshake/anchor schemes; callers restricting verification strictly to `P-256` configure `"ecdsa_p256_only"`, `PC-02`, `LC08`, `S30`).
//! - Closed settings-schema and field identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<<Identifier>, NpmIngestSettingsError>`, delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (`TryFrom<u8>`):
//!   - `NpmIngestSettingsDomain` (`NpmIngestSettingsDomainAdmissionReturn`; `Domain`, `SchemaVersion`, `SettingsField`, spellings `"domain"`, `"schema_version"`, `"settings_field"`, wire codes `1_u8..=3_u8`) typing unknown-spelling and unknown-wire-code refusals without storing closed-set domain names as raw text.
//!   - `NpmIngestSettingsSchemaVersion` (`NpmIngestSettingsSchemaVersionAdmissionReturn`; `V1`, spelling `"v1"`, wire code `1_u8`) identifying the admitted additive configuration-document schema version (`XA-01`).
//!   - `NpmIngestSettingsField` (`NpmIngestSettingsFieldAdmissionReturn`; `SchemaVersion`, `UpstreamRegistryUrl`, `TarballCeilingBytes`, `DeadlineMillis`, `MaxRetryAttempts`, `BaseRetryBackoffMillis`, `AttestationSchemePolicy`, spellings `"schema_version"`, `"upstream_registry_url"`, `"tarball_ceiling_bytes"`, `"deadline_millis"`, `"max_retry_attempts"`, `"base_retry_backoff_millis"`, `"attestation_scheme_policy"`, wire codes `1_u8..=7_u8`) enumerating every admitted JSON object key so extra or misspelled keys fail closed (`XA-01`).
//! - Validated settings value object `NpmIngestSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Holds private validated fields `(schema_version: NpmIngestSettingsSchemaVersion, upstream_registry_url: CanonicalRegistryHost, tarball_ceiling: UpstreamTarballSizeCeiling, call_budget: IngestCallBudget, attestation_scheme_policy: IngestAttestationSchemePolicy)` over [`package_host_port::declaration`] and [`ingest_port::declaration`].
//!   - Constructed from typed validated parts via `NpmIngestSettings::try_new(params: NpmIngestSettingsConstructorParams) -> NpmIngestSettingsReturn` (`NpmIngestSettingsConstructorParams { pub schema_version: NpmIngestSettingsSchemaVersion, pub upstream_registry_url: CanonicalRegistryHost, pub tarball_ceiling: UpstreamTarballSizeCeiling, pub call_budget: IngestCallBudget, pub attestation_scheme_policy: IngestAttestationSchemePolicy }`, `Result<NpmIngestSettings, NpmIngestSettingsError>`) and from declared `V1` defaults via infallible `NpmIngestSettings::defaults() -> Self`.
//!   - Exposes `const fn schema_version(&self) -> NpmIngestSettingsSchemaVersion`, `fn upstream_registry_url(&self) -> &CanonicalRegistryHost`, `const fn tarball_ceiling(&self) -> UpstreamTarballSizeCeiling`, `const fn call_budget(&self) -> IngestCallBudget`, and `const fn attestation_scheme_policy(&self) -> IngestAttestationSchemePolicy`.
//! - Standalone four-slot pre-fold settings admission function:
//!   - `admit_npm_ingest_settings(deps: &NpmIngestSettingsAdmissionDeps, params: NpmIngestSettingsAdmissionParams, payload: NpmIngestSettingsDocumentPayload) -> NpmIngestSettingsReturn`
//!   - `NpmIngestSettingsAdmissionDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero external IO or process handles because pre-fold settings admission is pure and deterministic).
//!   - `NpmIngestSettingsAdmissionParams { pub max_json_bytes: usize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, bounded to `1..=MAX_NPM_INGEST_SETTINGS_JSON_BYTES`).
//!   - `NpmIngestSettingsDocumentPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; `JsonValue { pub document: serde_json::Value }`, `RawJsonBytes { pub raw_bytes: Vec<u8> }`) admitting either a pre-parsed `serde_json::Value` from plan intake or untrusted raw JSON bytes enforced against `params.max_json_bytes` before parsing (`XA-01`).
//! - Distinct secret-free uniquely owned thread-safe pre-fold configuration refusal `NpmIngestSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes, separate from runtime `IngestError` and `IngestDeclarationError`):
//!   - `IngestDeclaration(IngestDeclarationError)` and `PackageHostDeclaration(PackageHostDeclarationError)` (each surfaced unchanged via `Error::source`).
//!   - `UnknownIdentifierName { domain: NpmIngestSettingsDomain, unrecognized_name: String }`, `UnknownWireCode { domain: NpmIngestSettingsDomain, wire_code: u8 }`, `InvalidPreParseCeiling { attempted_bytes: usize, max_bytes: usize }`, `EmptySettingsDocument`, `SettingsDocumentExceedsPreParseCeiling { actual_bytes: usize, ceiling_bytes: usize }`, `MalformedSettingsJson { byte_length: usize }`, `SettingsDocumentNotObject`, `TooManySettingsFields { actual_count: usize, max_count: usize }`, `NestedSettingsValueForbidden { field: NpmIngestSettingsField }`, `UnknownSettingField { field_name: String }`, `MissingRequiredField { field: NpmIngestSettingsField }`, `InvalidFieldType { field: NpmIngestSettingsField }`, `FieldIntegerOutOfRange { field: NpmIngestSettingsField }`, and `UnsupportedSchemaVersion { version_name: String }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders (`NpmIngestSettingsOverrides`, `build_npm_ingest_settings`, `NpmIngestSettingsConstructorParamsOverrides`, `build_npm_ingest_settings_constructor_params`, `NpmIngestSettingsAdmissionParamsOverrides`, `build_npm_ingest_settings_admission_params`, `build_valid_npm_ingest_settings_json_value`, `build_valid_npm_ingest_settings_json_bytes`).
//!   - Multi-sample deterministic seeded `proptest` valid-settings generators (`arb_valid_npm_ingest_settings_document`, `build_valid_npm_ingest_settings_samples`) and shrinking malformed-settings generators (`arb_malformed_npm_ingest_settings_bytes`, `arb_malformed_npm_ingest_settings_value`) covering empty/over-ceiling raw inputs, malformed JSON, non-object roots, unknown/extra keys, nested objects/arrays, missing or unsupported `schema_version`, wrong JSON types, negative/overflowing integers, non-HTTPS/loopback/IPv4/port-bearing URLs, out-of-bounds tarball ceilings, invalid `IngestCallBudget` tuples, and disallowed attestation scheme policies.
//!   - Persisted `NpmIngestSettingsRegressionCase` fixtures replayed by the folder's unit tests.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/adapter-ingest-npm/fuzz` exercising only the public and `test-support` surface across `admit_npm_ingest_settings` (`RawJsonBytes` and parsed `JsonValue`) and closed identifier `try_from_name` / `try_from_wire_code` admissions, seeded from `arb_malformed_npm_ingest_settings_bytes`, with reduced failing inputs persisted as `NpmIngestSettingsRegressionCase` fixtures replayed by unit tests (`XA-01`, `FF-01`, `PC-02`, `LC08`, `S30`).
//!
//! Branches (canonical closed-set ordering across all settings identifiers):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members across `NpmIngestSettingsDomain`, `NpmIngestSettingsSchemaVersion`, and `NpmIngestSettingsField` are compared via `PartialOrd`/`Ord` or inserted into `BTreeSet`.
//!   Decision: derived `Ord` ranks every closed set in strictly ascending declaration and `wire_code` order matching its `ALL` slice.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending nonzero `wire_code` values.
//!
//! Branches (closed-set identifier `name`, `try_from_name`, `wire_code`, and `try_from_wire_code`):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any `NpmIngestSettingsDomain`, `NpmIngestSettingsSchemaVersion`, or `NpmIngestSettingsField` variant is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling or nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target closed identifier's `ALL` slice.
//!   Decision: total comparison over `ALL` selects the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target closed identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(NpmIngestSettingsError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target closed identifier's `ALL` slice.
//!   Decision: exhaustive `match` maps `wire_code` to its owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target closed identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: wire-code check refuses unrecognized code fail-closed.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(NpmIngestSettingsError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`NpmIngestSettings::try_new`, `NpmIngestSettings::defaults`, and projections):
//! - `BRANCH-SETTINGS-CONSTRUCT-AND-PROJECT`: Condition: `NpmIngestSettings::try_new` receives validated `(schema_version, upstream_registry_url, tarball_ceiling, call_budget, attestation_scheme_policy)` or `NpmIngestSettings::defaults` constructs the declared `V1` defaults.
//!   Decision: seals the validated typed fields into `NpmIngestSettings` (constructing `CanonicalRegistryHost`, `UpstreamTarballSizeCeiling`, and `IngestCallBudget` from declared constants in `defaults()`) and exposes read-only projections `schema_version`, `upstream_registry_url`, `tarball_ceiling`, `call_budget`, and `attestation_scheme_policy` (`FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `CanonicalRegistryHost::try_new` from [`package_host_port::declaration`], `UpstreamTarballSizeCeiling::try_new` and `IngestCallBudget::try_new` from [`ingest_port::declaration`].
//!   Outcome: returns `Ok(NpmIngestSettings)` from `try_new`, `NpmIngestSettings` directly from `defaults`, and the sealed field values from projections.
//!
//! Branches (`admit_npm_ingest_settings`):
//! - `BRANCH-ADMIT-PRE-PARSE-CEILING-INVALID`: Condition: `params.max_json_bytes == 0` or `params.max_json_bytes > MAX_NPM_INGEST_SETTINGS_JSON_BYTES` (`4_096`).
//!   Decision: refuses misconfigured pre-parse byte bound ahead of payload inspection (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(NpmIngestSettingsError::InvalidPreParseCeiling { attempted_bytes: params.max_json_bytes, max_bytes: MAX_NPM_INGEST_SETTINGS_JSON_BYTES })`.
//! - `BRANCH-ADMIT-RAW-BYTES-EMPTY-OVER-CEILING-OR-MALFORMED`: Condition: `params.max_json_bytes` is valid and `payload` is `RawJsonBytes { raw_bytes }` where `raw_bytes.is_empty()`, `raw_bytes.len() > params.max_json_bytes`, or `serde_json::from_slice::<serde_json::Value>(&raw_bytes)` fails.
//!   Decision: refuses empty, oversized, or syntactically invalid raw JSON bytes ahead of schema inspection (`XA-01`).
//!   Dependency: `serde_json::from_slice`.
//!   Outcome: returns `Err(NpmIngestSettingsError::EmptySettingsDocument)`, `Err(NpmIngestSettingsError::SettingsDocumentExceedsPreParseCeiling { actual_bytes: raw_bytes.len(), ceiling_bytes: params.max_json_bytes })`, or `Err(NpmIngestSettingsError::MalformedSettingsJson { byte_length: raw_bytes.len() })`.
//! - `BRANCH-ADMIT-ROOT-STRUCTURE-OR-UNKNOWN-FIELD-REFUSAL`: Condition: the admitted `serde_json::Value` is not a JSON object, has `map.len() > MAX_NPM_INGEST_SETTINGS_JSON_FIELDS` (`7`), contains a key failing `NpmIngestSettingsField::try_from_name`, or carries a JSON object or array value on any recognized field (violating `MAX_NPM_INGEST_SETTINGS_JSON_DEPTH` `2`).
//!   Decision: enforces flat closed-key JSON object shape and fails closed on extra, misspelled, or nested fields (`XA-01`).
//!   Dependency: `NpmIngestSettingsField::try_from_name`.
//!   Outcome: returns `Err(NpmIngestSettingsError::SettingsDocumentNotObject)`, `Err(NpmIngestSettingsError::TooManySettingsFields { actual_count, max_count: MAX_NPM_INGEST_SETTINGS_JSON_FIELDS })`, `Err(NpmIngestSettingsError::UnknownSettingField { field_name })`, or `Err(NpmIngestSettingsError::NestedSettingsValueForbidden { field })`.
//! - `BRANCH-ADMIT-SCHEMA-VERSION-REFUSAL`: Condition: root structure and keys pass validation, and `"schema_version"` is absent, is not a JSON string, or fails `NpmIngestSettingsSchemaVersion::try_from_name`.
//!   Decision: requires an explicit admitted configuration schema version (`"v1"`) and refuses missing, mistyped, or unsupported versions (`XA-01`).
//!   Dependency: `NpmIngestSettingsSchemaVersion::try_from_name`.
//!   Outcome: returns `Err(NpmIngestSettingsError::MissingRequiredField { field: NpmIngestSettingsField::SchemaVersion })`, `Err(NpmIngestSettingsError::InvalidFieldType { field: NpmIngestSettingsField::SchemaVersion })`, or `Err(NpmIngestSettingsError::UnsupportedSchemaVersion { version_name })`.
//! - `BRANCH-ADMIT-FIELD-TYPE-OR-INTEGER-RANGE-REFUSAL`: Condition: `"schema_version"` is admitted as `V1`, and any present optional field carries a non-matching JSON scalar type (`upstream_registry_url` or `attestation_scheme_policy` not a string; `tarball_ceiling_bytes`, `deadline_millis`, `max_retry_attempts`, or `base_retry_backoff_millis` not a non-negative integer) or an unsigned integer exceeding its target Rust width (`u32::try_from` for `tarball_ceiling_bytes`, `u8::try_from` for `max_retry_attempts`).
//!   Decision: refuses mistyped or width-overflowing JSON scalar values ahead of domain constructor validation (`XA-01`).
//!   Dependency: `u32::try_from`, `u8::try_from`.
//!   Outcome: returns `Err(NpmIngestSettingsError::InvalidFieldType { field })` or `Err(NpmIngestSettingsError::FieldIntegerOutOfRange { field })`.
//! - `BRANCH-ADMIT-DOMAIN-VALIDATION-REFUSAL`: Condition: all present JSON fields have valid scalar types and integer widths, and `CanonicalRegistryHost::try_new` (from [`package_host_port::declaration`]), `UpstreamTarballSizeCeiling::try_new`, `IngestCallBudget::try_new`, or `IngestAttestationSchemePolicy::try_from_name` (from [`ingest_port::declaration`]) refuses its value (including non-HTTPS, loopback, IPv4, or port-bearing upstream URLs, out-of-bounds tarball ceilings, invalid deadline/retry/backoff tuples, or disallowed attestation scheme policies).
//!   Decision: delegates domain boundary validation to [`package_host_port::declaration`] and [`ingest_port::declaration`] and wraps the dependency refusal unchanged inside `NpmIngestSettingsError` (`XA-01`, `FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `CanonicalRegistryHost::try_new` from [`package_host_port::declaration`], `UpstreamTarballSizeCeiling::try_new`, `IngestCallBudget::try_new`, `IngestAttestationSchemePolicy::try_from_name` from [`ingest_port::declaration`].
//!   Outcome: returns `Err(NpmIngestSettingsError::PackageHostDeclaration(error))` or `Err(NpmIngestSettingsError::IngestDeclaration(error))`.
//! - `BRANCH-ADMIT-SETTINGS-VALID`: Condition: `params.max_json_bytes`, raw-byte ceiling (when `RawJsonBytes`), flat closed-key JSON object shape, `schema_version == "v1"`, and all present or defaulted `upstream_registry_url`, `tarball_ceiling_bytes`, `deadline_millis`, `max_retry_attempts`, `base_retry_backoff_millis`, and `attestation_scheme_policy` fields pass domain validation.
//!   Decision: substitutes declared `DEFAULT_*` values for omitted optional operational fields and seals the validated configuration via `NpmIngestSettings::try_new` (`XA-01`, `FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `CanonicalRegistryHost::try_new` from [`package_host_port::declaration`], `UpstreamTarballSizeCeiling::try_new`, `IngestCallBudget::try_new`, `IngestAttestationSchemePolicy::try_from_name` from [`ingest_port::declaration`], `NpmIngestSettings::try_new`.
//!   Outcome: returns `Ok(NpmIngestSettings)`.
//!
//! Branches (`NpmIngestSettingsError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `NpmIngestSettingsError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical identifier/field spellings, wire codes, byte counts, field counts, or inner `IngestDeclarationError` / `PackageHostDeclarationError` messages with zero raw secret bytes.
//!   Dependency: `NpmIngestSettingsDomain::name`, `NpmIngestSettingsField::name`, `IngestDeclarationError::fmt` from [`ingest_port::declaration`], `PackageHostDeclarationError::fmt` from [`package_host_port::declaration`].
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE`: Condition: `self` is `IngestDeclaration(inner)` or `PackageHostDeclaration(inner)`.
//!   Decision: exhaustive `match` surfaces the carried dependency error reference unchanged as `std::error::Error::source`.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-ERROR-SOURCE-NONE`: Condition: `self` is any local identifier, pre-parse ceiling, JSON structure, schema-version, or field-type variant of `NpmIngestSettingsError`.
//!   Decision: exhaustive `match` reports zero underlying callee error source.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` builders and `proptest` generators):
//! - `BRANCH-PROPTEST-VALID-AND-MALFORMED-SETTINGS-GENERATORS`: Condition: caller requests valid seeded `proptest` settings documents (`arb_valid_npm_ingest_settings_document`, `build_valid_npm_ingest_settings_samples`) or shrinking malformed settings inputs (`arb_malformed_npm_ingest_settings_bytes`, `arb_malformed_npm_ingest_settings_value`).
//!   Decision: generates valid `V1` documents across omitted-default and explicit-field combinations admitted by `admit_npm_ingest_settings`, and generates shrinking malformed byte and JSON inputs spanning every pre-parse, schema, field-type, URL, ceiling, budget, and attestation-policy refusal branch (`XA-01`, `FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `admit_npm_ingest_settings`.
//!   Outcome: returns `BoxedStrategy` or `Vec` of valid admitted documents or shrinking malformed inputs refused by `admit_npm_ingest_settings`.
