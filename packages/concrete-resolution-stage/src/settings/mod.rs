//! Untrusted JSON configuration admission for `concrete-resolution-stage` (`ResolutionStageIdentifier::HedgedResolution`) covering hedge delay, bounded grant-wait budget, active health-probe deadline and components, grant request batch size and `CAIP-2` namespace, `SET_MATCH` prefetch concurrency and deferral flags, outage packument version ceiling, and `DefaultHedged` versus `CacheOnly` policy (`+ fuzz/fuzz_targets/settings.rs`).
//!
//! Cross-references:
//! - Shared products: [`boundary_wrappers::secret_wrapper`], [`protocol_products::intent_and_voucher_forms`]
//! - Owning family port: [`resolution_stage_port::declaration`]
//!
//! This leaf configuration-admission folder sits inside `concrete-resolution-stage` (an in-process write-path irreversible application plan-stage concrete carrying zero sibling-concrete dependencies, zero peer-stage dependencies, and zero `tracing` or `telemetry-capture` dependencies; it measures, stores, and reports zero durations).
//! It narrows untrusted external JSON bytes and `serde_json::Value` documents at the pre-fold configuration boundary under explicit pre-parse byte ceilings, pre-decode JSON depth and field-count ceilings, strict schema-version validation, strict unknown-field refusal, and mode-scoped policy validation, delegating operational policy invariants directly to [`resolution_stage_port::declaration`], `CAIP-2` namespace admission to [`protocol_products::intent_and_voucher_forms`], and secret-custody classification to [`boundary_wrappers::secret_wrapper`] while carrying zero secret material (`SecretWrapper` is never stored or emitted in settings).
//!
//! Requirements:
//! - `XA-01`
//! - `PR-03`
//! - `PR-09`
//! - `PR-10`
//! - `PR-11`
//! - `LC-12`
//! - `SI-13`
//! - `SI-20`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants, zero production `Default` trait implementations, checked integer arithmetic on every production length/count/depth calculation, and zero wildcard match arms over closed sets):
//! - Schema-version, pre-decode untrusted JSON intake ceiling, upstream bound, and shipped operational default constants:
//!   - `SETTINGS_SCHEMA_VERSION_V1: u16 = 1_u16` identifying the single admitted configuration document schema version; any other version fails closed as a pre-fold configuration refusal.
//!   - Pre-parse and pre-decode untrusted JSON intake ceilings (`XA-01`):
//!     - `MAX_SETTINGS_JSON_BYTES: usize = 16_384_usize` (sixteen KiB pre-parse byte ceiling refusing empty or oversized external settings byte buffers before invoking `serde_json::from_slice`, accommodating a full JSON settings document with headroom while preventing unbounded allocation).
//!     - `MAX_SETTINGS_JSON_DEPTH: usize = 4_usize` (pre-decode JSON nesting depth ceiling checked across `serde_json::Value` before field extraction: root object at depth one, `required_health_probe_components` array at depth two, scalar elements at depth three, with one level of headroom while refusing pathological nesting).
//!     - `MAX_SETTINGS_JSON_FIELDS: usize = 32_usize` (pre-decode top-level JSON object member ceiling refusing adversarial key-flooded documents before per-field admission).
//!     - `MAX_SETTINGS_STRING_BYTES: usize = 64_usize` (pre-admission string field byte ceiling applied to `operating_mode`, `caip2_namespace`, and each `required_health_probe_components` element ahead of identifier spelling lookup).
//!   - Upstream operational bounds reused verbatim from [`resolution_stage_port::declaration`]:
//!     - Hedge delay: `MIN_HEDGE_DELAY_MILLIS` (`1_u64`) to `MAX_HEDGE_DELAY_MILLIS` (`30_000_u64`) (`PR-03`).
//!     - Bounded grant-wait budget: `MIN_GRANT_WAIT_BUDGET_MILLIS` (`1_u64`) to `MAX_GRANT_WAIT_BUDGET_MILLIS` (`300_000_u64`) (`PR-03`).
//!     - Active health-probe deadline: `MIN_HEALTH_PROBE_DEADLINE_MILLIS` (`1_u64`) to `MAX_HEALTH_PROBE_DEADLINE_MILLIS` (`30_000_u64`) (`SI-13`).
//!     - Grant request batch size: `MIN_GRANT_REQUEST_BATCH_SIZE` (`1_u16`) to `MAX_GRANT_REQUEST_BATCH_SIZE` (`256_u16`) (`PR-10`, `LC-12`).
//!     - Prefetch concurrency: `MIN_PREFETCH_CONCURRENCY` (`1_u16`) to `MAX_PREFETCH_CONCURRENCY` (`16_u16`) (`PR-11`).
//!     - Outage packument version ceiling: `MIN_OUTAGE_PACKUMENT_VERSIONS: u16 = 1_u16` to `MAX_OUTAGE_PACKUMENT_VERSIONS` (`1_024_u16`) (`PR-09`).
//!   - Shipped operational defaults applied strictly when optional JSON fields are omitted (exposed as explicit `pub const` values with zero production `Default` trait implementation):
//!     - `DEFAULT_OPERATING_MODE: ResolutionOperatingMode = ResolutionOperatingMode::DefaultHedged` (`SI-20` defaults to full hedged resolution; `CacheOnly` is explicit opt-in).
//!     - `DEFAULT_HEDGE_DELAY_MILLIS: u64 = 150_u64` (keeps local CAS and held-credential fast paths ahead of parallel swarm/ingest hedging without adding perceptible latency past registry parity, `PR-03`).
//!     - `DEFAULT_BOUNDED_GRANT_WAIT_MILLIS: u64 = 15_000_u64` (bounds swarm grant-acquisition waiting during `IngestSource` outage to fifteen seconds, `PR-03`).
//!     - `DEFAULT_HEALTH_PROBE_DEADLINE_MILLIS: u64 = 5_000_u64` (bounds active end-to-end readiness probing to five seconds, `SI-13`).
//!     - `DEFAULT_GRANT_REQUEST_BATCH_SIZE: u16 = 256_u16` (matches `MAX_GRANT_REQUEST_BATCH_SIZE` so a typical install closure submits in one sponsored `PR-10`/`LC-12` batch).
//!     - `DEFAULT_CAIP2_NAMESPACE: Caip2ChainNamespace = Caip2ChainNamespace::Eip155` (targets Stage-1 `Base` `eip155` from [`protocol_products::intent_and_voucher_forms`]; `Caip2ChainNamespace::ChainPq` is also admitted).
//!     - `DEFAULT_PREFETCH_CONCURRENCY: u16 = 4_u16` (bounds background `PR-11` ciphertext and sidecar fetching without starving foreground installs).
//!     - `DEFAULT_DEFER_PREFETCH_ON_METERED_NETWORK: bool = true` and `DEFAULT_DEFER_PREFETCH_ON_BATTERY_POWER: bool = true` (conserves metered bandwidth and battery power by default under `PR-11`).
//!     - `DEFAULT_OUTAGE_PACKUMENT_MAX_VERSIONS: u16 = 1_024_u16` (matches `MAX_OUTAGE_PACKUMENT_VERSIONS` for `PR-09` outage packument synthesis).
//!     - `DEFAULT_AUTOMATIC_GRANT_REQUESTS_CONSENTED: bool = true`, `DEFAULT_CIPHERTEXT_PREFETCH_CONSENTED: bool = true`, and `DEFAULT_FIRST_RUN_DOUBLING_DISCLOSED: bool = true` in `DefaultHedged` (in `CacheOnly`, all three default to `false` to satisfy `SI-20` zero-traffic isolation).
//!     - When `required_health_probe_components` is omitted in JSON, admission populates all components admitted by `operating_mode` (`[PlaintextCas, IngestEndpoint]` in `CacheOnly`; all seven `HealthProbeComponent::ALL` in `DefaultHedged`; `SI-13`, `SI-20`).
//! - Closed owned identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and distinct nonzero `wire_code` (`1_u8..=N_u8`, reserving `0_u8` so zero-initialized memory never aliases a valid variant), total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning its named `*AdmissionReturn` (`Result<Self, ResolutionSettingsError>`):
//!   - `ResolutionSettingsDomain` (`ResolutionSettingsDomainAdmissionReturn`; `Domain`, `Field`, `JsonValueKind`, spellings `"domain"`, `"field"`, `"json_value_kind"`, wire codes `1_u8..=3_u8`) typing unknown-name and unknown-wire-code refusals without storing closed-set names as text.
//!   - `ResolutionSettingsField` (`ResolutionSettingsFieldAdmissionReturn`; `SchemaVersion`, `OperatingMode`, `AutomaticGrantRequestsConsented`, `CiphertextPrefetchConsented`, `FirstRunDoublingDisclosed`, `HedgeDelayMillis`, `BoundedGrantWaitMillis`, `HealthProbeDeadlineMillis`, `RequiredHealthProbeComponents`, `GrantRequestBatchSize`, `Caip2Namespace`, `PrefetchConcurrency`, `DeferPrefetchOnMeteredNetwork`, `DeferPrefetchOnBatteryPower`, `OutagePackumentMaxVersions`, spellings `"schema_version"` through `"outage_packument_max_versions"`, wire codes `1_u8..=15_u8`) typing every admitted JSON key and field-level refusal without storing key names as text.
//!   - `ExpectedJsonValueKind` (`ExpectedJsonValueKindAdmissionReturn`; `Object`, `UnsignedInteger`, `Boolean`, `Text`, `StringArray`, spellings `"object"`, `"unsigned_integer"`, `"boolean"`, `"text"`, `"string_array"`, wire codes `1_u8..=5_u8`) typing JSON value-kind mismatch refusals without storing type names as text.
//! - Typed constructor parameter structs (`Clone`, `Debug`, `PartialEq`, `Eq`, zero production `Default` trait implementation):
//!   - `GrantBatchSettingsInput { pub max_batch_size: u16, pub caip2_namespace: Caip2ChainNamespace }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), carrying `DefaultHedged`-only grant-request batch settings projected into `ResolutionGrantRequestBatchPolicy` with `require_zero_price_on_base` derived deterministically as `caip2_namespace == Caip2ChainNamespace::Eip155` and mandatory safety flags `skip_held_absent_and_dead_roots: true`, `priced_assets_notice_only: true`, and `require_key_and_pop_registration_ahead: true` (`PR-10`, `LC-12`).
//!   - `PrefetchSettingsInput { pub max_concurrency: u16, pub defer_on_metered_network: bool, pub defer_on_battery_power: bool }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), carrying `DefaultHedged`-only prefetch settings projected into `ResolutionPrefetchPolicy` with mandatory safety flags `respect_bandwidth_limit: true`, `enforce_ciphertext_store_quota: true`, `pin_and_seed_until_grant_lands: true`, and `refetch_on_set_mismatch: true` (`PR-11`).
//!   - `SettingsConstructorParams { pub schema_version: u16, pub operating_mode: ResolutionOperatingMode, pub automatic_grant_requests_consented: bool, pub ciphertext_prefetch_consented: bool, pub first_run_doubling_disclosed: bool, pub hedge_delay_millis: u64, pub bounded_grant_wait_millis: u64, pub health_probe_deadline_millis: u64, pub required_health_probe_components: BTreeSet<HealthProbeComponent>, pub grant_batch: Option<GrantBatchSettingsInput>, pub prefetch: Option<PrefetchSettingsInput>, pub outage_packument_max_versions: u16 }`.
//! - Validated configuration product `Settings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, private fields, zero production `Default` trait implementation, zero secret material, `SettingsAdmissionReturn = Result<Settings, ResolutionSettingsError>`):
//!   - Constructed exclusively via `Settings::try_new(params: SettingsConstructorParams) -> SettingsAdmissionReturn`, `Settings::admit_json_bytes(raw_bytes: &[u8]) -> SettingsAdmissionReturn`, or `Settings::admit_json_value(value: &serde_json::Value) -> SettingsAdmissionReturn`.
//!   - Stores validated `schema_version: u16`, `member_id: ResolutionStageIdentifier` (fixed to `ResolutionStageIdentifier::HedgedResolution`), `operating_mode: ResolutionOperatingMode`, `consent_state: ResolutionConsentState`, `hedge_policy: ResolutionHedgeDeadlinePolicy` (binding `operating_mode.canonical_source_sequence().to_vec()` and `non_blocking_upstream_serve: true`), `grant_batch_policy: Option<ResolutionGrantRequestBatchPolicy>`, `prefetch_policy: Option<ResolutionPrefetchPolicy>`, `health_probe_policy: ResolutionHealthProbePolicy`, `outage_packument_max_versions: u16`, and `health_probe_secret_custody_class: SecretCustodyClass` (`SecretCustodyClass::CustodyProtected` in `DefaultHedged` for active `KeyCustody` readiness probes; `SecretCustodyClass::MemoryOnly` in `CacheOnly` where persistent key custody is untouched).
//!   - Exposes read-only accessors `const fn schema_version(&self) -> u16`, `const fn member_id(&self) -> ResolutionStageIdentifier`, `const fn operating_mode(&self) -> ResolutionOperatingMode`, `const fn consent_state(&self) -> ResolutionConsentState`, `fn hedge_policy(&self) -> &ResolutionHedgeDeadlinePolicy`, `const fn hedge_delay_millis(&self) -> u64`, `const fn bounded_grant_wait_millis(&self) -> u64`, `const fn grant_batch_policy(&self) -> Option<ResolutionGrantRequestBatchPolicy>`, `const fn prefetch_policy(&self) -> Option<ResolutionPrefetchPolicy>`, `fn health_probe_policy(&self) -> &ResolutionHealthProbePolicy`, `const fn health_probe_deadline_millis(&self) -> u64`, `const fn outage_packument_max_versions(&self) -> u16`, `const fn health_probe_secret_custody_class(&self) -> SecretCustodyClass`, and `const fn permits_chain_relayer_or_swarm_traffic(&self) -> bool`.
//! - Distinct pre-fold configuration refusal error `ResolutionSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes, distinct from `ResolutionStageError`, member runtime errors, service-declaration refusals, and composition refusals; `std::error::Error::source` delegates solely on `InvalidCaip2Namespace` and `DeclarationPolicy`):
//!   - Pre-parse and pre-decode JSON intake variants: `EmptyJsonInput`, `JsonByteLengthExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `JsonSyntaxInvalid { line: usize, column: usize }`, `JsonDepthExceedsMaximum { max_depth: usize }`, `JsonRootNotObject`, `JsonFieldCountExceedsMaximum { actual_fields: usize, max_fields: usize }`, `UnknownField { unrecognized_field: String }`, `UnsupportedSchemaVersion { actual_version: u16, expected_version: u16 }`, `FieldTypeMismatch { field: ResolutionSettingsField, expected_kind: ExpectedJsonValueKind }`, `FieldValueOutOfRange { field: ResolutionSettingsField }`, and `FieldStringLengthExceedsMaximum { field: ResolutionSettingsField, actual_bytes: usize, max_bytes: usize }`.
//!   - Identifier, mode-consistency, bound, and upstream-policy variants: `UnknownIdentifierName { domain: ResolutionSettingsDomain, unrecognized_name: String }`, `UnknownWireCode { domain: ResolutionSettingsDomain, wire_code: u8 }`, `DuplicateHealthProbeComponent { component: HealthProbeComponent }`, `FieldDisallowedInCacheOnlyMode { field: ResolutionSettingsField }`, `CacheOnlyForbidsGrantOrPrefetchPolicy`, `DefaultHedgedRequiresGrantAndPrefetchPolicy`, `OutagePackumentVersionLimitOutOfBounds { actual_limit: u16, min_limit: u16, max_limit: u16 }`, `InvalidCaip2Namespace(IntentAndVoucherFormsError)`, and `DeclarationPolicy(ResolutionStageDeclarationError)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for every owned struct (`GrantBatchSettingsInputOverrides`, `build_grant_batch_settings_input`, `PrefetchSettingsInputOverrides`, `build_prefetch_settings_input`, `SettingsConstructorParamsOverrides`, `build_settings_constructor_params`, `build_settings`, `SettingsRegressionCaseOverrides`, `build_settings_regression_case`), with zero enum builders on closed sets.
//!   - Named `proptest` strategy return aliases `ValidSettingsStrategy = BoxedStrategy<Settings>`, `SettingsJsonValueStrategy = BoxedStrategy<serde_json::Value>`, and `SettingsJsonBytesStrategy = BoxedStrategy<Vec<u8>>`, plus multi-sample valid generators (`arb_valid_settings_default_hedged`, `arb_valid_settings_cache_only`, `arb_valid_settings`, `arb_valid_settings_json_value`, `arb_valid_settings_json_bytes`) covering both modes, `MIN_*`/`MAX_*` boundary extremes, omitted-optional defaults, and seeded interior ranges.
//!   - Shrinking malformed generators (`arb_malformed_settings_json_value`, `arb_malformed_settings_json_bytes`) covering empty/oversized inputs, invalid syntax, excessive depth, non-object roots, excessive field counts, unknown fields, unsupported schema versions, type/range/string-length violations, unknown upstream identifiers, duplicate probe components, `CacheOnly` mode violations, `DefaultHedged` consent/disclosure violations, and out-of-bounds operational limits.
//!   - Persisted fuzz regression fixture `SettingsRegressionCase { pub raw_input: Vec<u8> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`) replayed by in-folder unit tests (`test.rs`).
//! - Coverage-guided fuzz target `packages/concrete-resolution-stage/fuzz/fuzz_targets/settings.rs` exercising only the public and `test-support` surface across `Settings::admit_json_bytes`, `Settings::admit_json_value`, and closed identifier `try_from_name` / `try_from_wire_code` boundary admissions (`ResolutionSettingsDomain`, `ResolutionSettingsField`, `ExpectedJsonValueKind`), verifying panic-free bounded refusal and deterministic admitted-settings invariants (`XA-01`).
//!
//! Branches (canonical `Ord`, `ALL`, and `wire_code` ordering across `ResolutionSettingsDomain`, `ResolutionSettingsField`, and `ExpectedJsonValueKind`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `ResolutionSettingsDomain`, `ResolutionSettingsField`, and `ExpectedJsonValueKind` is inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every variant in strictly ascending `ALL` and distinct nonzero `wire_code` (`1_u8..=N_u8`) order.
//!   Dependency: `Ord::cmp` and each identifier's `wire_code`.
//!   Outcome: `ALL`, `wire_code`, and `BTreeSet` iteration orders match identically in strictly ascending order.
//!
//! Branches (`name`, `wire_code`, `try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, and `TryFrom<u8>` across `ResolutionSettingsDomain`, `ResolutionSettingsField`, and `ExpectedJsonValueKind`):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any closed variant of `ResolutionSettingsDomain`, `ResolutionSettingsField`, or `ExpectedJsonValueKind` is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct static lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code (`0_u8` reserved).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct `&'static str` spelling or nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling scan over `ALL` locates the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(ResolutionSettingsError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals a declared nonzero `u8` code in the target identifier's `ALL` slice.
//!   Decision: exhaustive `match` maps `wire_code` to its owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` is `0_u8` or outside the target identifier's declared wire codes.
//!   Decision: boundary wire-code admission fails closed on unrecognized code.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(ResolutionSettingsError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`Settings::try_new`):
//! - `BRANCH-TRY-NEW-UNSUPPORTED-SCHEMA-VERSION`: Condition: `params.schema_version != SETTINGS_SCHEMA_VERSION_V1`.
//!   Decision: refuses unrecognized configuration schema version before policy validation.
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionSettingsError::UnsupportedSchemaVersion { actual_version: params.schema_version, expected_version: SETTINGS_SCHEMA_VERSION_V1 })`.
//! - `BRANCH-TRY-NEW-CACHE-ONLY-FORBIDS-GRANT-OR-PREFETCH`: Condition: `params.schema_version == SETTINGS_SCHEMA_VERSION_V1`, `params.operating_mode == ResolutionOperatingMode::CacheOnly`, and `params.grant_batch.is_some() || params.prefetch.is_some()`.
//!   Decision: refuses grant-request or prefetch policy presence in `CacheOnly` mode (`SI-20`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionSettingsError::CacheOnlyForbidsGrantOrPrefetchPolicy)`.
//! - `BRANCH-TRY-NEW-DEFAULT-HEDGED-REQUIRES-GRANT-AND-PREFETCH`: Condition: `params.schema_version == SETTINGS_SCHEMA_VERSION_V1`, `params.operating_mode == ResolutionOperatingMode::DefaultHedged`, and `params.grant_batch.is_none() || params.prefetch.is_none()`.
//!   Decision: refuses missing grant-request or prefetch policy in `DefaultHedged` mode (`PR-10`, `PR-11`, `LC-12`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionSettingsError::DefaultHedgedRequiresGrantAndPrefetchPolicy)`.
//! - `BRANCH-TRY-NEW-OUTAGE-PACKUMENT-VERSION-LIMIT-OUT-OF-BOUNDS`: Condition: `params.outage_packument_max_versions < MIN_OUTAGE_PACKUMENT_VERSIONS || params.outage_packument_max_versions > MAX_OUTAGE_PACKUMENT_VERSIONS`.
//!   Decision: refuses zero or oversized `PR-09` outage packument version ceiling.
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionSettingsError::OutagePackumentVersionLimitOutOfBounds { actual_limit: params.outage_packument_max_versions, min_limit: MIN_OUTAGE_PACKUMENT_VERSIONS, max_limit: MAX_OUTAGE_PACKUMENT_VERSIONS })`.
//! - `BRANCH-TRY-NEW-DECLARATION-POLICY-REFUSED`: Condition: schema version, mode-policy presence, and outage version ceiling pass, and any upstream policy constructor (`ResolutionConsentState::try_new`, `ResolutionHedgeDeadlinePolicy::try_new`, `ResolutionGrantRequestBatchPolicy::try_new`, `ResolutionPrefetchPolicy::try_new`, or `ResolutionHealthProbePolicy::try_new`) rejects out-of-bounds delays/deadlines/batch-size/concurrency, consent/disclosure violations, empty probe components, or remote probe components in `CacheOnly`.
//!   Decision: propagates the upstream declaration refusal wrapped in `ResolutionSettingsError::DeclarationPolicy`.
//!   Dependency: `ResolutionConsentState::try_new`, `ResolutionHedgeDeadlinePolicy::try_new`, `ResolutionGrantRequestBatchPolicy::try_new`, `ResolutionPrefetchPolicy::try_new`, and `ResolutionHealthProbePolicy::try_new` in [`resolution_stage_port::declaration`].
//!   Outcome: returns `Err(ResolutionSettingsError::DeclarationPolicy(err))`.
//! - `BRANCH-TRY-NEW-VALID-DEFAULT-HEDGED`: Condition: `params.operating_mode == ResolutionOperatingMode::DefaultHedged` and all schema, mode-policy presence, outage version ceiling, consent/disclosure, hedge, grant-batch, prefetch, and health-probe policy validations succeed.
//!   Decision: constructs `Settings` holding `ResolutionStageIdentifier::HedgedResolution`, `Some(grant_batch_policy)`, `Some(prefetch_policy)`, `SecretCustodyClass::CustodyProtected`, and all validated sub-policies (`PR-03`, `PR-09`–`PR-11`, `LC-12`, `SI-13`, `SI-20`).
//!   Dependency: `ResolutionConsentState::try_new`, `ResolutionHedgeDeadlinePolicy::try_new`, `ResolutionGrantRequestBatchPolicy::try_new`, `ResolutionPrefetchPolicy::try_new`, and `ResolutionHealthProbePolicy::try_new` in [`resolution_stage_port::declaration`].
//!   Outcome: returns `Ok(Settings)`.
//! - `BRANCH-TRY-NEW-VALID-CACHE-ONLY`: Condition: `params.operating_mode == ResolutionOperatingMode::CacheOnly`, `params.grant_batch.is_none() && params.prefetch.is_none()`, and all schema, outage version ceiling, cache-only consent, cache-only hedge, and cache-only health-probe policy validations succeed.
//!   Decision: constructs `Settings` holding `ResolutionStageIdentifier::HedgedResolution`, `grant_batch_policy: None`, `prefetch_policy: None`, `SecretCustodyClass::MemoryOnly`, and validated cache-only sub-policies (`SI-20`, `PR-03`, `PR-09`, `SI-13`).
//!   Dependency: `ResolutionConsentState::try_new`, `ResolutionHedgeDeadlinePolicy::try_new`, and `ResolutionHealthProbePolicy::try_new` in [`resolution_stage_port::declaration`].
//!   Outcome: returns `Ok(Settings)`.
//!
//! Branches (`Settings::admit_json_bytes`):
//! - `BRANCH-ADMIT-BYTES-EMPTY`: Condition: `raw_bytes.is_empty()`.
//!   Decision: refuses empty configuration payload before invoking JSON parsing (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionSettingsError::EmptyJsonInput)`.
//! - `BRANCH-ADMIT-BYTES-EXCEEDS-MAX`: Condition: `raw_bytes.len() > MAX_SETTINGS_JSON_BYTES` (`16_384`).
//!   Decision: refuses oversized untrusted byte slice before invoking `serde_json::from_slice` (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionSettingsError::JsonByteLengthExceedsMaximum { actual_bytes: raw_bytes.len(), max_bytes: MAX_SETTINGS_JSON_BYTES })`.
//! - `BRANCH-ADMIT-BYTES-SYNTAX-INVALID`: Condition: `1 <= raw_bytes.len() <= MAX_SETTINGS_JSON_BYTES` and `serde_json::from_slice::<serde_json::Value>(raw_bytes)` fails with a syntax or UTF-8 error.
//!   Decision: captures only `(err.line(), err.column())` without retaining untrusted payload bytes (`XA-01`).
//!   Dependency: `serde_json::from_slice`.
//!   Outcome: returns `Err(ResolutionSettingsError::JsonSyntaxInvalid { line, column })`.
//! - `BRANCH-ADMIT-BYTES-DELEGATES-TO-VALUE`: Condition: `1 <= raw_bytes.len() <= MAX_SETTINGS_JSON_BYTES` and `serde_json::from_slice::<serde_json::Value>(raw_bytes)` yields `Ok(value)`.
//!   Decision: forwards `&value` directly to `Settings::admit_json_value`.
//!   Dependency: `serde_json::from_slice` and `Settings::admit_json_value`.
//!   Outcome: returns the `SettingsAdmissionReturn` produced by `Settings::admit_json_value(&value)`.
//!
//! Branches (`Settings::admit_json_value`):
//! - `BRANCH-ADMIT-VALUE-DEPTH-EXCEEDS-MAX`: Condition: iterative depth walk over `value` using checked `usize::checked_add(1)` observes any nesting depth strictly greater than `MAX_SETTINGS_JSON_DEPTH` (`4`).
//!   Decision: refuses over-nested JSON value before field extraction (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionSettingsError::JsonDepthExceedsMaximum { max_depth: MAX_SETTINGS_JSON_DEPTH })`.
//! - `BRANCH-ADMIT-VALUE-ROOT-NOT-OBJECT`: Condition: `value` passes depth verification and is not `serde_json::Value::Object`.
//!   Decision: refuses non-object JSON document root (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionSettingsError::JsonRootNotObject)`.
//! - `BRANCH-ADMIT-VALUE-FIELD-COUNT-EXCEEDS-MAX`: Condition: root JSON object contains `map.len() > MAX_SETTINGS_JSON_FIELDS` (`32`).
//!   Decision: refuses key-flooded JSON object before field-by-field parsing (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionSettingsError::JsonFieldCountExceedsMaximum { actual_fields: map.len(), max_fields: MAX_SETTINGS_JSON_FIELDS })`.
//! - `BRANCH-ADMIT-VALUE-UNKNOWN-FIELD`: Condition: any key in the root JSON object fails `ResolutionSettingsField::try_from_name`.
//!   Decision: fails closed on unrecognized configuration key so typos and extra unsupported settings are never silently ignored (`XA-01`).
//!   Dependency: `ResolutionSettingsField::try_from_name`.
//!   Outcome: returns `Err(ResolutionSettingsError::UnknownField { unrecognized_field })`.
//! - `BRANCH-ADMIT-VALUE-FIELD-TYPE-MISMATCH`: Condition: any recognized `ResolutionSettingsField` carries a JSON value whose kind disagrees with the field's declared `ExpectedJsonValueKind` (for example, string or boolean where `UnsignedInteger` is required, or non-string element inside `required_health_probe_components`).
//!   Decision: refuses mismatched JSON value kind before range or identifier admission (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionSettingsError::FieldTypeMismatch { field, expected_kind })`.
//! - `BRANCH-ADMIT-VALUE-FIELD-RANGE-OR-STRING-BOUNDS-REFUSED`: Condition: an integer field is negative or overflows its target `u16`/`u64` width, or a string field (or `required_health_probe_components` element) exceeds `MAX_SETTINGS_STRING_BYTES` (`64`).
//!   Decision: refuses out-of-range numeric values via `u16::try_from` / `Value::as_u64` and oversized strings ahead of identifier lookup (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionSettingsError::FieldValueOutOfRange { field })` or `Err(ResolutionSettingsError::FieldStringLengthExceedsMaximum { field, actual_bytes, max_bytes: MAX_SETTINGS_STRING_BYTES })`.
//! - `BRANCH-ADMIT-VALUE-UNKNOWN-UPSTREAM-IDENTIFIER`: Condition: `operating_mode`, `caip2_namespace`, or a `required_health_probe_components` element passes string-length bounds and fails `ResolutionOperatingMode::try_from_name`, `Caip2ChainNamespace::try_from_name`, or `HealthProbeComponent::try_from_name`.
//!   Decision: wraps `Caip2ChainNamespace` failure in `ResolutionSettingsError::InvalidCaip2Namespace` and `ResolutionOperatingMode`/`HealthProbeComponent` failures in `ResolutionSettingsError::DeclarationPolicy` (`XA-01`).
//!   Dependency: `ResolutionOperatingMode::try_from_name` and `HealthProbeComponent::try_from_name` in [`resolution_stage_port::declaration`], and `Caip2ChainNamespace::try_from_name` in [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Err(ResolutionSettingsError::InvalidCaip2Namespace(err))` or `Err(ResolutionSettingsError::DeclarationPolicy(err))`.
//! - `BRANCH-ADMIT-VALUE-DUPLICATE-HEALTH-PROBE-COMPONENT`: Condition: `required_health_probe_components` contains two elements resolving to the same `HealthProbeComponent` variant (`!set.insert(component)`).
//!   Decision: refuses duplicate probe component declarations rather than silently deduplicating (`SI-13`, `XA-01`).
//!   Dependency: `HealthProbeComponent::try_from_name` in [`resolution_stage_port::declaration`].
//!   Outcome: returns `Err(ResolutionSettingsError::DuplicateHealthProbeComponent { component })`.
//! - `BRANCH-ADMIT-VALUE-CACHE-ONLY-DISALLOWS-HEDGED-FIELD`: Condition: admitted `operating_mode == ResolutionOperatingMode::CacheOnly` and the JSON object supplies any `DefaultHedged`-only field (`GrantRequestBatchSize`, `Caip2Namespace`, `PrefetchConcurrency`, `DeferPrefetchOnMeteredNetwork`, or `DeferPrefetchOnBatteryPower`).
//!   Decision: refuses extra `DefaultHedged`-only configuration keys in `CacheOnly` mode so disabled chain/swarm capabilities never accept dead settings (`SI-20`, `XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(ResolutionSettingsError::FieldDisallowedInCacheOnlyMode { field })`.
//! - `BRANCH-ADMIT-VALUE-VALID-DEFAULTS-AND-OVERRIDES`: Condition: root JSON object passes depth, field-count, key-recognition, type, numeric/string-bound, upstream-identifier, duplicate-component, and mode-field-presence checks.
//!   Decision: merges explicit JSON values with mode-appropriate shipped defaults (`DEFAULT_*` constants and mode-admitted `HealthProbeComponent` set) into `SettingsConstructorParams` and delegates final validation to `Settings::try_new`.
//!   Dependency: `Settings::try_new`.
//!   Outcome: returns the `SettingsAdmissionReturn` produced by `Settings::try_new(params)`.
//!
//! Branches (`Settings` read-only accessors `schema_version`, `member_id`, `operating_mode`, `consent_state`, `hedge_policy`, `hedge_delay_millis`, `bounded_grant_wait_millis`, `grant_batch_policy`, `prefetch_policy`, `health_probe_policy`, `health_probe_deadline_millis`, `outage_packument_max_versions`, `health_probe_secret_custody_class`, `permits_chain_relayer_or_swarm_traffic`):
//! - `BRANCH-SETTINGS-ACCESSORS-PROJECTION`: Condition: any read-only accessor on a validated `Settings` value is invoked.
//!   Decision: returns the validated field or projection directly (`permits_chain_relayer_or_swarm_traffic` delegates to `self.operating_mode.permits_chain_relayer_or_swarm_traffic()`).
//!   Dependency: `ResolutionOperatingMode::permits_chain_relayer_or_swarm_traffic` in [`resolution_stage_port::declaration`].
//!   Outcome: returns the exact admitted configuration value or policy reference with zero mutation and zero I/O.
//!
//! Branches (`ResolutionSettingsError::fmt` for `std::fmt::Display` and `ResolutionSettingsError::source` for `std::error::Error`):
//! - `BRANCH-ERROR-DISPLAY-AND-SOURCE-SECRET-FREE`: Condition: any `ResolutionSettingsError` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats a secret-free diagnostic message from non-secret field/domain/kind identifiers, counts, or `(line, column)` coordinates, while `source` returns `Some(inner)` solely for `InvalidCaip2Namespace(inner)` and `DeclarationPolicy(inner)` and `None` for all leaf configuration-refusal variants.
//!   Dependency: `ResolutionSettingsDomain::name`, `ResolutionSettingsField::name`, `ExpectedJsonValueKind::name`, `HealthProbeComponent::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns the exact `Option<&(dyn std::error::Error + 'static)>` source.

mod admission;
mod error_fmt;
mod identifiers;
mod interface;
mod json_intake;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_generators;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_json_admission;
#[cfg(test)]
mod test_try_new;

pub use self::interface::{
    DEFAULT_AUTOMATIC_GRANT_REQUESTS_CONSENTED, DEFAULT_BOUNDED_GRANT_WAIT_MILLIS,
    DEFAULT_CAIP2_NAMESPACE, DEFAULT_CIPHERTEXT_PREFETCH_CONSENTED,
    DEFAULT_DEFER_PREFETCH_ON_BATTERY_POWER, DEFAULT_DEFER_PREFETCH_ON_METERED_NETWORK,
    DEFAULT_FIRST_RUN_DOUBLING_DISCLOSED, DEFAULT_GRANT_REQUEST_BATCH_SIZE,
    DEFAULT_HEALTH_PROBE_DEADLINE_MILLIS, DEFAULT_HEDGE_DELAY_MILLIS, DEFAULT_OPERATING_MODE,
    DEFAULT_OUTAGE_PACKUMENT_MAX_VERSIONS, DEFAULT_PREFETCH_CONCURRENCY, ExpectedJsonValueKind,
    ExpectedJsonValueKindAdmissionReturn, GrantBatchSettingsInput, MAX_SETTINGS_JSON_BYTES,
    MAX_SETTINGS_JSON_DEPTH, MAX_SETTINGS_JSON_FIELDS, MAX_SETTINGS_STRING_BYTES,
    MIN_OUTAGE_PACKUMENT_VERSIONS, PrefetchSettingsInput, ResolutionSettingsDomain,
    ResolutionSettingsDomainAdmissionReturn, ResolutionSettingsError, ResolutionSettingsField,
    ResolutionSettingsFieldAdmissionReturn, SETTINGS_SCHEMA_VERSION_V1, Settings,
    SettingsAdmissionReturn, SettingsConstructorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    SettingsJsonBytesStrategy, SettingsJsonValueStrategy, SettingsRegressionCase,
    ValidSettingsStrategy,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    GrantBatchSettingsInputOverrides, PrefetchSettingsInputOverrides,
    SettingsConstructorParamsOverrides, SettingsRegressionCaseOverrides,
    build_grant_batch_settings_input, build_prefetch_settings_input, build_settings,
    build_settings_constructor_params, build_settings_regression_case,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_generators::{
    arb_malformed_settings_json_bytes, arb_malformed_settings_json_value, arb_valid_settings,
    arb_valid_settings_cache_only, arb_valid_settings_default_hedged,
    arb_valid_settings_json_bytes, arb_valid_settings_json_value,
};
