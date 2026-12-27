//! Untrusted JSON configuration admission for `concrete-install-stage` (`InstallStageIdentifier::Coordinator`) covering active probe timeout, checkpoint lease TTL, six-store-root permission defaults, service elevation policy, signed-artifact byte ceiling, and `CacheOnly`/`FullNetworked` defaults (`+ fuzz/fuzz_targets/settings.rs`).
//!
//! Cross-references:
//! - Shared products: [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::compatibility_suite`]
//! - Owning family port: [`install_stage_port::declaration`], [`install_stage_port::port`]
//!
//! This root folder of `concrete-install-stage` carries zero process-boundary dependencies, zero sibling-concrete or peer-stage dependencies, zero `tracing` or `telemetry-capture` dependencies, and zero production `Default` implementations.
//! It owns pre-fold configuration admission narrowing untrusted JSON bytes and `serde_json::Value` documents under explicit pre-parse byte and nesting ceilings (`XA-01`) into a validated `Settings` configuration object whose refusal error `InstallSettingsError` is distinct from `InstallStageError`, composition refusals, service-declaration refusals, and runtime value refusals (`IC-04`).
//!
//! Requirements:
//! - `XA-01`
//! - `SI-03`
//! - `SI-04`
//! - `SI-05`
//! - `SI-06`
//! - `SI-13`
//! - `SI-15`
//! - `SI-19`
//! - `SI-20`
//! - `IC-02`
//! - `IC-03`
//! - `IC-04`
//! - `IC-07`
//! - `IC-08`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across any closed enum's variants and zero production `Default` implementations):
//! - Pre-decode intake ceilings, schema version, and operational default/bound constants:
//!   - `SETTINGS_SCHEMA_VERSION` (`1_u32`, `>= MIN_CONFIG_SCHEMA_VERSION` from [`install_stage_port::declaration`], identifying the sole admitted configuration document schema version under `IC-04` so unsupported or zero-initialized schema versions fail closed ahead of the fold).
//!   - `MAX_SETTINGS_JSON_BYTES` (`16_384_usize`, `16 KiB` pre-parse UTF-8 byte ceiling bounding untrusted configuration documents ahead of `serde_json` allocation under `XA-01`).
//!   - `MAX_SETTINGS_JSON_DEPTH` (`4_usize`, pre-decode structural nesting ceiling bounding untrusted JSON objects and arrays across the root object, nested `store_root_scopes` map, and scalar leaves so deeply nested payloads fail closed before field extraction under `XA-01`).
//!   - `DEFAULT_ACTIVE_PROBE_TIMEOUT_MILLIS` (`15_000_u64`, within `[MIN_ACTIVE_PROBE_TIMEOUT_MILLIS, MAX_ACTIVE_PROBE_TIMEOUT_MILLIS]` = `[1_000, 300_000]` from [`install_stage_port::declaration`], giving local daemon and adapter active end-to-end readiness probes a bounded fifteen-second default under `SI-13` and `IC-08`).
//!   - `DEFAULT_CHECKPOINT_LEASE_TTL_MILLIS` (`60_000_u64`, within `[MIN_CHECKPOINT_LEASE_TTL_MILLIS, MAX_CHECKPOINT_LEASE_TTL_MILLIS]` = `[5_000, 3_600_000]` from [`install_stage_port::declaration`], bounding durable checkpoint lease custody and stale-lease recovery latency under `SI-15` and `IC-07`).
//!   - `MIN_INSTALL_ARTIFACT_BYTES` (`1_u64`, refusing zero-byte artifact ceilings) and `DEFAULT_MAX_INSTALL_ARTIFACT_BYTES` (`MAX_INSTALL_ARTIFACT_BYTES`, `536_870_912_u64` / `512 MiB` from [`install_stage_port::port`], bounding declared native installer and daemon bundle sizes under `SI-04` and `IC-02`).
//!   - Upstream bounds and versions reused verbatim without redefinition: `MIN_ACTIVE_PROBE_TIMEOUT_MILLIS` (`1_000_u64`), `MAX_ACTIVE_PROBE_TIMEOUT_MILLIS` (`300_000_u64`), `MIN_CHECKPOINT_LEASE_TTL_MILLIS` (`5_000_u64`), `MAX_CHECKPOINT_LEASE_TTL_MILLIS` (`3_600_000_u64`), `MIN_CONFIG_SCHEMA_VERSION` (`1_u32`), and `InstallStageIdentifier::Coordinator` from [`install_stage_port::declaration`]; `MAX_INSTALL_ARTIFACT_BYTES` (`536_870_912_u64`) from [`install_stage_port::port`]; `SettlementOutcomeRecordVersion::V1` and `ExecutionIdempotencyScopeKind::StageExecution` from [`boundary_wrappers::idempotency_primitives`]; `DeploymentIdentityEncodingVersion::V1` from [`protocol_products::deployment_identity`]; and `ReleaseCompatibilitySetFormDescriptor::DualStage` from [`protocol_products::compatibility_suite`].
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending derived `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str`:
//!   - `ServiceElevationPolicy` (`ServiceElevationPolicyAdmissionReturn = Result<ServiceElevationPolicy, InstallSettingsError>`):
//!     - Variants: `PreferUserServiceFallback` (`"prefer_user_service_fallback"`), `RequireUserServiceOnly` (`"require_user_service_only"`), `PreferElevatedSystemService` (`"prefer_elevated_system_service"`).
//!     - Exposes `ALL` (`[Self; 3]`), `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> ServiceElevationPolicyAdmissionReturn` (delegated by `TryFrom<&str>`), `const fn permits_elevated_facility(self) -> bool` (`false` solely for `RequireUserServiceOnly`; `true` for `PreferUserServiceFallback` and `PreferElevatedSystemService`), and `const fn prefers_elevated_facility(self) -> bool` (`true` solely for `PreferElevatedSystemService`), governing `ServiceFacilityKind::requires_elevation` selection so ordinary-user installs succeed with persistent user services (`SystemdUser`, `LaunchdUserAgent`, `WindowsScheduledTask`) whenever elevation is unavailable (`SI-03`, `SI-06`, `IC-03`).
//!   - `InstallSettingsField`:
//!     - Variants: `SchemaVersion` (`"schema_version"`), `ActiveProbeTimeoutMillis` (`"active_probe_timeout_millis"`), `CheckpointLeaseTtlMillis` (`"checkpoint_lease_ttl_millis"`), `MaxInstallArtifactBytes` (`"max_install_artifact_bytes"`), `ServiceElevationPolicy` (`"service_elevation_policy"`), `DefaultOperatingMode` (`"default_operating_mode"`), `DefaultSwarmProvisioning` (`"default_swarm_provisioning"`), `DefaultIdentityOnboarding` (`"default_identity_onboarding"`), `DefaultReleaseCompatibilitySetForm` (`"default_release_compatibility_set_form"`), `StoreRootScopes` (`"store_root_scopes"`), `IpcEndpointScope` (`"ipc_endpoint_scope"`).
//!     - Exposes `ALL` (`[Self; 11]`) and `const fn name(self) -> &'static str` typing every admitted top-level JSON key and every field-scoped `InstallSettingsError` refusal without holding closed-set field names as arbitrary text.
//! - Validated configuration object and constructor parameters:
//!   - `SettingsConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub schema_version: u32, pub active_probe_timeout_millis: u64, pub checkpoint_lease_ttl_millis: u64, pub max_install_artifact_bytes: u64, pub service_elevation_policy: ServiceElevationPolicy, pub default_operating_mode: InstallOperatingMode, pub default_swarm_provisioning: SwarmClientProvisioningMode, pub default_identity_onboarding: IdentityOnboardingMode, pub default_release_compatibility_set_form: ReleaseCompatibilitySetFormDescriptor, pub root_scopes: BTreeMap<InstallStoreRootKind, StorePermissionScope>, pub ipc_endpoint_scope: StorePermissionScope }`.
//!   - `SettingsReturn = Result<Settings, InstallSettingsError>`.
//!   - `Settings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, private validated fields, zero raw secrets):
//!     - Holds validated `schema_version`, `active_probe_timeout_millis`, `checkpoint_lease_ttl_millis`, `max_install_artifact_bytes`, `service_elevation_policy`, `default_operating_mode`, `default_swarm_provisioning`, `default_identity_onboarding`, `default_release_compatibility_set_form`, and `default_store_root_layout: StoreRootLayoutFormDescriptor` (from [`install_stage_port::declaration`], covering all six `InstallStoreRootKind::ALL` roots and `ipc_endpoint_scope` under `SI-05`).
//!     - Constructed via `Settings::defaults() -> Settings`, `Settings::try_new(params: SettingsConstructorParams) -> SettingsReturn`, `Settings::admit_json_bytes(json_bytes: &[u8]) -> SettingsReturn`, or `Settings::admit_json_value(value: &serde_json::Value) -> SettingsReturn`.
//!     - Exposes read-only accessors `const fn schema_version(&self) -> u32`, `const fn active_probe_timeout_millis(&self) -> u64`, `const fn checkpoint_lease_ttl_millis(&self) -> u64`, `const fn max_install_artifact_bytes(&self) -> u64`, `const fn service_elevation_policy(&self) -> ServiceElevationPolicy`, `const fn default_operating_mode(&self) -> InstallOperatingMode`, `const fn default_swarm_provisioning(&self) -> SwarmClientProvisioningMode`, `const fn default_identity_onboarding(&self) -> IdentityOnboardingMode`, `const fn default_release_compatibility_set_form(&self) -> ReleaseCompatibilitySetFormDescriptor`, and `const fn default_store_root_layout(&self) -> &StoreRootLayoutFormDescriptor`.
//!     - Exposes fixed protocol-custody accessors `const fn outcome_record_version(&self) -> SettlementOutcomeRecordVersion` (`V1`) and `const fn default_idempotency_scope(&self) -> ExecutionIdempotencyScopeKind` (`StageExecution`), plus policy predicates `const fn admits_service_facility(&self, facility: ServiceFacilityKind) -> bool` and `const fn admits_artifact_byte_length(&self, byte_length: u64) -> bool`.
//! - Distinct pre-fold configuration refusal error `InstallSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc` handles, zero raw secrets, separate from `InstallStageError` and runtime value refusals):
//!   - Intake and framing variants: `EmptyJsonDocument`, `JsonByteLengthExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `InvalidUtf8 { valid_up_to: usize }`, `MalformedJson { message: String }`, `JsonDepthExceedsMaximum { max_depth: usize }`, `ExpectedJsonObject`, `UnknownField { field_name: String }`, `InvalidFieldType { field: InstallSettingsField, expected_type: &'static str }`, `UnknownIdentifierValue { field: InstallSettingsField, unrecognized_value: String }`, `UnknownStoreRootKey { unrecognized_key: String }`, and `InvalidStoreRootScopeType { root: InstallStoreRootKind }`.
//!   - Schema, bound, and cross-field invariant variants: `UnsupportedSchemaVersion { expected_version: u32, actual_version: u32 }`, `ActiveProbeTimeoutOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `CheckpointLeaseTtlOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `MaxInstallArtifactBytesOutOfBounds { actual_bytes: u64, min_bytes: u64, max_bytes: u64 }`, `CacheOnlyForbidsIdentityOnboarding { identity_onboarding: IdentityOnboardingMode }`, `FullNetworkedRequiresIdentityOnboarding`, `UserOnlyElevationForbidsServicePrincipalScope { target: &'static str }`, and `Declaration(InstallStageDeclarationError)` (surfaced unchanged via `std::error::Error::source`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `SettingsConstructorParamsOverrides` (`#[derive(Default)]`), `build_settings_constructor_params`, and `build_settings` (with zero `Default` bounds on generic parameters).
//!   - Seeded `proptest` strategies `arb_valid_settings_json_bytes`, `arb_valid_settings`, and `arb_malformed_settings_json_bytes` covering every closed identifier variant, exact numeric boundary extremes (`MIN_*`/`MAX_*`), `CacheOnly` and `FullNetworked` defaults, partial and full six-store-root override maps, and malformed/oversized/over-depth/unknown-field/cross-field-conflicting JSON inputs.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/concrete-install-stage/fuzz`:
//!   - Exercises strictly the public surface (`Settings::admit_json_bytes`, `Settings::admit_json_value`, `ServiceElevationPolicy::try_from_name`) on arbitrary untrusted byte slices (`XA-01`), seeded from `arb_valid_settings_json_bytes` and `arb_malformed_settings_json_bytes`.
//!   - Asserts panic-free bounded termination, deterministic replay, and full post-admission invariant preservation on every `Ok(settings)` (schema version `SETTINGS_SCHEMA_VERSION`, probe timeout within `[MIN_ACTIVE_PROBE_TIMEOUT_MILLIS, MAX_ACTIVE_PROBE_TIMEOUT_MILLIS]`, lease TTL within `[MIN_CHECKPOINT_LEASE_TTL_MILLIS, MAX_CHECKPOINT_LEASE_TTL_MILLIS]`, artifact ceiling within `[MIN_INSTALL_ARTIFACT_BYTES, MAX_INSTALL_ARTIFACT_BYTES]`, `CacheOnly` iff `DisabledCacheOnly`, all six `InstallStoreRootKind::ALL` roots populated, and `RequireUserServiceOnly` implying `CurrentPrincipalOnly` across all six roots and IPC).
//!
//! Branches (`ServiceElevationPolicy` and `InstallSettingsField` canonical `Ord`, `ALL`, `name`, `try_from_name`, `permits_elevated_facility`, and `prefers_elevated_facility`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ServiceElevationPolicy::ALL` and `InstallSettingsField::ALL` are inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every variant in strictly ascending `ALL` order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any variant of `ServiceElevationPolicy` or `InstallSettingsField` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//! - `BRANCH-ELEVATION-POLICY-ADMIT-KNOWN`: Condition: boundary text `name` matches one spelling in `ServiceElevationPolicy::ALL`.
//!   Decision: total scan over `ServiceElevationPolicy::ALL` matches `variant.name() == name` (`SI-06`, `IC-03`).
//!   Dependency: `ServiceElevationPolicy::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-ELEVATION-POLICY-REFUSE-UNKNOWN`: Condition: boundary text `name` matches no spelling in `ServiceElevationPolicy::ALL`.
//!   Decision: scan exhausts `ServiceElevationPolicy::ALL` and refuses unrecognized policy text fail-closed (`XA-01`, `IC-04`).
//!   Dependency: `ServiceElevationPolicy::name`.
//!   Outcome: returns `Err(InstallSettingsError::UnknownIdentifierValue { field: InstallSettingsField::ServiceElevationPolicy, unrecognized_value: name.to_owned() })`.
//! - `BRANCH-ELEVATION-POLICY-PREDICATES`: Condition: any `ServiceElevationPolicy` variant is queried via `permits_elevated_facility(self)` or `prefers_elevated_facility(self)`.
//!   Decision: exhaustive `match` returns `(true, false)` for `PreferUserServiceFallback`, `(false, false)` for `RequireUserServiceOnly`, and `(true, true)` for `PreferElevatedSystemService` (`SI-06`, `IC-03`).
//!   Dependency: none.
//!   Outcome: returns the exact elevation permission or preference boolean.
//!
//! Branches (`Settings::defaults`):
//! - `BRANCH-SETTINGS-DEFAULTS`: Condition: invoked for the baseline operational settings of `InstallStageIdentifier::Coordinator`.
//!   Decision: constructs `Settings` with `SETTINGS_SCHEMA_VERSION` (`1`), `DEFAULT_ACTIVE_PROBE_TIMEOUT_MILLIS` (`15_000`), `DEFAULT_CHECKPOINT_LEASE_TTL_MILLIS` (`60_000`), `DEFAULT_MAX_INSTALL_ARTIFACT_BYTES` (`536_870_912`), `ServiceElevationPolicy::PreferUserServiceFallback`, `InstallOperatingMode::FullNetworked`, `SwarmClientProvisioningMode::OwnedDefault`, `IdentityOnboardingMode::CreateNewIdentity`, `ReleaseCompatibilitySetFormDescriptor::DualStage`, and `StoreRootLayoutFormDescriptor` assigning `StorePermissionScope::CurrentPrincipalOnly` to every `InstallStoreRootKind::ALL` root and `ipc_endpoint_scope` (`SI-05`, `SI-06`, `SI-13`, `SI-15`, `SI-19`, `SI-20`, `IC-02`–`IC-04`, `IC-07`, `IC-08`).
//!   Dependency: `StoreRootLayoutFormDescriptor::try_new` from [`install_stage_port::declaration`].
//!   Outcome: returns the validated baseline `Settings` value.
//!
//! Branches (`Settings::try_new`):
//! - `BRANCH-TRY-NEW-UNSUPPORTED-SCHEMA-VERSION`: Condition: `params.schema_version != SETTINGS_SCHEMA_VERSION`.
//!   Decision: refuses zero-initialized or unsupported configuration schema versions ahead of the fold (`IC-04`).
//!   Dependency: none.
//!   Outcome: returns `Err(InstallSettingsError::UnsupportedSchemaVersion { expected_version: SETTINGS_SCHEMA_VERSION, actual_version: params.schema_version })`.
//! - `BRANCH-TRY-NEW-PROBE-TIMEOUT-OUT-OF-BOUNDS`: Condition: `params.schema_version == SETTINGS_SCHEMA_VERSION` and `params.active_probe_timeout_millis` lies outside `[MIN_ACTIVE_PROBE_TIMEOUT_MILLIS, MAX_ACTIVE_PROBE_TIMEOUT_MILLIS]`.
//!   Decision: refuses zero, sub-second, or unbounded active-probe deadlines (`SI-13`, `IC-08`).
//!   Dependency: none.
//!   Outcome: returns `Err(InstallSettingsError::ActiveProbeTimeoutOutOfBounds { actual_millis: params.active_probe_timeout_millis, min_millis: MIN_ACTIVE_PROBE_TIMEOUT_MILLIS, max_millis: MAX_ACTIVE_PROBE_TIMEOUT_MILLIS })`.
//! - `BRANCH-TRY-NEW-LEASE-TTL-OUT-OF-BOUNDS`: Condition: prior checks pass and `params.checkpoint_lease_ttl_millis` lies outside `[MIN_CHECKPOINT_LEASE_TTL_MILLIS, MAX_CHECKPOINT_LEASE_TTL_MILLIS]`.
//!   Decision: refuses degenerate or unbounded checkpoint lease TTL values (`SI-15`, `IC-07`).
//!   Dependency: none.
//!   Outcome: returns `Err(InstallSettingsError::CheckpointLeaseTtlOutOfBounds { actual_millis: params.checkpoint_lease_ttl_millis, min_millis: MIN_CHECKPOINT_LEASE_TTL_MILLIS, max_millis: MAX_CHECKPOINT_LEASE_TTL_MILLIS })`.
//! - `BRANCH-TRY-NEW-ARTIFACT-CEILING-OUT-OF-BOUNDS`: Condition: prior checks pass and `params.max_install_artifact_bytes` lies outside `[MIN_INSTALL_ARTIFACT_BYTES, MAX_INSTALL_ARTIFACT_BYTES]`.
//!   Decision: refuses zero-byte or over-ceiling native artifact byte limits (`SI-04`, `IC-02`).
//!   Dependency: none.
//!   Outcome: returns `Err(InstallSettingsError::MaxInstallArtifactBytesOutOfBounds { actual_bytes: params.max_install_artifact_bytes, min_bytes: MIN_INSTALL_ARTIFACT_BYTES, max_bytes: MAX_INSTALL_ARTIFACT_BYTES })`.
//! - `BRANCH-TRY-NEW-MODE-IDENTITY-MISMATCH`: Condition: prior checks pass and either (`params.default_operating_mode == InstallOperatingMode::CacheOnly` and `params.default_identity_onboarding != IdentityOnboardingMode::DisabledCacheOnly`) or (`params.default_operating_mode == InstallOperatingMode::FullNetworked` and `params.default_identity_onboarding == IdentityOnboardingMode::DisabledCacheOnly`).
//!   Decision: enforces `SI-19`/`SI-20` separation between cache-only zero-identity mode and networked identity onboarding defaults.
//!   Dependency: none.
//!   Outcome: returns `Err(InstallSettingsError::CacheOnlyForbidsIdentityOnboarding { identity_onboarding: params.default_identity_onboarding })` or `Err(InstallSettingsError::FullNetworkedRequiresIdentityOnboarding)`.
//! - `BRANCH-TRY-NEW-STORE-ROOT-LAYOUT-INVALID`: Condition: prior checks pass and `StoreRootLayoutFormDescriptor::try_new(StoreRootLayoutFormDescriptorConstructorParams { root_scopes: params.root_scopes, ipc_endpoint_scope: params.ipc_endpoint_scope })` returns `Err(error)`.
//!   Decision: delegates six-store-root completeness validation to [`install_stage_port::declaration`] and wraps the declaration error unchanged (`SI-05`).
//!   Dependency: `StoreRootLayoutFormDescriptor::try_new`.
//!   Outcome: returns `Err(InstallSettingsError::Declaration(error))`.
//! - `BRANCH-TRY-NEW-USER-ONLY-ELEVATION-SCOPE-CONFLICT`: Condition: prior checks pass, `params.service_elevation_policy == ServiceElevationPolicy::RequireUserServiceOnly`, and either any root in `default_store_root_layout.root_scopes()` or `default_store_root_layout.ipc_endpoint_scope()` equals `StorePermissionScope::ServicePrincipalScoped`.
//!   Decision: refuses contradictory user-only service elevation policy paired with elevated service-principal store or IPC scoping (`SI-05`, `SI-06`, `IC-03`).
//!   Dependency: `StoreRootLayoutFormDescriptor::root_scopes`, `StoreRootLayoutFormDescriptor::ipc_endpoint_scope`, and `InstallStoreRootKind::name`.
//!   Outcome: returns `Err(InstallSettingsError::UserOnlyElevationForbidsServicePrincipalScope { target })` naming the offending root's static spelling or `"ipc_endpoint_scope"`.
//! - `BRANCH-TRY-NEW-VALID`: Condition: schema version, probe timeout, checkpoint lease TTL, artifact ceiling, operating-mode/identity coherence, six-store-root layout, and elevation/permission coherence all pass.
//!   Decision: seals all validated fields into private `Settings` storage.
//!   Dependency: `StoreRootLayoutFormDescriptor::try_new`.
//!   Outcome: returns `Ok(Settings)`.
//!
//! Branches (`Settings::admit_json_bytes`):
//! - `BRANCH-ADMIT-BYTES-EMPTY`: Condition: `json_bytes.is_empty()`.
//!   Decision: refuses zero-byte configuration buffers ahead of UTF-8 or JSON parsing (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(InstallSettingsError::EmptyJsonDocument)`.
//! - `BRANCH-ADMIT-BYTES-EXCEEDS-MAXIMUM`: Condition: `json_bytes.len() > MAX_SETTINGS_JSON_BYTES` (`16_384`).
//!   Decision: enforces the pre-parse byte ceiling before UTF-8 decoding or `serde_json` allocation (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(InstallSettingsError::JsonByteLengthExceedsMaximum { actual_bytes: json_bytes.len(), max_bytes: MAX_SETTINGS_JSON_BYTES })`.
//! - `BRANCH-ADMIT-BYTES-INVALID-UTF8`: Condition: `json_bytes.len()` lies within `1..=MAX_SETTINGS_JSON_BYTES` and `std::str::from_utf8(json_bytes)` returns `Err(error)`.
//!   Decision: refuses non-UTF-8 configuration byte sequences ahead of JSON decoding (`XA-01`).
//!   Dependency: `std::str::from_utf8`.
//!   Outcome: returns `Err(InstallSettingsError::InvalidUtf8 { valid_up_to: error.valid_up_to() })`.
//! - `BRANCH-ADMIT-BYTES-MALFORMED-JSON`: Condition: `json_bytes` is valid bounded UTF-8 and `serde_json::from_str::<serde_json::Value>(text)` returns `Err(error)`.
//!   Decision: refuses syntactically invalid JSON without retaining raw untrusted document bytes (`XA-01`).
//!   Dependency: `serde_json::from_str`.
//!   Outcome: returns `Err(InstallSettingsError::MalformedJson { message: error.to_string() })`.
//! - `BRANCH-ADMIT-BYTES-DELEGATES-VALUE`: Condition: `json_bytes` parses into a bounded `serde_json::Value`.
//!   Decision: delegates depth checking, unknown-field refusal, type narrowing, and invariant validation to `Settings::admit_json_value`.
//!   Dependency: `serde_json::from_str` and `Settings::admit_json_value`.
//!   Outcome: returns the `SettingsReturn` produced by `Settings::admit_json_value(&value)`.
//!
//! Branches (`Settings::admit_json_value`):
//! - `BRANCH-ADMIT-VALUE-DEPTH-EXCEEDS-MAXIMUM`: Condition: iterative structural traversal of `value` observes nesting depth exceeding `MAX_SETTINGS_JSON_DEPTH` (`4`) (without recursion, preventing stack overflow on adversarial JSON under `XA-01`).
//!   Decision: refuses over-nested JSON values ahead of object inspection (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(InstallSettingsError::JsonDepthExceedsMaximum { max_depth: MAX_SETTINGS_JSON_DEPTH })`.
//! - `BRANCH-ADMIT-VALUE-NON-OBJECT`: Condition: nesting depth is within `MAX_SETTINGS_JSON_DEPTH` and `value` is not `serde_json::Value::Object`.
//!   Decision: refuses JSON arrays, strings, numbers, booleans, and `null` at the settings document root (`XA-01`).
//!   Dependency: `serde_json::Value::as_object`.
//!   Outcome: returns `Err(InstallSettingsError::ExpectedJsonObject)`.
//! - `BRANCH-ADMIT-VALUE-UNKNOWN-FIELD`: Condition: root JSON object contains any key not matching a variant in `InstallSettingsField::ALL`.
//!   Decision: fails closed on unrecognized top-level configuration keys so typos and injected settings never silently degrade (`XA-01`, `IC-04`).
//!   Dependency: `InstallSettingsField::name`.
//!   Outcome: returns `Err(InstallSettingsError::UnknownField { field_name })`.
//! - `BRANCH-ADMIT-VALUE-INVALID-FIELD-TYPE`: Condition: a recognized top-level field carries a JSON value of the wrong type (`null`, negative/fractional/out-of-range integer where `u32`/`u64` is required, non-string where a closed identifier spelling is required, or non-object for `store_root_scopes`).
//!   Decision: refuses wrongly typed or null field values without silent coercion (`XA-01`, `IC-04`).
//!   Dependency: `serde_json::Value::as_u64`, `serde_json::Value::as_str`, `serde_json::Value::as_object`, and `u32::try_from`.
//!   Outcome: returns `Err(InstallSettingsError::InvalidFieldType { field, expected_type })`.
//! - `BRANCH-ADMIT-VALUE-UNKNOWN-IDENTIFIER`: Condition: a string-typed field (`service_elevation_policy`, `default_operating_mode`, `default_swarm_provisioning`, `default_identity_onboarding`, `default_release_compatibility_set_form`, `ipc_endpoint_scope`, or a `store_root_scopes` value) carries text matching no closed variant of its owning identifier.
//!   Decision: narrows each closed identifier through its owning `try_from_name` admission function and refuses unrecognized spellings fail-closed (`XA-01`, `IC-04`).
//!   Dependency: `ServiceElevationPolicy::try_from_name`, `InstallOperatingMode::try_from_name`, `SwarmClientProvisioningMode::try_from_name`, `IdentityOnboardingMode::try_from_name`, `StorePermissionScope::try_from_name`, and `ReleaseCompatibilitySetFormDescriptor::try_from_name`.
//!   Outcome: returns `Err(InstallSettingsError::UnknownIdentifierValue { field, unrecognized_value })`.
//! - `BRANCH-ADMIT-VALUE-INVALID-STORE-ROOT-SCOPES`: Condition: `store_root_scopes` is a JSON object containing an unrecognized store-root key (not in `InstallStoreRootKind::ALL`) or a non-string scope value for a recognized store-root key.
//!   Decision: narrows each key via `InstallStoreRootKind::try_from_name` and requires a string `StorePermissionScope` spelling (`XA-01`, `SI-05`, `IC-04`).
//!   Dependency: `InstallStoreRootKind::try_from_name` and `serde_json::Value::as_str`.
//!   Outcome: returns `Err(InstallSettingsError::UnknownStoreRootKey { unrecognized_key })` or `Err(InstallSettingsError::InvalidStoreRootScopeType { root })`.
//! - `BRANCH-ADMIT-VALUE-CACHE-ONLY-DEFAULT-IDENTITY`: Condition: `default_operating_mode` is `"cache_only"` and `default_identity_onboarding` is omitted from the JSON object.
//!   Decision: defaults omitted `default_identity_onboarding` to `IdentityOnboardingMode::DisabledCacheOnly` (whereas omitted `default_identity_onboarding` under `FullNetworked` defaults to `IdentityOnboardingMode::CreateNewIdentity`), while passing any explicitly supplied value unchanged to `Settings::try_new` (`SI-19`, `SI-20`).
//!   Dependency: `Settings::try_new`.
//!   Outcome: delegates coherent `CacheOnly` defaults to `Settings::try_new` and returns `SettingsReturn`.
//! - `BRANCH-ADMIT-VALUE-VALID`: Condition: all keys are recognized, all present values narrow to their target types and closed identifiers, omitted operational fields receive documented defaults (including `StorePermissionScope::CurrentPrincipalOnly` for any omitted root in `store_root_scopes`), and `Settings::try_new` admits the resulting `SettingsConstructorParams`.
//!   Decision: delegates final schema, bound, six-root, mode/identity, and elevation/permission validation to `Settings::try_new`.
//!   Dependency: `Settings::try_new`.
//!   Outcome: returns `Ok(Settings)`.
//!
//! Branches (`Settings` accessors, `admits_service_facility`, and `admits_artifact_byte_length`):
//! - `BRANCH-SETTINGS-ACCESSORS`: Condition: any read-only accessor (`schema_version`, `active_probe_timeout_millis`, `checkpoint_lease_ttl_millis`, `max_install_artifact_bytes`, `service_elevation_policy`, `default_operating_mode`, `default_swarm_provisioning`, `default_identity_onboarding`, `default_release_compatibility_set_form`, `default_store_root_layout`, `outcome_record_version`, `default_idempotency_scope`) is called on `&Settings`.
//!   Decision: returns the stored validated field or fixed protocol version/scope constant (`SettlementOutcomeRecordVersion::V1`, `ExecutionIdempotencyScopeKind::StageExecution`) without mutation.
//!   Dependency: none.
//!   Outcome: returns the exact validated configuration value or reference.
//! - `BRANCH-SETTINGS-ADMITS-SERVICE-FACILITY-UNPRIVILEGED`: Condition: `admits_service_facility(&self, facility)` is called with an unprivileged user facility (`!facility.requires_elevation()`, i.e. `SystemdUser`, `LaunchdUserAgent`, or `WindowsScheduledTask`).
//!   Decision: admits persistent unprivileged user service facilities under every `ServiceElevationPolicy` (`SI-06`, `IC-03`).
//!   Dependency: `ServiceFacilityKind::requires_elevation`.
//!   Outcome: returns `true`.
//! - `BRANCH-SETTINGS-ADMITS-SERVICE-FACILITY-ELEVATED`: Condition: `admits_service_facility(&self, facility)` is called with an elevated system facility (`facility.requires_elevation()`, i.e. `SystemdSystem`, `LaunchdSystemDaemon`, or `WindowsService`).
//!   Decision: delegates to `self.service_elevation_policy.permits_elevated_facility()` (`false` on `RequireUserServiceOnly`; `true` on `PreferUserServiceFallback` and `PreferElevatedSystemService`) (`SI-06`, `IC-03`).
//!   Dependency: `ServiceFacilityKind::requires_elevation` and `ServiceElevationPolicy::permits_elevated_facility`.
//!   Outcome: returns `true` iff `self.service_elevation_policy` permits elevated system services.
//! - `BRANCH-SETTINGS-ADMITS-ARTIFACT-BYTE-LENGTH`: Condition: `admits_artifact_byte_length(&self, byte_length)` is called for a declared native artifact bundle size.
//!   Decision: checks `byte_length >= MIN_INSTALL_ARTIFACT_BYTES && byte_length <= self.max_install_artifact_bytes` (`SI-04`, `IC-02`).
//!   Dependency: none.
//!   Outcome: returns `true` iff `byte_length` is nonzero and does not exceed `self.max_install_artifact_bytes`.
//!
//! Branches (`InstallSettingsError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-ERROR-DISPLAY-REDACTED`: Condition: any `InstallSettingsError` variant is formatted via `std::fmt::Display`.
//!   Decision: formats a concise, secret-free diagnostic identifying the failing configuration rule, field, or bound without emitting raw untrusted JSON document bytes (`XA-01`, `IC-04`).
//!   Dependency: `InstallSettingsField::name`, `InstallStoreRootKind::name`, `IdentityOnboardingMode::name`, and `InstallStageDeclarationError::fmt`.
//!   Outcome: writes redacted diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DECLARATION`: Condition: `std::error::Error::source(&self)` is called on `InstallSettingsError::Declaration(error)`.
//!   Decision: surfaces the underlying `InstallStageDeclarationError` unchanged.
//!   Dependency: none.
//!   Outcome: returns `Some(error)`.
//! - `BRANCH-ERROR-SOURCE-DIRECT`: Condition: `std::error::Error::source(&self)` is called on any non-`Declaration` `InstallSettingsError` variant.
//!   Decision: reports no inner error source.
//!   Dependency: none.
//!   Outcome: returns `None`.

mod admission;
mod error_fmt;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error;
#[cfg(test)]
mod test_json;

pub use self::interface::{
    DEFAULT_ACTIVE_PROBE_TIMEOUT_MILLIS, DEFAULT_CHECKPOINT_LEASE_TTL_MILLIS,
    DEFAULT_MAX_INSTALL_ARTIFACT_BYTES, InstallSettingsError, InstallSettingsField,
    MAX_SETTINGS_JSON_BYTES, MAX_SETTINGS_JSON_DEPTH, MIN_INSTALL_ARTIFACT_BYTES,
    SETTINGS_SCHEMA_VERSION, ServiceElevationPolicy, ServiceElevationPolicyAdmissionReturn,
    Settings, SettingsConstructorParams, SettingsReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    SETTINGS_REGRESSION_CASES, SettingsConstructorParamsOverrides,
    arb_malformed_settings_json_bytes, arb_valid_settings, arb_valid_settings_json_bytes,
    build_settings, build_settings_constructor_params,
};
