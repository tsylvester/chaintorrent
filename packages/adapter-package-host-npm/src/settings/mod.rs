//! Loopback bind port, pre-parse request size ceiling, canonical registry host, client-evidence alias policy, call-deadline, and concurrency settings admission for `adapter-package-host-npm` over [`package_host_port::declaration`].
//!
//! This pre-fold configuration-intake folder narrows untrusted `serde_json::Value` settings documents for `PackageHostIdentifier::Npm` on entry ahead of fold admission, applies declared bounds and shipped defaults, refuses extra keys, unsupported schema versions, non-loopback or privileged bindings, non-portable registry hosts, and out-of-bounds operational ceilings with a distinct configuration refusal, and exposes zero custody, credential, transfer, or mutation authority (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
//!
//! Requirements:
//! - `XA-01`
//! - `XA-02`
//! - `PR-01`
//! - `PR-02`
//! - `PR-09`
//!
//! Architectural surface and owned types:
//! - Declared bounds and shipped defaults:
//!   - Document intake ceilings (`XA-01`): `MAX_SETTINGS_DOCUMENT_BYTES` (`4_096`, bounding untrusted JSON settings document byte length ahead of field extraction) and `MAX_SETTINGS_JSON_DEPTH` (`2`, bounding flat scalar-object JSON nesting depth so deeply nested untrusted payloads are refused before traversal).
//!   - Loopback bind port bounds (`XA-02`, `PR-01`): `MIN_LOOPBACK_BIND_PORT` (`1_024`, refusing `0` and privileged ports `1..=1_023` so unprivileged user daemons never require elevation and explicit configuration carries zero ephemeral-port ambiguity), `MAX_LOOPBACK_BIND_PORT` (`65_535`), and `DEFAULT_LOOPBACK_BIND_PORT` (`48_731`, non-privileged loopback port avoiding common developer-server defaults); bind address is fixed to loopback IPv4 `127.0.0.1` with zero host-address override setting so external network exposure is unrepresentable (`XA-02`).
//!   - Pre-parse request size ceiling default (`XA-01`, `XA-02`): `DEFAULT_PRE_PARSE_REQUEST_CEILING_BYTES` (`16_384`, `16 KiB`, strictly within `MIN_PRE_PARSE_REQUEST_CEILING_BYTES..=MAX_PRE_PARSE_REQUEST_CEILING_BYTES` `256..=65_536` from [`package_host_port::declaration`], accommodating scoped `GET`/`HEAD` npm requests and headers while bounding untrusted loopback bytes ahead of UTF-8 or HTTP parsing).
//!   - Portable canonical registry host default (`PR-09`): `DEFAULT_CANONICAL_REGISTRY_HOST` (`"https://registry.npmjs.org"`, validated by `CanonicalRegistryHost::try_new` from [`package_host_port::declaration`] so non-HTTPS, loopback, `localhost`, `.local`, IPv4/IPv6 literal, or `:port` origins never leak into `dist.tarball` URLs or committed lockfiles).
//!   - Client-evidence alias policy default (`PR-02`): `DEFAULT_ALIAS_EVIDENCE_POLICY` (`AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity` from [`package_host_port::declaration`]; local configuration may tighten to `AliasEvidencePolicy::SignedStatementOnly` and can never loosen to unverified or peer-testimony selection).
//!   - Process-boundary call deadline and concurrency bounds (`XA-01`, `XA-02`, `PR-01`): `MIN_CALL_DEADLINE_MILLIS` (`100`), `MAX_CALL_DEADLINE_MILLIS` (`60_000`), `DEFAULT_CALL_DEADLINE_MILLIS` (`5_000`); `MIN_CONCURRENT_LOOPBACK_REQUESTS` (`1`), `MAX_CONCURRENT_LOOPBACK_REQUESTS` (`256`), and `DEFAULT_MAX_CONCURRENT_LOOPBACK_REQUESTS` (`32`).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<<Identifier>, NpmPackageHostSettingsError>`, delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (`TryFrom<u8>`):
//!   - `NpmPackageHostSettingsDomain` (`NpmPackageHostSettingsDomainAdmissionReturn`; `Domain`, `SchemaVersion`, `Field`, spellings `"domain"`, `"schema_version"`, `"field"`, wire codes `1_u8..=3_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set domain names as text.
//!   - `NpmPackageHostSettingsSchemaVersion` (`NpmPackageHostSettingsSchemaVersionAdmissionReturn`; `V1`, spelling `"v1"`, wire code `1_u8`) identifying the admitted settings document schema version (`XA-01`).
//!   - `NpmPackageHostSettingsField` (`NpmPackageHostSettingsFieldAdmissionReturn`; `SchemaVersion`, `LoopbackBindPort`, `PreParseRequestCeilingBytes`, `CanonicalRegistryHost`, `AliasEvidencePolicy`, `CallDeadlineMillis`, `MaxConcurrentLoopbackRequests`, spellings `"schema_version"`, `"loopback_bind_port"`, `"pre_parse_request_ceiling_bytes"`, `"canonical_registry_host"`, `"alias_evidence_policy"`, `"call_deadline_millis"`, `"max_concurrent_loopback_requests"`, wire codes `1_u8..=7_u8`) typing JSON object keys and field-scoped type/overflow refusals.
//! - Owned validated settings value object `NpmPackageHostSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding private validated fields `(schema_version, loopback_bind_port, pre_parse_request_ceiling, canonical_registry_host, alias_evidence_policy, call_deadline_millis, max_concurrent_loopback_requests)`:
//!   - Boundary constructor `NpmPackageHostSettings::try_new(params: NpmPackageHostSettingsConstructorParams) -> NpmPackageHostSettingsReturn` (`Result<NpmPackageHostSettings, NpmPackageHostSettingsError>`) over `NpmPackageHostSettingsConstructorParams { pub schema_version: NpmPackageHostSettingsSchemaVersion, pub loopback_bind_port: u16, pub pre_parse_request_ceiling_bytes: u32, pub canonical_registry_host: String, pub alias_evidence_policy: AliasEvidencePolicy, pub call_deadline_millis: u32, pub max_concurrent_loopback_requests: u16 }`.
//!   - Field and fixed-posture accessors: `schema_version(&self) -> NpmPackageHostSettingsSchemaVersion`, `loopback_bind_port(&self) -> u16`, `pre_parse_request_ceiling(&self) -> PreParseRequestCeiling`, `canonical_registry_host(&self) -> &CanonicalRegistryHost`, `alias_evidence_policy(&self) -> AliasEvidencePolicy`, `call_deadline_millis(&self) -> u32`, `max_concurrent_loopback_requests(&self) -> u16`, plus fixed non-configurable protocol projections `member_identifier(&self) -> PackageHostIdentifier` (`PackageHostIdentifier::Npm`), `namespace(&self) -> PackageNamespaceIdentifier` (`PackageNamespaceIdentifier::Npm`), `authority_scope(&self) -> PackageHostAuthorityScope` (`PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe`), `metadata_store_policy(&self) -> MetadataStorePolicy` (`MetadataStorePolicy::ZeroLocalMetadataStore`), and `dist_tags_trust(&self) -> DistTagsTrustClass` (`DistTagsTrustClass::BestEffortMutableSourceState`) from [`package_host_port::declaration`].
//! - Standalone four-slot validating function `admit_npm_package_host_settings(deps: &AdmitNpmPackageHostSettingsDeps, params: AdmitNpmPackageHostSettingsParams, payload: serde_json::Value) -> AdmitNpmPackageHostSettingsReturn` (`AdmitNpmPackageHostSettingsFn`, `Result<NpmPackageHostSettings, NpmPackageHostSettingsError>`) over fieldless `AdmitNpmPackageHostSettingsDeps {}` and `AdmitNpmPackageHostSettingsParams {}`: narrows untrusted `serde_json::Value` on entry, checks document byte length and nesting depth, rejects non-object roots and unknown keys, applies shipped defaults for omitted optional keys, validates every present field against declared bounds and [`package_host_port::declaration`] constructors, and returns `NpmPackageHostSettings` or a distinct pre-fold configuration refusal.
//! - Secret-free uniquely owned thread-safe configuration refusal `NpmPackageHostSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, distinct from `PackageHostError` and runtime value refusals, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - `PackageHostDeclaration(PackageHostDeclarationError)` (carrying declaration validation errors from [`package_host_port::declaration`] unchanged via `Error::source`), `DocumentExceedsMaximumBytes { actual_bytes: usize, max_bytes: usize }`, `DocumentExceedsMaximumDepth { max_depth: usize }`, `DocumentNotJsonObject`, `UnknownSettingsField { field_name: String }`, `InvalidFieldType { field: NpmPackageHostSettingsField }`, `IntegerOverflow { field: NpmPackageHostSettingsField }`, `UnknownIdentifierName { domain: NpmPackageHostSettingsDomain, unrecognized_name: String }`, `UnknownWireCode { domain: NpmPackageHostSettingsDomain, wire_code: u8 }`, `LoopbackBindPortOutOfBounds { attempted_port: u16, min_port: u16, max_port: u16 }`, `CallDeadlineOutOfBounds { attempted_millis: u32, min_millis: u32, max_millis: u32 }`, and `MaxConcurrentRequestsOutOfBounds { attempted_requests: u16, min_requests: u16, max_requests: u16 }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for `NpmPackageHostSettingsConstructorParams`, `NpmPackageHostSettings`, `AdmitNpmPackageHostSettingsDeps`, `AdmitNpmPackageHostSettingsParams`, and valid settings JSON documents (`build_valid_npm_package_host_settings_json`).
//!   - Multi-sample deterministic seeded `proptest` valid-settings generators (`arb_npm_package_host_settings_json`, `build_npm_package_host_settings_samples`) covering omitted-field defaults, boundary ports (`1_024`, `65_535`), boundary pre-parse ceilings (`256`, `65_536`), both `AliasEvidencePolicy` variants, boundary deadlines (`100`, `60_000`), boundary concurrency (`1`, `256`), and portable HTTPS DNS origins, plus shrinking malformed-settings `proptest` generator (`arb_malformed_npm_package_host_settings_json`) and persisted `NpmPackageHostSettingsRegressionCase` fixtures replayed by the unit tests.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/adapter-package-host-npm/fuzz` exercising only the public and `test-support` surface across `admit_npm_package_host_settings`, `NpmPackageHostSettings::try_new`, and closed-set `try_from_name` / `try_from_wire_code` admissions, seeded from `arb_malformed_npm_package_host_settings_json` with reduced failing inputs persisted as `NpmPackageHostSettingsRegressionCase` fixtures replayed by the unit tests (`XA-01`).
//!
//! Branches (canonical closed-set ordering across `NpmPackageHostSettingsDomain`, `NpmPackageHostSettingsSchemaVersion`, and `NpmPackageHostSettingsField`):
//! - `BRANCH-SETTINGS-CLOSED-SET-ORDER`: Condition: closed-set members across `NpmPackageHostSettingsDomain`, `NpmPackageHostSettingsSchemaVersion`, and `NpmPackageHostSettingsField` are compared via `PartialOrd`/`Ord` or inserted into `BTreeSet`.
//!   Decision: derived `Ord` ranks every closed set in strictly ascending declaration and `wire_code` order matching its `ALL` slice.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending nonzero `wire_code` values.
//!
//! Branches (closed-set identifier `name`, `try_from_name`, `wire_code`, and `try_from_wire_code`):
//! - `BRANCH-SETTINGS-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any `NpmPackageHostSettingsDomain`, `NpmPackageHostSettingsSchemaVersion`, or `NpmPackageHostSettingsField` variant is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling or nonzero `u8` wire code.
//! - `BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target closed identifier's `ALL` slice.
//!   Decision: total comparison over `ALL` selects the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target closed identifier's `ALL` slice (including unsupported schema versions such as `"v0"` or `"v2"`, or unrecognized settings field names).
//!   Decision: spelling scan exhausts `ALL` without match and fails closed.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(NpmPackageHostSettingsError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target closed identifier's `ALL` slice.
//!   Decision: exhaustive `match` maps `wire_code` to its owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target closed identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: wire-code check refuses unrecognized code fail-closed.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(NpmPackageHostSettingsError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`NpmPackageHostSettings::try_new` and fixed-posture accessors):
//! - `BRANCH-SETTINGS-TRY-NEW-PORT-OUT-OF-BOUNDS`: Condition: `params.loopback_bind_port < MIN_LOOPBACK_BIND_PORT` (`1_024`, including `0` and privileged ports `1..=1_023`).
//!   Decision: rejects zero or privileged loopback bind port (`XA-02`, `PR-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(NpmPackageHostSettingsError::LoopbackBindPortOutOfBounds { attempted_port: params.loopback_bind_port, min_port: MIN_LOOPBACK_BIND_PORT, max_port: MAX_LOOPBACK_BIND_PORT })`.
//! - `BRANCH-SETTINGS-TRY-NEW-DEADLINE-OUT-OF-BOUNDS`: Condition: `params.loopback_bind_port` is in bounds and `params.call_deadline_millis` lies outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS` (`100..=60_000`).
//!   Decision: refuses zero/under-floor or unbounded process-boundary call deadline (`XA-01`, `PR-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(NpmPackageHostSettingsError::CallDeadlineOutOfBounds { attempted_millis: params.call_deadline_millis, min_millis: MIN_CALL_DEADLINE_MILLIS, max_millis: MAX_CALL_DEADLINE_MILLIS })`.
//! - `BRANCH-SETTINGS-TRY-NEW-CONCURRENCY-OUT-OF-BOUNDS`: Condition: port and deadline are in bounds and `params.max_concurrent_loopback_requests` lies outside `MIN_CONCURRENT_LOOPBACK_REQUESTS..=MAX_CONCURRENT_LOOPBACK_REQUESTS` (`1..=256`).
//!   Decision: refuses zero or unbounded concurrent loopback request ceiling (`XA-01`, `XA-02`).
//!   Dependency: none.
//!   Outcome: returns `Err(NpmPackageHostSettingsError::MaxConcurrentRequestsOutOfBounds { attempted_requests: params.max_concurrent_loopback_requests, min_requests: MIN_CONCURRENT_LOOPBACK_REQUESTS, max_requests: MAX_CONCURRENT_LOOPBACK_REQUESTS })`.
//! - `BRANCH-SETTINGS-TRY-NEW-DECLARATION-VALUE-REFUSAL`: Condition: scalar port, deadline, and concurrency bounds pass, and `PreParseRequestCeiling::try_new` or `CanonicalRegistryHost::try_new` from [`package_host_port::declaration`] fails (out-of-bounds ceiling outside `256..=65_536`, or non-HTTPS, loopback, `localhost`, `.local`, IPv4/IPv6 literal, or `:port` registry host).
//!   Decision: delegates ceiling and portable canonical host validation to [`package_host_port::declaration`] and carries `PackageHostDeclarationError` unchanged (`XA-01`, `PR-09`).
//!   Dependency: `PreParseRequestCeiling::try_new` and `CanonicalRegistryHost::try_new` from [`package_host_port::declaration`].
//!   Outcome: returns `Err(NpmPackageHostSettingsError::PackageHostDeclaration(error))`.
//! - `BRANCH-SETTINGS-TRY-NEW-VALID`: Condition: `try_new` receives all fields within declared bounds (`loopback_bind_port` in `1_024..=65_535`, `call_deadline_millis` in `100..=60_000`, `max_concurrent_loopback_requests` in `1..=256`) and valid [`package_host_port::declaration`] values (`PreParseRequestCeiling::try_new`, `CanonicalRegistryHost::try_new`).
//!   Decision: seals `NpmPackageHostSettings` with fixed non-configurable projections `PackageHostIdentifier::Npm`, `PackageNamespaceIdentifier::Npm`, `PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe`, `MetadataStorePolicy::ZeroLocalMetadataStore`, and `DistTagsTrustClass::BestEffortMutableSourceState`.
//!   Dependency: `PreParseRequestCeiling::try_new` and `CanonicalRegistryHost::try_new` from [`package_host_port::declaration`].
//!   Outcome: returns `Ok(NpmPackageHostSettings)`.
//!
//! Branches (`admit_npm_package_host_settings`):
//! - `BRANCH-ADMIT-SETTINGS-DOCUMENT-SIZE-OR-DEPTH-REFUSAL`: Condition: untrusted `payload: serde_json::Value` exceeds `MAX_SETTINGS_JSON_DEPTH` (`2`) or its serialized byte length exceeds `MAX_SETTINGS_DOCUMENT_BYTES` (`4_096`).
//!   Decision: enforces bounded JSON depth and byte-length ceilings ahead of field extraction (`XA-01`).
//!   Dependency: `serde_json::to_vec`.
//!   Outcome: returns `Err(NpmPackageHostSettingsError::DocumentExceedsMaximumDepth { max_depth: MAX_SETTINGS_JSON_DEPTH })` or `Err(NpmPackageHostSettingsError::DocumentExceedsMaximumBytes { actual_bytes, max_bytes: MAX_SETTINGS_DOCUMENT_BYTES })`.
//! - `BRANCH-ADMIT-SETTINGS-NON-OBJECT-REFUSAL`: Condition: `payload` passes depth and size bounds and is not a `serde_json::Value::Object` (`Null`, `Bool`, `Number`, `String`, or `Array`).
//!   Decision: rejects non-object configuration document fail-closed (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(NpmPackageHostSettingsError::DocumentNotJsonObject)`.
//! - `BRANCH-ADMIT-SETTINGS-UNKNOWN-FIELD-REFUSAL`: Condition: `payload` is a JSON object containing any key that fails `NpmPackageHostSettingsField::try_from_name` (including extra settings or attempted authority-widening keys such as `"bind_address"` or `"skip_alias_evidence"`).
//!   Decision: rejects every unrecognized key strictly so extra or weakening settings are never silently ignored (`XA-01`, `XA-02`).
//!   Dependency: `NpmPackageHostSettingsField::try_from_name`.
//!   Outcome: returns `Err(NpmPackageHostSettingsError::UnknownSettingsField { field_name })`.
//! - `BRANCH-ADMIT-SETTINGS-FIELD-TYPE-OR-OVERFLOW-REFUSAL`: Condition: all keys are recognized `NpmPackageHostSettingsField` variants, and a present field carries a wrong JSON value type (non-string for text/identifier fields; non-unsigned-integer, negative, float, or non-number for integer fields) or an unsigned integer exceeding target width (`u16::try_from` / `u32::try_from`).
//!   Decision: narrows each present JSON value by its field's expected scalar type using checked integer conversions with zero silent truncation (`XA-01`).
//!   Dependency: `u16::try_from`, `u32::try_from`.
//!   Outcome: returns `Err(NpmPackageHostSettingsError::InvalidFieldType { field })` or `Err(NpmPackageHostSettingsError::IntegerOverflow { field })`.
//! - `BRANCH-ADMIT-SETTINGS-SCHEMA-VERSION-REFUSAL`: Condition: present `"schema_version"` string fails `NpmPackageHostSettingsSchemaVersion::try_from_name`.
//!   Decision: refuses unsupported configuration schema version ahead of operational admission (`XA-01`).
//!   Dependency: `NpmPackageHostSettingsSchemaVersion::try_from_name`.
//!   Outcome: returns `Err(NpmPackageHostSettingsError::UnknownIdentifierName { domain: NpmPackageHostSettingsDomain::SchemaVersion, unrecognized_name })`.
//! - `BRANCH-ADMIT-SETTINGS-BOUNDS-OR-DECLARATION-REFUSAL`: Condition: all present keys have valid JSON scalar types and schema version, and either `"alias_evidence_policy"` fails `AliasEvidencePolicy::try_from_name` from [`package_host_port::declaration`] or `NpmPackageHostSettings::try_new` rejects out-of-bounds port, deadline, concurrency, pre-parse ceiling, or non-portable canonical registry host.
//!   Decision: delegates policy spelling admission to `AliasEvidencePolicy::try_from_name` and operational/declaration bounds to `NpmPackageHostSettings::try_new`, surfacing `PackageHostDeclarationError` unchanged (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
//!   Dependency: `AliasEvidencePolicy::try_from_name` from [`package_host_port::declaration`], `NpmPackageHostSettings::try_new`.
//!   Outcome: returns `Err(NpmPackageHostSettingsError)` (`PackageHostDeclaration`, `LoopbackBindPortOutOfBounds`, `CallDeadlineOutOfBounds`, or `MaxConcurrentRequestsOutOfBounds`).
//! - `BRANCH-ADMIT-SETTINGS-DEFAULTS-AND-OVERRIDES-VALID`: Condition: `payload` is a valid JSON object within `MAX_SETTINGS_DOCUMENT_BYTES` and `MAX_SETTINGS_JSON_DEPTH` containing only recognized keys (including `{}` with all optional keys omitted), where every present field passes type, version, policy, and bounds validation.
//!   Decision: backfills omitted optional fields from the shipped defaults (`V1`, `DEFAULT_LOOPBACK_BIND_PORT`, `DEFAULT_PRE_PARSE_REQUEST_CEILING_BYTES`, `DEFAULT_CANONICAL_REGISTRY_HOST`, `DEFAULT_ALIAS_EVIDENCE_POLICY`, `DEFAULT_CALL_DEADLINE_MILLIS`, `DEFAULT_MAX_CONCURRENT_LOOPBACK_REQUESTS`) and constructs `NpmPackageHostSettings` via `NpmPackageHostSettings::try_new`.
//!   Dependency: `NpmPackageHostSettingsSchemaVersion::try_from_name`, `AliasEvidencePolicy::try_from_name` from [`package_host_port::declaration`], `NpmPackageHostSettings::try_new`.
//!   Outcome: returns `Ok(NpmPackageHostSettings)`.
//!
//! Branches (`NpmPackageHostSettingsError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-SETTINGS-ERROR-DISPLAY-SECRET-FREE`: Condition: any `NpmPackageHostSettingsError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical identifier spellings, field names, wire codes, numeric bounds, or inner `PackageHostDeclarationError` messages with zero raw secret bytes.
//!   Dependency: `<Identifier>::name`, `PackageHostDeclarationError::fmt`.
//!   Outcome: writes a secret-free configuration-refusal diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-SETTINGS-ERROR-SOURCE-DELEGATE`: Condition: `self` is `NpmPackageHostSettingsError::PackageHostDeclaration(inner)`.
//!   Decision: exhaustive `match` surfaces the carried `PackageHostDeclarationError` reference unchanged as `std::error::Error::source`.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-SETTINGS-ERROR-SOURCE-NONE`: Condition: `self` is any local document, unknown-field, type, overflow, identifier, or numeric-bound variant of `NpmPackageHostSettingsError`.
//!   Decision: exhaustive `match` reports zero underlying callee error source.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` valid-settings and malformed-settings `proptest` generators):
//! - `BRANCH-SETTINGS-PROPTEST-VALID-BUILDERS`: Condition: caller requests `arb_npm_package_host_settings_json` or `build_npm_package_host_settings_samples`.
//!   Decision: generates valid `serde_json::Value` settings objects covering `{}` defaults, boundary ports, boundary pre-parse ceilings, both `AliasEvidencePolicy` variants, boundary deadlines and concurrency, and portable HTTPS DNS origins admitted by `admit_npm_package_host_settings`.
//!   Dependency: `AliasEvidencePolicy::name` from [`package_host_port::declaration`].
//!   Outcome: returns `BoxedStrategy<serde_json::Value>` or `Vec<serde_json::Value>` admitted by `admit_npm_package_host_settings`.
//! - `BRANCH-SETTINGS-PROPTEST-MALFORMED-GENERATORS`: Condition: caller requests `arb_malformed_npm_package_host_settings_json`.
//!   Decision: composes shrinking malformed `serde_json::Value` documents covering non-object roots, over-depth/oversized objects, unknown or authority-widening keys, unsupported schema versions, wrong scalar types, integer overflows, privileged/zero ports, out-of-bounds ceilings, non-portable/loopback/port-bearing hosts, unknown alias policies, and out-of-bounds deadlines or concurrency (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `BoxedStrategy<serde_json::Value>` emitting shrinking malformed settings documents refused by `admit_npm_package_host_settings`.

mod impl_identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admission;

use package_host_port::declaration::{
    AliasEvidencePolicy, CanonicalRegistryHost, CanonicalRegistryHostConstructorParams,
    DistTagsTrustClass, MetadataStorePolicy, PackageHostAuthorityScope, PackageHostIdentifier,
    PackageNamespaceIdentifier, PreParseRequestCeiling, PreParseRequestCeilingConstructorParams,
};
use serde_json::Value;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

impl NpmPackageHostSettings {
    /// Validates and seals [`NpmPackageHostSettingsConstructorParams`] into [`Self`].
    pub fn try_new(
        params: NpmPackageHostSettingsConstructorParams,
    ) -> NpmPackageHostSettingsReturn {
        if !(MIN_LOOPBACK_BIND_PORT..=MAX_LOOPBACK_BIND_PORT).contains(&params.loopback_bind_port) {
            return Err(NpmPackageHostSettingsError::LoopbackBindPortOutOfBounds {
                attempted_port: params.loopback_bind_port,
                min_port: MIN_LOOPBACK_BIND_PORT,
                max_port: MAX_LOOPBACK_BIND_PORT,
            });
        }
        if !(MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS)
            .contains(&params.call_deadline_millis)
        {
            return Err(NpmPackageHostSettingsError::CallDeadlineOutOfBounds {
                attempted_millis: params.call_deadline_millis,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            });
        }
        if !(MIN_CONCURRENT_LOOPBACK_REQUESTS..=MAX_CONCURRENT_LOOPBACK_REQUESTS)
            .contains(&params.max_concurrent_loopback_requests)
        {
            return Err(
                NpmPackageHostSettingsError::MaxConcurrentRequestsOutOfBounds {
                    attempted_requests: params.max_concurrent_loopback_requests,
                    min_requests: MIN_CONCURRENT_LOOPBACK_REQUESTS,
                    max_requests: MAX_CONCURRENT_LOOPBACK_REQUESTS,
                },
            );
        }
        let pre_parse_request_ceiling =
            PreParseRequestCeiling::try_new(PreParseRequestCeilingConstructorParams {
                max_bytes: params.pre_parse_request_ceiling_bytes,
            })
            .map_err(NpmPackageHostSettingsError::PackageHostDeclaration)?;
        let canonical_registry_host =
            CanonicalRegistryHost::try_new(CanonicalRegistryHostConstructorParams {
                origin: params.canonical_registry_host,
            })
            .map_err(NpmPackageHostSettingsError::PackageHostDeclaration)?;
        Ok(Self {
            schema_version: params.schema_version,
            loopback_bind_port: params.loopback_bind_port,
            pre_parse_request_ceiling,
            canonical_registry_host,
            alias_evidence_policy: params.alias_evidence_policy,
            call_deadline_millis: params.call_deadline_millis,
            max_concurrent_loopback_requests: params.max_concurrent_loopback_requests,
        })
    }

    /// Returns the admitted settings schema version.
    #[must_use]
    pub const fn schema_version(&self) -> NpmPackageHostSettingsSchemaVersion {
        self.schema_version
    }

    /// Returns the validated non-privileged loopback bind port.
    #[must_use]
    pub const fn loopback_bind_port(&self) -> u16 {
        self.loopback_bind_port
    }

    /// Returns the validated pre-parse loopback HTTP request byte ceiling.
    #[must_use]
    pub const fn pre_parse_request_ceiling(&self) -> PreParseRequestCeiling {
        self.pre_parse_request_ceiling
    }

    /// Returns the validated portable canonical HTTPS registry host origin.
    #[must_use]
    pub fn canonical_registry_host(&self) -> &CanonicalRegistryHost {
        &self.canonical_registry_host
    }

    /// Returns the admitted client-evidence alias policy.
    #[must_use]
    pub const fn alias_evidence_policy(&self) -> AliasEvidencePolicy {
        self.alias_evidence_policy
    }

    /// Returns the validated process-boundary call deadline in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u32 {
        self.call_deadline_millis
    }

    /// Returns the validated maximum concurrent loopback requests ceiling.
    #[must_use]
    pub const fn max_concurrent_loopback_requests(&self) -> u16 {
        self.max_concurrent_loopback_requests
    }

    /// Returns the fixed non-configurable package-host member identifier (`PackageHostIdentifier::Npm`).
    #[must_use]
    pub const fn member_identifier(&self) -> PackageHostIdentifier {
        PackageHostIdentifier::Npm
    }

    /// Returns the fixed non-configurable package namespace (`PackageNamespaceIdentifier::Npm`).
    #[must_use]
    pub const fn namespace(&self) -> PackageNamespaceIdentifier {
        PackageNamespaceIdentifier::Npm
    }

    /// Returns the fixed non-configurable least-authority scope (`PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe`).
    #[must_use]
    pub const fn authority_scope(&self) -> PackageHostAuthorityScope {
        PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe
    }

    /// Returns the fixed non-configurable metadata store policy (`MetadataStorePolicy::ZeroLocalMetadataStore`).
    #[must_use]
    pub const fn metadata_store_policy(&self) -> MetadataStorePolicy {
        MetadataStorePolicy::ZeroLocalMetadataStore
    }

    /// Returns the fixed non-configurable dist-tags trust class (`DistTagsTrustClass::BestEffortMutableSourceState`).
    #[must_use]
    pub const fn dist_tags_trust(&self) -> DistTagsTrustClass {
        DistTagsTrustClass::BestEffortMutableSourceState
    }
}

fn check_json_depth(root: &Value) -> Result<(), NpmPackageHostSettingsError> {
    let mut stack = vec![(root, 1_usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_SETTINGS_JSON_DEPTH {
            return Err(NpmPackageHostSettingsError::DocumentExceedsMaximumDepth {
                max_depth: MAX_SETTINGS_JSON_DEPTH,
            });
        }
        match node {
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
            Value::Array(items) => {
                if !items.is_empty() {
                    let next_depth = depth.checked_add(1).ok_or(
                        NpmPackageHostSettingsError::DocumentExceedsMaximumDepth {
                            max_depth: MAX_SETTINGS_JSON_DEPTH,
                        },
                    )?;
                    if next_depth > MAX_SETTINGS_JSON_DEPTH {
                        return Err(NpmPackageHostSettingsError::DocumentExceedsMaximumDepth {
                            max_depth: MAX_SETTINGS_JSON_DEPTH,
                        });
                    }
                    for item in items {
                        stack.push((item, next_depth));
                    }
                }
            }
            Value::Object(map) => {
                if !map.is_empty() {
                    let next_depth = depth.checked_add(1).ok_or(
                        NpmPackageHostSettingsError::DocumentExceedsMaximumDepth {
                            max_depth: MAX_SETTINGS_JSON_DEPTH,
                        },
                    )?;
                    if next_depth > MAX_SETTINGS_JSON_DEPTH {
                        return Err(NpmPackageHostSettingsError::DocumentExceedsMaximumDepth {
                            max_depth: MAX_SETTINGS_JSON_DEPTH,
                        });
                    }
                    for value in map.values() {
                        stack.push((value, next_depth));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Narrows an untrusted `serde_json::Value` settings document for `PackageHostIdentifier::Npm` on entry ahead of fold admission (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-ADMIT-SETTINGS-DEFAULTS-AND-OVERRIDES-VALID, BRANCH-ADMIT-SETTINGS-UNKNOWN-FIELD-REFUSAL
/// // Contract: admit_npm_package_host_settings backfills omitted keys in `{}` from shipped defaults and refuses unknown keys fail-closed.
/// // Arrange: `{}` and an object containing an unrecognized `"bind_address"` key.
/// // Act: invoke admit_npm_package_host_settings on both payloads.
/// // Assert: `{}` returns shipped defaults and `"bind_address"` returns UnknownSettingsField.
/// use adapter_package_host_npm::settings::{
///     AdmitNpmPackageHostSettingsDeps, AdmitNpmPackageHostSettingsParams,
///     DEFAULT_LOOPBACK_BIND_PORT, NpmPackageHostSettingsError, admit_npm_package_host_settings,
/// };
/// use serde_json::{Map, Value};
///
/// // Arrange
/// let deps = AdmitNpmPackageHostSettingsDeps {};
/// let params = AdmitNpmPackageHostSettingsParams {};
/// let empty = Value::Object(Map::new());
/// let mut bad_map = Map::new();
/// bad_map.insert("bind_address".to_owned(), Value::String("0.0.0.0".to_owned()));
///
/// // Act
/// let ok = admit_npm_package_host_settings(&deps, params, empty)?;
/// let err = admit_npm_package_host_settings(&deps, params, Value::Object(bad_map));
///
/// // Assert
/// assert_eq!(ok.loopback_bind_port(), DEFAULT_LOOPBACK_BIND_PORT);
/// assert_eq!(
///     err,
///     Err(NpmPackageHostSettingsError::UnknownSettingsField {
///         field_name: "bind_address".to_owned(),
///     })
/// );
/// # Ok::<(), NpmPackageHostSettingsError>(())
/// ```
pub fn admit_npm_package_host_settings(
    _deps: &AdmitNpmPackageHostSettingsDeps,
    _params: AdmitNpmPackageHostSettingsParams,
    payload: Value,
) -> AdmitNpmPackageHostSettingsReturn {
    check_json_depth(&payload)?;
    let serialized = serde_json::to_vec(&payload)
        .map_err(|_| NpmPackageHostSettingsError::DocumentNotJsonObject)?;
    if serialized.len() > MAX_SETTINGS_DOCUMENT_BYTES {
        return Err(NpmPackageHostSettingsError::DocumentExceedsMaximumBytes {
            actual_bytes: serialized.len(),
            max_bytes: MAX_SETTINGS_DOCUMENT_BYTES,
        });
    }
    let Value::Object(map) = payload else {
        return Err(NpmPackageHostSettingsError::DocumentNotJsonObject);
    };

    let mut typed_entries = Vec::with_capacity(map.len());
    for (key, value) in map {
        let field = NpmPackageHostSettingsField::try_from_name(&key).map_err(|_| {
            NpmPackageHostSettingsError::UnknownSettingsField {
                field_name: key.clone(),
            }
        })?;
        typed_entries.push((field, value));
    }

    let mut schema_version_text: Option<String> = None;
    let mut loopback_bind_port = DEFAULT_LOOPBACK_BIND_PORT;
    let mut pre_parse_request_ceiling_bytes = DEFAULT_PRE_PARSE_REQUEST_CEILING_BYTES;
    let mut canonical_registry_host = DEFAULT_CANONICAL_REGISTRY_HOST.to_owned();
    let mut alias_evidence_policy_text: Option<String> = None;
    let mut call_deadline_millis = DEFAULT_CALL_DEADLINE_MILLIS;
    let mut max_concurrent_loopback_requests = DEFAULT_MAX_CONCURRENT_LOOPBACK_REQUESTS;

    for (field, value) in typed_entries {
        match field {
            NpmPackageHostSettingsField::SchemaVersion => {
                let Value::String(text) = value else {
                    return Err(NpmPackageHostSettingsError::InvalidFieldType { field });
                };
                schema_version_text = Some(text);
            }
            NpmPackageHostSettingsField::LoopbackBindPort => {
                let raw = value
                    .as_u64()
                    .ok_or(NpmPackageHostSettingsError::InvalidFieldType { field })?;
                loopback_bind_port = u16::try_from(raw)
                    .map_err(|_| NpmPackageHostSettingsError::IntegerOverflow { field })?;
            }
            NpmPackageHostSettingsField::PreParseRequestCeilingBytes => {
                let raw = value
                    .as_u64()
                    .ok_or(NpmPackageHostSettingsError::InvalidFieldType { field })?;
                pre_parse_request_ceiling_bytes = u32::try_from(raw)
                    .map_err(|_| NpmPackageHostSettingsError::IntegerOverflow { field })?;
            }
            NpmPackageHostSettingsField::CanonicalRegistryHost => {
                let Value::String(text) = value else {
                    return Err(NpmPackageHostSettingsError::InvalidFieldType { field });
                };
                canonical_registry_host = text;
            }
            NpmPackageHostSettingsField::AliasEvidencePolicy => {
                let Value::String(text) = value else {
                    return Err(NpmPackageHostSettingsError::InvalidFieldType { field });
                };
                alias_evidence_policy_text = Some(text);
            }
            NpmPackageHostSettingsField::CallDeadlineMillis => {
                let raw = value
                    .as_u64()
                    .ok_or(NpmPackageHostSettingsError::InvalidFieldType { field })?;
                call_deadline_millis = u32::try_from(raw)
                    .map_err(|_| NpmPackageHostSettingsError::IntegerOverflow { field })?;
            }
            NpmPackageHostSettingsField::MaxConcurrentLoopbackRequests => {
                let raw = value
                    .as_u64()
                    .ok_or(NpmPackageHostSettingsError::InvalidFieldType { field })?;
                max_concurrent_loopback_requests = u16::try_from(raw)
                    .map_err(|_| NpmPackageHostSettingsError::IntegerOverflow { field })?;
            }
        }
    }

    let schema_version = match schema_version_text {
        Some(text) => NpmPackageHostSettingsSchemaVersion::try_from_name(&text)?,
        None => NpmPackageHostSettingsSchemaVersion::V1,
    };
    let alias_evidence_policy = match alias_evidence_policy_text {
        Some(text) => AliasEvidencePolicy::try_from_name(&text)
            .map_err(NpmPackageHostSettingsError::PackageHostDeclaration)?,
        None => DEFAULT_ALIAS_EVIDENCE_POLICY,
    };

    NpmPackageHostSettings::try_new(NpmPackageHostSettingsConstructorParams {
        schema_version,
        loopback_bind_port,
        pre_parse_request_ceiling_bytes,
        canonical_registry_host,
        alias_evidence_policy,
        call_deadline_millis,
        max_concurrent_loopback_requests,
    })
}
