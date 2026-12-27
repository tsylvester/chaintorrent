//! Holder-scoped macOS `pf` anchor and Application Firewall rule-label prefix, listening port-range envelope, consent policy, and call-deadline settings admission narrowing untrusted JSON documents for `FirewallIdentifier::Macos` (`fuzz/fuzz_targets/settings.rs`) over [`firewall_port::declaration`].
//!
//! This leaf adapter-settings folder owns the non-configurable macOS platform constants, closed settings-domain and backend-mode identifiers, validated `MacosFirewallSettings` value object, distinct pre-fold `MacosFirewallSettingsError` configuration refusal, and four-slot validating admission function `admit_macos_firewall_settings` consumed by sibling `adapter-firewall-macos` folders and composition-root pre-fold configuration intake.
//!
//! Requirements:
//! - `XA-01`
//! - `SI-19`
//! - `ST-06`
//!
//! Architectural surface and owned types:
//! - Non-configurable OS, schema, pre-parse intake, and operational bound constants (never user-configurable settings; rationale: `ST-01` forbids exposing fixed platform identities or loosening safety ceilings as settings, and `XA-01` bounds untrusted JSON intake ahead of field extraction):
//!   - Platform and schema constants: `MACOS_FIREWALL_PLATFORM` (`FirewallIdentifier::Macos` from [`firewall_port::declaration`]), `MACOS_SETTINGS_SCHEMA_VERSION` (`1_u16`, sole admitted additive settings schema version), `MAX_MACOS_SETTINGS_DOCUMENT_BYTES` (`8_192_usize`, pre-extraction structural byte ceiling), `MAX_MACOS_SETTINGS_JSON_DEPTH` (`4_usize`, maximum JSON nesting depth), and `MAX_MACOS_SETTINGS_OBJECT_KEYS` (`16_usize`, maximum top-level object key count).
//!   - macOS `pf` anchor and Application Firewall rule-label bounds: `MACOS_PF_ANCHOR_MAX_BYTES` (`63_usize`, matching macOS `pf` anchor identifier ceiling strictly inside `MAX_FIREWALL_RULE_LABEL_BYTES` from [`firewall_port::declaration`]), `MIN_MACOS_RULE_PREFIX_BYTES` (`MIN_FIREWALL_RULE_LABEL_BYTES`, `1_usize`), `MAX_MACOS_RULE_PREFIX_BYTES` (`48_usize`, reserving suffix headroom within `MACOS_PF_ANCHOR_MAX_BYTES` and `MAX_FIREWALL_RULE_LABEL_BYTES`), `DEFAULT_MACOS_PF_ANCHOR_NAMESPACE` (`"com.chaintorrent.pf"`), and `DEFAULT_MACOS_RULE_LABEL_PREFIX` (`"chaintorrent.macos"`).
//!   - Port-envelope and explicit-span bounds (`ST-06`): `MIN_MACOS_ENVELOPE_PORT` (`MIN_UNPRIVILEGED_FIREWALL_PORT`, `1_024_u16`, confining host firewall listening envelopes to unprivileged ports so privileged system ports `1..=1_023` are never opened), `DEFAULT_MACOS_ENVELOPE_START_PORT` (`49_152_u16`), `DEFAULT_MACOS_ENVELOPE_END_PORT` (`MAX_FIREWALL_PORT`, `65_535_u16`), `MIN_MACOS_EXPLICIT_PORT_SPAN` (`1_u16`), `MAX_MACOS_EXPLICIT_PORT_SPAN` (`MAX_EXPLICIT_FIREWALL_PORT_SPAN`, `64_u16`), and `DEFAULT_MACOS_MAX_EXPLICIT_PORT_SPAN` (`16_u16`).
//!   - Consent, privilege, and seeding defaults (`SI-19`, `ST-06`): `DEFAULT_MACOS_PORT_SELECTION_MODE` (`FirewallPortSelectionMode::Random`), `DEFAULT_MACOS_INTERFACE_SCOPE` (`FirewallInterfaceScope::All`), `DEFAULT_MACOS_PORT_MAPPING_POLICY` (`FirewallPortMappingPolicy::On`), `DEFAULT_MACOS_CONSENT_POLICY` (`FirewallConsentPolicy::Prompt`, fail-closed interactive approval default), and `DEFAULT_MACOS_PRIVILEGE_SCOPE` (`FirewallPrivilegeScope::UnprivilegedApplicationPrompt`, least-privilege non-elevated default).
//!   - Call-deadline and retry-backoff bounds: `MIN_MACOS_CALL_DEADLINE_MILLIS` (`500_u64`), `MAX_MACOS_CALL_DEADLINE_MILLIS` (`60_000_u64`), `DEFAULT_MACOS_CALL_DEADLINE_MILLIS` (`10_000_u64`), `MAX_MACOS_RETRY_ATTEMPTS` (`5_u8`), `DEFAULT_MACOS_RETRY_ATTEMPTS` (`2_u8`), `MIN_MACOS_RETRY_BACKOFF_MILLIS` (`100_u64`), `MAX_MACOS_RETRY_BACKOFF_MILLIS` (`5_000_u64`), and `DEFAULT_MACOS_RETRY_BACKOFF_MILLIS` (`250_u64`).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero production `Default` impls), each declaring `ALL` in strictly ascending `Ord` and `wire_code` order, total `const fn name(self) -> &'static str`, total `const fn wire_code(self) -> u8`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<&str>`), and boundary wire-code admission `try_from_wire_code(code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`):
//!   - `MacosFirewallSettingsDomain` (`MacosFirewallSettingsDomainAdmissionReturn`; `Domain` `1_u8` `"domain"`, `SettingsField` `2_u8` `"settings_field"`, `BackendMode` `3_u8` `"backend_mode"`) typing `UnknownIdentifierName` and `UnknownWireCode` refusals without holding domain names as text.
//!   - `MacosFirewallSettingsField` (`MacosFirewallSettingsFieldAdmissionReturn`), covering every admitted JSON key in ascending wire-code order:
//!     - Schema, namespace, and port-envelope fields: `SchemaVersion` (`1_u8`, `"schema_version"`), `PfAnchorName` (`2_u8`, `"pf_anchor_name"`), `RuleLabelPrefix` (`3_u8`, `"rule_label_prefix"`), `BackendMode` (`4_u8`, `"backend_mode"`), `AdmittedPortRangeStart` (`5_u8`, `"admitted_port_range_start"`), `AdmittedPortRangeEnd` (`6_u8`, `"admitted_port_range_end"`), and `MaxExplicitPortSpan` (`7_u8`, `"max_explicit_port_span"`).
//!     - Policy and call-budget fields: `DefaultPortSelectionMode` (`8_u8`, `"default_port_selection_mode"`), `DefaultInterfaceScope` (`9_u8`, `"default_interface_scope"`), `DefaultPortMappingPolicy` (`10_u8`, `"default_port_mapping_policy"`), `DefaultConsentPolicy` (`11_u8`, `"default_consent_policy"`), `DefaultPrivilegeScope` (`12_u8`, `"default_privilege_scope"`), `CallDeadlineMillis` (`13_u8`, `"call_deadline_millis"`), `MaxRetryAttempts` (`14_u8`, `"max_retry_attempts"`), and `RetryBackoffMillis` (`15_u8`, `"retry_backoff_millis"`).
//!   - `MacosFirewallBackendMode` (`MacosFirewallBackendModeAdmissionReturn`; `ApplicationFirewallOnly` `1_u8` `"application_firewall_only"` default, `PfAnchorWithAppFallback` `2_u8` `"pf_anchor_with_app_fallback"`, `PfAnchorOnly` `3_u8` `"pf_anchor_only"`), exposing total `const fn admits_privilege_scope(self, scope: FirewallPrivilegeScope) -> bool` (`ApplicationFirewallOnly` admitting `UnprivilegedApplicationPrompt` alone, `PfAnchorWithAppFallback` admitting both scopes, and `PfAnchorOnly` admitting `ElevatedSystemRule` alone).
//! - Owned validated settings value object, constructor params, and four-slot standalone validating admission (`zero` production `Default` impls on settings, params, deps, or errors so unvalidated defaults are never fabricated implicitly):
//!   - `MacosFirewallSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), holding private validated fields `schema_version: u16`, `pf_anchor_name: FirewallRuleLabel`, `rule_label_prefix: FirewallRuleLabel`, `backend_mode: MacosFirewallBackendMode`, `admitted_port_envelope: FirewallPortRange`, `max_explicit_port_span: u16`, `default_port_selection_mode: FirewallPortSelectionMode`, `default_interface_scope: FirewallInterfaceScope`, `default_port_mapping_policy: FirewallPortMappingPolicy`, `default_consent_policy: FirewallConsentPolicy`, `default_privilege_scope: FirewallPrivilegeScope`, `call_deadline_millis: u64`, `max_retry_attempts: u8`, and `retry_backoff_millis: u64`.
//!   - Constructed exclusively via `MacosFirewallSettings::try_new(params: MacosFirewallSettingsConstructorParams) -> AdmitMacosFirewallSettingsReturn` (where `MacosFirewallSettingsConstructorParams` carries the validated or raw typed fields before invariant enforcement) and exposing read-only getters for every field plus `const fn platform(&self) -> FirewallIdentifier` returning `MACOS_FIREWALL_PLATFORM`.
//!   - Standalone validating four-slot signature: fieldless `AdmitMacosFirewallSettingsDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), fieldless `AdmitMacosFirewallSettingsParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), untrusted `payload: serde_json::Value`, return alias `AdmitMacosFirewallSettingsReturn = Result<MacosFirewallSettings, MacosFirewallSettingsError>`, function-pointer alias `AdmitMacosFirewallSettingsFn = fn(&AdmitMacosFirewallSettingsDeps, AdmitMacosFirewallSettingsParams, serde_json::Value) -> AdmitMacosFirewallSettingsReturn`, and `pub fn admit_macos_firewall_settings(deps: &AdmitMacosFirewallSettingsDeps, params: AdmitMacosFirewallSettingsParams, payload: serde_json::Value) -> AdmitMacosFirewallSettingsReturn`.
//! - Distinct pre-fold configuration refusal `MacosFirewallSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; zero `Default` impl, zero `Arc`/`Rc`, secret-free `Display`, separate from runtime family `FirewallError`):
//!   - Upstream callee variant delegating `std::error::Error::source` to `Some(inner)`: `FirewallDeclaration(FirewallDeclarationError)`.
//!   - Closed-set identifier refusal variants: `UnknownIdentifierName { domain: MacosFirewallSettingsDomain, unrecognized_name: String }` and `UnknownWireCode { domain: MacosFirewallSettingsDomain, unrecognized_code: u8 }`.
//!   - Pre-extraction JSON boundary refusal variants: `NonObjectDocument`, `DocumentExceedsSizeCeiling { observed_bytes: usize, max_bytes: usize }`, `DocumentExceedsDepthCeiling { observed_depth: usize, max_depth: usize }`, `DocumentExceedsKeyCeiling { observed_keys: usize, max_keys: usize }`, `UnknownSettingKey { unrecognized_key: String }`, `MissingRequiredField { field: MacosFirewallSettingsField }`, `InvalidFieldType { field: MacosFirewallSettingsField }`, and `UnsupportedSchemaVersion { found_version: u16, supported_version: u16 }`.
//!   - Namespace, port-envelope, and backend refusal variants: `PfAnchorNameExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `RuleLabelPrefixExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `PrivilegedPortEnvelopeRefused { start_port: u16, min_unprivileged_port: u16 }`, `ExplicitPortSpanOutOfBounds { span: u16, min_span: u16, max_allowed_span: u16 }`, and `IncompatibleBackendAndPrivilegeScope { backend_mode: MacosFirewallBackendMode, privilege_scope: FirewallPrivilegeScope }`.
//!   - Deadline and retry refusal variants: `CallDeadlineOutOfBounds { deadline_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryAttemptsExceedMaximum { attempts: u8, max_attempts: u8 }`, and `RetryBackoffOutOfBounds { backoff_millis: u64, min_millis: u64, max_allowed_millis: u64 }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, `mock.rs` exports `<Type>Overrides` and `build_<type>` builders for `AdmitMacosFirewallSettingsDeps`, `AdmitMacosFirewallSettingsParams`, `MacosFirewallSettingsConstructorParams`, `MacosFirewallSettings`, valid JSON settings-document builders, and shrinking malformed-settings generators feeding both unit tests and `fuzz/fuzz_targets/settings.rs`.
//! - Coverage-guided fuzz target contract (`fuzz/fuzz_targets/settings.rs`, `fuzz/Cargo.toml`):
//!   - Sets `MAX_FUZZ_INPUT_BYTES` (`16_384_usize`, strictly exceeding `MAX_MACOS_SETTINGS_DOCUMENT_BYTES` `8_192_usize` so both in-ceiling and over-ceiling documents execute), bounded execution budget (`max_runs = 100_000` or `max_duration_secs = 60`), and execution cadence restricted to `orchestrate`-dispatched `run-checks` fuzz runs.
//!   - Seeded from `test-support` shrinking malformed-settings generators with minimized failing inputs persisted as regression fixtures replayed by `src/settings/test.rs`.
//!   - Exercises `admit_macos_firewall_settings` (parsing bounded fuzzed byte slices via `serde_json::from_slice`) and every closed-set boundary admission (`MacosFirewallSettingsDomain::{try_from_name, try_from_wire_code}`, `MacosFirewallSettingsField::{try_from_name, try_from_wire_code}`, and `MacosFirewallBackendMode::{try_from_name, try_from_wire_code}`), proving panic-free termination and typed `MacosFirewallSettingsError` refusal on malformed input.
//!
//! Branches (closed-set canonical `Ord`, `ALL`, `name`, `wire_code`, `try_from_name`, `try_from_wire_code`, and `MacosFirewallBackendMode::admits_privilege_scope`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `MacosFirewallSettingsDomain`, `MacosFirewallSettingsField`, and `MacosFirewallBackendMode` is compared under `Ord`, `wire_code`, and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every closed-set identifier in strictly ascending `ALL` and `wire_code` order. Dependency: `Ord::cmp`.
//!   Outcome: `ALL`, `wire_code`, and `BTreeSet` iteration orders agree strictly.
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any variant of `MacosFirewallSettingsDomain`, `MacosFirewallSettingsField`, or `MacosFirewallBackendMode` is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and distinct non-zero `u8` wire code. Dependency: none.
//!   Outcome: returns the variant's distinct canonical static spelling or wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one canonical spelling in the target identifier's `ALL` slice via `try_from_name` or `TryFrom<&str>`.
//!   Decision: total scan across `ALL` selects the unique variant owning `name`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice via `try_from_name` or `TryFrom<&str>`.
//!   Decision: total scan exhausts `ALL` and fails closed with the target's typed `MacosFirewallSettingsDomain`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(MacosFirewallSettingsError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `code` matches one wire code in the target identifier's `ALL` slice via `try_from_wire_code` or `TryFrom<u8>`.
//!   Decision: total scan across `ALL` selects the unique variant owning `code`. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `code` matches no wire code in the target identifier's `ALL` slice via `try_from_wire_code` or `TryFrom<u8>`.
//!   Decision: total scan exhausts `ALL` and fails closed with the target's typed `MacosFirewallSettingsDomain`. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(MacosFirewallSettingsError::UnknownWireCode { domain, unrecognized_code: code })`.
//! - `BRANCH-BACKEND-MODE-PRIVILEGE-SCOPE-ADMITTED`: Condition: `(self, scope)` is `(ApplicationFirewallOnly, UnprivilegedApplicationPrompt)`, `(PfAnchorWithAppFallback, UnprivilegedApplicationPrompt | ElevatedSystemRule)`, or `(PfAnchorOnly, ElevatedSystemRule)`.
//!   Decision: exhaustive `match` admits privilege scopes supported by the selected macOS firewall backend posture. Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-BACKEND-MODE-PRIVILEGE-SCOPE-REFUSED`: Condition: `(self, scope)` is `(ApplicationFirewallOnly, ElevatedSystemRule)` or `(PfAnchorOnly, UnprivilegedApplicationPrompt)`.
//!   Decision: exhaustive `match` refuses privilege scopes incompatible with the selected macOS firewall backend posture. Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`MacosFirewallSettings::try_new` and `MacosFirewallSettings::platform`):
//! - `BRANCH-SETTINGS-UNSUPPORTED-SCHEMA-VERSION`: Condition: `params.schema_version != MACOS_SETTINGS_SCHEMA_VERSION` (`1_u16`).
//!   Decision: refuses undeclared settings schema versions fail-closed. Dependency: none.
//!   Outcome: returns `Err(MacosFirewallSettingsError::UnsupportedSchemaVersion { found_version: params.schema_version, supported_version: MACOS_SETTINGS_SCHEMA_VERSION })`.
//! - `BRANCH-SETTINGS-PF-ANCHOR-EXCEEDS-MAXIMUM`: Condition: `params.schema_version == MACOS_SETTINGS_SCHEMA_VERSION` and `params.pf_anchor_name.as_str().len() > MACOS_PF_ANCHOR_MAX_BYTES` (`63`).
//!   Decision: refuses macOS `pf` anchor names exceeding `MACOS_PF_ANCHOR_MAX_BYTES`. Dependency: `FirewallRuleLabel::as_str` from [`firewall_port::declaration`].
//!   Outcome: returns `Err(MacosFirewallSettingsError::PfAnchorNameExceedsMaximum { actual_bytes: params.pf_anchor_name.as_str().len(), max_bytes: MACOS_PF_ANCHOR_MAX_BYTES })`.
//! - `BRANCH-SETTINGS-RULE-PREFIX-EXCEEDS-MAXIMUM`: Condition: schema version and `pf` anchor length hold and `params.rule_label_prefix.as_str().len() > MAX_MACOS_RULE_PREFIX_BYTES` (`48`).
//!   Decision: refuses rule-label prefixes that leave insufficient suffix headroom inside macOS `pf` anchor and rule-label ceilings. Dependency: `FirewallRuleLabel::as_str` from [`firewall_port::declaration`].
//!   Outcome: returns `Err(MacosFirewallSettingsError::RuleLabelPrefixExceedsMaximum { actual_bytes: params.rule_label_prefix.as_str().len(), max_bytes: MAX_MACOS_RULE_PREFIX_BYTES })`.
//! - `BRANCH-SETTINGS-PRIVILEGED-PORT-ENVELOPE-REFUSED`: Condition: anchor and prefix bounds hold and `params.admitted_port_envelope.start_port() < MIN_MACOS_ENVELOPE_PORT` (`1_024_u16`).
//!   Decision: refuses listening port envelopes overlapping privileged system ports `1..=1_023`. Dependency: `FirewallPortRange::start_port` from [`firewall_port::declaration`].
//!   Outcome: returns `Err(MacosFirewallSettingsError::PrivilegedPortEnvelopeRefused { start_port: params.admitted_port_envelope.start_port(), min_unprivileged_port: MIN_MACOS_ENVELOPE_PORT })`.
//! - `BRANCH-SETTINGS-EXPLICIT-SPAN-OUT-OF-BOUNDS`: Condition: port envelope is unprivileged and `params.max_explicit_port_span < MIN_MACOS_EXPLICIT_PORT_SPAN` (`1`) or `params.max_explicit_port_span > MAX_MACOS_EXPLICIT_PORT_SPAN.min(params.admitted_port_envelope.port_count())`.
//!   Decision: caps explicit multi-port spans to both `MAX_MACOS_EXPLICIT_PORT_SPAN` (`64`) and the admitted envelope's exact port count. Dependency: `FirewallPortRange::port_count` from [`firewall_port::declaration`].
//!   Outcome: returns `Err(MacosFirewallSettingsError::ExplicitPortSpanOutOfBounds { span: params.max_explicit_port_span, min_span: MIN_MACOS_EXPLICIT_PORT_SPAN, max_allowed_span })`.
//! - `BRANCH-SETTINGS-BACKEND-PRIVILEGE-INCOMPATIBLE`: Condition: port bounds hold and `!params.backend_mode.admits_privilege_scope(params.default_privilege_scope)`.
//!   Decision: refuses contradictory macOS backend mode and default privilege scope pairs ahead of adapter construction. Dependency: `MacosFirewallBackendMode::admits_privilege_scope`.
//!   Outcome: returns `Err(MacosFirewallSettingsError::IncompatibleBackendAndPrivilegeScope { backend_mode: params.backend_mode, privilege_scope: params.default_privilege_scope })`.
//! - `BRANCH-SETTINGS-CALL-DEADLINE-OUT-OF-BOUNDS`: Condition: backend/privilege posture holds and `params.call_deadline_millis < MIN_MACOS_CALL_DEADLINE_MILLIS` (`500`) or `params.call_deadline_millis > MAX_MACOS_CALL_DEADLINE_MILLIS` (`60_000`).
//!   Decision: refuses call deadlines outside declared operational bounds. Dependency: none.
//!   Outcome: returns `Err(MacosFirewallSettingsError::CallDeadlineOutOfBounds { deadline_millis: params.call_deadline_millis, min_millis: MIN_MACOS_CALL_DEADLINE_MILLIS, max_millis: MAX_MACOS_CALL_DEADLINE_MILLIS })`.
//! - `BRANCH-SETTINGS-RETRY-ATTEMPTS-EXCEED-MAXIMUM`: Condition: call deadline holds and `params.max_retry_attempts > MAX_MACOS_RETRY_ATTEMPTS` (`5`).
//!   Decision: refuses unbounded or over-ceiling retry counts. Dependency: none.
//!   Outcome: returns `Err(MacosFirewallSettingsError::RetryAttemptsExceedMaximum { attempts: params.max_retry_attempts, max_attempts: MAX_MACOS_RETRY_ATTEMPTS })`.
//! - `BRANCH-SETTINGS-RETRY-BACKOFF-OUT-OF-BOUNDS`: Condition: call deadline and retry count hold and `params.retry_backoff_millis < MIN_MACOS_RETRY_BACKOFF_MILLIS` (`100`) or `params.retry_backoff_millis > MAX_MACOS_RETRY_BACKOFF_MILLIS.min(params.call_deadline_millis)`.
//!   Decision: refuses retry backoff delays below `100` ms, above `5_000` ms, or exceeding `call_deadline_millis`. Dependency: none.
//!   Outcome: returns `Err(MacosFirewallSettingsError::RetryBackoffOutOfBounds { backoff_millis: params.retry_backoff_millis, min_millis: MIN_MACOS_RETRY_BACKOFF_MILLIS, max_allowed_millis })`.
//! - `BRANCH-SETTINGS-VALID`: Condition: schema version, `pf` anchor name, rule-label prefix, unprivileged port envelope, explicit port span, backend/privilege compatibility, call deadline, retry attempts, and retry backoff all satisfy declared bounds.
//!   Decision: constructs `MacosFirewallSettings` with private validated fields and exposes `platform()` returning `MACOS_FIREWALL_PLATFORM` (`FirewallIdentifier::Macos`). Dependency: none.
//!   Outcome: returns `Ok(MacosFirewallSettings)`.
//!
//! Branches (`admit_macos_firewall_settings`):
//! - `BRANCH-ADMIT-NON-OBJECT-DOCUMENT`: Condition: `payload` is not a `serde_json::Value::Object`.
//!   Decision: refuses non-object JSON roots before structural inspection. Dependency: none.
//!   Outcome: returns `Err(MacosFirewallSettingsError::NonObjectDocument)`.
//! - `BRANCH-ADMIT-EXCEEDS-KEY-CEILING`: Condition: `payload` is a JSON object with `map.len() > MAX_MACOS_SETTINGS_OBJECT_KEYS` (`16`).
//!   Decision: refuses oversized top-level key maps ahead of traversal. Dependency: none.
//!   Outcome: returns `Err(MacosFirewallSettingsError::DocumentExceedsKeyCeiling { observed_keys: map.len(), max_keys: MAX_MACOS_SETTINGS_OBJECT_KEYS })`.
//! - `BRANCH-ADMIT-EXCEEDS-DEPTH-OR-SIZE-CEILING`: Condition: iterative structural walk over `payload` observes nesting depth `> MAX_MACOS_SETTINGS_JSON_DEPTH` (`4`) or checked accumulated byte count `> MAX_MACOS_SETTINGS_DOCUMENT_BYTES` (`8_192`).
//!   Decision: enforces bounded iterative traversal without recursion or unbounded allocation (`XA-01`). Dependency: `usize::checked_add`.
//!   Outcome: returns `Err(MacosFirewallSettingsError::DocumentExceedsDepthCeiling { observed_depth, max_depth: MAX_MACOS_SETTINGS_JSON_DEPTH })` or `Err(MacosFirewallSettingsError::DocumentExceedsSizeCeiling { observed_bytes, max_bytes: MAX_MACOS_SETTINGS_DOCUMENT_BYTES })`.
//! - `BRANCH-ADMIT-UNKNOWN-SETTING-KEY`: Condition: structural bounds hold and any top-level key in `payload` fails `MacosFirewallSettingsField::try_from_name`.
//!   Decision: fails closed on any unrecognized or misspelled configuration key rather than silently ignoring extra settings. Dependency: `MacosFirewallSettingsField::try_from_name`.
//!   Outcome: returns `Err(MacosFirewallSettingsError::UnknownSettingKey { unrecognized_key })`.
//! - `BRANCH-ADMIT-MISSING-SCHEMA-VERSION`: Condition: all keys are recognized and `MacosFirewallSettingsField::SchemaVersion` (`"schema_version"`) is absent from the object.
//!   Decision: requires explicit schema version declaration on every configuration document. Dependency: none.
//!   Outcome: returns `Err(MacosFirewallSettingsError::MissingRequiredField { field: MacosFirewallSettingsField::SchemaVersion })`.
//! - `BRANCH-ADMIT-INVALID-FIELD-TYPE`: Condition: any present field's JSON value disagrees with its expected type (including explicit `null`, negative or out-of-range integer for `u16`/`u64`/`u8`, or non-string for identifier/label fields).
//!   Decision: refuses wrong JSON types strictly by typed `MacosFirewallSettingsField` without lossy coercions. Dependency: `u16::try_from` and `u8::try_from`.
//!   Outcome: returns `Err(MacosFirewallSettingsError::InvalidFieldType { field })`.
//! - `BRANCH-ADMIT-IDENTIFIER-OR-VALUE-REFUSAL`: Condition: all present JSON fields have valid JSON types, and narrowing a label (`FirewallRuleLabel::try_new`), port range (`FirewallPortRange::try_new`), port-selection/interface/port-mapping/consent/privilege identifier (`try_from_name` in [`firewall_port::declaration`]), or backend mode (`MacosFirewallBackendMode::try_from_name`) fails.
//!   Decision: propagates `FirewallDeclarationError` wrapped in `MacosFirewallSettingsError::FirewallDeclaration` or surfaces `MacosFirewallSettingsError::UnknownIdentifierName` unchanged. Dependency: `FirewallRuleLabel::try_new`, `FirewallPortRange::try_new`, `FirewallPortSelectionMode::try_from_name`, `FirewallInterfaceScope::try_from_name`, `FirewallPortMappingPolicy::try_from_name`, `FirewallConsentPolicy::try_from_name`, `FirewallPrivilegeScope::try_from_name` from [`firewall_port::declaration`], and `MacosFirewallBackendMode::try_from_name`.
//!   Outcome: returns `Err(MacosFirewallSettingsError::FirewallDeclaration(error))` or `Err(MacosFirewallSettingsError::UnknownIdentifierName { .. })`.
//! - `BRANCH-ADMIT-DEFAULTS-AND-INVARIANT-CHECK`: Condition: all present JSON fields narrow cleanly; omitted optional fields populate exact fail-closed defaults (`"com.chaintorrent.pf"`, `"chaintorrent.macos"`, `ApplicationFirewallOnly`, `49_152..=65_535`, span `16`, `Random`, `All`, `On`, `Prompt`, `UnprivilegedApplicationPrompt`, deadline `10_000` ms, retries `2`, backoff `250` ms) and delegate to `MacosFirewallSettings::try_new`.
//!   Decision: enforces all schema, length, unprivileged port-envelope, span, backend/privilege compatibility, deadline, and retry bounds in one place via `MacosFirewallSettings::try_new`. Dependency: `MacosFirewallSettings::try_new`.
//!   Outcome: returns `Ok(MacosFirewallSettings)` when every invariant holds, or the exact `Err(MacosFirewallSettingsError)` refusal from `MacosFirewallSettings::try_new`.
//!
//! Branches (`MacosFirewallSettingsError::fmt` and `MacosFirewallSettingsError::source`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `MacosFirewallSettingsError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders secret-free diagnostic text from closed-set `name()` spellings, non-secret numeric bounds, and `FirewallDeclarationError::fmt`. Dependency: `<Identifier>::name`, `FirewallDeclarationError::fmt` from [`firewall_port::declaration`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE`: Condition: `self` is `MacosFirewallSettingsError::FirewallDeclaration(inner)` queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` exposes the wrapped upstream `FirewallDeclarationError` reference unchanged. Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-ERROR-SOURCE-NONE`: Condition: `self` is any local `MacosFirewallSettingsError` variant originating in `adapter-firewall-macos/settings` queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` identifies zero lower error source. Dependency: none.
//!   Outcome: returns `None`.

mod identifiers;
mod interface;
pub use interface::*;
mod json_intake;

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

#[cfg(test)]
mod test;

#[cfg(test)]
mod test_admit;

use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallIdentifier, FirewallInterfaceScope, FirewallPortMappingPolicy,
    FirewallPortRange, FirewallPortRangeConstructorParams, FirewallPortSelectionMode,
    FirewallPrivilegeScope, FirewallRuleLabel, FirewallRuleLabelConstructorParams,
};
use serde_json::Value;

use json_intake::{
    check_json_structural_bounds, extract_optional_str, extract_optional_u8, extract_optional_u16,
    extract_optional_u64, extract_u16_value,
};

impl MacosFirewallSettings {
    /// Constructs a validated [`MacosFirewallSettings`] enforcing all macOS schema, length, unprivileged port-envelope, span, backend/privilege compatibility, deadline, and retry invariants.
    pub fn try_new(
        params: MacosFirewallSettingsConstructorParams,
    ) -> AdmitMacosFirewallSettingsReturn {
        if params.schema_version != MACOS_SETTINGS_SCHEMA_VERSION {
            return Err(MacosFirewallSettingsError::UnsupportedSchemaVersion {
                found_version: params.schema_version,
                supported_version: MACOS_SETTINGS_SCHEMA_VERSION,
            });
        }
        let anchor_bytes = params.pf_anchor_name.as_str().len();
        if anchor_bytes > MACOS_PF_ANCHOR_MAX_BYTES {
            return Err(MacosFirewallSettingsError::PfAnchorNameExceedsMaximum {
                actual_bytes: anchor_bytes,
                max_bytes: MACOS_PF_ANCHOR_MAX_BYTES,
            });
        }
        let prefix_bytes = params.rule_label_prefix.as_str().len();
        if prefix_bytes > MAX_MACOS_RULE_PREFIX_BYTES {
            return Err(MacosFirewallSettingsError::RuleLabelPrefixExceedsMaximum {
                actual_bytes: prefix_bytes,
                max_bytes: MAX_MACOS_RULE_PREFIX_BYTES,
            });
        }
        let start_port = params.admitted_port_envelope.start_port();
        if start_port < MIN_MACOS_ENVELOPE_PORT {
            return Err(MacosFirewallSettingsError::PrivilegedPortEnvelopeRefused {
                start_port,
                min_unprivileged_port: MIN_MACOS_ENVELOPE_PORT,
            });
        }
        let max_allowed_span =
            MAX_MACOS_EXPLICIT_PORT_SPAN.min(params.admitted_port_envelope.port_count());
        if params.max_explicit_port_span < MIN_MACOS_EXPLICIT_PORT_SPAN
            || params.max_explicit_port_span > max_allowed_span
        {
            return Err(MacosFirewallSettingsError::ExplicitPortSpanOutOfBounds {
                span: params.max_explicit_port_span,
                min_span: MIN_MACOS_EXPLICIT_PORT_SPAN,
                max_allowed_span,
            });
        }
        if !params
            .backend_mode
            .admits_privilege_scope(params.default_privilege_scope)
        {
            return Err(
                MacosFirewallSettingsError::IncompatibleBackendAndPrivilegeScope {
                    backend_mode: params.backend_mode,
                    privilege_scope: params.default_privilege_scope,
                },
            );
        }
        if params.call_deadline_millis < MIN_MACOS_CALL_DEADLINE_MILLIS
            || params.call_deadline_millis > MAX_MACOS_CALL_DEADLINE_MILLIS
        {
            return Err(MacosFirewallSettingsError::CallDeadlineOutOfBounds {
                deadline_millis: params.call_deadline_millis,
                min_millis: MIN_MACOS_CALL_DEADLINE_MILLIS,
                max_millis: MAX_MACOS_CALL_DEADLINE_MILLIS,
            });
        }
        if params.max_retry_attempts > MAX_MACOS_RETRY_ATTEMPTS {
            return Err(MacosFirewallSettingsError::RetryAttemptsExceedMaximum {
                attempts: params.max_retry_attempts,
                max_attempts: MAX_MACOS_RETRY_ATTEMPTS,
            });
        }
        let max_allowed_millis = MAX_MACOS_RETRY_BACKOFF_MILLIS.min(params.call_deadline_millis);
        if params.retry_backoff_millis < MIN_MACOS_RETRY_BACKOFF_MILLIS
            || params.retry_backoff_millis > max_allowed_millis
        {
            return Err(MacosFirewallSettingsError::RetryBackoffOutOfBounds {
                backoff_millis: params.retry_backoff_millis,
                min_millis: MIN_MACOS_RETRY_BACKOFF_MILLIS,
                max_allowed_millis,
            });
        }
        Ok(Self {
            schema_version: params.schema_version,
            pf_anchor_name: params.pf_anchor_name,
            rule_label_prefix: params.rule_label_prefix,
            backend_mode: params.backend_mode,
            admitted_port_envelope: params.admitted_port_envelope,
            max_explicit_port_span: params.max_explicit_port_span,
            default_port_selection_mode: params.default_port_selection_mode,
            default_interface_scope: params.default_interface_scope,
            default_port_mapping_policy: params.default_port_mapping_policy,
            default_consent_policy: params.default_consent_policy,
            default_privilege_scope: params.default_privilege_scope,
            call_deadline_millis: params.call_deadline_millis,
            max_retry_attempts: params.max_retry_attempts,
            retry_backoff_millis: params.retry_backoff_millis,
        })
    }

    /// Test-support constructor assembling [`MacosFirewallSettings`] from pre-validated builder parameters without panicking.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn from_validated_params(params: MacosFirewallSettingsConstructorParams) -> Self {
        Self {
            schema_version: params.schema_version,
            pf_anchor_name: params.pf_anchor_name,
            rule_label_prefix: params.rule_label_prefix,
            backend_mode: params.backend_mode,
            admitted_port_envelope: params.admitted_port_envelope,
            max_explicit_port_span: params.max_explicit_port_span,
            default_port_selection_mode: params.default_port_selection_mode,
            default_interface_scope: params.default_interface_scope,
            default_port_mapping_policy: params.default_port_mapping_policy,
            default_consent_policy: params.default_consent_policy,
            default_privilege_scope: params.default_privilege_scope,
            call_deadline_millis: params.call_deadline_millis,
            max_retry_attempts: params.max_retry_attempts,
            retry_backoff_millis: params.retry_backoff_millis,
        }
    }

    /// Returns the fixed macOS host firewall platform identifier ([`MACOS_FIREWALL_PLATFORM`]).
    #[must_use]
    pub const fn platform(&self) -> FirewallIdentifier {
        MACOS_FIREWALL_PLATFORM
    }

    /// Returns the admitted settings schema version.
    #[must_use]
    pub const fn schema_version(&self) -> u16 {
        self.schema_version
    }

    /// Returns the validated macOS `pf` anchor name.
    #[must_use]
    pub fn pf_anchor_name(&self) -> &FirewallRuleLabel {
        &self.pf_anchor_name
    }

    /// Returns the validated rule-label prefix.
    #[must_use]
    pub fn rule_label_prefix(&self) -> &FirewallRuleLabel {
        &self.rule_label_prefix
    }

    /// Returns the admitted macOS firewall backend posture.
    #[must_use]
    pub const fn backend_mode(&self) -> MacosFirewallBackendMode {
        self.backend_mode
    }

    /// Returns the admitted unprivileged listening-port envelope.
    #[must_use]
    pub const fn admitted_port_envelope(&self) -> FirewallPortRange {
        self.admitted_port_envelope
    }

    /// Returns the admitted maximum explicit multi-port span.
    #[must_use]
    pub const fn max_explicit_port_span(&self) -> u16 {
        self.max_explicit_port_span
    }

    /// Returns the default listening-port selection mode.
    #[must_use]
    pub const fn default_port_selection_mode(&self) -> FirewallPortSelectionMode {
        self.default_port_selection_mode
    }

    /// Returns the default host network interface scope.
    #[must_use]
    pub const fn default_interface_scope(&self) -> FirewallInterfaceScope {
        self.default_interface_scope
    }

    /// Returns the default automatic port-mapping policy.
    #[must_use]
    pub const fn default_port_mapping_policy(&self) -> FirewallPortMappingPolicy {
        self.default_port_mapping_policy
    }

    /// Returns the default operator consent policy.
    #[must_use]
    pub const fn default_consent_policy(&self) -> FirewallConsentPolicy {
        self.default_consent_policy
    }

    /// Returns the default privilege scope.
    #[must_use]
    pub const fn default_privilege_scope(&self) -> FirewallPrivilegeScope {
        self.default_privilege_scope
    }

    /// Returns the per-call deadline in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Returns the maximum bounded retry attempts.
    #[must_use]
    pub const fn max_retry_attempts(&self) -> u8 {
        self.max_retry_attempts
    }

    /// Returns the retry backoff delay in milliseconds.
    #[must_use]
    pub const fn retry_backoff_millis(&self) -> u64 {
        self.retry_backoff_millis
    }
}

/// Narrows an untrusted JSON settings document into a validated [`MacosFirewallSettings`] value object (`XA-01`, `SI-19`, `ST-06`).
pub fn admit_macos_firewall_settings(
    _deps: &AdmitMacosFirewallSettingsDeps,
    _params: AdmitMacosFirewallSettingsParams,
    payload: Value,
) -> AdmitMacosFirewallSettingsReturn {
    let Value::Object(map) = &payload else {
        return Err(MacosFirewallSettingsError::NonObjectDocument);
    };
    if map.len() > MAX_MACOS_SETTINGS_OBJECT_KEYS {
        return Err(MacosFirewallSettingsError::DocumentExceedsKeyCeiling {
            observed_keys: map.len(),
            max_keys: MAX_MACOS_SETTINGS_OBJECT_KEYS,
        });
    }
    check_json_structural_bounds(&payload)?;
    for key in map.keys() {
        if MacosFirewallSettingsField::try_from_name(key).is_err() {
            return Err(MacosFirewallSettingsError::UnknownSettingKey {
                unrecognized_key: key.clone(),
            });
        }
    }
    let Some(schema_value) = map.get(MacosFirewallSettingsField::SchemaVersion.name()) else {
        return Err(MacosFirewallSettingsError::MissingRequiredField {
            field: MacosFirewallSettingsField::SchemaVersion,
        });
    };
    let schema_version =
        extract_u16_value(schema_value, MacosFirewallSettingsField::SchemaVersion)?;
    let pf_anchor_raw = extract_optional_str(map, MacosFirewallSettingsField::PfAnchorName)?
        .unwrap_or(DEFAULT_MACOS_PF_ANCHOR_NAMESPACE);
    let rule_prefix_raw = extract_optional_str(map, MacosFirewallSettingsField::RuleLabelPrefix)?
        .unwrap_or(DEFAULT_MACOS_RULE_LABEL_PREFIX);
    let backend_mode_raw = extract_optional_str(map, MacosFirewallSettingsField::BackendMode)?;
    let range_start =
        extract_optional_u16(map, MacosFirewallSettingsField::AdmittedPortRangeStart)?
            .unwrap_or(DEFAULT_MACOS_ENVELOPE_START_PORT);
    let range_end = extract_optional_u16(map, MacosFirewallSettingsField::AdmittedPortRangeEnd)?
        .unwrap_or(DEFAULT_MACOS_ENVELOPE_END_PORT);
    let max_explicit_port_span =
        extract_optional_u16(map, MacosFirewallSettingsField::MaxExplicitPortSpan)?
            .unwrap_or(DEFAULT_MACOS_MAX_EXPLICIT_PORT_SPAN);
    let port_selection_raw =
        extract_optional_str(map, MacosFirewallSettingsField::DefaultPortSelectionMode)?;
    let interface_scope_raw =
        extract_optional_str(map, MacosFirewallSettingsField::DefaultInterfaceScope)?;
    let port_mapping_raw =
        extract_optional_str(map, MacosFirewallSettingsField::DefaultPortMappingPolicy)?;
    let consent_policy_raw =
        extract_optional_str(map, MacosFirewallSettingsField::DefaultConsentPolicy)?;
    let privilege_scope_raw =
        extract_optional_str(map, MacosFirewallSettingsField::DefaultPrivilegeScope)?;
    let call_deadline_millis =
        extract_optional_u64(map, MacosFirewallSettingsField::CallDeadlineMillis)?
            .unwrap_or(DEFAULT_MACOS_CALL_DEADLINE_MILLIS);
    let max_retry_attempts =
        extract_optional_u8(map, MacosFirewallSettingsField::MaxRetryAttempts)?
            .unwrap_or(DEFAULT_MACOS_RETRY_ATTEMPTS);
    let retry_backoff_millis =
        extract_optional_u64(map, MacosFirewallSettingsField::RetryBackoffMillis)?
            .unwrap_or(DEFAULT_MACOS_RETRY_BACKOFF_MILLIS);

    let pf_anchor_name = FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams {
        label: pf_anchor_raw.to_owned(),
    })
    .map_err(MacosFirewallSettingsError::FirewallDeclaration)?;
    let rule_label_prefix = FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams {
        label: rule_prefix_raw.to_owned(),
    })
    .map_err(MacosFirewallSettingsError::FirewallDeclaration)?;
    let backend_mode = match backend_mode_raw {
        Some(name) => MacosFirewallBackendMode::try_from_name(name)?,
        None => MacosFirewallBackendMode::ApplicationFirewallOnly,
    };
    let admitted_port_envelope = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
        start_port: range_start,
        end_port: range_end,
    })
    .map_err(MacosFirewallSettingsError::FirewallDeclaration)?;
    let default_port_selection_mode = match port_selection_raw {
        Some(name) => FirewallPortSelectionMode::try_from_name(name)
            .map_err(MacosFirewallSettingsError::FirewallDeclaration)?,
        None => DEFAULT_MACOS_PORT_SELECTION_MODE,
    };
    let default_interface_scope = match interface_scope_raw {
        Some(name) => FirewallInterfaceScope::try_from_name(name)
            .map_err(MacosFirewallSettingsError::FirewallDeclaration)?,
        None => DEFAULT_MACOS_INTERFACE_SCOPE,
    };
    let default_port_mapping_policy = match port_mapping_raw {
        Some(name) => FirewallPortMappingPolicy::try_from_name(name)
            .map_err(MacosFirewallSettingsError::FirewallDeclaration)?,
        None => DEFAULT_MACOS_PORT_MAPPING_POLICY,
    };
    let default_consent_policy = match consent_policy_raw {
        Some(name) => FirewallConsentPolicy::try_from_name(name)
            .map_err(MacosFirewallSettingsError::FirewallDeclaration)?,
        None => DEFAULT_MACOS_CONSENT_POLICY,
    };
    let default_privilege_scope = match privilege_scope_raw {
        Some(name) => FirewallPrivilegeScope::try_from_name(name)
            .map_err(MacosFirewallSettingsError::FirewallDeclaration)?,
        None => DEFAULT_MACOS_PRIVILEGE_SCOPE,
    };

    MacosFirewallSettings::try_new(MacosFirewallSettingsConstructorParams {
        schema_version,
        pf_anchor_name,
        rule_label_prefix,
        backend_mode,
        admitted_port_envelope,
        max_explicit_port_span,
        default_port_selection_mode,
        default_interface_scope,
        default_port_mapping_policy,
        default_consent_policy,
        default_privilege_scope,
        call_deadline_millis,
        max_retry_attempts,
        retry_backoff_millis,
    })
}
