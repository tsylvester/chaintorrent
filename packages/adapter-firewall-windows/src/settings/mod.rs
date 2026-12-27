//! Holder-scoped Windows Defender Firewall rule-label prefix, port-range envelope, consent policy, profile scope, and call-deadline settings admission over [`firewall_port::declaration`] (`fuzz/fuzz_targets/settings.rs`).
//!
//! This leaf settings folder sits at the root of `adapter-firewall-windows` with zero sibling-folder dependencies and narrows untrusted `serde_json::Value` configuration documents into validated `WindowsFirewallSettings` bound to `FirewallIdentifier::Windows`, returning a distinct pre-fold configuration refusal (`WindowsFirewallSettingsError`) on every malformed, oversized, unknown-field, or out-of-bounds input and owning the coverage-guided `fuzz/fuzz_targets/settings.rs` target.
//!
//! Requirements:
//! - `XA-01`
//! - `SI-19`
//! - `ST-06`
//!
//! Architectural surface and owned types:
//! - Non-configurable OS, schema, and bounded operational constants:
//!   - Platform and schema constants: `WINDOWS_FIREWALL_TARGET_PLATFORM` (`FirewallIdentifier::Windows` from [`firewall_port::declaration`], fixed at compile time and never configurable via settings so configuration cannot rebind this adapter to another host OS) and `WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION` (`1_u16`, sole admitted additive schema version for this configuration document).
//!   - Pre-decode JSON intake bounds: `MAX_WINDOWS_FIREWALL_SETTINGS_JSON_BYTES` (`4_096`, pre-admission serialized JSON byte ceiling) and `MAX_WINDOWS_FIREWALL_SETTINGS_JSON_DEPTH` (`4`, maximum JSON nesting depth), bounding untrusted `serde_json::Value` traversal ahead of field decoding (`XA-01`).
//!   - Rule-label prefix bounds and default: `MIN_WINDOWS_FIREWALL_RULE_PREFIX_BYTES` (`MIN_FIREWALL_RULE_LABEL_BYTES`, `1`), `MAX_WINDOWS_FIREWALL_RULE_PREFIX_BYTES` (`64`, reserving at least `64` bytes within `MAX_FIREWALL_RULE_LABEL_BYTES` `128` for a separator and per-rule identifier suffix so composed Windows Defender Firewall rule names fit OS bounds), and `DEFAULT_WINDOWS_FIREWALL_RULE_PREFIX` (`"chaintorrent.winfw"`, valid `[A-Za-z0-9][A-Za-z0-9._-]*` `FirewallRuleLabel` syntax).
//!   - Port-range envelope and explicit-span bounds and defaults: `DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_START` (`MIN_UNPRIVILEGED_FIREWALL_PORT`, `1_024_u16`), `DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_END` (`MAX_FIREWALL_PORT`, `65_535_u16`), `MIN_WINDOWS_FIREWALL_EXPLICIT_RANGE_PORTS` (`1_u16`), `MAX_WINDOWS_FIREWALL_EXPLICIT_RANGE_PORTS` (`MAX_EXPLICIT_FIREWALL_PORT_SPAN`, `64_u16`), and `DEFAULT_WINDOWS_FIREWALL_MAX_EXPLICIT_RANGE_PORTS` (`16_u16`).
//!   - Fail-closed seeding and consent policy defaults (`SI-19`, `ST-06`): `DEFAULT_WINDOWS_FIREWALL_CONSENT_POLICY` (`FirewallConsentPolicy::Prompt`), `DEFAULT_WINDOWS_FIREWALL_PRIVILEGE_SCOPE` (`FirewallPrivilegeScope::UnprivilegedApplicationPrompt`), `DEFAULT_WINDOWS_FIREWALL_PROTOCOL` (`FirewallTransportProtocol::TcpAndUdp`), `DEFAULT_WINDOWS_FIREWALL_PORT_SELECTION_MODE` (`FirewallPortSelectionMode::Random`), `DEFAULT_WINDOWS_FIREWALL_INTERFACE_SCOPE` (`FirewallInterfaceScope::All`), `DEFAULT_WINDOWS_FIREWALL_PORT_MAPPING_POLICY` (`FirewallPortMappingPolicy::On`), and `DEFAULT_WINDOWS_FIREWALL_PROFILE_SCOPE` (`WindowsFirewallProfileScope::PrivateOnly`, failing closed against exposing listening ports on untrusted Windows `Public` networks unless explicitly configured).
//!   - Call-deadline bounds and default: `MIN_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS` (`500_u64`), `MAX_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS` (`60_000_u64`), and `DEFAULT_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS` (`10_000_u64`), bounding Windows Defender Firewall COM/API call waits.
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero production `Default`), each declaring `ALL` in strictly ascending `wire_code` and `Ord` order, total `const fn wire_code(self) -> u8`, total canonical lowercase snake-case `const fn name(self) -> &'static str`, and boundary admissions `try_from_wire_code(code: u8) -> <Identifier>AdmissionReturn` and `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<<Identifier>, WindowsFirewallSettingsError>`, delegated by `TryFrom<u8>` and `TryFrom<&str>`):
//!   - `WindowsFirewallProfileScope` (`WindowsFirewallProfileScopeAdmissionReturn`; `PrivateOnly` `1_u8` `"private_only"`, `PrivateAndDomain` `2_u8` `"private_and_domain"`, `AllProfiles` `3_u8` `"all_profiles"`) classifying the Windows Defender Firewall network profile mask bound by admitted rules.
//!   - `WindowsFirewallSettingsField` (`WindowsFirewallSettingsFieldAdmissionReturn`), enumerating every admitted JSON object key so field-type and range refusals never hold field names as raw text:
//!     - Schema, prefix, and port bounds: `SchemaVersion` (`1_u8` `"schema_version"`), `RuleLabelPrefix` (`2_u8` `"rule_label_prefix"`), `PortEnvelopeStart` (`3_u8` `"port_envelope_start"`), `PortEnvelopeEnd` (`4_u8` `"port_envelope_end"`), and `MaxExplicitRangePorts` (`5_u8` `"max_explicit_range_ports"`).
//!     - Policy, profile, and deadline fields: `ConsentPolicy` (`6_u8` `"consent_policy"`), `PrivilegeScope` (`7_u8` `"privilege_scope"`), `DefaultProtocol` (`8_u8` `"default_protocol"`), `DefaultPortSelectionMode` (`9_u8` `"default_port_selection_mode"`), `DefaultInterfaceScope` (`10_u8` `"default_interface_scope"`), `DefaultPortMappingPolicy` (`11_u8` `"default_port_mapping_policy"`), `ProfileScope` (`12_u8` `"profile_scope"`), and `CallDeadlineMillis` (`13_u8` `"call_deadline_millis"`).
//!   - `WindowsFirewallSettingsDomain` (`WindowsFirewallSettingsDomainAdmissionReturn`; `ProfileScope` `1_u8` `"profile_scope"`, `SettingsField` `2_u8` `"settings_field"`, `Domain` `3_u8` `"domain"`) typing local closed-set name and wire-code refusals without holding domain names as text.
//! - Validated owned settings object (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero production `Default`):
//!   - `WindowsFirewallSettingsConstructorParams` (`pub rule_label_prefix: FirewallRuleLabel`, `pub port_envelope: FirewallPortRange`, `pub max_explicit_range_ports: u16`, `pub consent_policy: FirewallConsentPolicy`, `pub privilege_scope: FirewallPrivilegeScope`, `pub default_protocol: FirewallTransportProtocol`, `pub default_port_selection_mode: FirewallPortSelectionMode`, `pub default_interface_scope: FirewallInterfaceScope`, `pub default_port_mapping_policy: FirewallPortMappingPolicy`, `pub profile_scope: WindowsFirewallProfileScope`, `pub call_deadline_millis: u64`; zero `Default`).
//!   - `WindowsFirewallSettings`, holding private validated fields and constructed via `WindowsFirewallSettings::try_new(params: WindowsFirewallSettingsConstructorParams) -> WindowsFirewallSettingsReturn` (`Result<WindowsFirewallSettings, WindowsFirewallSettingsError>`):
//!     - Exposes `const fn target_platform(&self) -> FirewallIdentifier` (`WINDOWS_FIREWALL_TARGET_PLATFORM`), `const fn schema_version(&self) -> u16` (`WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION`), `rule_label_prefix(&self) -> &FirewallRuleLabel`, `const fn port_envelope(&self) -> FirewallPortRange`, `const fn max_explicit_range_ports(&self) -> u16`, `const fn consent_policy(&self) -> FirewallConsentPolicy`, and `const fn privilege_scope(&self) -> FirewallPrivilegeScope`.
//!     - Exposes `const fn default_protocol(&self) -> FirewallTransportProtocol`, `const fn default_port_selection_mode(&self) -> FirewallPortSelectionMode`, `const fn default_interface_scope(&self) -> FirewallInterfaceScope`, `const fn default_port_mapping_policy(&self) -> FirewallPortMappingPolicy`, `const fn profile_scope(&self) -> WindowsFirewallProfileScope`, and `const fn call_deadline_millis(&self) -> u64`.
//! - Validating four-slot standalone settings admission surface (zero production `Default` on `Deps` and `Params`):
//!   - `AdmitWindowsFirewallSettingsDeps` (fieldless; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero collaborators called during pure pre-fold settings admission).
//!   - `AdmitWindowsFirewallSettingsParams` (fieldless; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `AdmitWindowsFirewallSettingsReturn` (`Result<WindowsFirewallSettings, WindowsFirewallSettingsError>`) and `AdmitWindowsFirewallSettingsFn` (`fn(&AdmitWindowsFirewallSettingsDeps, AdmitWindowsFirewallSettingsParams, serde_json::Value) -> AdmitWindowsFirewallSettingsReturn`).
//!   - `admit_windows_firewall_settings(deps: &AdmitWindowsFirewallSettingsDeps, params: AdmitWindowsFirewallSettingsParams, payload: serde_json::Value) -> AdmitWindowsFirewallSettingsReturn`.
//! - Distinct pre-fold configuration refusal error `WindowsFirewallSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; zero production `Default`, zero `Arc`/`Rc`, secret-free):
//!   - Upstream delegation variant exposing `Some(inner)` in `std::error::Error::source`: `FirewallDeclaration(FirewallDeclarationError)` from [`firewall_port::declaration`].
//!   - Document-level intake variants: `DocumentDepthExceedsMaximum { actual_depth: usize, max_depth: usize }`, `DocumentSizeExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `DocumentNotJsonObject`, `UnknownSettingsField { field_name: String }`, `MissingSchemaVersion`, `UnsupportedSchemaVersion { actual_version: u16, expected_version: u16 }`, `FieldTypeMismatch { field: WindowsFirewallSettingsField }`, and `FieldIntegerOutOfRange { field: WindowsFirewallSettingsField }`.
//!   - Closed-set admission variants: `UnknownName { domain: WindowsFirewallSettingsDomain, unrecognized_name: String }` and `UnknownWireCode { domain: WindowsFirewallSettingsDomain, unrecognized_code: u8 }`.
//!   - Operational-bound variants: `RuleLabelPrefixExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `PrivilegedPortEnvelopeRequiresElevation { start_port: u16, min_unprivileged_port: u16 }`, `InvalidMaxExplicitRangePorts { max_explicit_range_ports: u16, max_allowed_span: u16, envelope_port_count: u16 }`, and `CallDeadlineOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, standard `<Type>Overrides` and `build_<type>` builders for `AdmitWindowsFirewallSettingsDeps`, `AdmitWindowsFirewallSettingsParams`, `WindowsFirewallSettingsConstructorParams`, `WindowsFirewallSettings`, valid `serde_json::Value` documents, and shrinking malformed-settings JSON generators seeding `fuzz/fuzz_targets/settings.rs` and unit regression tests.
//! - Coverage-guided fuzz target contract (`fuzz/fuzz_targets/settings.rs`, `fuzz/Cargo.toml`):
//!   - Configuration bounds: `MAX_FUZZ_INPUT_BYTES` (`8_192`, strictly exceeding `MAX_WINDOWS_FIREWALL_SETTINGS_JSON_BYTES` `4_096` so fuzz campaigns exercise both in-ceiling and over-ceiling inputs), bounded run count (`65_536` runs), and bounded duration (`30` seconds), executed exclusively at `orchestrate`-dispatched `run-checks` cadence under the `fuzz` check category.
//!   - Exercised entry points: drives `admit_windows_firewall_settings` over untrusted UTF-8 / `serde_json::Value` inputs seeded from the `test-support` shrinking malformed-settings generators AND drives `try_from_name` and `try_from_wire_code` across `WindowsFirewallProfileScope`, `WindowsFirewallSettingsField`, and `WindowsFirewallSettingsDomain`, asserting zero panics and bounded typed `WindowsFirewallSettingsError` refusals on every malformed input, with every failing input reduced and persisted as a regression fixture replayed by `test.rs`.
//!
//! Branches (closed-set canonical `Ord`, `wire_code`, `ALL`, `name`, `try_from_wire_code`, and `try_from_name` across `WindowsFirewallProfileScope`, `WindowsFirewallSettingsField`, and `WindowsFirewallSettingsDomain`):
//! - `BRANCH-CLOSED-SET-ORDER-AND-WIRE-CODE`: Condition: `ALL` on `WindowsFirewallProfileScope`, `WindowsFirewallSettingsField`, and `WindowsFirewallSettingsDomain` is iterated and compared under `Ord`, `BTreeSet` insertion, `wire_code(self)`, and `name(self)`.
//!   Decision: derived `Ord` ranks every unit closed set in strictly ascending `wire_code` and `ALL` order, and exhaustive `match` maps each variant to its distinct `u8` `wire_code` and canonical lowercase snake-case `&'static str` spelling. Dependency: `Ord::cmp`.
//!   Outcome: `ALL`, `wire_code`, and `BTreeSet` iteration orders agree strictly ascending with distinct static names.
//! - `BRANCH-CLOSED-SET-ADMIT-KNOWN-WIRE-CODE`: Condition: `try_from_wire_code` (or `TryFrom<u8>`) receives a `code` matching one variant in the target identifier's `ALL` slice.
//!   Decision: total scan across `ALL` selects the unique variant owning `code`. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-CLOSED-SET-REFUSE-UNKNOWN-WIRE-CODE`: Condition: `try_from_wire_code` (or `TryFrom<u8>`) receives a `code` matching no variant in the target identifier's `ALL` slice.
//!   Decision: scan exhausts `ALL` without a match and fails closed with the target's typed `WindowsFirewallSettingsDomain`. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(WindowsFirewallSettingsError::UnknownWireCode { domain, unrecognized_code: code })`.
//! - `BRANCH-CLOSED-SET-ADMIT-KNOWN-NAME`: Condition: `try_from_name` (or `TryFrom<&str>`) receives a `name` matching one canonical spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling scan across `ALL` selects the unique variant owning `name`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-CLOSED-SET-REFUSE-UNKNOWN-NAME`: Condition: `try_from_name` (or `TryFrom<&str>`) receives a `name` matching no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed with the target's typed `WindowsFirewallSettingsDomain`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(WindowsFirewallSettingsError::UnknownName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`WindowsFirewallSettings::try_new` and accessors):
//! - `BRANCH-SETTINGS-RULE-PREFIX-EXCEEDS-MAXIMUM`: Condition: `params.rule_label_prefix.as_str().len() > MAX_WINDOWS_FIREWALL_RULE_PREFIX_BYTES` (`64`).
//!   Decision: rejects rule-label prefixes that leave fewer than `64` bytes for per-rule suffixes inside `MAX_FIREWALL_RULE_LABEL_BYTES` (`128`). Dependency: `FirewallRuleLabel::as_str` from [`firewall_port::declaration`].
//!   Outcome: returns `Err(WindowsFirewallSettingsError::RuleLabelPrefixExceedsMaximum { actual_bytes, max_bytes: MAX_WINDOWS_FIREWALL_RULE_PREFIX_BYTES })`.
//! - `BRANCH-SETTINGS-PRIVILEGED-PORT-REQUIRES-ELEVATION`: Condition: prefix length holds, `params.privilege_scope == FirewallPrivilegeScope::UnprivilegedApplicationPrompt`, and `params.port_envelope.start_port() < MIN_UNPRIVILEGED_FIREWALL_PORT` (`1_024_u16`).
//!   Decision: refuses privileged system ports `1..=1_023` when the configured Windows Defender Firewall privilege scope is unprivileged application approval (`SI-19`). Dependency: `FirewallPortRange::start_port` from [`firewall_port::declaration`].
//!   Outcome: returns `Err(WindowsFirewallSettingsError::PrivilegedPortEnvelopeRequiresElevation { start_port: params.port_envelope.start_port(), min_unprivileged_port: MIN_UNPRIVILEGED_FIREWALL_PORT })`.
//! - `BRANCH-SETTINGS-INVALID-MAX-EXPLICIT-RANGE-PORTS`: Condition: prefix and privilege-port bounds hold and `params.max_explicit_range_ports < MIN_WINDOWS_FIREWALL_EXPLICIT_RANGE_PORTS` (`1_u16`), `params.max_explicit_range_ports > MAX_WINDOWS_FIREWALL_EXPLICIT_RANGE_PORTS` (`64_u16`), or `params.max_explicit_range_ports > params.port_envelope.port_count()`.
//!   Decision: refuses zero, over-ceiling, or envelope-exceeding explicit range port caps so downstream `FirewallMemberDeclaration::try_new` never fails on settings bounds. Dependency: `FirewallPortRange::port_count` from [`firewall_port::declaration`].
//!   Outcome: returns `Err(WindowsFirewallSettingsError::InvalidMaxExplicitRangePorts { max_explicit_range_ports: params.max_explicit_range_ports, max_allowed_span: MAX_WINDOWS_FIREWALL_EXPLICIT_RANGE_PORTS, envelope_port_count: params.port_envelope.port_count() })`.
//! - `BRANCH-SETTINGS-CALL-DEADLINE-OUT-OF-BOUNDS`: Condition: prefix, privilege-port, and explicit-span bounds hold and `params.call_deadline_millis < MIN_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS` (`500_u64`) or `params.call_deadline_millis > MAX_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS` (`60_000_u64`).
//!   Decision: refuses unbounded or sub-minimum Windows Defender Firewall call deadlines. Dependency: none.
//!   Outcome: returns `Err(WindowsFirewallSettingsError::CallDeadlineOutOfBounds { actual_millis: params.call_deadline_millis, min_millis: MIN_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS, max_millis: MAX_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS })`.
//! - `BRANCH-SETTINGS-TRY-NEW-VALID`: Condition: rule-label prefix length, privilege-scope port floor, explicit range port cap, and call deadline all satisfy declared bounds.
//!   Decision: constructs `WindowsFirewallSettings` with private validated fields and exposes total getters returning `WINDOWS_FIREWALL_TARGET_PLATFORM`, `WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION`, and each admitted field. Dependency: none.
//!   Outcome: returns `Ok(WindowsFirewallSettings)`.
//!
//! Branches (`admit_windows_firewall_settings`):
//! - `BRANCH-ADMIT-DEPTH-EXCEEDS-MAXIMUM`: Condition: bounded recursive inspection of untrusted `payload: serde_json::Value` observes nesting depth exceeding `MAX_WINDOWS_FIREWALL_SETTINGS_JSON_DEPTH` (`4`).
//!   Decision: aborts traversal immediately ahead of serialization and field decoding to prevent stack or traversal amplification (`XA-01`). Dependency: none.
//!   Outcome: returns `Err(WindowsFirewallSettingsError::DocumentDepthExceedsMaximum { actual_depth, max_depth: MAX_WINDOWS_FIREWALL_SETTINGS_JSON_DEPTH })`.
//! - `BRANCH-ADMIT-SIZE-EXCEEDS-MAXIMUM`: Condition: nesting depth holds and bounded serialized byte measurement of `payload` exceeds `MAX_WINDOWS_FIREWALL_SETTINGS_JSON_BYTES` (`4_096`).
//!   Decision: refuses oversized configuration documents ahead of field decoding (`XA-01`). Dependency: none.
//!   Outcome: returns `Err(WindowsFirewallSettingsError::DocumentSizeExceedsMaximum { actual_bytes, max_bytes: MAX_WINDOWS_FIREWALL_SETTINGS_JSON_BYTES })`.
//! - `BRANCH-ADMIT-NOT-JSON-OBJECT`: Condition: depth and size ceilings hold and `payload` is not `serde_json::Value::Object`.
//!   Decision: fails closed on null, boolean, numeric, string, or array root JSON values. Dependency: none.
//!   Outcome: returns `Err(WindowsFirewallSettingsError::DocumentNotJsonObject)`.
//! - `BRANCH-ADMIT-UNKNOWN-FIELD`: Condition: root is a JSON object and any key fails `WindowsFirewallSettingsField::try_from_name`.
//!   Decision: fails closed on unrecognized or extra configuration keys rather than silently ignoring them (`XA-01`). Dependency: `WindowsFirewallSettingsField::try_from_name`.
//!   Outcome: returns `Err(WindowsFirewallSettingsError::UnknownSettingsField { field_name })`.
//! - `BRANCH-ADMIT-MISSING-OR-INVALID-SCHEMA-VERSION`: Condition: all keys are recognized and `schema_version` is absent, not an unsigned JSON integer, or exceeds `u16::MAX`.
//!   Decision: refuses unversioned or non-`u16` schema-version documents before applying defaults or field admissions. Dependency: `u16::try_from`.
//!   Outcome: returns `Err(WindowsFirewallSettingsError::MissingSchemaVersion)`, `Err(WindowsFirewallSettingsError::FieldTypeMismatch { field: WindowsFirewallSettingsField::SchemaVersion })`, or `Err(WindowsFirewallSettingsError::FieldIntegerOutOfRange { field: WindowsFirewallSettingsField::SchemaVersion })`.
//! - `BRANCH-ADMIT-UNSUPPORTED-SCHEMA-VERSION`: Condition: `schema_version` decodes as `u16` and differs from `WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION` (`1_u16`).
//!   Decision: refuses unknown or unsupported configuration schema versions as a configuration refusal. Dependency: none.
//!   Outcome: returns `Err(WindowsFirewallSettingsError::UnsupportedSchemaVersion { actual_version, expected_version: WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION })`.
//! - `BRANCH-ADMIT-FIELD-TYPE-OR-INTEGER-RANGE-REFUSAL`: Condition: `schema_version == 1_u16` and any present optional field has a mismatched JSON value kind (non-string for string/enum fields, non-unsigned-integer for port/span/deadline fields) or an unsigned integer exceeding `u16::MAX` (`port_envelope_start`, `port_envelope_end`, `max_explicit_range_ports`).
//!   Decision: identifies the offending `WindowsFirewallSettingsField` and fails closed without coercion. Dependency: `u16::try_from`.
//!   Outcome: returns `Err(WindowsFirewallSettingsError::FieldTypeMismatch { field })` or `Err(WindowsFirewallSettingsError::FieldIntegerOutOfRange { field })`.
//! - `BRANCH-ADMIT-RULE-PREFIX-DECLARATION-REFUSAL`: Condition: `rule_label_prefix` is a JSON string failing `FirewallRuleLabel::try_new` (empty, exceeding `128` bytes, or invalid `[A-Za-z0-9][A-Za-z0-9._-]*` syntax such as leading `'-'` or whitespace).
//!   Decision: delegates rule-label syntax validation to `FirewallRuleLabel::try_new` from [`firewall_port::declaration`] and wraps the declaration error unchanged. Dependency: `FirewallRuleLabel::try_new` from [`firewall_port::declaration`].
//!   Outcome: returns `Err(WindowsFirewallSettingsError::FirewallDeclaration(error))`.
//! - `BRANCH-ADMIT-PORT-ENVELOPE-DECLARATION-REFUSAL`: Condition: admitted or defaulted `(port_envelope_start, port_envelope_end)` fails `FirewallPortRange::try_new` (port `0_u16` or inverted `start_port > end_port`).
//!   Decision: delegates port-range validation to `FirewallPortRange::try_new` from [`firewall_port::declaration`] and wraps the declaration error unchanged. Dependency: `FirewallPortRange::try_new` from [`firewall_port::declaration`].
//!   Outcome: returns `Err(WindowsFirewallSettingsError::FirewallDeclaration(error))`.
//! - `BRANCH-ADMIT-ENUM-NAME-REFUSAL`: Condition: any present closed-set string field (`consent_policy`, `privilege_scope`, `default_protocol`, `default_port_selection_mode`, `default_interface_scope`, `default_port_mapping_policy`, or `profile_scope`) fails its identifier's `try_from_name`.
//!   Decision: delegates closed-set spelling admission to [`firewall_port::declaration`] identifiers or `WindowsFirewallProfileScope::try_from_name` and fails closed without fallback. Dependency: `FirewallConsentPolicy::try_from_name`, `FirewallPrivilegeScope::try_from_name`, `FirewallTransportProtocol::try_from_name`, `FirewallPortSelectionMode::try_from_name`, `FirewallInterfaceScope::try_from_name`, and `FirewallPortMappingPolicy::try_from_name` from [`firewall_port::declaration`]; `WindowsFirewallProfileScope::try_from_name`.
//!   Outcome: returns `Err(WindowsFirewallSettingsError::FirewallDeclaration(error))` or `Err(WindowsFirewallSettingsError::UnknownName { domain: WindowsFirewallSettingsDomain::ProfileScope, unrecognized_name })`.
//! - `BRANCH-ADMIT-SEMANTIC-BOUNDS-REFUSAL`: Condition: all JSON fields decode cleanly (applying declared fail-closed defaults for absent optional fields) and `WindowsFirewallSettings::try_new` refuses prefix length (`> 64` bytes), privileged ports under `UnprivilegedApplicationPrompt`, invalid `max_explicit_range_ports`, or out-of-bounds `call_deadline_millis`.
//!   Decision: enforces cross-field and operational bounds through `WindowsFirewallSettings::try_new` without silent clamping. Dependency: `WindowsFirewallSettings::try_new`.
//!   Outcome: returns the exact `Err(WindowsFirewallSettingsError)` variant from `WindowsFirewallSettings::try_new`.
//! - `BRANCH-ADMIT-VALID-DEFAULTS-AND-OVERRIDES`: Condition: `payload` is a bounded JSON object with `schema_version: 1`, zero unknown keys, and valid optional overrides (or omitted optional keys taking exact fail-closed defaults: `"chaintorrent.winfw"`, `1_024..=65_535`, `16`, `"prompt"`, `"unprivileged_application_prompt"`, `"tcp_and_udp"`, `"random"`, `"all"`, `"on"`, `"private_only"`, `10_000` ms).
//!   Decision: narrows untrusted `serde_json::Value` into `WindowsFirewallSettingsConstructorParams` and constructs `WindowsFirewallSettings` via `WindowsFirewallSettings::try_new`. Dependency: `FirewallRuleLabel::try_new`, `FirewallPortRange::try_new`, and closed-set `try_from_name` admissions from [`firewall_port::declaration`]; `WindowsFirewallProfileScope::try_from_name`; `WindowsFirewallSettings::try_new`.
//!   Outcome: returns `Ok(WindowsFirewallSettings)`.
//!
//! Branches (`WindowsFirewallSettingsError::fmt` and `WindowsFirewallSettingsError::source`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `WindowsFirewallSettingsError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats diagnostic text strictly from closed-set `name()` spellings, non-secret numeric bounds, unrecognized field/name tokens, and upstream secret-free `FirewallDeclarationError::fmt` output. Dependency: `<Identifier>::name`, `FirewallDeclarationError::fmt` from [`firewall_port::declaration`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE`: Condition: `self` is `WindowsFirewallSettingsError::FirewallDeclaration(inner)` queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` exposes the wrapped upstream `FirewallDeclarationError` reference unchanged. Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-ERROR-SOURCE-NONE`: Condition: `self` is any local `WindowsFirewallSettingsError` variant originating in `adapter-firewall-windows/settings` queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` reports zero lower error source. Dependency: none.
//!   Outcome: returns `None`.

mod interface;
pub use interface::*;

mod types_impl;

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admit;
#[cfg(test)]
mod test_admit_semantic;

use std::io;

use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallIdentifier, FirewallInterfaceScope, FirewallPortMappingPolicy,
    FirewallPortRange, FirewallPortRangeConstructorParams, FirewallPortSelectionMode,
    FirewallPrivilegeScope, FirewallRuleLabel, FirewallRuleLabelConstructorParams,
    FirewallTransportProtocol, MIN_UNPRIVILEGED_FIREWALL_PORT,
};
use serde_json::{Map, Value};

impl WindowsFirewallSettings {
    /// Validates and constructs owned [`WindowsFirewallSettings`] bound to [`WINDOWS_FIREWALL_TARGET_PLATFORM`].
    pub fn try_new(
        params: WindowsFirewallSettingsConstructorParams,
    ) -> WindowsFirewallSettingsReturn {
        let prefix_bytes = params.rule_label_prefix.as_str().len();
        if prefix_bytes > MAX_WINDOWS_FIREWALL_RULE_PREFIX_BYTES {
            return Err(
                WindowsFirewallSettingsError::RuleLabelPrefixExceedsMaximum {
                    actual_bytes: prefix_bytes,
                    max_bytes: MAX_WINDOWS_FIREWALL_RULE_PREFIX_BYTES,
                },
            );
        }
        let start_port = params.port_envelope.start_port();
        if params.privilege_scope == FirewallPrivilegeScope::UnprivilegedApplicationPrompt
            && start_port < MIN_UNPRIVILEGED_FIREWALL_PORT
        {
            return Err(
                WindowsFirewallSettingsError::PrivilegedPortEnvelopeRequiresElevation {
                    start_port,
                    min_unprivileged_port: MIN_UNPRIVILEGED_FIREWALL_PORT,
                },
            );
        }
        let envelope_port_count = params.port_envelope.port_count();
        if params.max_explicit_range_ports < MIN_WINDOWS_FIREWALL_EXPLICIT_RANGE_PORTS
            || params.max_explicit_range_ports > MAX_WINDOWS_FIREWALL_EXPLICIT_RANGE_PORTS
            || params.max_explicit_range_ports > envelope_port_count
        {
            return Err(WindowsFirewallSettingsError::InvalidMaxExplicitRangePorts {
                max_explicit_range_ports: params.max_explicit_range_ports,
                max_allowed_span: MAX_WINDOWS_FIREWALL_EXPLICIT_RANGE_PORTS,
                envelope_port_count,
            });
        }
        if params.call_deadline_millis < MIN_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS
            || params.call_deadline_millis > MAX_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS
        {
            return Err(WindowsFirewallSettingsError::CallDeadlineOutOfBounds {
                actual_millis: params.call_deadline_millis,
                min_millis: MIN_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS,
                max_millis: MAX_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS,
            });
        }
        Ok(Self {
            rule_label_prefix: params.rule_label_prefix,
            port_envelope: params.port_envelope,
            max_explicit_range_ports: params.max_explicit_range_ports,
            consent_policy: params.consent_policy,
            privilege_scope: params.privilege_scope,
            default_protocol: params.default_protocol,
            default_port_selection_mode: params.default_port_selection_mode,
            default_interface_scope: params.default_interface_scope,
            default_port_mapping_policy: params.default_port_mapping_policy,
            profile_scope: params.profile_scope,
            call_deadline_millis: params.call_deadline_millis,
        })
    }

    /// Returns the compile-time fixed target platform ([`FirewallIdentifier::Windows`]).
    #[must_use]
    pub const fn target_platform(&self) -> FirewallIdentifier {
        WINDOWS_FIREWALL_TARGET_PLATFORM
    }

    /// Returns the admitted configuration schema version (`1_u16`).
    #[must_use]
    pub const fn schema_version(&self) -> u16 {
        WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION
    }

    /// Returns the validated rule-label prefix (`1..=64` bytes).
    #[must_use]
    pub fn rule_label_prefix(&self) -> &FirewallRuleLabel {
        &self.rule_label_prefix
    }

    /// Returns the validated listening port-range envelope.
    #[must_use]
    pub const fn port_envelope(&self) -> FirewallPortRange {
        self.port_envelope
    }

    /// Returns the maximum explicit multi-port rule span.
    #[must_use]
    pub const fn max_explicit_range_ports(&self) -> u16 {
        self.max_explicit_range_ports
    }

    /// Returns the configured operator consent policy.
    #[must_use]
    pub const fn consent_policy(&self) -> FirewallConsentPolicy {
        self.consent_policy
    }

    /// Returns the configured privilege-boundary scope.
    #[must_use]
    pub const fn privilege_scope(&self) -> FirewallPrivilegeScope {
        self.privilege_scope
    }

    /// Returns the default transport protocol scope.
    #[must_use]
    pub const fn default_protocol(&self) -> FirewallTransportProtocol {
        self.default_protocol
    }

    /// Returns the default listening-port selection posture.
    #[must_use]
    pub const fn default_port_selection_mode(&self) -> FirewallPortSelectionMode {
        self.default_port_selection_mode
    }

    /// Returns the default host network interface binding scope.
    #[must_use]
    pub const fn default_interface_scope(&self) -> FirewallInterfaceScope {
        self.default_interface_scope
    }

    /// Returns the default automatic port-mapping policy.
    #[must_use]
    pub const fn default_port_mapping_policy(&self) -> FirewallPortMappingPolicy {
        self.default_port_mapping_policy
    }

    /// Returns the Windows Defender Firewall network profile scope.
    #[must_use]
    pub const fn profile_scope(&self) -> WindowsFirewallProfileScope {
        self.profile_scope
    }

    /// Returns the bounded COM/API call deadline in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }
}

struct CountingWriter {
    bytes: usize,
}

impl io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes = self.bytes.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn inspect_json_depth(
    value: &Value,
    parent_depth: usize,
) -> Result<usize, WindowsFirewallSettingsError> {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Ok(parent_depth),
        Value::Array(items) => {
            let depth = parent_depth.saturating_add(1);
            if depth > MAX_WINDOWS_FIREWALL_SETTINGS_JSON_DEPTH {
                return Err(WindowsFirewallSettingsError::DocumentDepthExceedsMaximum {
                    actual_depth: depth,
                    max_depth: MAX_WINDOWS_FIREWALL_SETTINGS_JSON_DEPTH,
                });
            }
            let mut max_seen = depth;
            for item in items {
                let child_depth = inspect_json_depth(item, depth)?;
                if child_depth > max_seen {
                    max_seen = child_depth;
                }
            }
            Ok(max_seen)
        }
        Value::Object(entries) => {
            let depth = parent_depth.saturating_add(1);
            if depth > MAX_WINDOWS_FIREWALL_SETTINGS_JSON_DEPTH {
                return Err(WindowsFirewallSettingsError::DocumentDepthExceedsMaximum {
                    actual_depth: depth,
                    max_depth: MAX_WINDOWS_FIREWALL_SETTINGS_JSON_DEPTH,
                });
            }
            let mut max_seen = depth;
            for child in entries.values() {
                let child_depth = inspect_json_depth(child, depth)?;
                if child_depth > max_seen {
                    max_seen = child_depth;
                }
            }
            Ok(max_seen)
        }
    }
}

fn verify_serialized_json_size(value: &Value) -> Result<(), WindowsFirewallSettingsError> {
    let mut writer = CountingWriter { bytes: 0 };
    if serde_json::to_writer(&mut writer, value).is_err() {
        return Err(WindowsFirewallSettingsError::DocumentNotJsonObject);
    }
    if writer.bytes > MAX_WINDOWS_FIREWALL_SETTINGS_JSON_BYTES {
        return Err(WindowsFirewallSettingsError::DocumentSizeExceedsMaximum {
            actual_bytes: writer.bytes,
            max_bytes: MAX_WINDOWS_FIREWALL_SETTINGS_JSON_BYTES,
        });
    }
    Ok(())
}

fn decode_optional_str(
    entries: &Map<String, Value>,
    field: WindowsFirewallSettingsField,
) -> Result<Option<&str>, WindowsFirewallSettingsError> {
    let Some(raw) = entries.get(field.name()) else {
        return Ok(None);
    };
    let Some(text) = raw.as_str() else {
        return Err(WindowsFirewallSettingsError::FieldTypeMismatch { field });
    };
    Ok(Some(text))
}

fn decode_optional_u16(
    entries: &Map<String, Value>,
    field: WindowsFirewallSettingsField,
    default_value: u16,
) -> Result<u16, WindowsFirewallSettingsError> {
    let Some(raw) = entries.get(field.name()) else {
        return Ok(default_value);
    };
    let Some(unsigned) = raw.as_u64() else {
        return Err(WindowsFirewallSettingsError::FieldTypeMismatch { field });
    };
    u16::try_from(unsigned)
        .map_err(|_| WindowsFirewallSettingsError::FieldIntegerOutOfRange { field })
}

fn decode_optional_u64(
    entries: &Map<String, Value>,
    field: WindowsFirewallSettingsField,
    default_value: u64,
) -> Result<u64, WindowsFirewallSettingsError> {
    let Some(raw) = entries.get(field.name()) else {
        return Ok(default_value);
    };
    raw.as_u64()
        .ok_or(WindowsFirewallSettingsError::FieldTypeMismatch { field })
}

/// Narrows an untrusted `serde_json::Value` configuration document into validated [`WindowsFirewallSettings`] bound to [`FirewallIdentifier::Windows`].
pub fn admit_windows_firewall_settings(
    _deps: &AdmitWindowsFirewallSettingsDeps,
    _params: AdmitWindowsFirewallSettingsParams,
    payload: Value,
) -> AdmitWindowsFirewallSettingsReturn {
    let _ = inspect_json_depth(&payload, 0)?;
    verify_serialized_json_size(&payload)?;
    let Value::Object(entries) = payload else {
        return Err(WindowsFirewallSettingsError::DocumentNotJsonObject);
    };
    for key in entries.keys() {
        if WindowsFirewallSettingsField::try_from_name(key).is_err() {
            return Err(WindowsFirewallSettingsError::UnknownSettingsField {
                field_name: key.clone(),
            });
        }
    }
    let Some(raw_schema_version) = entries.get(WindowsFirewallSettingsField::SchemaVersion.name())
    else {
        return Err(WindowsFirewallSettingsError::MissingSchemaVersion);
    };
    let Some(schema_version_u64) = raw_schema_version.as_u64() else {
        return Err(WindowsFirewallSettingsError::FieldTypeMismatch {
            field: WindowsFirewallSettingsField::SchemaVersion,
        });
    };
    let Ok(schema_version) = u16::try_from(schema_version_u64) else {
        return Err(WindowsFirewallSettingsError::FieldIntegerOutOfRange {
            field: WindowsFirewallSettingsField::SchemaVersion,
        });
    };
    if schema_version != WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION {
        return Err(WindowsFirewallSettingsError::UnsupportedSchemaVersion {
            actual_version: schema_version,
            expected_version: WINDOWS_FIREWALL_SETTINGS_SCHEMA_VERSION,
        });
    }

    let rule_label_prefix_str =
        decode_optional_str(&entries, WindowsFirewallSettingsField::RuleLabelPrefix)?
            .unwrap_or(DEFAULT_WINDOWS_FIREWALL_RULE_PREFIX);
    let rule_label_prefix = FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams {
        label: rule_label_prefix_str.to_owned(),
    })
    .map_err(WindowsFirewallSettingsError::FirewallDeclaration)?;

    let start_port = decode_optional_u16(
        &entries,
        WindowsFirewallSettingsField::PortEnvelopeStart,
        DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_START,
    )?;
    let end_port = decode_optional_u16(
        &entries,
        WindowsFirewallSettingsField::PortEnvelopeEnd,
        DEFAULT_WINDOWS_FIREWALL_PORT_ENVELOPE_END,
    )?;
    let port_envelope = FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
        start_port,
        end_port,
    })
    .map_err(WindowsFirewallSettingsError::FirewallDeclaration)?;

    let max_explicit_range_ports = decode_optional_u16(
        &entries,
        WindowsFirewallSettingsField::MaxExplicitRangePorts,
        DEFAULT_WINDOWS_FIREWALL_MAX_EXPLICIT_RANGE_PORTS,
    )?;

    let consent_policy =
        match decode_optional_str(&entries, WindowsFirewallSettingsField::ConsentPolicy)? {
            Some(name) => FirewallConsentPolicy::try_from_name(name)
                .map_err(WindowsFirewallSettingsError::FirewallDeclaration)?,
            None => DEFAULT_WINDOWS_FIREWALL_CONSENT_POLICY,
        };
    let privilege_scope =
        match decode_optional_str(&entries, WindowsFirewallSettingsField::PrivilegeScope)? {
            Some(name) => FirewallPrivilegeScope::try_from_name(name)
                .map_err(WindowsFirewallSettingsError::FirewallDeclaration)?,
            None => DEFAULT_WINDOWS_FIREWALL_PRIVILEGE_SCOPE,
        };
    let default_protocol =
        match decode_optional_str(&entries, WindowsFirewallSettingsField::DefaultProtocol)? {
            Some(name) => FirewallTransportProtocol::try_from_name(name)
                .map_err(WindowsFirewallSettingsError::FirewallDeclaration)?,
            None => DEFAULT_WINDOWS_FIREWALL_PROTOCOL,
        };
    let default_port_selection_mode = match decode_optional_str(
        &entries,
        WindowsFirewallSettingsField::DefaultPortSelectionMode,
    )? {
        Some(name) => FirewallPortSelectionMode::try_from_name(name)
            .map_err(WindowsFirewallSettingsError::FirewallDeclaration)?,
        None => DEFAULT_WINDOWS_FIREWALL_PORT_SELECTION_MODE,
    };
    let default_interface_scope = match decode_optional_str(
        &entries,
        WindowsFirewallSettingsField::DefaultInterfaceScope,
    )? {
        Some(name) => FirewallInterfaceScope::try_from_name(name)
            .map_err(WindowsFirewallSettingsError::FirewallDeclaration)?,
        None => DEFAULT_WINDOWS_FIREWALL_INTERFACE_SCOPE,
    };
    let default_port_mapping_policy = match decode_optional_str(
        &entries,
        WindowsFirewallSettingsField::DefaultPortMappingPolicy,
    )? {
        Some(name) => FirewallPortMappingPolicy::try_from_name(name)
            .map_err(WindowsFirewallSettingsError::FirewallDeclaration)?,
        None => DEFAULT_WINDOWS_FIREWALL_PORT_MAPPING_POLICY,
    };
    let profile_scope =
        match decode_optional_str(&entries, WindowsFirewallSettingsField::ProfileScope)? {
            Some(name) => WindowsFirewallProfileScope::try_from_name(name)?,
            None => DEFAULT_WINDOWS_FIREWALL_PROFILE_SCOPE,
        };
    let call_deadline_millis = decode_optional_u64(
        &entries,
        WindowsFirewallSettingsField::CallDeadlineMillis,
        DEFAULT_WINDOWS_FIREWALL_CALL_DEADLINE_MILLIS,
    )?;

    WindowsFirewallSettings::try_new(WindowsFirewallSettingsConstructorParams {
        rule_label_prefix,
        port_envelope,
        max_explicit_range_ports,
        consent_policy,
        privilege_scope,
        default_protocol,
        default_port_selection_mode,
        default_interface_scope,
        default_port_mapping_policy,
        profile_scope,
        call_deadline_millis,
    })
}
