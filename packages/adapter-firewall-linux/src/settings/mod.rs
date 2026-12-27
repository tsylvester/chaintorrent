//! Holder-scoped Linux `nftables`/`ufw` chain name, rule-label prefix, listening port-range envelope, consent policy, and call-deadline settings admission narrowing untrusted JSON documents for `FirewallIdentifier::Linux` (`fuzz/fuzz_targets/settings.rs`) over [`firewall_port::declaration`].
//!
//! This leaf settings folder sits at the root of `adapter-firewall-linux` with zero sibling-folder or process-boundary dependencies and owns the pre-fold configuration intake for `FirewallIdentifier::Linux` (`"linux"`). It enforces pre-parse byte, depth, and key-count ceilings on untrusted JSON documents, applies declared Linux operational defaults and bounds, refuses unknown keys and out-of-range values with a distinct pre-fold configuration refusal (`LinuxFirewallSettingsError`), and exports `test-support` builders and shrinking malformed-settings generators seeding `fuzz/fuzz_targets/settings.rs` with persisted unit-test regression replay.
//!
//! Requirements:
//! - `XA-01`
//! - `SI-19`
//! - `ST-06`
//!
//! Architectural surface and owned types:
//! - Pre-parse and pre-decode untrusted JSON intake ceilings (`XA-01`):
//!   - `MAX_SETTINGS_DOCUMENT_BYTES` (`4_096` bytes; bounds raw UTF-8 JSON bytes before parsing and serialized `serde_json::Value` size before field extraction so oversized untrusted configuration documents fail boundedly).
//!   - `MAX_SETTINGS_OBJECT_KEYS` (`16` keys; bounds top-level and nested object key counts ahead of key lookup so adversarially wide objects fail boundedly).
//!   - `MAX_SETTINGS_JSON_DEPTH` (`2` levels; root object plus at most one nested `admitted_port_envelope` object so deeply nested untrusted payloads fail boundedly without stack exhaustion).
//! - Linux backend, chain-name, rule-label prefix, port-range envelope, consent, and call-deadline constants:
//!   - `MIN_LINUX_CHAIN_NAME_BYTES` (`1`), `MAX_LINUX_CHAIN_NAME_BYTES` (`64`, fitting conservative Linux `nftables` chain/table and `ufw` identifier ceilings), and `DEFAULT_LINUX_CHAIN_NAME` (`"chaintorrent_ingress"`).
//!   - `MIN_RULE_LABEL_PREFIX_BYTES` (`1`), `MAX_RULE_LABEL_PREFIX_BYTES` (`64`, strictly below `MAX_FIREWALL_RULE_LABEL_BYTES` `128` from [`firewall_port::declaration`] so appending a separator and per-rule suffix always fits within `FirewallRuleLabel`), and `DEFAULT_RULE_LABEL_PREFIX` (`"chaintorrent.linux"`).
//!   - `DEFAULT_ENVELOPE_START_PORT` (`49_152_u16`, IANA dynamic unprivileged range start `>= MIN_UNPRIVILEGED_FIREWALL_PORT` `1_024` from [`firewall_port::declaration`] so default seeding never opens privileged system ports `1..=1_023`), `DEFAULT_ENVELOPE_END_PORT` (`MAX_FIREWALL_PORT`, `65_535_u16`), `MIN_MAX_EXPLICIT_RANGE_PORTS` (`1_u16`), and `DEFAULT_MAX_EXPLICIT_RANGE_PORTS` (`16_u16`, conservative multi-port ceiling within `1..=MAX_EXPLICIT_FIREWALL_PORT_SPAN` `64` from [`firewall_port::declaration`]).
//!   - `DEFAULT_CONSENT_POLICY` (`FirewallConsentPolicy::Prompt`, canonical `"prompt"` `SI-19`/`ST-06` default), `DEFAULT_PRIVILEGE_SCOPE` (`FirewallPrivilegeScope::ElevatedSystemRule`, matching Linux `nftables`/`ufw` `CAP_NET_ADMIN`/Polkit rule mutation posture), `DEFAULT_PORT_MAPPING_POLICY` (`FirewallPortMappingPolicy::On`, canonical `"on"` `ST-06` default), and `DEFAULT_ALLOW_PRIVILEGED_PORTS` (`false`).
//!   - `MIN_CALL_DEADLINE_MILLIS` (`100_u64`, preventing spurious zero-millisecond OS firewall timeouts), `DEFAULT_CALL_DEADLINE_MILLIS` (`10_000_u64`, covering interactive Polkit consent and netlink/subprocess round-trip), and `MAX_CALL_DEADLINE_MILLIS` (`120_000_u64`, preventing unbounded hangs on stalled host firewall services).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending `Ord` order, total canonical lowercase snake-case `const fn name(self) -> &'static str`, and boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`):
//!   - `LinuxFirewallBackend` (`LinuxFirewallBackendAdmissionReturn`; `Nftables`, `Ufw`; spellings `"nftables"`, `"ufw"`; default `LinuxFirewallBackend::Nftables`, preferring the native modern Linux kernel packet filter while admitting desktop `ufw` hosts).
//!   - `LinuxFirewallSettingsField` (`LinuxFirewallSettingsFieldAdmissionReturn`; `Backend`, `ChainName`, `RuleLabelPrefix`, `AdmittedPortEnvelope`, `MaxExplicitRangePorts`, `AllowPrivilegedPorts`, `ConsentPolicy`, `PrivilegeScope`, `PortMappingPolicy`, `CallDeadlineMillis`; canonical snake-case spellings `"backend"`, `"chain_name"`, `"rule_label_prefix"`, `"admitted_port_envelope"`, `"max_explicit_range_ports"`, `"allow_privileged_ports"`, `"consent_policy"`, `"privilege_scope"`, `"port_mapping_policy"`, `"call_deadline_millis"`).
//!   - `LinuxFirewallPortEnvelopeField` (`LinuxFirewallPortEnvelopeFieldAdmissionReturn`; `StartPort`, `EndPort`; spellings `"start_port"`, `"end_port"`).
//! - Validated owned value objects (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) with private fields, `try_new` boundary constructors, and total getters:
//!   - `LinuxFirewallChainName` (`Display`), constructed via `LinuxFirewallChainName::try_new(params: LinuxFirewallChainNameConstructorParams) -> LinuxFirewallChainNameReturn` enforcing `1..=64` bytes and `[A-Za-z0-9][A-Za-z0-9._-]*` (so leading `'-'` never aliases a CLI flag and whitespace or shell metacharacters are excluded), exposing `as_str(&self) -> &str`.
//!   - `LinuxFirewallRulePrefix` (`Display`), constructed via `LinuxFirewallRulePrefix::try_new(params: LinuxFirewallRulePrefixConstructorParams) -> LinuxFirewallRulePrefixReturn` enforcing `1..=64` bytes and delegating syntax validation to `FirewallRuleLabel::try_new` from [`firewall_port::declaration`], exposing `as_str(&self) -> &str` and `as_rule_label(&self) -> &FirewallRuleLabel`.
//!   - `LinuxFirewallCallDeadline` (`Copy`, `Display`), constructed via `LinuxFirewallCallDeadline::try_new(params: LinuxFirewallCallDeadlineConstructorParams) -> LinuxFirewallCallDeadlineReturn` enforcing `100..=120_000` ms, exposing `const fn as_millis(self) -> u64` and `const fn as_duration(self) -> core::time::Duration`.
//!   - `LinuxFirewallSettings`, constructed via `LinuxFirewallSettings::try_new(params: LinuxFirewallSettingsConstructorParams) -> LinuxFirewallSettingsReturn` and infallible `LinuxFirewallSettings::default_settings() -> LinuxFirewallSettings`, holding `backend`, `chain_name`, `rule_label_prefix`, `admitted_port_envelope: FirewallPortRange`, `max_explicit_range_ports: u16`, `allow_privileged_ports: bool`, `consent_policy: FirewallConsentPolicy`, `privilege_scope: FirewallPrivilegeScope`, `port_mapping_policy: FirewallPortMappingPolicy`, and `call_deadline: LinuxFirewallCallDeadline`, and exposing `const fn member_identifier(&self) -> FirewallIdentifier` (`FirewallIdentifier::Linux`) plus field getters.
//! - Boundary JSON admission functions:
//!   - `admit_linux_firewall_settings_bytes(raw_bytes: &[u8]) -> LinuxFirewallSettingsReturn` enforcing `raw_bytes.len() <= MAX_SETTINGS_DOCUMENT_BYTES` ahead of JSON parsing, decoding UTF-8 JSON via `serde_json::from_slice`, and delegating to `admit_linux_firewall_settings`.
//!   - `admit_linux_firewall_settings(document: &serde_json::Value) -> LinuxFirewallSettingsReturn` narrowing untrusted `serde_json::Value` documents under depth, byte-size, and key-count ceilings, refusing unknown keys, applying defaults for omitted keys, validating `firewall_port::declaration` identifiers and `FirewallPortRange`, and constructing `LinuxFirewallSettings`.
//! - Distinct pre-fold configuration refusal `LinuxFirewallSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero secret bytes):
//!   - Upstream callee variant delegating `std::error::Error::source` to `Some(inner)`: `FirewallDeclaration(FirewallDeclarationError)` from [`firewall_port::declaration`].
//!   - Pre-parse and JSON-structure variants: `DocumentExceedsMaximumBytes { actual_bytes: usize, max_bytes: usize }`, `InvalidJsonEncoding`, `DocumentExceedsMaximumDepth { max_depth: usize }`, `DocumentNotJsonObject`, `TooManyObjectKeys { actual_keys: usize, max_keys: usize }`, `UnknownSettingKey { key: String }`, `UnknownPortEnvelopeKey { key: String }`, `InvalidFieldType { field: LinuxFirewallSettingsField }`, `InvalidPortEnvelopeFieldType { field: LinuxFirewallPortEnvelopeField }`, `MissingPortEnvelopeField { field: LinuxFirewallPortEnvelopeField }`, `IntegerOutOfU16Range { field: LinuxFirewallSettingsField }`, and `PortOutOfU16Range { field: LinuxFirewallPortEnvelopeField }`.
//!   - Domain-bound variants: `UnknownBackendName { unrecognized_name: String }`, `EmptyChainName`, `ChainNameExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `InvalidChainNameSyntax { offending_byte: u8, byte_offset: usize }`, `RulePrefixExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `PrivilegedPortEnvelopeRefused { start_port: u16, min_unprivileged_port: u16 }`, `PrivilegedPortsRequireElevatedScope`, `InvalidMaxExplicitRangePorts { max_explicit_range_ports: u16, envelope_port_count: u16, max_allowed_span: u16 }`, and `CallDeadlineOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, standard `<Type>Overrides` and `build_<type>` builders for `LinuxFirewallChainNameConstructorParams`, `LinuxFirewallRulePrefixConstructorParams`, `LinuxFirewallCallDeadlineConstructorParams`, `LinuxFirewallSettingsConstructorParams`, `LinuxFirewallChainName`, `LinuxFirewallRulePrefix`, `LinuxFirewallCallDeadline`, `LinuxFirewallSettings`, and valid JSON document builder `build_linux_firewall_settings_json`, plus shrinking `proptest` malformed-settings generators (`malformed_linux_firewall_settings_bytes_strategy`, `malformed_linux_firewall_settings_json_strategy`) seeding `fuzz/fuzz_targets/settings.rs` and persisted unit-test regression replay.
//!
//! Branches (closed-set canonical `Ord` and `ALL` ordering across `LinuxFirewallBackend`, `LinuxFirewallSettingsField`, and `LinuxFirewallPortEnvelopeField`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `LinuxFirewallBackend`, `LinuxFirewallSettingsField`, and `LinuxFirewallPortEnvelopeField` is compared under `Ord` and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks each unit closed set in strictly ascending `ALL` declaration order. Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.
//!
//! Branches (`name`, `try_from_name`, and `TryFrom<&str>` on `LinuxFirewallBackend`, `LinuxFirewallSettingsField`, and `LinuxFirewallPortEnvelopeField`):
//! - `BRANCH-BACKEND-SPELLING`: Condition: `LinuxFirewallBackend::Nftables` or `LinuxFirewallBackend::Ufw` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to `"nftables"` or `"ufw"`. Dependency: none.
//!   Outcome: returns the variant's distinct canonical static spelling.
//! - `BRANCH-BACKEND-ADMIT-KNOWN`: Condition: boundary `name` matches `"nftables"` or `"ufw"` in `LinuxFirewallBackend::ALL`.
//!   Decision: total scan across `LinuxFirewallBackend::ALL` selects the matching variant. Dependency: `LinuxFirewallBackend::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-BACKEND-REFUSE-UNKNOWN`: Condition: boundary `name` matches no spelling in `LinuxFirewallBackend::ALL`.
//!   Decision: scan exhausts `ALL` and fails closed. Dependency: `LinuxFirewallBackend::name`.
//!   Outcome: returns `Err(LinuxFirewallSettingsError::UnknownBackendName { unrecognized_name: name.to_owned() })`.
//! - `BRANCH-SETTINGS-FIELD-SPELLING`: Condition: any `LinuxFirewallSettingsField` variant is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its canonical lowercase snake-case JSON key spelling. Dependency: none.
//!   Outcome: returns the variant's distinct canonical static key spelling.
//! - `BRANCH-SETTINGS-FIELD-ADMIT-KNOWN`: Condition: boundary JSON key `name` matches a spelling in `LinuxFirewallSettingsField::ALL`.
//!   Decision: total scan across `LinuxFirewallSettingsField::ALL` selects the matching field variant. Dependency: `LinuxFirewallSettingsField::name`.
//!   Outcome: returns `Ok(field)`.
//! - `BRANCH-SETTINGS-FIELD-REFUSE-UNKNOWN`: Condition: boundary JSON key `name` matches no spelling in `LinuxFirewallSettingsField::ALL`.
//!   Decision: scan exhausts `ALL` and refuses unrecognized top-level configuration keys. Dependency: `LinuxFirewallSettingsField::name`.
//!   Outcome: returns `Err(LinuxFirewallSettingsError::UnknownSettingKey { key: name.to_owned() })`.
//! - `BRANCH-PORT-ENVELOPE-FIELD-SPELLING`: Condition: `LinuxFirewallPortEnvelopeField::StartPort` or `EndPort` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to `"start_port"` or `"end_port"`. Dependency: none.
//!   Outcome: returns the variant's distinct canonical static key spelling.
//! - `BRANCH-PORT-ENVELOPE-FIELD-ADMIT-KNOWN`: Condition: nested envelope key `name` matches `"start_port"` or `"end_port"`.
//!   Decision: total scan across `LinuxFirewallPortEnvelopeField::ALL` selects the matching field variant. Dependency: `LinuxFirewallPortEnvelopeField::name`.
//!   Outcome: returns `Ok(field)`.
//! - `BRANCH-PORT-ENVELOPE-FIELD-REFUSE-UNKNOWN`: Condition: nested envelope key `name` matches no spelling in `LinuxFirewallPortEnvelopeField::ALL`.
//!   Decision: scan exhausts `ALL` and refuses unrecognized port-envelope keys. Dependency: `LinuxFirewallPortEnvelopeField::name`.
//!   Outcome: returns `Err(LinuxFirewallSettingsError::UnknownPortEnvelopeKey { key: name.to_owned() })`.
//!
//! Branches (`LinuxFirewallChainName::try_new`, `as_str`, and `fmt`):
//! - `BRANCH-CHAIN-NAME-EMPTY`: Condition: `params.name.is_empty()`.
//!   Decision: rejects empty chain name below `MIN_LINUX_CHAIN_NAME_BYTES` (`1`). Dependency: none.
//!   Outcome: returns `Err(LinuxFirewallSettingsError::EmptyChainName)`.
//! - `BRANCH-CHAIN-NAME-EXCEEDS-MAXIMUM`: Condition: `params.name.len() > MAX_LINUX_CHAIN_NAME_BYTES` (`64`).
//!   Decision: rejects oversized chain name exceeding Linux firewall identifier bounds. Dependency: none.
//!   Outcome: returns `Err(LinuxFirewallSettingsError::ChainNameExceedsMaximum { actual_bytes: params.name.len(), max_bytes: MAX_LINUX_CHAIN_NAME_BYTES })`.
//! - `BRANCH-CHAIN-NAME-INVALID-SYNTAX`: Condition: `params.name.len()` lies in `1..=64` and either byte `0` fails `u8::is_ascii_alphanumeric` or a subsequent byte lies outside `[A-Za-z0-9._-]`.
//!   Decision: rejects leading non-alphanumeric bytes (including leading `'-'`) and non-identifier bytes so chain names cannot inject CLI flags, whitespace, or metacharacters. Dependency: none.
//!   Outcome: returns `Err(LinuxFirewallSettingsError::InvalidChainNameSyntax { offending_byte, byte_offset })`.
//! - `BRANCH-CHAIN-NAME-VALID`: Condition: `params.name.len()` lies in `1..=64` and satisfies `[A-Za-z0-9][A-Za-z0-9._-]*`.
//!   Decision: admits `params.name` into `LinuxFirewallChainName`, borrowing `&self.name` in `as_str` and writing `self.name` in `Display`. Dependency: `std::fmt::Formatter::write_str`.
//!   Outcome: returns `Ok(LinuxFirewallChainName)` and formats the canonical chain name.
//!
//! Branches (`LinuxFirewallRulePrefix::try_new`, `as_str`, `as_rule_label`, and `fmt`):
//! - `BRANCH-RULE-PREFIX-EXCEEDS-MAXIMUM`: Condition: `params.prefix.len() > MAX_RULE_LABEL_PREFIX_BYTES` (`64`).
//!   Decision: rejects prefixes exceeding the `64`-byte prefix ceiling so per-rule suffixes always fit within `MAX_FIREWALL_RULE_LABEL_BYTES` (`128`). Dependency: none.
//!   Outcome: returns `Err(LinuxFirewallSettingsError::RulePrefixExceedsMaximum { actual_bytes: params.prefix.len(), max_bytes: MAX_RULE_LABEL_PREFIX_BYTES })`.
//! - `BRANCH-RULE-PREFIX-LABEL-REFUSAL`: Condition: `params.prefix.len() <= MAX_RULE_LABEL_PREFIX_BYTES` and `FirewallRuleLabel::try_new` refuses empty or syntactically invalid input.
//!   Decision: delegates rule-label syntax validation to `FirewallRuleLabel::try_new` from [`firewall_port::declaration`] and preserves `FirewallDeclarationError` unchanged. Dependency: `FirewallRuleLabel::try_new` from [`firewall_port::declaration`].
//!   Outcome: returns `Err(LinuxFirewallSettingsError::FirewallDeclaration(error))`.
//! - `BRANCH-RULE-PREFIX-VALID`: Condition: `params.prefix.len()` lies in `1..=64` and passes `FirewallRuleLabel::try_new`.
//!   Decision: wraps the validated `FirewallRuleLabel`, borrowing `label.as_str()` in `as_str`, `&self.label` in `as_rule_label`, and writing `self.label` in `Display`. Dependency: `FirewallRuleLabel::try_new` and `FirewallRuleLabel::as_str` from [`firewall_port::declaration`].
//!   Outcome: returns `Ok(LinuxFirewallRulePrefix)` and formats the canonical prefix string.
//!
//! Branches (`LinuxFirewallCallDeadline::try_new`, `as_millis`, `as_duration`, and `fmt`):
//! - `BRANCH-CALL-DEADLINE-BELOW-MINIMUM`: Condition: `params.millis < MIN_CALL_DEADLINE_MILLIS` (`100`).
//!   Decision: refuses sub-minimum call deadlines that cause spurious OS firewall timeouts. Dependency: none.
//!   Outcome: returns `Err(LinuxFirewallSettingsError::CallDeadlineOutOfBounds { actual_millis: params.millis, min_millis: MIN_CALL_DEADLINE_MILLIS, max_millis: MAX_CALL_DEADLINE_MILLIS })`.
//! - `BRANCH-CALL-DEADLINE-ABOVE-MAXIMUM`: Condition: `params.millis > MAX_CALL_DEADLINE_MILLIS` (`120_000`).
//!   Decision: refuses over-ceiling call deadlines that permit unbounded host firewall hangs. Dependency: none.
//!   Outcome: returns `Err(LinuxFirewallSettingsError::CallDeadlineOutOfBounds { actual_millis: params.millis, min_millis: MIN_CALL_DEADLINE_MILLIS, max_millis: MAX_CALL_DEADLINE_MILLIS })`.
//! - `BRANCH-CALL-DEADLINE-VALID`: Condition: `MIN_CALL_DEADLINE_MILLIS <= params.millis <= MAX_CALL_DEADLINE_MILLIS`.
//!   Decision: stores `params.millis`, projects `core::time::Duration::from_millis(self.millis)`, and formats `<millis>ms` in `Display`. Dependency: `core::time::Duration::from_millis` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `Ok(LinuxFirewallCallDeadline)`.
//!
//! Branches (`LinuxFirewallSettings::try_new`, `default_settings`, and getters):
//! - `BRANCH-SETTINGS-PRIVILEGED-SCOPE-MISMATCH`: Condition: `params.allow_privileged_ports` is `true` and `params.privilege_scope != FirewallPrivilegeScope::ElevatedSystemRule`.
//!   Decision: refuses privileged-port admission unless elevated system rule privilege is declared (`SI-19`). Dependency: none.
//!   Outcome: returns `Err(LinuxFirewallSettingsError::PrivilegedPortsRequireElevatedScope)`.
//! - `BRANCH-SETTINGS-PRIVILEGED-ENVELOPE-REFUSED`: Condition: `params.allow_privileged_ports` is `false` and `params.admitted_port_envelope.start_port() < MIN_UNPRIVILEGED_FIREWALL_PORT` (`1_024`).
//!   Decision: refuses port envelopes overlapping privileged system ports `1..=1_023` when privileged ports are not enabled (`ST-06`). Dependency: `FirewallPortRange::start_port` from [`firewall_port::declaration`].
//!   Outcome: returns `Err(LinuxFirewallSettingsError::PrivilegedPortEnvelopeRefused { start_port: params.admitted_port_envelope.start_port(), min_unprivileged_port: MIN_UNPRIVILEGED_FIREWALL_PORT })`.
//! - `BRANCH-SETTINGS-MAX-EXPLICIT-SPAN-INVALID`: Condition: privileged-port posture holds and `params.max_explicit_range_ports < MIN_MAX_EXPLICIT_RANGE_PORTS`, `params.max_explicit_range_ports > MAX_EXPLICIT_FIREWALL_PORT_SPAN`, or `params.max_explicit_range_ports > params.admitted_port_envelope.port_count()`.
//!   Decision: refuses zero, over-ceiling, or envelope-exceeding explicit range port caps. Dependency: `FirewallPortRange::port_count` from [`firewall_port::declaration`].
//!   Outcome: returns `Err(LinuxFirewallSettingsError::InvalidMaxExplicitRangePorts { max_explicit_range_ports: params.max_explicit_range_ports, envelope_port_count: params.admitted_port_envelope.port_count(), max_allowed_span: MAX_EXPLICIT_FIREWALL_PORT_SPAN })`.
//! - `BRANCH-SETTINGS-VALID-AND-DEFAULT`: Condition: all privileged-port, envelope, and explicit-span invariants hold (including the infallible `default_settings()` configuration).
//!   Decision: constructs `LinuxFirewallSettings`, reporting `FirewallIdentifier::Linux` via `member_identifier` and returning each validated field via its getter. Dependency: none.
//!   Outcome: returns `Ok(LinuxFirewallSettings)` (or `LinuxFirewallSettings` from `default_settings`).
//!
//! Branches (`admit_linux_firewall_settings_bytes` and `admit_linux_firewall_settings`):
//! - `BRANCH-ADMIT-BYTES-EXCEEDS-MAXIMUM`: Condition: in `admit_linux_firewall_settings_bytes`, `raw_bytes.len() > MAX_SETTINGS_DOCUMENT_BYTES` (`4_096`).
//!   Decision: refuses oversized raw input strictly before invoking `serde_json::from_slice` (`XA-01`). Dependency: none.
//!   Outcome: returns `Err(LinuxFirewallSettingsError::DocumentExceedsMaximumBytes { actual_bytes: raw_bytes.len(), max_bytes: MAX_SETTINGS_DOCUMENT_BYTES })`.
//! - `BRANCH-ADMIT-BYTES-INVALID-JSON`: Condition: `raw_bytes.len() <= MAX_SETTINGS_DOCUMENT_BYTES` and `serde_json::from_slice::<serde_json::Value>(raw_bytes)` fails.
//!   Decision: refuses malformed UTF-8 or JSON syntax without leaking parser internals. Dependency: `serde_json::from_slice`.
//!   Outcome: returns `Err(LinuxFirewallSettingsError::InvalidJsonEncoding)`.
//! - `BRANCH-ADMIT-VALUE-NOT-OBJECT`: Condition: `document` is not a `serde_json::Value::Object`.
//!   Decision: refuses non-object JSON roots (null, boolean, number, string, or array). Dependency: `serde_json::Value::as_object`.
//!   Outcome: returns `Err(LinuxFirewallSettingsError::DocumentNotJsonObject)`.
//! - `BRANCH-ADMIT-VALUE-EXCEEDS-DEPTH`: Condition: `document` is a JSON object whose nesting depth exceeds `MAX_SETTINGS_JSON_DEPTH` (`2`).
//!   Decision: refuses deeply nested JSON payloads before field extraction (`XA-01`). Dependency: none.
//!   Outcome: returns `Err(LinuxFirewallSettingsError::DocumentExceedsMaximumDepth { max_depth: MAX_SETTINGS_JSON_DEPTH })`.
//! - `BRANCH-ADMIT-VALUE-EXCEEDS-MAXIMUM-BYTES`: Condition: `document` is a JSON object within depth `2` whose canonical serialized byte length exceeds `MAX_SETTINGS_DOCUMENT_BYTES` (`4_096`).
//!   Decision: refuses oversized in-memory `serde_json::Value` documents before field extraction (`XA-01`). Dependency: `serde_json::to_vec`.
//!   Outcome: returns `Err(LinuxFirewallSettingsError::DocumentExceedsMaximumBytes { actual_bytes, max_bytes: MAX_SETTINGS_DOCUMENT_BYTES })`.
//! - `BRANCH-ADMIT-VALUE-TOO-MANY-KEYS`: Condition: root object or nested `admitted_port_envelope` object contains more than `MAX_SETTINGS_OBJECT_KEYS` (`16`) keys.
//!   Decision: refuses adversarially wide JSON objects ahead of key iteration. Dependency: none.
//!   Outcome: returns `Err(LinuxFirewallSettingsError::TooManyObjectKeys { actual_keys, max_keys: MAX_SETTINGS_OBJECT_KEYS })`.
//! - `BRANCH-ADMIT-VALUE-UNKNOWN-KEY`: Condition: any top-level key fails `LinuxFirewallSettingsField::try_from_name`, or any key inside `admitted_port_envelope` fails `LinuxFirewallPortEnvelopeField::try_from_name`.
//!   Decision: fails closed on unrecognized configuration keys rather than silently ignoring them (`XA-01`). Dependency: `LinuxFirewallSettingsField::try_from_name` and `LinuxFirewallPortEnvelopeField::try_from_name`.
//!   Outcome: returns `Err(LinuxFirewallSettingsError::UnknownSettingKey { key })` or `Err(LinuxFirewallSettingsError::UnknownPortEnvelopeKey { key })`.
//! - `BRANCH-ADMIT-VALUE-INVALID-FIELD-TYPE`: Condition: a known top-level field carries a JSON value type other than its declared schema type (string for `backend`/`chain_name`/`rule_label_prefix`/`consent_policy`/`privilege_scope`/`port_mapping_policy`, object for `admitted_port_envelope`, unsigned integer for `max_explicit_range_ports`/`call_deadline_millis`, boolean for `allow_privileged_ports`).
//!   Decision: rejects mismatched JSON value types with the typed `LinuxFirewallSettingsField`. Dependency: `serde_json::Value`.
//!   Outcome: returns `Err(LinuxFirewallSettingsError::InvalidFieldType { field })`.
//! - `BRANCH-ADMIT-VALUE-INTEGER-OUT-OF-RANGE`: Condition: `max_explicit_range_ports` carries a non-negative JSON integer exceeding `u16::MAX`, or `admitted_port_envelope.{start_port,end_port}` carries a non-negative JSON integer exceeding `u16::MAX`.
//!   Decision: narrows `u64` via `u16::try_from` and refuses out-of-range integers without lossy casts. Dependency: `u16::try_from`.
//!   Outcome: returns `Err(LinuxFirewallSettingsError::IntegerOutOfU16Range { field })` or `Err(LinuxFirewallSettingsError::PortOutOfU16Range { field })`.
//! - `BRANCH-ADMIT-VALUE-PORT-ENVELOPE-MALFORMED`: Condition: `admitted_port_envelope` omits `start_port` or `end_port`, supplies a non-integer for either key, or fails `FirewallPortRange::try_new` (zero port or inverted range).
//!   Decision: enforces required nested port keys, narrows `u16` values, and delegates port-range validation to `FirewallPortRange::try_new` from [`firewall_port::declaration`]. Dependency: `FirewallPortRange::try_new` from [`firewall_port::declaration`].
//!   Outcome: returns `Err(LinuxFirewallSettingsError::MissingPortEnvelopeField { field })`, `Err(LinuxFirewallSettingsError::InvalidPortEnvelopeFieldType { field })`, or `Err(LinuxFirewallSettingsError::FirewallDeclaration(error))`.
//! - `BRANCH-ADMIT-VALUE-DECLARATION-IDENTIFIER-REFUSAL`: Condition: `consent_policy`, `privilege_scope`, or `port_mapping_policy` carries a string rejected by `FirewallConsentPolicy::try_from_name`, `FirewallPrivilegeScope::try_from_name`, or `FirewallPortMappingPolicy::try_from_name`, or `backend`/`chain_name`/`rule_label_prefix`/`call_deadline_millis` fails its constructor.
//!   Decision: delegates upstream identifier admission to [`firewall_port::declaration`] and local value validation to each owned constructor, surfacing the first failure unchanged. Dependency: `FirewallConsentPolicy::try_from_name`, `FirewallPrivilegeScope::try_from_name`, `FirewallPortMappingPolicy::try_from_name` from [`firewall_port::declaration`], `LinuxFirewallBackend::try_from_name`, `LinuxFirewallChainName::try_new`, `LinuxFirewallRulePrefix::try_new`, and `LinuxFirewallCallDeadline::try_new`.
//!   Outcome: returns `Err(LinuxFirewallSettingsError::FirewallDeclaration(error))` or the corresponding local `LinuxFirewallSettingsError` variant.
//! - `BRANCH-ADMIT-VALUE-VALID`: Condition: `document` satisfies all size, depth, key-count, schema, identifier, value-object, and cross-field `LinuxFirewallSettings::try_new` checks (with omitted optional fields filled from declared defaults).
//!   Decision: constructs and returns the validated `LinuxFirewallSettings`. Dependency: `LinuxFirewallSettings::try_new`.
//!   Outcome: returns `Ok(LinuxFirewallSettings)`.
//!
//! Branches (`LinuxFirewallSettingsError::fmt` and `LinuxFirewallSettingsError::source`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `LinuxFirewallSettingsError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders diagnostic text exclusively from closed-set `name()` spellings, non-secret numeric bounds, offending key/identifier labels, and upstream secret-free `FirewallDeclarationError::fmt`. Dependency: `<Identifier>::name`, `FirewallDeclarationError::fmt` from [`firewall_port::declaration`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free configuration refusal diagnostic and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE`: Condition: `self` is `LinuxFirewallSettingsError::FirewallDeclaration(inner)` queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` exposes the wrapped `FirewallDeclarationError` reference intact. Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-ERROR-SOURCE-NONE`: Condition: `self` is any local `LinuxFirewallSettingsError` variant originating in `adapter-firewall-linux/settings` queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` reports zero lower error source. Dependency: none.
//!   Outcome: returns `None`.

mod admit;
mod error_impl;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admit;
#[cfg(test)]
mod test_error;

pub use admit::{admit_linux_firewall_settings, admit_linux_firewall_settings_bytes};
pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

use core::time::Duration;
use std::fmt;

use firewall_port::declaration::{
    FirewallConsentPolicy, FirewallIdentifier, FirewallPortMappingPolicy, FirewallPortRange,
    FirewallPortRangeConstructorParams, FirewallPrivilegeScope, FirewallRuleLabel,
    FirewallRuleLabelConstructorParams, MAX_EXPLICIT_FIREWALL_PORT_SPAN,
    MIN_UNPRIVILEGED_FIREWALL_PORT,
};

impl LinuxFirewallBackend {
    /// Complete closed set of Linux firewall backend variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::Nftables, Self::Ufw];

    /// Returns the canonical lowercase snake-case spelling for this Linux firewall backend.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Nftables => "nftables",
            Self::Ufw => "ufw",
        }
    }

    /// Admits a canonical Linux firewall backend spelling (`"nftables"` or `"ufw"`).
    pub fn try_from_name(name: &str) -> LinuxFirewallBackendAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(LinuxFirewallSettingsError::UnknownBackendName {
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for LinuxFirewallBackend {
    type Error = LinuxFirewallSettingsError;

    fn try_from(value: &str) -> LinuxFirewallBackendAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl LinuxFirewallSettingsField {
    /// Complete closed set of top-level JSON configuration key variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 10] = [
        Self::Backend,
        Self::ChainName,
        Self::RuleLabelPrefix,
        Self::AdmittedPortEnvelope,
        Self::MaxExplicitRangePorts,
        Self::AllowPrivilegedPorts,
        Self::ConsentPolicy,
        Self::PrivilegeScope,
        Self::PortMappingPolicy,
        Self::CallDeadlineMillis,
    ];

    /// Returns the canonical lowercase snake-case JSON key spelling for this field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Backend => "backend",
            Self::ChainName => "chain_name",
            Self::RuleLabelPrefix => "rule_label_prefix",
            Self::AdmittedPortEnvelope => "admitted_port_envelope",
            Self::MaxExplicitRangePorts => "max_explicit_range_ports",
            Self::AllowPrivilegedPorts => "allow_privileged_ports",
            Self::ConsentPolicy => "consent_policy",
            Self::PrivilegeScope => "privilege_scope",
            Self::PortMappingPolicy => "port_mapping_policy",
            Self::CallDeadlineMillis => "call_deadline_millis",
        }
    }

    /// Admits a canonical top-level JSON settings key spelling.
    pub fn try_from_name(name: &str) -> LinuxFirewallSettingsFieldAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(LinuxFirewallSettingsError::UnknownSettingKey {
            key: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for LinuxFirewallSettingsField {
    type Error = LinuxFirewallSettingsError;

    fn try_from(value: &str) -> LinuxFirewallSettingsFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl LinuxFirewallPortEnvelopeField {
    /// Complete closed set of nested `admitted_port_envelope` key variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::StartPort, Self::EndPort];

    /// Returns the canonical lowercase snake-case JSON key spelling for this envelope field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StartPort => "start_port",
            Self::EndPort => "end_port",
        }
    }

    /// Admits a canonical nested `admitted_port_envelope` JSON key spelling.
    pub fn try_from_name(name: &str) -> LinuxFirewallPortEnvelopeFieldAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(LinuxFirewallSettingsError::UnknownPortEnvelopeKey {
            key: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for LinuxFirewallPortEnvelopeField {
    type Error = LinuxFirewallSettingsError;

    fn try_from(value: &str) -> LinuxFirewallPortEnvelopeFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl LinuxFirewallChainName {
    /// Validates and constructs a bounded OS-safe [`LinuxFirewallChainName`] (`1..=64` bytes, `[A-Za-z0-9][A-Za-z0-9._-]*`).
    pub fn try_new(
        params: LinuxFirewallChainNameConstructorParams,
    ) -> LinuxFirewallChainNameReturn {
        if params.name.is_empty() {
            return Err(LinuxFirewallSettingsError::EmptyChainName);
        }
        if params.name.len() > MAX_LINUX_CHAIN_NAME_BYTES {
            return Err(LinuxFirewallSettingsError::ChainNameExceedsMaximum {
                actual_bytes: params.name.len(),
                max_bytes: MAX_LINUX_CHAIN_NAME_BYTES,
            });
        }
        for (byte_offset, &byte) in params.name.as_bytes().iter().enumerate() {
            let valid = if byte_offset == 0 {
                byte.is_ascii_alphanumeric()
            } else {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
            };
            if !valid {
                return Err(LinuxFirewallSettingsError::InvalidChainNameSyntax {
                    offending_byte: byte,
                    byte_offset,
                });
            }
        }
        Ok(Self { name: params.name })
    }

    /// Borrows the validated chain name string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.name
    }
}

impl fmt::Display for LinuxFirewallChainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

impl LinuxFirewallRulePrefix {
    /// Validates and constructs a bounded [`LinuxFirewallRulePrefix`] (`1..=64` bytes) over [`FirewallRuleLabel`].
    pub fn try_new(
        params: LinuxFirewallRulePrefixConstructorParams,
    ) -> LinuxFirewallRulePrefixReturn {
        if params.prefix.len() > MAX_RULE_LABEL_PREFIX_BYTES {
            return Err(LinuxFirewallSettingsError::RulePrefixExceedsMaximum {
                actual_bytes: params.prefix.len(),
                max_bytes: MAX_RULE_LABEL_PREFIX_BYTES,
            });
        }
        let label = FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams {
            label: params.prefix,
        })
        .map_err(LinuxFirewallSettingsError::FirewallDeclaration)?;
        Ok(Self { label })
    }

    /// Borrows the validated rule-label prefix string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.label.as_str()
    }

    /// Borrows the underlying validated [`FirewallRuleLabel`].
    #[must_use]
    pub const fn as_rule_label(&self) -> &FirewallRuleLabel {
        &self.label
    }
}

impl fmt::Display for LinuxFirewallRulePrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label.as_str())
    }
}

impl LinuxFirewallCallDeadline {
    /// Validates and constructs a bounded [`LinuxFirewallCallDeadline`] (`100..=120_000` ms).
    pub fn try_new(
        params: LinuxFirewallCallDeadlineConstructorParams,
    ) -> LinuxFirewallCallDeadlineReturn {
        if params.millis < MIN_CALL_DEADLINE_MILLIS || params.millis > MAX_CALL_DEADLINE_MILLIS {
            return Err(LinuxFirewallSettingsError::CallDeadlineOutOfBounds {
                actual_millis: params.millis,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            });
        }
        Ok(Self {
            millis: params.millis,
        })
    }

    /// Returns the call deadline in milliseconds.
    #[must_use]
    pub const fn as_millis(self) -> u64 {
        self.millis
    }

    /// Projects the call deadline as a [`core::time::Duration`].
    #[must_use]
    pub const fn as_duration(self) -> Duration {
        Duration::from_millis(self.millis)
    }
}

impl fmt::Display for LinuxFirewallCallDeadline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}ms", self.millis)
    }
}

impl LinuxFirewallSettings {
    /// Validates cross-field privileged-port, envelope, and explicit-span invariants and constructs [`LinuxFirewallSettings`].
    pub fn try_new(params: LinuxFirewallSettingsConstructorParams) -> LinuxFirewallSettingsReturn {
        if params.allow_privileged_ports
            && params.privilege_scope != FirewallPrivilegeScope::ElevatedSystemRule
        {
            return Err(LinuxFirewallSettingsError::PrivilegedPortsRequireElevatedScope);
        }
        if !params.allow_privileged_ports
            && params.admitted_port_envelope.start_port() < MIN_UNPRIVILEGED_FIREWALL_PORT
        {
            return Err(LinuxFirewallSettingsError::PrivilegedPortEnvelopeRefused {
                start_port: params.admitted_port_envelope.start_port(),
                min_unprivileged_port: MIN_UNPRIVILEGED_FIREWALL_PORT,
            });
        }
        let envelope_port_count = params.admitted_port_envelope.port_count();
        if params.max_explicit_range_ports < MIN_MAX_EXPLICIT_RANGE_PORTS
            || params.max_explicit_range_ports > MAX_EXPLICIT_FIREWALL_PORT_SPAN
            || params.max_explicit_range_ports > envelope_port_count
        {
            return Err(LinuxFirewallSettingsError::InvalidMaxExplicitRangePorts {
                max_explicit_range_ports: params.max_explicit_range_ports,
                envelope_port_count,
                max_allowed_span: MAX_EXPLICIT_FIREWALL_PORT_SPAN,
            });
        }
        Ok(Self {
            backend: params.backend,
            chain_name: params.chain_name,
            rule_label_prefix: params.rule_label_prefix,
            admitted_port_envelope: params.admitted_port_envelope,
            max_explicit_range_ports: params.max_explicit_range_ports,
            allow_privileged_ports: params.allow_privileged_ports,
            consent_policy: params.consent_policy,
            privilege_scope: params.privilege_scope,
            port_mapping_policy: params.port_mapping_policy,
            call_deadline: params.call_deadline,
        })
    }

    fn try_default_settings() -> LinuxFirewallSettingsReturn {
        let chain_name =
            LinuxFirewallChainName::try_new(LinuxFirewallChainNameConstructorParams {
                name: DEFAULT_LINUX_CHAIN_NAME.to_owned(),
            })?;
        let rule_label_prefix =
            LinuxFirewallRulePrefix::try_new(LinuxFirewallRulePrefixConstructorParams {
                prefix: DEFAULT_RULE_LABEL_PREFIX.to_owned(),
            })?;
        let admitted_port_envelope =
            FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
                start_port: DEFAULT_ENVELOPE_START_PORT,
                end_port: DEFAULT_ENVELOPE_END_PORT,
            })
            .map_err(LinuxFirewallSettingsError::FirewallDeclaration)?;
        let call_deadline =
            LinuxFirewallCallDeadline::try_new(LinuxFirewallCallDeadlineConstructorParams {
                millis: DEFAULT_CALL_DEADLINE_MILLIS,
            })?;
        Self::try_new(LinuxFirewallSettingsConstructorParams {
            backend: LinuxFirewallBackend::Nftables,
            chain_name,
            rule_label_prefix,
            admitted_port_envelope,
            max_explicit_range_ports: DEFAULT_MAX_EXPLICIT_RANGE_PORTS,
            allow_privileged_ports: DEFAULT_ALLOW_PRIVILEGED_PORTS,
            consent_policy: DEFAULT_CONSENT_POLICY,
            privilege_scope: DEFAULT_PRIVILEGE_SCOPE,
            port_mapping_policy: DEFAULT_PORT_MAPPING_POLICY,
            call_deadline,
        })
    }

    /// Infallibly constructs the canonical fail-closed default [`LinuxFirewallSettings`].
    #[must_use]
    pub fn default_settings() -> Self {
        match Self::try_default_settings() {
            Ok(settings) => settings,
            Err(_) => {
                unreachable!("declared Linux firewall default constants satisfy all invariants")
            }
        }
    }

    /// Returns the fixed host firewall member identifier ([`FirewallIdentifier::Linux`]).
    #[must_use]
    pub const fn member_identifier(&self) -> FirewallIdentifier {
        FirewallIdentifier::Linux
    }

    /// Returns the configured Linux host firewall backend (`nftables` or `ufw`).
    #[must_use]
    pub const fn backend(&self) -> LinuxFirewallBackend {
        self.backend
    }

    /// Borrows the validated Linux firewall chain name.
    #[must_use]
    pub const fn chain_name(&self) -> &LinuxFirewallChainName {
        &self.chain_name
    }

    /// Borrows the validated rule-label prefix.
    #[must_use]
    pub const fn rule_label_prefix(&self) -> &LinuxFirewallRulePrefix {
        &self.rule_label_prefix
    }

    /// Returns the validated listening port-range envelope.
    #[must_use]
    pub const fn admitted_port_envelope(&self) -> FirewallPortRange {
        self.admitted_port_envelope
    }

    /// Returns the maximum explicit multi-port rule span.
    #[must_use]
    pub const fn max_explicit_range_ports(&self) -> u16 {
        self.max_explicit_range_ports
    }

    /// Returns whether privileged system ports (`1..=1_023`) are enabled.
    #[must_use]
    pub const fn allow_privileged_ports(&self) -> bool {
        self.allow_privileged_ports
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

    /// Returns the configured automatic port-mapping policy.
    #[must_use]
    pub const fn port_mapping_policy(&self) -> FirewallPortMappingPolicy {
        self.port_mapping_policy
    }

    /// Returns the bounded OS firewall call deadline.
    #[must_use]
    pub const fn call_deadline(&self) -> LinuxFirewallCallDeadline {
        self.call_deadline
    }
}
