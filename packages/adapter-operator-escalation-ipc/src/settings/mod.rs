//! Escalation sink endpoint, pre-parse frame-bound, and operational call-deadline settings admission narrowing untrusted JSON documents for `OperatorEscalationIdentifier::Ipc`.
//!
//! This leaf settings-admission folder sits at the entry of `adapter-operator-escalation-ipc` with zero OS, network, concrete, or vendor runtime calls, and cross-references [`operator_escalation_port::declaration`] for `OperatorEscalationIdentifier::Ipc` and canonical alert and acknowledgement-receipt encoding bounds.
//! Every admitted configuration document carries an explicit schema version, a validated local-only IPC sink endpoint (`UnixDomainSocket` or `WindowsNamedPipe`), bounded pre-parse alert and receipt frame ceilings enclosing the canonical `V1` protocol encodings, and a bounded operational call deadline, rejecting unknown keys, wrong types, explicit `null` values, remote/traversal endpoints, and out-of-range bounds as a distinct secret-free pre-fold configuration refusal separate from `operator-escalation-port`'s runtime family error.
//!
//! Requirements:
//! - `XA-04`
//! - `RO-05`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Endpoint-length, pre-parse frame-bound, and operational call-deadline constants:
//!   - Shared protocol encoding ceilings referenced from [`operator_escalation_port::declaration`]: `MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES` (`8_192`), `OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES` (`193`), and `MAX_OPERATOR_ESCALATION_RECEIPT_ENCODED_BYTES` (`256`).
//!   - Local IPC endpoint length bounds and prefix constant: `WINDOWS_NAMED_PIPE_LOCAL_PREFIX` (`"\\\\.\\pipe\\"`, local-machine pipe namespace refusing remote UNC hosts so escalation alerts never traverse a network), `MIN_UNIX_SOCKET_ENDPOINT_BYTES` (`2`, shortest absolute path such as `"/a"`), `MAX_UNIX_SOCKET_ENDPOINT_BYTES` (`103`, strictest supported POSIX `sockaddr_un.sun_path` 104-byte ceiling on macOS minus NUL terminator), `MIN_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES` (`10`, `9`-byte local pipe prefix plus at least one name byte), and `MAX_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES` (`256`, Windows named-pipe path ceiling).
//!   - Pre-parse IPC frame bounds and shipped defaults: `ESCALATION_IPC_FRAME_PREFIX_BYTES` (`4`, `u32` little-endian length prefix for local IPC framing), `MIN_ESCALATION_ALERT_FRAME_BYTES` (`8_196`, `MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES` plus `4`-byte length prefix so every valid `V1` alert frame fits without silent truncation), `DEFAULT_ESCALATION_ALERT_FRAME_BYTES` (`8_256`, `8_192` plus `64` bytes framing headroom), `MAX_ESCALATION_ALERT_FRAME_BYTES` (`16_384`, `16 KiB` hard pre-parse ceiling preventing unbounded IPC buffer allocation), `MIN_ESCALATION_RECEIPT_FRAME_BYTES` (`197`, `OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES` plus `4`-byte length prefix so every valid `V1` receipt frame fits), `DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES` (`260`, `MAX_OPERATOR_ESCALATION_RECEIPT_ENCODED_BYTES` plus `4`-byte length prefix), and `MAX_ESCALATION_RECEIPT_FRAME_BYTES` (`1_024`, `1 KiB` hard pre-parse receipt ceiling with headroom for additive schema versions).
//!   - Operational call-deadline bounds and shipped default: `MIN_ESCALATION_CALL_DEADLINE_MILLIS` (`100`, refusing zero or sub-100 ms deadlines too brief for local IPC dispatch plus durable idempotency-store lease commit), `DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS` (`5_000`, `5 s` shipped local IPC call deadline), and `MAX_ESCALATION_CALL_DEADLINE_MILLIS` (`60_000`, `60 s` ceiling so a stalled IPC sink cannot pin background reconciliation workers indefinitely).
//! - Closed settings domain, schema-version, sink-transport, field, and JSON-value-kind identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so zero-initialized buffers never alias a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its named `*AdmissionReturn` alias (`Result<Self, IpcOperatorEscalationSettingsError>`):
//!   - `IpcOperatorEscalationSettingsDomain` (`IpcOperatorEscalationSettingsDomainAdmissionReturn`; `Domain`, `Schema`, `Transport`, `Field`, `ValueKind`, spellings `"domain"`, `"schema"`, `"transport"`, `"field"`, `"value_kind"`, wire codes `1_u8..=5_u8` under `IpcOperatorEscalationSettingsDomain::Domain`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set names as text.
//!   - `IpcOperatorEscalationSettingsSchemaVersion` (`IpcOperatorEscalationSettingsSchemaVersionAdmissionReturn`; `V1`, spelling `"v1"`, wire code `1_u8` under `IpcOperatorEscalationSettingsDomain::Schema`) identifying the additive configuration document schema version required on every settings intake document.
//!   - `EscalationSinkTransportKind` (`EscalationSinkTransportKindAdmissionReturn`; `UnixDomainSocket`, `WindowsNamedPipe`, spellings `"unix_domain_socket"`, `"windows_named_pipe"`, wire codes `1_u8`, `2_u8` under `IpcOperatorEscalationSettingsDomain::Transport`) selecting local-only IPC sink endpoint syntax deterministically across platforms without reading host environment state.
//!   - `IpcOperatorEscalationSettingsField` (`IpcOperatorEscalationSettingsFieldAdmissionReturn`; `SchemaVersion`, `SinkTransport`, `SinkEndpoint`, `MaxAlertFrameBytes`, `MaxReceiptFrameBytes`, `CallDeadlineMillis`, spellings `"schema_version"`, `"sink_transport"`, `"sink_endpoint"`, `"max_alert_frame_bytes"`, `"max_receipt_frame_bytes"`, `"call_deadline_millis"`, wire codes `1_u8..=6_u8` under `IpcOperatorEscalationSettingsDomain::Field`) typing declared JSON keys for missing-field, type-mismatch, and out-of-bounds refusals.
//!   - `SettingsJsonValueKind` (`SettingsJsonValueKindAdmissionReturn`; `Text`, `UnsignedInteger`, spellings `"text"`, `"unsigned_integer"`, wire codes `1_u8`, `2_u8` under `IpcOperatorEscalationSettingsDomain::ValueKind`) typing expected JSON value kinds in `InvalidFieldType` refusals without raw text.
//! - Validated local IPC sink endpoint, admitted settings value, and standalone four-slot validating intake surface (zero production `Default` on any production type):
//!   - `EscalationSinkEndpointParams` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub transport: EscalationSinkTransportKind, pub address: String }`) and `EscalationSinkEndpoint` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private fields) constructed exclusively at untrusted boundaries via `EscalationSinkEndpoint::try_new(params: EscalationSinkEndpointParams) -> EscalationSinkEndpointReturn` (`Result<EscalationSinkEndpoint, IpcOperatorEscalationSettingsError>`), exposing `pub const fn transport(&self) -> EscalationSinkTransportKind` and `pub fn address(&self) -> &str`.
//!   - `IpcOperatorEscalationSettingsParams` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub schema_version: IpcOperatorEscalationSettingsSchemaVersion, pub sink_endpoint: EscalationSinkEndpoint, pub max_alert_frame_bytes: usize, pub max_receipt_frame_bytes: usize, pub call_deadline_millis: u64 }`), `IpcOperatorEscalationDefaultSettingsParams` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub schema_version: IpcOperatorEscalationSettingsSchemaVersion, pub sink_endpoint: EscalationSinkEndpoint }`), and `IpcOperatorEscalationSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private fields):
//!     Constructed at unvalidated numeric boundaries via `IpcOperatorEscalationSettings::try_new(params: IpcOperatorEscalationSettingsParams) -> IpcOperatorEscalationSettingsReturn` (`Result<IpcOperatorEscalationSettings, IpcOperatorEscalationSettingsError>`) and infallibly from validated state via `IpcOperatorEscalationSettings::new_with_defaults(params: IpcOperatorEscalationDefaultSettingsParams) -> Self` sealing `DEFAULT_ESCALATION_ALERT_FRAME_BYTES`, `DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES`, and `DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS` with zero runtime validation checks and zero `unwrap`, `expect`, or `panic!`.
//!     Exposes `pub const fn member_identifier(&self) -> OperatorEscalationIdentifier` (`OperatorEscalationIdentifier::Ipc`), `pub const fn schema_version(&self) -> IpcOperatorEscalationSettingsSchemaVersion`, `pub const fn sink_endpoint(&self) -> &EscalationSinkEndpoint`, `pub const fn max_alert_frame_bytes(&self) -> usize`, `pub const fn max_receipt_frame_bytes(&self) -> usize`, `pub const fn call_deadline_millis(&self) -> u64`, and `pub const fn call_deadline(&self) -> std::time::Duration`.
//!   - Standalone validating four-slot settings admission function `admit_ipc_operator_escalation_settings` with named types `AdmitIpcOperatorEscalationSettingsDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; fieldless struct `{}` supplying the `deps` slot with zero process-boundary handles), `AdmitIpcOperatorEscalationSettingsParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; fieldless struct `{}` supplying the `params` slot), `AdmitIpcOperatorEscalationSettingsSuccessReturn` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub settings: IpcOperatorEscalationSettings }`), `AdmitIpcOperatorEscalationSettingsReturn` (`Result<AdmitIpcOperatorEscalationSettingsSuccessReturn, IpcOperatorEscalationSettingsError>`), and `AdmitIpcOperatorEscalationSettingsFn` (`fn(&AdmitIpcOperatorEscalationSettingsDeps, AdmitIpcOperatorEscalationSettingsParams, serde_json::Value) -> AdmitIpcOperatorEscalationSettingsReturn`).
//! - Distinct pre-fold configuration refusal `IpcOperatorEscalationSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc`, zero raw endpoint addresses or raw JSON values echoed, and separate from `operator-escalation-port`'s runtime family error, `XA-04`, `RO-05`):
//!   - `UnknownIdentifierName { domain: IpcOperatorEscalationSettingsDomain, unrecognized_name: String }`, `UnknownWireCode { domain: IpcOperatorEscalationSettingsDomain, wire_code: u8 }`, `DocumentNotJsonObject`, `UnknownSettingsField { field_name: String }`, `MissingRequiredField { field: IpcOperatorEscalationSettingsField }`, `InvalidFieldType { field: IpcOperatorEscalationSettingsField, expected_kind: SettingsJsonValueKind }`, `SettingOutOfBounds { field: IpcOperatorEscalationSettingsField, actual_value: u64, min_value: u64, max_value: u64 }`, `EmptySinkEndpoint { transport: EscalationSinkTransportKind }`, `SinkEndpointWhitespaceOrControl { transport: EscalationSinkTransportKind }`, `SinkEndpointLengthOutOfBounds { transport: EscalationSinkTransportKind, actual_bytes: usize, min_bytes: usize, max_bytes: usize }`, and `SinkEndpointForbiddenSyntax { transport: EscalationSinkTransportKind }`.
//! - `#[cfg(any(test, feature = "test-support"))]` builders, `proptest` generators, and persisted-regression support:
//!   - `Option`-override builders (`*Overrides` deriving `Default` + `build_*`): `AdmitIpcOperatorEscalationSettingsDeps`, `AdmitIpcOperatorEscalationSettingsParams`, `AdmitIpcOperatorEscalationSettingsSuccessReturn`, `EscalationSinkEndpointParams`, `EscalationSinkEndpoint` (plus transport-specific `build_unix_socket_escalation_sink_endpoint` and `build_windows_named_pipe_escalation_sink_endpoint`), `IpcOperatorEscalationSettingsParams`, `IpcOperatorEscalationDefaultSettingsParams`, `IpcOperatorEscalationSettings`, valid JSON document builder `build_ipc_operator_escalation_settings_json` (`IpcOperatorEscalationSettingsJsonOverrides`), untrusted JSON invalidator `invalidate_ipc_operator_escalation_settings_json` (`IpcOperatorEscalationSettingsJsonCorruptions`), and production-typed function mock `mock_admit_ipc_operator_escalation_settings`.
//!   - Named `proptest` strategy alias `IpcOperatorEscalationSettingsJsonStrategy`, deterministic valid-settings strategy `arb_ipc_operator_escalation_settings_json`, shrinking malformed-settings generator `arb_malformed_ipc_operator_escalation_settings_json` (covering non-object JSON roots, unknown keys, missing required fields, wrong types and explicit `null`, unsupported schema/transport spellings, invalid Unix socket and Windows named-pipe endpoints including remote UNC paths, path traversal, control bytes, and out-of-range lengths, and out-of-bounds frame/deadline integers), and persisted regression fixture `IpcOperatorEscalationSettingsRegressionCase` (`IpcOperatorEscalationSettingsRegressionCaseOverrides`, `build_ipc_operator_escalation_settings_regression_case`, `ipc_operator_escalation_settings_regression_cases`) replayed by unit tests ahead of seeded `proptest` runs.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/adapter-operator-escalation-ipc/fuzz` exercising `admit_ipc_operator_escalation_settings`, `EscalationSinkEndpoint::try_new`, `IpcOperatorEscalationSettings::try_new`, and closed-set `try_from_name`/`try_from_wire_code` admissions over untrusted bytes/JSON (with declared maximum input length and run/duration budget), seeded from `arb_malformed_ipc_operator_escalation_settings_json`, with reduced failing inputs persisted as `IpcOperatorEscalationSettingsRegressionCase` fixtures replayed by the unit tests.
//!
//! Branches (`name`, `wire_code`, `try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, and `TryFrom<u8>` across all 5 closed settings enums):
//! - `BRANCH-CLOSED-ENUM-NAME-SPELLING`: Condition: `self` is any variant of `IpcOperatorEscalationSettingsDomain`, `IpcOperatorEscalationSettingsSchemaVersion`, `EscalationSinkTransportKind`, `IpcOperatorEscalationSettingsField`, or `SettingsJsonValueKind`. Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct lowercase snake-case `&'static str` boundary spelling. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//! - `BRANCH-CLOSED-ENUM-WIRE-CODE`: Condition: `self` is any variant of any of the 5 closed settings enums. Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct nonzero `u8` wire code (`1_u8..=N_u8`). Dependency: none. Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-CLOSED-ENUM-TRY-FROM-NAME-ADMITTED`: Condition: `name` equals `candidate.name()` for a variant in `<Enum>::ALL` (invoked directly via `try_from_name` or delegated via `TryFrom<&str>::try_from`). Decision: scans `<Enum>::ALL` comparing `candidate.name() == name`. Dependency: `<Enum>::name`. Outcome: returns `Ok(candidate)`.
//! - `BRANCH-CLOSED-ENUM-TRY-FROM-NAME-REFUSED`: Condition: `name` matches no variant spelling in `<Enum>::ALL`. Decision: rejects unrecognized boundary text under the enum's `IpcOperatorEscalationSettingsDomain` tag without healing or defaulting. Dependency: `<Enum>::name`. Outcome: returns `Err(IpcOperatorEscalationSettingsError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-CLOSED-ENUM-TRY-FROM-WIRE-CODE-ADMITTED`: Condition: `wire_code` equals `candidate.wire_code()` for a variant in `<Enum>::ALL` (invoked directly via `try_from_wire_code` or delegated via `TryFrom<u8>::try_from`). Decision: scans `<Enum>::ALL` comparing `candidate.wire_code() == wire_code`. Dependency: `<Enum>::wire_code`. Outcome: returns `Ok(candidate)`.
//! - `BRANCH-CLOSED-ENUM-TRY-FROM-WIRE-CODE-REFUSED`: Condition: `wire_code == 0_u8` or matches no variant in `<Enum>::ALL`. Decision: rejects reserved zero or out-of-range wire code under the enum's `IpcOperatorEscalationSettingsDomain` tag. Dependency: `<Enum>::wire_code`. Outcome: returns `Err(IpcOperatorEscalationSettingsError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`EscalationSinkEndpoint::try_new`, `transport`, and `address`):
//! - `BRANCH-SINK-ENDPOINT-EMPTY`: Condition: `params.address.is_empty()`. Decision: refuses empty sink endpoint string ahead of transport-specific syntax checks. Dependency: none. Outcome: returns `Err(IpcOperatorEscalationSettingsError::EmptySinkEndpoint { transport: params.transport })`.
//! - `BRANCH-SINK-ENDPOINT-WHITESPACE-OR-CONTROL`: Condition: `params.address` is non-empty and has leading or trailing whitespace (`params.address.trim() != params.address`) or contains any NUL or ASCII control character (`ch.is_ascii_control()`). Decision: refuses untrimmed or control-byte-bearing endpoint strings before length or path parsing. Dependency: none. Outcome: returns `Err(IpcOperatorEscalationSettingsError::SinkEndpointWhitespaceOrControl { transport: params.transport })`.
//! - `BRANCH-SINK-ENDPOINT-LENGTH-OUT-OF-BOUNDS`: Condition: prior checks pass and `params.address.len()` lies outside `MIN_UNIX_SOCKET_ENDPOINT_BYTES..=MAX_UNIX_SOCKET_ENDPOINT_BYTES` (`2..=103`) on `EscalationSinkTransportKind::UnixDomainSocket` or outside `MIN_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES..=MAX_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES` (`10..=256`) on `EscalationSinkTransportKind::WindowsNamedPipe`. Decision: exhaustive `match` on `params.transport` enforces the transport's OS path-length bounds. Dependency: none. Outcome: returns `Err(IpcOperatorEscalationSettingsError::SinkEndpointLengthOutOfBounds { transport: params.transport, actual_bytes: params.address.len(), min_bytes, max_bytes })`.
//! - `BRANCH-SINK-ENDPOINT-FORBIDDEN-SYNTAX`: Condition: prior checks pass and `params.address` contains network/credential delimiters (`"://"`, `'?'`, `'#'`, `'@'`), or on `UnixDomainSocket` fails to start with `'/'`, ends with `'/'`, contains `'\\'`, or, after the leading `'/'`, contains an empty, `"."`, or `".."` `'/'`-delimited segment, or on `WindowsNamedPipe` fails to start with `WINDOWS_NAMED_PIPE_LOCAL_PREFIX` (`"\\\\.\\pipe\\"`) or has a suffix containing `'\\'`, `'/'`, `':'`, `'*'`, `'?'`, `'"'`, `'<'`, `'>'`, or `'|'`.
//!   Decision: exhaustive `match` on `params.transport` enforces local-only canonical IPC endpoint syntax and refuses remote UNC hosts, network URLs, credential delimiters, and path traversal (`XA-04`, `RO-05`). Dependency: none. Outcome: returns `Err(IpcOperatorEscalationSettingsError::SinkEndpointForbiddenSyntax { transport: params.transport })`.
//! - `BRANCH-SINK-ENDPOINT-VALID`: Condition: emptiness, control-byte, length, and transport-specific local-IPC syntax checks all pass. Decision: seals `params.transport` and `params.address` inside `EscalationSinkEndpoint`. Dependency: none. Outcome: returns `Ok(EscalationSinkEndpoint)`.
//! - `BRANCH-SINK-ENDPOINT-INSPECT`: Condition: validated `EscalationSinkEndpoint` borrowed by shared reference. Decision: returns private `transport` by copy and borrows private `address` as `&str` without mutation. Dependency: none. Outcome: returns `EscalationSinkTransportKind` from `transport` and `&str` from `address`.
//!
//! Branches (`IpcOperatorEscalationSettings::try_new`, `new_with_defaults`, and inspection accessors):
//! - `BRANCH-SETTINGS-TRY-NEW-ALERT-FRAME-OUT-OF-BOUNDS`: Condition: `params.max_alert_frame_bytes` lies outside `MIN_ESCALATION_ALERT_FRAME_BYTES..=MAX_ESCALATION_ALERT_FRAME_BYTES` (`8_196..=16_384`). Decision: rejects alert frame bound below the `V1` alert frame minimum or above the pre-parse alert ceiling (converting `usize` via `u64::try_from` without `as`). Dependency: none. Outcome: returns `Err(IpcOperatorEscalationSettingsError::SettingOutOfBounds { field: IpcOperatorEscalationSettingsField::MaxAlertFrameBytes, actual_value, min_value, max_value })`.
//! - `BRANCH-SETTINGS-TRY-NEW-RECEIPT-FRAME-OUT-OF-BOUNDS`: Condition: alert frame bound passes and `params.max_receipt_frame_bytes` lies outside `MIN_ESCALATION_RECEIPT_FRAME_BYTES..=MAX_ESCALATION_RECEIPT_FRAME_BYTES` (`197..=1_024`). Decision: rejects receipt frame bound below the `V1` acknowledgement receipt frame minimum or above the pre-parse receipt ceiling (converting `usize` via `u64::try_from` without `as`). Dependency: none. Outcome: returns `Err(IpcOperatorEscalationSettingsError::SettingOutOfBounds { field: IpcOperatorEscalationSettingsField::MaxReceiptFrameBytes, actual_value, min_value, max_value })`.
//! - `BRANCH-SETTINGS-TRY-NEW-DEADLINE-OUT-OF-BOUNDS`: Condition: frame bounds pass and `params.call_deadline_millis` lies outside `MIN_ESCALATION_CALL_DEADLINE_MILLIS..=MAX_ESCALATION_CALL_DEADLINE_MILLIS` (`100..=60_000`). Decision: rejects zero, sub-floor, or excessive operational call deadline. Dependency: none. Outcome: returns `Err(IpcOperatorEscalationSettingsError::SettingOutOfBounds { field: IpcOperatorEscalationSettingsField::CallDeadlineMillis, actual_value: params.call_deadline_millis, min_value: MIN_ESCALATION_CALL_DEADLINE_MILLIS, max_value: MAX_ESCALATION_CALL_DEADLINE_MILLIS })`.
//! - `BRANCH-SETTINGS-TRY-NEW-VALID`: Condition: `max_alert_frame_bytes`, `max_receipt_frame_bytes`, and `call_deadline_millis` all lie within their declared inclusive bounds. Decision: seals validated `schema_version`, `sink_endpoint`, frame bounds, and call deadline inside `IpcOperatorEscalationSettings`. Dependency: none. Outcome: returns `Ok(IpcOperatorEscalationSettings)`.
//! - `BRANCH-SETTINGS-NEW-WITH-DEFAULTS`: Condition: `params` is any `IpcOperatorEscalationDefaultSettingsParams` holding validated `schema_version` and `sink_endpoint`. Decision: seals `params.schema_version`, `params.sink_endpoint`, `DEFAULT_ESCALATION_ALERT_FRAME_BYTES` (`8_256`), `DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES` (`260`), and `DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS` (`5_000`) inside `IpcOperatorEscalationSettings` with zero runtime validation checks and zero `unwrap`, `expect`, or `panic!`. Dependency: none. Outcome: returns `IpcOperatorEscalationSettings` by value.
//! - `BRANCH-SETTINGS-INSPECT-PROPERTIES`: Condition: validated `IpcOperatorEscalationSettings` borrowed by shared reference. Decision: returns `OperatorEscalationIdentifier::Ipc` from `member_identifier`, private `schema_version`, `&EscalationSinkEndpoint`, `max_alert_frame_bytes`, `max_receipt_frame_bytes`, `call_deadline_millis`, and `std::time::Duration::from_millis(self.call_deadline_millis)` from `call_deadline` without mutation. Dependency: none. Outcome: returns each admitted setting value or shared reference.
//!
//! Branches (`admit_ipc_operator_escalation_settings`):
//! - `BRANCH-ADMIT-SETTINGS-NOT-JSON-OBJECT`: Condition: `payload` is not `serde_json::Value::Object`. Decision: refuses non-object untrusted JSON document on entry ahead of field lookup. Dependency: none. Outcome: returns `Err(IpcOperatorEscalationSettingsError::DocumentNotJsonObject)`.
//! - `BRANCH-ADMIT-SETTINGS-UNKNOWN-FIELD`: Condition: `payload` is a JSON object containing one or more keys unrecognized by `IpcOperatorEscalationSettingsField::try_from_name`. Decision: evaluates keys in deterministic sorted key order through `IpcOperatorEscalationSettingsField::try_from_name` and refuses the first unrecognized key fail-closed so extra settings or unauthorized bypass flags are never silently ignored (`XA-04`). Dependency: `IpcOperatorEscalationSettingsField::try_from_name`. Outcome: returns `Err(IpcOperatorEscalationSettingsError::UnknownSettingsField { field_name })`.
//! - `BRANCH-ADMIT-SETTINGS-MISSING-REQUIRED-FIELD`: Condition: all present keys are recognized and any required field (`SchemaVersion`, `SinkTransport`, or `SinkEndpoint`, checked in canonical `IpcOperatorEscalationSettingsField` order) is absent. Decision: refuses incomplete configuration document ahead of value narrowing. Dependency: none. Outcome: returns `Err(IpcOperatorEscalationSettingsError::MissingRequiredField { field })`.
//! - `BRANCH-ADMIT-SETTINGS-INVALID-FIELD-TYPE`: Condition: present keys and required fields pass, and a present field (checked in canonical `IpcOperatorEscalationSettingsField` order) has an incompatible JSON value type — non-string on `SchemaVersion`, `SinkTransport`, or `SinkEndpoint`, or non-unsigned-integer (including `null`, boolean, string, negative integer, float, array, or object) on `MaxAlertFrameBytes`, `MaxReceiptFrameBytes`, or `CallDeadlineMillis`. Decision: refuses wrong-typed JSON values fail-closed without coercion or silent fallback to shipped defaults. Dependency: none. Outcome: returns `Err(IpcOperatorEscalationSettingsError::InvalidFieldType { field, expected_kind })`.
//! - `BRANCH-ADMIT-SETTINGS-UNSUPPORTED-SCHEMA-OR-TRANSPORT`: Condition: string types pass and `schema_version` fails `IpcOperatorEscalationSettingsSchemaVersion::try_from_name` or `sink_transport` fails `EscalationSinkTransportKind::try_from_name`. Decision: narrows schema version and sink transport through their owning closed-set boundary admissions and propagates refusal unchanged. Dependency: `IpcOperatorEscalationSettingsSchemaVersion::try_from_name` and `EscalationSinkTransportKind::try_from_name`. Outcome: returns `Err(IpcOperatorEscalationSettingsError::UnknownIdentifierName { domain, unrecognized_name })`.
//! - `BRANCH-ADMIT-SETTINGS-INVALID-SINK-ENDPOINT`: Condition: `schema_version` and `sink_transport` are admitted and `EscalationSinkEndpoint::try_new` rejects `sink_endpoint`. Decision: delegates local IPC endpoint validation to `EscalationSinkEndpoint::try_new` and propagates its secret-free configuration refusal unchanged. Dependency: `EscalationSinkEndpoint::try_new`. Outcome: returns `Err(IpcOperatorEscalationSettingsError)` (`EmptySinkEndpoint`, `SinkEndpointWhitespaceOrControl`, `SinkEndpointLengthOutOfBounds`, or `SinkEndpointForbiddenSyntax`).
//! - `BRANCH-ADMIT-SETTINGS-BOUND-OUT-OF-RANGE`: Condition: endpoint admission succeeds and any present optional numeric field (`MaxAlertFrameBytes`, `MaxReceiptFrameBytes`, or `CallDeadlineMillis`) exceeds `usize::MAX` on frame-byte fields or fails `IpcOperatorEscalationSettings::try_new` inclusive bound checks. Decision: narrows frame-byte counts via `usize::try_from` (refusing overflow as `SettingOutOfBounds`) and delegates inclusive bound validation to `IpcOperatorEscalationSettings::try_new`. Dependency: `IpcOperatorEscalationSettings::try_new`. Outcome: returns `Err(IpcOperatorEscalationSettingsError::SettingOutOfBounds { field, actual_value, min_value, max_value })`.
//! - `BRANCH-ADMIT-SETTINGS-VALID-WITH-DEFAULTS`: Condition: `schema_version`, `sink_transport`, and `sink_endpoint` are valid and one or more optional operational fields (`max_alert_frame_bytes`, `max_receipt_frame_bytes`, `call_deadline_millis`) are absent while all present optional fields lie within their declared inclusive bounds. Decision: applies `DEFAULT_ESCALATION_ALERT_FRAME_BYTES` (`8_256`), `DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES` (`260`), and `DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS` (`5_000`) for each omitted optional field and seals the result via `IpcOperatorEscalationSettings::new_with_defaults` (when all three are absent) or `IpcOperatorEscalationSettings::try_new`. Dependency: `EscalationSinkEndpoint::try_new`, `IpcOperatorEscalationSettings::new_with_defaults`, and `IpcOperatorEscalationSettings::try_new`. Outcome: returns `Ok(AdmitIpcOperatorEscalationSettingsSuccessReturn { settings })`.
//! - `BRANCH-ADMIT-SETTINGS-VALID-EXPLICIT`: Condition: all six declared fields (`schema_version`, `sink_transport`, `sink_endpoint`, `max_alert_frame_bytes`, `max_receipt_frame_bytes`, `call_deadline_millis`) are present with valid JSON types and values within declared inclusive bounds. Decision: narrows every field without applying defaults and seals the result via `IpcOperatorEscalationSettings::try_new`. Dependency: `EscalationSinkEndpoint::try_new` and `IpcOperatorEscalationSettings::try_new`. Outcome: returns `Ok(AdmitIpcOperatorEscalationSettingsSuccessReturn { settings })`.
//!
//! Branches (`IpcOperatorEscalationSettingsError::fmt` for `std::fmt::Display` and `IpcOperatorEscalationSettingsError::source` for `std::error::Error`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `IpcOperatorEscalationSettingsError` variant formatted through `std::fmt::Display`. Decision: exhaustive `match` with zero wildcard arms writes a secret-free diagnostic identifying `operator_escalation_ipc` settings admission, closed-set domain/field/transport canonical spellings (`name()`), and valid bounds or corrective expectation without echoing raw endpoint addresses, raw JSON values, or insecure bypasses (`XA-04`, `RO-05`). Dependency: closed identifier `name` methods and `std::fmt::Formatter::write_fmt`. Outcome: writes the secret-free diagnostic and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-NONE`: Condition: any `IpcOperatorEscalationSettingsError` variant queried through `std::error::Error::source`. Decision: returns `None` because every settings configuration refusal originates locally without wrapping a lower-level error. Dependency: none. Outcome: returns `None`.
//!
//! Branches (canonical closed-set and ordered-record ordering across all 5 closed enums, `EscalationSinkEndpoint`, and `IpcOperatorEscalationSettings`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set enum values (`IpcOperatorEscalationSettingsDomain`, `IpcOperatorEscalationSettingsSchemaVersion`, `EscalationSinkTransportKind`, `IpcOperatorEscalationSettingsField`, `SettingsJsonValueKind`) or ordered settings value records (`EscalationSinkEndpoint`, `IpcOperatorEscalationSettings`) are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`/`BTreeMap`. Decision: derived `Ord` orders every closed-set enum strictly in declaration and ascending `wire_code` order matching its `ALL` slice and orders `EscalationSinkEndpoint` and `IpcOperatorEscalationSettings` lexicographically across their fields in declared order. Dependency: none. Outcome: returns deterministic `std::cmp::Ordering` with every `ALL` slice strictly ascending.

mod endpoint;
mod error_fmt;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admit;
#[cfg(test)]
mod test_endpoint_and_settings;

use std::collections::BTreeSet;
use std::time::Duration;

use operator_escalation_port::declaration::OperatorEscalationIdentifier;

pub use self::interface::{
    AdmitIpcOperatorEscalationSettingsDeps, AdmitIpcOperatorEscalationSettingsFn,
    AdmitIpcOperatorEscalationSettingsParams, AdmitIpcOperatorEscalationSettingsReturn,
    AdmitIpcOperatorEscalationSettingsSuccessReturn, DEFAULT_ESCALATION_ALERT_FRAME_BYTES,
    DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS, DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES,
    ESCALATION_IPC_FRAME_PREFIX_BYTES, EscalationSinkEndpoint, EscalationSinkEndpointParams,
    EscalationSinkEndpointReturn, EscalationSinkTransportKind,
    EscalationSinkTransportKindAdmissionReturn, IpcOperatorEscalationDefaultSettingsParams,
    IpcOperatorEscalationSettings, IpcOperatorEscalationSettingsDomain,
    IpcOperatorEscalationSettingsDomainAdmissionReturn, IpcOperatorEscalationSettingsError,
    IpcOperatorEscalationSettingsField, IpcOperatorEscalationSettingsFieldAdmissionReturn,
    IpcOperatorEscalationSettingsParams, IpcOperatorEscalationSettingsReturn,
    IpcOperatorEscalationSettingsSchemaVersion,
    IpcOperatorEscalationSettingsSchemaVersionAdmissionReturn, MAX_ESCALATION_ALERT_FRAME_BYTES,
    MAX_ESCALATION_CALL_DEADLINE_MILLIS, MAX_ESCALATION_RECEIPT_FRAME_BYTES,
    MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES, MAX_OPERATOR_ESCALATION_RECEIPT_ENCODED_BYTES,
    MAX_UNIX_SOCKET_ENDPOINT_BYTES, MAX_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES,
    MIN_ESCALATION_ALERT_FRAME_BYTES, MIN_ESCALATION_CALL_DEADLINE_MILLIS,
    MIN_ESCALATION_RECEIPT_FRAME_BYTES, MIN_UNIX_SOCKET_ENDPOINT_BYTES,
    MIN_WINDOWS_NAMED_PIPE_ENDPOINT_BYTES, OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES,
    SettingsJsonValueKind, SettingsJsonValueKindAdmissionReturn, WINDOWS_NAMED_PIPE_LOCAL_PREFIX,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    IpcOperatorEscalationSettingsJsonStrategy, IpcOperatorEscalationSettingsRegressionCase,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AdmitIpcOperatorEscalationSettingsDepsOverrides,
    AdmitIpcOperatorEscalationSettingsParamsOverrides,
    AdmitIpcOperatorEscalationSettingsSuccessReturnOverrides, EscalationSinkEndpointOverrides,
    EscalationSinkEndpointParamsOverrides, IpcOperatorEscalationDefaultSettingsParamsOverrides,
    IpcOperatorEscalationSettingsJsonCorruptions, IpcOperatorEscalationSettingsJsonOverrides,
    IpcOperatorEscalationSettingsOverrides, IpcOperatorEscalationSettingsParamsOverrides,
    IpcOperatorEscalationSettingsRegressionCaseOverrides,
    arb_ipc_operator_escalation_settings_json, arb_malformed_ipc_operator_escalation_settings_json,
    build_admit_ipc_operator_escalation_settings_deps,
    build_admit_ipc_operator_escalation_settings_params,
    build_admit_ipc_operator_escalation_settings_success_return, build_escalation_sink_endpoint,
    build_escalation_sink_endpoint_params, build_ipc_operator_escalation_default_settings_params,
    build_ipc_operator_escalation_settings, build_ipc_operator_escalation_settings_json,
    build_ipc_operator_escalation_settings_params,
    build_ipc_operator_escalation_settings_regression_case,
    build_unix_socket_escalation_sink_endpoint, build_windows_named_pipe_escalation_sink_endpoint,
    invalidate_ipc_operator_escalation_settings_json,
    ipc_operator_escalation_settings_regression_cases, mock_admit_ipc_operator_escalation_settings,
};

fn usize_to_u64_saturated(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

impl IpcOperatorEscalationSettings {
    /// Validates explicit numeric operational bounds and seals [`IpcOperatorEscalationSettings`] (`XA-04`, `RO-05`).
    pub fn try_new(
        params: IpcOperatorEscalationSettingsParams,
    ) -> IpcOperatorEscalationSettingsReturn {
        if !(MIN_ESCALATION_ALERT_FRAME_BYTES..=MAX_ESCALATION_ALERT_FRAME_BYTES)
            .contains(&params.max_alert_frame_bytes)
        {
            return Err(IpcOperatorEscalationSettingsError::SettingOutOfBounds {
                field: IpcOperatorEscalationSettingsField::MaxAlertFrameBytes,
                actual_value: usize_to_u64_saturated(params.max_alert_frame_bytes),
                min_value: usize_to_u64_saturated(MIN_ESCALATION_ALERT_FRAME_BYTES),
                max_value: usize_to_u64_saturated(MAX_ESCALATION_ALERT_FRAME_BYTES),
            });
        }

        if !(MIN_ESCALATION_RECEIPT_FRAME_BYTES..=MAX_ESCALATION_RECEIPT_FRAME_BYTES)
            .contains(&params.max_receipt_frame_bytes)
        {
            return Err(IpcOperatorEscalationSettingsError::SettingOutOfBounds {
                field: IpcOperatorEscalationSettingsField::MaxReceiptFrameBytes,
                actual_value: usize_to_u64_saturated(params.max_receipt_frame_bytes),
                min_value: usize_to_u64_saturated(MIN_ESCALATION_RECEIPT_FRAME_BYTES),
                max_value: usize_to_u64_saturated(MAX_ESCALATION_RECEIPT_FRAME_BYTES),
            });
        }

        if !(MIN_ESCALATION_CALL_DEADLINE_MILLIS..=MAX_ESCALATION_CALL_DEADLINE_MILLIS)
            .contains(&params.call_deadline_millis)
        {
            return Err(IpcOperatorEscalationSettingsError::SettingOutOfBounds {
                field: IpcOperatorEscalationSettingsField::CallDeadlineMillis,
                actual_value: params.call_deadline_millis,
                min_value: MIN_ESCALATION_CALL_DEADLINE_MILLIS,
                max_value: MAX_ESCALATION_CALL_DEADLINE_MILLIS,
            });
        }

        Ok(Self {
            schema_version: params.schema_version,
            sink_endpoint: params.sink_endpoint,
            max_alert_frame_bytes: params.max_alert_frame_bytes,
            max_receipt_frame_bytes: params.max_receipt_frame_bytes,
            call_deadline_millis: params.call_deadline_millis,
        })
    }

    /// Infallibly seals shipped operational defaults for validated schema version and local IPC sink endpoint.
    #[must_use]
    pub fn new_with_defaults(params: IpcOperatorEscalationDefaultSettingsParams) -> Self {
        Self {
            schema_version: params.schema_version,
            sink_endpoint: params.sink_endpoint,
            max_alert_frame_bytes: DEFAULT_ESCALATION_ALERT_FRAME_BYTES,
            max_receipt_frame_bytes: DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES,
            call_deadline_millis: DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS,
        }
    }

    /// Returns the fixed member identifier [`OperatorEscalationIdentifier::Ipc`].
    #[must_use]
    pub const fn member_identifier(&self) -> OperatorEscalationIdentifier {
        OperatorEscalationIdentifier::Ipc
    }

    /// Returns the admitted configuration document schema version.
    #[must_use]
    pub const fn schema_version(&self) -> IpcOperatorEscalationSettingsSchemaVersion {
        self.schema_version
    }

    /// Borrows the validated local-only IPC sink endpoint.
    #[must_use]
    pub const fn sink_endpoint(&self) -> &EscalationSinkEndpoint {
        &self.sink_endpoint
    }

    /// Returns the admitted pre-parse alert frame byte ceiling.
    #[must_use]
    pub const fn max_alert_frame_bytes(&self) -> usize {
        self.max_alert_frame_bytes
    }

    /// Returns the admitted pre-parse acknowledgement-receipt frame byte ceiling.
    #[must_use]
    pub const fn max_receipt_frame_bytes(&self) -> usize {
        self.max_receipt_frame_bytes
    }

    /// Returns the admitted operational call deadline in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Returns the admitted operational call deadline as a [`Duration`].
    #[must_use]
    pub const fn call_deadline(&self) -> Duration {
        Duration::from_millis(self.call_deadline_millis)
    }
}

fn narrow_frame_bound_u64(
    field: IpcOperatorEscalationSettingsField,
    raw_value: u64,
    min_bound: usize,
    max_bound: usize,
) -> Result<usize, IpcOperatorEscalationSettingsError> {
    usize::try_from(raw_value).map_err(|_| IpcOperatorEscalationSettingsError::SettingOutOfBounds {
        field,
        actual_value: raw_value,
        min_value: usize_to_u64_saturated(min_bound),
        max_value: usize_to_u64_saturated(max_bound),
    })
}

fn extract_present_text_field(
    entries: &serde_json::Map<String, serde_json::Value>,
    field: IpcOperatorEscalationSettingsField,
) -> Result<&str, IpcOperatorEscalationSettingsError> {
    match entries.get(field.name()) {
        Some(serde_json::Value::String(text)) => Ok(text.as_str()),
        Some(
            serde_json::Value::Null
            | serde_json::Value::Bool(_)
            | serde_json::Value::Number(_)
            | serde_json::Value::Array(_)
            | serde_json::Value::Object(_),
        ) => Err(IpcOperatorEscalationSettingsError::InvalidFieldType {
            field,
            expected_kind: SettingsJsonValueKind::Text,
        }),
        None => Err(IpcOperatorEscalationSettingsError::MissingRequiredField { field }),
    }
}

fn extract_optional_u64_field(
    entries: &serde_json::Map<String, serde_json::Value>,
    field: IpcOperatorEscalationSettingsField,
) -> Result<Option<u64>, IpcOperatorEscalationSettingsError> {
    match entries.get(field.name()) {
        None => Ok(None),
        Some(serde_json::Value::Number(number)) => match number.as_u64() {
            Some(value) => Ok(Some(value)),
            None => Err(IpcOperatorEscalationSettingsError::InvalidFieldType {
                field,
                expected_kind: SettingsJsonValueKind::UnsignedInteger,
            }),
        },
        Some(
            serde_json::Value::Null
            | serde_json::Value::Bool(_)
            | serde_json::Value::String(_)
            | serde_json::Value::Array(_)
            | serde_json::Value::Object(_),
        ) => Err(IpcOperatorEscalationSettingsError::InvalidFieldType {
            field,
            expected_kind: SettingsJsonValueKind::UnsignedInteger,
        }),
    }
}

/// Narrowing four-slot standalone configuration intake admitting untrusted `serde_json::Value` documents into [`IpcOperatorEscalationSettings`] (`XA-04`, `RO-05`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, RO-05, BRANCH-ADMIT-SETTINGS-VALID-WITH-DEFAULTS, BRANCH-ADMIT-SETTINGS-VALID-EXPLICIT, BRANCH-ADMIT-SETTINGS-UNKNOWN-FIELD
/// // Contract: admit_ipc_operator_escalation_settings admits required-only documents with shipped defaults, admits explicit bounded documents, and refuses unknown keys fail-closed.
/// // Arrange: fieldless deps/params plus required-only, explicit, and extra-key JSON objects.
/// // Act: call admit_ipc_operator_escalation_settings over all three documents.
/// // Assert: required-only seals defaults, explicit preserves exact bounds, and extra-key returns Err(UnknownSettingsField).
/// use adapter_operator_escalation_ipc::settings::{
///     AdmitIpcOperatorEscalationSettingsDeps, AdmitIpcOperatorEscalationSettingsParams,
///     DEFAULT_ESCALATION_ALERT_FRAME_BYTES, DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS,
///     DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES, IpcOperatorEscalationSettingsError,
///     admit_ipc_operator_escalation_settings,
/// };
///
/// // Arrange
/// let deps = AdmitIpcOperatorEscalationSettingsDeps {};
/// let params = AdmitIpcOperatorEscalationSettingsParams {};
/// let defaults_doc = serde_json::json!({
///     "schema_version": "v1",
///     "sink_transport": "unix_domain_socket",
///     "sink_endpoint": "/run/chaintorrent/escalation.sock"
/// });
/// let explicit_doc = serde_json::json!({
///     "schema_version": "v1",
///     "sink_transport": "windows_named_pipe",
///     "sink_endpoint": r"\\.\pipe\chaintorrent-escalation",
///     "max_alert_frame_bytes": 10000,
///     "max_receipt_frame_bytes": 512,
///     "call_deadline_millis": 2500
/// });
/// let unknown_key_doc = serde_json::json!({
///     "schema_version": "v1",
///     "sink_transport": "unix_domain_socket",
///     "sink_endpoint": "/run/chaintorrent/escalation.sock",
///     "bypass_quorum": true
/// });
///
/// // Act
/// let defaults_out = admit_ipc_operator_escalation_settings(&deps, params, defaults_doc)?;
/// let explicit_out = admit_ipc_operator_escalation_settings(&deps, params, explicit_doc)?;
/// let refused_out = admit_ipc_operator_escalation_settings(&deps, params, unknown_key_doc);
///
/// // Assert
/// assert_eq!(defaults_out.settings.max_alert_frame_bytes(), DEFAULT_ESCALATION_ALERT_FRAME_BYTES);
/// assert_eq!(defaults_out.settings.max_receipt_frame_bytes(), DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES);
/// assert_eq!(defaults_out.settings.call_deadline_millis(), DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS);
/// assert_eq!(explicit_out.settings.max_alert_frame_bytes(), 10_000);
/// assert_eq!(explicit_out.settings.max_receipt_frame_bytes(), 512);
/// assert_eq!(explicit_out.settings.call_deadline_millis(), 2_500);
/// assert_eq!(
///     refused_out,
///     Err(IpcOperatorEscalationSettingsError::UnknownSettingsField {
///         field_name: "bypass_quorum".to_owned(),
///     }),
/// );
/// # Ok::<(), IpcOperatorEscalationSettingsError>(())
/// ```
pub fn admit_ipc_operator_escalation_settings(
    deps: &AdmitIpcOperatorEscalationSettingsDeps,
    params: AdmitIpcOperatorEscalationSettingsParams,
    payload: serde_json::Value,
) -> AdmitIpcOperatorEscalationSettingsReturn {
    let AdmitIpcOperatorEscalationSettingsDeps {} = deps;
    let AdmitIpcOperatorEscalationSettingsParams {} = params;

    let member_name = OperatorEscalationIdentifier::Ipc.name();
    let span = tracing::debug_span!(
        "admit_ipc_operator_escalation_settings",
        member = member_name
    );
    let _entered = span.enter();

    let entries = match payload {
        serde_json::Value::Object(entries) => entries,
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_)
        | serde_json::Value::Array(_) => {
            tracing::warn!(
                member = member_name,
                refusal = "document_not_json_object",
                "IPC operator escalation settings document refused"
            );
            return Err(IpcOperatorEscalationSettingsError::DocumentNotJsonObject);
        }
    };

    let sorted_keys: BTreeSet<&str> = entries.keys().map(String::as_str).collect();
    for key in sorted_keys {
        if IpcOperatorEscalationSettingsField::try_from_name(key).is_err() {
            tracing::warn!(
                member = member_name,
                refusal = "unknown_settings_field",
                "IPC operator escalation settings document refused"
            );
            return Err(IpcOperatorEscalationSettingsError::UnknownSettingsField {
                field_name: key.to_owned(),
            });
        }
    }

    for required_field in [
        IpcOperatorEscalationSettingsField::SchemaVersion,
        IpcOperatorEscalationSettingsField::SinkTransport,
        IpcOperatorEscalationSettingsField::SinkEndpoint,
    ] {
        if !entries.contains_key(required_field.name()) {
            tracing::warn!(
                member = member_name,
                field = required_field.name(),
                refusal = "missing_required_field",
                "IPC operator escalation settings document refused"
            );
            return Err(IpcOperatorEscalationSettingsError::MissingRequiredField {
                field: required_field,
            });
        }
    }

    let schema_version_str =
        extract_present_text_field(&entries, IpcOperatorEscalationSettingsField::SchemaVersion)?;
    let sink_transport_str =
        extract_present_text_field(&entries, IpcOperatorEscalationSettingsField::SinkTransport)?;
    let sink_endpoint_str =
        extract_present_text_field(&entries, IpcOperatorEscalationSettingsField::SinkEndpoint)?;
    let raw_alert_bytes = extract_optional_u64_field(
        &entries,
        IpcOperatorEscalationSettingsField::MaxAlertFrameBytes,
    )?;
    let raw_receipt_bytes = extract_optional_u64_field(
        &entries,
        IpcOperatorEscalationSettingsField::MaxReceiptFrameBytes,
    )?;
    let raw_deadline_millis = extract_optional_u64_field(
        &entries,
        IpcOperatorEscalationSettingsField::CallDeadlineMillis,
    )?;

    let schema_version =
        IpcOperatorEscalationSettingsSchemaVersion::try_from_name(schema_version_str)?;
    let transport = EscalationSinkTransportKind::try_from_name(sink_transport_str)?;
    let sink_endpoint = EscalationSinkEndpoint::try_new(EscalationSinkEndpointParams {
        transport,
        address: sink_endpoint_str.to_owned(),
    })?;

    let settings = match (raw_alert_bytes, raw_receipt_bytes, raw_deadline_millis) {
        (None, None, None) => IpcOperatorEscalationSettings::new_with_defaults(
            IpcOperatorEscalationDefaultSettingsParams {
                schema_version,
                sink_endpoint,
            },
        ),
        (opt_alert, opt_receipt, opt_deadline) => {
            let max_alert_frame_bytes = match opt_alert {
                Some(raw) => narrow_frame_bound_u64(
                    IpcOperatorEscalationSettingsField::MaxAlertFrameBytes,
                    raw,
                    MIN_ESCALATION_ALERT_FRAME_BYTES,
                    MAX_ESCALATION_ALERT_FRAME_BYTES,
                )?,
                None => DEFAULT_ESCALATION_ALERT_FRAME_BYTES,
            };
            let max_receipt_frame_bytes = match opt_receipt {
                Some(raw) => narrow_frame_bound_u64(
                    IpcOperatorEscalationSettingsField::MaxReceiptFrameBytes,
                    raw,
                    MIN_ESCALATION_RECEIPT_FRAME_BYTES,
                    MAX_ESCALATION_RECEIPT_FRAME_BYTES,
                )?,
                None => DEFAULT_ESCALATION_RECEIPT_FRAME_BYTES,
            };
            let call_deadline_millis =
                opt_deadline.unwrap_or(DEFAULT_ESCALATION_CALL_DEADLINE_MILLIS);
            IpcOperatorEscalationSettings::try_new(IpcOperatorEscalationSettingsParams {
                schema_version,
                sink_endpoint,
                max_alert_frame_bytes,
                max_receipt_frame_bytes,
                call_deadline_millis,
            })?
        }
    };

    tracing::debug!(
        member = member_name,
        schema_version = settings.schema_version().name(),
        sink_transport = settings.sink_endpoint().transport().name(),
        max_alert_frame_bytes = settings.max_alert_frame_bytes(),
        max_receipt_frame_bytes = settings.max_receipt_frame_bytes(),
        call_deadline_millis = settings.call_deadline_millis(),
        "IPC operator escalation settings admitted"
    );

    Ok(AdmitIpcOperatorEscalationSettingsSuccessReturn { settings })
}

const _: AdmitIpcOperatorEscalationSettingsFn = admit_ipc_operator_escalation_settings;
