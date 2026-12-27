//! Pre-fold operational settings admission, holder-scoped least-authority capability parsing, listen/NAT/peer/encryption/backoff bounds, distinct configuration-refusal error, `test-support` builders and shrinking malformed-settings generators, and coverage-guided fuzz-target specification for `adapter-transport-rqbit` over [`protocol_products::swarm_locators`] and [`transport_port::declaration`].
//!
//! This leaf folder sits at the entry of `adapter-transport-rqbit` with zero process-boundary dependencies, zero `Default` implementations in production code (defaults exist strictly as declared constants applied during settings admission and inside `test-support` builders), and zero leaked vendor or torrent-engine types.
//! It narrows untrusted raw JSON byte buffers and `serde_json::Value` documents under explicit pre-admission structural ceilings ahead of fold admission, validates holder-scoped `TransportHolderScope` capabilities restricted to the shipped `SwarmLocatorKind::BitTorrentV1` locator form (`SwarmLocatorKind::MerkleStreamNative` reserved for V2), listen interface and port policy, UPnP/NAT port-mapping toggle, per-object and total peer-connection bounds, compatibility peer-encryption policy, and `XA-10@v3` call-deadline and bounded exponential-backoff retry ceilings into an immutable `RqbitTransportSettings` value, returning a distinct pre-fold `RqbitTransportSettingsError` configuration refusal on any violation.
//!
//! Requirements:
//! - `XA-01`
//! - `SW-01@v3`
//! - `XA-10@v3`
//!
//! Architectural surface and owned types:
//! - Pre-admission structural ceiling constants (`XA-01`, bounding untrusted JSON input ahead of parsing and field traversal):
//!   - `MAX_SETTINGS_RAW_JSON_BYTES` (`8_192`, `8 KiB` ceiling enforced on raw UTF-8 JSON bytes ahead of `serde_json::from_slice` so oversized untrusted documents never trigger unbounded parser allocation).
//!   - `MAX_SETTINGS_JSON_DEPTH` (`8`, maximum nesting depth across JSON objects and arrays in an untrusted settings document).
//!   - `MAX_SETTINGS_JSON_NODE_COUNT` (`128`, maximum total JSON values visited across the document during pre-admission structural inspection).
//!   - `MAX_SETTINGS_JSON_STRING_BYTES` (`128`, maximum UTF-8 byte length of any single JSON object key or string value).
//!   - `MAX_SETTINGS_JSON_ARRAY_LEN` (`16`, maximum element count of any JSON array in the settings document, covering closed-set capability lists while capping allocation).
//! - Operational bound and declared-default constants (applied strictly by settings admission; no production `Default` trait implementation):
//!   - Schema version default: `DEFAULT_SETTINGS_SCHEMA_VERSION` (`RqbitSettingsSchemaVersion::V1`, applied when `"schema_version"` is omitted).
//!   - Listen port bounds: `MIN_FIXED_LISTEN_PORT` (`1_024_u16`, excluding wildcard `0` and privileged ports `1..=1_023` because non-root daemon processes never require privileged bind ports) and `MAX_FIXED_LISTEN_PORT` (`65_535_u16`), with declared default `ListenPortPolicy::RandomEphemeral` and `ListenInterfaceScope::AllInterfaces`, and `DEFAULT_ENABLE_UPNP_PORT_MAPPING` (`true`).
//!   - Peer connection bounds: `MIN_PEER_CONNECTIONS_PER_OBJECT` (`1_u16`), `MAX_PEER_CONNECTIONS_PER_OBJECT` (`256_u16`, matching `MAX_TRANSPORT_CANDIDATE_PEERS` from [`transport_port::declaration`]), `DEFAULT_PEER_CONNECTIONS_PER_OBJECT` (`32_u16`), `MIN_TOTAL_PEER_CONNECTIONS` (`1_u16`), `MAX_TOTAL_PEER_CONNECTIONS` (`1_024_u16`), and `DEFAULT_TOTAL_PEER_CONNECTIONS` (`128_u16`).
//!   - Peer encryption default: `DEFAULT_PEER_ENCRYPTION_POLICY` (`PeerEncryptionPolicy::Required`).
//!   - Call-deadline and bounded exponential-backoff bounds (`XA-10@v3`): `MIN_CALL_DEADLINE_MILLIS` (`1_000_u64`), `MAX_CALL_DEADLINE_MILLIS` (`300_000_u64`), `DEFAULT_CALL_DEADLINE_MILLIS` (`30_000_u64`), `MIN_RETRY_INITIAL_BACKOFF_MILLIS` (`50_u64`), `MAX_RETRY_INITIAL_BACKOFF_MILLIS` (`30_000_u64`), `DEFAULT_RETRY_INITIAL_BACKOFF_MILLIS` (`250_u64`), `MIN_RETRY_BACKOFF_CEILING_MILLIS` (`100_u64`), `MAX_RETRY_BACKOFF_CEILING_MILLIS` (`60_000_u64`), `DEFAULT_RETRY_BACKOFF_CEILING_MILLIS` (`10_000_u64`), `MIN_RETRY_ATTEMPTS` (`0_u8`), `MAX_RETRY_ATTEMPTS` (`16_u8`), and `DEFAULT_RETRY_ATTEMPTS` (`4_u8`).
//! - Closed identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`), each declaring `ALL` in declaration and strictly ascending nonzero `wire_code` order (`1_u8..=N`, reserving `0_u8` outside `ALL` so zero-initialized memory never aliases a valid variant), total canonical lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8`, and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its public named two-arm admission return alias:
//!   - `RqbitSettingsDomain` (`Domain`, `SchemaVersion`, `SettingField`, `ListenInterfaceScope`, `PeerEncryptionPolicy`; spellings `"domain"`, `"schema_version"`, `"setting_field"`, `"listen_interface_scope"`, `"peer_encryption_policy"`, wire codes `1_u8..=5_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set domain names as raw text.
//!   - `RqbitSettingsSchemaVersion` (`V1`; spelling `"v1"`, wire code `1_u8`, domain `RqbitSettingsDomain::SchemaVersion`) identifying the additive JSON configuration document schema version admitted by `adapter-transport-rqbit/settings`.
//!   - `RqbitSettingField` (`SchemaVersion`, `HolderScope`, `AllowedOperations`, `AllowedObjectKinds`, `AllowedLocatorKinds`, `AllowedPeerDialPolicies`, `ListenInterface`, `ListenPort`, `EnableUpnpPortMapping`, `MaxPeerConnectionsPerObject`, `MaxTotalPeerConnections`, `PeerEncryptionPolicy`, `CallDeadlineMillis`, `RetryInitialBackoffMillis`, `RetryBackoffCeilingMillis`, `MaxRetryAttempts`):
//!     Carries spellings `"schema_version"`, `"holder_scope"`, `"allowed_operations"`, `"allowed_object_kinds"`, `"allowed_locator_kinds"`, `"allowed_peer_dial_policies"`, `"listen_interface"`, `"listen_port"`, `"enable_upnp_port_mapping"`, `"max_peer_connections_per_object"`, `"max_total_peer_connections"`, `"peer_encryption_policy"`, `"call_deadline_millis"`, `"retry_initial_backoff_millis"`, `"retry_backoff_ceiling_millis"`, `"max_retry_attempts"` with wire codes `1_u8..=16_u8` under `RqbitSettingsDomain::SettingField`, naming every recognized JSON settings key as a closed identifier so field-level refusals never carry raw field-name strings.
//!   - `ListenInterfaceScope` (`AllInterfaces`, `LoopbackOnly`, `UnspecifiedV4`, `UnspecifiedV6`; spellings `"all_interfaces"`, `"loopback_only"`, `"unspecified_v4"`, `"unspecified_v6"`, wire codes `1_u8..=4_u8`, domain `RqbitSettingsDomain::ListenInterfaceScope`) selecting the transport socket bind scope without carrying unvalidated raw IP address strings.
//!   - `PeerEncryptionPolicy` (`Required`, `Preferred`; spellings `"required"`, `"preferred"`, wire codes `1_u8`, `2_u8`, domain `RqbitSettingsDomain::PeerEncryptionPolicy`) enforcing compatibility peer transport encryption with no unencrypted-only or disabled variant representable.
//!   - Public named two-arm admission return aliases (`Result<<Identifier>, RqbitTransportSettingsError>`): `RqbitSettingsDomainAdmissionReturn`, `RqbitSettingsSchemaVersionAdmissionReturn`, `RqbitSettingFieldAdmissionReturn`, `ListenInterfaceScopeAdmissionReturn`, and `PeerEncryptionPolicyAdmissionReturn`.
//! - Closed listen-port policy and validated settings product (zero production `Default`):
//!   - `ListenPortPolicy` (`RandomEphemeral`, `FixedPort { port: u16 }`; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) distinguishing OS-assigned ephemeral listen port binding (admitted in JSON when `"listen_port"` is omitted or `null`) from a validated non-privileged fixed port in `MIN_FIXED_LISTEN_PORT..=MAX_FIXED_LISTEN_PORT` (admitted in JSON as an unsigned integer).
//!   - `RqbitTransportSettingsConstructorParams { pub schema_version: RqbitSettingsSchemaVersion, pub holder_scope: TransportHolderScope, pub listen_interface: ListenInterfaceScope, pub listen_port: ListenPortPolicy, pub enable_upnp_port_mapping: bool, pub max_peer_connections_per_object: u16, pub max_total_peer_connections: u16, pub peer_encryption_policy: PeerEncryptionPolicy, pub call_deadline_millis: u64, pub retry_initial_backoff_millis: u64, pub retry_backoff_ceiling_millis: u64, pub max_retry_attempts: u8 }` (`Clone`, `Debug`, `PartialEq`, `Eq`).
//!   - `RqbitTransportSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, private validated fields):
//!     Constructed exclusively via `RqbitTransportSettings::try_new(params: RqbitTransportSettingsConstructorParams) -> RqbitTransportSettingsTryNewReturn` (`Result<RqbitTransportSettings, RqbitTransportSettingsError>`), `admit_rqbit_transport_settings(document: &serde_json::Value) -> AdmitRqbitTransportSettingsReturn`, or `admit_rqbit_transport_settings_json_bytes(raw_json: &[u8]) -> AdmitRqbitTransportSettingsReturn` (both returning `Result<RqbitTransportSettings, RqbitTransportSettingsError>`).
//!     Exposes read-only getters `schema_version(&self) -> RqbitSettingsSchemaVersion`, `holder_scope(&self) -> &TransportHolderScope`, `listen_interface(&self) -> ListenInterfaceScope`, `listen_port(&self) -> ListenPortPolicy`, `enable_upnp_port_mapping(&self) -> bool`, `max_peer_connections_per_object(&self) -> u16`, `max_total_peer_connections(&self) -> u16`, `peer_encryption_policy(&self) -> PeerEncryptionPolicy`, `call_deadline_millis(&self) -> u64`, `retry_initial_backoff_millis(&self) -> u64`, `retry_backoff_ceiling_millis(&self) -> u64`, and `max_retry_attempts(&self) -> u8`.
//!   - Rationale for `holder_scope` restriction and default: `adapter-transport-rqbit` implements solely `SwarmLocatorKind::BitTorrentV1` from [`protocol_products::swarm_locators`] while `SwarmLocatorKind::MerkleStreamNative` is reserved for V2 (`SW-01@v3`), so settings admission refuses `MerkleStreamNative` before the fold and defaults omitted `holder_scope` to `TransportOperationKind::ALL`, `TransportObjectKind::ALL`, `[SwarmLocatorKind::BitTorrentV1]`, and `[TransportPeerDialPolicy::GlobalUnicastAdmitted]` (least-authority public-WAN dialing unless `LocalNetworkAdmitted` is explicitly admitted).
//!   - Rationale for UPnP refusal on `LoopbackOnly`: requesting router NAT port mapping for a loopback-only bind is contradictory and cannot succeed meaningfully, so admission refuses `enable_upnp_port_mapping == true` paired with `ListenInterfaceScope::LoopbackOnly` fail-closed.
//! - Distinct pre-fold configuration-refusal error `RqbitTransportSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secret bytes, separate from `TransportError` and runtime `ValueRefusal`, zero shared variant prefix or suffix):
//!   - Pre-admission byte and JSON structural refusals: `RawJsonExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `InvalidJsonSyntax { byte_offset: usize }`, `JsonDepthExceedsMaximum { max_depth: usize }`, `JsonNodeCountExceedsMaximum { max_nodes: usize }`, `JsonStringExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `JsonArrayExceedsMaximum { actual_len: usize, max_len: usize }`, `ExpectedJsonObject { field: Option<RqbitSettingField> }`, `UnknownSettingKey { parent_field: Option<RqbitSettingField>, key_byte_length: usize }`, and `InvalidFieldType { field: RqbitSettingField }`.
//!   - Identifier, version, and upstream dependency refusals: `UnknownIdentifierName { domain: RqbitSettingsDomain, unrecognized_name: String }`, `UnknownWireCode { domain: RqbitSettingsDomain, wire_code: u8 }`, `UnsupportedSchemaVersion { version: String }`, `UnsupportedLocatorKindForRqbit { locator_kind: SwarmLocatorKind }`, `DuplicateCapabilityEntry { field: RqbitSettingField }`, `TransportDeclaration(TransportDeclarationError)`, and `SwarmLocators(SwarmLocatorsError)` (the latter two surfaced unchanged via `std::error::Error::source`).
//!   - Operational bound and cross-field consistency refusals: `FixedListenPortOutOfRange { actual_port: u64, min_port: u16, max_port: u16 }`, `UpnpForbiddenOnLoopbackInterface`, `PeerConnectionsPerObjectOutOfRange { actual: u64, min: u16, max: u16 }`, `TotalPeerConnectionsOutOfRange { actual: u64, min: u16, max: u16 }`, `TotalPeerConnectionsBelowPerObject { per_object: u16, total: u16 }`, `CallDeadlineOutOfRange { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryInitialBackoffOutOfRange { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryBackoffCeilingOutOfRange { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryBackoffCeilingBelowInitial { initial_millis: u64, ceiling_millis: u64 }`, `RetryBackoffCeilingExceedsCallDeadline { ceiling_millis: u64, deadline_millis: u64 }`, `RetryAttemptsOutOfRange { actual: u64, min: u8, max: u8 }`, and `CheckedArithmeticOverflow`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for `RqbitTransportSettingsConstructorParams` and `RqbitTransportSettings`, plus `build_valid_rqbit_settings_json` emitting a valid `serde_json::Value` settings document.
//!   - Deterministic seeded `proptest` valid settings generator (`arb_valid_rqbit_settings_json`) covering boundary extremes and interior ranges across all closed identifiers, `ListenPortPolicy` arms, UPnP toggle combinations, peer limits, deadlines, and backoff ceilings.
//!   - Shrinking malformed and out-of-bound `proptest` generators (`arb_malformed_rqbit_settings_json` and `arb_malformed_rqbit_settings_json_bytes`) paired with persisted minimal regression fixtures (`malformed_rqbit_settings_regression_fixtures`) replayed by unit tests ahead of seeded `proptest` generation with `FileFailurePersistence`: covers oversized raw bytes, invalid JSON syntax, excessive nesting depth/node count/string length/array length, non-object roots, unknown keys, wrong field types, unknown schema versions and identifier spellings, `SwarmLocatorKind::MerkleStreamNative`, duplicate capability entries, invalid `TransportHolderScope` combinations, privileged/zero ports, UPnP on `LoopbackOnly`, inverted peer limits, and inverted or out-of-range deadline/backoff/retry bounds.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/adapter-transport-rqbit/fuzz` (`fuzz/Cargo.toml`; `XA-01`, `SW-01@v3`, `XA-10@v3`):
//!   - Untrusted entry points exercised through the public surface alone: `admit_rqbit_transport_settings_json_bytes`, `admit_rqbit_transport_settings`, and all five closed-identifier `try_from_name` and `try_from_wire_code` admissions (`RqbitSettingsDomain`, `RqbitSettingsSchemaVersion`, `RqbitSettingField`, `ListenInterfaceScope`, `PeerEncryptionPolicy`).
//!   - Seeding, bounds, and regression replay: seeded from `arb_malformed_rqbit_settings_json` and `arb_malformed_rqbit_settings_json_bytes`, configured with maximum input length `16_384` bytes (`2 * MAX_SETTINGS_RAW_JSON_BYTES`, exercising both pre-parse ceiling rejection and in-budget structured fuzzing) and explicit run-count / duration budgets, with reduced failing inputs persisted in `malformed_rqbit_settings_regression_fixtures` and replayed by unit tests.
//!
//! Branches (closed identifier projections: `name` and `wire_code` across `RqbitSettingsDomain`, `RqbitSettingsSchemaVersion`, `RqbitSettingField`, `ListenInterfaceScope`, and `PeerEncryptionPolicy`):
//! - `BRANCH-SETTINGS-IDENTIFIER-SPELLING`: Condition: any closed variant of `RqbitSettingsDomain`, `RqbitSettingsSchemaVersion`, `RqbitSettingField`, `ListenInterfaceScope`, or `PeerEncryptionPolicy` is queried via `name(self)`. Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none. Outcome: returns the variant's static spelling.
//! - `BRANCH-SETTINGS-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of the five closed identifier enums in `settings` is queried via `wire_code(self)`. Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`0_u8` reserved outside `ALL`). Dependency: none. Outcome: returns the variant's nonzero `u8` wire code.
//!
//! Branches (`try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, and `TryFrom<u8>` across `RqbitSettingsDomain`, `RqbitSettingsSchemaVersion`, `RqbitSettingField`, `ListenInterfaceScope`, and `PeerEncryptionPolicy`):
//! - `BRANCH-SETTINGS-IDENTIFIER-ADMIT-NAME`: Condition: boundary `name` matches a spelling in the target identifier's `ALL` slice. Decision: total scan over `ALL` compares `name` against each variant's `name()`. Dependency: `<Identifier>::name`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-SETTINGS-IDENTIFIER-REFUSE-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice. Decision: total scan exhausts `ALL` without a match. Dependency: `<Identifier>::name`. Outcome: returns `Err(RqbitTransportSettingsError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-SETTINGS-IDENTIFIER-ADMIT-WIRE-CODE`: Condition: boundary `wire_code` equals the nonzero `u8` wire code of a variant in the target identifier's `ALL` slice. Decision: total scan over `ALL` selects the owning variant. Dependency: `<Identifier>::wire_code`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-SETTINGS-IDENTIFIER-REFUSE-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes). Decision: wire-code scan fails closed at the boundary. Dependency: `<Identifier>::wire_code`. Outcome: returns `Err(RqbitTransportSettingsError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`RqbitTransportSettings::try_new` and field accessors):
//! - `BRANCH-SETTINGS-LOCATOR-KIND-UNSUPPORTED`: Condition: `params.holder_scope.allowed_locator_kinds()` contains `SwarmLocatorKind::MerkleStreamNative` (or any locator kind other than `SwarmLocatorKind::BitTorrentV1`). Decision: verifies every locator kind in `holder_scope` is supported by `adapter-transport-rqbit` MVP (`SW-01@v3`). Dependency: `TransportHolderScope::allowed_locator_kinds` from [`transport_port::declaration`]. Outcome: returns `Err(RqbitTransportSettingsError::UnsupportedLocatorKindForRqbit { locator_kind })`.
//! - `BRANCH-SETTINGS-LISTEN-OR-UPNP-REFUSAL`: Condition: `params.listen_port` is `ListenPortPolicy::FixedPort { port }` with `port < MIN_FIXED_LISTEN_PORT` (`1_024`), or `params.enable_upnp_port_mapping && params.listen_interface == ListenInterfaceScope::LoopbackOnly`. Decision: enforces non-privileged fixed port floor and rejects contradictory UPnP mapping on loopback-only binds. Dependency: none. Outcome: returns `Err(RqbitTransportSettingsError::FixedListenPortOutOfRange { actual_port: u64::from(port), min_port: MIN_FIXED_LISTEN_PORT, max_port: MAX_FIXED_LISTEN_PORT })` or `Err(RqbitTransportSettingsError::UpnpForbiddenOnLoopbackInterface)`.
//! - `BRANCH-SETTINGS-PEER-LIMITS-REFUSAL`: Condition: `params.max_peer_connections_per_object` lies outside `MIN_PEER_CONNECTIONS_PER_OBJECT..=MAX_PEER_CONNECTIONS_PER_OBJECT`, `params.max_total_peer_connections` lies outside `MIN_TOTAL_PEER_CONNECTIONS..=MAX_TOTAL_PEER_CONNECTIONS`, or `params.max_total_peer_connections < params.max_peer_connections_per_object`. Decision: enforces bounded per-object and total peer connection ceilings and cross-field ordering. Dependency: none. Outcome: returns `Err(RqbitTransportSettingsError::PeerConnectionsPerObjectOutOfRange { .. })`, `Err(RqbitTransportSettingsError::TotalPeerConnectionsOutOfRange { .. })`, or `Err(RqbitTransportSettingsError::TotalPeerConnectionsBelowPerObject { .. })`.
//! - `BRANCH-SETTINGS-DEADLINE-OR-BACKOFF-REFUSAL`: Condition: `params.call_deadline_millis` lies outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`, `params.retry_initial_backoff_millis` lies outside `MIN_RETRY_INITIAL_BACKOFF_MILLIS..=MAX_RETRY_INITIAL_BACKOFF_MILLIS`, `params.retry_backoff_ceiling_millis` lies outside `MIN_RETRY_BACKOFF_CEILING_MILLIS..=MAX_RETRY_BACKOFF_CEILING_MILLIS`, `params.retry_backoff_ceiling_millis < params.retry_initial_backoff_millis`, `params.retry_backoff_ceiling_millis > params.call_deadline_millis`, or `params.max_retry_attempts > MAX_RETRY_ATTEMPTS`.
//!   Decision: enforces `XA-10@v3` bounded exponential-backoff and call-deadline ceilings and ordering.
//!   Dependency: none.
//!   Outcome: returns `Err(RqbitTransportSettingsError::CallDeadlineOutOfRange { .. })`, `Err(RqbitTransportSettingsError::RetryInitialBackoffOutOfRange { .. })`, `Err(RqbitTransportSettingsError::RetryBackoffCeilingOutOfRange { .. })`, `Err(RqbitTransportSettingsError::RetryBackoffCeilingBelowInitial { .. })`, `Err(RqbitTransportSettingsError::RetryBackoffCeilingExceedsCallDeadline { .. })`, or `Err(RqbitTransportSettingsError::RetryAttemptsOutOfRange { .. })`.
//! - `BRANCH-SETTINGS-TRY-NEW-VALID`: Condition: `holder_scope` permits only `SwarmLocatorKind::BitTorrentV1` and all listen, UPnP, peer-limit, encryption, deadline, backoff, and retry bounds satisfy every invariant. Decision: constructs immutable `RqbitTransportSettings` with private validated fields and exposes read-only getters. Dependency: `TransportHolderScope::allowed_locator_kinds` from [`transport_port::declaration`]. Outcome: returns `Ok(RqbitTransportSettings)`.
//!
//! Branches (`admit_rqbit_transport_settings_json_bytes`):
//! - `BRANCH-SETTINGS-RAW-BYTES-EXCEEDS-CEILING`: Condition: `raw_json.len() > MAX_SETTINGS_RAW_JSON_BYTES` (`8_192`). Decision: refuses oversized raw JSON payload ahead of `serde_json::from_slice` (`XA-01`). Dependency: none. Outcome: returns `Err(RqbitTransportSettingsError::RawJsonExceedsMaximum { actual_bytes: raw_json.len(), max_bytes: MAX_SETTINGS_RAW_JSON_BYTES })`.
//! - `BRANCH-SETTINGS-RAW-BYTES-INVALID-JSON`: Condition: `raw_json.len() <= MAX_SETTINGS_RAW_JSON_BYTES` and `serde_json::from_slice::<serde_json::Value>(raw_json)` fails. Decision: refuses malformed UTF-8 or JSON syntax without echoing untrusted input text (`XA-01`). Dependency: `serde_json::from_slice`. Outcome: returns `Err(RqbitTransportSettingsError::InvalidJsonSyntax { byte_offset })`.
//! - `BRANCH-SETTINGS-RAW-BYTES-DELEGATE`: Condition: `raw_json` passes size ceiling and parses into `serde_json::Value`. Decision: delegates structural checks and field admission to `admit_rqbit_transport_settings(&document)`. Dependency: `serde_json::from_slice`, `admit_rqbit_transport_settings`. Outcome: returns `AdmitRqbitTransportSettingsReturn` from `admit_rqbit_transport_settings`.
//!
//! Branches (`admit_rqbit_transport_settings`):
//! - `BRANCH-SETTINGS-JSON-STRUCTURE-EXCEEDS-CEILING`: Condition: iterative pre-admission walk over `document` exceeds `MAX_SETTINGS_JSON_DEPTH` (`8`), exceeds `MAX_SETTINGS_JSON_NODE_COUNT` (`128`) (incrementing with `checked_add`), encounters a JSON string or key with `len() > MAX_SETTINGS_JSON_STRING_BYTES` (`128`), or encounters a JSON array with `len() > MAX_SETTINGS_JSON_ARRAY_LEN` (`16`). Decision: refuses structurally oversized untrusted `serde_json::Value` documents before field decoding using checked arithmetic (`XA-01`). Dependency: none. Outcome: returns `Err(RqbitTransportSettingsError::JsonDepthExceedsMaximum { .. })`, `Err(RqbitTransportSettingsError::JsonNodeCountExceedsMaximum { .. })`, `Err(RqbitTransportSettingsError::JsonStringExceedsMaximum { .. })`, `Err(RqbitTransportSettingsError::JsonArrayExceedsMaximum { .. })`, or `Err(RqbitTransportSettingsError::CheckedArithmeticOverflow)`.
//! - `BRANCH-SETTINGS-JSON-ROOT-OR-UNKNOWN-KEY-REFUSAL`: Condition: `document` is not a JSON object, `holder_scope` (when present) is not a JSON object, or any key in the root object or `holder_scope` object does not match a recognized `RqbitSettingField` for that object. Decision: refuses non-object documents and unknown configuration keys fail-closed (`XA-01`). Dependency: `RqbitSettingField::try_from_name`. Outcome: returns `Err(RqbitTransportSettingsError::ExpectedJsonObject { .. })` or `Err(RqbitTransportSettingsError::UnknownSettingKey { .. })`.
//! - `BRANCH-SETTINGS-JSON-SCHEMA-VERSION-REFUSAL`: Condition: `"schema_version"` is present and is not a JSON string or fails `RqbitSettingsSchemaVersion::try_from_name`. Decision: admits only declared schema versions (`RqbitSettingsSchemaVersion::V1`) and refuses any other type or spelling (`XA-01`). Dependency: `RqbitSettingsSchemaVersion::try_from_name`. Outcome: returns `Err(RqbitTransportSettingsError::InvalidFieldType { field: RqbitSettingField::SchemaVersion })` or `Err(RqbitTransportSettingsError::UnsupportedSchemaVersion { version })`.
//! - `BRANCH-SETTINGS-JSON-HOLDER-SCOPE-REFUSAL`: Condition: `"holder_scope"` is present and any of `"allowed_operations"`, `"allowed_object_kinds"`, `"allowed_locator_kinds"`, or `"allowed_peer_dial_policies"` has a non-array or non-string element type, contains duplicate spellings, fails `TransportOperationKind::try_from_name`, `TransportObjectKind::try_from_name`, `SwarmLocatorKind::try_from_name`, or `TransportPeerDialPolicy::try_from_name`, or fails `TransportHolderScope::try_new` (including empty required sets or inconsistent dial policies for translation-only vs. network scopes).
//!   Decision: narrows capability arrays into canonical `BTreeSet`s with zero duplicates and delegates authority invariants to [`transport_port::declaration`] and [`protocol_products::swarm_locators`].
//!   Dependency: `TransportOperationKind::try_from_name`, `TransportObjectKind::try_from_name`, `TransportPeerDialPolicy::try_from_name`, `TransportPeerDialPolicy::into_candidate_peer_policy`, `TransportHolderScope::try_new` from [`transport_port::declaration`], `SwarmLocatorKind::try_from_name` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Err(RqbitTransportSettingsError::InvalidFieldType { .. })`, `Err(RqbitTransportSettingsError::DuplicateCapabilityEntry { .. })`, `Err(RqbitTransportSettingsError::TransportDeclaration(error))`, or `Err(RqbitTransportSettingsError::SwarmLocators(error))`.
//! - `BRANCH-SETTINGS-JSON-FIELD-TYPE-OR-RANGE-REFUSAL`: Condition: any present operational field (`listen_interface`, `listen_port`, `enable_upnp_port_mapping`, `max_peer_connections_per_object`, `max_total_peer_connections`, `peer_encryption_policy`, `call_deadline_millis`, `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, `max_retry_attempts`) has an incompatible JSON value type (`listen_port` admitting `null` for `RandomEphemeral` or an unsigned integer for `FixedPort { port }`), fails `ListenInterfaceScope::try_from_name` or `PeerEncryptionPolicy::try_from_name`, carries a negative/fractional/overflowing integer, or violates `u16`/`u8` range conversion ahead of `RqbitTransportSettings::try_new`.
//!   Decision: narrows each JSON scalar strictly without lossy casts (`u16::try_from`, `u8::try_from`) and refuses invalid types, unknown spellings, or out-of-range integers fail-closed (`XA-01`, `XA-10@v3`).
//!   Dependency: `ListenInterfaceScope::try_from_name`, `PeerEncryptionPolicy::try_from_name`.
//!   Outcome: returns `Err(RqbitTransportSettingsError::InvalidFieldType { .. })`, `Err(RqbitTransportSettingsError::UnknownIdentifierName { .. })`, `Err(RqbitTransportSettingsError::FixedListenPortOutOfRange { .. })`, `Err(RqbitTransportSettingsError::PeerConnectionsPerObjectOutOfRange { .. })`, `Err(RqbitTransportSettingsError::TotalPeerConnectionsOutOfRange { .. })`, or `Err(RqbitTransportSettingsError::RetryAttemptsOutOfRange { .. })`.
//! - `BRANCH-SETTINGS-JSON-ADMIT-AND-DELEGATE`: Condition: `document` passes structural ceilings, contains only recognized keys with valid types and identifier spellings, applies declared defaults for any omitted optional fields (including `TransportHolderScope::from_admitted` over `TransportOperationKind::ALL`, `TransportObjectKind::ALL`, `[SwarmLocatorKind::BitTorrentV1]`, and `[TransportPeerDialPolicy::GlobalUnicastAdmitted]` when `holder_scope` is omitted), and passes `RqbitTransportSettings::try_new`. Decision: assembles `RqbitTransportSettingsConstructorParams` and delegates final invariant validation to `RqbitTransportSettings::try_new`. Dependency: `TransportHolderScope::from_admitted` from [`transport_port::declaration`], `RqbitTransportSettings::try_new`. Outcome: returns `Ok(RqbitTransportSettings)` or propagates `Err(RqbitTransportSettingsError)` from `RqbitTransportSettings::try_new`.
//!
//! Branches (`RqbitTransportSettingsError::fmt` for `std::fmt::Display` and `RqbitTransportSettingsError::source` for `std::error::Error`):
//! - `BRANCH-SETTINGS-ERROR-DISPLAY-SECRET-FREE`: Condition: any `RqbitTransportSettingsError` variant is formatted via `std::fmt::Display`. Decision: exhaustive `match` formats non-secret bounds, field identifiers (`RqbitSettingField::name`), domain identifiers (`RqbitSettingsDomain::name`), wire codes, or inner error diagnostics with zero raw secret bytes and zero untrusted JSON document echoes. Dependency: `RqbitSettingsDomain::name`, `RqbitSettingField::name`, `SwarmLocatorKind::name` from [`protocol_products::swarm_locators`], `TransportDeclarationError::fmt` from [`transport_port::declaration`], `SwarmLocatorsError::fmt` from [`protocol_products::swarm_locators`]. Outcome: writes a secret-free configuration-refusal diagnostic and returns `std::fmt::Result`.
//! - `BRANCH-SETTINGS-ERROR-SOURCE-DELEGATE`: Condition: `self` is `TransportDeclaration(inner)` or `SwarmLocators(inner)`. Decision: exhaustive `match` exposes the wrapped upstream error reference unchanged as `std::error::Error::source`. Dependency: none. Outcome: returns `Some(inner)`.
//! - `BRANCH-SETTINGS-ERROR-SOURCE-LOCAL`: Condition: `self` is any pre-admission, identifier, schema-version, or operational-bound refusal originating in `settings`. Decision: exhaustive `match` reports zero nested error cause. Dependency: none. Outcome: returns `None`.
//!
//! Branches (canonical closed-set ordering across `RqbitSettingsDomain`, `RqbitSettingsSchemaVersion`, `RqbitSettingField`, `ListenInterfaceScope`, `PeerEncryptionPolicy`, `ListenPortPolicy`, and `RqbitTransportSettings`):
//! - `BRANCH-SETTINGS-CLOSED-SET-ORDER`: Condition: closed-set identifiers, `ListenPortPolicy`, or `RqbitTransportSettings` values are compared through `PartialOrd` or `Ord` or stored in `BTreeSet`/`BTreeMap`. Decision: derived `Ord` orders every closed identifier strictly in declaration and ascending `wire_code` order matching its `ALL` slice, and orders `ListenPortPolicy` and `RqbitTransportSettings` deterministically by variant and declared fields. Dependency: none. Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` valid and shrinking malformed settings generators and regression fixtures):
//! - `BRANCH-SETTINGS-VALID-SAMPLES-ADMITTED`: Condition: `build_valid_rqbit_settings_json` or `arb_valid_rqbit_settings_json` emits a settings document across closed identifiers, `ListenPortPolicy`, UPnP toggle combinations, peer limits, and `XA-10@v3` deadline/backoff ceilings. Decision: exercises `admit_rqbit_transport_settings` and `admit_rqbit_transport_settings_json_bytes` over every emitted document. Dependency: `admit_rqbit_transport_settings`, `admit_rqbit_transport_settings_json_bytes`. Outcome: every emitted sample returns `Ok(RqbitTransportSettings)` matching its encoded fields.
//! - `BRANCH-SETTINGS-MALFORMED-SAMPLES-REFUSED`: Condition: `malformed_rqbit_settings_regression_fixtures` (replayed ahead of seeded generation), `arb_malformed_rqbit_settings_json`, or `arb_malformed_rqbit_settings_json_bytes` emits structurally oversized, syntactically invalid, unknown-key, wrong-type, unsupported-version, unsupported-locator, duplicate-capability, or out-of-bound settings inputs with `FileFailurePersistence` shrinking. Decision: exercises `admit_rqbit_transport_settings` and `admit_rqbit_transport_settings_json_bytes` fail-closed over every emitted malformed input (`XA-01`, `SW-01@v3`, `XA-10@v3`). Dependency: `admit_rqbit_transport_settings`, `admit_rqbit_transport_settings_json_bytes`. Outcome: every emitted sample returns `Err(RqbitTransportSettingsError)` without panicking.

mod admission;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admission;
#[cfg(test)]
mod test_errors;
#[cfg(test)]
mod test_generators;

pub use admission::{admit_rqbit_transport_settings, admit_rqbit_transport_settings_json_bytes};
pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock_malformed::*;

use protocol_products::swarm_locators::SwarmLocatorKind;
use transport_port::declaration::TransportHolderScope;

impl RqbitTransportSettings {
    /// Validates all locator-kind, listen-port, UPnP, peer-limit, and `XA-10@v3` deadline/backoff invariants.
    pub fn try_new(
        params: RqbitTransportSettingsConstructorParams,
    ) -> RqbitTransportSettingsTryNewReturn {
        for &locator_kind in params.holder_scope.allowed_locator_kinds() {
            match locator_kind {
                SwarmLocatorKind::BitTorrentV1 => {}
                SwarmLocatorKind::MerkleStreamNative => {
                    return Err(
                        RqbitTransportSettingsError::UnsupportedLocatorKindForRqbit {
                            locator_kind,
                        },
                    );
                }
            }
        }
        match params.listen_port {
            ListenPortPolicy::RandomEphemeral => {}
            ListenPortPolicy::FixedPort { port } => {
                if port < MIN_FIXED_LISTEN_PORT {
                    return Err(RqbitTransportSettingsError::FixedListenPortOutOfRange {
                        actual_port: u64::from(port),
                        min_port: MIN_FIXED_LISTEN_PORT,
                        max_port: MAX_FIXED_LISTEN_PORT,
                    });
                }
            }
        }
        if params.enable_upnp_port_mapping
            && params.listen_interface == ListenInterfaceScope::LoopbackOnly
        {
            return Err(RqbitTransportSettingsError::UpnpForbiddenOnLoopbackInterface);
        }
        if !(MIN_PEER_CONNECTIONS_PER_OBJECT..=MAX_PEER_CONNECTIONS_PER_OBJECT)
            .contains(&params.max_peer_connections_per_object)
        {
            return Err(
                RqbitTransportSettingsError::PeerConnectionsPerObjectOutOfRange {
                    actual: u64::from(params.max_peer_connections_per_object),
                    min: MIN_PEER_CONNECTIONS_PER_OBJECT,
                    max: MAX_PEER_CONNECTIONS_PER_OBJECT,
                },
            );
        }
        if !(MIN_TOTAL_PEER_CONNECTIONS..=MAX_TOTAL_PEER_CONNECTIONS)
            .contains(&params.max_total_peer_connections)
        {
            return Err(
                RqbitTransportSettingsError::TotalPeerConnectionsOutOfRange {
                    actual: u64::from(params.max_total_peer_connections),
                    min: MIN_TOTAL_PEER_CONNECTIONS,
                    max: MAX_TOTAL_PEER_CONNECTIONS,
                },
            );
        }
        if params.max_total_peer_connections < params.max_peer_connections_per_object {
            return Err(
                RqbitTransportSettingsError::TotalPeerConnectionsBelowPerObject {
                    per_object: params.max_peer_connections_per_object,
                    total: params.max_total_peer_connections,
                },
            );
        }
        if !(MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS)
            .contains(&params.call_deadline_millis)
        {
            return Err(RqbitTransportSettingsError::CallDeadlineOutOfRange {
                actual_millis: params.call_deadline_millis,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            });
        }
        if !(MIN_RETRY_INITIAL_BACKOFF_MILLIS..=MAX_RETRY_INITIAL_BACKOFF_MILLIS)
            .contains(&params.retry_initial_backoff_millis)
        {
            return Err(RqbitTransportSettingsError::RetryInitialBackoffOutOfRange {
                actual_millis: params.retry_initial_backoff_millis,
                min_millis: MIN_RETRY_INITIAL_BACKOFF_MILLIS,
                max_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
            });
        }
        if !(MIN_RETRY_BACKOFF_CEILING_MILLIS..=MAX_RETRY_BACKOFF_CEILING_MILLIS)
            .contains(&params.retry_backoff_ceiling_millis)
        {
            return Err(RqbitTransportSettingsError::RetryBackoffCeilingOutOfRange {
                actual_millis: params.retry_backoff_ceiling_millis,
                min_millis: MIN_RETRY_BACKOFF_CEILING_MILLIS,
                max_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
            });
        }
        if params.retry_backoff_ceiling_millis < params.retry_initial_backoff_millis {
            return Err(
                RqbitTransportSettingsError::RetryBackoffCeilingBelowInitial {
                    initial_millis: params.retry_initial_backoff_millis,
                    ceiling_millis: params.retry_backoff_ceiling_millis,
                },
            );
        }
        if params.retry_backoff_ceiling_millis > params.call_deadline_millis {
            return Err(
                RqbitTransportSettingsError::RetryBackoffCeilingExceedsCallDeadline {
                    ceiling_millis: params.retry_backoff_ceiling_millis,
                    deadline_millis: params.call_deadline_millis,
                },
            );
        }
        if params.max_retry_attempts > MAX_RETRY_ATTEMPTS {
            return Err(RqbitTransportSettingsError::RetryAttemptsOutOfRange {
                actual: u64::from(params.max_retry_attempts),
                min: MIN_RETRY_ATTEMPTS,
                max: MAX_RETRY_ATTEMPTS,
            });
        }

        Ok(Self {
            schema_version: params.schema_version,
            holder_scope: params.holder_scope,
            listen_interface: params.listen_interface,
            listen_port: params.listen_port,
            enable_upnp_port_mapping: params.enable_upnp_port_mapping,
            max_peer_connections_per_object: params.max_peer_connections_per_object,
            max_total_peer_connections: params.max_total_peer_connections,
            peer_encryption_policy: params.peer_encryption_policy,
            call_deadline_millis: params.call_deadline_millis,
            retry_initial_backoff_millis: params.retry_initial_backoff_millis,
            retry_backoff_ceiling_millis: params.retry_backoff_ceiling_millis,
            max_retry_attempts: params.max_retry_attempts,
        })
    }

    /// Admitted JSON configuration schema version.
    pub const fn schema_version(&self) -> RqbitSettingsSchemaVersion {
        self.schema_version
    }

    /// Holder-scoped least-authority capability envelope restricted to `SwarmLocatorKind::BitTorrentV1`.
    pub const fn holder_scope(&self) -> &TransportHolderScope {
        &self.holder_scope
    }

    /// Listen socket bind-interface scope.
    pub const fn listen_interface(&self) -> ListenInterfaceScope {
        self.listen_interface
    }

    /// Listen socket port binding policy.
    pub const fn listen_port(&self) -> ListenPortPolicy {
        self.listen_port
    }

    /// Whether UPnP/NAT port mapping is requested.
    pub const fn enable_upnp_port_mapping(&self) -> bool {
        self.enable_upnp_port_mapping
    }

    /// Maximum peer connections per swarm object.
    pub const fn max_peer_connections_per_object(&self) -> u16 {
        self.max_peer_connections_per_object
    }

    /// Maximum total peer connections across the transport adapter.
    pub const fn max_total_peer_connections(&self) -> u16 {
        self.max_total_peer_connections
    }

    /// Peer transport encryption policy.
    pub const fn peer_encryption_policy(&self) -> PeerEncryptionPolicy {
        self.peer_encryption_policy
    }

    /// Process-boundary call deadline in milliseconds.
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Initial exponential-backoff delay in milliseconds.
    pub const fn retry_initial_backoff_millis(&self) -> u64 {
        self.retry_initial_backoff_millis
    }

    /// Exponential-backoff ceiling in milliseconds.
    pub const fn retry_backoff_ceiling_millis(&self) -> u64 {
        self.retry_backoff_ceiling_millis
    }

    /// Maximum bounded retry attempts.
    pub const fn max_retry_attempts(&self) -> u8 {
        self.max_retry_attempts
    }
}
