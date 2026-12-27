//! Unix domain socket IPC endpoint label, pre-parse frame and queue ceilings, control-principal authentication posture, `XA-02` presence confirmation bounds, and call-deadline settings admission over [`ipc_port::declaration`].
//!
//! This folder sits at the entry of `adapter-ipc-unix-socket` with zero OS socket handles or runtime I/O dependencies and narrows untrusted JSON configuration documents (`&[u8]` or `&serde_json::Value`) into validated `UnixSocketIpcSettings` ahead of the pre-run DAG fold.
//! Every admitted setting binds strictly to `IpcIdentifier::UnixSocket`, enforces owner-only POSIX socket and runtime-directory masks (`0o600` / `0o700`) that configuration can never widen, validates logical endpoint labels, pre-parse frame/queue ceilings, authority-tier bounds, operation scopes, presence confirmation surfaces/TTLs, and per-call deadlines through [`ipc_port::declaration`], and surfaces failures exclusively through the distinct pre-fold configuration refusal type `UnixSocketIpcSettingsError` (separate from `IpcError` and runtime `ValueRefusal`).
//! Untrusted byte intake enforces a hard `16 KiB` pre-parse document ceiling ahead of JSON parsing and is exercised by the coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` seeded from this folder's shrinking malformed-settings generators with persisted unit-test regression replay.
//!
//! Requirements:
//! - `XA-01@v2`
//! - `XA-02@v2`
//! - `XA-09@v2`
//!
//! Architectural surface and owned types:
//! - Schema-version, pre-parse JSON ceiling, default, connection, pending-nonce, and non-widening POSIX permission constants:
//!   - `UNIX_SOCKET_IPC_SETTINGS_SCHEMA_VERSION: &str = "v1"` — closed admitted configuration document schema version.
//!   - `UNIX_SOCKET_IPC_MEMBER_IDENTIFIER: IpcIdentifier = IpcIdentifier::UnixSocket` — fixed family member identifier bound by every admitted settings instance.
//!   - `MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES: usize = 16_384` (`16 KiB`) — pre-parse raw JSON document ceiling enforced strictly before `serde_json::from_slice` so untrusted configuration bytes cannot trigger unbounded parser allocation (`XA-01@v2`).
//!   - `DEFAULT_UNIX_SOCKET_ENDPOINT_LABEL: &str = "chaintorrent-daemon"` — default validated `IpcEndpointLabel` (ASCII `[a-zA-Z0-9._-]`, zero path traversal).
//!   - `DEFAULT_MAX_INBOUND_FRAME_BYTES: u32 = 262_144` (`256 KiB`) and `DEFAULT_MAX_OUTBOUND_FRAME_BYTES: u32 = 262_144` (`256 KiB`) — default pre-parse frame size ceilings strictly inside `MIN_PRE_PARSE_FRAME_BYTES..=MAX_PRE_PARSE_FRAME_BYTES` (`256..=1_048_576`), bounding per-frame allocation below the `1 MiB` protocol ceiling unless explicitly raised.
//!   - `DEFAULT_MAX_INBOUND_QUEUE_DEPTH: u16 = 64` — default bounded outside-fed inbound IPC frame queue depth strictly inside `MIN_INBOUND_QUEUE_DEPTH..=MAX_INBOUND_QUEUE_DEPTH` (`1..=1_024`).
//!   - `DEFAULT_PRESENCE_NONCE_BYTES: usize = 32` (`256`-bit entropy floor inside `MIN_PRESENCE_NONCE_BYTES..=MAX_PRESENCE_NONCE_BYTES`, `32..=64`) and `DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS: u64 = 60_000` (`60 s` inside `MIN_PRESENCE_CONFIRMATION_TTL_MILLIS..=MAX_PRESENCE_CONFIRMATION_TTL_MILLIS`, `5_000..=300_000`).
//!   - `DEFAULT_CONTROL_AUTH_TOKEN_BYTES: usize = 32` (`256`-bit floor inside `MIN_CONTROL_AUTH_TOKEN_BYTES..=MAX_CONTROL_AUTH_TOKEN_BYTES`, `32..=64`) — default `VerificationSecret` control token length when `UserOnlyTokenFile` authentication is selected.
//!   - `DEFAULT_REQUEST_DEADLINE_MILLIS: u64 = 5_000` (`5 s` inside `MIN_IPC_DEADLINE_MILLIS..=MAX_IPC_DEADLINE_MILLIS`, `100..=60_000`) — default bounded per-call process-boundary socket deadline.
//!   - `MIN_UNIX_SOCKET_CONCURRENT_CONNECTIONS: u16 = 1`, `MAX_UNIX_SOCKET_CONCURRENT_CONNECTIONS: u16 = 64`, and `DEFAULT_UNIX_SOCKET_CONCURRENT_CONNECTIONS: u16 = 16` — bounded local client connection ceiling preventing same-user file-descriptor exhaustion (`XA-01@v2`, `XA-09@v2`).
//!   - `MIN_UNIX_SOCKET_PENDING_PRESENCE_NONCES: u16 = 1`, `MAX_UNIX_SOCKET_PENDING_PRESENCE_NONCES: u16 = 64`, and `DEFAULT_UNIX_SOCKET_PENDING_PRESENCE_NONCES: u16 = 8` — bounded count of simultaneously pending daemon-owned `XA-02` presence confirmation nonces preventing same-user prompt and memory flooding (`XA-02@v2`, `XA-09@v2`).
//!   - `UNIX_SOCKET_OWNER_ONLY_FILE_MODE: u32 = 0o600` and `UNIX_SOCKET_OWNER_ONLY_DIR_MODE: u32 = 0o700` — mandatory least-privilege POSIX permission masks for the Unix domain socket inode and its private runtime directory; fixed as constants so no configuration document can widen access to group or world principals (`XA-02@v2`, `XA-09@v2`).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending `Ord` order and total canonical lowercase snake-case `const fn name(self) -> &'static str`:
//!   - `UnixSocketSettingsSchemaVersion` (`V1` `"v1"`, `ALL: [Self; 1]`) exposing `try_from_name(name: &str) -> UnixSocketSettingsSchemaVersionAdmissionReturn` (delegated by `TryFrom<&str>`).
//!   - `UnixSocketSettingsField` (`ALL: [Self; 15]`) exposing `try_from_name(name: &str) -> UnixSocketSettingsFieldAdmissionReturn` (delegated by `TryFrom<&str>`):
//!     - `SchemaVersion` (`"schema_version"`), `EndpointLabel` (`"endpoint_label"`), `MaxInboundFrameBytes` (`"max_inbound_frame_bytes"`), `MaxOutboundFrameBytes` (`"max_outbound_frame_bytes"`), `MaxInboundQueueDepth` (`"max_inbound_queue_depth"`), `MaxCallerAuthorityTier` (`"max_caller_authority_tier"`), `ControlAuthMechanism` (`"control_auth_mechanism"`), `ControlAuthTokenBytes` (`"control_auth_token_bytes"`), `AllowedOperations` (`"allowed_operations"`), `RequiredPresenceSurfaces` (`"required_presence_surfaces"`), `PresenceNonceBytes` (`"presence_nonce_bytes"`), `PresenceTtlMillis` (`"presence_ttl_millis"`), `MaxPendingPresenceNonces` (`"max_pending_presence_nonces"`), `RequestDeadlineMillis` (`"request_deadline_millis"`), and `MaxConcurrentConnections` (`"max_concurrent_connections"`).
//!     - Closed-set field admission refuses unknown or extra keys fail-closed without echoing untrusted key text into errors.
//!   - `UnixSocketSettingsValueKind` (`Object` `"object"`, `String` `"string"`, `UnsignedInteger` `"unsigned_integer"`, `StringArray` `"string_array"`, `ALL: [Self; 4]`) typing JSON field-type mismatch refusals without carrying free-form type descriptions.
//! - Validated settings product and parameter/return types (zero `Default` impls, deterministic `BTreeSet` collections):
//!   - `UnixSocketIpcSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`, private validated fields): holds `schema_version: UnixSocketSettingsSchemaVersion`, `plan_parameters: IpcPlanParameters`, `control_auth_mechanism: IpcPrincipalAuthMechanism`, `control_auth_token_bytes: Option<usize>`, `presence_nonce_bytes: Option<usize>`, `max_pending_presence_nonces: Option<u16>`, and `max_concurrent_connections: u16`.
//!     Constructed exclusively via `UnixSocketIpcSettings::try_new`, `admit_unix_socket_ipc_settings`, or `admit_unix_socket_ipc_settings_bytes`, and exposing read-only accessors `member_id`, `schema_version`, `plan_parameters`, `endpoint_label`, `frame_bound`, `max_caller_authority_tier`, `control_auth_mechanism`, `control_auth_token_bytes`, `allowed_operations`, `required_presence_surfaces`, `presence_nonce_bytes`, `presence_ttl_millis`, `max_pending_presence_nonces`, `request_deadline_millis`, `max_concurrent_connections`, `socket_file_mode`, and `socket_dir_mode`.
//!   - `UnixSocketIpcSettingsConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, all fields `pub`): `schema_version`, `endpoint_label`, `max_inbound_frame_bytes`, `max_outbound_frame_bytes`, `max_inbound_queue_depth`, `max_caller_authority_tier`, `control_auth_mechanism`, `control_auth_token_bytes`, `allowed_operations`, `required_presence_surfaces`, `presence_nonce_bytes`, `presence_ttl_millis`, `max_pending_presence_nonces`, `request_deadline_millis`, `max_concurrent_connections`.
//!   - Four-slot validating standalone admission signatures with fieldless `Deps` / `Params` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) and untrusted boundary `payload`:
//!     - `AdmitUnixSocketIpcSettingsDeps {}`, `AdmitUnixSocketIpcSettingsParams {}`, `AdmitUnixSocketIpcSettingsFn = fn(&AdmitUnixSocketIpcSettingsDeps, AdmitUnixSocketIpcSettingsParams, &serde_json::Value) -> UnixSocketIpcSettingsReturn`, and `admit_unix_socket_ipc_settings(deps: &AdmitUnixSocketIpcSettingsDeps, params: AdmitUnixSocketIpcSettingsParams, payload: &serde_json::Value) -> UnixSocketIpcSettingsReturn`.
//!     - `AdmitUnixSocketIpcSettingsBytesDeps {}`, `AdmitUnixSocketIpcSettingsBytesParams {}`, `AdmitUnixSocketIpcSettingsBytesFn = fn(&AdmitUnixSocketIpcSettingsBytesDeps, AdmitUnixSocketIpcSettingsBytesParams, &[u8]) -> UnixSocketIpcSettingsReturn`, and `admit_unix_socket_ipc_settings_bytes(deps: &AdmitUnixSocketIpcSettingsBytesDeps, params: AdmitUnixSocketIpcSettingsBytesParams, payload: &[u8]) -> UnixSocketIpcSettingsReturn`.
//!   - Explicit return aliases: `UnixSocketIpcSettingsReturn = Result<UnixSocketIpcSettings, UnixSocketIpcSettingsError>`, `UnixSocketSettingsSchemaVersionAdmissionReturn = Result<UnixSocketSettingsSchemaVersion, UnixSocketIpcSettingsError>`, and `UnixSocketSettingsFieldAdmissionReturn = Result<UnixSocketSettingsField, UnixSocketIpcSettingsError>`.
//! - Distinct pre-fold configuration refusal error `UnixSocketIpcSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc`, zero raw untrusted input echoes, separate from `IpcError` and runtime value refusals):
//!   - Document intake and schema conformance: `EmptySettingsDocument`, `SettingsDocumentExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `MalformedJsonDocument`, `RootMustBeJsonObject`, `UnknownSettingsField`, `MissingRequiredField { field: UnixSocketSettingsField }`, `UnsupportedSchemaVersion`, `InvalidFieldType { field: UnixSocketSettingsField, expected: UnixSocketSettingsValueKind }`, `IntegerOutOfTypeRange { field: UnixSocketSettingsField }`, and `DuplicateListEntry { field: UnixSocketSettingsField }`.
//!   - Adapter-owned operational bounds and cross-field policy conformance: `AuthMechanismRefusesAuthorityTier { mechanism: IpcPrincipalAuthMechanism, tier: IpcCallerAuthorityTier }`, `MissingControlAuthTokenLengthForTokenFile`, `UnexpectedControlAuthTokenLengthForMechanism { mechanism: IpcPrincipalAuthMechanism }`, `ControlAuthTokenLengthOutOfRange { declared_bytes: usize, min_bytes: usize, max_bytes: usize }`, `MissingPresenceNonceLengthForEscalation`, `UnexpectedPresenceNonceLengthWithoutEscalation`, `PresenceNonceLengthOutOfRange { declared_bytes: usize, min_bytes: usize, max_bytes: usize }`, `MissingPendingPresenceNoncesForEscalation`, `UnexpectedPendingPresenceNoncesWithoutEscalation`, `PendingPresenceNoncesOutOfRange { count: u16, min_count: u16, max_count: u16 }`, and `ConcurrentConnectionsOutOfRange { count: u16, min_count: u16, max_count: u16 }`.
//!   - Upstream `ipc-port/declaration` error propagation (preserving upstream `IpcDeclarationError` unchanged via `std::error::Error::source`): `Declaration(IpcDeclarationError)`.
//! - `#[cfg(any(test, feature = "test-support"))]` builders, shrinking `proptest` malformed-settings generators, persisted regression replay in `test.rs`, and coverage-guided `fuzz/fuzz_targets/settings.rs`:
//!   - Owned-object builders with `Option`-override structs for `UnixSocketIpcSettingsConstructorParams` and `UnixSocketIpcSettings`, plus valid JSON settings document builders across all three `IpcCallerAuthorityTier` levels and `IpcPrincipalAuthMechanism` variants (zero enum builders on closed sets, zero `Default` bounds).
//!   - Shrinking `proptest` malformed-settings generators emitting corrupt raw byte slices and `serde_json::Value` documents covering every document-intake, schema-version, unknown-field, type-mismatch, duplicate-entry, endpoint-label, frame-bound, queue-depth, authority-tier, auth-mechanism, token-length, presence-nonce, pending-nonce, TTL, deadline, and connection-ceiling refusal, with persisted minimal regression fixtures replayed ahead of seeded generation in `test.rs`.
//!   - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` feeding arbitrary untrusted bytes into `admit_unix_socket_ipc_settings_bytes`, `UnixSocketSettingsSchemaVersion::try_from_name`, and `UnixSocketSettingsField::try_from_name`, asserting zero panics and bounded typed `Result` outcomes.
//!
//! Branches (closed-set identifiers canonical `Ord`, `ALL`, `name`, and `try_from_name` / `TryFrom<&str>` across `UnixSocketSettingsSchemaVersion`, `UnixSocketSettingsField`, and `UnixSocketSettingsValueKind`):
//! - `BRANCH-SETTINGS-CLOSED-SET-ORDER-AND-NAME`: Condition: `ALL` and `name(self)` are inspected on `UnixSocketSettingsSchemaVersion`, `UnixSocketSettingsField`, and `UnixSocketSettingsValueKind`.
//!   Decision: derived `Ord` ranks every closed set in strictly ascending `ALL` order and exhaustive `match` maps every variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and `name` returns each variant's exact canonical spelling.
//! - `BRANCH-SCHEMA-VERSION-ADMIT-VALID`: Condition: `UnixSocketSettingsSchemaVersion::try_from_name(text)` (or `TryFrom<&str>::try_from`) receives `"v1"`.
//!   Decision: compares `text` against `UNIX_SOCKET_IPC_SETTINGS_SCHEMA_VERSION` and admits `UnixSocketSettingsSchemaVersion::V1`.
//!   Dependency: none.
//!   Outcome: returns `Ok(UnixSocketSettingsSchemaVersion::V1)`.
//! - `BRANCH-SCHEMA-VERSION-ADMIT-UNSUPPORTED`: Condition: `UnixSocketSettingsSchemaVersion::try_from_name(text)` receives any string other than `"v1"` (empty, uppercase, whitespace-padded, or unknown version).
//!   Decision: refuses unrecognized schema versions fail-closed without echoing untrusted text.
//!   Dependency: none.
//!   Outcome: returns `Err(UnixSocketIpcSettingsError::UnsupportedSchemaVersion)`.
//! - `BRANCH-SETTINGS-FIELD-ADMIT-VALID`: Condition: `UnixSocketSettingsField::try_from_name(text)` (or `TryFrom<&str>::try_from`) receives an exact canonical key name matching one of the `15` `UnixSocketSettingsField::ALL` variants.
//!   Decision: maps the exact key name to its `UnixSocketSettingsField` variant.
//!   Dependency: none.
//!   Outcome: returns `Ok(field)`.
//! - `BRANCH-SETTINGS-FIELD-ADMIT-UNKNOWN`: Condition: `UnixSocketSettingsField::try_from_name(text)` receives any extra, mistyped, differently cased, or unrecognized key name.
//!   Decision: refuses extra or unrecognized JSON object keys fail-closed without echoing untrusted key text (`XA-01@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(UnixSocketIpcSettingsError::UnknownSettingsField)`.
//!
//! Branches (`UnixSocketIpcSettings::try_new` and read-only accessors):
//! - `BRANCH-TRY-NEW-AUTH-MECHANISM-REFUSES-TIER`: Condition: `!params.control_auth_mechanism.admits_authority_tier(params.max_caller_authority_tier)` (namely `UnauthenticatedLocal` paired with `ControlPrincipal` or `ControlPrincipalWithLocalPresence`).
//!   Decision: refuses unauthenticated control or local-presence escalation fail-closed (`XA-02@v2`, `XA-09@v2`).
//!   Dependency: `IpcPrincipalAuthMechanism::admits_authority_tier`.
//!   Outcome: returns `Err(UnixSocketIpcSettingsError::AuthMechanismRefusesAuthorityTier { mechanism: params.control_auth_mechanism, tier: params.max_caller_authority_tier })`.
//! - `BRANCH-TRY-NEW-TOKEN-LENGTH-POLICY`: Condition: `params.control_auth_mechanism.requires_secret_token()` is `true` while `params.control_auth_token_bytes` is `None` (`MissingControlAuthTokenLengthForTokenFile`) or outside `32..=64` (`ControlAuthTokenLengthOutOfRange`), OR `requires_secret_token()` is `false` while `params.control_auth_token_bytes` is `Some(_)` (`UnexpectedControlAuthTokenLengthForMechanism`).
//!   Decision: enforces exact `VerificationSecret` token-length presence and `32..=64` bounds iff `UserOnlyTokenFile` authentication is selected (`XA-02@v2`).
//!   Dependency: `IpcPrincipalAuthMechanism::requires_secret_token`.
//!   Outcome: returns the exact `Err(UnixSocketIpcSettingsError)` variant.
//! - `BRANCH-TRY-NEW-PRESENCE-NONCE-AND-PENDING-POLICY`: Condition: `params.max_caller_authority_tier == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence` while `params.presence_nonce_bytes` is `None` (`MissingPresenceNonceLengthForEscalation`) or outside `32..=64` (`PresenceNonceLengthOutOfRange`) or `params.max_pending_presence_nonces` is `None` (`MissingPendingPresenceNoncesForEscalation`) or outside `1..=64` (`PendingPresenceNoncesOutOfRange`), OR `max_caller_authority_tier != ControlPrincipalWithLocalPresence` while `presence_nonce_bytes` is `Some(_)` (`UnexpectedPresenceNonceLengthWithoutEscalation`) or `max_pending_presence_nonces` is `Some(_)` (`UnexpectedPendingPresenceNoncesWithoutEscalation`).
//!   Decision: enforces bounded `XA-02` presence nonce width and pending-nonce cap iff local-presence escalation is enabled on the handle (`XA-02@v2`, `XA-09@v2`).
//!   Dependency: none.
//!   Outcome: returns the exact `Err(UnixSocketIpcSettingsError)` variant.
//! - `BRANCH-TRY-NEW-CONCURRENT-CONNECTIONS-OUT-OF-RANGE`: Condition: `params.max_concurrent_connections < MIN_UNIX_SOCKET_CONCURRENT_CONNECTIONS` (`1`) or `> MAX_UNIX_SOCKET_CONCURRENT_CONNECTIONS` (`64`).
//!   Decision: refuses zero or unbounded local client connection caps fail-closed (`XA-01@v2`, `XA-09@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(UnixSocketIpcSettingsError::ConcurrentConnectionsOutOfRange { count: params.max_concurrent_connections, min_count: MIN_UNIX_SOCKET_CONCURRENT_CONNECTIONS, max_count: MAX_UNIX_SOCKET_CONCURRENT_CONNECTIONS })`.
//! - `BRANCH-TRY-NEW-DECLARATION-REFUSAL`: Condition: adapter-owned bounds pass and either `IpcEndpointLabel::try_new` or `IpcPlanParameters::try_new` returns `Err(err)` (invalid/traversal endpoint label, out-of-range frame bounds or queue depth, empty operations, operation exceeding `max_caller_authority_tier`, presence-surface or presence-TTL mismatch/out-of-range, or deadline outside `100..=60_000`).
//!   Decision: delegates endpoint-label and plan-parameter validation to [`ipc_port::declaration`] and wraps the returned `IpcDeclarationError` unchanged inside `UnixSocketIpcSettingsError::Declaration`.
//!   Dependency: `IpcEndpointLabel::try_new` and `IpcPlanParameters::try_new`.
//!   Outcome: returns `Err(UnixSocketIpcSettingsError::Declaration(err))`.
//! - `BRANCH-TRY-NEW-VALID`: Condition: all adapter-owned bounds and `IpcEndpointLabel::try_new` / `IpcPlanParameters::try_new` checks succeed.
//!   Decision: seals validated fields into private `UnixSocketIpcSettings` storage with read-only accessors returning exact admitted values alongside fixed `IpcIdentifier::UnixSocket`, `0o600` socket file mode, and `0o700` socket directory mode.
//!   Dependency: `IpcEndpointLabel::try_new` and `IpcPlanParameters::try_new`.
//!   Outcome: returns `Ok(UnixSocketIpcSettings)`.
//!
//! Branches (`admit_unix_socket_ipc_settings(deps: &AdmitUnixSocketIpcSettingsDeps, params: AdmitUnixSocketIpcSettingsParams, payload: &serde_json::Value) -> UnixSocketIpcSettingsReturn`):
//! - `BRANCH-ADMIT-NON-OBJECT-ROOT`: Condition: `payload` is not `serde_json::Value::Object`.
//!   Decision: refuses non-object JSON roots (null, bool, number, string, array) fail-closed before reading any field (`XA-01@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(UnixSocketIpcSettingsError::RootMustBeJsonObject)`.
//! - `BRANCH-ADMIT-UNKNOWN-FIELD`: Condition: `payload` root JSON object contains any key for which `UnixSocketSettingsField::try_from_name(key)` returns `Err(UnknownSettingsField)`.
//!   Decision: iterates keys in deterministic order and refuses extra or unrecognized keys fail-closed before field decoding (`XA-01@v2`).
//!   Dependency: `UnixSocketSettingsField::try_from_name`.
//!   Outcome: returns `Err(UnixSocketIpcSettingsError::UnknownSettingsField)`.
//! - `BRANCH-ADMIT-SCHEMA-VERSION-MISSING-OR-INVALID`: Condition: `"schema_version"` in `payload` is absent (`MissingRequiredField { field: SchemaVersion }`), is not a JSON string (`InvalidFieldType { field: SchemaVersion, expected: String }`), or fails `UnixSocketSettingsSchemaVersion::try_from_name` (`UnsupportedSchemaVersion`).
//!   Decision: requires an explicit admitted `"v1"` schema version ahead of every operational field.
//!   Dependency: `UnixSocketSettingsSchemaVersion::try_from_name`.
//!   Outcome: returns the exact `Err(UnixSocketIpcSettingsError)` variant.
//! - `BRANCH-ADMIT-FIELD-TYPE-OR-INTEGER-RANGE-REFUSAL`: Condition: any present field in `payload` carries the wrong JSON value kind (`InvalidFieldType`), a negative/fractional/overflow unsigned integer failing exact `u16`/`u32`/`u64`/`usize` narrowing (`IntegerOutOfTypeRange`), or a non-string element inside `allowed_operations` or `required_presence_surfaces` (`InvalidFieldType { field, expected: StringArray }`).
//!   Decision: narrows every JSON scalar and string array without lossy casts (`try_from` alone) and refuses the first offending field fail-closed (`XA-01@v2`).
//!   Dependency: `u16::try_from`, `u32::try_from`, and `usize::try_from`.
//!   Outcome: returns the exact `Err(UnixSocketIpcSettingsError)` variant.
//! - `BRANCH-ADMIT-CLOSED-IDENTIFIER-OR-DUPLICATE-LIST-ENTRY`: Condition: `max_caller_authority_tier`, `control_auth_mechanism`, any `allowed_operations` element, or any `required_presence_surfaces` element in `payload` fails its [`ipc_port::declaration`] `try_from_name` admission (`Declaration(IpcDeclarationError::UnknownIdentifierName { .. })`), OR `allowed_operations` or `required_presence_surfaces` contains a duplicate canonical identifier (`DuplicateListEntry { field }`).
//!   Decision: admits closed-set spellings strictly through [`ipc_port::declaration`] and checks `BTreeSet::insert` return value to reject duplicate entries fail-closed (`XA-01@v2`, `XA-02@v2`).
//!   Dependency: `IpcCallerAuthorityTier::try_from_name`, `IpcPrincipalAuthMechanism::try_from_name`, `IpcOperationIdentifier::try_from_name`, and `IpcPresenceConfirmationSurface::try_from_name`.
//!   Outcome: returns `Err(UnixSocketIpcSettingsError::Declaration(err))` or `Err(UnixSocketIpcSettingsError::DuplicateListEntry { field })`.
//! - `BRANCH-ADMIT-DEFAULTS-AND-DELEGATE`: Condition: all present keys in `payload` are recognized, typed, unique, and narrowed to exact Rust types.
//!   Decision: fills omitted optional fields with declared defaults (`DEFAULT_UNIX_SOCKET_ENDPOINT_LABEL`, `DEFAULT_MAX_INBOUND_FRAME_BYTES`, `DEFAULT_MAX_OUTBOUND_FRAME_BYTES`, `DEFAULT_MAX_INBOUND_QUEUE_DEPTH`, `ControlPrincipalWithLocalPresence`, `control_auth_mechanism` defaulting to `IpcPrincipalAuthMechanism::UnauthenticatedLocal` for `IpcCallerAuthorityTier::AnyLocalCaller` and `IpcPrincipalAuthMechanism::OsPeerCredentials` for `IpcCallerAuthorityTier::ControlPrincipal` or `IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence`, `Some(DEFAULT_CONTROL_AUTH_TOKEN_BYTES)` iff `UserOnlyTokenFile`, tier-permitted `allowed_operations`, `DEFAULT_REQUEST_DEADLINE_MILLIS`, and `DEFAULT_UNIX_SOCKET_CONCURRENT_CONNECTIONS`).
//!   When the resolved tier is `ControlPrincipalWithLocalPresence`, omitted presence fields default to `IpcPresenceConfirmationSurface::ALL`, `Some(DEFAULT_PRESENCE_NONCE_BYTES)`, `Some(DEFAULT_PRESENCE_CONFIRMATION_TTL_MILLIS)`, and `Some(DEFAULT_UNIX_SOCKET_PENDING_PRESENCE_NONCES)`; constructs `UnixSocketIpcSettingsConstructorParams` and delegates complete cross-field and [`ipc_port::declaration`] validation to `UnixSocketIpcSettings::try_new`.
//!   Dependency: `UnixSocketIpcSettings::try_new`.
//!   Outcome: returns `Ok(UnixSocketIpcSettings)` or propagates `Err(UnixSocketIpcSettingsError)` from `try_new`.
//!
//! Branches (`admit_unix_socket_ipc_settings_bytes(deps: &AdmitUnixSocketIpcSettingsBytesDeps, params: AdmitUnixSocketIpcSettingsBytesParams, payload: &[u8]) -> UnixSocketIpcSettingsReturn`):
//! - `BRANCH-ADMIT-BYTES-EMPTY`: Condition: `payload.is_empty()`.
//!   Decision: refuses empty raw byte buffers before JSON parsing (`XA-01@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(UnixSocketIpcSettingsError::EmptySettingsDocument)`.
//! - `BRANCH-ADMIT-BYTES-EXCEEDS-MAXIMUM`: Condition: `payload.len() > MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES` (`16_384`).
//!   Decision: enforces the pre-parse byte ceiling strictly BEFORE calling `serde_json::from_slice` (`XA-01@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(UnixSocketIpcSettingsError::SettingsDocumentExceedsMaximum { actual_bytes: payload.len(), max_bytes: MAX_UNIX_SOCKET_SETTINGS_JSON_BYTES })`.
//! - `BRANCH-ADMIT-BYTES-MALFORMED-JSON`: Condition: `1 <= payload.len() <= 16_384` and `serde_json::from_slice::<serde_json::Value>(payload)` fails on invalid UTF-8 or malformed JSON syntax.
//!   Decision: confines `serde_json::Error` locally and refuses without echoing untrusted input bytes (`XA-01@v2`).
//!   Dependency: `serde_json::from_slice`.
//!   Outcome: returns `Err(UnixSocketIpcSettingsError::MalformedJsonDocument)`.
//! - `BRANCH-ADMIT-BYTES-DELEGATED`: Condition: `serde_json::from_slice::<serde_json::Value>(payload)` succeeds on a bounded byte slice.
//!   Decision: delegates semantic narrowing and validation to `admit_unix_socket_ipc_settings(&AdmitUnixSocketIpcSettingsDeps {}, AdmitUnixSocketIpcSettingsParams {}, &value)`.
//!   Dependency: `serde_json::from_slice` and `admit_unix_socket_ipc_settings`.
//!   Outcome: returns `Ok(UnixSocketIpcSettings)` or `Err(UnixSocketIpcSettingsError)`.
//!
//! Branches (`UnixSocketIpcSettingsError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-SETTINGS-ERROR-DISPLAY-AND-SOURCE`: Condition: any closed `UnixSocketIpcSettingsError` variant is formatted through `std::fmt::Display` or inspected through `std::error::Error::source`.
//!   Decision: exhaustive `match` renders a secret-free diagnostic summary carrying canonical field/kind/identifier names and numeric bounds alone (never untrusted JSON text or raw bytes), while `source` returns `Some(inner)` for `Declaration(inner)` and `None` for direct variants.
//!   Dependency: each closed-set identifier's `name` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free `Display` output or returns the underlying `Option<&(dyn std::error::Error + 'static)>`.

mod admit;
mod error_fmt;
mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(test)]
mod test;

use std::collections::BTreeSet;

use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcEndpointLabel, IpcEndpointLabelConstructorParams,
    IpcFrameBoundFormDescriptor, IpcIdentifier, IpcOperationIdentifier, IpcPlanParameters,
    IpcPlanParametersConstructorParams, IpcPresenceConfirmationSurface, IpcPrincipalAuthMechanism,
    MAX_CONTROL_AUTH_TOKEN_BYTES, MAX_PRESENCE_NONCE_BYTES, MIN_CONTROL_AUTH_TOKEN_BYTES,
    MIN_PRESENCE_NONCE_BYTES,
};

pub use admit::{admit_unix_socket_ipc_settings, admit_unix_socket_ipc_settings_bytes};
pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

impl UnixSocketIpcSettings {
    /// Validates adapter-owned operational bounds and delegates endpoint-label and plan-parameter checks to [`ipc_port::declaration`].
    pub fn try_new(params: UnixSocketIpcSettingsConstructorParams) -> UnixSocketIpcSettingsReturn {
        if !params
            .control_auth_mechanism
            .admits_authority_tier(params.max_caller_authority_tier)
        {
            return Err(
                UnixSocketIpcSettingsError::AuthMechanismRefusesAuthorityTier {
                    mechanism: params.control_auth_mechanism,
                    tier: params.max_caller_authority_tier,
                },
            );
        }

        if params.control_auth_mechanism.requires_secret_token() {
            let Some(token_bytes) = params.control_auth_token_bytes else {
                return Err(UnixSocketIpcSettingsError::MissingControlAuthTokenLengthForTokenFile);
            };
            if !(MIN_CONTROL_AUTH_TOKEN_BYTES..=MAX_CONTROL_AUTH_TOKEN_BYTES).contains(&token_bytes)
            {
                return Err(
                    UnixSocketIpcSettingsError::ControlAuthTokenLengthOutOfRange {
                        declared_bytes: token_bytes,
                        min_bytes: MIN_CONTROL_AUTH_TOKEN_BYTES,
                        max_bytes: MAX_CONTROL_AUTH_TOKEN_BYTES,
                    },
                );
            }
        } else if params.control_auth_token_bytes.is_some() {
            return Err(
                UnixSocketIpcSettingsError::UnexpectedControlAuthTokenLengthForMechanism {
                    mechanism: params.control_auth_mechanism,
                },
            );
        }

        match params.max_caller_authority_tier {
            IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence => {
                let Some(nonce_bytes) = params.presence_nonce_bytes else {
                    return Err(
                        UnixSocketIpcSettingsError::MissingPresenceNonceLengthForEscalation,
                    );
                };
                if !(MIN_PRESENCE_NONCE_BYTES..=MAX_PRESENCE_NONCE_BYTES).contains(&nonce_bytes) {
                    return Err(UnixSocketIpcSettingsError::PresenceNonceLengthOutOfRange {
                        declared_bytes: nonce_bytes,
                        min_bytes: MIN_PRESENCE_NONCE_BYTES,
                        max_bytes: MAX_PRESENCE_NONCE_BYTES,
                    });
                }
                let Some(pending_count) = params.max_pending_presence_nonces else {
                    return Err(
                        UnixSocketIpcSettingsError::MissingPendingPresenceNoncesForEscalation,
                    );
                };
                if !(MIN_UNIX_SOCKET_PENDING_PRESENCE_NONCES
                    ..=MAX_UNIX_SOCKET_PENDING_PRESENCE_NONCES)
                    .contains(&pending_count)
                {
                    return Err(
                        UnixSocketIpcSettingsError::PendingPresenceNoncesOutOfRange {
                            count: pending_count,
                            min_count: MIN_UNIX_SOCKET_PENDING_PRESENCE_NONCES,
                            max_count: MAX_UNIX_SOCKET_PENDING_PRESENCE_NONCES,
                        },
                    );
                }
            }
            IpcCallerAuthorityTier::AnyLocalCaller | IpcCallerAuthorityTier::ControlPrincipal => {
                if params.presence_nonce_bytes.is_some() {
                    return Err(
                        UnixSocketIpcSettingsError::UnexpectedPresenceNonceLengthWithoutEscalation,
                    );
                }
                if params.max_pending_presence_nonces.is_some() {
                    return Err(
                        UnixSocketIpcSettingsError::UnexpectedPendingPresenceNoncesWithoutEscalation,
                    );
                }
            }
        }

        if !(MIN_UNIX_SOCKET_CONCURRENT_CONNECTIONS..=MAX_UNIX_SOCKET_CONCURRENT_CONNECTIONS)
            .contains(&params.max_concurrent_connections)
        {
            return Err(
                UnixSocketIpcSettingsError::ConcurrentConnectionsOutOfRange {
                    count: params.max_concurrent_connections,
                    min_count: MIN_UNIX_SOCKET_CONCURRENT_CONNECTIONS,
                    max_count: MAX_UNIX_SOCKET_CONCURRENT_CONNECTIONS,
                },
            );
        }

        let endpoint_label = IpcEndpointLabel::try_new(IpcEndpointLabelConstructorParams {
            label: params.endpoint_label,
        })
        .map_err(UnixSocketIpcSettingsError::Declaration)?;

        let frame_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes: params.max_inbound_frame_bytes,
            max_outbound_frame_bytes: params.max_outbound_frame_bytes,
            max_inbound_queue_depth: params.max_inbound_queue_depth,
        };

        let plan_parameters = IpcPlanParameters::try_new(IpcPlanParametersConstructorParams {
            endpoint_label,
            frame_bound,
            allowed_operations: params.allowed_operations,
            max_caller_authority_tier: params.max_caller_authority_tier,
            required_presence_surfaces: params.required_presence_surfaces,
            presence_ttl_millis: params.presence_ttl_millis,
            request_deadline_millis: params.request_deadline_millis,
        })
        .map_err(UnixSocketIpcSettingsError::Declaration)?;

        Ok(Self {
            schema_version: params.schema_version,
            plan_parameters,
            control_auth_mechanism: params.control_auth_mechanism,
            control_auth_token_bytes: params.control_auth_token_bytes,
            presence_nonce_bytes: params.presence_nonce_bytes,
            max_pending_presence_nonces: params.max_pending_presence_nonces,
            max_concurrent_connections: params.max_concurrent_connections,
        })
    }

    /// Returns the fixed `ipc-port` family member identifier (`IpcIdentifier::UnixSocket`).
    #[must_use]
    pub const fn member_id(&self) -> IpcIdentifier {
        UNIX_SOCKET_IPC_MEMBER_IDENTIFIER
    }

    /// Returns the admitted configuration schema version.
    #[must_use]
    pub const fn schema_version(&self) -> UnixSocketSettingsSchemaVersion {
        self.schema_version
    }

    /// Borrows the validated [`IpcPlanParameters`] derived from these settings.
    #[must_use]
    pub const fn plan_parameters(&self) -> &IpcPlanParameters {
        &self.plan_parameters
    }

    /// Borrows the validated logical [`IpcEndpointLabel`].
    #[must_use]
    pub const fn endpoint_label(&self) -> &IpcEndpointLabel {
        self.plan_parameters.endpoint_label()
    }

    /// Returns the validated pre-parse frame size and inbound queue-depth descriptor.
    #[must_use]
    pub const fn frame_bound(&self) -> IpcFrameBoundFormDescriptor {
        self.plan_parameters.frame_bound()
    }

    /// Returns the maximum caller authority tier granted to this handle.
    #[must_use]
    pub const fn max_caller_authority_tier(&self) -> IpcCallerAuthorityTier {
        self.plan_parameters.max_caller_authority_tier()
    }

    /// Returns the required control-principal authentication mechanism.
    #[must_use]
    pub const fn control_auth_mechanism(&self) -> IpcPrincipalAuthMechanism {
        self.control_auth_mechanism
    }

    /// Returns the configured `VerificationSecret` control token byte length when `UserOnlyTokenFile` is selected.
    #[must_use]
    pub const fn control_auth_token_bytes(&self) -> Option<usize> {
        self.control_auth_token_bytes
    }

    /// Borrows the allowed operation set granted to this handle.
    #[must_use]
    pub const fn allowed_operations(&self) -> &BTreeSet<IpcOperationIdentifier> {
        self.plan_parameters.allowed_operations()
    }

    /// Borrows the required daemon-owned `XA-02` presence confirmation surfaces.
    #[must_use]
    pub const fn required_presence_surfaces(&self) -> &BTreeSet<IpcPresenceConfirmationSurface> {
        self.plan_parameters.required_presence_surfaces()
    }

    /// Returns the single-use `XA-02` presence nonce byte length when local-presence escalation is enabled.
    #[must_use]
    pub const fn presence_nonce_bytes(&self) -> Option<usize> {
        self.presence_nonce_bytes
    }

    /// Returns the interactive `XA-02` presence confirmation TTL in milliseconds when escalation is enabled.
    #[must_use]
    pub const fn presence_ttl_millis(&self) -> Option<u64> {
        self.plan_parameters.presence_ttl_millis()
    }

    /// Returns the maximum simultaneously pending daemon-owned presence nonces when escalation is enabled.
    #[must_use]
    pub const fn max_pending_presence_nonces(&self) -> Option<u16> {
        self.max_pending_presence_nonces
    }

    /// Returns the bounded per-call process-boundary socket deadline in milliseconds.
    #[must_use]
    pub const fn request_deadline_millis(&self) -> u64 {
        self.plan_parameters.request_deadline_millis()
    }

    /// Returns the bounded local client connection ceiling.
    #[must_use]
    pub const fn max_concurrent_connections(&self) -> u16 {
        self.max_concurrent_connections
    }

    /// Returns the mandatory non-widening owner-only POSIX socket file mode (`0o600`).
    #[must_use]
    pub const fn socket_file_mode(&self) -> u32 {
        UNIX_SOCKET_OWNER_ONLY_FILE_MODE
    }

    /// Returns the mandatory non-widening owner-only POSIX runtime directory mode (`0o700`).
    #[must_use]
    pub const fn socket_dir_mode(&self) -> u32 {
        UNIX_SOCKET_OWNER_ONLY_DIR_MODE
    }
}
