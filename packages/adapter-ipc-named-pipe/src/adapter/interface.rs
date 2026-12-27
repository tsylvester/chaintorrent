//! Public constants, untrusted named-pipe wire-frame value object and four-slot codec types, presence-nonce issuance and consent-trace records, configuration error, and [`NamedPipeIpcAdapter`] surface for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use boundary_wrappers::idempotency_primitives::{CORRELATION_ID_BYTE_LENGTH, StageIdempotencyKey};
use boundary_wrappers::secret_wrapper::{
    KeyedDigest, SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
};
use entropy_port::call::EntropyCallDeps;
use entropy_port::declaration::{EntropyDeclaration, EntropyIdentifier};
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcOperationIdentifier,
    IpcPresenceConfirmationSurface, SingleUsePresenceNonce,
};
use ipc_port::error::IpcError;
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::{NamedPipeIpcDeclaration, NamedPipeIpcDeclarationError};
use crate::error::NamedPipeIpcError;
use crate::settings::NamedPipeIpcSettings;

/// Canonical `tracing` target for all `adapter-ipc-named-pipe/adapter` spans and structured events (`RO-04`, `RO-05@v2`).
pub const NAMED_PIPE_ADAPTER_TRACING_TARGET: &str = "adapter_ipc_named_pipe::adapter";

/// Fixed positional field arity of the [`canonical_codec::field_frame::FieldFrameSchema`] encoding an IPC wire frame (`6`).
pub const NAMED_PIPE_WIRE_FRAME_FIELD_COUNT: usize = 6;

/// `4`-byte fixed wire frame magic header preceding the big-endian `u32` body length checked strictly before parsing (`XA-01@v2`).
pub const NAMED_PIPE_WIRE_FRAME_MAGIC_PREFIX: [u8; 4] = *b"CTNP";

/// Governing setting-name constant emitted on inbound frame size bound-reached events (`RO-04`, `RO-05@v2`).
pub const SETTING_MAX_INBOUND_FRAME_BYTES: &str = "max_inbound_frame_bytes";

/// Governing setting-name constant emitted on outbound frame size bound-reached events (`RO-04`, `RO-05@v2`).
pub const SETTING_MAX_OUTBOUND_FRAME_BYTES: &str = "max_outbound_frame_bytes";

/// Governing setting-name constant emitted on inbound queue depth bound-reached events (`RO-04`, `RO-05@v2`).
pub const SETTING_MAX_INBOUND_QUEUE_DEPTH: &str = "max_inbound_queue_depth";

/// Governing setting-name constant emitted on concurrent pipe connection bound-reached events (`RO-04`, `RO-05@v2`).
pub const SETTING_MAX_CONCURRENT_CONNECTIONS: &str = "max_concurrent_connections";

/// Governing setting-name constant emitted on pending presence nonce cap-reached events (`RO-04`, `RO-05@v2`).
pub const SETTING_MAX_PENDING_PRESENCE_NONCES: &str = "max_pending_presence_nonces";

/// Governing setting-name constant emitted on presence confirmation TTL expiry events (`RO-04`, `RO-05@v2`).
pub const SETTING_PRESENCE_TTL_MILLIS: &str = "presence_ttl_millis";

/// Governing setting-name constant emitted on per-call request deadline elapsed events (`RO-04`, `RO-05@v2`).
pub const SETTING_REQUEST_DEADLINE_MILLIS: &str = "request_deadline_millis";

/// Constructor parameters for [`NamedPipeWireFrame::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedPipeWireFrameConstructorParams {
    /// Direction (`Inbound` or `Outbound`) of the wire frame.
    pub direction: IpcFrameDirection,
    /// Caller authority tier declared on the wire frame.
    pub authority_tier: IpcCallerAuthorityTier,
    /// Closed local IPC operation identifier carried by the frame.
    pub operation: IpcOperationIdentifier,
    /// Non-zero `32`-byte `RO-04` correlation identifier.
    pub correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    /// Optional `105`-byte canonical `StageIdempotencyKey` block (`Some` iff mutating operation).
    pub idempotency_key_bytes: Option<Vec<u8>>,
    /// Bounded opaque canonical payload body bytes (`<= MAX_IPC_PAYLOAD_BODY_BYTES`).
    pub payload_body: Vec<u8>,
}

/// Validated canonical named-pipe IPC wire frame value object (`XA-01@v2`, `XA-09@v2`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, XA-09@v2, BRANCH-WIRE-FRAME-TRY-NEW-VALID, BRANCH-WIRE-ENCODE-SUCCESS, BRANCH-WIRE-DECODE-SUCCESS
/// // Contract: NamedPipeWireFrame::try_new validates a read-only PackageResolve frame and round-trips through encode_named_pipe_wire_frame and decode_untrusted_named_pipe_wire_frame.
/// // Arrange: a valid AnyLocalCaller PackageResolve NamedPipeWireFrameConstructorParams and LengthPrefixedBoundedFrame bound.
/// // Act: construct NamedPipeWireFrame, encode to wire bytes, and decode back through decode_untrusted_named_pipe_wire_frame.
/// // Assert: encoded bytes begin with b"CTNP" and decoded frame equals the original frame.
/// use adapter_ipc_named_pipe::adapter::{
///     DecodeNamedPipeWireFrameDeps, DecodeNamedPipeWireFrameParams, EncodeNamedPipeWireFrameDeps,
///     EncodeNamedPipeWireFrameParams, NAMED_PIPE_WIRE_FRAME_MAGIC_PREFIX, NamedPipeWireFrame,
///     NamedPipeWireFrameConstructorParams, decode_untrusted_named_pipe_wire_frame,
///     encode_named_pipe_wire_frame,
/// };
/// use boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH;
/// use ipc_port::declaration::{
///     IpcCallerAuthorityTier, IpcFrameBoundFormDescriptor, IpcFrameDirection,
///     IpcOperationIdentifier, MIN_PRE_PARSE_FRAME_BYTES,
/// };
///
/// // Arrange
/// let frame_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
///     max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
///     max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
///     max_inbound_queue_depth: 16,
/// };
/// let frame = NamedPipeWireFrame::try_new(NamedPipeWireFrameConstructorParams {
///     direction: IpcFrameDirection::Inbound,
///     authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
///     operation: IpcOperationIdentifier::PackageResolve,
///     correlation_id: [0x2A_u8; CORRELATION_ID_BYTE_LENGTH],
///     idempotency_key_bytes: None,
///     payload_body: b"pkg-resolve".to_vec(),
/// })?;
///
/// // Act
/// let wire = encode_named_pipe_wire_frame(
///     &EncodeNamedPipeWireFrameDeps {},
///     EncodeNamedPipeWireFrameParams { frame_bound },
///     &frame,
/// )?;
/// let decoded = decode_untrusted_named_pipe_wire_frame(
///     &DecodeNamedPipeWireFrameDeps {},
///     DecodeNamedPipeWireFrameParams {
///         direction: IpcFrameDirection::Inbound,
///         frame_bound,
///     },
///     &wire,
/// )?;
///
/// // Assert
/// assert_eq!(wire.get(..4), Some(NAMED_PIPE_WIRE_FRAME_MAGIC_PREFIX.as_slice()));
/// assert_eq!(decoded, frame);
/// assert_eq!(decoded.direction(), IpcFrameDirection::Inbound);
/// assert_eq!(decoded.operation(), IpcOperationIdentifier::PackageResolve);
/// assert_eq!(decoded.payload_body(), b"pkg-resolve");
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedPipeWireFrame {
    pub(super) direction: IpcFrameDirection,
    pub(super) authority_tier: IpcCallerAuthorityTier,
    pub(super) operation: IpcOperationIdentifier,
    pub(super) correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    pub(super) idempotency_key_bytes: Option<Vec<u8>>,
    pub(super) payload_body: Vec<u8>,
}

/// Two-arm return type for [`NamedPipeWireFrame::try_new`].
pub type NamedPipeWireFrameReturn = Result<NamedPipeWireFrame, NamedPipeIpcError>;

/// Fieldless collaborator slot for [`super::encode_named_pipe_wire_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeNamedPipeWireFrameDeps {}

/// Parameter slot for [`super::encode_named_pipe_wire_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeNamedPipeWireFrameParams {
    /// Pre-parse frame size and queue bound enforced on the encoded wire frame.
    pub frame_bound: IpcFrameBoundFormDescriptor,
}

/// Two-arm return type for [`super::encode_named_pipe_wire_frame`].
pub type NamedPipeWireFrameEncodeReturn = Result<Vec<u8>, NamedPipeIpcError>;

/// Function-pointer signature for [`super::encode_named_pipe_wire_frame`].
pub type EncodeNamedPipeWireFrameFn = fn(
    &EncodeNamedPipeWireFrameDeps,
    EncodeNamedPipeWireFrameParams,
    &NamedPipeWireFrame,
) -> NamedPipeWireFrameEncodeReturn;

/// Fieldless collaborator slot for [`super::decode_untrusted_named_pipe_wire_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeNamedPipeWireFrameDeps {}

/// Parameter slot for [`super::decode_untrusted_named_pipe_wire_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeNamedPipeWireFrameParams {
    /// Expected wire frame direction (`Inbound` or `Outbound`).
    pub direction: IpcFrameDirection,
    /// Pre-parse frame size and queue bound enforced strictly before `FieldFrameCodec::decode_frame`.
    pub frame_bound: IpcFrameBoundFormDescriptor,
}

/// Two-arm return type for [`super::decode_untrusted_named_pipe_wire_frame`].
pub type NamedPipeWireFrameDecodeReturn = Result<NamedPipeWireFrame, NamedPipeIpcError>;

/// Function-pointer signature for [`super::decode_untrusted_named_pipe_wire_frame`].
pub type DecodeNamedPipeWireFrameFn = fn(
    &DecodeNamedPipeWireFrameDeps,
    DecodeNamedPipeWireFrameParams,
    &[u8],
) -> NamedPipeWireFrameDecodeReturn;

/// Parameters for daemon-owned `XA-02@v2` single-use presence nonce issuance via [`NamedPipeIpcAdapter::issue_presence_nonce`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedPipePresenceNonceIssueParams {
    /// Presence-required IPC operation bound to the issued nonce.
    pub operation: IpcOperationIdentifier,
    /// Non-zero `32`-byte `RO-04` correlation identifier.
    pub correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    /// Authenticated installing control principal bound to the confirmation prompt.
    pub principal: PrincipalId,
    /// Daemon-owned interactive confirmation surface permitted to confirm this nonce.
    pub allowed_surface: IpcPresenceConfirmationSurface,
    /// Per-run `StageIdempotencyKey` passed to inner [`entropy_port::call::call_entropy`].
    pub idempotency_key: StageIdempotencyKey,
    /// Clock-issued Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub issued_at_unix_millis: u64,
    /// Requested confirmation TTL in milliseconds within `MIN_PRESENCE_CONFIRMATION_TTL_MILLIS..=configured_presence_ttl_millis`.
    pub ttl_millis: u64,
}

/// Two-arm return type for [`NamedPipeIpcAdapter::issue_presence_nonce`].
pub type NamedPipePresenceNonceReturn = Result<SingleUsePresenceNonce, IpcError>;

/// Heap-allocated `Send` future returned by [`NamedPipeIpcAdapter::issue_presence_nonce`].
pub type NamedPipePresenceNonceFuture<'a> =
    Pin<Box<dyn Future<Output = NamedPipePresenceNonceReturn> + Send + 'a>>;

/// Closed consent-trace confirmation mode making partial `XA-02@v2` audit states unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NamedPipeConsentTraceMode {
    /// Authenticated control-principal mutation not requiring interactive `XA-02@v2` local presence.
    ControlPrincipalUnprotected,
    /// Daemon-owned interactive `XA-02@v2` local-presence confirmation pairing surface and consumed nonce digest.
    InteractiveLocalPresence {
        /// Daemon-owned interactive confirmation surface where the operator approved the call.
        confirmation_surface: IpcPresenceConfirmationSurface,
        /// `64`-byte `KMAC256` keyed digest of the consumed single-use presence nonce.
        nonce_digest: KeyedDigest,
    },
}

/// Chronological `consent_trace` audit entry recorded by [`NamedPipeIpcAdapter`] on consent-tracked mutations (`XA-02@v2`, `XA-09@v2`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NamedPipeConsentTraceRecord {
    /// Closed local IPC operation identifier recorded in `consent_trace`.
    pub operation: IpcOperationIdentifier,
    /// Non-zero `32`-byte `RO-04` correlation identifier bound to the request.
    pub correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    /// Authenticated installing control [`PrincipalId`].
    pub principal: PrincipalId,
    /// Closed confirmation mode (`ControlPrincipalUnprotected` or `InteractiveLocalPresence`).
    pub mode: NamedPipeConsentTraceMode,
    /// Caller-supplied deterministic Unix timestamp in milliseconds when the record was appended.
    pub recorded_at_unix_millis: u64,
    /// Confirmation flag (`true` on every committed consent-trace record).
    pub confirmed: bool,
}

/// Immutable point-in-time snapshot of cross-call runtime state held by [`NamedPipeIpcAdapter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedPipeAdapterLedgerSnapshot {
    /// Count of currently pending daemon-issued `XA-02@v2` presence nonces.
    pub pending_presence_nonce_count: usize,
    /// Set of consumed single-use `XA-02@v2` presence-nonce keyed digests preventing replay.
    pub consumed_presence_nonce_digests: BTreeSet<KeyedDigest>,
    /// Chronological audit trail of recorded `consent_trace` mutation records.
    pub recorded_consent_traces: Vec<NamedPipeConsentTraceRecord>,
    /// Total count of completed successful `IIpcPort::invoke` calls on this adapter.
    pub completed_call_count: u64,
}

/// Totally ordered map of memory-only `VerificationSecret` control auth tokens keyed by [`SecretFormDescriptor`].
pub type NamedPipeControlAuthTokenMap = BTreeMap<SecretFormDescriptor, SecretWrapper>;

/// Constructor parameters for [`NamedPipeIpcAdapter::try_new`] with form-descriptor-only `Debug` (`!Copy`, `Send + Sync + 'static`).
pub struct NamedPipeIpcAdapterConstructorParams {
    /// Admitted Windows named-pipe IPC settings product.
    pub settings: NamedPipeIpcSettings,
    /// Optional inner [`EntropyCallDeps`] (required iff `declaration.inner_entropy()` is `Required`).
    pub entropy_deps: Option<EntropyCallDeps>,
    /// Optional upstream [`EntropyDeclaration`] narrowed to the handle's `EntropyHandleScope` (required iff `Required`).
    pub entropy_declaration: Option<EntropyDeclaration>,
    /// Expected memory-only `VerificationSecret` control auth tokens keyed by [`SecretFormDescriptor`].
    pub control_auth_tokens: NamedPipeControlAuthTokenMap,
    /// Memory-only `VerificationSecret` `KMAC256` digest key for input fingerprinting and nonce digests.
    pub fingerprint_digest_key: SecretWrapper,
    /// Canonical outbound frame payload body returned on successful calls (`<= MAX_IPC_PAYLOAD_BODY_BYTES`).
    pub response_payload_body: Vec<u8>,
}

/// Distinct configuration-refusal and runtime-lock error for [`NamedPipeIpcAdapter`] (uniquely owned, secret-free, `Send + Sync + 'static`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NamedPipeIpcAdapterInitError {
    /// Static `adapter-ipc-named-pipe/declaration` projection or inner entropy handle-scope narrowing failed.
    Declaration(NamedPipeIpcDeclarationError),
    /// Local-presence escalation requires inner `entropy-port` collaborators, but `entropy_deps` or `entropy_declaration` was `None`.
    MissingInnerEntropyCollaborator,
    /// Handle does not enable local-presence escalation, yet `entropy_deps` or `entropy_declaration` was `Some(_)`.
    UnexpectedInnerEntropyCollaborator,
    /// Selected inner `entropy-port` member (`EntropyIdentifier::Os`) was absent from `entropy_deps.members`.
    EntropyMemberNotRegistered {
        /// Missing closed `entropy-port` member identifier.
        member_id: EntropyIdentifier,
    },
    /// `fingerprint_digest_key` carried a [`SecretMaterialKind`] other than `VerificationSecret`.
    InvalidFingerprintDigestKeyMaterial {
        /// Actual secret material kind supplied on `fingerprint_digest_key`.
        actual_kind: SecretMaterialKind,
    },
    /// `control_auth_tokens` contained a key form whose material kind or byte length violated control-token bounds.
    InvalidControlAuthTokenForm {
        /// Offending [`SecretFormDescriptor`] key in `control_auth_tokens`.
        form: SecretFormDescriptor,
    },
    /// `control_auth_tokens` mapped `key_form` to a [`SecretWrapper`] carrying a different form descriptor.
    ControlAuthTokenFormMismatch {
        /// Expected [`SecretFormDescriptor`] key in `control_auth_tokens`.
        key_form: SecretFormDescriptor,
        /// Actual [`SecretFormDescriptor`] carried by the mapped [`SecretWrapper`].
        wrapper_form: SecretFormDescriptor,
    },
    /// `declaration.member_declaration().accepted_principal_forms()` declared a `ControlPrincipalTokenFile` absent from `control_auth_tokens`.
    MissingDeclaredControlAuthToken {
        /// Lowest-ordered declared token [`SecretFormDescriptor`] missing from `control_auth_tokens`.
        expected_form: SecretFormDescriptor,
    },
    /// Configured `response_payload_body` exceeded `MAX_IPC_PAYLOAD_BODY_BYTES`.
    ResponsePayloadExceedsCeiling {
        /// Actual configured response payload byte length.
        actual_bytes: usize,
        /// Maximum permitted payload body ceiling (`1_048_430`).
        max_bytes: usize,
    },
    /// Internal runtime-state `std::sync::Mutex` was poisoned by a prior panic.
    RuntimeStateLockPoisoned,
}

/// Two-arm fallible constructor return type for [`NamedPipeIpcAdapter::try_new`].
pub type NamedPipeIpcAdapterReturn = Result<NamedPipeIpcAdapter, NamedPipeIpcAdapterInitError>;

/// Two-arm fallible ledger-snapshot return type for [`NamedPipeIpcAdapter::ledger_snapshot`].
pub type NamedPipeAdapterLedgerSnapshotReturn =
    Result<NamedPipeAdapterLedgerSnapshot, NamedPipeIpcAdapterInitError>;

/// Deterministic contract-scenario posture for `#[cfg(any(test, feature = "test-support"))]` adapter verification across Windows, macOS, and Linux.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NamedPipeContractScenario {
    /// Healthy local Windows named-pipe endpoint.
    Normal,
    /// Outside-fed inbound frame queue saturated at `max_inbound_queue_depth`.
    InboundQueueSaturated,
    /// Per-call process-boundary deadline elapsed prior to completion.
    DeadlineExceeded,
    /// Installing-user OS peer credential authentication rejected.
    PeerCredentialsRejected,
    /// Operator declined daemon-owned `XA-02@v2` interactive confirmation prompt.
    PresencePromptRejected,
    /// Local named-pipe transport failure prior to single-use commit.
    PreEffectTransportFault,
    /// Local named-pipe transport failure after custody or single-use commit.
    PostCustodyTransportFault,
    /// Remote SMB/network client rejected under `PIPE_REJECT_REMOTE_CLIENTS`.
    RemoteClientRejected,
    /// Existing squatted pipe instance detected under `FILE_FLAG_FIRST_PIPE_INSTANCE`.
    FirstInstanceSquattingDetected,
    /// Holder-permissioned user-only token-file access or ACL violation.
    TokenFileAccessViolation,
}

pub(super) struct NamedPipeInnerEntropyCollaborator {
    pub(super) deps: EntropyCallDeps,
    pub(super) scoped_declaration: EntropyDeclaration,
}

pub(super) struct NamedPipeAdapterRuntimeState {
    pub(super) pending_presence_nonces: BTreeMap<KeyedDigest, u64>,
    pub(super) consumed_presence_nonce_digests: BTreeSet<KeyedDigest>,
    pub(super) recorded_consent_traces: Vec<NamedPipeConsentTraceRecord>,
    pub(super) completed_call_count: u64,
}

/// Windows named-pipe `IIpcPort` process-boundary adapter (`!Clone`, `!Copy`, `Send + Sync + 'static`, manual secret-free `Debug`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, XA-02@v2, XA-04, XA-09@v2, BRANCH-ADAPTER-TRY-NEW-VALID-AND-DEBUG, BRANCH-ADAPTER-LEDGER-SNAPSHOT-POISONED-OR-VALID
/// // Contract: NamedPipeIpcAdapter::try_new validates settings, inner entropy wiring, and secret tokens, exposes \\.\pipe\<endpoint_label>, emits secret-free Debug, and starts with an empty ledger snapshot.
/// // Arrange: admitted AnyLocalCaller NamedPipeIpcSettings, a VerificationSecret fingerprint digest key, and NamedPipeIpcAdapterConstructorParams.
/// // Act: construct NamedPipeIpcAdapter via try_new, inspect pipe_endpoint_path(), declaration(), ledger_snapshot(), and Debug output.
/// // Assert: endpoint path matches \\.\pipe\<endpoint_label>, declaration binds NamedPipe, snapshot starts empty, and Debug omits raw secret key bytes.
/// use std::collections::BTreeMap;
/// use adapter_ipc_named_pipe::adapter::{
///     NamedPipeIpcAdapter, NamedPipeIpcAdapterConstructorParams,
/// };
/// use adapter_ipc_named_pipe::settings::{
///     AdmitNamedPipeIpcSettingsBytesDeps, AdmitNamedPipeIpcSettingsBytesParams,
///     DEFAULT_NAMED_PIPE_ENDPOINT_LABEL, admit_named_pipe_ipc_settings_bytes,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use ipc_port::declaration::IpcIdentifier;
///
/// // Arrange
/// let settings = admit_named_pipe_ipc_settings_bytes(
///     &AdmitNamedPipeIpcSettingsBytesDeps {},
///     AdmitNamedPipeIpcSettingsBytesParams {},
///     br#"{"schema_version":"v1","max_caller_authority_tier":"any_local_caller"}"#,
/// )?;
/// let fingerprint_digest_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::VerificationSecret {
///         declared_byte_length: 40,
///     },
///     secret_bytes: b"chaintorrent-ipc-call-fingerprint-key-01".to_vec(),
/// })?;
/// let params = NamedPipeIpcAdapterConstructorParams {
///     settings,
///     entropy_deps: None,
///     entropy_declaration: None,
///     control_auth_tokens: BTreeMap::new(),
///     fingerprint_digest_key,
///     response_payload_body: b"named-pipe-ok".to_vec(),
/// };
///
/// // Act
/// let adapter = NamedPipeIpcAdapter::try_new(params)?;
/// let path = adapter.pipe_endpoint_path().to_owned();
/// let member_id = adapter.declaration().member_id();
/// let snapshot = adapter.ledger_snapshot()?;
/// let debug_text = format!("{adapter:?}");
///
/// // Assert
/// assert_eq!(path, format!(r"\\.\pipe\{DEFAULT_NAMED_PIPE_ENDPOINT_LABEL}"));
/// assert_eq!(member_id, IpcIdentifier::NamedPipe);
/// assert_eq!(snapshot.pending_presence_nonce_count, 0);
/// assert_eq!(snapshot.completed_call_count, 0);
/// assert!(snapshot.consumed_presence_nonce_digests.is_empty());
/// assert!(snapshot.recorded_consent_traces.is_empty());
/// assert!(debug_text.contains("NamedPipeIpcAdapter"));
/// assert!(!debug_text.contains("chaintorrent-ipc-call-fingerprint-key-01"));
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct NamedPipeIpcAdapter {
    pub(super) settings: NamedPipeIpcSettings,
    pub(super) declaration: NamedPipeIpcDeclaration,
    pub(super) inner_entropy: Option<NamedPipeInnerEntropyCollaborator>,
    pub(super) control_auth_tokens: NamedPipeControlAuthTokenMap,
    pub(super) fingerprint_digest_key: SecretWrapper,
    pub(super) response_payload_body: Vec<u8>,
    pub(super) pipe_endpoint_path: String,
    pub(super) runtime_state: Mutex<NamedPipeAdapterRuntimeState>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) contract_scenario: NamedPipeContractScenario,
}
