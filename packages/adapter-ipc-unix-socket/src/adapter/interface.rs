//! Public constants, closed-set identifiers, wire-frame signature types, collaborator traits, and [`UnixSocketIpcAdapter`] types for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{CORRELATION_ID_BYTE_LENGTH, StageIdempotencyKey};
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretFormDescriptor, SecretWrapper};
use entropy_port::call::EntropyCallDeps;
use ipc_port::declaration::{
    IpcEndpointLabel, IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeView,
    IpcIdentifier, IpcOperationIdentifier, IpcPresenceConfirmationSurface,
    IpcPrincipalAuthMechanism, SingleUsePresenceNonce,
};
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::UnixSocketIpcDeclarationBundle;
use crate::error::UnixSocketIpcError;
use crate::settings::UnixSocketIpcSettings;

/// Fixed `tracing` target for every adapter span and event (`RO-04`, `RO-05@v2`).
pub const UNIX_SOCKET_ADAPTER_TRACING_TARGET: &str = "adapter_ipc_unix_socket::adapter";

/// Additive wire version byte carried in the leading positional slot of every canonical Unix socket wire frame (`XA-01@v2`).
pub const UNIX_SOCKET_WIRE_ENCODING_VERSION_V1: u8 = 1_u8;

/// Fixed positional `FieldFrameSchema` arity for canonical Unix socket wire frames (`6`).
pub const UNIX_SOCKET_WIRE_FRAME_FIELD_COUNT: usize = 6;

/// Hard retention ceiling on in-memory [`UnixSocketConsentTraceRecord`] snapshots (`4_096`, `XA-01@v2`).
pub const MAX_UNIX_SOCKET_CONSENT_TRACE_RECORDS: usize = 4_096;

/// Closed daemon-owned interactive `XA-02@v2` local-presence confirmation decision.
///
/// # Examples
///
/// ```
/// // Covers: XA-02@v2, BRANCH-ADAPTER-CLOSED-SET-ORDER-AND-NAME
/// // Contract: UnixSocketPromptDecision::ALL is strictly ascending and name()/Display emit canonical lowercase snake-case spellings.
/// // Arrange: iterate over UnixSocketPromptDecision::ALL.
/// // Act: collect name() and Display strings and check pairwise ordering.
/// // Assert: spellings equal ["approved", "declined"] and ALL is strictly ascending.
/// use adapter_ipc_unix_socket::adapter::UnixSocketPromptDecision;
///
/// // Arrange
/// let all = UnixSocketPromptDecision::ALL;
///
/// // Act
/// let names: Vec<&'static str> = all.iter().map(|v| v.name()).collect();
/// let displayed: Vec<String> = all.iter().map(ToString::to_string).collect();
///
/// // Assert
/// assert_eq!(names, vec!["approved", "declined"]);
/// assert_eq!(displayed, names);
/// assert!(all[0] < all[1]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnixSocketPromptDecision {
    /// Operator approved the interactive local-presence confirmation (`"approved"`).
    Approved,
    /// Operator declined the interactive local-presence confirmation (`"declined"`).
    Declined,
}

/// Closed transport mode identifier for secret-free diagnostics and telemetry.
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, RO-04, BRANCH-ADAPTER-CLOSED-SET-ORDER-AND-NAME
/// // Contract: UnixSocketTransportMode::ALL is strictly ascending and name()/Display emit canonical lowercase snake-case spellings.
/// // Arrange: iterate over UnixSocketTransportMode::ALL.
/// // Act: collect name() and Display strings and check pairwise ordering.
/// // Assert: spellings equal ["private_unix_domain_socket", "injected_local_exchange"] and ALL is strictly ascending.
/// use adapter_ipc_unix_socket::adapter::UnixSocketTransportMode;
///
/// // Arrange
/// let all = UnixSocketTransportMode::ALL;
///
/// // Act
/// let names: Vec<&'static str> = all.iter().map(|v| v.name()).collect();
/// let displayed: Vec<String> = all.iter().map(ToString::to_string).collect();
///
/// // Assert
/// assert_eq!(
///     names,
///     vec!["private_unix_domain_socket", "injected_local_exchange"]
/// );
/// assert_eq!(displayed, names);
/// assert!(all[0] < all[1]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnixSocketTransportMode {
    /// Live private POSIX `0o700`/`0o600` Unix domain socket transport (`"private_unix_domain_socket"`).
    PrivateUnixDomainSocket,
    /// Caller-injected deterministic local wire-exchange collaborator (`"injected_local_exchange"`).
    InjectedLocalExchange,
}

/// Fieldless collaborator slot for [`super::encode_unix_socket_wire_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeUnixSocketWireFrameDeps {}

/// Pre-parse frame-bound parameters for [`super::encode_unix_socket_wire_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeUnixSocketWireFrameParams {
    /// Admitted directional pre-parse frame size and queue-depth bound descriptor.
    pub frame_bound: IpcFrameBoundFormDescriptor,
}

/// Envelope payload encoded by [`super::encode_unix_socket_wire_frame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodeUnixSocketWireFramePayload {
    /// Canonical IPC frame envelope view to encode into length-prefixed `FieldFrameCodec` wire bytes.
    pub view: IpcFrameEnvelopeView,
}

/// Two-arm return type for [`super::encode_unix_socket_wire_frame`].
pub type EncodeUnixSocketWireFrameReturn = Result<Vec<u8>, UnixSocketIpcError>;

/// Standalone four-slot function-pointer signature for [`super::encode_unix_socket_wire_frame`].
pub type EncodeUnixSocketWireFrameFn = fn(
    &EncodeUnixSocketWireFrameDeps,
    EncodeUnixSocketWireFrameParams,
    EncodeUnixSocketWireFramePayload,
) -> EncodeUnixSocketWireFrameReturn;

/// Fieldless collaborator slot for [`super::decode_unix_socket_wire_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeUnixSocketWireFrameDeps {}

/// Expected direction and pre-parse frame-bound parameters for [`super::decode_unix_socket_wire_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeUnixSocketWireFrameParams {
    /// Expected directional slot (`Inbound` or `Outbound`) enforced before and after decoding.
    pub direction: IpcFrameDirection,
    /// Admitted pre-parse frame size and queue-depth bound descriptor.
    pub frame_bound: IpcFrameBoundFormDescriptor,
}

/// Two-arm return type for [`super::decode_unix_socket_wire_frame`].
pub type DecodeUnixSocketWireFrameReturn = Result<IpcFrameEnvelopeView, UnixSocketIpcError>;

/// Standalone four-slot function-pointer signature for [`super::decode_unix_socket_wire_frame`].
pub type DecodeUnixSocketWireFrameFn = fn(
    &DecodeUnixSocketWireFrameDeps,
    DecodeUnixSocketWireFrameParams,
    &[u8],
) -> DecodeUnixSocketWireFrameReturn;

/// Secret-free daemon-owned interactive `XA-02@v2` presence confirmation prompt request (zero raw nonce bytes).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixSocketPresencePromptRequest {
    /// Presence-required IPC operation awaiting operator confirmation.
    pub operation: IpcOperationIdentifier,
    /// Non-zero `32`-byte `RO-04` correlation identifier bound to the request.
    pub correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    /// Authenticated installing control principal.
    pub principal: PrincipalId,
    /// Daemon-owned interactive confirmation surface presenting the prompt.
    pub confirmation_surface: IpcPresenceConfirmationSurface,
    /// `64`-byte `KMAC256` keyed digest of the pending single-use presence nonce.
    pub nonce_digest: KeyedDigest,
    /// Nonce expiry Unix timestamp in milliseconds.
    pub expires_at_unix_millis: u64,
}

/// Two-arm outcome returned by [`IUnixSocketPresencePrompt::confirm_presence`].
pub type UnixSocketPresencePromptReturn = Result<UnixSocketPromptDecision, UnixSocketIpcError>;

/// Heap-allocated `Send` future returned by [`IUnixSocketPresencePrompt::confirm_presence`].
pub type UnixSocketPresencePromptFuture<'a> =
    Pin<Box<dyn Future<Output = UnixSocketPresencePromptReturn> + Send + 'a>>;

/// Dynamically dispatchable daemon-owned interactive `XA-02@v2` local-presence prompt collaborator (`Send + Sync`).
pub trait IUnixSocketPresencePrompt: Send + Sync {
    /// Prompts the local operator on a daemon-owned interactive surface and returns their decision.
    fn confirm_presence<'a>(
        &'a self,
        request: UnixSocketPresencePromptRequest,
    ) -> UnixSocketPresencePromptFuture<'a>;
}

/// Secret-free peer-credential verification summary returned by [`IUnixSocketTransport::exchange_frame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnixSocketPeerVerificationOutcome {
    /// Optional authenticated peer principal verified by the local transport.
    pub authenticated_principal: Option<PrincipalId>,
    /// `true` when OS peer credentials (`SO_PEERCRED` / `getpeereid`) verified the installing user.
    pub peer_credentials_verified: bool,
}

/// Bounded wire-exchange request dispatched to [`IUnixSocketTransport::exchange_frame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnixSocketWireExchangeRequest {
    /// Validated logical Unix domain socket endpoint label.
    pub endpoint_label: IpcEndpointLabel,
    /// Admitted pre-parse frame size and inbound queue-depth bound descriptor.
    pub frame_bound: IpcFrameBoundFormDescriptor,
    /// Active control-principal authentication mechanism.
    pub control_auth_mechanism: IpcPrincipalAuthMechanism,
    /// Length-prefixed canonical `FieldFrameCodec` outbound request wire bytes.
    pub outbound_wire_bytes: Vec<u8>,
}

/// Bounded wire-exchange response returned by [`IUnixSocketTransport::exchange_frame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnixSocketWireExchangeResponse {
    /// Peer-credential verification outcome observed on the local socket connection.
    pub peer_verification: UnixSocketPeerVerificationOutcome,
    /// Raw length-prefixed canonical `FieldFrameCodec` response wire bytes returned by the peer.
    pub response_wire_bytes: Vec<u8>,
}

/// Two-arm outcome returned by [`IUnixSocketTransport::exchange_frame`].
pub type UnixSocketWireExchangeReturn = Result<UnixSocketWireExchangeResponse, UnixSocketIpcError>;

/// Heap-allocated `Send` future returned by [`IUnixSocketTransport::exchange_frame`].
pub type UnixSocketWireExchangeFuture<'a> =
    Pin<Box<dyn Future<Output = UnixSocketWireExchangeReturn> + Send + 'a>>;

/// Post-commit exchange finalization request dispatched to [`IUnixSocketTransport::finalize_exchange`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnixSocketExchangeFinalizeRequest {
    /// Validated logical Unix domain socket endpoint label.
    pub endpoint_label: IpcEndpointLabel,
    /// Non-zero `32`-byte `RO-04` correlation identifier bound to the completed exchange.
    pub correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    /// `true` when interactive `XA-02@v2` single-use presence custody was committed for this call.
    pub presence_committed: bool,
}

/// Two-arm outcome returned by [`IUnixSocketTransport::finalize_exchange`].
pub type UnixSocketExchangeFinalizeReturn = Result<(), UnixSocketIpcError>;

/// Heap-allocated `Send` future returned by [`IUnixSocketTransport::finalize_exchange`].
pub type UnixSocketExchangeFinalizeFuture<'a> =
    Pin<Box<dyn Future<Output = UnixSocketExchangeFinalizeReturn> + Send + 'a>>;

/// Dynamically dispatchable private-handle-confining local Unix domain socket transport collaborator (`Send + Sync`).
pub trait IUnixSocketTransport: Send + Sync {
    /// Exchanges one length-prefixed canonical wire frame with the local peer and returns peer verification plus response bytes.
    fn exchange_frame<'a>(
        &'a self,
        request: UnixSocketWireExchangeRequest,
    ) -> UnixSocketWireExchangeFuture<'a>;

    /// Finalizes the exchange after custody/state commit so post-custody transport faults surface distinctly from pre-effect failures.
    fn finalize_exchange<'a>(
        &'a self,
        request: UnixSocketExchangeFinalizeRequest,
    ) -> UnixSocketExchangeFinalizeFuture<'a>;
}

/// Totally ordered map of memory-only `VerificationSecret` control authentication tokens keyed by [`SecretFormDescriptor`].
pub type UnixSocketControlAuthTokenMap = BTreeMap<SecretFormDescriptor, SecretWrapper>;

/// Shared dynamically dispatchable handle to [`IUnixSocketPresencePrompt`].
pub type SharedUnixSocketPresencePrompt = Arc<dyn IUnixSocketPresencePrompt>;

/// Shared dynamically dispatchable handle to [`IUnixSocketTransport`].
pub type SharedUnixSocketTransport = Arc<dyn IUnixSocketTransport>;

/// Constructor parameters for [`UnixSocketIpcAdapter::try_new`] with form-descriptor-only `Debug`.
pub struct UnixSocketIpcAdapterConstructorParams {
    /// Admitted pre-fold [`UnixSocketIpcSettings`] from [`crate::settings`].
    pub settings: UnixSocketIpcSettings,
    /// Sealed pre-fold [`UnixSocketIpcDeclarationBundle`] from [`crate::declaration`].
    pub declaration_bundle: UnixSocketIpcDeclarationBundle,
    /// Memory-only `VerificationSecret` `KMAC256` digest key for input fingerprinting and nonce digests.
    pub fingerprint_digest_key: SecretWrapper,
    /// Ordered map of memory-only `VerificationSecret` control authentication tokens.
    pub control_auth_tokens: UnixSocketControlAuthTokenMap,
    /// Optional inner `entropy-port` call collaborator (`Some` iff `PresenceNonceDraw`).
    pub entropy_deps: Option<EntropyCallDeps>,
    /// Optional daemon-owned interactive presence prompt collaborator (`Some` iff `PresenceNonceDraw`).
    pub presence_prompt: Option<SharedUnixSocketPresencePrompt>,
    /// Private-handle-confining local Unix socket transport collaborator.
    pub transport: SharedUnixSocketTransport,
}

/// Constructor parameters for [`UnixSocketIpcAdapter::try_new_live_unix_socket`] with form-descriptor-only `Debug`.
pub struct UnixSocketLiveAdapterConstructorParams {
    /// Admitted pre-fold [`UnixSocketIpcSettings`] from [`crate::settings`].
    pub settings: UnixSocketIpcSettings,
    /// Sealed pre-fold [`UnixSocketIpcDeclarationBundle`] from [`crate::declaration`].
    pub declaration_bundle: UnixSocketIpcDeclarationBundle,
    /// Private owner-only (`0o700`) runtime directory path hosting the `0o600` Unix domain socket inode.
    pub runtime_directory: PathBuf,
    /// Memory-only `VerificationSecret` `KMAC256` digest key for input fingerprinting and nonce digests.
    pub fingerprint_digest_key: SecretWrapper,
    /// Ordered map of memory-only `VerificationSecret` control authentication tokens.
    pub control_auth_tokens: UnixSocketControlAuthTokenMap,
    /// Optional inner `entropy-port` call collaborator (`Some` iff `PresenceNonceDraw`).
    pub entropy_deps: Option<EntropyCallDeps>,
    /// Optional daemon-owned interactive presence prompt collaborator (`Some` iff `PresenceNonceDraw`).
    pub presence_prompt: Option<SharedUnixSocketPresencePrompt>,
}

/// Input parameters for [`UnixSocketIpcAdapter::issue_presence_nonce`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuePresenceNonceParams {
    /// Presence-required IPC operation bound to the newly issued single-use nonce.
    pub operation: IpcOperationIdentifier,
    /// Non-zero `32`-byte `RO-04` correlation identifier.
    pub correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    /// Authenticated installing control principal.
    pub principal: PrincipalId,
    /// Admitted daemon-owned interactive confirmation surface.
    pub allowed_surface: IpcPresenceConfirmationSurface,
    /// Per-run [`StageIdempotencyKey`] forwarded to inner `entropy-port/call`.
    pub idempotency_key: StageIdempotencyKey,
    /// Caller-supplied clock-issued Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub issued_at_unix_millis: u64,
}

/// Two-arm return type for [`UnixSocketIpcAdapter::issue_presence_nonce`].
pub type IssuePresenceNonceReturn = Result<SingleUsePresenceNonce, UnixSocketIpcError>;

/// Heap-allocated `Send` future returned by [`UnixSocketIpcAdapter::issue_presence_nonce`].
pub type IssuePresenceNonceFuture<'a> =
    Pin<Box<dyn Future<Output = IssuePresenceNonceReturn> + Send + 'a>>;

/// Secret-free chronological `consent_trace` audit entry retained inside [`UnixSocketAdapterSnapshot`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixSocketConsentTraceRecord {
    /// Closed local IPC operation identifier recorded in `consent_trace`.
    pub operation: IpcOperationIdentifier,
    /// Non-zero `32`-byte `RO-04` correlation identifier bound to the request.
    pub correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    /// Authenticated installing control [`PrincipalId`].
    pub principal: PrincipalId,
    /// Optional daemon-owned interactive confirmation surface (`Some` iff presence-confirmed).
    pub confirmation_surface: Option<IpcPresenceConfirmationSurface>,
    /// Optional `64`-byte `KMAC256` keyed digest of the consumed single-use presence nonce (`Some` iff presence-confirmed).
    pub nonce_digest: Option<KeyedDigest>,
    /// Caller-supplied deterministic Unix timestamp in milliseconds when the record was appended.
    pub recorded_at_unix_millis: u64,
    /// Confirmation flag (`true` on every committed consent-trace record).
    pub confirmed: bool,
}

/// Secret-free immutable snapshot of bounded runtime state owned by [`UnixSocketIpcAdapter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnixSocketAdapterSnapshot {
    /// Fixed `ipc-port` member identifier (`IpcIdentifier::UnixSocket`).
    pub member_id: IpcIdentifier,
    /// Active transport mode (`PrivateUnixDomainSocket` or `InjectedLocalExchange`).
    pub transport_mode: UnixSocketTransportMode,
    /// Current count of active bounded local client connections.
    pub active_connections: u16,
    /// Current outside-fed inbound IPC frame queue depth.
    pub inbound_queue_depth: u16,
    /// Current count of pending daemon-issued single-use presence nonces.
    pub pending_presence_nonce_count: usize,
    /// Total count of consumed single-use presence nonce digests retained for replay prevention.
    pub consumed_presence_nonce_count: usize,
    /// Bounded chronological `consent_trace` audit trail (`<= MAX_UNIX_SOCKET_CONSENT_TRACE_RECORDS`).
    pub recorded_consent_traces: Vec<UnixSocketConsentTraceRecord>,
    /// Total count of completed successful `IIpcPort::invoke` calls.
    pub completed_call_count: u64,
}

/// Two-arm constructor return type for [`UnixSocketIpcAdapter`].
pub type UnixSocketIpcAdapterReturn = Result<UnixSocketIpcAdapter, UnixSocketIpcError>;

/// Two-arm snapshot return type for [`UnixSocketIpcAdapter::snapshot`].
pub type UnixSocketAdapterSnapshotReturn = Result<UnixSocketAdapterSnapshot, UnixSocketIpcError>;

pub(super) struct PendingPresenceNonceEntry {
    pub(super) expires_at_unix_millis: u64,
}

pub(super) struct UnixSocketAdapterState {
    pub(super) active_connections: u16,
    pub(super) inbound_queue_depth: u16,
    pub(super) pending_presence_nonces: BTreeMap<KeyedDigest, PendingPresenceNonceEntry>,
    pub(super) consumed_presence_nonce_digests: BTreeSet<KeyedDigest>,
    pub(super) recorded_consent_traces: Vec<UnixSocketConsentTraceRecord>,
    pub(super) completed_call_count: u64,
}

/// Dynamically dispatchable `Send + Sync` `IIpcPort` process-boundary adapter over private Unix domain sockets (`!Clone`, `!Copy`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, XA-02@v2, XA-04, XA-09@v2, RO-04, RO-05@v2, BRANCH-ADAPTER-TRY-NEW-VALID-SNAPSHOT-AND-DEBUG
/// // Contract: UnixSocketIpcAdapter::try_new initializes bounded zeroed runtime counters, exposes read-only accessors and snapshot(), and renders secret-free Debug metadata.
/// // Arrange: matching default UnixSocketIpcSettings, UnixSocketIpcDeclarationBundle, VerificationSecret digest key, entropy deps, prompt, and injected transport.
/// // Act: construct UnixSocketIpcAdapter via try_new, inspect transport_mode(), snapshot(), and Debug output.
/// // Assert: snapshot reports UnixSocket, InjectedLocalExchange, zero active connections/queue/pending/consumed nonces, and Debug omits raw digest key bytes.
/// # #[cfg(feature = "test-support")]
/// # fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use std::collections::BTreeMap;
/// use std::sync::Arc;
/// use adapter_ipc_unix_socket::adapter::{
///     TestUnixSocketPresencePrompt, TestUnixSocketTransport, UnixSocketIpcAdapter,
///     UnixSocketIpcAdapterConstructorParams, UnixSocketTransportMode,
/// };
/// use adapter_ipc_unix_socket::declaration::{
///     UnixSocketIpcDeclarationPayloadOverrides, build_unix_socket_ipc_declaration_bundle,
/// };
/// use adapter_ipc_unix_socket::error::UnixSocketIpcError;
/// use adapter_ipc_unix_socket::settings::{
///     UnixSocketIpcSettingsConstructorParamsOverrides, build_unix_socket_ipc_settings,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
/// };
/// use entropy_port::call::{EntropyCallDeps, EntropyMemberMap};
/// use entropy_port::declaration::EntropyIdentifier;
/// use entropy_port::port_substitute::{
///     EntropyPortSubstitute, EntropyPortSubstituteConstructorParamsOverrides,
///     build_entropy_port_substitute_constructor_params,
/// };
/// use ipc_port::declaration::IpcIdentifier;
///
/// // Arrange
/// let settings = build_unix_socket_ipc_settings(
///     UnixSocketIpcSettingsConstructorParamsOverrides::default(),
/// );
/// let declaration_bundle = build_unix_socket_ipc_declaration_bundle(
///     UnixSocketIpcDeclarationPayloadOverrides {
///         settings: Some(settings.clone()),
///         ..Default::default()
///     },
/// );
/// let secret_marker = b"TEST_ADAPTER_FINGERPRINT_KEY_32B";
/// let digest_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
///     form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
///         declared_byte_length: secret_marker.len(),
///     }),
///     secret_bytes: Some(secret_marker.to_vec()),
/// });
/// let entropy_sub = EntropyPortSubstitute::try_new(
///     build_entropy_port_substitute_constructor_params(
///         EntropyPortSubstituteConstructorParamsOverrides::default(),
///     ),
/// )?;
/// let mut entropy_members = EntropyMemberMap::new();
/// entropy_members.insert(EntropyIdentifier::Os, Arc::new(entropy_sub));
/// let adapter = UnixSocketIpcAdapter::try_new(UnixSocketIpcAdapterConstructorParams {
///     settings,
///     declaration_bundle,
///     fingerprint_digest_key: digest_key,
///     control_auth_tokens: BTreeMap::new(),
///     entropy_deps: Some(EntropyCallDeps {
///         members: entropy_members,
///     }),
///     presence_prompt: Some(Arc::new(TestUnixSocketPresencePrompt::approved())),
///     transport: Arc::new(TestUnixSocketTransport::echo_ok(b"ok".to_vec())),
/// })?;
///
/// // Act
/// let mode = adapter.transport_mode();
/// let snap = adapter.snapshot()?;
/// let debug_text = format!("{adapter:?}");
///
/// // Assert
/// assert_eq!(mode, UnixSocketTransportMode::InjectedLocalExchange);
/// assert_eq!(snap.member_id, IpcIdentifier::UnixSocket);
/// assert_eq!(snap.transport_mode, UnixSocketTransportMode::InjectedLocalExchange);
/// assert_eq!(snap.active_connections, 0);
/// assert_eq!(snap.inbound_queue_depth, 0);
/// assert_eq!(snap.pending_presence_nonce_count, 0);
/// assert_eq!(snap.consumed_presence_nonce_count, 0);
/// assert_eq!(snap.completed_call_count, 0);
/// assert!(!debug_text.contains("TEST_ADAPTER_FINGERPRINT_KEY_32B"));
/// # Ok(())
/// # }
/// # #[cfg(feature = "test-support")]
/// # run()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct UnixSocketIpcAdapter {
    pub(super) settings: UnixSocketIpcSettings,
    pub(super) declaration_bundle: UnixSocketIpcDeclarationBundle,
    pub(super) transport_mode: UnixSocketTransportMode,
    pub(super) fingerprint_digest_key: SecretWrapper,
    pub(super) control_auth_tokens: UnixSocketControlAuthTokenMap,
    pub(super) entropy_deps: Option<EntropyCallDeps>,
    pub(super) presence_prompt: Option<SharedUnixSocketPresencePrompt>,
    pub(super) transport: SharedUnixSocketTransport,
    pub(super) state: Mutex<UnixSocketAdapterState>,
}
