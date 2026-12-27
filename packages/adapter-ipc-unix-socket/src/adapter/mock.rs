//! Reusable `test-support` owned-object `Overrides` and `build_*` builders, deterministic prompt/transport test harness re-exports, and malformed-wire-frame generator re-exports for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
use ipc_port::declaration::{
    IpcEndpointLabel, IpcEndpointLabelConstructorParamsOverrides, IpcFrameBoundFormDescriptor,
    IpcFrameDirection, IpcFrameEnvelopeView, IpcFrameEnvelopeViewOverrides, IpcIdentifier,
    IpcOperationIdentifier, IpcPresenceConfirmationSurface, IpcPrincipalAuthMechanism,
    build_ipc_endpoint_label, build_ipc_frame_envelope_view,
};
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdConstructorParamsOverrides, build_principal_id,
};

use super::interface::{
    DecodeUnixSocketWireFrameDeps, DecodeUnixSocketWireFrameParams, EncodeUnixSocketWireFrameDeps,
    EncodeUnixSocketWireFrameParams, EncodeUnixSocketWireFramePayload, IssuePresenceNonceParams,
    UnixSocketAdapterSnapshot, UnixSocketConsentTraceRecord, UnixSocketExchangeFinalizeRequest,
    UnixSocketPeerVerificationOutcome, UnixSocketPresencePromptRequest, UnixSocketTransportMode,
    UnixSocketWireExchangeRequest, UnixSocketWireExchangeResponse,
};

pub use super::mock_harnesses::{
    TestPromptBehavior, TestTransportBehavior, TestUnixSocketPresencePrompt,
    TestUnixSocketTransport,
};
pub use super::mock_proptest::{
    UnixSocketWireFrameRegressionCase, arb_malformed_unix_socket_wire_frame_bytes,
    unix_socket_wire_frame_regression_cases,
};

const DEFAULT_CORRELATION_BYTE: u8 = 0x41_u8;
const DEFAULT_NONCE_DIGEST_BYTE: u8 = 0x6B_u8;
const DEFAULT_ISSUED_AT_UNIX_MILLIS: u64 = 1_700_000_000_000_u64;
const DEFAULT_EXPIRES_AT_UNIX_MILLIS: u64 = 1_700_000_060_000_u64;

fn default_frame_bound() -> IpcFrameBoundFormDescriptor {
    IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: crate::settings::DEFAULT_MAX_INBOUND_FRAME_BYTES,
        max_outbound_frame_bytes: crate::settings::DEFAULT_MAX_OUTBOUND_FRAME_BYTES,
        max_inbound_queue_depth: crate::settings::DEFAULT_MAX_INBOUND_QUEUE_DEPTH,
    }
}

/// Optional field overrides for [`build_encode_unix_socket_wire_frame_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EncodeUnixSocketWireFrameDepsOverrides {}

/// Builds valid [`EncodeUnixSocketWireFrameDeps`].
#[must_use]
pub fn build_encode_unix_socket_wire_frame_deps(
    _overrides: EncodeUnixSocketWireFrameDepsOverrides,
) -> EncodeUnixSocketWireFrameDeps {
    EncodeUnixSocketWireFrameDeps {}
}

/// Optional field overrides for [`build_encode_unix_socket_wire_frame_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EncodeUnixSocketWireFrameParamsOverrides {
    /// Optional replacement pre-parse frame bound descriptor.
    pub frame_bound: Option<IpcFrameBoundFormDescriptor>,
}

/// Builds valid [`EncodeUnixSocketWireFrameParams`].
#[must_use]
pub fn build_encode_unix_socket_wire_frame_params(
    overrides: EncodeUnixSocketWireFrameParamsOverrides,
) -> EncodeUnixSocketWireFrameParams {
    EncodeUnixSocketWireFrameParams {
        frame_bound: overrides.frame_bound.unwrap_or_else(default_frame_bound),
    }
}

/// Optional field overrides for [`build_encode_unix_socket_wire_frame_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncodeUnixSocketWireFramePayloadOverrides {
    /// Optional replacement canonical frame envelope view.
    pub view: Option<IpcFrameEnvelopeView>,
}

/// Builds valid [`EncodeUnixSocketWireFramePayload`].
#[must_use]
pub fn build_encode_unix_socket_wire_frame_payload(
    overrides: EncodeUnixSocketWireFramePayloadOverrides,
) -> EncodeUnixSocketWireFramePayload {
    EncodeUnixSocketWireFramePayload {
        view: overrides.view.unwrap_or_else(|| {
            build_ipc_frame_envelope_view(IpcFrameEnvelopeViewOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_decode_unix_socket_wire_frame_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodeUnixSocketWireFrameDepsOverrides {}

/// Builds valid [`DecodeUnixSocketWireFrameDeps`].
#[must_use]
pub fn build_decode_unix_socket_wire_frame_deps(
    _overrides: DecodeUnixSocketWireFrameDepsOverrides,
) -> DecodeUnixSocketWireFrameDeps {
    DecodeUnixSocketWireFrameDeps {}
}

/// Optional field overrides for [`build_decode_unix_socket_wire_frame_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodeUnixSocketWireFrameParamsOverrides {
    /// Optional replacement expected frame direction.
    pub direction: Option<IpcFrameDirection>,
    /// Optional replacement pre-parse frame bound descriptor.
    pub frame_bound: Option<IpcFrameBoundFormDescriptor>,
}

/// Builds valid [`DecodeUnixSocketWireFrameParams`].
#[must_use]
pub fn build_decode_unix_socket_wire_frame_params(
    overrides: DecodeUnixSocketWireFrameParamsOverrides,
) -> DecodeUnixSocketWireFrameParams {
    DecodeUnixSocketWireFrameParams {
        direction: overrides.direction.unwrap_or(IpcFrameDirection::Inbound),
        frame_bound: overrides.frame_bound.unwrap_or_else(default_frame_bound),
    }
}

/// Optional field overrides for [`build_unix_socket_presence_prompt_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnixSocketPresencePromptRequestOverrides {
    /// Optional replacement presence-required operation.
    pub operation: Option<IpcOperationIdentifier>,
    /// Optional replacement correlation identifier.
    pub correlation_id: Option<[u8; CORRELATION_ID_BYTE_LENGTH]>,
    /// Optional replacement authenticated principal.
    pub principal: Option<PrincipalId>,
    /// Optional replacement daemon-owned confirmation surface.
    pub confirmation_surface: Option<IpcPresenceConfirmationSurface>,
    /// Optional replacement `KMAC256` nonce digest.
    pub nonce_digest: Option<KeyedDigest>,
    /// Optional replacement expiry timestamp in Unix milliseconds.
    pub expires_at_unix_millis: Option<u64>,
}

/// Builds valid [`UnixSocketPresencePromptRequest`].
#[must_use]
pub fn build_unix_socket_presence_prompt_request(
    overrides: UnixSocketPresencePromptRequestOverrides,
) -> UnixSocketPresencePromptRequest {
    UnixSocketPresencePromptRequest {
        operation: overrides
            .operation
            .unwrap_or(IpcOperationIdentifier::IdentityCreate),
        correlation_id: overrides
            .correlation_id
            .unwrap_or([DEFAULT_CORRELATION_BYTE; CORRELATION_ID_BYTE_LENGTH]),
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        confirmation_surface: overrides
            .confirmation_surface
            .unwrap_or(IpcPresenceConfirmationSurface::DaemonDesktopDialog),
        nonce_digest: overrides.nonce_digest.unwrap_or(KeyedDigest {
            bytes: [DEFAULT_NONCE_DIGEST_BYTE; KEYED_DIGEST_BYTE_LENGTH],
        }),
        expires_at_unix_millis: overrides
            .expires_at_unix_millis
            .unwrap_or(DEFAULT_EXPIRES_AT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_unix_socket_peer_verification_outcome`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnixSocketPeerVerificationOutcomeOverrides {
    /// Optional replacement authenticated peer principal.
    pub authenticated_principal: Option<Option<PrincipalId>>,
    /// Optional replacement OS peer-credential verification flag.
    pub peer_credentials_verified: Option<bool>,
}

/// Builds valid [`UnixSocketPeerVerificationOutcome`].
#[must_use]
pub fn build_unix_socket_peer_verification_outcome(
    overrides: UnixSocketPeerVerificationOutcomeOverrides,
) -> UnixSocketPeerVerificationOutcome {
    UnixSocketPeerVerificationOutcome {
        authenticated_principal: overrides.authenticated_principal.unwrap_or_else(|| {
            Some(build_principal_id(
                PrincipalIdConstructorParamsOverrides::default(),
            ))
        }),
        peer_credentials_verified: overrides.peer_credentials_verified.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_unix_socket_wire_exchange_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnixSocketWireExchangeRequestOverrides {
    /// Optional replacement validated endpoint label.
    pub endpoint_label: Option<IpcEndpointLabel>,
    /// Optional replacement frame bound descriptor.
    pub frame_bound: Option<IpcFrameBoundFormDescriptor>,
    /// Optional replacement control-principal auth mechanism.
    pub control_auth_mechanism: Option<IpcPrincipalAuthMechanism>,
    /// Optional replacement outbound wire bytes.
    pub outbound_wire_bytes: Option<Vec<u8>>,
}

/// Builds valid [`UnixSocketWireExchangeRequest`].
#[must_use]
pub fn build_unix_socket_wire_exchange_request(
    overrides: UnixSocketWireExchangeRequestOverrides,
) -> UnixSocketWireExchangeRequest {
    UnixSocketWireExchangeRequest {
        endpoint_label: overrides.endpoint_label.unwrap_or_else(|| {
            build_ipc_endpoint_label(IpcEndpointLabelConstructorParamsOverrides::default())
        }),
        frame_bound: overrides.frame_bound.unwrap_or_else(default_frame_bound),
        control_auth_mechanism: overrides
            .control_auth_mechanism
            .unwrap_or(IpcPrincipalAuthMechanism::OsPeerCredentials),
        outbound_wire_bytes: overrides
            .outbound_wire_bytes
            .unwrap_or_else(|| vec![0_u8, 0_u8, 0_u8, 1_u8, 0x01_u8]),
    }
}

/// Optional field overrides for [`build_unix_socket_wire_exchange_response`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnixSocketWireExchangeResponseOverrides {
    /// Optional replacement peer-verification outcome.
    pub peer_verification: Option<UnixSocketPeerVerificationOutcome>,
    /// Optional replacement response wire bytes.
    pub response_wire_bytes: Option<Vec<u8>>,
}

/// Builds valid [`UnixSocketWireExchangeResponse`].
#[must_use]
pub fn build_unix_socket_wire_exchange_response(
    overrides: UnixSocketWireExchangeResponseOverrides,
) -> UnixSocketWireExchangeResponse {
    UnixSocketWireExchangeResponse {
        peer_verification: overrides.peer_verification.unwrap_or_else(|| {
            build_unix_socket_peer_verification_outcome(
                UnixSocketPeerVerificationOutcomeOverrides::default(),
            )
        }),
        response_wire_bytes: overrides
            .response_wire_bytes
            .unwrap_or_else(|| vec![0_u8, 0_u8, 0_u8, 1_u8, 0x01_u8]),
    }
}

/// Optional field overrides for [`build_unix_socket_exchange_finalize_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnixSocketExchangeFinalizeRequestOverrides {
    /// Optional replacement validated endpoint label.
    pub endpoint_label: Option<IpcEndpointLabel>,
    /// Optional replacement correlation identifier.
    pub correlation_id: Option<[u8; CORRELATION_ID_BYTE_LENGTH]>,
    /// Optional replacement presence-committed flag.
    pub presence_committed: Option<bool>,
}

/// Builds valid [`UnixSocketExchangeFinalizeRequest`].
#[must_use]
pub fn build_unix_socket_exchange_finalize_request(
    overrides: UnixSocketExchangeFinalizeRequestOverrides,
) -> UnixSocketExchangeFinalizeRequest {
    UnixSocketExchangeFinalizeRequest {
        endpoint_label: overrides.endpoint_label.unwrap_or_else(|| {
            build_ipc_endpoint_label(IpcEndpointLabelConstructorParamsOverrides::default())
        }),
        correlation_id: overrides
            .correlation_id
            .unwrap_or([DEFAULT_CORRELATION_BYTE; CORRELATION_ID_BYTE_LENGTH]),
        presence_committed: overrides.presence_committed.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_issue_presence_nonce_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IssuePresenceNonceParamsOverrides {
    /// Optional replacement presence-required operation.
    pub operation: Option<IpcOperationIdentifier>,
    /// Optional replacement correlation identifier.
    pub correlation_id: Option<[u8; CORRELATION_ID_BYTE_LENGTH]>,
    /// Optional replacement installing control principal.
    pub principal: Option<PrincipalId>,
    /// Optional replacement daemon-owned confirmation surface.
    pub allowed_surface: Option<IpcPresenceConfirmationSurface>,
    /// Optional replacement stage idempotency key.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement Unix issue timestamp in milliseconds.
    pub issued_at_unix_millis: Option<u64>,
}

/// Builds valid [`IssuePresenceNonceParams`].
#[must_use]
pub fn build_issue_presence_nonce_params(
    overrides: IssuePresenceNonceParamsOverrides,
) -> IssuePresenceNonceParams {
    let correlation_id = overrides
        .correlation_id
        .unwrap_or([DEFAULT_CORRELATION_BYTE; CORRELATION_ID_BYTE_LENGTH]);
    let issued_at_unix_millis = overrides
        .issued_at_unix_millis
        .unwrap_or(DEFAULT_ISSUED_AT_UNIX_MILLIS);
    let idempotency_key = overrides.idempotency_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some(correlation_id),
            issued_at_unix_millis: Some(issued_at_unix_millis),
            ..Default::default()
        })
    });
    IssuePresenceNonceParams {
        operation: overrides
            .operation
            .unwrap_or(IpcOperationIdentifier::IdentityCreate),
        correlation_id,
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        allowed_surface: overrides
            .allowed_surface
            .unwrap_or(IpcPresenceConfirmationSurface::DaemonDesktopDialog),
        idempotency_key,
        issued_at_unix_millis,
    }
}

/// Optional field overrides for [`build_unix_socket_consent_trace_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnixSocketConsentTraceRecordOverrides {
    /// Optional replacement IPC operation identifier.
    pub operation: Option<IpcOperationIdentifier>,
    /// Optional replacement correlation identifier.
    pub correlation_id: Option<[u8; CORRELATION_ID_BYTE_LENGTH]>,
    /// Optional replacement authenticated principal.
    pub principal: Option<PrincipalId>,
    /// Optional replacement confirmation surface option.
    pub confirmation_surface: Option<Option<IpcPresenceConfirmationSurface>>,
    /// Optional replacement nonce digest option.
    pub nonce_digest: Option<Option<KeyedDigest>>,
    /// Optional replacement recorded timestamp in Unix milliseconds.
    pub recorded_at_unix_millis: Option<u64>,
    /// Optional replacement confirmed flag.
    pub confirmed: Option<bool>,
}

/// Builds valid [`UnixSocketConsentTraceRecord`].
#[must_use]
pub fn build_unix_socket_consent_trace_record(
    overrides: UnixSocketConsentTraceRecordOverrides,
) -> UnixSocketConsentTraceRecord {
    UnixSocketConsentTraceRecord {
        operation: overrides
            .operation
            .unwrap_or(IpcOperationIdentifier::IdentityCreate),
        correlation_id: overrides
            .correlation_id
            .unwrap_or([DEFAULT_CORRELATION_BYTE; CORRELATION_ID_BYTE_LENGTH]),
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        confirmation_surface: overrides
            .confirmation_surface
            .unwrap_or(Some(IpcPresenceConfirmationSurface::DaemonDesktopDialog)),
        nonce_digest: overrides.nonce_digest.unwrap_or(Some(KeyedDigest {
            bytes: [DEFAULT_NONCE_DIGEST_BYTE; KEYED_DIGEST_BYTE_LENGTH],
        })),
        recorded_at_unix_millis: overrides
            .recorded_at_unix_millis
            .unwrap_or(DEFAULT_ISSUED_AT_UNIX_MILLIS),
        confirmed: overrides.confirmed.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_unix_socket_adapter_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnixSocketAdapterSnapshotOverrides {
    /// Optional replacement `IpcIdentifier`.
    pub member_id: Option<IpcIdentifier>,
    /// Optional replacement transport mode.
    pub transport_mode: Option<UnixSocketTransportMode>,
    /// Optional replacement active connection count.
    pub active_connections: Option<u16>,
    /// Optional replacement inbound queue depth.
    pub inbound_queue_depth: Option<u16>,
    /// Optional replacement pending presence nonce count.
    pub pending_presence_nonce_count: Option<usize>,
    /// Optional replacement consumed presence nonce count.
    pub consumed_presence_nonce_count: Option<usize>,
    /// Optional replacement recorded consent traces.
    pub recorded_consent_traces: Option<Vec<UnixSocketConsentTraceRecord>>,
    /// Optional replacement completed call count.
    pub completed_call_count: Option<u64>,
}

/// Builds valid [`UnixSocketAdapterSnapshot`].
#[must_use]
pub fn build_unix_socket_adapter_snapshot(
    overrides: UnixSocketAdapterSnapshotOverrides,
) -> UnixSocketAdapterSnapshot {
    UnixSocketAdapterSnapshot {
        member_id: overrides.member_id.unwrap_or(IpcIdentifier::UnixSocket),
        transport_mode: overrides
            .transport_mode
            .unwrap_or(UnixSocketTransportMode::InjectedLocalExchange),
        active_connections: overrides.active_connections.unwrap_or(0),
        inbound_queue_depth: overrides.inbound_queue_depth.unwrap_or(0),
        pending_presence_nonce_count: overrides.pending_presence_nonce_count.unwrap_or(0),
        consumed_presence_nonce_count: overrides.consumed_presence_nonce_count.unwrap_or(0),
        recorded_consent_traces: overrides.recorded_consent_traces.unwrap_or_default(),
        completed_call_count: overrides.completed_call_count.unwrap_or(0),
    }
}
