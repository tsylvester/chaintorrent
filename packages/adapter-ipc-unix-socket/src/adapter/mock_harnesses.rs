//! Deterministic `test-support` [`IUnixSocketPresencePrompt`] and [`IUnixSocketTransport`] harnesses for [`super`].

use std::future::pending;

use ipc_port::declaration::{IpcFrameDirection, IpcFrameEnvelopeView};
use ipc_port::error::IpcUnconsumedInputs;

use crate::error::{
    UnixSocketIpcError, UnixSocketIpcErrorCause, UnixSocketIpcErrorConstructorParams,
    UnixSocketOperation, UnixSocketOsFailureKind,
};

use super::interface::{
    DecodeUnixSocketWireFrameDeps, DecodeUnixSocketWireFrameParams, EncodeUnixSocketWireFrameDeps,
    EncodeUnixSocketWireFrameParams, EncodeUnixSocketWireFramePayload, IUnixSocketPresencePrompt,
    IUnixSocketTransport, UnixSocketExchangeFinalizeFuture, UnixSocketExchangeFinalizeRequest,
    UnixSocketPeerVerificationOutcome, UnixSocketPresencePromptFuture,
    UnixSocketPresencePromptRequest, UnixSocketPromptDecision, UnixSocketWireExchangeFuture,
    UnixSocketWireExchangeRequest, UnixSocketWireExchangeResponse,
};
use super::{decode_unix_socket_wire_frame, encode_unix_socket_wire_frame};

/// Deterministic `test-support` [`IUnixSocketPresencePrompt`] behavior selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestPromptBehavior {
    /// Approves every confirmation prompt immediately.
    Approved,
    /// Declines every confirmation prompt immediately.
    Declined,
    /// Fails every confirmation prompt with `SocketIoFailed`.
    TransportError,
    /// Never resolves (used for deadline-expiry and cancel-safety verification).
    PendingForever,
}

/// Deterministic `test-support` [`IUnixSocketPresencePrompt`] harness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TestUnixSocketPresencePrompt {
    behavior: TestPromptBehavior,
}

impl TestUnixSocketPresencePrompt {
    /// Constructs a prompt harness with the explicit [`TestPromptBehavior`].
    #[must_use]
    pub const fn new(behavior: TestPromptBehavior) -> Self {
        Self { behavior }
    }

    /// Constructs a prompt harness returning [`UnixSocketPromptDecision::Approved`].
    #[must_use]
    pub const fn approved() -> Self {
        Self::new(TestPromptBehavior::Approved)
    }

    /// Constructs a prompt harness returning [`UnixSocketPromptDecision::Declined`].
    #[must_use]
    pub const fn declined() -> Self {
        Self::new(TestPromptBehavior::Declined)
    }
}

impl IUnixSocketPresencePrompt for TestUnixSocketPresencePrompt {
    fn confirm_presence<'a>(
        &'a self,
        _request: UnixSocketPresencePromptRequest,
    ) -> UnixSocketPresencePromptFuture<'a> {
        let behavior = self.behavior;
        Box::pin(async move {
            match behavior {
                TestPromptBehavior::Approved => Ok(UnixSocketPromptDecision::Approved),
                TestPromptBehavior::Declined => Ok(UnixSocketPromptDecision::Declined),
                TestPromptBehavior::TransportError => Err(UnixSocketIpcError::new(
                    UnixSocketIpcErrorConstructorParams {
                        cause: UnixSocketIpcErrorCause::OsTransport {
                            operation: UnixSocketOperation::FrameExchange,
                            failure_kind: UnixSocketOsFailureKind::SocketIoFailed,
                            deadline_millis: None,
                        },
                        unconsumed_inputs: IpcUnconsumedInputs::empty(),
                    },
                )),
                TestPromptBehavior::PendingForever => pending().await,
            }
        })
    }
}

/// Deterministic `test-support` [`IUnixSocketTransport`] behavior selector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TestTransportBehavior {
    /// Decodes the inbound wire frame and encodes an outbound echo frame carrying `response_body`.
    EchoOk {
        /// Opaque outbound response payload body bytes.
        response_body: Vec<u8>,
    },
    /// Echoes the frame while reporting `peer_credentials_verified == false`.
    PeerCredentialsRejected {
        /// Opaque outbound response payload body bytes.
        response_body: Vec<u8>,
    },
    /// Returns raw unvalidated response bytes from `exchange_frame`.
    RawResponse {
        /// Raw response bytes injected on the wire.
        raw_bytes: Vec<u8>,
    },
    /// Fails `exchange_frame` pre-effect with `OsTransport { failure_kind: EndpointUnavailable }`.
    PreEffectFault,
    /// Succeeds `exchange_frame` and fails `finalize_exchange` post-custody with `OsTransport { failure_kind: ConnectionClosedUnexpectedly }`.
    PostCustodyFault {
        /// Opaque outbound response payload body bytes.
        response_body: Vec<u8>,
    },
    /// Never resolves `exchange_frame` (used for deadline-expiry and cancel-safety verification).
    ExchangePendingForever,
    /// Succeeds `exchange_frame` and never resolves `finalize_exchange` (used for post-custody deadline verification).
    FinalizePendingForever {
        /// Opaque outbound response payload body bytes.
        response_body: Vec<u8>,
    },
}

/// Deterministic `test-support` [`IUnixSocketTransport`] harness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestUnixSocketTransport {
    behavior: TestTransportBehavior,
}

impl TestUnixSocketTransport {
    /// Constructs a transport harness with the explicit [`TestTransportBehavior`].
    #[must_use]
    pub const fn new(behavior: TestTransportBehavior) -> Self {
        Self { behavior }
    }

    /// Constructs a healthy echoing transport harness returning `response_body`.
    #[must_use]
    pub const fn echo_ok(response_body: Vec<u8>) -> Self {
        Self::new(TestTransportBehavior::EchoOk { response_body })
    }
}

fn encode_echo_response(
    request: &UnixSocketWireExchangeRequest,
    response_body: &[u8],
    peer_credentials_verified: bool,
) -> Result<UnixSocketWireExchangeResponse, UnixSocketIpcError> {
    let decoded = decode_unix_socket_wire_frame(
        &DecodeUnixSocketWireFrameDeps {},
        DecodeUnixSocketWireFrameParams {
            direction: IpcFrameDirection::Inbound,
            frame_bound: request.frame_bound,
        },
        &request.outbound_wire_bytes,
    )?;
    let response_wire_bytes = encode_unix_socket_wire_frame(
        &EncodeUnixSocketWireFrameDeps {},
        EncodeUnixSocketWireFrameParams {
            frame_bound: request.frame_bound,
        },
        EncodeUnixSocketWireFramePayload {
            view: IpcFrameEnvelopeView {
                direction: IpcFrameDirection::Outbound,
                operation: decoded.operation,
                correlation_id: decoded.correlation_id,
                idempotency_key: decoded.idempotency_key,
                payload_body: response_body.to_vec(),
            },
        },
    )?;
    Ok(UnixSocketWireExchangeResponse {
        peer_verification: UnixSocketPeerVerificationOutcome {
            authenticated_principal: None,
            peer_credentials_verified,
        },
        response_wire_bytes,
    })
}

impl IUnixSocketTransport for TestUnixSocketTransport {
    fn exchange_frame<'a>(
        &'a self,
        request: UnixSocketWireExchangeRequest,
    ) -> UnixSocketWireExchangeFuture<'a> {
        let behavior = self.behavior.clone();
        Box::pin(async move {
            match behavior {
                TestTransportBehavior::EchoOk { response_body }
                | TestTransportBehavior::PostCustodyFault { response_body }
                | TestTransportBehavior::FinalizePendingForever { response_body } => {
                    encode_echo_response(&request, &response_body, true)
                }
                TestTransportBehavior::PeerCredentialsRejected { response_body } => {
                    encode_echo_response(&request, &response_body, false)
                }
                TestTransportBehavior::RawResponse { raw_bytes } => {
                    Ok(UnixSocketWireExchangeResponse {
                        peer_verification: UnixSocketPeerVerificationOutcome {
                            authenticated_principal: None,
                            peer_credentials_verified: true,
                        },
                        response_wire_bytes: raw_bytes,
                    })
                }
                TestTransportBehavior::PreEffectFault => Err(UnixSocketIpcError::new(
                    UnixSocketIpcErrorConstructorParams {
                        cause: UnixSocketIpcErrorCause::OsTransport {
                            operation: UnixSocketOperation::FrameExchange,
                            failure_kind: UnixSocketOsFailureKind::EndpointUnavailable,
                            deadline_millis: None,
                        },
                        unconsumed_inputs: IpcUnconsumedInputs::empty(),
                    },
                )),
                TestTransportBehavior::ExchangePendingForever => pending().await,
            }
        })
    }

    fn finalize_exchange<'a>(
        &'a self,
        _request: UnixSocketExchangeFinalizeRequest,
    ) -> UnixSocketExchangeFinalizeFuture<'a> {
        let behavior = self.behavior.clone();
        Box::pin(async move {
            match behavior {
                TestTransportBehavior::PostCustodyFault { .. } => Err(UnixSocketIpcError::new(
                    UnixSocketIpcErrorConstructorParams {
                        cause: UnixSocketIpcErrorCause::OsTransport {
                            operation: UnixSocketOperation::FrameExchange,
                            failure_kind: UnixSocketOsFailureKind::ConnectionClosedUnexpectedly,
                            deadline_millis: None,
                        },
                        unconsumed_inputs: IpcUnconsumedInputs::empty(),
                    },
                )),
                TestTransportBehavior::FinalizePendingForever { .. } => pending().await,
                TestTransportBehavior::EchoOk { .. }
                | TestTransportBehavior::PeerCredentialsRejected { .. }
                | TestTransportBehavior::RawResponse { .. }
                | TestTransportBehavior::PreEffectFault
                | TestTransportBehavior::ExchangePendingForever => Ok(()),
            }
        })
    }
}
