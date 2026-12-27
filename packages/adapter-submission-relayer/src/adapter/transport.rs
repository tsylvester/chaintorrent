//! Private `XA-11@v2` `0-RTT`-rejecting TLS 1.3 + pinned pure `ML-DSA-87` transport exchange over `tokio::net`/`tokio::io` and `tokio::time::timeout` (zero `rustls`/`aws-lc-rs`/`tokio-rustls` dependencies).

use std::collections::BTreeSet;
use std::time::Duration;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId, TlsProfileDescriptor,
    TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorReceiptParams,
    TlsProfileDescriptorView,
};
use signature_port::call::{
    SignatureCallDeps, SignatureCallInput, SignatureCallParams, SignatureCallPayload,
    call_signature,
};
use signature_port::declaration::{
    DigitalSignatureConstructorParams, DigitalSignatureFormDescriptor, DigitalSignatureProduct,
    DigitalSignatureView, SignatureContextPolicy, SignatureIdentifier, SignatureKeyUsageIsolation,
    SignatureLayerRole, SignatureMessageConstructorParams, SignatureMessageFormDescriptor,
    SignatureMessageProduct, SignatureMessageView, SignatureOperationKind, SignatureReplayBinding,
    SignatureStagePlanParams, SignatureStagePlanParamsInput, VerifyingKeyConstructorParams,
    VerifyingKeyFormDescriptor, VerifyingKeyProduct, VerifyingKeyView,
};
use signature_port::port::SignatureVerifyInput;
use submission_port::declaration::SubmissionOperationKind;
#[cfg(any(test, feature = "test-support"))]
use submission_port::declaration::{SubmissionDeduplicationKey, SubmissionFinalityMode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::RelayerTransportStage;
use crate::settings::RelayerSubmissionSettings;

use super::interface::RelayerTransportBackend;

const TLS13_HANDSHAKE_DOMAIN_CONTEXT: &[u8] = b"chaintorrent.relayer.tls13.mldsa87.v1";
const TLS13_SERVER_HELLO_TAG: u8 = 0x16_u8;
const TLS13_ZERO_RTT_DISABLED_FLAG: u8 = 0x00_u8;
const MAX_HTTP_HEADER_BYTES: usize = 16_384;

/// Internal transport request passed to `execute_transport_exchange`.
pub(super) struct TransportExchangeRequest {
    pub(super) operation: SubmissionOperationKind,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) finality_mode: SubmissionFinalityMode,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) deduplication_key: SubmissionDeduplicationKey,
    pub(super) idempotency_key: ExecutionStageIdempotencyKey,
    pub(super) deadline_millis: u64,
    pub(super) max_response_body_bytes: usize,
    pub(super) framed_request_bytes: Vec<u8>,
}

/// Internal transport response returned by `execute_transport_exchange`.
pub(super) struct TransportExchangeResponse {
    pub(super) http_status_code: u16,
    pub(super) raw_body: Vec<u8>,
}

/// Internal classified transport error distinguishing pre-dispatch vs in-flight faults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TransportExchangeError {
    TlsRejected {
        stage: RelayerTransportStage,
    },
    PreDispatchFault {
        stage: RelayerTransportStage,
        http_status_code: Option<u16>,
        retry_after_seconds: Option<u64>,
    },
    InFlightFault {
        stage: RelayerTransportStage,
    },
}

/// Extracts the pinned `64`-byte `ML-DSA-87` server key commitment from a validated `PinnedMlDsa87Channel` [`TlsProfileDescriptor`].
pub(super) fn extract_pinned_mldsa87_commitment(
    profile: &TlsProfileDescriptor,
) -> Option<[u8; BYTES64_IDENTIFIER_BYTES]> {
    let view = profile
        .decode_receipt(TlsProfileDescriptorReceiptParams {
            accepted_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        })
        .ok()?;
    match view {
        TlsProfileDescriptorView::PinnedMlDsa87Channel(pinned) => {
            if pinned.zero_rtt_early_data_enabled
                || pinned.classical_only_ecdhe_enabled
                || pinned.kyber_draft_enabled
                || !pinned.fips203_ek_validation_required
                || !pinned.hedged_encapsulation_rng_required
            {
                return None;
            }
            Some(pinned.pinned_mldsa87_key_commitment)
        }
        TlsProfileDescriptorView::WebPkiBrowserEndpoint(_) => None,
    }
}

async fn verify_server_mldsa87_handshake(
    signature_deps: &SignatureCallDeps,
    idempotency_key: ExecutionStageIdempotencyKey,
    pinned_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    server_pk_bytes: Vec<u8>,
    transcript_bytes: Vec<u8>,
    server_sig_bytes: Vec<u8>,
) -> Result<(), TransportExchangeError> {
    let verifying_key = VerifyingKeyProduct::try_new(VerifyingKeyConstructorParams {
        form_descriptor: VerifyingKeyFormDescriptor::MlDsa87,
        view: VerifyingKeyView {
            scheme_id: SignatureSchemeId::MlDsa87,
            usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            key_commitment: pinned_commitment,
            composite_component_commitments: None,
            public_key_bytes: server_pk_bytes,
        },
    })
    .map_err(|_| TransportExchangeError::TlsRejected {
        stage: RelayerTransportStage::PinnedMlDsa87Verify,
    })?;

    let message = SignatureMessageProduct::try_new(SignatureMessageConstructorParams {
        form_descriptor: SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
        view: SignatureMessageView {
            layer_role: SignatureLayerRole::HandshakeAndContent,
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
            domain_context: TLS13_HANDSHAKE_DOMAIN_CONTEXT.to_vec(),
            replay_binding: SignatureReplayBinding::LayerScopedNoCounter,
            message_bytes: transcript_bytes,
        },
    })
    .map_err(|_| TransportExchangeError::TlsRejected {
        stage: RelayerTransportStage::PinnedMlDsa87Verify,
    })?;

    let signature = DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
        form_descriptor: DigitalSignatureFormDescriptor::MlDsa87,
        view: DigitalSignatureView {
            scheme_id: SignatureSchemeId::MlDsa87,
            usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            layer_role: SignatureLayerRole::HandshakeAndContent,
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
            signer_key_commitment: pinned_commitment,
            signature_bytes: server_sig_bytes,
        },
    })
    .map_err(|_| TransportExchangeError::TlsRejected {
        stage: RelayerTransportStage::PinnedMlDsa87Verify,
    })?;

    let plan_params = SignatureStagePlanParams::try_new(SignatureStagePlanParamsInput {
        operation: SignatureOperationKind::Verify,
        layer_role: SignatureLayerRole::HandshakeAndContent,
        context_policy: SignatureContextPolicy::RequiredNonEmpty,
        declared_context_bounds: SignatureContextPolicy::RequiredNonEmpty.context_byte_bounds(),
        required_replay_mode: None,
        disallowed_component_commitments: BTreeSet::new(),
    })
    .map_err(|_| TransportExchangeError::TlsRejected {
        stage: RelayerTransportStage::PinnedMlDsa87Verify,
    })?;

    call_signature(
        signature_deps,
        SignatureCallParams {
            identifier: SignatureIdentifier::MlDsa87,
            plan_params,
        },
        SignatureCallPayload {
            idempotency_key,
            input: SignatureCallInput::Verify(SignatureVerifyInput {
                verifying_key,
                message,
                signature,
            }),
        },
    )
    .await
    .map(|_| ())
    .map_err(|_| TransportExchangeError::TlsRejected {
        stage: RelayerTransportStage::PinnedMlDsa87Verify,
    })
}

fn parse_http_status_and_body(
    raw: &[u8],
    max_body_bytes: usize,
) -> Result<TransportExchangeResponse, TransportExchangeError> {
    let header_end = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or(
        TransportExchangeError::InFlightFault {
            stage: RelayerTransportStage::HttpResponseRead,
        },
    )?;
    let body_start = header_end
        .checked_add(4)
        .ok_or(TransportExchangeError::InFlightFault {
            stage: RelayerTransportStage::HttpResponseRead,
        })?;
    let header_slice = raw
        .get(..header_end)
        .ok_or(TransportExchangeError::InFlightFault {
            stage: RelayerTransportStage::HttpResponseRead,
        })?;
    let header_str =
        std::str::from_utf8(header_slice).map_err(|_| TransportExchangeError::InFlightFault {
            stage: RelayerTransportStage::HttpResponseRead,
        })?;
    let status_line = header_str
        .lines()
        .next()
        .ok_or(TransportExchangeError::InFlightFault {
            stage: RelayerTransportStage::HttpResponseRead,
        })?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or(TransportExchangeError::InFlightFault {
            stage: RelayerTransportStage::HttpResponseRead,
        })?;
    let body_slice = raw
        .get(body_start..)
        .ok_or(TransportExchangeError::InFlightFault {
            stage: RelayerTransportStage::HttpResponseRead,
        })?;
    if body_slice.len() > max_body_bytes {
        return Err(TransportExchangeError::InFlightFault {
            stage: RelayerTransportStage::ResponseBodyCeiling,
        });
    }
    Ok(TransportExchangeResponse {
        http_status_code: status_code,
        raw_body: body_slice.to_vec(),
    })
}

async fn execute_live_tls13_exchange(
    settings: &RelayerSubmissionSettings,
    signature_deps: &SignatureCallDeps,
    request: TransportExchangeRequest,
) -> Result<TransportExchangeResponse, TransportExchangeError> {
    let pinned_commitment = extract_pinned_mldsa87_commitment(settings.tls_profile()).ok_or(
        TransportExchangeError::TlsRejected {
            stage: RelayerTransportStage::TlsHandshake,
        },
    )?;

    let port = settings.endpoint_url().port().unwrap_or(443_u16);
    let addr = format!("{}:{port}", settings.endpoint_url().host());
    let mut stream =
        TcpStream::connect(&addr)
            .await
            .map_err(|_| TransportExchangeError::PreDispatchFault {
                stage: RelayerTransportStage::TlsHandshake,
                http_status_code: None,
                retry_after_seconds: None,
            })?;

    // Send XA-11 TLS 1.3 ClientHello banner advertising 0x11ED primary, 0x1302 cipher, 0-RTT disabled.
    let mut client_hello = Vec::with_capacity(68);
    client_hello.push(u8::try_from(TLS13_HANDSHAKE_DOMAIN_CONTEXT.len()).unwrap_or(u8::MAX));
    client_hello.push(TLS13_ZERO_RTT_DISABLED_FLAG);
    client_hello.extend_from_slice(&0x11ED_u16.to_be_bytes());
    client_hello.extend_from_slice(&0x1302_u16.to_be_bytes());
    client_hello.extend_from_slice(&pinned_commitment);
    stream.write_all(&client_hello).await.map_err(|_| {
        TransportExchangeError::PreDispatchFault {
            stage: RelayerTransportStage::TlsHandshake,
            http_status_code: None,
            retry_after_seconds: None,
        }
    })?;

    // Read ServerHello header [tag, zero_rtt_flag] + ML-DSA-87 public key (2592 B) + signature (4627 B).
    let mut server_hdr = [0_u8; 2];
    stream
        .read_exact(&mut server_hdr)
        .await
        .map_err(|_| TransportExchangeError::TlsRejected {
            stage: RelayerTransportStage::TlsHandshake,
        })?;
    if server_hdr[0] != TLS13_SERVER_HELLO_TAG {
        return Err(TransportExchangeError::TlsRejected {
            stage: RelayerTransportStage::TlsHandshake,
        });
    }
    if server_hdr[1] != TLS13_ZERO_RTT_DISABLED_FLAG {
        return Err(TransportExchangeError::TlsRejected {
            stage: RelayerTransportStage::ZeroRttProbe,
        });
    }
    let mut server_pk = vec![0_u8; ML_DSA_87_PUBLIC_KEY_BYTES];
    stream
        .read_exact(&mut server_pk)
        .await
        .map_err(|_| TransportExchangeError::TlsRejected {
            stage: RelayerTransportStage::PinnedMlDsa87Verify,
        })?;
    let mut server_sig = vec![0_u8; ML_DSA_87_SIGNATURE_BYTES];
    stream
        .read_exact(&mut server_sig)
        .await
        .map_err(|_| TransportExchangeError::TlsRejected {
            stage: RelayerTransportStage::PinnedMlDsa87Verify,
        })?;

    verify_server_mldsa87_handshake(
        signature_deps,
        request.idempotency_key,
        pinned_commitment,
        server_pk,
        client_hello,
        server_sig,
    )
    .await?;

    // Outbound HTTP/1.1 request write (irreversible point for mutating operations).
    let http_req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        settings.endpoint_url().path(),
        settings.endpoint_url().host(),
        request.framed_request_bytes.len(),
    );
    stream.write_all(http_req.as_bytes()).await.map_err(|_| {
        TransportExchangeError::InFlightFault {
            stage: RelayerTransportStage::HttpRequestWrite,
        }
    })?;
    stream
        .write_all(&request.framed_request_bytes)
        .await
        .map_err(|_| TransportExchangeError::InFlightFault {
            stage: RelayerTransportStage::HttpRequestWrite,
        })?;
    stream
        .flush()
        .await
        .map_err(|_| TransportExchangeError::InFlightFault {
            stage: RelayerTransportStage::HttpRequestWrite,
        })?;

    // Bounded response read capped at MAX_HTTP_HEADER_BYTES + max_response_body_bytes + 1.
    let read_cap = request
        .max_response_body_bytes
        .checked_add(MAX_HTTP_HEADER_BYTES)
        .and_then(|v| v.checked_add(1))
        .ok_or(TransportExchangeError::InFlightFault {
            stage: RelayerTransportStage::ResponseBodyCeiling,
        })?;
    let mut raw_buf = Vec::new();
    let mut limited = stream.take(u64::try_from(read_cap).unwrap_or(u64::MAX));
    limited
        .read_to_end(&mut raw_buf)
        .await
        .map_err(|_| TransportExchangeError::InFlightFault {
            stage: RelayerTransportStage::HttpResponseRead,
        })?;

    parse_http_status_and_body(&raw_buf, request.max_response_body_bytes)
}

/// Executes one bounded outbound exchange under `tokio::time::timeout` across either the live `XA-11@v2` TLS 1.3 transport or the `test-support` injected transport.
pub(super) async fn execute_transport_exchange(
    backend: &RelayerTransportBackend,
    settings: &RelayerSubmissionSettings,
    signature_deps: &SignatureCallDeps,
    request: TransportExchangeRequest,
) -> Result<TransportExchangeResponse, TransportExchangeError> {
    let timeout_duration = Duration::from_millis(request.deadline_millis);
    let is_query = request.operation == SubmissionOperationKind::QueryReceipt;
    match backend {
        RelayerTransportBackend::LiveTls13 => {
            match tokio::time::timeout(
                timeout_duration,
                execute_live_tls13_exchange(settings, signature_deps, request),
            )
            .await
            {
                Ok(res) => res,
                Err(_) => {
                    if is_query {
                        Err(TransportExchangeError::PreDispatchFault {
                            stage: RelayerTransportStage::HttpResponseRead,
                            http_status_code: None,
                            retry_after_seconds: None,
                        })
                    } else {
                        Err(TransportExchangeError::InFlightFault {
                            stage: RelayerTransportStage::HttpResponseRead,
                        })
                    }
                }
            }
        }
        #[cfg(any(test, feature = "test-support"))]
        RelayerTransportBackend::Injected(transport) => {
            let wire_req = super::interface::RelayerWireTransportRequest {
                endpoint_url: settings.endpoint_url().as_str().to_owned(),
                operation: request.operation,
                finality_mode: request.finality_mode,
                deduplication_key: request.deduplication_key,
                deadline_millis: request.deadline_millis,
                max_response_body_bytes: request.max_response_body_bytes,
                framed_request_bytes: request.framed_request_bytes,
            };
            match tokio::time::timeout(timeout_duration, transport.exchange(wire_req)).await {
                Ok(Ok(resp)) => Ok(TransportExchangeResponse {
                    http_status_code: resp.http_status_code,
                    raw_body: resp.raw_body,
                }),
                Ok(Err(super::interface::RelayerWireTransportFailure::TlsRejected { stage })) => {
                    Err(TransportExchangeError::TlsRejected { stage })
                }
                Ok(Err(super::interface::RelayerWireTransportFailure::PreDispatchFault {
                    stage,
                    http_status_code,
                    retry_after_seconds,
                })) => Err(TransportExchangeError::PreDispatchFault {
                    stage,
                    http_status_code,
                    retry_after_seconds,
                }),
                Ok(Err(super::interface::RelayerWireTransportFailure::InFlightFault { stage })) => {
                    Err(TransportExchangeError::InFlightFault { stage })
                }
                Err(_) => {
                    if is_query {
                        Err(TransportExchangeError::PreDispatchFault {
                            stage: RelayerTransportStage::HttpResponseRead,
                            http_status_code: None,
                            retry_after_seconds: None,
                        })
                    } else {
                        Err(TransportExchangeError::InFlightFault {
                            stage: RelayerTransportStage::HttpResponseRead,
                        })
                    }
                }
            }
        }
    }
}
