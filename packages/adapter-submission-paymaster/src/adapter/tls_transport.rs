//! Private `0-RTT`-rejecting `XA-11@v2` `rustls` TLS 1.3 client construction and bounded HTTP/1.1-over-TLS exchange for [`super`].
//!
//! Zero `rustls`, `tokio-rustls`, or `rustls-pki-types` handles ever cross the public module boundary.

use std::sync::Arc;
use std::time::Duration;

use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::{TlsProfileDescriptor, TlsProfileDescriptorReceiptParams};
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use submission_port::declaration::SubmissionOperationKind;
use submission_port::error::PreEffectRecoveryAction;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::error::{
    PaymasterErrorOutcome, PaymasterSubmissionError, PaymasterSubmissionErrorKind,
    PaymasterWireFaultKind, TypedPaymasterSubmissionErrorParams,
};
use crate::settings::PaymasterSubmissionSettings;

#[cfg(test)]
use super::interface::TestTransportFn;

const HTTP_HEADER_OVERHEAD_BYTES: usize = 8_192;

/// Constructs a private `0-RTT`-rejecting `XA-11@v2` `rustls` TLS 1.3 [`TlsConnector`] and validated [`ServerName`] for `endpoint_host`.
pub(super) fn build_tls_client_and_server_name(
    tls_profile: &TlsProfileDescriptor,
    endpoint_host: &str,
) -> Result<(TlsConnector, ServerName<'static>), PaymasterSubmissionError> {
    let expected_profile_form = tls_profile.form_descriptor();
    let tls_err = |zero_rtt_detected: bool| {
        PaymasterSubmissionError::from_typed(TypedPaymasterSubmissionErrorParams {
            operation: SubmissionOperationKind::SubmitIntent,
            kind: PaymasterSubmissionErrorKind::TlsChannelRejected {
                expected_profile_form,
                zero_rtt_detected,
            },
            outcome: PaymasterErrorOutcome::PreEffectFailure {
                recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
                unconsumed_signed_intent: None,
            },
        })
    };

    if tls_profile
        .decode_receipt(TlsProfileDescriptorReceiptParams {
            accepted_form: expected_profile_form,
        })
        .is_err()
    {
        return Err(tls_err(false));
    }

    let trimmed_host = endpoint_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(endpoint_host);
    let server_name = ServerName::try_from(trimmed_host.to_owned()).map_err(|_| tls_err(false))?;

    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| tls_err(false))?;

    let mut config = builder
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    // Enforce XA-11@v2: 0-RTT early data strictly disabled.
    config.enable_early_data = false;

    Ok((TlsConnector::from(Arc::new(config)), server_name))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct WireExchangeFailure {
    pub(super) fault: PaymasterWireFaultKind,
    pub(super) http_status: Option<u16>,
    pub(super) response_bytes: Option<usize>,
    pub(super) after_broadcast: bool,
}

/// Executes one bounded outbound HTTPS TLS 1.3 POST exchange against the configured paymaster/bundler endpoint.
pub(super) async fn execute_wire_exchange(
    tls_connector: &TlsConnector,
    server_name: &ServerName<'static>,
    settings: &PaymasterSubmissionSettings,
    operation: SubmissionOperationKind,
    chain_namespace: Caip2ChainNamespace,
    request_body: &[u8],
    #[cfg(test)] test_transport: Option<&TestTransportFn>,
) -> Result<Vec<u8>, WireExchangeFailure> {
    #[cfg(test)]
    if let Some(hook) = test_transport {
        return hook(request_body, operation, chain_namespace).map_err(|fault| {
            let after_broadcast = matches!(
                fault,
                PaymasterWireFaultKind::AmbiguousBroadcastOutcome
                    | PaymasterWireFaultKind::RequestTimedOut
            );
            let http_status = if fault == PaymasterWireFaultKind::HttpStatusRejected {
                Some(503_u16)
            } else {
                None
            };
            WireExchangeFailure {
                fault,
                http_status,
                response_bytes: None,
                after_broadcast,
            }
        });
    }

    let _ = (operation, chain_namespace);
    let endpoint = settings.endpoint_url();
    let deadline = Duration::from_millis(settings.retry_backoff().call_deadline_millis());
    let max_body_bytes = settings.max_wire_response_bytes();
    let max_total_bytes = max_body_bytes.saturating_add(HTTP_HEADER_OVERHEAD_BYTES);

    let connect_addr = format!("{}:{}", endpoint.host(), endpoint.port());
    let tcp_stream = match tokio::time::timeout(deadline, TcpStream::connect(connect_addr)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) => {
            return Err(WireExchangeFailure {
                fault: PaymasterWireFaultKind::ConnectionRefused,
                http_status: None,
                response_bytes: None,
                after_broadcast: false,
            });
        }
        Err(_) => {
            return Err(WireExchangeFailure {
                fault: PaymasterWireFaultKind::RequestTimedOut,
                http_status: None,
                response_bytes: None,
                after_broadcast: false,
            });
        }
    };

    let mut tls_stream = match tokio::time::timeout(
        deadline,
        tls_connector.connect(server_name.clone(), tcp_stream),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) => {
            return Err(WireExchangeFailure {
                fault: PaymasterWireFaultKind::TlsHandshakeFailed,
                http_status: None,
                response_bytes: None,
                after_broadcast: false,
            });
        }
        Err(_) => {
            return Err(WireExchangeFailure {
                fault: PaymasterWireFaultKind::RequestTimedOut,
                http_status: None,
                response_bytes: None,
                after_broadcast: false,
            });
        }
    };

    // Fail closed if peer negotiated 0-RTT early data despite enable_early_data = false (XA-11@v2).
    if tls_stream.get_ref().1.is_early_data_accepted() {
        return Err(WireExchangeFailure {
            fault: PaymasterWireFaultKind::ZeroRttAttempted,
            http_status: None,
            response_bytes: None,
            after_broadcast: false,
        });
    }

    let request_path = if endpoint.path().is_empty() {
        "/"
    } else {
        endpoint.path()
    };
    let mut http_request = format!(
        "POST {request_path} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        endpoint.host(),
        endpoint.port(),
        request_body.len()
    )
    .into_bytes();
    http_request.extend_from_slice(request_body);

    if let Err(err) = tokio::time::timeout(deadline, tls_stream.write_all(&http_request)).await {
        let _ = err;
        return Err(WireExchangeFailure {
            fault: PaymasterWireFaultKind::RequestTimedOut,
            http_status: None,
            response_bytes: None,
            after_broadcast: true,
        });
    }
    if tls_stream.flush().await.is_err() {
        return Err(WireExchangeFailure {
            fault: PaymasterWireFaultKind::AmbiguousBroadcastOutcome,
            http_status: None,
            response_bytes: None,
            after_broadcast: true,
        });
    }

    let mut raw_response = Vec::new();
    let read_result = tokio::time::timeout(deadline, async {
        let mut buf = [0_u8; 4_096];
        loop {
            match tls_stream.read(&mut buf).await {
                Ok(0) => break Ok(()),
                Ok(n) => {
                    let next_len = raw_response.len().saturating_add(n);
                    if next_len > max_total_bytes {
                        break Err(WireExchangeFailure {
                            fault: PaymasterWireFaultKind::ResponseExceedsByteLimit,
                            http_status: None,
                            response_bytes: Some(next_len),
                            after_broadcast: true,
                        });
                    }
                    raw_response.extend_from_slice(&buf[..n]);
                }
                Err(_) => {
                    break Err(WireExchangeFailure {
                        fault: PaymasterWireFaultKind::AmbiguousBroadcastOutcome,
                        http_status: None,
                        response_bytes: Some(raw_response.len()),
                        after_broadcast: true,
                    });
                }
            }
        }
    })
    .await;

    match read_result {
        Ok(Ok(())) => {}
        Ok(Err(failure)) => return Err(failure),
        Err(_) => {
            return Err(WireExchangeFailure {
                fault: PaymasterWireFaultKind::RequestTimedOut,
                http_status: None,
                response_bytes: Some(raw_response.len()),
                after_broadcast: true,
            });
        }
    }

    parse_http_response_body(&raw_response, max_body_bytes)
}

fn parse_http_response_body(
    raw_response: &[u8],
    max_body_bytes: usize,
) -> Result<Vec<u8>, WireExchangeFailure> {
    let header_end = raw_response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or(WireExchangeFailure {
            fault: PaymasterWireFaultKind::MalformedWireFrame,
            http_status: None,
            response_bytes: Some(raw_response.len()),
            after_broadcast: true,
        })?;
    let header_bytes = &raw_response[..header_end];
    let body_start = header_end.saturating_add(4);
    let body = &raw_response[body_start..];
    if body.len() > max_body_bytes {
        return Err(WireExchangeFailure {
            fault: PaymasterWireFaultKind::ResponseExceedsByteLimit,
            http_status: None,
            response_bytes: Some(body.len()),
            after_broadcast: true,
        });
    }

    let status_line_end = header_bytes
        .windows(2)
        .position(|window| window == b"\r\n")
        .unwrap_or(header_bytes.len());
    let status_line =
        std::str::from_utf8(&header_bytes[..status_line_end]).map_err(|_| WireExchangeFailure {
            fault: PaymasterWireFaultKind::MalformedWireFrame,
            http_status: None,
            response_bytes: Some(raw_response.len()),
            after_broadcast: true,
        })?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|token| token.parse::<u16>().ok())
        .ok_or(WireExchangeFailure {
            fault: PaymasterWireFaultKind::MalformedWireFrame,
            http_status: None,
            response_bytes: Some(raw_response.len()),
            after_broadcast: true,
        })?;

    if !(200..300).contains(&status_code) {
        return Err(WireExchangeFailure {
            fault: PaymasterWireFaultKind::HttpStatusRejected,
            http_status: Some(status_code),
            response_bytes: Some(body.len()),
            after_broadcast: false,
        });
    }

    Ok(body.to_vec())
}
