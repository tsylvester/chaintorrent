//! Daemon-owned `XA-02@v2` `SingleUsePresenceNonce` issuance over holder-scoped `entropy-port/call` for [`super::UnixSocketIpcAdapter`].

use std::time::Duration;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, MIN_ISSUED_AT_UNIX_MILLIS,
};
use entropy_port::acceptance::{
    EntropyAcceptanceDeps, EntropyAcceptanceParams, EntropyAcceptancePayload, accept_entropy,
};
use entropy_port::call::{EntropyCallParams, call_entropy};
use entropy_port::declaration::{
    EncodeEntropyRequestParams, EntropyInput, EntropyInputForms, EntropyPlanParams,
    EntropyRequestProduct, EntropyRequestView,
};
use entropy_port::port::{EntropyInvocationEnvelope, EntropyPortPayload};
use ipc_port::declaration::{
    IpcDeclarationError, IpcPresenceNonceFormDescriptor, MAX_PRESENCE_NONCE_BYTES,
    MIN_PRESENCE_NONCE_BYTES, PresenceNonceKeyedDigestParams, PresenceNonceView,
    SingleUsePresenceNonce, SingleUsePresenceNonceConstructorParams,
};
use ipc_port::error::IpcUnconsumedInputs;
use tokio::time::timeout;
use zeroize::Zeroizing;

use crate::declaration::{
    UNIX_SOCKET_INNER_ENTROPY_IDENTIFIER, UNIX_SOCKET_IPC_IDENTIFIER,
    UnixSocketInnerEntropySelection,
};
use crate::error::{
    InnerEntropyErrorParams, UnixSocketIpcError, UnixSocketIpcErrorCause,
    UnixSocketIpcErrorConstructorParams, UnixSocketOperation, UnixSocketOsFailureKind,
    UnixSocketResourceCeiling,
};

use super::interface::{
    IssuePresenceNonceFuture, IssuePresenceNonceParams, PendingPresenceNonceEntry,
    UnixSocketIpcAdapter,
};
use super::telemetry::{
    SpanFuture, adapter_operation_span, emit_adapter_error_event, emit_issue_nonce_success_event,
    emit_setting_event, format_run_key, inner_entropy_call_span,
};

fn decl_err(err: IpcDeclarationError) -> UnixSocketIpcError {
    UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
        cause: UnixSocketIpcErrorCause::BoundaryDeclaration(err),
        unconsumed_inputs: IpcUnconsumedInputs::empty(),
    })
}

fn lock_closed_err() -> UnixSocketIpcError {
    UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
        cause: UnixSocketIpcErrorCause::OsTransport {
            operation: UnixSocketOperation::PresenceNonceGeneration,
            failure_kind: UnixSocketOsFailureKind::TransportClosed,
            deadline_millis: None,
        },
        unconsumed_inputs: IpcUnconsumedInputs::empty(),
    })
}

impl UnixSocketIpcAdapter {
    /// Issues a daemon-owned single-use `XA-02@v2` [`SingleUsePresenceNonce`] over the narrowed inner `entropy-port` handle.
    #[must_use]
    pub fn issue_presence_nonce<'a>(
        &'a self,
        params: IssuePresenceNonceParams,
    ) -> IssuePresenceNonceFuture<'a> {
        let run_key = format_run_key(&params.correlation_id);
        let endpoint_label = self.settings.endpoint_label().as_str().to_owned();
        let span = adapter_operation_span(
            &run_key,
            "presence.issue_nonce",
            UNIX_SOCKET_IPC_IDENTIFIER.name(),
            &endpoint_label,
        );
        let fut = Box::pin(async move {
            let result = self
                .issue_presence_nonce_inner(params, &run_key, &endpoint_label)
                .await;
            match &result {
                Ok(_) => emit_issue_nonce_success_event(),
                Err(error) => emit_adapter_error_event(error),
            }
            result
        });
        Box::pin(SpanFuture::new(span, fut))
    }

    async fn issue_presence_nonce_inner(
        &self,
        params: IssuePresenceNonceParams,
        run_key: &str,
        endpoint_label: &str,
    ) -> Result<SingleUsePresenceNonce, UnixSocketIpcError> {
        let UnixSocketInnerEntropySelection::PresenceNonceDraw {
            scoped_declaration,
            request_form,
            draw_form,
            ..
        } = *self.declaration_bundle.inner_entropy_selection()
        else {
            return Err(decl_err(
                IpcDeclarationError::OperationDoesNotRequireLocalPresence {
                    operation: params.operation,
                },
            ));
        };
        if !params.operation.requires_local_presence() {
            return Err(decl_err(
                IpcDeclarationError::OperationDoesNotRequireLocalPresence {
                    operation: params.operation,
                },
            ));
        }
        if !self
            .settings
            .allowed_operations()
            .contains(&params.operation)
        {
            return Err(decl_err(
                IpcDeclarationError::OperationExceedsAuthorityTier {
                    operation: params.operation,
                    required_tier: params.operation.required_authority_tier(),
                    actual_tier: self.settings.max_caller_authority_tier(),
                },
            ));
        }
        if !self
            .settings
            .required_presence_surfaces()
            .contains(&params.allowed_surface)
        {
            let expected = self
                .settings
                .required_presence_surfaces()
                .iter()
                .next()
                .copied()
                .unwrap_or(params.allowed_surface);
            return Err(decl_err(IpcDeclarationError::PresenceSurfaceMismatch {
                expected,
                actual: params.allowed_surface,
            }));
        }
        if params.correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
            return Err(decl_err(IpcDeclarationError::ZeroCorrelationId));
        }
        if params.issued_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(decl_err(IpcDeclarationError::ZeroTimestamp));
        }
        let Some(presence_ttl_millis) = self.settings.presence_ttl_millis() else {
            return Err(decl_err(
                IpcDeclarationError::MissingPresenceTtlForEscalation,
            ));
        };
        let Some(expires_at_unix_millis) = params
            .issued_at_unix_millis
            .checked_add(presence_ttl_millis)
        else {
            return Err(decl_err(IpcDeclarationError::ArithmeticOverflow));
        };
        let Some(max_pending) = self.settings.max_pending_presence_nonces() else {
            return Err(decl_err(
                IpcDeclarationError::MissingPresenceTtlForEscalation,
            ));
        };

        {
            let mut guard = self.state.lock().map_err(|_| lock_closed_err())?;
            guard
                .pending_presence_nonces
                .retain(|_, entry| entry.expires_at_unix_millis > params.issued_at_unix_millis);
            if guard.pending_presence_nonces.len() >= usize::from(max_pending) {
                drop(guard);
                emit_setting_event("max_pending_presence_nonces");
                return Err(UnixSocketIpcError::new(
                    UnixSocketIpcErrorConstructorParams {
                        cause: UnixSocketIpcErrorCause::ResourceCeilingReached {
                            ceiling_kind: UnixSocketResourceCeiling::PendingPresenceNonces,
                            limit: max_pending,
                        },
                        unconsumed_inputs: IpcUnconsumedInputs::empty(),
                    },
                ));
            }
        }

        let Some(ref entropy_deps) = self.entropy_deps else {
            return Err(UnixSocketIpcError::new(
                UnixSocketIpcErrorConstructorParams {
                    cause: UnixSocketIpcErrorCause::OsTransport {
                        operation: UnixSocketOperation::PresenceNonceGeneration,
                        failure_kind: UnixSocketOsFailureKind::EndpointUnavailable,
                        deadline_millis: None,
                    },
                    unconsumed_inputs: IpcUnconsumedInputs::empty(),
                },
            ));
        };
        let nonce_byte_length = draw_form.draw_byte_length();
        let plan_params = EntropyPlanParams {
            draw_byte_length: nonce_byte_length,
        };
        let _ = accept_entropy(
            &EntropyAcceptanceDeps,
            EntropyAcceptanceParams {
                declaration: scoped_declaration,
                plan_params,
            },
            EntropyAcceptancePayload {
                input_forms: EntropyInputForms {
                    request: request_form,
                },
            },
        )
        .map_err(|_| {
            decl_err(IpcDeclarationError::PresenceNonceLengthOutOfRange {
                declared_bytes: nonce_byte_length,
                min_bytes: MIN_PRESENCE_NONCE_BYTES,
                max_bytes: MAX_PRESENCE_NONCE_BYTES,
            })
        })?;

        let request_product = EntropyRequestProduct::encode(EncodeEntropyRequestParams {
            form_descriptor: request_form,
            view: EntropyRequestView {
                draw_byte_length: nonce_byte_length,
            },
        })
        .map_err(|_| {
            decl_err(IpcDeclarationError::PresenceNonceLengthOutOfRange {
                declared_bytes: nonce_byte_length,
                min_bytes: MIN_PRESENCE_NONCE_BYTES,
                max_bytes: MAX_PRESENCE_NONCE_BYTES,
            })
        })?;

        let deadline_millis = self.settings.request_deadline_millis();
        let child_span = inner_entropy_call_span(
            run_key,
            "presence.issue_nonce.entropy_draw",
            UNIX_SOCKET_INNER_ENTROPY_IDENTIFIER.name(),
            endpoint_label,
        );
        let entropy_call = call_entropy(
            entropy_deps,
            EntropyCallParams {
                identifier: UNIX_SOCKET_INNER_ENTROPY_IDENTIFIER,
                plan_params,
            },
            EntropyPortPayload {
                idempotency_key: params.idempotency_key,
                envelope: EntropyInvocationEnvelope::Fresh(EntropyInput {
                    request: request_product,
                }),
            },
        );
        let entropy_output = match timeout(
            Duration::from_millis(deadline_millis),
            SpanFuture::new(child_span, entropy_call),
        )
        .await
        {
            Ok(Ok(output)) => output,
            Ok(Err(entropy_error)) => {
                return Err(UnixSocketIpcError::from_inner_entropy(
                    InnerEntropyErrorParams {
                        inner_member_id: UNIX_SOCKET_INNER_ENTROPY_IDENTIFIER,
                        source: entropy_error,
                        unconsumed_inputs: IpcUnconsumedInputs::empty(),
                    },
                ));
            }
            Err(_) => {
                emit_setting_event("request_deadline_millis");
                return Err(UnixSocketIpcError::new(
                    UnixSocketIpcErrorConstructorParams {
                        cause: UnixSocketIpcErrorCause::OsTransport {
                            operation: UnixSocketOperation::PresenceNonceGeneration,
                            failure_kind: UnixSocketOsFailureKind::CallDeadlineExceeded,
                            deadline_millis: Some(deadline_millis),
                        },
                        unconsumed_inputs: IpcUnconsumedInputs::empty(),
                    },
                ));
            }
        };

        let draw_view = entropy_output
            .random_bytes
            .decode_receipt(draw_form)
            .map_err(|_| decl_err(IpcDeclarationError::ZeroPresenceNonce))?;
        let raw_nonce = Zeroizing::new(draw_view.random_bytes.expose_secret_bytes().to_vec());
        drop(draw_view);

        let nonce_form = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
            nonce_byte_length,
            max_ttl_millis: presence_ttl_millis,
            principal_form: params.principal.form_descriptor(),
            allowed_surface: params.allowed_surface,
        };
        let nonce = SingleUsePresenceNonce::try_new(SingleUsePresenceNonceConstructorParams {
            form_descriptor: nonce_form,
            view: PresenceNonceView {
                operation: params.operation,
                correlation_id: params.correlation_id,
                principal: params.principal,
                allowed_surface: params.allowed_surface,
                issued_at_unix_millis: params.issued_at_unix_millis,
                expires_at_unix_millis,
                nonce_bytes: raw_nonce.to_vec(),
            },
        })
        .map_err(decl_err)?;
        drop(raw_nonce);

        let nonce_digest = nonce
            .keyed_digest(PresenceNonceKeyedDigestParams {
                digest_key: self.fingerprint_digest_key.expose_secret_bytes(),
                context: &[],
            })
            .map_err(decl_err)?;

        {
            let mut guard = self.state.lock().map_err(|_| lock_closed_err())?;
            guard
                .pending_presence_nonces
                .retain(|_, entry| entry.expires_at_unix_millis > params.issued_at_unix_millis);
            if guard.pending_presence_nonces.len() >= usize::from(max_pending) {
                drop(guard);
                emit_setting_event("max_pending_presence_nonces");
                return Err(UnixSocketIpcError::new(
                    UnixSocketIpcErrorConstructorParams {
                        cause: UnixSocketIpcErrorCause::ResourceCeilingReached {
                            ceiling_kind: UnixSocketResourceCeiling::PendingPresenceNonces,
                            limit: max_pending,
                        },
                        unconsumed_inputs: IpcUnconsumedInputs::empty(),
                    },
                ));
            }
            let _ = guard.pending_presence_nonces.insert(
                nonce_digest,
                PendingPresenceNonceEntry {
                    expires_at_unix_millis,
                },
            );
        }

        Ok(nonce)
    }
}
