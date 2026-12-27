//! `PaymasterSubmissionAdapter` constructor, secret-free `Debug`, read-only accessors, bounded retry loop, and `ISubmissionPort::invoke` dispatch for [`super`].

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use submission_port::declaration::{SubmissionMemberDeclaration, SubmissionOperationKind};
use submission_port::error::ValueRefusalRecoveryAction;
use submission_port::port::{
    ISubmissionPort, SubmissionInvocationEnvelope, SubmissionPortFuture, SubmissionPortParams,
    SubmissionPortPayload,
};
use tracing::Instrument;

use crate::declaration::{
    PaymasterDeclarationDeps, PaymasterDeclarationParams, PaymasterDeclarationPayload,
    declare_paymaster_submission_member,
};
use crate::error::{
    PaymasterErrorOutcome, PaymasterSubmissionError, PaymasterSubmissionErrorKind,
    PaymasterWireFaultKind, TypedPaymasterSubmissionErrorParams,
};
use crate::settings::PaymasterSubmissionSettings;

use super::inner_calls::wait_retry_backoff;
use super::interface::{
    DecodePaymasterWireResponseDeps, PaymasterSubmissionAdapter,
    PaymasterSubmissionAdapterConstructorReturn, PaymasterSubmissionAdapterDeps,
    PaymasterSubmissionAdapterParams, PaymasterWireResponse, PaymasterWireResponseParams,
};
use super::invoke_helpers::validate_inner_family_wiring;
use super::ledger::PaymasterLiabilityAndNonceLedger;
use super::telemetry::{emit_deadline_elapsed_event, emit_retry_backoff_event};
use super::tls_transport::{
    WireExchangeFailure, build_tls_client_and_server_name, execute_wire_exchange,
};
use super::wire_decode::decode_paymaster_wire_response;

impl fmt::Debug for PaymasterSubmissionAdapterDeps {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PaymasterSubmissionAdapterDeps")
            .field("clock", &self.clock)
            .field("idempotency_store", &self.idempotency_store)
            .field("signature", &self.signature)
            .field("chain_forms", &self.chain_forms)
            .field("chain", &self.chain)
            .finish()
    }
}

impl fmt::Debug for PaymasterSubmissionAdapter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PaymasterSubmissionAdapter")
            .field("declaration", &self.declaration)
            .field("endpoint_host", &self.settings.endpoint_url().host())
            .field("endpoint_port", &self.settings.endpoint_url().port())
            .finish()
    }
}

impl PaymasterSubmissionAdapter {
    /// Constructs a validated `0-RTT`-rejecting `XA-11@v2` `rustls` TLS 1.3 sponsored paymaster submission adapter (`RO-01@v3`, `RO-02@v2`, `LC-10`, `LC-13@v3`, `LC07@v3`, `XA-11@v2`, `X33@v3`).
    pub fn try_new(
        deps: PaymasterSubmissionAdapterDeps,
        params: PaymasterSubmissionAdapterParams,
    ) -> PaymasterSubmissionAdapterConstructorReturn {
        let declaration = declare_paymaster_submission_member(
            &PaymasterDeclarationDeps {},
            PaymasterDeclarationParams {
                finality_mode: params.finality_mode,
            },
            PaymasterDeclarationPayload {
                settings: &params.settings,
            },
        )
        .map_err(|decl_err| {
            PaymasterSubmissionError::from_typed(TypedPaymasterSubmissionErrorParams {
                operation: SubmissionOperationKind::SubmitIntent,
                kind: PaymasterSubmissionErrorKind::Declaration(decl_err),
                outcome: PaymasterErrorOutcome::ValueRefusal {
                    recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                    unconsumed_signed_intent: None,
                },
            })
        })?;

        validate_inner_family_wiring(&params.settings, &params)?;

        let (tls_connector, server_name) = build_tls_client_and_server_name(
            params.settings.tls_profile(),
            params.settings.endpoint_url().host(),
        )?;

        Ok(Self {
            declaration,
            settings: params.settings,
            deps,
            clock_identifier: params.clock_identifier,
            clock_authority_scope: params.clock_authority_scope,
            idempotency_store_identifier: params.idempotency_store_identifier,
            idempotency_store_plan_params: params.idempotency_store_plan_params,
            signature_identifiers: params.signature_identifiers,
            chain_forms_identifiers: params.chain_forms_identifiers,
            chain_identifiers: params.chain_identifiers,
            chain_endpoint_ordinal: params.chain_endpoint_ordinal,
            tls_connector,
            server_name,
            ledger: Mutex::new(PaymasterLiabilityAndNonceLedger::new()),
            verifying_keys: BTreeMap::new(),
            #[cfg(test)]
            test_transport: None,
        })
    }

    /// Returns the validated static [`SubmissionMemberDeclaration`] for this adapter instance.
    #[must_use]
    pub const fn declaration(&self) -> &SubmissionMemberDeclaration {
        &self.declaration
    }

    /// Returns the validated pre-fold [`PaymasterSubmissionSettings`] bound to this adapter instance.
    #[must_use]
    pub const fn settings(&self) -> &PaymasterSubmissionSettings {
        &self.settings
    }

    #[cfg(test)]
    pub(super) fn with_test_transport(mut self, hook: super::interface::TestTransportFn) -> Self {
        self.test_transport = Some(hook);
        self
    }

    #[cfg(test)]
    pub(super) fn with_verifying_key(
        mut self,
        key_commitment: [u8; protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES],
        verifying_key: signature_port::declaration::VerifyingKeyProduct,
    ) -> Self {
        self.verifying_keys.insert(key_commitment, verifying_key);
        self
    }

    pub(super) async fn execute_with_retries(
        &self,
        stage_key: StageIdempotencyKey,
        operation: SubmissionOperationKind,
        chain_namespace: Caip2ChainNamespace,
        request_body: &[u8],
    ) -> Result<PaymasterWireResponse, WireExchangeFailure> {
        let mut attempt = 0_u8;
        loop {
            let tls_span = tracing::info_span!(
                target: "adapter_submission_paymaster::adapter",
                "adapter_submission_paymaster.tls_exchange",
                operation_kind = operation.name(),
                chain_namespace = chain_namespace.name(),
                attempt = attempt
            );
            let exchange_result = execute_wire_exchange(
                &self.tls_connector,
                &self.server_name,
                &self.settings,
                operation,
                chain_namespace,
                request_body,
                #[cfg(test)]
                self.test_transport.as_ref(),
            )
            .instrument(tls_span)
            .await;

            match exchange_result {
                Ok(raw_bytes) => {
                    let decoded = decode_paymaster_wire_response(
                        &DecodePaymasterWireResponseDeps {},
                        PaymasterWireResponseParams {
                            operation,
                            expected_chain_namespace: chain_namespace,
                            max_wire_response_bytes: self.settings.max_wire_response_bytes(),
                        },
                        &raw_bytes,
                    );
                    match decoded {
                        Ok(wire_resp) => return Ok(wire_resp),
                        Err(err) => {
                            let (fault, http_status, response_bytes) = match err.kind() {
                                PaymasterSubmissionErrorKind::WireTransport {
                                    fault,
                                    http_status,
                                    response_bytes,
                                } => (*fault, *http_status, *response_bytes),
                                PaymasterSubmissionErrorKind::Declaration(_)
                                | PaymasterSubmissionErrorKind::SponsorshipPolicy { .. }
                                | PaymasterSubmissionErrorKind::TlsChannelRejected { .. }
                                | PaymasterSubmissionErrorKind::Clock(_)
                                | PaymasterSubmissionErrorKind::IdempotencyStore(_)
                                | PaymasterSubmissionErrorKind::Signature(_)
                                | PaymasterSubmissionErrorKind::ChainForms(_)
                                | PaymasterSubmissionErrorKind::Chain(_) => (
                                    PaymasterWireFaultKind::MalformedWireFrame,
                                    None,
                                    Some(raw_bytes.len()),
                                ),
                            };
                            return Err(WireExchangeFailure {
                                fault,
                                http_status,
                                response_bytes,
                                after_broadcast: false,
                            });
                        }
                    }
                }
                Err(failure) => {
                    if failure.fault == PaymasterWireFaultKind::RequestTimedOut {
                        emit_deadline_elapsed_event();
                    }
                    let retryable = !failure.after_broadcast
                        && matches!(
                            failure.fault,
                            PaymasterWireFaultKind::ConnectionRefused
                                | PaymasterWireFaultKind::HttpStatusRejected
                        );
                    if retryable
                        && let Some(delay_ms) = self
                            .settings
                            .retry_backoff()
                            .backoff_delay_millis_for_attempt(attempt)
                    {
                        emit_retry_backoff_event(attempt, delay_ms);
                        wait_retry_backoff(self, stage_key, attempt).await;
                        attempt = attempt.saturating_add(1);
                        continue;
                    }
                    return Err(failure);
                }
            }
        }
    }
}

impl ISubmissionPort for PaymasterSubmissionAdapter {
    fn invoke<'a>(
        &'a self,
        params: SubmissionPortParams,
        payload: SubmissionPortPayload,
    ) -> SubmissionPortFuture<'a> {
        let invoke_span = tracing::info_span!(
            target: "adapter_submission_paymaster::adapter",
            "adapter_submission_paymaster.invoke",
            member_identifier = "paymaster",
            operation_kind = params.plan_params.operation_kind().name(),
            funding_mode = "sponsored",
            chain_namespace = params.plan_params.target_chain_id().namespace().name(),
            chain_endpoint_ordinal = self.chain_endpoint_ordinal.index(),
            idempotency_scope = payload.idempotency_key.scope_kind().name(),
            has_fencing_token = payload.fencing_token.is_some()
        );
        let exec_key = payload.idempotency_key;
        let stage_key = exec_key.into_stage_idempotency_key();
        let provided_fp = payload.input_fingerprint;
        let plan_params = params.plan_params;
        Box::pin(
            async move {
                match payload.envelope {
                    SubmissionInvocationEnvelope::Fresh(fresh) => {
                        self.handle_fresh_submit(plan_params, exec_key, provided_fp, fresh)
                            .await
                    }
                    SubmissionInvocationEnvelope::ResumeByKey(keyed) => {
                        self.handle_resume_by_key(plan_params, stage_key, provided_fp, keyed)
                            .await
                    }
                }
            }
            .instrument(invoke_span),
        )
    }
}
