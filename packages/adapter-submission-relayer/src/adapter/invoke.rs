//! [`RelayerSubmissionAdapter`] constructors, secret-free [`std::fmt::Debug`] implementations, and [`ISubmissionPort`] implementation.

use std::fmt;
use std::sync::Mutex;

use chain_port::declaration::ChainOperation;
use chain_port::error::{ChainError, ChainValidErrorParams, ChainValidFailureEnvelope};
use chain_port::ledger_views::ChainIdentifier;
use protocol_products::intent_and_voucher_forms::{Caip2ChainNamespace, SignedIntentProduct};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use submission_port::declaration::{
    SubmissionMemberDeclaration, SubmissionOperationKind, SubmissionPaymentClassForm,
};
use submission_port::error::{
    NonzeroPaidPaymentClassForm, PreEffectRecoveryAction, ValueRefusalRecoveryAction,
};
use submission_port::port::{
    ISubmissionPort, SubmissionInvocationEnvelope, SubmissionPortFuture, SubmissionPortParams,
    SubmissionPortPayload, SubmissionPortReturn,
};
use tracing::Instrument;

use crate::declaration::{
    RelayerDeclarationDeps, RelayerDeclarationParams, RelayerDeclarationPayload,
    declare_relayer_submission_member,
};
use crate::error::{
    RelayerSubmissionCause, RelayerSubmissionError, RelayerSubmissionErrorOutcome,
    RelayerSubmissionErrorParams,
};
use crate::settings::RelayerSubmissionSettings;

#[cfg(any(test, feature = "test-support"))]
use super::interface::IRelayerWireTransport;
use super::interface::{
    RelayerAccountingState, RelayerSubmissionAdapter, RelayerSubmissionAdapterConstructorParams,
    RelayerSubmissionAdapterInnerDeps, RelayerSubmissionAdapterTryNewReturn,
    RelayerTransportBackend,
};
use super::telemetry::{InvokeSpanFields, create_invoke_span, emit_error_outcome};

impl fmt::Debug for RelayerSubmissionAdapterInnerDeps {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RelayerSubmissionAdapterInnerDeps")
            .field("clock_identifier", &self.clock_identifier)
            .field("clock_authority_scope", &self.clock_authority_scope)
            .field("idempotency_store_deps", &self.idempotency_store_deps)
            .field("signature_deps", &self.signature_deps)
            .field("chain_forms_deps", &self.chain_forms_deps)
            .field("chain_targets", &self.chain_targets)
            .finish()
    }
}

impl fmt::Debug for RelayerSubmissionAdapterConstructorParams {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RelayerSubmissionAdapterConstructorParams")
            .field("endpoint_url", &self.settings.endpoint_url().as_str())
            .field(
                "tls_profile_form",
                &self.settings.tls_profile().form_descriptor(),
            )
            .field("finality_mode", &self.finality_mode)
            .field("inner_deps", &self.inner_deps)
            .finish()
    }
}

impl fmt::Debug for RelayerSubmissionAdapter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RelayerSubmissionAdapter")
            .field("declaration", &self.declaration)
            .field("endpoint_url", &self.settings.endpoint_url().as_str())
            .field(
                "tls_profile_form",
                &self.settings.tls_profile().form_descriptor(),
            )
            .finish()
    }
}

fn default_chain_id_for_namespace(ns: Caip2ChainNamespace) -> ChainIdentifier {
    match ns {
        Caip2ChainNamespace::Eip155 => ChainIdentifier::Base,
        Caip2ChainNamespace::ChainPq => ChainIdentifier::ChainPq,
    }
}

fn construct_adapter(
    params: RelayerSubmissionAdapterConstructorParams,
    transport: RelayerTransportBackend,
) -> RelayerSubmissionAdapterTryNewReturn {
    let declaration = declare_relayer_submission_member(
        &RelayerDeclarationDeps {},
        RelayerDeclarationParams {
            finality_mode: params.finality_mode,
        },
        RelayerDeclarationPayload {
            settings: &params.settings,
        },
    )
    .map_err(|decl_err| {
        RelayerSubmissionError::new(RelayerSubmissionErrorParams {
            operation: SubmissionOperationKind::SubmitIntent,
            stage_idempotency_key: None,
            cause: RelayerSubmissionCause::DeclarationMismatch(decl_err),
            outcome: RelayerSubmissionErrorOutcome::PreEffectFailure {
                recovery_action: PreEffectRecoveryAction::CorrectInputAndRetry,
                unconsumed_signed_intent: None,
            },
        })
    })?;

    for &ns in params.settings.accepted_chain_namespaces() {
        let missing = match params.inner_deps.chain_targets.get(&ns) {
            None => Some(default_chain_id_for_namespace(ns)),
            Some(binding) => {
                if params.inner_deps.chain_deps.has_chain(binding.identifier) {
                    None
                } else {
                    Some(binding.identifier)
                }
            }
        };
        if let Some(chain_id) = missing {
            let chain_err = ChainError::from_valid(ChainValidErrorParams {
                observation_context: None,
                envelope: ChainValidFailureEnvelope::UnselectedMember {
                    member: None,
                    operation: ChainOperation::CurrentSettlementReference,
                    identifier: chain_id,
                    recovered_input: None,
                },
            });
            return Err(RelayerSubmissionError::new(RelayerSubmissionErrorParams {
                operation: SubmissionOperationKind::SubmitIntent,
                stage_idempotency_key: None,
                cause: RelayerSubmissionCause::ChainPort {
                    operation: ChainOperation::CurrentSettlementReference,
                    source: Box::new(chain_err),
                },
                outcome: RelayerSubmissionErrorOutcome::PreEffectFailure {
                    recovery_action: PreEffectRecoveryAction::CorrectInputAndRetry,
                    unconsumed_signed_intent: None,
                },
            }));
        }
    }

    Ok(RelayerSubmissionAdapter {
        declaration,
        settings: params.settings,
        inner_deps: params.inner_deps,
        accounting: Mutex::new(RelayerAccountingState::new()),
        transport,
    })
}

impl RelayerSubmissionAdapter {
    /// Validates static declaration and inner `chain-port` target bindings, returning a live `XA-11@v2` TLS 1.3 [`RelayerSubmissionAdapter`].
    pub fn try_new(
        params: RelayerSubmissionAdapterConstructorParams,
    ) -> RelayerSubmissionAdapterTryNewReturn {
        construct_adapter(params, RelayerTransportBackend::LiveTls13)
    }

    /// Constructs a [`RelayerSubmissionAdapter`] backed by a deterministic in-process [`IRelayerWireTransport`] under `test-support`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn try_new_with_transport(
        params: RelayerSubmissionAdapterConstructorParams,
        transport: Box<dyn IRelayerWireTransport>,
    ) -> RelayerSubmissionAdapterTryNewReturn {
        construct_adapter(params, RelayerTransportBackend::Injected(transport))
    }

    /// Returns a read-only borrow of this adapter's validated [`SubmissionMemberDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &SubmissionMemberDeclaration {
        &self.declaration
    }

    /// Returns a read-only borrow of this adapter's validated [`RelayerSubmissionSettings`].
    #[must_use]
    pub const fn settings(&self) -> &RelayerSubmissionSettings {
        &self.settings
    }

    pub(super) fn enforces_settings_tls_pin(&self) -> bool {
        match &self.transport {
            RelayerTransportBackend::LiveTls13 => true,
            #[cfg(any(test, feature = "test-support"))]
            RelayerTransportBackend::Injected(injected) => injected.enforces_settings_tls_pin(),
        }
    }

    pub(super) fn finish_error(
        err: RelayerSubmissionError,
    ) -> submission_port::error::SubmissionError {
        emit_error_outcome(&err);
        err.into_submission_error()
    }

    async fn invoke_inner(
        &self,
        params: SubmissionPortParams,
        payload: SubmissionPortPayload,
    ) -> SubmissionPortReturn {
        let plan = params.plan_params;
        let operation = plan.operation_kind();
        let stage_key = payload.idempotency_key.into_stage_idempotency_key();
        let effective_deadline_millis = plan
            .deadline_millis()
            .min(self.settings.retry_backoff().request_deadline_millis());

        let extract_intent = |env: SubmissionInvocationEnvelope| -> Option<SignedIntentProduct> {
            match env {
                SubmissionInvocationEnvelope::Fresh(fresh) => Some(fresh.signed_intent),
                SubmissionInvocationEnvelope::ResumeByKey(_) => None,
            }
        };

        let nonzero_paid = match plan.payment_class() {
            SubmissionPaymentClassForm::ZeroPricedFreePath => None,
            SubmissionPaymentClassForm::NonzeroPaidNative => {
                Some(NonzeroPaidPaymentClassForm::Native)
            }
            SubmissionPaymentClassForm::NonzeroPaidContractAsset => {
                Some(NonzeroPaidPaymentClassForm::ContractAsset)
            }
            SubmissionPaymentClassForm::NonzeroPaidDigest => {
                Some(NonzeroPaidPaymentClassForm::Digest)
            }
        };
        if let Some(nonzero) = nonzero_paid {
            return Err(Self::finish_error(RelayerSubmissionError::new(
                RelayerSubmissionErrorParams {
                    operation,
                    stage_idempotency_key: Some(stage_key),
                    cause: RelayerSubmissionCause::NonzeroPaidIntentRefused {
                        payment_class: nonzero,
                    },
                    outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
                        recovery_action: ValueRefusalRecoveryAction::FundSelfFundedRoute,
                        unconsumed_signed_intent: extract_intent(payload.envelope),
                    },
                },
            )));
        }

        if plan.replay_keying_mode() != ReplayKeyingModeIdentifier::IntentCounter {
            return Err(Self::finish_error(RelayerSubmissionError::new(
                RelayerSubmissionErrorParams {
                    operation,
                    stage_idempotency_key: Some(stage_key),
                    cause: RelayerSubmissionCause::NonceReplayRejected {
                        replay_mode: plan.replay_keying_mode(),
                        chain_namespace: plan.target_chain_id().namespace(),
                        intent_nonce: None,
                    },
                    outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
                        recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                        unconsumed_signed_intent: extract_intent(payload.envelope),
                    },
                },
            )));
        }

        match payload.envelope {
            SubmissionInvocationEnvelope::Fresh(fresh) => {
                self.invoke_fresh(
                    &plan,
                    payload.idempotency_key,
                    fresh,
                    effective_deadline_millis,
                )
                .await
            }
            SubmissionInvocationEnvelope::ResumeByKey(keyed) => {
                self.invoke_resume_by_key(
                    &plan,
                    payload.idempotency_key,
                    keyed,
                    effective_deadline_millis,
                )
                .await
            }
        }
    }
}

impl ISubmissionPort for RelayerSubmissionAdapter {
    fn invoke<'a>(
        &'a self,
        params: SubmissionPortParams,
        payload: SubmissionPortPayload,
    ) -> SubmissionPortFuture<'a> {
        let envelope_kind = match &payload.envelope {
            SubmissionInvocationEnvelope::Fresh(_) => "fresh",
            SubmissionInvocationEnvelope::ResumeByKey(_) => "resume_by_key",
        };
        let span = create_invoke_span(&InvokeSpanFields {
            operation: params.plan_params.operation_kind(),
            finality_mode: params.plan_params.finality_mode(),
            chain_namespace: params.plan_params.target_chain_id().namespace(),
            payment_class: params.plan_params.payment_class(),
            stage_key_scope: payload.idempotency_key.scope_kind(),
            envelope_kind,
        });
        Box::pin(self.invoke_inner(params, payload).instrument(span))
    }
}
