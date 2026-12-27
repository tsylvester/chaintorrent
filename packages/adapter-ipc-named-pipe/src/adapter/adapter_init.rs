//! [`NamedPipeIpcAdapter`] construction, read-only accessors, synchronous `ledger_snapshot`, and daemon-owned `XA-02@v2` `issue_presence_nonce` implementation.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use boundary_wrappers::secret_wrapper::SecretMaterialKind;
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
    IpcControlPrincipalFormDescriptor, IpcDeclarationError, IpcIdentifier,
    IpcPresenceNonceFormDescriptor, MAX_CONTROL_AUTH_TOKEN_BYTES, MAX_IPC_PAYLOAD_BODY_BYTES,
    MIN_CONTROL_AUTH_TOKEN_BYTES, MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
    PresenceNonceKeyedDigestParams, PresenceNonceView, SingleUsePresenceNonce,
    SingleUsePresenceNonceConstructorParams,
};
use ipc_port::error::{
    IpcError, IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcUnconsumedInputs,
    PreEffectRefusalErrorParams,
};
use zeroize::Zeroize;

use crate::declaration::{
    BuildNamedPipeIpcDeclarationDeps, BuildNamedPipeIpcDeclarationParams,
    NamedPipeInnerEntropyRequirement, NamedPipeIpcDeclaration, build_named_pipe_ipc_declaration,
};
use crate::error::{NamedPipeInnerEntropyErrorParams, NamedPipeIpcError};
use crate::settings::NamedPipeIpcSettings;

#[cfg(any(test, feature = "test-support"))]
use super::interface::NamedPipeContractScenario;
use super::interface::{
    NAMED_PIPE_ADAPTER_TRACING_TARGET, NamedPipeAdapterLedgerSnapshot,
    NamedPipeAdapterLedgerSnapshotReturn, NamedPipeAdapterRuntimeState,
    NamedPipeInnerEntropyCollaborator, NamedPipeIpcAdapter, NamedPipeIpcAdapterConstructorParams,
    NamedPipeIpcAdapterInitError, NamedPipeIpcAdapterReturn, NamedPipePresenceNonceFuture,
    NamedPipePresenceNonceIssueParams, SETTING_MAX_PENDING_PRESENCE_NONCES,
};

fn nonce_refusal(detail: IpcLiveRefusalDetail) -> IpcError {
    IpcError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        disposition: IpcPreEffectDisposition::ValueRefusal,
        member_id: Some(IpcIdentifier::NamedPipe),
        refusal_detail: detail,
        unconsumed_inputs: IpcUnconsumedInputs::empty(),
    })
}

impl NamedPipeIpcAdapter {
    /// Validates settings, static declaration, least-authority inner `entropy-port` wiring, control auth tokens, and response payload ceiling to construct a [`NamedPipeIpcAdapter`] (`XA-01@v2`, `XA-02@v2`, `XA-09@v2`).
    pub fn try_new(params: NamedPipeIpcAdapterConstructorParams) -> NamedPipeIpcAdapterReturn {
        Self::try_new_internal(
            params,
            #[cfg(any(test, feature = "test-support"))]
            NamedPipeContractScenario::Normal,
        )
    }

    /// Constructs a [`NamedPipeIpcAdapter`] in an explicit deterministic [`NamedPipeContractScenario`] for cross-platform contract verification (`#[cfg(any(test, feature = "test-support"))]`).
    #[cfg(any(test, feature = "test-support"))]
    pub fn try_new_for_contract_scenario(
        params: NamedPipeIpcAdapterConstructorParams,
        scenario: NamedPipeContractScenario,
    ) -> NamedPipeIpcAdapterReturn {
        Self::try_new_internal(params, scenario)
    }

    fn try_new_internal(
        params: NamedPipeIpcAdapterConstructorParams,
        #[cfg(any(test, feature = "test-support"))] contract_scenario: NamedPipeContractScenario,
    ) -> NamedPipeIpcAdapterReturn {
        let declaration = build_named_pipe_ipc_declaration(
            &BuildNamedPipeIpcDeclarationDeps {},
            BuildNamedPipeIpcDeclarationParams {},
            &params.settings,
        )
        .map_err(NamedPipeIpcAdapterInitError::Declaration)?;

        let inner_entropy = match declaration.inner_entropy() {
            NamedPipeInnerEntropyRequirement::NotRequired => {
                if params.entropy_deps.is_some() || params.entropy_declaration.is_some() {
                    return Err(NamedPipeIpcAdapterInitError::UnexpectedInnerEntropyCollaborator);
                }
                None
            }
            NamedPipeInnerEntropyRequirement::Required(selection) => {
                let (Some(deps), Some(upstream_decl)) =
                    (params.entropy_deps, params.entropy_declaration)
                else {
                    return Err(NamedPipeIpcAdapterInitError::MissingInnerEntropyCollaborator);
                };
                let member_id = selection.entropy_member_id();
                if !deps.members.contains_key(&member_id) {
                    return Err(NamedPipeIpcAdapterInitError::EntropyMemberNotRegistered {
                        member_id,
                    });
                }
                let scoped_declaration = selection
                    .scope_entropy_declaration(&upstream_decl)
                    .map_err(NamedPipeIpcAdapterInitError::Declaration)?;
                Some(NamedPipeInnerEntropyCollaborator {
                    deps,
                    scoped_declaration,
                })
            }
        };

        let digest_key_kind = params
            .fingerprint_digest_key
            .form_descriptor()
            .material_kind();
        if digest_key_kind != SecretMaterialKind::VerificationSecret {
            return Err(
                NamedPipeIpcAdapterInitError::InvalidFingerprintDigestKeyMaterial {
                    actual_kind: digest_key_kind,
                },
            );
        }

        for (key_form, wrapper) in &params.control_auth_tokens {
            let len = key_form.declared_byte_length();
            if key_form.material_kind() != SecretMaterialKind::VerificationSecret
                || !(MIN_CONTROL_AUTH_TOKEN_BYTES..=MAX_CONTROL_AUTH_TOKEN_BYTES).contains(&len)
            {
                return Err(NamedPipeIpcAdapterInitError::InvalidControlAuthTokenForm {
                    form: *key_form,
                });
            }
            if wrapper.form_descriptor() != *key_form {
                return Err(NamedPipeIpcAdapterInitError::ControlAuthTokenFormMismatch {
                    key_form: *key_form,
                    wrapper_form: wrapper.form_descriptor(),
                });
            }
        }

        for principal_form in declaration.member_declaration().accepted_principal_forms() {
            if let IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
                token_secret_form,
                ..
            } = principal_form
                && !params.control_auth_tokens.contains_key(token_secret_form)
            {
                return Err(
                    NamedPipeIpcAdapterInitError::MissingDeclaredControlAuthToken {
                        expected_form: *token_secret_form,
                    },
                );
            }
        }

        if params.response_payload_body.len() > MAX_IPC_PAYLOAD_BODY_BYTES {
            return Err(
                NamedPipeIpcAdapterInitError::ResponsePayloadExceedsCeiling {
                    actual_bytes: params.response_payload_body.len(),
                    max_bytes: MAX_IPC_PAYLOAD_BODY_BYTES,
                },
            );
        }

        let pipe_endpoint_path = format!(
            "{}{}",
            params.settings.pipe_path_prefix(),
            params.settings.endpoint_label().as_str()
        );

        Ok(Self {
            settings: params.settings,
            declaration,
            inner_entropy,
            control_auth_tokens: params.control_auth_tokens,
            fingerprint_digest_key: params.fingerprint_digest_key,
            response_payload_body: params.response_payload_body,
            pipe_endpoint_path,
            runtime_state: Mutex::new(NamedPipeAdapterRuntimeState {
                pending_presence_nonces: BTreeMap::new(),
                consumed_presence_nonce_digests: BTreeSet::new(),
                recorded_consent_traces: Vec::new(),
                completed_call_count: 0_u64,
            }),
            #[cfg(any(test, feature = "test-support"))]
            contract_scenario,
        })
    }

    /// Borrows the admitted [`NamedPipeIpcSettings`].
    #[must_use]
    pub const fn settings(&self) -> &NamedPipeIpcSettings {
        &self.settings
    }

    /// Borrows the projected [`NamedPipeIpcDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &NamedPipeIpcDeclaration {
        &self.declaration
    }

    /// Borrows the derived local-only Windows named-pipe endpoint path (`\\.\pipe\<endpoint_label>`).
    #[must_use]
    pub fn pipe_endpoint_path(&self) -> &str {
        &self.pipe_endpoint_path
    }

    /// Returns a cloned point-in-time snapshot of runtime pending nonces, consumed digests, consent traces, and completed call count without panicking on lock poison.
    pub fn ledger_snapshot(&self) -> NamedPipeAdapterLedgerSnapshotReturn {
        let guard = self
            .runtime_state
            .lock()
            .map_err(|_| NamedPipeIpcAdapterInitError::RuntimeStateLockPoisoned)?;
        let snapshot = NamedPipeAdapterLedgerSnapshot {
            pending_presence_nonce_count: guard.pending_presence_nonces.len(),
            consumed_presence_nonce_digests: guard.consumed_presence_nonce_digests.clone(),
            recorded_consent_traces: guard.recorded_consent_traces.clone(),
            completed_call_count: guard.completed_call_count,
        };
        drop(guard);
        Ok(snapshot)
    }

    /// Issues a daemon-owned `XA-02@v2` single-use presence confirmation nonce exclusively through inner [`entropy_port::call`] (`EntropyIdentifier::Os`) scoped to the narrowed `EntropyDeclaration` (`XA-02@v2`, `RO-04`, `RO-05@v2`).
    pub fn issue_presence_nonce<'a>(
        &'a self,
        params: NamedPipePresenceNonceIssueParams,
    ) -> NamedPipePresenceNonceFuture<'a> {
        Box::pin(async move {
            let span = tracing::info_span!(
                target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
                "issue_presence_nonce",
                member_id = self.declaration.member_id().name(),
                endpoint_label = self.settings.endpoint_label().as_str(),
                operation = params.operation.name(),
                surface = params.allowed_surface.name(),
            );
            let _entered = span.enter();

            let (selection, entropy_collab) = match (
                self.declaration.inner_entropy(),
                self.inner_entropy.as_ref(),
            ) {
                (NamedPipeInnerEntropyRequirement::Required(sel), Some(collab)) => (sel, collab),
                _ => {
                    tracing::warn!(
                        target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
                        outcome = "refused",
                        disposition = "value_refusal",
                        reason = "presence_escalation_not_configured",
                        "issue_presence_nonce refused"
                    );
                    return Err(nonce_refusal(
                        IpcLiveRefusalDetail::PresenceConfirmationRequired {
                            operation: params.operation,
                        },
                    ));
                }
            };

            if !params.operation.requires_local_presence() {
                tracing::warn!(
                    target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
                    outcome = "refused",
                    disposition = "value_refusal",
                    reason = "operation_does_not_require_local_presence",
                    "issue_presence_nonce refused"
                );
                return Err(nonce_refusal(IpcLiveRefusalDetail::BoundaryDeclaration(
                    IpcDeclarationError::OperationDoesNotRequireLocalPresence {
                        operation: params.operation,
                    },
                )));
            }

            if !self
                .settings
                .required_presence_surfaces()
                .contains(&params.allowed_surface)
            {
                tracing::warn!(
                    target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
                    outcome = "refused",
                    disposition = "value_refusal",
                    reason = "surface_not_admitted",
                    "issue_presence_nonce refused"
                );
                return Err(nonce_refusal(
                    IpcLiveRefusalDetail::PresenceBindingMismatch {
                        operation: params.operation,
                    },
                ));
            }

            if params.issued_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
                tracing::warn!(
                    target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
                    outcome = "refused",
                    disposition = "value_refusal",
                    reason = "zero_timestamp",
                    "issue_presence_nonce refused"
                );
                return Err(nonce_refusal(IpcLiveRefusalDetail::BoundaryDeclaration(
                    IpcDeclarationError::ZeroTimestamp,
                )));
            }

            let Some(configured_ttl) = self.settings.presence_ttl_millis() else {
                return Err(nonce_refusal(
                    IpcLiveRefusalDetail::PresenceBindingMismatch {
                        operation: params.operation,
                    },
                ));
            };
            if !(MIN_PRESENCE_CONFIRMATION_TTL_MILLIS..=configured_ttl).contains(&params.ttl_millis)
            {
                tracing::warn!(
                    target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
                    outcome = "refused",
                    disposition = "value_refusal",
                    reason = "presence_ttl_out_of_range",
                    "issue_presence_nonce refused"
                );
                return Err(nonce_refusal(IpcLiveRefusalDetail::BoundaryDeclaration(
                    IpcDeclarationError::PresenceTtlOutOfRange {
                        ttl_millis: params.ttl_millis,
                        min_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
                        max_millis: configured_ttl,
                    },
                )));
            }

            let Some(expires_at_unix_millis) =
                params.issued_at_unix_millis.checked_add(params.ttl_millis)
            else {
                tracing::warn!(
                    target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
                    outcome = "refused",
                    disposition = "value_refusal",
                    reason = "arithmetic_overflow",
                    "issue_presence_nonce refused"
                );
                return Err(nonce_refusal(IpcLiveRefusalDetail::BoundaryDeclaration(
                    IpcDeclarationError::ArithmeticOverflow,
                )));
            };

            let max_pending = self.settings.max_pending_presence_nonces().unwrap_or(1_u16);
            {
                let Ok(guard) = self.runtime_state.lock() else {
                    return Err(nonce_refusal(IpcLiveRefusalDetail::LiveLeaseConflict));
                };
                if guard.pending_presence_nonces.len() >= usize::from(max_pending) {
                    drop(guard);
                    tracing::warn!(
                        target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
                        setting = SETTING_MAX_PENDING_PRESENCE_NONCES,
                        max_pending_presence_nonces = max_pending,
                        outcome = "refused",
                        disposition = "value_refusal",
                        "pending presence nonce cap reached"
                    );
                    return Err(nonce_refusal(IpcLiveRefusalDetail::InboundQueueSaturated {
                        max_queue_depth: max_pending,
                    }));
                }
            }

            let draw_width = selection.nonce_byte_length();
            let entropy_plan_params = EntropyPlanParams {
                draw_byte_length: draw_width,
            };
            let accepted_entropy = accept_entropy(
                &EntropyAcceptanceDeps,
                EntropyAcceptanceParams {
                    declaration: entropy_collab.scoped_declaration,
                    plan_params: entropy_plan_params,
                },
                EntropyAcceptancePayload {
                    input_forms: EntropyInputForms {
                        request: selection.request_form(),
                    },
                },
            )
            .map_err(|_| {
                nonce_refusal(IpcLiveRefusalDetail::PresenceBindingMismatch {
                    operation: params.operation,
                })
            })?;

            let entropy_request = EntropyRequestProduct::encode(EncodeEntropyRequestParams {
                form_descriptor: selection.request_form(),
                view: EntropyRequestView {
                    draw_byte_length: draw_width,
                },
            })
            .map_err(|_| {
                nonce_refusal(IpcLiveRefusalDetail::PresenceBindingMismatch {
                    operation: params.operation,
                })
            })?;

            // Drop tracing span guard before `.await` so no non-Send span enter guard crosses an await point.
            drop(_entered);

            let entropy_result = call_entropy(
                &entropy_collab.deps,
                EntropyCallParams {
                    identifier: selection.entropy_member_id(),
                    plan_params: entropy_plan_params,
                },
                EntropyPortPayload {
                    idempotency_key: params.idempotency_key,
                    envelope: EntropyInvocationEnvelope::Fresh(EntropyInput {
                        request: entropy_request,
                    }),
                },
            )
            .await;

            let _reentered = span.enter();
            let entropy_output = match entropy_result {
                Ok(output) => output,
                Err(entropy_error) => {
                    let pipe_err =
                        NamedPipeIpcError::from_inner_entropy(NamedPipeInnerEntropyErrorParams {
                            source: entropy_error,
                            unconsumed_inputs: IpcUnconsumedInputs::empty(),
                        });
                    tracing::error!(
                        target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
                        outcome = "error",
                        disposition = pipe_err.pre_effect_disposition().name(),
                        kind = pipe_err.kind().name(),
                        failed_capability = pipe_err.failed_capability().name(),
                        recovery_action = pipe_err.recovery_action().name(),
                        "inner entropy draw failed during issue_presence_nonce"
                    );
                    return Err(pipe_err.into_ipc_error());
                }
            };

            let draw_view = entropy_output
                .random_bytes
                .decode_receipt(accepted_entropy.random_bytes)
                .map_err(|_| {
                    nonce_refusal(IpcLiveRefusalDetail::PresenceBindingMismatch {
                        operation: params.operation,
                    })
                })?;

            let mut nonce_bytes = draw_view.random_bytes.expose_secret_bytes().to_vec();
            let nonce_form = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
                nonce_byte_length: draw_width,
                max_ttl_millis: configured_ttl,
                principal_form: params.principal.form_descriptor(),
                allowed_surface: params.allowed_surface,
            };
            let nonce_result =
                SingleUsePresenceNonce::try_new(SingleUsePresenceNonceConstructorParams {
                    form_descriptor: nonce_form,
                    view: PresenceNonceView {
                        operation: params.operation,
                        correlation_id: params.correlation_id,
                        principal: params.principal,
                        allowed_surface: params.allowed_surface,
                        issued_at_unix_millis: params.issued_at_unix_millis,
                        expires_at_unix_millis,
                        nonce_bytes: nonce_bytes.clone(),
                    },
                });
            nonce_bytes.zeroize();
            drop(draw_view);

            let nonce = nonce_result.map_err(|decl_err| {
                nonce_refusal(IpcLiveRefusalDetail::BoundaryDeclaration(decl_err))
            })?;
            let nonce_digest = nonce
                .keyed_digest(PresenceNonceKeyedDigestParams {
                    digest_key: self.fingerprint_digest_key.expose_secret_bytes(),
                    context: &[],
                })
                .map_err(|decl_err| {
                    nonce_refusal(IpcLiveRefusalDetail::BoundaryDeclaration(decl_err))
                })?;

            {
                let Ok(mut guard) = self.runtime_state.lock() else {
                    return Err(nonce_refusal(IpcLiveRefusalDetail::LiveLeaseConflict));
                };
                if guard.pending_presence_nonces.len() >= usize::from(max_pending) {
                    drop(guard);
                    tracing::warn!(
                        target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
                        setting = SETTING_MAX_PENDING_PRESENCE_NONCES,
                        max_pending_presence_nonces = max_pending,
                        outcome = "refused",
                        disposition = "value_refusal",
                        "pending presence nonce cap reached"
                    );
                    return Err(nonce_refusal(IpcLiveRefusalDetail::InboundQueueSaturated {
                        max_queue_depth: max_pending,
                    }));
                }
                let _ = guard
                    .pending_presence_nonces
                    .insert(nonce_digest, expires_at_unix_millis);
            }

            tracing::info!(
                target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
                outcome = "ok",
                "issue_presence_nonce succeeded"
            );
            Ok(nonce)
        })
    }
}
