//! Implementation of [`IIngestPort`] for [`super::InMemoryIngestPortSubstitute`] keeping all `Mutex` lock acquisition strictly synchronous ahead of constructing [`IngestCallFuture`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;

use crate::acceptance::{
    IngestAcceptanceDeps, IngestAcceptanceInputForms, IngestAcceptanceParams,
    IngestAcceptancePayload, IngestCompositionRefusal, IngestReceivedSlotForm,
    admit_ingest_composition,
};
use crate::declaration::{
    DecodeEscrowProvenanceParams, DecodeReleaseAttestationParams, DecodeUpstreamTarballParams,
    EscrowProvenanceView, IngestAttestationSchemePolicy, IngestDeclarationError, IngestInputSlot,
    MAX_INGEST_RETRY_BACKOFF_MILLIS, MIN_INGEST_RETRY_BACKOFF_MILLIS, ReleaseAttestationView,
    UpstreamTarballView,
};
use crate::error::{
    IngestBoundarySlot, IngestError, PreEffectMemberIngestErrorParams,
    RecoverableIngestRefusalDetail, SyntheticIngestMemberError,
};
use crate::port::{
    IIngestPort, IngestCallFuture, IngestInput, IngestInputFormDescriptor, IngestPortParams,
    IngestPortPayload, IngestPortReturn, PortValidationIntoIngestErrorParams,
    ValidateIngestInvocationParams,
};

use super::interface::{
    InMemoryIngestPortSubstitute, IngestSubstituteMutableState, IngestSubstituteServiceState,
};
use super::invoke_ops::{
    handle_attestation_query, handle_escrow_binding, handle_tarball_fetch, recoverable_error,
};
use super::substitute::lock_state;

const fn to_received_slot_form(form: IngestInputFormDescriptor) -> IngestReceivedSlotForm {
    match form {
        IngestInputFormDescriptor::TarballFetch(d) => IngestReceivedSlotForm::TarballFetch(d),
        IngestInputFormDescriptor::AttestationQuery(d) => {
            IngestReceivedSlotForm::AttestationQuery(d)
        }
        IngestInputFormDescriptor::EscrowBinding(d) => IngestReceivedSlotForm::EscrowBinding(d),
    }
}

fn map_composition_refusal_to_detail(
    refusal: IngestCompositionRefusal,
) -> RecoverableIngestRefusalDetail {
    match refusal {
        IngestCompositionRefusal::DisallowedIdempotencyScope { scope_kind } => {
            RecoverableIngestRefusalDetail::DisallowedIdempotencyScope { scope_kind }
        }
        IngestCompositionRefusal::InvalidUpstreamTlsProfileForm { actual_form } => {
            RecoverableIngestRefusalDetail::DisallowedTlsProfile { actual_form }
        }
        IngestCompositionRefusal::UnsupportedAttestationSchemePolicy { requested_policy } => {
            let scheme_id = match requested_policy {
                IngestAttestationSchemePolicy::EcdsaP256Only => SignatureSchemeId::EcdsaP256,
                IngestAttestationSchemePolicy::EcdsaP256OrP384 => SignatureSchemeId::EcdsaP384,
            };
            RecoverableIngestRefusalDetail::DisallowedAttestationScheme {
                policy: requested_policy,
                scheme_id,
            }
        }
        IngestCompositionRefusal::DisallowedAttestationSignatureScheme {
            scheme_policy,
            disallowed_scheme,
        } => RecoverableIngestRefusalDetail::DisallowedAttestationScheme {
            policy: scheme_policy,
            scheme_id: disallowed_scheme,
        },
        IngestCompositionRefusal::TarballCeilingOutsideDeclaration {
            requested_ceiling,
            min_declared,
            max_declared,
        } => RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
            error: IngestDeclarationError::TarballCeilingOutOfBounds {
                attempted_bytes: requested_ceiling.max_bytes(),
                min_bytes: min_declared.max_bytes(),
                max_bytes: max_declared.max_bytes(),
            },
        },
        IngestCompositionRefusal::DeadlineOutsideDeclaration {
            requested_deadline_millis,
            min_declared_millis,
            max_declared_millis,
        } => RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
            error: IngestDeclarationError::DeadlineOutOfBounds {
                attempted_millis: requested_deadline_millis,
                min_millis: min_declared_millis,
                max_millis: max_declared_millis,
            },
        },
        IngestCompositionRefusal::RetryBudgetOutsideDeclaration {
            requested_attempts,
            max_declared_attempts,
            base_backoff_millis,
            deadline_millis,
        } => {
            let error = if requested_attempts == 0 || requested_attempts > max_declared_attempts {
                IngestDeclarationError::RetryAttemptsOutOfBounds {
                    attempted_count: requested_attempts,
                    max_count: max_declared_attempts,
                }
            } else {
                IngestDeclarationError::RetryBackoffOutOfBounds {
                    attempted_millis: base_backoff_millis,
                    min_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS,
                    max_millis: MAX_INGEST_RETRY_BACKOFF_MILLIS,
                    deadline_millis,
                }
            };
            RecoverableIngestRefusalDetail::DeclarationOrProductValidation { error }
        }
        IngestCompositionRefusal::NonCtMerkle512PlaintextScheme {
            slot: None,
            actual_scheme,
        } => RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
            error: IngestDeclarationError::PublicPlaintextRequiresCtMerkle512 { actual_scheme },
        },
        IngestCompositionRefusal::NonCtMerkle512PlaintextScheme {
            slot: Some(slot), ..
        } => RecoverableIngestRefusalDetail::ReceiptFormRefusal {
            slot: IngestBoundarySlot::Input(slot),
        },
        IngestCompositionRefusal::NonPublicPlaintextDisclosureMode { .. } => {
            RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                error: IngestDeclarationError::FormDescriptorMismatch,
            }
        }
        IngestCompositionRefusal::MemberAndNamespaceAlignment {
            requested_source,
            requested_namespace,
            ..
        } => RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
            error: IngestDeclarationError::SourceNamespaceMismatch {
                source_id: requested_source,
                namespace: requested_namespace,
            },
        },
        IngestCompositionRefusal::MissingDeclaredSingleUseSlot { .. }
        | IngestCompositionRefusal::MissingRequiredCrossSlotRelation { .. }
        | IngestCompositionRefusal::MissingRequiredInnerSelection { .. }
        | IngestCompositionRefusal::InvalidOutputInheritance { .. } => {
            RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                error: IngestDeclarationError::IncompleteMemberDeclaration,
            }
        }
        IngestCompositionRefusal::SingleUseCustodyForbidden {
            slot,
            forbidden_form,
        } => RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
            error: IngestDeclarationError::LeastAuthorityForbidsSingleUseSlot {
                slot,
                forbidden_form,
            },
        },
        IngestCompositionRefusal::SecretMaterialForbidden { slot, .. }
        | IngestCompositionRefusal::UnexpectedOutputFormOnInputSlot { slot }
        | IngestCompositionRefusal::CrossSlotSchemePolicyMismatch { slot, .. }
        | IngestCompositionRefusal::CrossSlotDescriptorFieldMismatch { slot } => {
            RecoverableIngestRefusalDetail::ReceiptFormRefusal {
                slot: IngestBoundarySlot::Input(slot),
            }
        }
        IngestCompositionRefusal::OperationSlotMismatch { received_slot, .. } => {
            RecoverableIngestRefusalDetail::ReceiptFormRefusal {
                slot: IngestBoundarySlot::Input(received_slot),
            }
        }
        IngestCompositionRefusal::InputSlotTarballCeilingMismatch { .. }
        | IngestCompositionRefusal::InputSlotCallBudgetMismatch { .. } => {
            RecoverableIngestRefusalDetail::ReceiptFormRefusal {
                slot: IngestBoundarySlot::Input(IngestInputSlot::TarballFetchRequest),
            }
        }
    }
}

fn handle_outer_edge_state(
    state: &mut IngestSubstituteMutableState,
    params: IngestPortParams,
    stage_idempotency_key: StageIdempotencyKey,
) -> Option<IngestPortReturn> {
    match state.service_state {
        IngestSubstituteServiceState::Operational => None,
        IngestSubstituteServiceState::PersistentOutage { failure_kind } => {
            let max_attempts = params.plan_params.call_budget.max_attempts();
            state.total_upstream_attempts = state
                .total_upstream_attempts
                .saturating_add(u64::from(max_attempts));
            Some(Err(recoverable_error(
                params,
                stage_idempotency_key,
                RecoverableIngestRefusalDetail::TransientUpstreamExhausted {
                    last_failure: failure_kind,
                    attempts_made: max_attempts,
                    budget: params.plan_params.call_budget,
                },
            )))
        }
        IngestSubstituteServiceState::MirrorPackageAbsent => {
            state.total_upstream_attempts = state.total_upstream_attempts.saturating_add(1);
            Some(Err(recoverable_error(
                params,
                stage_idempotency_key,
                RecoverableIngestRefusalDetail::UpstreamPackageNotFound {
                    source_id: params.source_id(),
                },
            )))
        }
        IngestSubstituteServiceState::MutableMirrorHeaders => {
            state.total_upstream_attempts = state.total_upstream_attempts.saturating_add(1);
            Some(Err(recoverable_error(
                params,
                stage_idempotency_key,
                RecoverableIngestRefusalDetail::MutableUpstreamResponse {
                    source_id: params.source_id(),
                },
            )))
        }
        IngestSubstituteServiceState::TlsProfileDowngrade { presented_form } => {
            state.total_upstream_attempts = state.total_upstream_attempts.saturating_add(1);
            Some(Err(recoverable_error(
                params,
                stage_idempotency_key,
                RecoverableIngestRefusalDetail::DisallowedTlsProfile {
                    actual_form: presented_form,
                },
            )))
        }
        IngestSubstituteServiceState::OpaqueTransportFault {
            detail_code,
            disposition,
            failed_capability,
            recovery_action,
        } => {
            state.total_upstream_attempts = state.total_upstream_attempts.saturating_add(1);
            Some(Err(IngestError::from_pre_effect_member_source(
                PreEffectMemberIngestErrorParams {
                    source_id: params.source_id(),
                    operation_kind: params.operation_kind(),
                    stage_idempotency_key: Some(stage_idempotency_key),
                    disposition,
                    failed_capability,
                    recovery_action,
                    member_source: Box::new(SyntheticIngestMemberError {
                        failed_operation: params.operation_kind(),
                        detail_code,
                    }),
                    unconsumed_single_use_inputs: BTreeMap::new(),
                },
            )))
        }
    }
}

fn drain_transient_queue(
    state: &mut IngestSubstituteMutableState,
    params: IngestPortParams,
    stage_idempotency_key: StageIdempotencyKey,
) -> Result<(), IngestError> {
    let max_attempts = params.plan_params.call_budget.max_attempts();
    for attempt in 1_u8..=max_attempts {
        if let Some(failure_kind) = state.transient_failure_sequence.pop_front() {
            state.total_upstream_attempts = state.total_upstream_attempts.saturating_add(1);
            if attempt == max_attempts {
                return Err(recoverable_error(
                    params,
                    stage_idempotency_key,
                    RecoverableIngestRefusalDetail::TransientUpstreamExhausted {
                        last_failure: failure_kind,
                        attempts_made: max_attempts,
                        budget: params.plan_params.call_budget,
                    },
                ));
            }
        } else {
            state.total_upstream_attempts = state.total_upstream_attempts.saturating_add(1);
            return Ok(());
        }
    }
    Ok(())
}

impl InMemoryIngestPortSubstitute {
    fn invoke_sync(
        &self,
        params: IngestPortParams,
        payload: IngestPortPayload,
    ) -> IngestPortReturn {
        let stage_key = payload.stage_idempotency_key;
        {
            let mut guard = lock_state(&self.state);
            guard.total_invocations = guard.total_invocations.saturating_add(1);
        }

        if let Err(err) = payload.admit_execution_scope(&self.declaration) {
            return Err(err.into_ingest_error(PortValidationIntoIngestErrorParams {
                source_id: params.source_id(),
                operation_kind: params.operation_kind(),
                stage_idempotency_key: Some(stage_key),
                unconsumed_single_use_inputs: BTreeMap::new(),
            }));
        }

        if let Err(refusal) = admit_ingest_composition(
            &IngestAcceptanceDeps {},
            IngestAcceptanceParams {
                declaration: self.declaration.clone(),
                plan_params: params.plan_params,
            },
            IngestAcceptancePayload {
                input_forms: IngestAcceptanceInputForms::ActiveSlot(to_received_slot_form(
                    payload.envelope.input().form_descriptor(),
                )),
                plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
                presented_single_use_slots: BTreeMap::new(),
                presented_secret_slots: BTreeMap::new(),
                execution_key: Some(stage_key),
                required_attestation_schemes: BTreeSet::new(),
            },
        ) {
            return Err(recoverable_error(
                params,
                stage_key,
                map_composition_refusal_to_detail(refusal),
            ));
        }

        let validated_invocation = payload
            .validate_invocation(ValidateIngestInvocationParams {
                declaration: &self.declaration,
                port_params: params,
            })
            .map_err(|err| {
                err.into_ingest_error(PortValidationIntoIngestErrorParams {
                    source_id: params.source_id(),
                    operation_kind: params.operation_kind(),
                    stage_idempotency_key: Some(stage_key),
                    unconsumed_single_use_inputs: BTreeMap::new(),
                })
            })?;

        let mut guard = lock_state(&self.state);
        guard.last_admitted_execution_key = Some(validated_invocation.execution_key);

        if let Some(outer_edge_result) = handle_outer_edge_state(&mut guard, params, stage_key) {
            return outer_edge_result;
        }

        drain_transient_queue(&mut guard, params, stage_key)?;

        let result = match (
            payload.envelope.into_input(),
            validated_invocation.input_form,
        ) {
            (
                IngestInput::TarballFetchRequest(product),
                IngestInputFormDescriptor::TarballFetch(accepted_form),
            ) => {
                let decoded = product
                    .decode_receipt(DecodeUpstreamTarballParams { accepted_form })
                    .map_err(|error| {
                        recoverable_error(
                            params,
                            stage_key,
                            RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                                error,
                            },
                        )
                    })?;
                match decoded {
                    UpstreamTarballView::FetchRequest(request_view) => {
                        handle_tarball_fetch(&guard, params, stage_key, &request_view)
                    }
                    UpstreamTarballView::VerifiedTarball(_) => Err(recoverable_error(
                        params,
                        stage_key,
                        RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                            error: IngestDeclarationError::ViewDoesNotMatchForm,
                        },
                    )),
                }
            }
            (
                IngestInput::AttestationVerificationQuery(product),
                IngestInputFormDescriptor::AttestationQuery(accepted_form),
            ) => {
                let decoded = product
                    .decode_receipt(DecodeReleaseAttestationParams { accepted_form })
                    .map_err(|error| {
                        recoverable_error(
                            params,
                            stage_key,
                            RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                                error,
                            },
                        )
                    })?;
                match decoded {
                    ReleaseAttestationView::VerificationQuery(query_view) => {
                        handle_attestation_query(&guard, params, stage_key, &query_view)
                    }
                    ReleaseAttestationView::ValidatedAttestation(_) => Err(recoverable_error(
                        params,
                        stage_key,
                        RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                            error: IngestDeclarationError::ViewDoesNotMatchForm,
                        },
                    )),
                }
            }
            (
                IngestInput::EscrowProvenanceBindingInput(product),
                IngestInputFormDescriptor::EscrowBinding(accepted_form),
            ) => {
                let decoded = product
                    .decode_receipt(DecodeEscrowProvenanceParams { accepted_form })
                    .map_err(|error| {
                        recoverable_error(
                            params,
                            stage_key,
                            RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                                error,
                            },
                        )
                    })?;
                match decoded {
                    EscrowProvenanceView::BindingInput(escrow_input) => {
                        handle_escrow_binding(&mut guard, params, stage_key, &escrow_input)
                    }
                    EscrowProvenanceView::EscrowRecord(_) => Err(recoverable_error(
                        params,
                        stage_key,
                        RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                            error: IngestDeclarationError::ViewDoesNotMatchForm,
                        },
                    )),
                }
            }
            (
                IngestInput::TarballFetchRequest(_)
                | IngestInput::AttestationVerificationQuery(_)
                | IngestInput::EscrowProvenanceBindingInput(_),
                IngestInputFormDescriptor::TarballFetch(_)
                | IngestInputFormDescriptor::AttestationQuery(_)
                | IngestInputFormDescriptor::EscrowBinding(_),
            ) => Err(recoverable_error(
                params,
                stage_key,
                RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                    error: IngestDeclarationError::FormDescriptorMismatch,
                },
            )),
        };
        drop(guard);
        result
    }
}

impl IIngestPort for InMemoryIngestPortSubstitute {
    fn invoke<'a>(
        &'a self,
        params: IngestPortParams,
        payload: IngestPortPayload,
    ) -> IngestCallFuture<'a> {
        let outcome = self.invoke_sync(params, payload);
        Box::pin(async move { outcome })
    }
}
