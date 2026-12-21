//! Secret-free `Debug` implementation for [`RedirectCallDeps`] and sole family call entrypoint [`call_redirect`] for [`super`].

use std::fmt::{Debug, Formatter};

use tracing::Instrument;

use crate::declaration::{
    RedirectExecutionPayload, RedirectInvocationEnvelope, RedirectOutputSlotForms,
    RedirectOutputSlotFormsParams,
};
use crate::error::{
    RedirectError, RedirectLiveRefusalDetail, RedirectPostCustodyDisposition,
    RedirectPostCustodyRefusalDetailParams, RedirectPreEffectDisposition,
    RedirectPreEffectRefusalDetailParams, RedirectReceiptSlot,
};
use crate::port::{
    RedirectPortParams, RedirectPortPreEffectErrorParams, RedirectPortValidationError,
    RedirectSettlementObservation,
};

use super::interface::{RedirectCallDeps, RedirectCallFuture, RedirectCallParams};
use super::telemetry::{RedirectCallTelemetryContext, TelemetryTimer};

impl Debug for RedirectCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let member_names: Vec<&'static str> = self
            .members
            .keys()
            .map(|identifier| identifier.name())
            .collect();
        f.debug_struct("RedirectCallDeps")
            .field("members", &member_names)
            .finish()
    }
}

async fn dispatch_redirect_call(
    deps: &RedirectCallDeps,
    params: RedirectCallParams,
    payload: RedirectExecutionPayload,
) -> Result<crate::declaration::RedirectOutput, Box<RedirectError>> {
    let Some(port_handle) = deps.members.get(&params.identifier) else {
        let unconsumed_single_use = payload.into_unconsumed_single_use();
        return Err(Box::new(RedirectError::from_pre_effect_refusal_detail(
            RedirectPreEffectRefusalDetailParams {
                disposition: RedirectPreEffectDisposition::PreEffectFailure,
                detail: RedirectLiveRefusalDetail::UnselectedIdentifier {
                    identifier: params.identifier,
                },
                unconsumed_single_use,
            },
        )));
    };

    let port_params = RedirectPortParams {
        plan_params: params.plan_params,
        reclaimed_lease_token: None,
    };
    if let Err(validation_err) = port_params.validate_payload(&payload) {
        let unconsumed_single_use = payload.into_unconsumed_single_use();
        return Err(Box::new(validation_err.into_redirect_error(
            RedirectPortPreEffectErrorParams {
                disposition: RedirectPreEffectDisposition::ValueRefusal,
                unconsumed_single_use,
            },
        )));
    }

    let fresh_scope_form = match &payload.envelope {
        RedirectInvocationEnvelope::Fresh(input) => Some(input.scope_form),
        RedirectInvocationEnvelope::ResumeByKey => None,
    };

    let output = port_handle
        .invoke(port_params, payload)
        .await
        .map_err(Box::new)?;

    if output.active_scope_form.member != params.identifier
        || output.active_scope_form.scoped_binding.scope() != params.plan_params.scope
        || output.active_scope_form.backup_policy != params.plan_params.backup_policy
    {
        return Err(Box::new(RedirectError::from_post_custody_refusal_detail(
            RedirectPostCustodyRefusalDetailParams {
                disposition: RedirectPostCustodyDisposition::SettledPostEffectFailure,
                detail: RedirectLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: RedirectReceiptSlot::OutputActiveScope,
                    declaration_error: None,
                },
            },
        )));
    }

    let expected_scope_form = fresh_scope_form.unwrap_or(output.active_scope_form);
    let expected_output_forms =
        RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
            operation: params.plan_params.operation,
            scope_form: expected_scope_form,
        });
    let observation = RedirectSettlementObservation::CommittedOutput(Box::new(output));
    if let Err(validation_err) = observation.verify_receipt(&expected_output_forms) {
        let expected_slot = validation_err.receipt_slot();
        let declaration_error = match validation_err {
            RedirectPortValidationError::DeclarationReceipt { source, .. } => Some(*source),
            RedirectPortValidationError::ReclaimedLeaseRequiresResumeByKey { .. }
            | RedirectPortValidationError::DisallowedObserveExecutionScope { .. }
            | RedirectPortValidationError::ScopeDisagreesWithPlan { .. }
            | RedirectPortValidationError::BackupPolicyDisagreesWithPlan { .. }
            | RedirectPortValidationError::UnexpectedPriorSnapshotForApply
            | RedirectPortValidationError::MissingPriorSnapshotForTransition { .. }
            | RedirectPortValidationError::InvalidPriorSnapshotLifecycle { .. } => None,
        };
        return Err(Box::new(RedirectError::from_post_custody_refusal_detail(
            RedirectPostCustodyRefusalDetailParams {
                disposition: RedirectPostCustodyDisposition::SettledPostEffectFailure,
                detail: RedirectLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot,
                    declaration_error,
                },
            },
        )));
    }

    match observation {
        RedirectSettlementObservation::CommittedOutput(boxed_output) => Ok(*boxed_output),
        RedirectSettlementObservation::UnappliedOnHost
        | RedirectSettlementObservation::ObservedServiceState(_) => {
            Err(Box::new(RedirectError::from_post_custody_refusal_detail(
                RedirectPostCustodyRefusalDetailParams {
                    disposition: RedirectPostCustodyDisposition::SettledPostEffectFailure,
                    detail: RedirectLiveRefusalDetail::ReceiptFormRefusal {
                        expected_slot: RedirectReceiptSlot::OutputBackupSnapshot,
                        declaration_error: None,
                    },
                },
            )))
        }
    }
}

/// Dispatches `BackupAndApply`, `CompensateRestore`, and `FinalizeRedirect` across `Fresh` and `ResumeByKey` envelopes with pre-effect single-use recovery, post-invocation output receipt verification, and direct `tracing` telemetry (`SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, IC-06, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// // Contract: call_redirect fails closed ahead of port invocation when params.identifier is absent from deps.members, returning PreEffectFailure with UnselectedIdentifier and preserving any unconsumed SingleUseWrapper.
/// // Arrange: an empty RedirectCallDeps member map, BackupAndApply params for Npm, and a Fresh payload carrying a 16-byte PresenceConfirmationNonce SingleUseWrapper.
/// // Act: poll call_redirect(&deps, params, payload) to completion.
/// // Assert: returns Err(RedirectError) with PreEffectFailure, UnselectedIdentifier { identifier: Npm }, and Some(recovered_wrapper).
/// use std::collections::BTreeMap;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
///     PrincipalIdView,
/// };
/// use protocol_products::merkle_commitment::MerkleCodecKind;
/// use redirect_port::call::{RedirectCallDeps, RedirectCallParams, call_redirect};
/// use redirect_port::declaration::{
///     RedirectBackupPolicy, RedirectConsentInput, RedirectExecutionPayload, RedirectFinalityMode,
///     RedirectIdentifier, RedirectInput, RedirectInvocationEnvelope, RedirectLoopbackPort,
///     RedirectLoopbackPortConstructorParams, RedirectOperationKind, RedirectPresentRootForm,
///     RedirectScope, RedirectScopeForm, RedirectScopedBinding, RedirectScopedBindingForm,
///     RedirectStagePlanParams,
/// };
/// use redirect_port::error::{RedirectDisposition, RedirectRefusalDetail};
///
/// // Arrange
/// let deps = RedirectCallDeps {
///     members: BTreeMap::new(),
/// };
/// let port = RedirectLoopbackPort::try_new(RedirectLoopbackPortConstructorParams { port: 4_873 })?;
/// let params = RedirectCallParams {
///     identifier: RedirectIdentifier::Npm,
///     plan_params: RedirectStagePlanParams {
///         operation: RedirectOperationKind::BackupAndApply,
///         scope: RedirectScope::User,
///         backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
///         finality_mode: RedirectFinalityMode::Compensable,
///         compensation_wired: true,
///         finalizer_wired: true,
///         allow_crash_repetition: false,
///         loopback_port: port,
///     },
/// };
/// let nonce = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///         declared_byte_length: 16,
///     },
///     material: SingleUseMaterial::Public(vec![0x77_u8; 16]),
/// })?;
/// let payload = RedirectExecutionPayload {
///     idempotency_key: ExecutionStageIdempotencyKey::try_new(
///         ExecutionStageIdempotencyKeyConstructorParams {
///             scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///             correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///             stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///             issued_at_unix_millis: 1_700_000_000_000,
///         },
///     )?,
///     envelope: RedirectInvocationEnvelope::Fresh(Box::new(RedirectInput {
///         scope_form: RedirectScopeForm {
///             member: RedirectIdentifier::Npm,
///             scoped_binding: RedirectScopedBindingForm::User,
///             backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
///             principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///             applied_config_root_form: RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
///                 codec_kind: MerkleCodecKind::FieldFrame,
///             },
///         },
///         authorizing_principal: PrincipalId::try_new(PrincipalIdConstructorParams {
///             form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///             view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x33_u8; 20] }),
///         })?,
///         scoped_binding: RedirectScopedBinding::User,
///         loopback_port: port,
///         consent: RedirectConsentInput::PresenceConfirmed {
///             presence_nonce: nonce,
///         },
///         prior_snapshot: None,
///     })),
/// };
///
/// // Act
/// let mut fut = call_redirect(&deps, params, payload);
/// let waker = Waker::noop();
/// let mut cx = Context::from_waker(waker);
/// let poll = fut.as_mut().poll(&mut cx);
///
/// // Assert
/// match poll {
///     Poll::Ready(Err(err)) => {
///         assert_eq!(err.disposition(), RedirectDisposition::PreEffectFailure);
///         assert_eq!(
///             err.refusal_detail(),
///             Some(&RedirectRefusalDetail::UnselectedIdentifier {
///                 identifier: RedirectIdentifier::Npm,
///             })
///         );
///         assert!(err.into_unconsumed_single_use().is_some());
///     }
///     Poll::Ready(Ok(_)) | Poll::Pending => {
///         return Err("expected Ready(Err(UnselectedIdentifier))".into());
///     }
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_redirect<'a>(
    deps: &'a RedirectCallDeps,
    params: RedirectCallParams,
    payload: RedirectExecutionPayload,
) -> RedirectCallFuture<'a> {
    let telemetry = RedirectCallTelemetryContext::from_call(&params, &payload);
    let span = telemetry.build_span();
    Box::pin(
        async move {
            let timer = TelemetryTimer::start();
            let outcome = dispatch_redirect_call(deps, params, payload)
                .await
                .map_err(|boxed| *boxed);
            telemetry.emit_outcome_event(timer.elapsed_micros(), &outcome);
            outcome
        }
        .instrument(span),
    )
}
