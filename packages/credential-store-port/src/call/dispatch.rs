//! Sole production `credential-store-port` family call entrypoint enforcing member selection, execution-scope and envelope compatibility, `Fresh` slot-form checks, `AdapterManagedLease` binding, post-invoke slot-form and receipt-attribution conformance, pre-effect single-use move recovery, and secret-free `tracing` instrumentation (`IW-04`, `CR-07`).

use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, WrappingKeySlotId,
};
use crate::error::{
    CredentialStoreError, CredentialStoreReceiptFormMismatch, CredentialStoreRefusalDetail,
    CredentialStoreUnconsumedInputs, PostCustodyCredentialStoreDisposition,
    PostCustodyMemberErrorParams, PreEffectCredentialStoreDisposition,
    PreEffectCredentialStoreRefusalDetail, PreEffectMemberErrorParams, PreEffectRefusalErrorParams,
};
use crate::port::{
    CredentialStoreCallFuture, CredentialStoreInvocationEnvelope,
    CredentialStoreInvocationEnvelopeKind, CredentialStoreLeaseAuthority, CredentialStoreOutput,
    CredentialStorePortParams, CredentialStorePortPayload, VerifyOutputSlotFormsParams,
};

use super::interface::{
    CredentialStoreCallDeps, CredentialStoreCallOutputMismatchError, CredentialStoreCallParams,
    CredentialStoreCallPayload,
};

struct LowerHexBytes<'a>(&'a [u8]);

impl Display for LowerHexBytes<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("0x")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

struct OptionalRefusalDetailDisplay<'a>(Option<&'a CredentialStoreRefusalDetail>);

impl Display for OptionalRefusalDetailDisplay<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(detail) => Display::fmt(detail, f),
            None => f.write_str("none"),
        }
    }
}

struct OptionalSecretFormDisplay(Option<SecretFormDescriptor>);

impl Display for OptionalSecretFormDisplay {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(form) => Display::fmt(&form, f),
            None => f.write_str("none"),
        }
    }
}

struct ExpectedReceiptAttribution {
    identifier: CredentialStoreIdentifier,
    operation: CredentialStoreOperationKind,
    holder_principal: PrincipalId,
    primary_target_slot_id: WrappingKeySlotId,
    related_slot_id: Option<WrappingKeySlotId>,
}

fn check_receipt_attribution(
    output: &CredentialStoreOutput,
    expected: &ExpectedReceiptAttribution,
) -> Option<CredentialStoreCallOutputMismatchError> {
    let receipt = output.slot_receipt();
    if receipt.member_identifier() != expected.identifier {
        return Some(CredentialStoreCallOutputMismatchError::MemberIdentifier {
            expected_identifier: expected.identifier,
            actual_identifier: receipt.member_identifier(),
        });
    }
    if receipt.operation_kind() != expected.operation {
        return Some(CredentialStoreCallOutputMismatchError::OperationKind {
            expected_operation: expected.operation,
            actual_operation: receipt.operation_kind(),
        });
    }
    if receipt.holder_principal() != &expected.holder_principal {
        return Some(CredentialStoreCallOutputMismatchError::HolderPrincipal {
            expected_principal: expected.holder_principal.clone(),
            actual_principal: receipt.holder_principal().clone(),
        });
    }
    if receipt.primary_target_slot_id() != expected.primary_target_slot_id {
        return Some(CredentialStoreCallOutputMismatchError::PrimaryTargetSlot {
            expected_slot_id: expected.primary_target_slot_id,
            actual_slot_id: receipt.primary_target_slot_id(),
        });
    }
    if receipt.related_slot_id() != expected.related_slot_id {
        return Some(CredentialStoreCallOutputMismatchError::RelatedSlot {
            expected_related_slot_id: expected.related_slot_id,
            actual_related_slot_id: receipt.related_slot_id(),
        });
    }
    None
}

fn emit_error_event(span: &tracing::Span, error: &CredentialStoreError, stage: &'static str) {
    let disposition = error.disposition().name();
    let refusal_detail_kind = error
        .refusal_detail()
        .map_or("none", CredentialStoreRefusalDetail::kind_name);
    let refusal_detail = OptionalRefusalDetailDisplay(error.refusal_detail());
    let recovery_action = error.recovery_action().name();
    let has_unconsumed_inputs = error.has_unconsumed_inputs();
    span.in_scope(|| {
        tracing::error!(
            stage,
            disposition,
            refusal_detail_kind,
            refusal_detail = %refusal_detail,
            recovery_action,
            has_unconsumed_inputs,
            "credential_store_port family call failed"
        );
    });
}

fn emit_success_event(span: &tracing::Span, output: &CredentialStoreOutput) {
    let receipt = output.slot_receipt();
    let resulting_slot_state = receipt.resulting_slot_state().name();
    let outcome_custody_mode = receipt.outcome_custody_mode().name();
    let loaded_wrapping_key_form = OptionalSecretFormDisplay(output.loaded_wrapping_key_form());
    span.in_scope(|| {
        tracing::info!(
            resulting_slot_state,
            outcome_custody_mode,
            loaded_wrapping_key_form = %loaded_wrapping_key_form,
            "credential_store_port family call completed"
        );
    });
}

fn wrap_post_invoke_member_source<E>(
    performs_irreversible_effect: bool,
    operation_kind: CredentialStoreOperationKind,
    member_identifier: CredentialStoreIdentifier,
    source: E,
) -> CredentialStoreError
where
    E: std::error::Error + Send + Sync + 'static,
{
    if performs_irreversible_effect {
        CredentialStoreError::new_post_custody_member_source(PostCustodyMemberErrorParams {
            disposition: PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
            operation_kind,
            member_identifier,
            source: Box::new(source),
        })
    } else {
        CredentialStoreError::new_pre_effect_member_source(PreEffectMemberErrorParams {
            disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
            operation_kind,
            member_identifier,
            source: Box::new(source),
            unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
        })
    }
}

fn post_verify_output(
    span: &tracing::Span,
    output: CredentialStoreOutput,
    expected_forms: crate::declaration::CredentialStoreOutputSlotForms,
    expected_attribution: &ExpectedReceiptAttribution,
    performs_irreversible_effect: bool,
) -> Result<CredentialStoreOutput, Box<CredentialStoreError>> {
    if let Err(validation_error) =
        output.verify_output_slot_forms(VerifyOutputSlotFormsParams { expected_forms })
    {
        drop(output);
        let error = match validation_error.into_receipt_form_mismatch() {
            Some(mismatch) => {
                CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind: expected_attribution.operation,
                    detail: PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal { mismatch },
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                })
            }
            None => wrap_post_invoke_member_source(
                performs_irreversible_effect,
                expected_attribution.operation,
                expected_attribution.identifier,
                validation_error,
            ),
        };
        emit_error_event(span, &error, "output_slot_forms");
        return Err(Box::new(error));
    }

    if let Some(attribution_error) = check_receipt_attribution(&output, expected_attribution) {
        drop(output);
        let error = wrap_post_invoke_member_source(
            performs_irreversible_effect,
            expected_attribution.operation,
            expected_attribution.identifier,
            attribution_error,
        );
        emit_error_event(span, &error, "output_receipt_attribution");
        return Err(Box::new(error));
    }

    emit_success_event(span, &output);
    Ok(output)
}

/// Sole production family call entrypoint into `credential-store-port` supporting `Fresh` and `ResumeByKey` envelopes (`IW-04`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, BRANCH-CALL-UNSELECTED-IDENTIFIER, BRANCH-CALL-FRESH-SUCCESS
/// // Contract: call_credential_store refuses unregistered members with PreEffectFailure UnselectedIdentifier preserving SingleUseWrapper custody, and dispatches registered members under AdapterManagedLease returning verified CredentialStoreOutput unwrapped.
/// // Arrange: an empty CredentialStoreCallDeps, a registered minimal MacosKeychain ICredentialStorePort, a StoreWrappingKey call params bundle, and two Fresh payloads carrying 256-bit wrapping keys.
/// // Act: poll call_credential_store against empty deps and against registered deps.
/// // Assert: empty deps fails with PreEffectFailure StoreWrappingKey UnselectedIdentifier preserving the key intact, and registered deps succeeds with Provisional PublicMultiUse slot receipt.
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::pin::Pin;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, FencingToken, MIN_ISSUED_AT_UNIX_MILLIS,
///     OutputSlotCustodyMode, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
/// };
/// use credential_store_port::call::{
///     CredentialStoreCallDeps, CredentialStoreCallParams, CredentialStoreCallPayload,
///     CredentialStoreMemberHandle, CredentialStoreMemberMap, call_credential_store,
/// };
/// use credential_store_port::declaration::{
///     CredentialStoreIdentifier, CredentialStoreOperationKind, CredentialStoreOperationPlanInput,
///     CredentialStoreStagePlanParams, CredentialStoreStagePlanParamsConstructorParams,
///     WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, WrappingKeySlotId, WrappingKeySlotIdConstructorParams,
///     WrappingKeySlotLifecycleState, WrappingKeyWidthClass,
/// };
/// use credential_store_port::error::{
///     CredentialStoreDisposition, CredentialStoreError, CredentialStoreRefusalDetail,
///     CredentialStoreUnconsumedInputs, PreEffectCredentialStoreDisposition,
///     PreEffectCredentialStoreRefusalDetail, PreEffectRefusalErrorParams,
/// };
/// use credential_store_port::port::{
///     CredentialStoreCallFuture, CredentialStoreInput, CredentialStoreInputParams,
///     CredentialStoreInvocationEnvelope, CredentialStoreOutput, CredentialStorePortParams,
///     CredentialStorePortPayload, CredentialStoreSlotInspectFuture,
///     CredentialStoreSlotInspectParams, CredentialStoreSlotInspectPayload, ICredentialStorePort,
///     SingleSlotIrreversibleOperationKind, SingleSlotIrreversibleReceiptParams,
/// };
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// struct StoreOnlyPort;
///
/// impl ICredentialStorePort for StoreOnlyPort {
///     fn invoke<'a>(
///         &'a self,
///         params: CredentialStorePortParams,
///         _payload: CredentialStorePortPayload,
///     ) -> CredentialStoreCallFuture<'a> {
///         let out = CredentialStoreOutput::new_single_slot_irreversible(
///             SingleSlotIrreversibleReceiptParams {
///                 member_identifier: CredentialStoreIdentifier::MacosKeychain,
///                 holder_principal: params.stage_plan_params.holder_principal().clone(),
///                 operation: SingleSlotIrreversibleOperationKind::StoreWrappingKey,
///                 target_slot_id: params.stage_plan_params.primary_target_slot_id(),
///                 wrapping_key_width: params.stage_plan_params.expected_width(),
///                 settled_fencing_token: FencingToken::initial(),
///             },
///         );
///         Box::pin(std::future::ready(Ok(out)))
///     }
///
///     fn inspect_slot<'a>(
///         &'a self,
///         _params: CredentialStoreSlotInspectParams,
///         _payload: CredentialStoreSlotInspectPayload,
///     ) -> CredentialStoreSlotInspectFuture<'a> {
///         Box::pin(std::future::ready(Err(
///             CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
///                 disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
///                 operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
///                 detail: PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
///                 unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
///             }),
///         )))
///     }
/// }
///
/// fn poll_once<F: Future + ?Sized>(mut fut: Pin<Box<F>>) -> Option<F::Output> {
///     let waker = Waker::noop();
///     let mut cx = Context::from_waker(waker);
///     match fut.as_mut().poll(&mut cx) {
///         Poll::Ready(out) => Some(out),
///         Poll::Pending => None,
///     }
/// }
///
/// // Arrange
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let slot_id = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
///     bytes: [0x33_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
/// })?;
/// let plan_params = CredentialStoreStagePlanParams::try_new(
///     CredentialStoreStagePlanParamsConstructorParams {
///         holder_principal: principal.clone(),
///         execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///         operation_input: CredentialStoreOperationPlanInput::StoreWrappingKey {
///             target_slot_id: slot_id,
///             expected_width: WrappingKeyWidthClass::Bits256,
///             saga_wiring_present: true,
///         },
///         admits_crash_repetition: false,
///     },
/// )?;
/// let idempotency_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x44_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x55_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
///     },
/// )?;
/// let make_key = || -> Result<SingleUseWrapper, Box<dyn std::error::Error>> {
///     Ok(SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///         form_descriptor: WrappingKeyWidthClass::Bits256.single_use_form_descriptor(),
///         material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///             SecretWrapperConstructorParams {
///                 form_descriptor: WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
///                 secret_bytes: b"DOCTEST_CALL_ENTRY_KEY_BYTES_001".to_vec(),
///             },
///         )?),
///     })?)
/// };
/// let params = CredentialStoreCallParams {
///     identifier: CredentialStoreIdentifier::MacosKeychain,
///     plan_params,
/// };
/// let empty_deps = CredentialStoreCallDeps {
///     members: CredentialStoreMemberMap::new(),
/// };
/// let store_handle: CredentialStoreMemberHandle = Arc::new(StoreOnlyPort);
/// let registered_deps = CredentialStoreCallDeps {
///     members: BTreeMap::from([(CredentialStoreIdentifier::MacosKeychain, store_handle)]),
/// };
///
/// // Act
/// let refused = poll_once(call_credential_store(
///     &empty_deps,
///     params.clone(),
///     CredentialStoreCallPayload {
///         idempotency_key,
///         envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
///             CredentialStoreInputParams {
///                 holder_principal: principal.clone(),
///                 single_use_wrapping_key: Some(make_key()?),
///             },
///         )),
///     },
/// ));
/// let admitted = poll_once(call_credential_store(
///     &registered_deps,
///     params,
///     CredentialStoreCallPayload {
///         idempotency_key,
///         envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
///             CredentialStoreInputParams {
///                 holder_principal: principal,
///                 single_use_wrapping_key: Some(make_key()?),
///             },
///         )),
///     },
/// ));
///
/// // Assert
/// assert!(matches!(refused, Some(Err(_))));
/// if let Some(Err(err)) = refused {
///     assert_eq!(err.disposition(), CredentialStoreDisposition::PreEffectFailure);
///     assert_eq!(err.operation_kind(), CredentialStoreOperationKind::StoreWrappingKey);
///     assert_eq!(
///         err.refusal_detail(),
///         Some(&CredentialStoreRefusalDetail::UnselectedIdentifier {
///             identifier: CredentialStoreIdentifier::MacosKeychain,
///         })
///     );
///     let recovered = err.into_unconsumed_inputs();
///     assert_eq!(
///         recovered
///             .single_use_wrapping_key
///             .as_ref()
///             .map(SingleUseWrapper::expose_secret_bytes),
///         Some(b"DOCTEST_CALL_ENTRY_KEY_BYTES_001".as_slice())
///     );
/// }
/// assert!(matches!(admitted, Some(Ok(_))));
/// if let Some(Ok(output)) = admitted {
///     assert_eq!(
///         output.slot_receipt().resulting_slot_state(),
///         WrappingKeySlotLifecycleState::Provisional
///     );
///     assert_eq!(
///         output.slot_receipt().outcome_custody_mode(),
///         OutputSlotCustodyMode::PublicMultiUse
///     );
/// }
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_credential_store<'a>(
    deps: &'a CredentialStoreCallDeps,
    params: CredentialStoreCallParams,
    payload: CredentialStoreCallPayload,
) -> CredentialStoreCallFuture<'a> {
    Box::pin(async move {
        let expected_identifier = params.identifier;
        let operation_kind = params.plan_params.operation_kind();
        let plan_execution_scope = params.plan_params.execution_scope();
        let envelope_kind = payload.envelope.kind();
        let expected_width = params.plan_params.expected_width();

        let run_key = LowerHexBytes(payload.idempotency_key.correlation_id());
        let stage_id = LowerHexBytes(payload.idempotency_key.stage_identity_digest());
        let span = tracing::info_span!(
            "credential_store_port.call",
            run_key = %run_key,
            stage_id = %stage_id,
            member = expected_identifier.name(),
            operation = operation_kind.name(),
            execution_scope = plan_execution_scope.name(),
            envelope_kind = envelope_kind.name(),
            expected_width = expected_width.name(),
        );

        let Some(member) = deps.members.get(&expected_identifier) else {
            let error = CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                operation_kind,
                detail: PreEffectCredentialStoreRefusalDetail::UnselectedIdentifier {
                    identifier: expected_identifier,
                },
                unconsumed_inputs: payload.into_unconsumed_inputs(),
            });
            emit_error_event(&span, &error, "member_selection");
            return Err(error);
        };

        let key_scope = payload.idempotency_key.execution_scope_kind();
        let performs_irreversible_effect = operation_kind.performs_irreversible_effect();
        let scope_or_resume_invalid = key_scope != plan_execution_scope
            || !operation_kind.admits_execution_scope(key_scope)
            || (!performs_irreversible_effect
                && envelope_kind == CredentialStoreInvocationEnvelopeKind::ResumeByKey);
        if scope_or_resume_invalid {
            let error = CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                detail: PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
                unconsumed_inputs: payload.into_unconsumed_inputs(),
            });
            emit_error_event(&span, &error, "execution_scope_and_envelope");
            return Err(error);
        }

        let expected_principal_form = params.plan_params.holder_principal().form_descriptor();
        let expected_single_use_form = params.expected_single_use_wrapping_key_form();

        if let CredentialStoreInvocationEnvelope::Fresh(ref input) = payload.envelope {
            let received_principal_form = input.holder_principal_form();
            if received_principal_form != expected_principal_form {
                let error =
                    CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                        disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                        operation_kind,
                        detail: PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                            mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                                received_form: received_principal_form,
                            },
                        },
                        unconsumed_inputs: payload.into_unconsumed_inputs(),
                    });
                emit_error_event(&span, &error, "fresh_holder_principal_form");
                return Err(error);
            }

            let received_single_use_form = input.single_use_wrapping_key_form();
            if received_single_use_form != expected_single_use_form {
                let error =
                    CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                        disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                        operation_kind,
                        detail: PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                            mismatch:
                                CredentialStoreReceiptFormMismatch::SingleUseWrappingKeyInput {
                                    expected_form: expected_single_use_form,
                                    received_form: received_single_use_form,
                                },
                        },
                        unconsumed_inputs: payload.into_unconsumed_inputs(),
                    });
                emit_error_event(&span, &error, "fresh_single_use_wrapping_key_form");
                return Err(error);
            }
        }

        let expected_forms = params.expected_output_slot_forms();
        let expected_attribution = ExpectedReceiptAttribution {
            identifier: expected_identifier,
            operation: operation_kind,
            holder_principal: params.plan_params.holder_principal().clone(),
            primary_target_slot_id: params.plan_params.primary_target_slot_id(),
            related_slot_id: params.expected_related_slot_id(),
        };

        let invoke_result = member
            .invoke(
                CredentialStorePortParams {
                    stage_plan_params: params.plan_params,
                },
                CredentialStorePortPayload {
                    idempotency_key: payload.idempotency_key,
                    lease_authority: CredentialStoreLeaseAuthority::AdapterManagedLease,
                    envelope: payload.envelope,
                },
            )
            .await;

        let output = match invoke_result {
            Ok(output) => output,
            Err(error) => {
                emit_error_event(&span, &error, "member_invoke");
                return Err(error);
            }
        };

        post_verify_output(
            &span,
            output,
            expected_forms,
            &expected_attribution,
            performs_irreversible_effect,
        )
        .map_err(|boxed| *boxed)
    })
}
