//! Sole `payment-port` family call entrypoint [`call_payment`] for [`super`].

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use crate::declaration::{
    PaymentCallEnvelope, PaymentCallPayload, PaymentDeclarationError, PaymentFreshInput,
    PaymentOperationKind,
};
use crate::error::{PaymentDisposition, PaymentReceiptSlot, PaymentRefusalDetail};
use crate::port::PaymentPortParams;

use super::dispatch_checks::{
    emit_error_event, emit_success_event, fail_and_emit, find_fresh_slot_mismatch,
    find_output_conformance_mismatch, fresh_matches_plan_alignment,
};
use super::interface::{PaymentCallDeps, PaymentCallFuture, PaymentCallParams, PaymentCallReturn};

struct InstrumentedCallFuture<'a> {
    span: tracing::Span,
    inner: PaymentCallFuture<'a>,
}

impl Future for InstrumentedCallFuture<'_> {
    type Output = PaymentCallReturn;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let span = self.span.clone();
        span.in_scope(|| self.inner.as_mut().poll(cx))
    }
}

/// Sole `payment-port` family call entrypoint dispatching `Fresh` and `ResumeByKey` payment settlement envelopes through [`PaymentCallDeps`] with direct `tracing` instrumentation, pre-dispatch boundary validation, post-dispatch receipt conformance checks, and single-use input recovery (`LC-05`, `LC-10`, `RO-02`, `BS28`).
///
/// # Examples
///
/// ```
/// // Covers: LC-05, LC-10, RO-02, BS28, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// // Contract: call_payment fails closed with PreEffectFailure UnselectedIdentifier when the selected member is absent from PaymentCallDeps, returning the unconsumed Fresh SignedIntentProduct intact by move.
/// // Arrange: empty PaymentCallDeps, valid Native CreateLock PaymentCallParams, and a valid Fresh Lock PaymentCallPayload.
/// // Act: invoke call_payment and poll its returned Send future to Ready.
/// // Assert: returns Err(PaymentError) with PreEffectFailure, UnselectedIdentifier(Native), and recoverable EvmEip712 UnconsumedPaymentInputs.
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionStageIdempotencyKeyConstructorParamsOverrides,
///     FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
///     SettlementOutcomeRecordVersion, build_execution_stage_idempotency_key, build_fencing_token,
///     build_input_fingerprint,
/// };
/// use payment_port::call::{PaymentCallDeps, PaymentCallParams, call_payment};
/// use payment_port::declaration::{
///     CheckedPaymentAmount, CheckedPaymentAmountConstructorParams, CreatePaymentLockRequest,
///     PAYMENT_LOCK_ID_BYTES, PaymentCallEnvelope, PaymentCallPayload, PaymentExecutionContext,
///     PaymentFreshInput, PaymentFundingMode, PaymentIdentifier, PaymentInputFormDescriptor,
///     PaymentLockId, PaymentLockIdConstructorParams, PaymentOperationKind, PaymentPlanParams,
///     PublishedLockExpiryWindow, PublishedLockExpiryWindowConstructorParams,
/// };
/// use payment_port::error::{PaymentDisposition, PaymentRefusalDetail};
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetView, DeploymentIdConstructorParamsOverrides,
///     EVM_PRINCIPAL_ID_BYTES, EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor,
///     EvmBytes20PrincipalViewOverrides, PaymentAssetId, PaymentAssetIdConstructorParams,
///     PaymentAssetIdFormDescriptor, PaymentAssetIdView, PaymentAssetKindIdentifier,
///     PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
///     SettlementTierIdentifier, build_deployment_id, build_entitlement_id,
///     build_evm_bytes20_principal_view, build_principal_id,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainNamespace, Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParams,
///     SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
///     build_signed_intent_product,
/// };
///
/// // Arrange
/// let deps = PaymentCallDeps {
///     members: BTreeMap::new(),
/// };
/// let asset = PaymentAssetId::try_new(PaymentAssetIdConstructorParams {
///     form_descriptor: PaymentAssetIdFormDescriptor::Caip19Native,
///     view: PaymentAssetIdView::Caip19Native(Caip19PaymentAssetView {
///         asset_kind: PaymentAssetKindIdentifier::Native,
///         asset_id: [0x71_u8; BYTES64_IDENTIFIER_BYTES],
///         caip19_asset_type: "eip155:8453/slip44:60".to_owned(),
///     }),
/// })?;
/// let chain_id = Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams {
///     chain_id: 8_453,
/// })?
/// .into_caip2_chain_id();
/// let params = PaymentCallParams {
///     identifier: PaymentIdentifier::Native,
///     plan_params: PaymentPlanParams {
///         member_id: PaymentIdentifier::Native,
///         operation_kind: PaymentOperationKind::CreateLock,
///         funding_mode: PaymentFundingMode::BuyerSelfFunded,
///         chain_id,
///         payment_asset_id: asset.clone(),
///         minimum_settlement_tier: SettlementTierIdentifier::Soft,
///         max_lock_expiry_window_seconds: 3_600,
///         call_deadline_millis: 5_000,
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     },
/// };
/// let payload = PaymentCallPayload {
///     context: PaymentExecutionContext {
///         idempotency_key: build_execution_stage_idempotency_key(
///             ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
///         ),
///         fencing_token: build_fencing_token(FencingTokenConstructorParamsOverrides::default()),
///         input_fingerprint: build_input_fingerprint(
///             InputFingerprintConstructorParamsOverrides::default(),
///         ),
///         observed_at_unix_seconds: 1_700_000_000,
///     },
///     envelope: PaymentCallEnvelope::Fresh(Box::new(PaymentFreshInput::Lock(
///         CreatePaymentLockRequest {
///             input_form: PaymentInputFormDescriptor::LockCreation {
///                 payment_identifier: PaymentIdentifier::Native,
///                 chain_namespace: Caip2ChainNamespace::Eip155,
///                 principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///                 entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
///                 payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
///                 signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
///                 minimum_settlement_tier: SettlementTierIdentifier::Soft,
///             },
///             lock_id: PaymentLockId::try_new(PaymentLockIdConstructorParams {
///                 bytes: [0x41_u8; PAYMENT_LOCK_ID_BYTES],
///             })?,
///             payment_asset_id: asset,
///             amount: CheckedPaymentAmount::try_new(CheckedPaymentAmountConstructorParams {
///                 minor_units: 1_000,
///             })?,
///             funding_mode: PaymentFundingMode::BuyerSelfFunded,
///             buyer_principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
///                 form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
///                 view: Some(PrincipalIdView::EvmBytes20(
///                     build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
///                         bytes: Some([0x11_u8; EVM_PRINCIPAL_ID_BYTES]),
///                     }),
///                 )),
///             }),
///             seller_principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
///                 form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
///                 view: Some(PrincipalIdView::EvmBytes20(
///                     build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
///                         bytes: Some([0x22_u8; EVM_PRINCIPAL_ID_BYTES]),
///                     }),
///                 )),
///             }),
///             entitlement_id: build_entitlement_id(EntitlementIdConstructorParamsOverrides::default()),
///             deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
///             expiry_window: PublishedLockExpiryWindow::try_new(
///                 PublishedLockExpiryWindowConstructorParams {
///                     created_at_unix_seconds: 1_700_000_000,
///                     expires_at_unix_seconds: 1_700_003_600,
///                 },
///             )?,
///             buyer_signed_intent: build_signed_intent_product(
///                 SignedIntentConstructorParamsOverrides::default(),
///             ),
///         },
///     ))),
/// };
///
/// // Act
/// let mut fut = call_payment(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let poll = Pin::new(&mut fut).poll(&mut cx);
///
/// // Assert
/// assert!(matches!(poll, Poll::Ready(Err(_))));
/// if let Poll::Ready(Err(err)) = poll {
///     assert_eq!(err.disposition(), PaymentDisposition::PreEffectFailure);
///     assert_eq!(
///         err.refusal_detail(),
///         Some(&PaymentRefusalDetail::UnselectedIdentifier {
///             identifier: PaymentIdentifier::Native,
///         })
///     );
///     let recovered = err.into_unconsumed_inputs();
///     assert_eq!(
///         recovered.as_ref().map(|u| u.signed_intent_form()),
///         Some(SignedIntentFormDescriptor::EvmEip712)
///     );
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_payment<'a>(
    deps: &'a PaymentCallDeps,
    params: PaymentCallParams,
    payload: PaymentCallPayload,
) -> PaymentCallFuture<'a> {
    let execution_scope = payload
        .context
        .idempotency_key
        .execution_scope_kind()
        .name();
    let issued_at_unix_millis = payload.context.idempotency_key.issued_at_unix_millis();
    let fencing_token = payload.context.fencing_token.sequence();
    let member_id_name = params.identifier.name();
    let operation_kind_name = params.plan_params.operation_kind.name();
    let call_deadline_millis = params.plan_params.call_deadline_millis;
    let span = tracing::info_span!(
        "payment_port.call_payment",
        execution_scope = execution_scope,
        issued_at_unix_millis = issued_at_unix_millis,
        fencing_token = fencing_token,
        member_id = member_id_name,
        operation_kind = operation_kind_name,
        call_deadline_millis = call_deadline_millis,
    );

    let inner: PaymentCallFuture<'a> = Box::pin(async move {
        let envelope_operation = payload.envelope.operation_kind();
        let lock_id = payload.envelope.lock_id();

        if params.plan_params.member_id != params.identifier {
            return fail_and_emit(
                PaymentDisposition::PreEffectFailure,
                params.identifier,
                envelope_operation,
                lock_id,
                PaymentRefusalDetail::Declaration(
                    PaymentDeclarationError::MemberIdentifierMismatch {
                        expected_member: params.identifier,
                        actual_member: params.plan_params.member_id,
                    },
                ),
                payload.envelope.try_into_unconsumed_inputs(),
            );
        }

        if let Err(error) = params.plan_params.validate() {
            return fail_and_emit(
                PaymentDisposition::PreEffectFailure,
                params.identifier,
                envelope_operation,
                lock_id,
                PaymentRefusalDetail::Declaration(error),
                payload.envelope.try_into_unconsumed_inputs(),
            );
        }

        let Some(port) = deps.members.get(&params.identifier) else {
            return fail_and_emit(
                PaymentDisposition::PreEffectFailure,
                params.identifier,
                envelope_operation,
                lock_id,
                PaymentRefusalDetail::UnselectedIdentifier {
                    identifier: params.identifier,
                },
                payload.envelope.try_into_unconsumed_inputs(),
            );
        };

        if envelope_operation != params.plan_params.operation_kind {
            let expected_slot = match &payload.envelope {
                PaymentCallEnvelope::Fresh(_) => PaymentReceiptSlot::InputForm,
                PaymentCallEnvelope::ResumeByKey(_) => PaymentReceiptSlot::OutputForm,
            };
            return fail_and_emit(
                PaymentDisposition::ValueRefusal,
                params.identifier,
                envelope_operation,
                lock_id,
                PaymentRefusalDetail::ReceiptFormRefusal { expected_slot },
                payload.envelope.try_into_unconsumed_inputs(),
            );
        }

        let (expected_output_form, expected_lock_id, envelope_kind, dispatch_envelope) =
            match payload.envelope {
                PaymentCallEnvelope::Fresh(fresh) => {
                    let input_form = fresh.input_form();
                    if let Err(error) = input_form.validate_form() {
                        return fail_and_emit(
                            PaymentDisposition::ValueRefusal,
                            params.identifier,
                            params.plan_params.operation_kind,
                            lock_id,
                            PaymentRefusalDetail::Declaration(error),
                            Some(fresh.into_unconsumed_inputs()),
                        );
                    }
                    if !fresh_matches_plan_alignment(&fresh, &params) {
                        return fail_and_emit(
                            PaymentDisposition::ValueRefusal,
                            params.identifier,
                            params.plan_params.operation_kind,
                            lock_id,
                            PaymentRefusalDetail::ReceiptFormRefusal {
                                expected_slot: PaymentReceiptSlot::InputForm,
                            },
                            Some(fresh.into_unconsumed_inputs()),
                        );
                    }
                    if let PaymentFreshInput::Lock(ref req) = *fresh {
                        if !req.funding_mode.is_admitted_for_nonzero_payment() {
                            let funding_mode = req.funding_mode;
                            return fail_and_emit(
                                PaymentDisposition::ValueRefusal,
                                params.identifier,
                                PaymentOperationKind::CreateLock,
                                lock_id,
                                PaymentRefusalDetail::Declaration(
                                    PaymentDeclarationError::SponsoredPaidAcquisitionRefused {
                                        funding_mode,
                                    },
                                ),
                                Some(fresh.into_unconsumed_inputs()),
                            );
                        }
                        let duration_seconds = req.expiry_window.duration_seconds();
                        let max_seconds = params.plan_params.max_lock_expiry_window_seconds;
                        if duration_seconds > max_seconds {
                            return fail_and_emit(
                                PaymentDisposition::ValueRefusal,
                                params.identifier,
                                PaymentOperationKind::CreateLock,
                                lock_id,
                                PaymentRefusalDetail::Declaration(
                                    PaymentDeclarationError::ExpiryWindowExceedsMaximum {
                                        duration_seconds,
                                        max_seconds,
                                    },
                                ),
                                Some(fresh.into_unconsumed_inputs()),
                            );
                        }
                    }
                    if let Some(expected_slot) = find_fresh_slot_mismatch(&fresh, &params) {
                        return fail_and_emit(
                            PaymentDisposition::ValueRefusal,
                            params.identifier,
                            params.plan_params.operation_kind,
                            lock_id,
                            PaymentRefusalDetail::ReceiptFormRefusal { expected_slot },
                            Some(fresh.into_unconsumed_inputs()),
                        );
                    }
                    let expected_output =
                        input_form.expected_output_form(params.plan_params.outcome_record_version);
                    (
                        expected_output,
                        lock_id,
                        "fresh",
                        PaymentCallEnvelope::Fresh(fresh),
                    )
                }
                PaymentCallEnvelope::ResumeByKey(resume) => {
                    if let Err(error) = resume.expected_output_form.validate_form() {
                        return fail_and_emit(
                            PaymentDisposition::PreEffectFailure,
                            params.identifier,
                            resume.operation_kind,
                            resume.lock_id,
                            PaymentRefusalDetail::Declaration(error),
                            None,
                        );
                    }
                    if resume.expected_output_form.operation_kind() != resume.operation_kind
                        || resume.expected_output_form.payment_identifier() != params.identifier
                        || resume.expected_output_form.chain_namespace()
                            != params.plan_params.chain_id.namespace()
                        || resume.expected_output_form.outcome_record_version()
                            != params.plan_params.outcome_record_version
                    {
                        return fail_and_emit(
                            PaymentDisposition::PreEffectFailure,
                            params.identifier,
                            resume.operation_kind,
                            resume.lock_id,
                            PaymentRefusalDetail::ReceiptFormRefusal {
                                expected_slot: PaymentReceiptSlot::OutputForm,
                            },
                            None,
                        );
                    }
                    (
                        resume.expected_output_form,
                        resume.lock_id,
                        "resume_by_key",
                        PaymentCallEnvelope::ResumeByKey(resume),
                    )
                }
            };

        let dispatch_payload = PaymentCallPayload {
            context: payload.context,
            envelope: dispatch_envelope,
        };
        let port_result = port
            .invoke(
                PaymentPortParams {
                    plan_params: params.plan_params.clone(),
                },
                dispatch_payload,
            )
            .await;

        let output = match port_result {
            Ok(output) => output,
            Err(error) => {
                emit_error_event(&error);
                return Err(error);
            }
        };

        if let Some(expected_slot) = find_output_conformance_mismatch(
            &output,
            expected_output_form,
            expected_lock_id,
            &params,
        ) {
            return fail_and_emit(
                PaymentDisposition::SettledPostEffectFailure,
                params.identifier,
                params.plan_params.operation_kind,
                expected_lock_id,
                PaymentRefusalDetail::ReceiptFormRefusal { expected_slot },
                None,
            );
        }

        emit_success_event(
            params.identifier,
            params.plan_params.operation_kind,
            envelope_kind,
            &output,
        );
        Ok(output)
    });

    Box::pin(InstrumentedCallFuture { span, inner })
}
