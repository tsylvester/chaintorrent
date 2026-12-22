//! Direct two-arm return aliases, heap-allocated `Send` future aliases, and dynamically dispatchable [`IPaymentPort`] trait for [`super`].

use std::future::Future;
use std::pin::Pin;

use crate::declaration::{
    PaymentCallPayload, PaymentLockStatusQuery, PaymentLockStatusSnapshot, PaymentSettlementOutput,
};
use crate::error::PaymentError;

use super::interface::PaymentPortParams;

/// Direct two-arm settlement return delivering [`PaymentSettlementOutput`] or thread-safe [`PaymentError`] with zero per-function return wrapper (`LC-05`, `LC-10`, `RO-02`, `BS28`).
pub type PaymentPortInvokeReturn = Result<PaymentSettlementOutput, PaymentError>;

/// Heap-allocated [`Send`] future returned by [`IPaymentPort::invoke`], tying lifetime `'a` strictly to `&'a self`.
pub type PaymentPortInvokeFuture<'a> =
    Pin<Box<dyn Future<Output = PaymentPortInvokeReturn> + Send + 'a>>;

/// Direct two-arm read-only lock-status inspection return delivering [`PaymentLockStatusSnapshot`] or thread-safe [`PaymentError`] with zero per-function return wrapper (`LC-05`, `LC-10`, `BS28`).
pub type PaymentPortLockStatusReturn = Result<PaymentLockStatusSnapshot, PaymentError>;

/// Heap-allocated [`Send`] future returned by [`IPaymentPort::inspect_lock_status`], tying lifetime `'a` strictly to `&'a self`.
pub type PaymentPortLockStatusFuture<'a> =
    Pin<Box<dyn Future<Output = PaymentPortLockStatusReturn> + Send + 'a>>;

/// Cohesive dynamically dispatchable (`dyn`-compatible) payment settlement port trait implemented whole by every payment-asset adapter (`native` and `contract_asset`) and `payment-port/port_substitute` (`LC-05`, `LC-10`, `RO-02`, `BS28`).
///
/// # Examples
///
/// ```
/// // Covers: LC-05, LC-10, RO-02, BS28
/// // Contract: IPaymentPort is dyn-compatible and Send + Sync across &dyn, Box<dyn>, Arc<dyn>, and BTreeMap<PaymentIdentifier, Arc<dyn IPaymentPort>>, resolving Send futures for Fresh CreateLock/ReleaseOnDelivery/RefundOnExpiry, key-only ResumeByKey, read-only inspect_lock_status, and pre-effect vs ambiguous failure single-use recovery with opaque member error preservation.
/// // Arrange: an example IPaymentPort implementation dispatching lock, delivery-gated release, expiry auto-refund, key-only resume, read-only Present/Absent lock-status snapshots, PreEffectFailure returning intact UnconsumedPaymentInputs with an opaque member error, and AmbiguousInFlightFailure returning no unconsumed inputs.
/// // Act: verify Send + Sync bounds, invoke &dyn, Box<dyn>, Arc<dyn>, and BTreeMap<PaymentIdentifier, Arc<dyn IPaymentPort>> across all five operations and both failure dispositions, and poll each returned Send future.
/// // Assert: Send + Sync trait and Send future bounds hold, dynamic dispatches resolve Ready with Compensable/Terminal output states, ProvisionalLocked snapshot preserves amount while Absent snapshot carries None attributes, PreEffectFailure matches whole PaymentError with downcastable opaque member error, intact EvmEip712 UnconsumedPaymentInputs, and RecoverInputAndRetry recovery action, and AmbiguousInFlightFailure matches whole PaymentError with downcastable opaque member error and None unconsumed inputs.
/// use std::collections::BTreeMap;
/// use std::fmt::{Display, Formatter};
/// use std::future::Future;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionStageIdempotencyKeyConstructorParamsOverrides,
///     FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
///     SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomeRecordVersion,
///     build_execution_stage_idempotency_key, build_fencing_token, build_input_fingerprint,
///     build_settlement_outcome_envelope,
/// };
/// use boundary_wrappers::secret_wrapper::{KeyedDigestOverrides, build_keyed_digest};
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseCommitMode, SingleUseCommitParams, SingleUseCommitReceiptOverrides,
///     build_single_use_commit_receipt,
/// };
/// use protocol_products::delivery_statements::{
///     DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor,
///     DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
///     build_delivery_proof_product, build_delivery_statement_product,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetViewOverrides,
///     DeploymentIdConstructorParamsOverrides, EVM_PRINCIPAL_ID_BYTES,
///     EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor,
///     EvmBytes20PrincipalViewOverrides, IntervalIndexConstructorParamsOverrides,
///     IntervalIndexFormDescriptor, IntervalIndexViewOverrides, PaymentAssetId,
///     PaymentAssetIdConstructorParamsOverrides, PaymentAssetIdFormDescriptor, PaymentAssetIdView,
///     PaymentAssetKindIdentifier, PrincipalId, PrincipalIdConstructorParamsOverrides,
///     PrincipalIdFormDescriptor, PrincipalIdView, SettlementTierIdentifier,
///     build_caip19_payment_asset_view, build_deployment_id, build_entitlement_id,
///     build_evm_bytes20_principal_view, build_interval_index, build_interval_index_view,
///     build_payment_asset_id, build_principal_id,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainNamespace, Eip155Caip2ChainIdConstructorParamsOverrides,
///     EvmSignedIntentViewOverrides, IntentActionKind, SignedIntentConstructorParamsOverrides,
///     SignedIntentFormDescriptor, SignedIntentView, build_eip155_caip2_chain_id,
///     build_evm_signed_intent_view, build_signed_intent_product,
/// };
///
/// use payment_port::declaration::{
///     CheckedPaymentAmount, CheckedPaymentAmountConstructorParams, CreatePaymentLockRequest,
///     ExpiryRefundTrigger, PAYMENT_LOCK_ID_BYTES, PaymentCallEnvelope, PaymentCallPayload,
///     PaymentExecutionContext, PaymentFinalityMode, PaymentFreshInput, PaymentFundingMode,
///     PaymentIdentifier, PaymentInputFormDescriptor, PaymentLockId, PaymentLockIdConstructorParams,
///     PaymentLockLifecycleState, PaymentLockReceipt, PaymentLockStatusQuery,
///     PaymentLockStatusSnapshot, PaymentOperationKind, PaymentPlanParams, PaymentRefundReceipt,
///     PaymentReleaseReceipt, PaymentResumeByKeyRequest, PaymentSettlementOutput,
///     PublishedLockExpiryWindow, PublishedLockExpiryWindowConstructorParams,
///     RefundPaymentOnExpiryRequest, ReleasePaymentOnDeliveryRequest,
/// };
/// use payment_port::error::{
///     PaymentDisposition, PaymentError, PaymentMemberErrorParams, PaymentRecoveryAction,
/// };
/// use payment_port::port::{
///     IPaymentPort, PaymentPortInvokeFuture, PaymentPortLockStatusFuture, PaymentPortParams,
/// };
///
/// #[derive(Clone, Debug, PartialEq, Eq)]
/// struct ExampleInsufficientBalanceError {
///     required_minor_units: u128,
/// }
///
/// impl Display for ExampleInsufficientBalanceError {
///     fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
///         write!(f, "insufficient buyer balance ({})", self.required_minor_units)
///     }
/// }
///
/// impl std::error::Error for ExampleInsufficientBalanceError {}
///
/// struct ExamplePaymentPort {
///     buyer_balance: u128,
///     known_lock_id: PaymentLockId,
///     known_asset: PaymentAssetId,
///     known_amount: CheckedPaymentAmount,
///     known_expiry: PublishedLockExpiryWindow,
///     buyer: PrincipalId,
///     seller: PrincipalId,
///     ambiguous_on_resume: bool,
/// }
///
/// impl IPaymentPort for ExamplePaymentPort {
///     fn invoke<'a>(
///         &'a self,
///         params: PaymentPortParams,
///         payload: PaymentCallPayload,
///     ) -> PaymentPortInvokeFuture<'a> {
///         Box::pin(async move {
///             let version = params.plan_params.outcome_record_version;
///             let digest = build_keyed_digest(KeyedDigestOverrides::default());
///             let envelope = build_settlement_outcome_envelope(
///                 SettlementOutcomeEnvelopeConstructorParamsOverrides {
///                     record_version: Some(version),
///                     fencing_token: Some(payload.context.fencing_token),
///                     ..SettlementOutcomeEnvelopeConstructorParamsOverrides::default()
///                 },
///             );
///             let commit_intent = |intent: protocol_products::intent_and_voucher_forms::SignedIntentProduct| {
///                 intent
///                     .commit(SingleUseCommitParams {
///                         mode: SingleUseCommitMode::DurableStoreCustody,
///                     })
///                     .map_or_else(
///                         |_| build_single_use_commit_receipt(SingleUseCommitReceiptOverrides::default()),
///                         |receipt| receipt,
///                     )
///             };
///             match payload.envelope {
///                 PaymentCallEnvelope::Fresh(fresh) => match *fresh {
///                     PaymentFreshInput::Lock(req) => {
///                         let output_form = req.input_form.expected_output_form(version);
///                         if req.amount.minor_units() > self.buyer_balance {
///                             let unconsumed = Some(
///                                 payment_port::declaration::UnconsumedPaymentInputs::from_signed_intent(
///                                     payment_port::declaration::UnconsumedPaymentInputsConstructorParams {
///                                         signed_intent: req.buyer_signed_intent,
///                                     },
///                                 ),
///                             );
///                             if let Ok(payment_err) = PaymentError::try_from_member_source(PaymentMemberErrorParams {
///                                 disposition: PaymentDisposition::PreEffectFailure,
///                                 member_id: Some(params.plan_params.member_id),
///                                 operation_kind: Some(PaymentOperationKind::CreateLock),
///                                 lock_id: Some(req.lock_id),
///                                 source: Box::new(ExampleInsufficientBalanceError { required_minor_units: req.amount.minor_units() }),
///                                 unconsumed_inputs: unconsumed,
///                             }) {
///                                 return Err(payment_err);
///                             }
///                             return Ok(PaymentSettlementOutput::Locked(Box::new(PaymentLockReceipt {
///                                 output_form, lock_id: req.lock_id, payment_asset_id: req.payment_asset_id, amount: req.amount,
///                                 buyer_principal: req.buyer_principal, seller_principal: req.seller_principal, entitlement_id: req.entitlement_id,
///                                 expiry_window: req.expiry_window, settled_tier: params.plan_params.minimum_settlement_tier,
///                                 single_use_commit_receipt: build_single_use_commit_receipt(SingleUseCommitReceiptOverrides::default()),
///                                 settlement_digest: digest, outcome_envelope: envelope,
///                             })));
///                         }
///                         Ok(PaymentSettlementOutput::Locked(Box::new(PaymentLockReceipt {
///                             output_form, lock_id: req.lock_id, payment_asset_id: req.payment_asset_id, amount: req.amount,
///                             buyer_principal: req.buyer_principal, seller_principal: req.seller_principal, entitlement_id: req.entitlement_id,
///                             expiry_window: req.expiry_window, settled_tier: params.plan_params.minimum_settlement_tier,
///                             single_use_commit_receipt: commit_intent(req.buyer_signed_intent),
///                             settlement_digest: digest, outcome_envelope: envelope,
///                         })))
///                     }
///                     PaymentFreshInput::Release(req) => Ok(PaymentSettlementOutput::Released(Box::new(PaymentReleaseReceipt {
///                         output_form: req.input_form.expected_output_form(version), lock_id: req.lock_id, payment_asset_id: req.payment_asset_id,
///                         amount: req.amount, buyer_principal: req.buyer_principal, seller_principal: req.seller_principal,
///                         entitlement_id: req.entitlement_id, old_interval: req.old_interval, new_interval: req.new_interval,
///                         settled_tier: params.plan_params.minimum_settlement_tier,
///                         single_use_commit_receipt: commit_intent(req.release_signed_intent),
///                         settlement_digest: digest, outcome_envelope: envelope,
///                     }))),
///                     PaymentFreshInput::Refund(req) => Ok(PaymentSettlementOutput::Refunded(Box::new(PaymentRefundReceipt {
///                         output_form: req.input_form.expected_output_form(version), lock_id: req.lock_id, payment_asset_id: req.payment_asset_id,
///                         amount: req.amount, buyer_principal: req.buyer_principal, seller_principal: req.seller_principal,
///                         entitlement_id: req.entitlement_id, refund_trigger: req.refund_trigger,
///                         refunded_at_unix_seconds: req.observed_at_unix_seconds,
///                         settled_tier: params.plan_params.minimum_settlement_tier,
///                         single_use_commit_receipt: commit_intent(req.refund_signed_intent),
///                         settlement_digest: digest, outcome_envelope: envelope,
///                     }))),
///                 },
///                 PaymentCallEnvelope::ResumeByKey(resume) => {
///                     if self.ambiguous_on_resume {
///                         if let Ok(payment_err) = PaymentError::try_from_member_source(PaymentMemberErrorParams {
///                             disposition: PaymentDisposition::AmbiguousInFlightFailure,
///                             member_id: Some(params.plan_params.member_id),
///                             operation_kind: Some(resume.operation_kind),
///                             lock_id: Some(resume.lock_id),
///                             source: Box::new(ExampleInsufficientBalanceError { required_minor_units: 1 }),
///                             unconsumed_inputs: None,
///                         }) {
///                             return Err(payment_err);
///                         }
///                     }
///                     Ok(PaymentSettlementOutput::Locked(Box::new(PaymentLockReceipt {
///                         output_form: resume.expected_output_form, lock_id: resume.lock_id,
///                         payment_asset_id: self.known_asset.clone(), amount: self.known_amount,
///                         buyer_principal: self.buyer.clone(), seller_principal: self.seller.clone(),
///                         entitlement_id: build_entitlement_id(EntitlementIdConstructorParamsOverrides::default()),
///                         expiry_window: self.known_expiry, settled_tier: params.plan_params.minimum_settlement_tier,
///                         single_use_commit_receipt: build_single_use_commit_receipt(SingleUseCommitReceiptOverrides::default()),
///                         settlement_digest: digest, outcome_envelope: envelope,
///                     })))
///                 }
///             }
///         })
///     }
///
///     fn inspect_lock_status<'a>(
///         &'a self,
///         _params: PaymentPortParams,
///         payload: PaymentLockStatusQuery,
///     ) -> PaymentPortLockStatusFuture<'a> {
///         Box::pin(async move {
///             let known = payload.lock_id == self.known_lock_id;
///             Ok(PaymentLockStatusSnapshot {
///                 lock_id: payload.lock_id,
///                 lifecycle_state: if known {
///                     PaymentLockLifecycleState::ProvisionalLocked
///                 } else {
///                     PaymentLockLifecycleState::Absent
///                 },
///                 payment_asset_id: known.then(|| self.known_asset.clone()),
///                 amount: known.then_some(self.known_amount),
///                 expiry_window: known.then_some(self.known_expiry),
///                 settled_tier: known.then_some(SettlementTierIdentifier::Soft),
///                 observed_at_unix_seconds: payload.observed_at_unix_seconds,
///             })
///         })
///     }
/// }
///
/// fn assert_send<T: Send>() {}
/// fn assert_send_sync<T: Send + Sync + ?Sized>() {}
/// fn poll_ready<T>(
///     mut fut: std::pin::Pin<Box<dyn Future<Output = T> + Send + '_>>,
/// ) -> Result<T, Box<dyn std::error::Error>> {
///     let mut cx = Context::from_waker(Waker::noop());
///     match fut.as_mut().poll(&mut cx) {
///         Poll::Ready(value) => Ok(value),
///         Poll::Pending => Err("example future must resolve immediately".into()),
///     }
/// }
///
/// // Arrange
/// assert_send_sync::<dyn IPaymentPort>();
/// assert_send::<PaymentPortInvokeFuture<'_>>();
/// assert_send::<PaymentPortLockStatusFuture<'_>>();
/// let known_lock_id = PaymentLockId::try_new(PaymentLockIdConstructorParams { bytes: [0x41_u8; PAYMENT_LOCK_ID_BYTES] })?;
/// let absent_lock_id = PaymentLockId::try_new(PaymentLockIdConstructorParams { bytes: [0x42_u8; PAYMENT_LOCK_ID_BYTES] })?;
/// let native_asset = build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
///     form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
///     view: Some(PaymentAssetIdView::Caip19Native(build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
///         asset_kind: Some(PaymentAssetKindIdentifier::Native),
///         asset_id: Some([0x71_u8; BYTES64_IDENTIFIER_BYTES]),
///         caip19_asset_type: Some("eip155:8453/slip44:60".to_owned()),
///     }))),
/// });
/// let amount = CheckedPaymentAmount::try_new(CheckedPaymentAmountConstructorParams { minor_units: 1_000 })?;
/// let large_amount = CheckedPaymentAmount::try_new(CheckedPaymentAmountConstructorParams { minor_units: 5_000 })?;
/// let expiry = PublishedLockExpiryWindow::try_new(PublishedLockExpiryWindowConstructorParams { created_at_unix_seconds: 1_700_000_000, expires_at_unix_seconds: 1_700_003_600 })?;
/// let buyer = build_principal_id(PrincipalIdConstructorParamsOverrides {
///     view: Some(PrincipalIdView::EvmBytes20(build_evm_bytes20_principal_view(
///         EvmBytes20PrincipalViewOverrides { bytes: Some([0x11_u8; EVM_PRINCIPAL_ID_BYTES]) },
///     ))),
///     ..PrincipalIdConstructorParamsOverrides::default()
/// });
/// let seller = build_principal_id(PrincipalIdConstructorParamsOverrides {
///     view: Some(PrincipalIdView::EvmBytes20(build_evm_bytes20_principal_view(
///         EvmBytes20PrincipalViewOverrides { bytes: Some([0x22_u8; EVM_PRINCIPAL_ID_BYTES]) },
///     ))),
///     ..PrincipalIdConstructorParamsOverrides::default()
/// });
/// let entitlement = build_entitlement_id(EntitlementIdConstructorParamsOverrides::default());
/// let deployment = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
/// let params = PaymentPortParams {
///     plan_params: PaymentPlanParams {
///         member_id: PaymentIdentifier::Native,
///         operation_kind: PaymentOperationKind::CreateLock,
///         funding_mode: PaymentFundingMode::BuyerSelfFunded,
///         chain_id: build_eip155_caip2_chain_id(
///             Eip155Caip2ChainIdConstructorParamsOverrides::default(),
///         )
///         .into_caip2_chain_id(),
///         payment_asset_id: native_asset.clone(),
///         minimum_settlement_tier: SettlementTierIdentifier::Soft,
///         max_lock_expiry_window_seconds: 3_600,
///         call_deadline_millis: 5_000,
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     },
/// };
/// let context = PaymentExecutionContext {
///     idempotency_key: build_execution_stage_idempotency_key(
///         ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
///     ),
///     fencing_token: build_fencing_token(FencingTokenConstructorParamsOverrides::default()),
///     input_fingerprint: build_input_fingerprint(
///         InputFingerprintConstructorParamsOverrides::default(),
///     ),
///     observed_at_unix_seconds: 1_700_000_000,
/// };
/// let lock_form = PaymentInputFormDescriptor::LockCreation {
///     payment_identifier: PaymentIdentifier::Native,
///     chain_namespace: Caip2ChainNamespace::Eip155,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
///     payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
///     signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
///     minimum_settlement_tier: SettlementTierIdentifier::Soft,
/// };
/// let release_form = PaymentInputFormDescriptor::DeliveryRelease {
///     payment_identifier: PaymentIdentifier::Native,
///     chain_namespace: Caip2ChainNamespace::Eip155,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
///     payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
///     signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
///     delivery_statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
///     delivery_proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
///     minimum_settlement_tier: SettlementTierIdentifier::Soft,
/// };
/// let refund_form = PaymentInputFormDescriptor::ExpiryRefund {
///     payment_identifier: PaymentIdentifier::Native,
///     chain_namespace: Caip2ChainNamespace::Eip155,
///     principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
///     payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
///     signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
///     refund_trigger: ExpiryRefundTrigger::FreezeCutover,
///     minimum_settlement_tier: SettlementTierIdentifier::Soft,
/// };
/// let lock_payload = PaymentCallPayload {
///     context,
///     envelope: PaymentCallEnvelope::Fresh(Box::new(PaymentFreshInput::Lock(CreatePaymentLockRequest {
///         input_form: lock_form,
///         lock_id: known_lock_id,
///         payment_asset_id: native_asset.clone(),
///         amount,
///         funding_mode: PaymentFundingMode::BuyerSelfFunded,
///         buyer_principal: buyer.clone(),
///         seller_principal: seller.clone(),
///         entitlement_id: entitlement.clone(),
///         deployment_id: deployment.clone(),
///         expiry_window: expiry,
///         buyer_signed_intent: build_signed_intent_product(SignedIntentConstructorParamsOverrides {
///             view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
///                 EvmSignedIntentViewOverrides { action_kind: Some(IntentActionKind::Lock), ..EvmSignedIntentViewOverrides::default() },
///             ))),
///             ..SignedIntentConstructorParamsOverrides::default()
///         }),
///     }))),
/// };
/// let failing_lock_payload = PaymentCallPayload {
///     context,
///     envelope: PaymentCallEnvelope::Fresh(Box::new(PaymentFreshInput::Lock(CreatePaymentLockRequest {
///         input_form: lock_form,
///         lock_id: known_lock_id,
///         payment_asset_id: native_asset.clone(),
///         amount: large_amount,
///         funding_mode: PaymentFundingMode::BuyerSelfFunded,
///         buyer_principal: buyer.clone(),
///         seller_principal: seller.clone(),
///         entitlement_id: entitlement.clone(),
///         deployment_id: deployment,
///         expiry_window: expiry,
///         buyer_signed_intent: build_signed_intent_product(SignedIntentConstructorParamsOverrides {
///             view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
///                 EvmSignedIntentViewOverrides { action_kind: Some(IntentActionKind::Lock), ..EvmSignedIntentViewOverrides::default() },
///             ))),
///             ..SignedIntentConstructorParamsOverrides::default()
///         }),
///     }))),
/// };
/// let resume_request = PaymentResumeByKeyRequest {
///     operation_kind: PaymentOperationKind::CreateLock,
///     lock_id: known_lock_id,
///     expected_output_form: lock_form.expected_output_form(SettlementOutcomeRecordVersion::V1),
/// };
/// let borrowed_concrete = ExamplePaymentPort {
///     buyer_balance: 2_000, known_lock_id, known_asset: native_asset.clone(), known_amount: amount,
///     known_expiry: expiry, buyer: buyer.clone(), seller: seller.clone(), ambiguous_on_resume: false,
/// };
/// let borrowed_port: &dyn IPaymentPort = &borrowed_concrete;
/// let boxed_port: Box<dyn IPaymentPort> = Box::new(ExamplePaymentPort {
///     buyer_balance: 2_000, known_lock_id, known_asset: native_asset.clone(), known_amount: amount,
///     known_expiry: expiry, buyer: buyer.clone(), seller: seller.clone(), ambiguous_on_resume: false,
/// });
/// let shared_port: Arc<dyn IPaymentPort> = Arc::new(ExamplePaymentPort {
///     buyer_balance: 2_000, known_lock_id, known_asset: native_asset.clone(), known_amount: amount,
///     known_expiry: expiry, buyer: buyer.clone(), seller: seller.clone(), ambiguous_on_resume: false,
/// });
/// let ambiguous_port: Arc<dyn IPaymentPort> = Arc::new(ExamplePaymentPort {
///     buyer_balance: 2_000, known_lock_id, known_asset: native_asset.clone(), known_amount: amount,
///     known_expiry: expiry, buyer: buyer.clone(), seller: seller.clone(), ambiguous_on_resume: true,
/// });
/// let table: BTreeMap<PaymentIdentifier, Arc<dyn IPaymentPort>> =
///     BTreeMap::from([(PaymentIdentifier::Native, Arc::clone(&shared_port))]);
///
/// // Act
/// let lock_res = poll_ready(borrowed_port.invoke(params.clone(), lock_payload))?;
/// let release_res = poll_ready(boxed_port.invoke(
///     params.clone(),
///     PaymentCallPayload {
///         context,
///         envelope: PaymentCallEnvelope::Fresh(Box::new(PaymentFreshInput::Release(
///             ReleasePaymentOnDeliveryRequest {
///                 input_form: release_form,
///                 lock_id: known_lock_id,
///                 payment_asset_id: native_asset.clone(),
///                 amount,
///                 buyer_principal: buyer.clone(),
///                 seller_principal: seller.clone(),
///                 entitlement_id: entitlement.clone(),
///                 old_interval: build_interval_index(IntervalIndexConstructorParamsOverrides {
///                     form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
///                     view: Some(build_interval_index_view(IntervalIndexViewOverrides { interval: Some(0) })),
///                 }),
///                 new_interval: build_interval_index(IntervalIndexConstructorParamsOverrides {
///                     form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
///                     view: Some(build_interval_index_view(IntervalIndexViewOverrides { interval: Some(1) })),
///                 }),
///                 delivery_statement: build_delivery_statement_product(
///                     DeliveryStatementConstructorParamsOverrides {
///                         form_descriptor: Some(DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint),
///                         view: None,
///                     },
///                 ),
///                 delivery_proof: build_delivery_proof_product(
///                     DeliveryProofConstructorParamsOverrides {
///                         form_descriptor: Some(DeliveryProofFormDescriptor::SchnorrG2DirectMint),
///                         view: None,
///                     },
///                 ),
///                 release_signed_intent: build_signed_intent_product(SignedIntentConstructorParamsOverrides {
///                     view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
///                         EvmSignedIntentViewOverrides { action_kind: Some(IntentActionKind::Deliver), ..EvmSignedIntentViewOverrides::default() },
///                     ))),
///                     ..SignedIntentConstructorParamsOverrides::default()
///                 }),
///             },
///         ))),
///     },
/// ))?;
/// let Some(table_port) = table.get(&PaymentIdentifier::Native) else {
///     return Err("expected registered Native port".into());
/// };
/// let refund_res = poll_ready(table_port.invoke(
///     params.clone(),
///     PaymentCallPayload {
///         context,
///         envelope: PaymentCallEnvelope::Fresh(Box::new(PaymentFreshInput::Refund(
///             RefundPaymentOnExpiryRequest {
///                 input_form: refund_form,
///                 lock_id: known_lock_id,
///                 payment_asset_id: native_asset,
///                 amount,
///                 buyer_principal: buyer,
///                 seller_principal: seller,
///                 entitlement_id: entitlement,
///                 refund_trigger: ExpiryRefundTrigger::FreezeCutover,
///                 observed_at_unix_seconds: 1_700_003_600,
///                 refund_signed_intent: build_signed_intent_product(SignedIntentConstructorParamsOverrides {
///                     view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
///                         EvmSignedIntentViewOverrides { action_kind: Some(IntentActionKind::WithdrawLapsedLock), ..EvmSignedIntentViewOverrides::default() },
///                     ))),
///                     ..SignedIntentConstructorParamsOverrides::default()
///                 }),
///             },
///         ))),
///     },
/// ))?;
/// let resume_res = poll_ready(shared_port.invoke(params.clone(), PaymentCallPayload { context, envelope: PaymentCallEnvelope::ResumeByKey(resume_request) }))?;
/// let present_snap = poll_ready(shared_port.inspect_lock_status(params.clone(), PaymentLockStatusQuery { lock_id: known_lock_id, observed_at_unix_seconds: 1_700_000_100 }))?;
/// let absent_snap = poll_ready(shared_port.inspect_lock_status(params.clone(), PaymentLockStatusQuery { lock_id: absent_lock_id, observed_at_unix_seconds: 1_700_000_100 }))?;
/// let pre_effect_err_res = poll_ready(shared_port.invoke(params.clone(), failing_lock_payload))?;
/// let ambiguous_err_res = poll_ready(ambiguous_port.invoke(params, PaymentCallPayload { context, envelope: PaymentCallEnvelope::ResumeByKey(resume_request) }))?;
///
/// // Assert
/// let locked = lock_res?;
/// assert_eq!(locked.lifecycle_state(), PaymentLockLifecycleState::ProvisionalLocked);
/// assert_eq!(locked.output_form().finality_mode(), PaymentFinalityMode::Compensable);
/// let released = release_res?;
/// assert_eq!(released.lifecycle_state(), PaymentLockLifecycleState::ReleasedToSeller);
/// assert_eq!(released.output_form().finality_mode(), PaymentFinalityMode::Terminal);
/// let refunded = refund_res?;
/// assert_eq!(refunded.lifecycle_state(), PaymentLockLifecycleState::RefundedToBuyer);
/// assert_eq!(refunded.output_form().finality_mode(), PaymentFinalityMode::Terminal);
/// let resumed = resume_res?;
/// assert_eq!(resumed.lifecycle_state(), PaymentLockLifecycleState::ProvisionalLocked);
/// let present = present_snap?;
/// assert_eq!(present.lifecycle_state, PaymentLockLifecycleState::ProvisionalLocked);
/// assert_eq!(present.amount, Some(amount));
/// let absent = absent_snap?;
/// assert_eq!(absent.lifecycle_state, PaymentLockLifecycleState::Absent);
/// assert!(absent.payment_asset_id.is_none() && absent.amount.is_none() && absent.expiry_window.is_none() && absent.settled_tier.is_none());
/// let Err(pre_effect_err) = pre_effect_err_res else {
///     return Err("expected PreEffectFailure".into());
/// };
/// let expected_pre_effect_err = PaymentError::try_from_member_source(PaymentMemberErrorParams {
///     disposition: PaymentDisposition::PreEffectFailure,
///     member_id: Some(PaymentIdentifier::Native),
///     operation_kind: Some(PaymentOperationKind::CreateLock),
///     lock_id: Some(known_lock_id),
///     source: Box::new(ExampleInsufficientBalanceError { required_minor_units: 5_000 }),
///     unconsumed_inputs: Some(payment_port::declaration::UnconsumedPaymentInputs::from_signed_intent(
///         payment_port::declaration::UnconsumedPaymentInputsConstructorParams {
///             signed_intent: build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
///         },
///     )),
/// })?;
/// assert_eq!(pre_effect_err, expected_pre_effect_err);
/// assert_eq!(
///     pre_effect_err.downcast_member_source::<ExampleInsufficientBalanceError>(),
///     Some(&ExampleInsufficientBalanceError { required_minor_units: 5_000 })
/// );
/// let split = pre_effect_err.extract_unconsumed_inputs();
/// let Some(recovered_inputs) = split.unconsumed_inputs else {
///     return Err("expected intact UnconsumedPaymentInputs".into());
/// };
/// assert_eq!(recovered_inputs.signed_intent_form(), SignedIntentFormDescriptor::EvmEip712);
/// assert_eq!(split.error.recovery_action(), PaymentRecoveryAction::RecoverInputAndRetry);
/// let Err(ambiguous_err) = ambiguous_err_res else {
///     return Err("expected AmbiguousInFlightFailure".into());
/// };
/// let expected_ambiguous_err = PaymentError::try_from_member_source(PaymentMemberErrorParams {
///     disposition: PaymentDisposition::AmbiguousInFlightFailure,
///     member_id: Some(PaymentIdentifier::Native),
///     operation_kind: Some(PaymentOperationKind::CreateLock),
///     lock_id: Some(known_lock_id),
///     source: Box::new(ExampleInsufficientBalanceError { required_minor_units: 1 }),
///     unconsumed_inputs: None,
/// })?;
/// assert_eq!(ambiguous_err, expected_ambiguous_err);
/// assert_eq!(
///     ambiguous_err.downcast_member_source::<ExampleInsufficientBalanceError>(),
///     Some(&ExampleInsufficientBalanceError { required_minor_units: 1 })
/// );
/// assert!(ambiguous_err.into_unconsumed_inputs().is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IPaymentPort: Send + Sync {
    /// Executes a `Fresh` (`CreateLock`, `ReleaseOnDelivery`, `RefundOnExpiry`) or key-only `ResumeByKey` payment settlement operation under `params` and `payload`.
    fn invoke<'a>(
        &'a self,
        params: PaymentPortParams,
        payload: PaymentCallPayload,
    ) -> PaymentPortInvokeFuture<'a>;

    /// Queries read-only external payment-lock lifecycle state under `params` and `payload` without mutating external state or consuming single-use inputs.
    fn inspect_lock_status<'a>(
        &'a self,
        params: PaymentPortParams,
        payload: PaymentLockStatusQuery,
    ) -> PaymentPortLockStatusFuture<'a>;
}
