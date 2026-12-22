//! Direct return and `Send`-future type aliases for [`super`].

use std::future::Future;
use std::pin::Pin;

use crate::declaration::IdentityStageOutput;
use crate::error::IdentityStageError;

/// Direct two-arm `identity-stage-port` invocation outcome returning [`IdentityStageOutput`] or concrete-independent [`IdentityStageError`] with zero per-function return wrapper.
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-02, IW-03, IW-04, IW-05, IW-06, IW-07, EC-04, LC-13, X33
/// // Contract: IdentityStageCallReturn directly carries IdentityStageError for both pre-effect ValueRefusal (ReceiptFormRefusal with intact SignedIntent move recovery) and PreEffectFailure (opaque member-source downcasting with intact PairwisePairing move recovery), keeping Display and Debug secret-free.
/// // Arrange: a ValueRefusal ReceiptFormRefusal IdentityStageError holding an unconsumed SignedIntentProduct and a PreEffectFailure IdentityStageError holding a local opaque member error and unconsumed PairwisePairing wrappers, each returned directly as IdentityStageCallReturn alongside independent expected errors and expected single-use wrappers.
/// // Act: unwrap both Err arms, format Display and Debug, and downcast the opaque member source via both downcast_member_source_ref and Error::source.
/// // Assert: both outer IdentityStageError values equal their independent expected errors whole with matching dispositions, refusal detail, and unconsumed input form, Display and Debug contain non-secret descriptors and omit ExampleConcreteMemberError, both downcasts recover the exact local member error, and into_unconsumed_inputs recovers the exact SignedIntentProduct, WrapCoinsProduct, and SingleUseWrapper under constant-time equality.
/// use std::error::Error;
/// use std::fmt::{self, Display, Formatter};
///
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor,
///     SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
/// };
/// use identity_stage_port::declaration::{
///     IdentityStageInputSlot, IdentityStageOperationKind, IdentityStageUnconsumedInputs,
/// };
/// use identity_stage_port::error::{
///     IdentityStageDisposition, IdentityStageError, IdentityStageFailedCapability,
///     IdentityStagePreEffectDisposition, IdentityStagePreEffectMemberErrorParams,
///     IdentityStagePreEffectRecoveryAction, IdentityStagePreEffectRefusalDetail,
///     IdentityStagePreEffectRefusalParams, IdentityStageRefusalDetail,
///     IdentityStageUnconsumedInputForm,
/// };
/// use identity_stage_port::port::IdentityStageCallReturn;
/// use protocol_products::envelope_and_pop_forms::{
///     WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
///     build_signed_intent_product,
/// };
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct ExampleConcreteMemberError {
///     code: u16,
/// }
///
/// impl Display for ExampleConcreteMemberError {
///     fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
///         write!(f, "example_concrete_member_error({})", self.code)
///     }
/// }
///
/// impl Error for ExampleConcreteMemberError {}
///
/// // Arrange
/// let refusal_outcome: IdentityStageCallReturn = Err(IdentityStageError::pre_effect_refusal(
///     IdentityStagePreEffectRefusalParams {
///         detail: IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
///             operation: IdentityStageOperationKind::BindIdentity,
///             expected_slot: IdentityStageInputSlot::SignedIntent,
///         },
///         unconsumed_inputs: IdentityStageUnconsumedInputs::SignedIntent(Box::new(
///             build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
///         )),
///     },
/// ));
/// let expected_refusal = IdentityStageError::pre_effect_refusal(
///     IdentityStagePreEffectRefusalParams {
///         detail: IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
///             operation: IdentityStageOperationKind::BindIdentity,
///             expected_slot: IdentityStageInputSlot::SignedIntent,
///         },
///         unconsumed_inputs: IdentityStageUnconsumedInputs::SignedIntent(Box::new(
///             build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
///         )),
///     },
/// );
/// let presence_form = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///     declared_byte_length: 32,
/// };
/// let member_outcome: IdentityStageCallReturn =
///     Err(IdentityStageError::from_pre_effect_member_source(
///         IdentityStagePreEffectMemberErrorParams {
///             disposition: IdentityStagePreEffectDisposition::PreEffectFailure,
///             failed_capability: IdentityStageFailedCapability::Q17gReaderPairing,
///             recovery_action: IdentityStagePreEffectRecoveryAction::RetryAfterResolvingDependency,
///             member_source: Box::new(ExampleConcreteMemberError { code: 42 }),
///             unconsumed_inputs: IdentityStageUnconsumedInputs::PairwisePairing {
///                 pairwise_wrap_coins: Box::new(build_wrap_coins_product(
///                     WrapCoinsProductConstructorParamsOverrides {
///                         form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
///                         view: None,
///                     },
///                 )),
///                 presence_confirmation: build_public_single_use_wrapper(
///                     SingleUseWrapperConstructorParamsOverrides {
///                         form_descriptor: Some(presence_form),
///                         material: None,
///                     },
///                 ),
///             },
///         },
///     ));
/// let expected_member = IdentityStageError::from_pre_effect_member_source(
///     IdentityStagePreEffectMemberErrorParams {
///         disposition: IdentityStagePreEffectDisposition::PreEffectFailure,
///         failed_capability: IdentityStageFailedCapability::Q17gReaderPairing,
///         recovery_action: IdentityStagePreEffectRecoveryAction::RetryAfterResolvingDependency,
///         member_source: Box::new(ExampleConcreteMemberError { code: 42 }),
///         unconsumed_inputs: IdentityStageUnconsumedInputs::PairwisePairing {
///             pairwise_wrap_coins: Box::new(build_wrap_coins_product(
///                 WrapCoinsProductConstructorParamsOverrides {
///                     form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
///                     view: None,
///                 },
///             )),
///             presence_confirmation: build_public_single_use_wrapper(
///                 SingleUseWrapperConstructorParamsOverrides {
///                     form_descriptor: Some(presence_form),
///                     material: None,
///                 },
///             ),
///         },
///     },
/// );
///
/// let expected_signed_intent =
///     build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
/// let expected_wrap_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
///     form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
///     view: None,
/// });
/// let expected_presence =
///     build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
///         form_descriptor: Some(presence_form),
///         material: None,
///     });
///
/// // Act
/// let refusal_err = match refusal_outcome {
///     Ok(_) => return Err("expected refusal IdentityStageCallReturn".into()),
///     Err(err) => err,
/// };
/// let member_err = match member_outcome {
///     Ok(_) => return Err("expected member IdentityStageCallReturn".into()),
///     Err(err) => err,
/// };
/// let refusal_display = refusal_err.to_string();
/// let refusal_debug = format!("{refusal_err:?}");
/// let member_display = member_err.to_string();
/// let member_debug = format!("{member_err:?}");
/// let downcast_direct = member_err.downcast_member_source_ref::<ExampleConcreteMemberError>();
/// let downcast_source = member_err
///     .source()
///     .and_then(|source| source.downcast_ref::<ExampleConcreteMemberError>());
///
/// // Assert
/// assert_eq!(refusal_err, expected_refusal);
/// assert_eq!(refusal_err.disposition(), IdentityStageDisposition::ValueRefusal);
/// assert_eq!(
///     refusal_err.refusal_detail(),
///     Some(&IdentityStageRefusalDetail::ReceiptFormRefusal {
///         operation: IdentityStageOperationKind::BindIdentity,
///         expected_slot: IdentityStageInputSlot::SignedIntent,
///     })
/// );
/// assert_eq!(
///     refusal_err.unconsumed_input_form(),
///     IdentityStageUnconsumedInputForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712)
/// );
/// assert!(refusal_display.contains("value_refusal"));
/// assert!(refusal_debug.contains("SignedIntent"));
/// match refusal_err.into_unconsumed_inputs() {
///     IdentityStageUnconsumedInputs::SignedIntent(recovered_intent) => {
///         assert_eq!(*recovered_intent, expected_signed_intent);
///     }
///     IdentityStageUnconsumedInputs::None
///     | IdentityStageUnconsumedInputs::PairwisePairing { .. } => {
///         return Err("expected SignedIntent unconsumed inputs".into());
///     }
/// }
/// assert_eq!(member_err, expected_member);
/// assert_eq!(member_err.disposition(), IdentityStageDisposition::PreEffectFailure);
/// assert_eq!(downcast_direct, Some(&ExampleConcreteMemberError { code: 42 }));
/// assert_eq!(downcast_source, Some(&ExampleConcreteMemberError { code: 42 }));
/// assert!(member_display.contains("pre_effect_failure"));
/// assert!(!member_display.contains("ExampleConcreteMemberError"));
/// assert!(!member_debug.contains("ExampleConcreteMemberError"));
/// match member_err.into_unconsumed_inputs() {
///     IdentityStageUnconsumedInputs::PairwisePairing {
///         pairwise_wrap_coins,
///         presence_confirmation,
///     } => {
///         assert_eq!(*pairwise_wrap_coins, expected_wrap_coins);
///         assert_eq!(presence_confirmation, expected_presence);
///     }
///     IdentityStageUnconsumedInputs::None
///     | IdentityStageUnconsumedInputs::SignedIntent(_) => {
///         return Err("expected PairwisePairing unconsumed inputs".into());
///     }
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub type IdentityStageCallReturn = Result<IdentityStageOutput, IdentityStageError>;

/// Heap-allocated `Send` future returned by [`super::IIdentityStagePort::invoke`], borrowing `&'a self` without imposing `'static` on implementers and resolving directly to [`IdentityStageCallReturn`].
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-02, IW-03, IW-04, IW-05, IW-06, IW-07, EC-04, LC-13, X33
/// // Contract: IdentityStageCallFuture<'a> is a Send future borrowing non-'static &'a self and resolving directly to IdentityStageCallReturn across key-only ResumeByKey reconciliation without re-supplying single-use wrappers.
/// // Arrange: a stack-local implementer borrowing a non-'static capability tag, dispatched through &dyn IIdentityStagePort with a key-only ResumeByKey payload returning AlreadyClaimedSingleUseOutput, paired with an expected whole IdentityStageError.
/// // Act: dispatch invoke through &dyn IIdentityStagePort, verify Future<Output = IdentityStageCallReturn> + Send, and poll to completion with Waker::noop().
/// // Assert: the borrowed future resolves to Err equal to the expected SettledPostEffectFailure AlreadyClaimedSingleUseOutput IdentityStageError whole with empty IdentityStageUnconsumedInputs::None.
/// use std::collections::BTreeSet;
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionStageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
/// };
/// use identity_stage_port::declaration::{
///     IdentityCustodyCapability, IdentityDeviceRole, IdentitySigningOrigin,
///     IdentityStageInvocationEnvelope, IdentityStageOperationPlanParams, IdentityStagePayload,
///     IdentityStagePlanParameters, IdentityStagePlanParametersConstructorParams,
///     IdentityStagePortParams, IdentityStageUnconsumedInputs, IdentitySubmissionMode,
///     RotatePqKeyCommitmentPlanParams,
/// };
/// use identity_stage_port::error::{
///     IdentityStageDisposition, IdentityStageError, IdentityStageFailedCapability,
///     IdentityStageSettledOrInFlightRefusalDetail, IdentityStageSettledOrInFlightRefusalParams,
/// };
/// use identity_stage_port::port::{
///     IIdentityStagePort, IdentityStageCallFuture, IdentityStageCallReturn,
/// };
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace,
/// };
///
/// struct BorrowedReconcilePort<'a> {
///     capability: &'a IdentityStageFailedCapability,
/// }
///
/// impl IIdentityStagePort for BorrowedReconcilePort<'_> {
///     fn invoke<'a>(
///         &'a self,
///         _params: IdentityStagePortParams,
///         payload: IdentityStagePayload,
///     ) -> IdentityStageCallFuture<'a> {
///         let failed_capability = *self.capability;
///         Box::pin(async move {
///             match payload.envelope {
///                 IdentityStageInvocationEnvelope::ResumeByKey => {
///                     Err(IdentityStageError::settled_or_in_flight_refusal(
///                         IdentityStageSettledOrInFlightRefusalParams {
///                             detail: IdentityStageSettledOrInFlightRefusalDetail::AlreadyClaimedSingleUseOutput,
///                             failed_capability,
///                         },
///                     ))
///                 }
///                 IdentityStageInvocationEnvelope::Fresh(input) => {
///                     Err(IdentityStageError::settled_or_in_flight_refusal(
///                         IdentityStageSettledOrInFlightRefusalParams {
///                             detail: IdentityStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight,
///                             failed_capability: IdentityStageFailedCapability::from_operation_kind(
///                                 input.operation_kind(),
///                             ),
///                         },
///                     ))
///                 }
///             }
///         })
///     }
/// }
///
/// fn assert_send_future<F: Future<Output = IdentityStageCallReturn> + Send>(future: F) -> F {
///     future
/// }
///
/// // Arrange
/// let local_capability = IdentityStageFailedCapability::PqKeyCommitmentRotation;
/// let implementer = BorrowedReconcilePort {
///     capability: &local_capability,
/// };
/// let port: &dyn IIdentityStagePort = &implementer;
/// let caip2 = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///     namespace: Caip2ChainNamespace::ChainPq,
///     chain_id: 512_001,
/// })?;
/// let plan_params = IdentityStagePlanParameters::try_new(
///     IdentityStagePlanParametersConstructorParams {
///         chain_forms: SuiteChainFormsIdentifier::ChainPq,
///         caip2_chain_id: caip2,
///         signing_origin: IdentitySigningOrigin::LocalCustodyKey,
///         acting_device_role: IdentityDeviceRole::Root,
///         required_custody_capabilities: BTreeSet::from([IdentityCustodyCapability::Signing]),
///         admit_crash_repetition: false,
///         operation_params: IdentityStageOperationPlanParams::RotatePqKeyCommitment(
///             RotatePqKeyCommitmentPlanParams {
///                 submission_mode: IdentitySubmissionMode::RelayerSubmitted,
///             },
///         ),
///     },
/// )?;
/// let params = IdentityStagePortParams { plan_params };
/// let payload = IdentityStagePayload {
///     idempotency_key: build_execution_stage_idempotency_key(
///         ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
///     ),
///     envelope: IdentityStageInvocationEnvelope::ResumeByKey,
/// };
/// let expected_err = IdentityStageError::settled_or_in_flight_refusal(
///     IdentityStageSettledOrInFlightRefusalParams {
///         detail: IdentityStageSettledOrInFlightRefusalDetail::AlreadyClaimedSingleUseOutput,
///         failed_capability: IdentityStageFailedCapability::PqKeyCommitmentRotation,
///     },
/// );
///
/// // Act
/// let mut future = assert_send_future(port.invoke(params, payload));
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match future.as_mut().poll(&mut cx) {
///     Poll::Ready(result) => result,
///     Poll::Pending => return Err("borrowed future unexpectedly pending".into()),
/// };
///
/// // Assert
/// let err = match outcome {
///     Ok(_) => return Err("expected settled refusal from ResumeByKey".into()),
///     Err(err) => err,
/// };
/// assert_eq!(err, expected_err);
/// assert_eq!(
///     err.disposition(),
///     IdentityStageDisposition::SettledPostEffectFailure
/// );
/// let recovered = err.into_unconsumed_inputs();
/// assert!(recovered.is_empty());
/// assert!(matches!(recovered, IdentityStageUnconsumedInputs::None));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub type IdentityStageCallFuture<'a> =
    Pin<Box<dyn Future<Output = IdentityStageCallReturn> + Send + 'a>>;
