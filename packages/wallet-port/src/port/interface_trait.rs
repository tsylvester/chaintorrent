//! Direct two-arm port-call outcome alias [`WalletPortCallReturn`], heap-allocated sendable future alias [`WalletPortCallFuture`], and dynamically dispatchable [`IWalletPort`] trait for [`super`].

use std::future::Future;
use std::pin::Pin;

use crate::declaration::WalletOutput;
use crate::error::WalletError;

use super::interface::{WalletPortParams, WalletPortPayload};

/// Direct two-arm port call return delivering move-only [`WalletOutput`] or uniquely owned thread-safe [`WalletError`] with zero return wrapper (`IW-07`, `BS32`).
pub type WalletPortCallReturn = Result<WalletOutput, WalletError>;

/// Heap-allocated [`Send`] future returned by [`IWalletPort::invoke`], tying lifetime `'a` strictly to `&'a self`.
pub type WalletPortCallFuture<'a> = Pin<Box<dyn Future<Output = WalletPortCallReturn> + Send + 'a>>;

/// Cohesive dynamically dispatchable (`dyn`-compatible) signing-only external wallet port trait implemented whole by every external wallet adapter and `wallet-port/port_substitute` (`IW-07`, `BS32`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07, BS32
/// // Contract: IWalletPort is dyn-compatible and Send + Sync across &dyn, Box<dyn>, and Arc<dyn>, executing Chain_PQ ct_signIntent ML-DSA-87 signing through assemble_signed_intent and single-use OutputEmission commitment while preserving unsigned intent fields unchanged.
/// // Arrange: an example Chain_PQ WalletConnect IWalletPort returning a 4,627-byte ML-DSA-87 SignedIntentProduct, a RotatePqKeyCommitment Chain_PQ WalletPortParams, and three identical Fresh WalletPortPayload values carrying a PresenceConfirmationNonce ticket.
/// // Act: assert Send + Sync on dyn IWalletPort and Send on WalletPortCallFuture, invoke &dyn, Box<dyn>, and Arc<dyn> IWalletPort, poll each future, and decode the emitted SignedIntentProduct receipt.
/// // Assert: all three dynamic dispatches resolve Ready(Ok(WalletOutput)) with 4,627-byte PqNativeMlDsa87, OutputEmission presence commit receipt, and byte-for-byte unchanged unsigned chain, contract, nonce, expiry, digest, and scheme fields.
/// use std::collections::BTreeSet;
/// use std::future::Future;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, InputFingerprint,
///     InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalView,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     ChainPqCaip2ChainId, ChainPqCaip2ChainIdConstructorParams, IntentActionKind, IntentNonce,
///     IntentNonceConstructorParams, SignedIntentFormDescriptor, SignedIntentReceiptParams,
///     SignedIntentView,
/// };
/// use protocol_products::key_commitment::{
///     ML_DSA_87_SIGNATURE_BYTES, ReplayKeyingModeIdentifier, SignatureSchemeId,
/// };
/// use wallet_port::declaration::{
///     AssembleSignedIntentParams, ChainPqCaip10AccountId, ChainPqCaip10AccountIdConstructorParams,
///     ChainPqSigningRequestView, MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES, WalletCallBounds,
///     WalletCallBoundsConstructorParams, WalletCustodyIsolationPosture, WalletDeclarationError,
///     WalletExecutionContext, WalletExecutionContextConstructorParams, WalletIdentifier,
///     WalletInput, WalletOperationKind, WalletOutput, WalletPqAnchorRequirement,
///     WalletPresenceTicketPolicy, WalletSessionAuthPolicy, WalletSessionBinding,
///     WalletSessionBindingConstructorParams, WalletSessionBindingReceiptParams,
///     WalletSessionBindingView, WalletSessionFormDescriptor, WalletSigningProtocol,
///     WalletSigningRequest, WalletSigningRequestConstructorParams,
///     WalletSigningRequestFormDescriptor, WalletSigningRequestReceiptParams,
///     WalletSigningRequestView, WalletStagePlanParams, WalletStagePlanParamsConstructorParams,
/// };
/// use wallet_port::error::{
///     LiveWalletRefusalDetail, LiveWalletRefusalErrorParams, RecoverableWalletDisposition,
///     WalletError, WalletFailedCapability, WalletRecoveryAction, WalletRefusedSlot,
/// };
/// use wallet_port::port::{
///     IWalletPort, WalletInvocationEnvelope, WalletPortCallFuture, WalletPortParams,
///     WalletPortPayload,
/// };
///
/// fn live_refusal(
///     failed_capability: WalletFailedCapability,
///     detail: LiveWalletRefusalDetail,
///     unconsumed_presence_ticket: Option<SingleUseWrapper>,
/// ) -> WalletError {
///     WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
///         disposition: RecoverableWalletDisposition::ValueRefusal,
///         failed_capability,
///         member_id: Some(WalletIdentifier::WalletConnect),
///         recovery_action: WalletRecoveryAction::CorrectRequestOrAccessScope,
///         detail,
///         unconsumed_presence_ticket,
///     })
/// }
///
/// fn declaration_refusal(
///     failed_capability: WalletFailedCapability,
///     error: WalletDeclarationError,
///     unconsumed_presence_ticket: Option<SingleUseWrapper>,
/// ) -> WalletError {
///     live_refusal(
///         failed_capability,
///         LiveWalletRefusalDetail::DeclarationValidation {
///             error: Box::new(error),
///         },
///         unconsumed_presence_ticket,
///     )
/// }
///
/// fn operation_refusal(
///     received: WalletOperationKind,
///     unconsumed_presence_ticket: Option<SingleUseWrapper>,
/// ) -> WalletError {
///     live_refusal(
///         WalletFailedCapability::ReceiptAndIsolationGate,
///         LiveWalletRefusalDetail::ReceiptFormRefusal {
///             refused_slot: WalletRefusedSlot::Operation { received },
///         },
///         unconsumed_presence_ticket,
///     )
/// }
///
/// struct ExampleChainPqWalletPort;
///
/// impl IWalletPort for ExampleChainPqWalletPort {
///     fn invoke<'a>(
///         &'a self,
///         params: WalletPortParams,
///         payload: WalletPortPayload,
///     ) -> WalletPortCallFuture<'a> {
///         Box::pin(async move {
///             let WalletInvocationEnvelope::Fresh(mut input) = payload.envelope;
///             input.validate_signing_only_isolation().map_err(|err| {
///                 declaration_refusal(
///                     WalletFailedCapability::ReceiptAndIsolationGate,
///                     err,
///                     input.presence_ticket.take(),
///                 )
///             })?;
///             let _session_view = input
///                 .session_binding
///                 .decode_receipt(WalletSessionBindingReceiptParams {
///                     accepted_form: params.plan_params.expected_session_form(),
///                 })
///                 .map_err(|err| {
///                     declaration_refusal(
///                         WalletFailedCapability::ReceiptAndIsolationGate,
///                         err,
///                         input.presence_ticket.take(),
///                     )
///                 })?;
///             let Some(request) = input.signing_request.take() else {
///                 return Err(operation_refusal(
///                     input.operation,
///                     input.presence_ticket.take(),
///                 ));
///             };
///             let request_view = request
///                 .decode_receipt(WalletSigningRequestReceiptParams {
///                     accepted_form: WalletSigningRequestFormDescriptor::ChainPqSignIntent,
///                 })
///                 .map_err(|err| {
///                     declaration_refusal(
///                         WalletFailedCapability::ReceiptAndIsolationGate,
///                         err,
///                         input.presence_ticket.take(),
///                     )
///                 })?;
///             let signed = request_view
///                 .assemble_signed_intent(AssembleSignedIntentParams {
///                     signature_bytes: vec![0x77_u8; ML_DSA_87_SIGNATURE_BYTES],
///                 })
///                 .map_err(|err| {
///                     declaration_refusal(
///                         WalletFailedCapability::ExplicitNonceIntentSigning,
///                         err,
///                         input.presence_ticket.take(),
///                     )
///                 })?;
///             let presence_commit_receipt = match input.presence_ticket.take() {
///                 Some(ticket) => Some(
///                     ticket
///                         .commit(SingleUseCommitParams {
///                             mode: SingleUseCommitMode::OutputEmission,
///                         })
///                         .map_err(|commit_err| {
///                             operation_refusal(input.operation, Some(commit_err.into_unconsumed()))
///                         })?,
///                 ),
///                 None => None,
///             };
///             Ok(WalletOutput {
///                 operation: input.operation,
///                 verified_session: input.session_binding,
///                 signed_intent: Some(signed),
///                 presence_commit_receipt,
///             })
///         })
///     }
/// }
///
/// fn assert_send<T: Send>() {}
/// fn assert_send_sync<T: Send + Sync + ?Sized>() {}
///
/// // Arrange
/// assert_send_sync::<dyn IWalletPort>();
/// assert_send::<WalletPortCallFuture<'_>>();
/// let chain_id = ChainPqCaip2ChainId::try_new(ChainPqCaip2ChainIdConstructorParams {
///     chain_id: 512_001,
/// })?;
/// let signer_account = ChainPqCaip10AccountId::try_new(ChainPqCaip10AccountIdConstructorParams {
///     chain_id: chain_id.clone(),
///     address_bytes: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
/// })?;
/// let target_contract = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
///     view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
///         bytes: [0x91_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })?;
/// let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
///     replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     counter: 9,
/// })?;
/// let params = WalletPortParams {
///     plan_params: WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
///         operation: WalletOperationKind::SignExplicitNonceIntent,
///         target_chain_id: chain_id.as_caip2_chain_id().clone(),
///         expected_signing_protocol: WalletSigningProtocol::ChainPqCtSignIntent,
///         expected_session_form: WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
///         expected_signing_request_form: Some(WalletSigningRequestFormDescriptor::ChainPqSignIntent),
///         expected_signer_account: signer_account.as_caip10_account_id().clone(),
///         allowed_target_contracts: BTreeSet::from([target_contract]),
///         allowed_actions: BTreeSet::from([IntentActionKind::RotatePqKeyCommitment]),
///         allowed_signing_schemes: BTreeSet::from([SignatureSchemeId::MlDsa87]),
///         pq_anchor_requirement: WalletPqAnchorRequirement::RotationGuardedMlDsa87,
///         presence_ticket_policy: WalletPresenceTicketPolicy::MandatoryConfirmation,
///         session_auth_policy: WalletSessionAuthPolicy::NoTransportAuthSecret,
///         call_bounds: WalletCallBounds::try_new(WalletCallBoundsConstructorParams {
///             signing_deadline_millis: 30_000,
///             max_rpc_response_bytes: MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES,
///             max_transient_retries: 1,
///             initial_backoff_millis: Some(200),
///             max_backoff_millis: Some(1_000),
///         })?,
///     })?,
/// };
/// let execution_context = WalletExecutionContext::try_new(WalletExecutionContextConstructorParams {
///     idempotency_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///         scope_kind: IdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     })?,
///     input_fingerprint: InputFingerprint::try_new(InputFingerprintConstructorParams {
///         digest: KeyedDigest {
///             bytes: [0x33_u8; KEYED_DIGEST_BYTE_LENGTH],
///         },
///     })?,
/// })?;
/// let session_binding = WalletSessionBinding::try_new(WalletSessionBindingConstructorParams {
///     form_descriptor: WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
///     view: WalletSessionBindingView {
///         wallet_identifier: WalletIdentifier::WalletConnect,
///         active_chain_id: chain_id.as_caip2_chain_id().clone(),
///         active_account: signer_account.as_caip10_account_id().clone(),
///         signing_protocol: WalletSigningProtocol::ChainPqCtSignIntent,
///         signer_scheme: SignatureSchemeId::MlDsa87,
///         signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///         isolation_posture: WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets,
///     },
/// })?;
/// let signing_request = WalletSigningRequest::try_new(WalletSigningRequestConstructorParams {
///     form_descriptor: WalletSigningRequestFormDescriptor::ChainPqSignIntent,
///     view: WalletSigningRequestView::ChainPqSignIntent(ChainPqSigningRequestView {
///         chain_id,
///         target_contract: [0x91_u8; BYTES64_IDENTIFIER_BYTES],
///         acting_identity: [0x23_u8; BYTES64_IDENTIFIER_BYTES],
///         expected_signer_account: signer_account,
///         action_kind: IntentActionKind::RotatePqKeyCommitment,
///         intent_nonce,
///         expires_at_unix_seconds: 1_900_000_900,
///         unsigned_intent_digest: [0x67_u8; BYTES64_IDENTIFIER_BYTES],
///         call_payload: vec![0xCA, 0xFE, 0xBA, 0xBE],
///         expected_signer_scheme: SignatureSchemeId::MlDsa87,
///         expected_signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })?;
/// let make_payload = || -> Result<WalletPortPayload, Box<dyn std::error::Error>> {
///     let ticket = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///         form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
///             material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///             declared_byte_length: 16,
///         },
///         material: SingleUseMaterial::Public(vec![0x7A_u8; 16]),
///     })?;
///     Ok(WalletPortPayload {
///         execution_context,
///         envelope: WalletInvocationEnvelope::Fresh(WalletInput {
///             operation: WalletOperationKind::SignExplicitNonceIntent,
///             session_binding: session_binding.clone(),
///             signing_request: Some(signing_request.clone()),
///             signer_key_commitment: None,
///             pq_rotation_anchor: None,
///             presence_ticket: Some(ticket),
///             session_auth_token: None,
///         }),
///     })
/// };
/// let concrete = ExampleChainPqWalletPort;
/// let borrowed_port: &dyn IWalletPort = &concrete;
/// let boxed_port: Box<dyn IWalletPort> = Box::new(ExampleChainPqWalletPort);
/// let shared_port: Arc<dyn IWalletPort> = Arc::new(ExampleChainPqWalletPort);
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let Poll::Ready(borrowed_res) = borrowed_port.invoke(params.clone(), make_payload()?).as_mut().poll(&mut cx) else {
///     return Err("borrowed future must resolve immediately".into());
/// };
/// let Poll::Ready(boxed_res) = boxed_port.invoke(params.clone(), make_payload()?).as_mut().poll(&mut cx) else {
///     return Err("boxed future must resolve immediately".into());
/// };
/// let Poll::Ready(shared_res) = shared_port.invoke(params, make_payload()?).as_mut().poll(&mut cx) else {
///     return Err("shared future must resolve immediately".into());
/// };
///
/// // Assert
/// for output in [borrowed_res?, boxed_res?, shared_res?] {
///     assert_eq!(output.operation, WalletOperationKind::SignExplicitNonceIntent);
///     let Some(receipt) = output.presence_commit_receipt else {
///         return Err("expected SingleUseCommitReceipt".into());
///     };
///     assert_eq!(receipt.commit_mode, SingleUseCommitMode::OutputEmission);
///     let Some(signed_intent) = output.signed_intent else {
///         return Err("expected SignedIntentProduct".into());
///     };
///     assert_eq!(signed_intent.form_descriptor(), SignedIntentFormDescriptor::PqNativeMlDsa87);
///     let SignedIntentView::PqNativeMlDsa87(view) = signed_intent.decode_receipt(
///         SignedIntentReceiptParams {
///             accepted_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///         },
///     )? else {
///         return Err("expected PqNativeMlDsa87 view".into());
///     };
///     assert_eq!(view.chain_id, 512_001);
///     assert_eq!(view.target_contract, [0x91_u8; BYTES64_IDENTIFIER_BYTES]);
///     assert_eq!(view.intent_nonce, intent_nonce);
///     assert_eq!(view.expires_at_unix_seconds, 1_900_000_900);
///     assert_eq!(
///         view.unsigned_intent_digest,
///         [0x67_u8; BYTES64_IDENTIFIER_BYTES]
///     );
///     assert_eq!(view.signer_scheme, SignatureSchemeId::MlDsa87);
///     assert_eq!(view.signature_bytes.len(), ML_DSA_87_SIGNATURE_BYTES);
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IWalletPort: Send + Sync {
    /// Executes a single signing-only external wallet session inspection or explicit-`IntentNonce` intent signature request under `params` and `payload`.
    fn invoke<'a>(
        &'a self,
        params: WalletPortParams,
        payload: WalletPortPayload,
    ) -> WalletPortCallFuture<'a>;
}
