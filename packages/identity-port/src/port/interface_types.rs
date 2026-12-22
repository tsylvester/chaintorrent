//! Direct return and `Send`-future type aliases for [`super`].

use std::future::Future;
use std::pin::Pin;

use crate::declaration::IdentityPortOutput;
use crate::error::IdentityError;

/// Direct two-arm `identity-port` invocation outcome returning [`IdentityPortOutput`] or concrete-independent [`IdentityError`] with zero per-function return wrapper.
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-03, PC-01, PC-02, S42
/// // Contract: IdentityPortCallReturn surfaces unaccepted pre-decode slot forms as concrete-independent IdentityError (ValueRefusal, ReceiptFormRefusal) while recovering unconsumed SingleUseWrapper inputs by move.
/// // Arrange: a secret-backed SingleUseWrapper moved into an IdentityError ValueRefusal carrying ReceiptFormRefusal { expected_slot: Principal } returned directly as IdentityPortCallReturn, paired with an expected whole IdentityError and expected SingleUseWrapper.
/// // Act: inspect the Err arm of IdentityPortCallReturn, format Display, compare whole outer IdentityError, and extract unconsumed single-use inputs.
/// // Assert: outcome is Err equal to the expected ValueRefusal ReceiptFormRefusal IdentityError whole, Display is secret-free, and into_unconsumed_single_use_inputs returns the intact SingleUseWrapper under constant-time equality.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
///     build_single_use_wrapper,
/// };
/// use identity_port::declaration::{
///     IdentityCapabilityLayer, IdentityOperationKind, IdentitySlotIdentifier,
/// };
/// use identity_port::error::{
///     IdentityError, IdentityRecoverableDisposition, IdentityRecoverableRefusalDetail,
///     IdentityRecoverableRefusalErrorParams, IdentityRecoveryAction,
/// };
/// use identity_port::port::IdentityPortCallReturn;
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::IdentitySigningKey {
///     declared_byte_length: 32,
/// };
/// let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
/// let secret_bytes = b"SECRET_SHOULD_NEVER_APPEAR_32LEN".to_vec();
/// let unconsumed = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
///     form_descriptor: Some(single_use_form),
///     material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
///         SecretWrapperConstructorParamsOverrides {
///             form_descriptor: Some(secret_form),
///             secret_bytes: Some(secret_bytes.clone()),
///         },
///     ))),
/// });
/// let expected_unconsumed = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
///     form_descriptor: Some(single_use_form),
///     material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
///         SecretWrapperConstructorParamsOverrides {
///             form_descriptor: Some(secret_form),
///             secret_bytes: Some(secret_bytes.clone()),
///         },
///     ))),
/// });
/// let expected_err = IdentityError::from_recoverable_refusal(
///     IdentityRecoverableRefusalErrorParams {
///         disposition: IdentityRecoverableDisposition::ValueRefusal,
///         operation: IdentityOperationKind::BindPublisherAuthority,
///         capability_layer: IdentityCapabilityLayer::PrincipalAccount,
///         recovery_action: IdentityRecoveryAction::ProvideAcceptedSlotForm,
///         detail: IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
///             expected_slot: IdentitySlotIdentifier::Principal,
///         },
///         unconsumed_single_use_inputs: vec![build_single_use_wrapper(
///             SingleUseWrapperConstructorParamsOverrides {
///                 form_descriptor: Some(single_use_form),
///                 material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
///                     SecretWrapperConstructorParamsOverrides {
///                         form_descriptor: Some(secret_form),
///                         secret_bytes: Some(secret_bytes),
///                     },
///                 ))),
///             },
///         )],
///     },
/// );
/// let outcome: IdentityPortCallReturn = Err(IdentityError::from_recoverable_refusal(
///     IdentityRecoverableRefusalErrorParams {
///         disposition: IdentityRecoverableDisposition::ValueRefusal,
///         operation: IdentityOperationKind::BindPublisherAuthority,
///         capability_layer: IdentityCapabilityLayer::PrincipalAccount,
///         recovery_action: IdentityRecoveryAction::ProvideAcceptedSlotForm,
///         detail: IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
///             expected_slot: IdentitySlotIdentifier::Principal,
///         },
///         unconsumed_single_use_inputs: vec![unconsumed],
///     },
/// ));
///
/// // Act
/// let err = match outcome {
///     Ok(_) => return Err("expected refusal IdentityPortCallReturn".into()),
///     Err(err) => err,
/// };
/// let display = err.to_string();
///
/// // Assert
/// assert_eq!(err, expected_err);
/// assert!(!display.contains("SECRET_SHOULD_NEVER_APPEAR"));
/// let recovered = err.into_unconsumed_single_use_inputs();
/// assert_eq!(recovered, vec![expected_unconsumed]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub type IdentityPortCallReturn = Result<IdentityPortOutput, IdentityError>;

/// Heap-allocated `Send` future returned by [`super::IIdentityPort::invoke`], borrowing `&'a self` without imposing `'static` on implementers and resolving directly to [`IdentityPortCallReturn`].
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-03, PC-01, PC-02, S42
/// // Contract: IdentityPortCallFuture<'a> is a Send future borrowing non-'static &'a self and resolving directly to IdentityPortCallReturn.
/// // Arrange: a stack-local implementer borrowing a non-'static tag and returning an Err(IdentityError) inside IdentityPortCallFuture<'a>, paired with the expected whole IdentityError.
/// // Act: dispatch invoke through &dyn IIdentityPort, assert the future satisfies Future<Output = IdentityPortCallReturn> + Send, and poll it to completion with Waker::noop().
/// // Assert: the borrowed future resolves to Err equal to the expected ValueRefusal ReceiptFormRefusal IdentityError whole.
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
/// };
/// use identity_port::declaration::{
///     EscrowIdentityCommitmentFormDescriptor, IdentityCallPayload, IdentityCapabilityLayer,
///     IdentityOperationKind, IdentityPlanParams, IdentityPortInput, IdentityPortParams,
///     IdentitySlotIdentifier, ZeroMaintainerEscrowRequest,
/// };
/// use identity_port::error::{
///     IdentityError, IdentityRecoverableDisposition, IdentityRecoverableRefusalDetail,
///     IdentityRecoverableRefusalErrorParams, IdentityRecoveryAction,
/// };
/// use identity_port::port::{IIdentityPort, IdentityPortCallFuture, IdentityPortCallReturn};
/// use protocol_products::compatibility_suite::{
///     DeploymentAuthorityPosture, HashCardUpstreamAttestationView, SuiteChainFormsIdentifier,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides,
///     ParameterSetDigestConstructorParamsOverrides, build_deployment_id,
///     build_parameter_set_digest,
/// };
///
/// struct BorrowedTagPort<'a> {
///     expected_operation: &'a IdentityOperationKind,
/// }
///
/// impl IIdentityPort for BorrowedTagPort<'_> {
///     fn invoke<'a>(
///         &'a self,
///         params: IdentityPortParams,
///         _payload: IdentityCallPayload,
///     ) -> IdentityPortCallFuture<'a> {
///         let expected = *self.expected_operation;
///         Box::pin(async move {
///             let expected_slot = if expected == params.plan_params.operation {
///                 IdentitySlotIdentifier::Deployment
///             } else {
///                 IdentitySlotIdentifier::Principal
///             };
///             Err(IdentityError::from_recoverable_refusal(
///                 IdentityRecoverableRefusalErrorParams {
///                     disposition: IdentityRecoverableDisposition::ValueRefusal,
///                     operation: params.plan_params.operation,
///                     capability_layer: IdentityCapabilityLayer::PrincipalAccount,
///                     recovery_action: IdentityRecoveryAction::ProvideAcceptedSlotForm,
///                     detail: IdentityRecoverableRefusalDetail::ReceiptFormRefusal { expected_slot },
///                     unconsumed_single_use_inputs: Vec::new(),
///                 },
///             ))
///         })
///     }
/// }
///
/// fn assert_send_future<F: Future<Output = IdentityPortCallReturn> + Send>(future: F) -> F {
///     future
/// }
///
/// // Arrange
/// let local_expected = IdentityOperationKind::BindPublisherAuthority;
/// let implementer = BorrowedTagPort {
///     expected_operation: &local_expected,
/// };
/// let port: &dyn IIdentityPort = &implementer;
/// let params = IdentityPortParams {
///     plan_params: IdentityPlanParams {
///         operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
///         authority_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
///         chain_forms: SuiteChainFormsIdentifier::ChainPq,
///         require_distinct_layer_keys: true,
///         allow_launch_stage_ed25519_handshake: false,
///     },
/// };
/// let payload = IdentityCallPayload {
///     idempotency_key: build_stage_idempotency_key(
///         StageIdempotencyKeyConstructorParamsOverrides::default(),
///     ),
///     input: IdentityPortInput::CommitEscrow(ZeroMaintainerEscrowRequest {
///         escrow_form: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
///         deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
///         asset_root: [0x66_u8; BYTES64_IDENTIFIER_BYTES],
///         escrow_parameter_set: build_parameter_set_digest(
///             ParameterSetDigestConstructorParamsOverrides::default(),
///         ),
///         source_provenance: "registry:chaintorrent/pkg@1.0.0".to_owned(),
///         upstream_attestation: HashCardUpstreamAttestationView::RecordedAbsence,
///         superseded_dead_root: None,
///     }),
/// };
/// let expected_err = IdentityError::from_recoverable_refusal(
///     IdentityRecoverableRefusalErrorParams {
///         disposition: IdentityRecoverableDisposition::ValueRefusal,
///         operation: IdentityOperationKind::CommitZeroMaintainerEscrow,
///         capability_layer: IdentityCapabilityLayer::PrincipalAccount,
///         recovery_action: IdentityRecoveryAction::ProvideAcceptedSlotForm,
///         detail: IdentityRecoverableRefusalDetail::ReceiptFormRefusal {
///             expected_slot: IdentitySlotIdentifier::Principal,
///         },
///         unconsumed_single_use_inputs: Vec::new(),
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
///     Ok(_) => return Err("expected refusal from mismatched operation".into()),
///     Err(err) => err,
/// };
/// assert_eq!(err, expected_err);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub type IdentityPortCallFuture<'a> =
    Pin<Box<dyn Future<Output = IdentityPortCallReturn> + Send + 'a>>;
