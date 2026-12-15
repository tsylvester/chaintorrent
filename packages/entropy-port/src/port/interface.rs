//! Dynamically dispatchable [`IEntropyPort`] trait, parameter, invocation-envelope, and payload types, and direct return and sendable future aliases for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::declaration::{EntropyInput, EntropyOutput, EntropyPlanParams};
use crate::error::EntropyError;

/// Port invocation parameters carrying the admitted stage [`EntropyPlanParams`] for on-receipt slot-form acceptance checking without relaying any member-selection identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntropyPortParams {
    /// Admitted stage plan parameters fixing the requested `draw_byte_length`.
    pub plan_params: EntropyPlanParams,
}

/// Closed invocation envelope for `entropy-port` executions.
///
/// Declares no `ResumeByKey` arm because `entropy-port` specifies [`crate::declaration::EntropyEffectProfile::NoIrreversibleEffect`] and places zero single-use inputs into durable idempotency-store custody.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntropyInvocationEnvelope {
    /// Fresh entropy draw invocation carrying an [`EntropyInput`] slot envelope.
    Fresh(EntropyInput),
}

/// Port and family-call payload pairing per-run [`StageIdempotencyKey`] execution context with an [`EntropyInvocationEnvelope`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05
/// // Contract: IEntropyPort::invoke accepts EntropyPortParams carrying admitted EntropyPlanParams alongside EntropyPortPayload pairing StageIdempotencyKey context with EntropyInvocationEnvelope::Fresh(EntropyInput), returning an EntropyOutput matching the requested draw width.
/// // Arrange: a &dyn IEntropyPort handle admitting 32-byte fresh requests, 32-byte EntropyPortParams, and an EntropyPortPayload pairing a StageExecution StageIdempotencyKey with a 32-byte EntropyInvocationEnvelope::Fresh request.
/// // Act: invoke the port handle with params and payload and poll the returned EntropyCallFuture.
/// // Assert: the future resolves to EntropyOutput whose random_bytes form descriptor is SecretRandomBytes { draw_byte_length: 32 } and whose decoded view exposes 32 bytes.
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use entropy_port::declaration::{
///     EncodeEntropyDrawParams, EncodeEntropyRequestParams, EntropyDrawFormDescriptor,
///     EntropyDrawProduct, EntropyDrawView, EntropyInput, EntropyOutput, EntropyPlanParams,
///     EntropyRequestFormDescriptor, EntropyRequestProduct, EntropyRequestView,
/// };
/// use entropy_port::error::{
///     EntropyDisposition, EntropyError, EntropyMemberSourceParams, EntropyRefusalDetail,
///     EntropyRefusalParams, EntropySlot,
/// };
/// use entropy_port::port::{
///     EntropyCallFuture, EntropyInvocationEnvelope, EntropyPortParams, EntropyPortPayload,
///     IEntropyPort,
/// };
///
/// struct ThirtyTwoBytePort;
///
/// impl IEntropyPort for ThirtyTwoBytePort {
///     fn invoke<'a>(
///         &'a self,
///         params: EntropyPortParams,
///         payload: EntropyPortPayload,
///     ) -> EntropyCallFuture<'a> {
///         Box::pin(async move {
///             let EntropyPortPayload {
///                 idempotency_key: _,
///                 envelope: EntropyInvocationEnvelope::Fresh(input),
///             } = payload;
///             let planned_width = params.plan_params.draw_byte_length;
///             if planned_width != 32
///                 || input.input_forms().request.draw_byte_length() != planned_width
///             {
///                 return Err(EntropyError::from_refusal_detail(EntropyRefusalParams {
///                     disposition: EntropyDisposition::ValueRefusal,
///                     detail: EntropyRefusalDetail::ReceiptFormRefusal {
///                         expected_slot: EntropySlot::Request,
///                     },
///                 }));
///             }
///             let view = input
///                 .request
///                 .decode_receipt(EntropyRequestFormDescriptor::FreshDraw {
///                     draw_byte_length: planned_width,
///                 })
///                 .map_err(|_| {
///                     EntropyError::from_refusal_detail(EntropyRefusalParams {
///                         disposition: EntropyDisposition::ValueRefusal,
///                         detail: EntropyRefusalDetail::ReceiptFormRefusal {
///                             expected_slot: EntropySlot::Request,
///                         },
///                     })
///                 })?;
///             let random_bytes = SecretWrapper::try_new(SecretWrapperConstructorParams {
///                 form_descriptor: SecretFormDescriptor::EntropyDraw {
///                     declared_byte_length: view.draw_byte_length,
///                 },
///                 secret_bytes: vec![0xA5_u8; view.draw_byte_length],
///             })
///             .map_err(|source| {
///                 EntropyError::from_member_source(EntropyMemberSourceParams {
///                     disposition: EntropyDisposition::PreEffectFailure,
///                     source,
///                 })
///             })?;
///             let product = EntropyDrawProduct::encode(EncodeEntropyDrawParams {
///                 form_descriptor: EntropyDrawFormDescriptor::SecretRandomBytes {
///                     draw_byte_length: view.draw_byte_length,
///                 },
///                 view: EntropyDrawView { random_bytes },
///             })
///             .map_err(|source| {
///                 EntropyError::from_member_source(EntropyMemberSourceParams {
///                     disposition: EntropyDisposition::PreEffectFailure,
///                     source,
///                 })
///             })?;
///             Ok(EntropyOutput {
///                 random_bytes: product,
///             })
///         })
///     }
/// }
///
/// // Arrange
/// let port = ThirtyTwoBytePort;
/// let handle: &dyn IEntropyPort = &port;
/// let params = EntropyPortParams {
///     plan_params: EntropyPlanParams {
///         draw_byte_length: 32,
///     },
/// };
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })
/// .map_err(|source| {
///     EntropyError::from_member_source(EntropyMemberSourceParams {
///         disposition: EntropyDisposition::PreEffectFailure,
///         source,
///     })
/// })?;
/// let request = EntropyRequestProduct::encode(EncodeEntropyRequestParams {
///     form_descriptor: EntropyRequestFormDescriptor::FreshDraw {
///         draw_byte_length: 32,
///     },
///     view: EntropyRequestView {
///         draw_byte_length: 32,
///     },
/// })
/// .map_err(|source| {
///     EntropyError::from_member_source(EntropyMemberSourceParams {
///         disposition: EntropyDisposition::ValueRefusal,
///         source,
///     })
/// })?;
/// let payload = EntropyPortPayload {
///     idempotency_key,
///     envelope: EntropyInvocationEnvelope::Fresh(EntropyInput { request }),
/// };
///
/// // Act
/// let mut context = Context::from_waker(Waker::noop());
/// let mut future = handle.invoke(params, payload);
/// let poll_result = future.as_mut().poll(&mut context);
///
/// // Assert
/// let output = match poll_result {
///     Poll::Ready(Ok(output)) => output,
///     Poll::Ready(Err(error)) => return Err(error),
///     Poll::Pending => {
///         return Err(EntropyError::from_refusal_detail(EntropyRefusalParams {
///             disposition: EntropyDisposition::PreEffectFailure,
///             detail: EntropyRefusalDetail::LiveLeaseConflict,
///         }));
///     }
/// };
/// let expected_form = EntropyDrawFormDescriptor::SecretRandomBytes {
///     draw_byte_length: 32,
/// };
/// assert_eq!(output.output_forms().random_bytes, expected_form);
/// let decoded = output
///     .random_bytes
///     .decode_receipt(expected_form)
///     .map_err(|source| {
///         EntropyError::from_member_source(EntropyMemberSourceParams {
///             disposition: EntropyDisposition::PreEffectFailure,
///             source,
///         })
///     })?;
/// assert_eq!(decoded.random_bytes.expose_secret_bytes().len(), 32);
/// Ok::<(), EntropyError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntropyPortPayload {
    /// Per-run stage or inner-call execution idempotency key.
    pub idempotency_key: StageIdempotencyKey,
    /// Closed entropy invocation envelope carrying the fresh [`EntropyInput`].
    pub envelope: EntropyInvocationEnvelope,
}

/// Direct two-arm port and family-call outcome returning [`EntropyOutput`] or [`EntropyError`] with zero per-function return wrapper structs.
pub type EntropyPortReturn = Result<EntropyOutput, EntropyError>;

/// Heap-allocated, sendable future resolving to [`EntropyPortReturn`] across process-boundary entropy calls.
pub type EntropyCallFuture<'a> = Pin<Box<dyn Future<Output = EntropyPortReturn> + Send + 'a>>;

/// Dynamically dispatchable operating-system entropy port trait returning secret-wrapped random byte products.
///
/// Implementers preserve strict `dyn`-compatibility for `&dyn IEntropyPort`, `Box<dyn IEntropyPort>`, and `std::sync::Arc<dyn IEntropyPort>` handles, check slot-form acceptance over their [`crate::declaration::EntropyDeclaration`], `params.plan_params`, and [`EntropyInput::input_forms`] before decoding [`crate::declaration::EntropyRequestProduct::decode_receipt`], surface pre-draw or operating-system failures as [`EntropyError`] under [`crate::error::EntropyDisposition::PreEffectFailure`] carrying an opaque member source, and return [`EntropyOutput`] wrapping memory-only secret random bytes.
///
/// # Examples
///
/// ```
/// // Covers: CR-05
/// // Contract: Arc<dyn IEntropyPort> dispatches invoke dynamically into a sendable EntropyCallFuture returning memory-only secret-wrapped EntropyOutput on accepted receipts and ValueRefusal ReceiptFormRefusal on mismatched request widths.
/// // Arrange: an Arc<dyn IEntropyPort> admitting 16-byte draws, a valid 16-byte EntropyPortPayload, and a counterfactual 32-byte EntropyPortParams.
/// // Act: poll invoke on the matching 16-byte params and on the mismatched 32-byte params.
/// // Assert: matching call resolves to MemoryOnly EntropyDrawFormDescriptor(16) decoding to b"ENTROPY_BYTES_16" with secret-free Debug output; mismatched call resolves to ValueRefusal over ReceiptFormRefusal { expected_slot: Request }.
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretCustodyClass, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use entropy_port::declaration::{
///     EncodeEntropyDrawParams, EncodeEntropyRequestParams, EntropyDrawFormDescriptor,
///     EntropyDrawProduct, EntropyDrawView, EntropyInput, EntropyOutput, EntropyPlanParams,
///     EntropyRequestFormDescriptor, EntropyRequestProduct, EntropyRequestView,
/// };
/// use entropy_port::error::{
///     EntropyDisposition, EntropyError, EntropyMemberSourceParams, EntropyRefusalDetail,
///     EntropyRefusalParams, EntropySlot,
/// };
/// use entropy_port::port::{
///     EntropyCallFuture, EntropyInvocationEnvelope, EntropyPortParams, EntropyPortPayload,
///     IEntropyPort,
/// };
///
/// struct FixedSixteenBytePort;
///
/// impl IEntropyPort for FixedSixteenBytePort {
///     fn invoke<'a>(
///         &'a self,
///         params: EntropyPortParams,
///         payload: EntropyPortPayload,
///     ) -> EntropyCallFuture<'a> {
///         Box::pin(async move {
///             let EntropyInvocationEnvelope::Fresh(input) = payload.envelope;
///             let planned_width = params.plan_params.draw_byte_length;
///             if planned_width != 16
///                 || input.input_forms().request.draw_byte_length() != planned_width
///             {
///                 return Err(EntropyError::from_refusal_detail(EntropyRefusalParams {
///                     disposition: EntropyDisposition::ValueRefusal,
///                     detail: EntropyRefusalDetail::ReceiptFormRefusal {
///                         expected_slot: EntropySlot::Request,
///                     },
///                 }));
///             }
///             let view = input
///                 .request
///                 .decode_receipt(EntropyRequestFormDescriptor::FreshDraw {
///                     draw_byte_length: planned_width,
///                 })
///                 .map_err(|_| {
///                     EntropyError::from_refusal_detail(EntropyRefusalParams {
///                         disposition: EntropyDisposition::ValueRefusal,
///                         detail: EntropyRefusalDetail::ReceiptFormRefusal {
///                             expected_slot: EntropySlot::Request,
///                         },
///                     })
///                 })?;
///             let random_bytes = SecretWrapper::try_new(SecretWrapperConstructorParams {
///                 form_descriptor: SecretFormDescriptor::EntropyDraw {
///                     declared_byte_length: view.draw_byte_length,
///                 },
///                 secret_bytes: b"ENTROPY_BYTES_16".to_vec(),
///             })
///             .map_err(|source| {
///                 EntropyError::from_member_source(EntropyMemberSourceParams {
///                     disposition: EntropyDisposition::PreEffectFailure,
///                     source,
///                 })
///             })?;
///             let product = EntropyDrawProduct::encode(EncodeEntropyDrawParams {
///                 form_descriptor: EntropyDrawFormDescriptor::SecretRandomBytes {
///                     draw_byte_length: view.draw_byte_length,
///                 },
///                 view: EntropyDrawView { random_bytes },
///             })
///             .map_err(|source| {
///                 EntropyError::from_member_source(EntropyMemberSourceParams {
///                     disposition: EntropyDisposition::PreEffectFailure,
///                     source,
///                 })
///             })?;
///             Ok(EntropyOutput {
///                 random_bytes: product,
///             })
///         })
///     }
/// }
///
/// // Arrange
/// let handle: Arc<dyn IEntropyPort> = Arc::new(FixedSixteenBytePort);
/// let make_payload = || -> Result<EntropyPortPayload, EntropyError> {
///     let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///         scope_kind: IdempotencyScopeKind::StageExecution,
///         correlation_id: [0x33_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x44_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_005_000,
///     })
///     .map_err(|source| {
///         EntropyError::from_member_source(EntropyMemberSourceParams {
///             disposition: EntropyDisposition::PreEffectFailure,
///             source,
///         })
///     })?;
///     let request = EntropyRequestProduct::encode(EncodeEntropyRequestParams {
///         form_descriptor: EntropyRequestFormDescriptor::FreshDraw {
///             draw_byte_length: 16,
///         },
///         view: EntropyRequestView {
///             draw_byte_length: 16,
///         },
///     })
///     .map_err(|source| {
///         EntropyError::from_member_source(EntropyMemberSourceParams {
///             disposition: EntropyDisposition::ValueRefusal,
///             source,
///         })
///     })?;
///     Ok(EntropyPortPayload {
///         idempotency_key,
///         envelope: EntropyInvocationEnvelope::Fresh(EntropyInput { request }),
///     })
/// };
/// let matching_params = EntropyPortParams {
///     plan_params: EntropyPlanParams {
///         draw_byte_length: 16,
///     },
/// };
/// let mismatched_params = EntropyPortParams {
///     plan_params: EntropyPlanParams {
///         draw_byte_length: 32,
///     },
/// };
///
/// // Act
/// let mut context = Context::from_waker(Waker::noop());
/// let mut accepted_future = handle.invoke(matching_params, make_payload()?);
/// let accepted_poll = accepted_future.as_mut().poll(&mut context);
/// let mut refused_future = handle.invoke(mismatched_params, make_payload()?);
/// let refused_poll = refused_future.as_mut().poll(&mut context);
///
/// // Assert
/// assert!(matches!(accepted_poll, Poll::Ready(Ok(_))));
/// if let Poll::Ready(Ok(output)) = accepted_poll {
///     let expected_form = EntropyDrawFormDescriptor::SecretRandomBytes {
///         draw_byte_length: 16,
///     };
///     assert_eq!(output.output_forms().random_bytes, expected_form);
///     assert_eq!(
///         output.output_forms().random_bytes.custody_class(),
///         SecretCustodyClass::MemoryOnly
///     );
///     assert!(!format!("{:?}", output.random_bytes).contains("ENTROPY_BYTES_16"));
///     let decoded = output.random_bytes.decode_receipt(expected_form).map_err(|source| {
///         EntropyError::from_member_source(EntropyMemberSourceParams {
///             disposition: EntropyDisposition::PreEffectFailure,
///             source,
///         })
///     })?;
///     assert_eq!(decoded.random_bytes.expose_secret_bytes(), b"ENTROPY_BYTES_16");
/// }
/// let expected_error = EntropyError::from_refusal_detail(EntropyRefusalParams {
///     disposition: EntropyDisposition::ValueRefusal,
///     detail: EntropyRefusalDetail::ReceiptFormRefusal {
///         expected_slot: EntropySlot::Request,
///     },
/// });
/// match refused_poll {
///     Poll::Ready(Err(error)) => assert_eq!(error, expected_error),
///     Poll::Ready(Ok(_)) | Poll::Pending => {
///         return Err(EntropyError::from_refusal_detail(EntropyRefusalParams {
///             disposition: EntropyDisposition::PreEffectFailure,
///             detail: EntropyRefusalDetail::LiveLeaseConflict,
///         }));
///     }
/// }
/// Ok::<(), EntropyError>(())
/// ```
pub trait IEntropyPort: Send + Sync {
    /// Validates receipt forms, decodes the request product, and draws cryptographic random bytes into a memory-only [`EntropyOutput`].
    fn invoke<'a>(
        &'a self,
        params: EntropyPortParams,
        payload: EntropyPortPayload,
    ) -> EntropyCallFuture<'a>;
}
