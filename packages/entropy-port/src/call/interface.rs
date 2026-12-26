//! Public family-call collaborator and parameter slots, return and function-pointer aliases, and `test-support` producer and consumer contract-runner types for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::declaration::{EntropyIdentifier, EntropyOutput, EntropyPlanParams};
use crate::error::EntropyError;
use crate::port::{EntropyCallFuture, EntropyPortPayload, IEntropyPort};

#[cfg(any(test, feature = "test-support"))]
pub use super::interface_contract::{
    EntropyConsumerContractErrorReturn, EntropyConsumerContractFn, EntropyConsumerContractFuture,
    EntropyConsumerContractReturn, EntropyConsumerContractSuccessReturn, EntropyContractParams,
    EntropyContractPayload, EntropyProducerContractErrorReturn, EntropyProducerContractFn,
    EntropyProducerContractFuture, EntropyProducerContractReturn,
    EntropyProducerContractSuccessReturn, MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT,
};

/// Registered operating-system entropy port handles keyed by closed [`EntropyIdentifier`].
pub type EntropyMemberMap = BTreeMap<EntropyIdentifier, Arc<dyn IEntropyPort>>;

/// Family call collaborator slot holding registered [`IEntropyPort`] member handles keyed by [`EntropyIdentifier`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v3, BRANCH-CALL-DEPS-DEBUG-IDENTIFIERS-ONLY
/// // Contract: EntropyCallDeps formats registered EntropyIdentifier keys in deterministic BTreeMap order via Debug without requiring Debug on IEntropyPort or exposing private member state.
/// // Arrange: an IEntropyPort implementer without Debug carrying private state, registered under EntropyIdentifier::Os in EntropyMemberMap and wrapped in EntropyCallDeps.
/// // Act: format populated and empty EntropyCallDeps instances with std::fmt::Debug.
/// // Assert: Debug emits only registered_identifiers ([Os] and []) and never leaks private member state.
/// use std::sync::Arc;
/// use entropy_port::call::{EntropyCallDeps, EntropyMemberMap};
/// use entropy_port::declaration::EntropyIdentifier;
/// use entropy_port::error::{
///     EntropyDisposition, EntropyError, EntropyRefusalDetail, EntropyRefusalParams,
/// };
/// use entropy_port::port::{
///     EntropyCallFuture, EntropyPortParams, EntropyPortPayload, IEntropyPort,
/// };
///
/// struct OpaqueAdapterState {
///     private_marker: &'static str,
/// }
///
/// impl IEntropyPort for OpaqueAdapterState {
///     fn invoke<'a>(
///         &'a self,
///         _params: EntropyPortParams,
///         _payload: EntropyPortPayload,
///     ) -> EntropyCallFuture<'a> {
///         let _ = self.private_marker;
///         Box::pin(std::future::ready(Err(EntropyError::from_refusal_detail(
///             EntropyRefusalParams {
///                 disposition: EntropyDisposition::PreEffectFailure,
///                 detail: EntropyRefusalDetail::UnselectedIdentifier {
///                     identifier: EntropyIdentifier::Os,
///                 },
///             },
///         ))))
///     }
/// }
///
/// // Arrange
/// let mut members = EntropyMemberMap::new();
/// members.insert(
///     EntropyIdentifier::Os,
///     Arc::new(OpaqueAdapterState {
///         private_marker: "PRIVATE_ADAPTER_SECRET_MARKER",
///     }),
/// );
/// let populated_deps = EntropyCallDeps { members };
/// let empty_deps = EntropyCallDeps {
///     members: EntropyMemberMap::new(),
/// };
///
/// // Act
/// let populated_debug = format!("{populated_deps:?}");
/// let empty_debug = format!("{empty_deps:?}");
///
/// // Assert
/// assert_eq!(
///     populated_debug,
///     "EntropyCallDeps { registered_identifiers: [Os] }"
/// );
/// assert_eq!(empty_debug, "EntropyCallDeps { registered_identifiers: [] }");
/// assert!(!populated_debug.contains("PRIVATE_ADAPTER_SECRET_MARKER"));
/// ```
#[derive(Clone)]
pub struct EntropyCallDeps {
    /// Registered entropy port member handles keyed by closed [`EntropyIdentifier`].
    pub members: EntropyMemberMap,
}

/// Family call parameter slot pairing the selected [`EntropyIdentifier`] with stage [`EntropyPlanParams`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntropyCallParams {
    /// Selected operating-system entropy member identifier.
    pub identifier: EntropyIdentifier,
    /// Admitted stage plan parameters fixing the requested `draw_byte_length`.
    pub plan_params: EntropyPlanParams,
}

/// Direct two-arm family call outcome returning [`EntropyOutput`] or [`EntropyError`] with zero per-function return wrapper structs.
pub type EntropyCallReturn = Result<EntropyOutput, EntropyError>;

/// Higher-ranked standalone four-slot function-pointer signature of [`super::call_entropy`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v3, BRANCH-CALL-DISPATCH-MEMBER-SUCCESS@v4, BRANCH-CALL-UNSELECTED-IDENTIFIER@v4
/// // Contract: call_entropy satisfies EntropyCallFn, forwards EntropyOutput intact when the selected EntropyIdentifier is registered, and returns PreEffectFailure UnselectedIdentifier when absent.
/// // Arrange: an EntropyCallFn pointer bound to call_entropy, populated EntropyCallDeps with a 32-byte Os member, empty EntropyCallDeps, and 32-byte EntropyCallParams and EntropyPortPayload values.
/// // Act: poll call_entropy on the populated deps and on the empty deps.
/// // Assert: populated dispatch resolves to Ok matching the 32-byte EntropyOutputForms; empty dispatch resolves to Err matching PreEffectFailure with UnselectedIdentifier { identifier: Os }.
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use entropy_port::call::{
///     EntropyCallDeps, EntropyCallFn, EntropyCallParams, EntropyMemberMap, call_entropy,
/// };
/// use entropy_port::declaration::{
///     EncodeEntropyDrawParams, EncodeEntropyRequestParams, EntropyDrawFormDescriptor,
///     EntropyDrawProduct, EntropyDrawView, EntropyIdentifier, EntropyInput, EntropyOutput,
///     EntropyOutputForms, EntropyPlanParams, EntropyRequestFormDescriptor, EntropyRequestProduct,
///     EntropyRequestView,
/// };
/// use entropy_port::error::{
///     EntropyDisposition, EntropyError, EntropyMemberSourceParams, EntropyRefusalDetail,
///     EntropyRefusalParams,
/// };
/// use entropy_port::port::{
///     EntropyCallFuture, EntropyInvocationEnvelope, EntropyPortParams, EntropyPortPayload,
///     IEntropyPort,
/// };
///
/// struct DefaultDrawMember;
///
/// impl IEntropyPort for DefaultDrawMember {
///     fn invoke<'a>(
///         &'a self,
///         params: EntropyPortParams,
///         _payload: EntropyPortPayload,
///     ) -> EntropyCallFuture<'a> {
///         Box::pin(async move {
///             let width = params.plan_params.draw_byte_length;
///             let random_bytes = SecretWrapper::try_new(SecretWrapperConstructorParams {
///                 form_descriptor: SecretFormDescriptor::EntropyDraw {
///                     declared_byte_length: width,
///                 },
///                 secret_bytes: vec![0x5A_u8; width],
///             })
///             .map_err(|source| {
///                 EntropyError::from_member_source(EntropyMemberSourceParams {
///                     disposition: EntropyDisposition::PreEffectFailure,
///                     source,
///                 })
///             })?;
///             let product = EntropyDrawProduct::encode(EncodeEntropyDrawParams {
///                 form_descriptor: EntropyDrawFormDescriptor::SecretRandomBytes {
///                     draw_byte_length: width,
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
/// let call_fn: EntropyCallFn = call_entropy;
/// let mut members = EntropyMemberMap::new();
/// members.insert(EntropyIdentifier::Os, Arc::new(DefaultDrawMember));
/// let populated_deps = EntropyCallDeps { members };
/// let empty_deps = EntropyCallDeps {
///     members: EntropyMemberMap::new(),
/// };
/// let params = EntropyCallParams {
///     identifier: EntropyIdentifier::Os,
///     plan_params: EntropyPlanParams {
///         draw_byte_length: 32,
///     },
/// };
/// let make_payload = || -> Result<EntropyPortPayload, EntropyError> {
///     let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///         scope_kind: IdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     })
///     .map_err(|source| {
///         EntropyError::from_member_source(EntropyMemberSourceParams {
///             disposition: EntropyDisposition::PreEffectFailure,
///             source,
///         })
///     })?;
///     let request = EntropyRequestProduct::encode(EncodeEntropyRequestParams {
///         form_descriptor: EntropyRequestFormDescriptor::FreshDraw {
///             draw_byte_length: 32,
///         },
///         view: EntropyRequestView {
///             draw_byte_length: 32,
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
/// let first_payload = make_payload()?;
/// let second_payload = make_payload()?;
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let mut ok_future = call_fn(&populated_deps, params, first_payload);
/// let ok_poll = ok_future.as_mut().poll(&mut cx);
/// let mut err_future = call_fn(&empty_deps, params, second_payload);
/// let err_poll = err_future.as_mut().poll(&mut cx);
///
/// // Assert
/// let expected_output_forms = EntropyOutputForms {
///     random_bytes: EntropyDrawFormDescriptor::SecretRandomBytes {
///         draw_byte_length: 32,
///     },
/// };
/// match ok_poll {
///     Poll::Ready(Ok(output)) => {
///         assert_eq!(output.output_forms(), expected_output_forms);
///     }
///     Poll::Ready(Err(error)) => return Err(error),
///     Poll::Pending => {
///         return Err(EntropyError::from_refusal_detail(EntropyRefusalParams {
///             disposition: EntropyDisposition::PreEffectFailure,
///             detail: EntropyRefusalDetail::LiveLeaseConflict,
///         }));
///     }
/// }
/// let expected_unselected = EntropyError::from_refusal_detail(EntropyRefusalParams {
///     disposition: EntropyDisposition::PreEffectFailure,
///     detail: EntropyRefusalDetail::UnselectedIdentifier {
///         identifier: EntropyIdentifier::Os,
///     },
/// });
/// match err_poll {
///     Poll::Ready(Err(error)) => assert_eq!(error, expected_unselected),
///     Poll::Ready(Ok(_)) | Poll::Pending => {
///         return Err(EntropyError::from_refusal_detail(EntropyRefusalParams {
///             disposition: EntropyDisposition::PreEffectFailure,
///             detail: EntropyRefusalDetail::LiveLeaseConflict,
///         }));
///     }
/// }
/// Ok::<(), EntropyError>(())
/// ```
pub type EntropyCallFn =
    for<'a> fn(&'a EntropyCallDeps, EntropyCallParams, EntropyPortPayload) -> EntropyCallFuture<'a>;
