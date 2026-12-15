//! Public family-call collaborator and parameter slots, instrumentation span constant, return and function-pointer aliases, and `test-support` producer and consumer contract-runner types for [`super`].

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

/// Canonical `tracing` span name attached across [`super::call_entropy`] invocations (`"entropy_port.call"`).
pub const ENTROPY_CALL_SPAN_NAME: &str = "entropy_port.call";

/// Registered operating-system entropy port handles keyed by closed [`EntropyIdentifier`].
pub type EntropyMemberMap = BTreeMap<EntropyIdentifier, Arc<dyn IEntropyPort>>;

/// Family call collaborator slot holding registered [`IEntropyPort`] member handles keyed by [`EntropyIdentifier`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-CALL-DEPS-DEBUG-IDENTIFIERS-ONLY
/// // Contract: EntropyCallDeps formats registered EntropyIdentifier keys in deterministic BTreeMap order via Debug without requiring Debug on IEntropyPort or exposing private member state.
/// // Arrange: an IEntropyPort implementer without Debug carrying private state, registered under EntropyIdentifier::Os in EntropyMemberMap and wrapped via build_entropy_call_deps.
/// // Act: format populated and empty EntropyCallDeps instances with std::fmt::Debug.
/// // Assert: Debug emits only registered_identifiers ([Os] and []) and never leaks private member state.
/// use std::sync::Arc;
/// use entropy_port::call::{
///     EntropyCallDepsOverrides, EntropyMemberMap, build_entropy_call_deps,
/// };
/// use entropy_port::declaration::{
///     EntropyIdentifier, EntropyOutputOverrides, build_entropy_output,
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
///         Box::pin(std::future::ready(Ok(build_entropy_output(
///             EntropyOutputOverrides::default(),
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
/// let populated_deps = build_entropy_call_deps(members, EntropyCallDepsOverrides::default());
/// let empty_deps =
///     build_entropy_call_deps(EntropyMemberMap::new(), EntropyCallDepsOverrides::default());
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
/// // Covers: CR-05, BRANCH-CALL-DISPATCH-MEMBER-SUCCESS@v2, BRANCH-CALL-UNSELECTED-IDENTIFIER@v2
/// // Contract: call_entropy satisfies EntropyCallFn, forwards EntropyOutput intact when the selected EntropyIdentifier is registered, and returns PreEffectFailure UnselectedIdentifier when absent.
/// // Arrange: an EntropyCallFn pointer bound to call_entropy, populated EntropyCallDeps with a 32-byte Os member, empty EntropyCallDeps, and built 32-byte EntropyCallParams and EntropyPortPayload fixtures.
/// // Act: poll call_entropy on the populated deps and on the empty deps.
/// // Assert: populated dispatch resolves to Ok matching the built 32-byte EntropyOutputForms; empty dispatch resolves to Err matching PreEffectFailure with UnselectedIdentifier { identifier: Os }.
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use entropy_port::call::{
///     EntropyCallDepsOverrides, EntropyCallFn, EntropyCallParamsOverrides, EntropyMemberMap,
///     build_entropy_call_deps, build_entropy_call_params, call_entropy,
/// };
/// use entropy_port::declaration::{
///     EntropyIdentifier, EntropyOutputFormsOverrides, EntropyOutputOverrides,
///     build_entropy_output, build_entropy_output_forms,
/// };
/// use entropy_port::error::{
///     EntropyDisposition, EntropyError, EntropyRefusalDetail, EntropyRefusalParamsOverrides,
///     build_entropy_refusal_params,
/// };
/// use entropy_port::port::{
///     EntropyCallFuture, EntropyPortParams, EntropyPortPayload, EntropyPortPayloadOverrides,
///     IEntropyPort, build_entropy_port_payload,
/// };
///
/// struct DefaultDrawMember;
///
/// impl IEntropyPort for DefaultDrawMember {
///     fn invoke<'a>(
///         &'a self,
///         _params: EntropyPortParams,
///         _payload: EntropyPortPayload,
///     ) -> EntropyCallFuture<'a> {
///         Box::pin(std::future::ready(Ok(build_entropy_output(
///             EntropyOutputOverrides::default(),
///         ))))
///     }
/// }
///
/// // Arrange
/// let call_fn: EntropyCallFn = call_entropy;
/// let mut members = EntropyMemberMap::new();
/// members.insert(EntropyIdentifier::Os, Arc::new(DefaultDrawMember));
/// let populated_deps = build_entropy_call_deps(members, EntropyCallDepsOverrides::default());
/// let empty_deps =
///     build_entropy_call_deps(EntropyMemberMap::new(), EntropyCallDepsOverrides::default());
/// let params = build_entropy_call_params(EntropyCallParamsOverrides::default());
/// let first_payload = build_entropy_port_payload(EntropyPortPayloadOverrides::default());
/// let second_payload = build_entropy_port_payload(EntropyPortPayloadOverrides::default());
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let mut ok_future = call_fn(&populated_deps, params, first_payload);
/// let ok_poll = ok_future.as_mut().poll(&mut cx);
/// let mut err_future = call_fn(&empty_deps, params, second_payload);
/// let err_poll = err_future.as_mut().poll(&mut cx);
///
/// // Assert
/// assert_eq!(
///     ok_poll,
///     Poll::Ready(Ok(build_entropy_output(EntropyOutputOverrides::default())))
/// );
/// if let Poll::Ready(Ok(output)) = ok_poll {
///     assert_eq!(
///         output.output_forms(),
///         build_entropy_output_forms(EntropyOutputFormsOverrides::default())
///     );
/// }
/// let expected_unselected = EntropyError::from_refusal_detail(build_entropy_refusal_params(
///     EntropyRefusalParamsOverrides {
///         disposition: Some(EntropyDisposition::PreEffectFailure),
///         detail: Some(EntropyRefusalDetail::UnselectedIdentifier {
///             identifier: EntropyIdentifier::Os,
///         }),
///     },
/// ));
/// assert_eq!(err_poll, Poll::Ready(Err(expected_unselected)));
/// ```
pub type EntropyCallFn =
    for<'a> fn(&'a EntropyCallDeps, EntropyCallParams, EntropyPortPayload) -> EntropyCallFuture<'a>;
