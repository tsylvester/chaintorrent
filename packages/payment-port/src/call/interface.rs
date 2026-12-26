//! Production family-call dependency table, call parameters, and direct two-arm `Send`-future aliases for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::declaration::{PaymentCallPayload, PaymentIdentifier, PaymentPlanParams};
use crate::port::{IPaymentPort, PaymentPortInvokeFuture, PaymentPortInvokeReturn};

/// Family-call dependency table mapping selected closed-set [`PaymentIdentifier`] members to constructed dynamically dispatchable [`IPaymentPort`] handles (`LC-05`, `LC-10`, `RO-02`, `BS28`).
///
/// Formats via a metadata-only [`std::fmt::Debug`] implementation rendering only the ordered member identifier names so diagnostic output stays deterministic and secret-free without requiring `Debug` on `dyn IPaymentPort`.
///
/// # Examples
///
/// ```
/// // Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-CALL-DEPS-DEBUG-METADATA-ONLY
/// // Contract: PaymentCallDeps formats only the ordered PaymentIdentifier::name keys via Debug without exposing port internals or secret material.
/// // Arrange: an empty PaymentCallDeps table and a PaymentCallDeps table keyed by Native.
/// // Act: format both PaymentCallDeps values with Debug.
/// // Assert: empty Debug output renders members: [], populated Debug output names PaymentCallDeps and lists ["native"] without exposing port internals.
/// use std::collections::BTreeMap;
/// use std::sync::Arc;
///
/// use payment_port::call::PaymentCallDeps;
/// use payment_port::declaration::{
///     PaymentCallPayload, PaymentIdentifier, PaymentLockLifecycleState, PaymentLockStatusQuery,
///     PaymentLockStatusSnapshot,
/// };
/// use payment_port::error::{
///     PaymentDisposition, PaymentError, PaymentRefusalDetail, PaymentRefusalErrorParams,
/// };
/// use payment_port::port::{
///     IPaymentPort, PaymentPortInvokeFuture, PaymentPortLockStatusFuture, PaymentPortParams,
/// };
///
/// struct DocPort;
/// impl IPaymentPort for DocPort {
///     fn invoke<'a>(
///         &'a self,
///         _params: PaymentPortParams,
///         payload: PaymentCallPayload,
///     ) -> PaymentPortInvokeFuture<'a> {
///         Box::pin(async move {
///             let lock_id = payload.envelope.lock_id();
///             let operation_kind = payload.envelope.operation_kind();
///             let err = PaymentError::try_from_refusal_detail(PaymentRefusalErrorParams {
///                 disposition: PaymentDisposition::PreEffectFailure,
///                 member_id: Some(PaymentIdentifier::Native),
///                 operation_kind: Some(operation_kind),
///                 lock_id: Some(lock_id),
///                 detail: PaymentRefusalDetail::LiveLeaseConflict,
///                 unconsumed_inputs: payload.envelope.try_into_unconsumed_inputs(),
///             })
///             .unwrap_or_else(|_| unreachable!());
///             Err(err)
///         })
///     }
///     fn inspect_lock_status<'a>(
///         &'a self,
///         _params: PaymentPortParams,
///         payload: PaymentLockStatusQuery,
///     ) -> PaymentPortLockStatusFuture<'a> {
///         Box::pin(async move {
///             Ok(PaymentLockStatusSnapshot {
///                 lock_id: payload.lock_id,
///                 lifecycle_state: PaymentLockLifecycleState::Absent,
///                 payment_asset_id: None,
///                 amount: None,
///                 expiry_window: None,
///                 settled_tier: None,
///                 observed_at_unix_seconds: payload.observed_at_unix_seconds,
///             })
///         })
///     }
/// }
///
/// // Arrange
/// let empty_deps = PaymentCallDeps {
///     members: BTreeMap::new(),
/// };
/// let populated_deps = PaymentCallDeps {
///     members: BTreeMap::from([(
///         PaymentIdentifier::Native,
///         Arc::new(DocPort) as Arc<dyn IPaymentPort>,
///     )]),
/// };
///
/// // Act
/// let empty_debug = format!("{empty_deps:?}");
/// let populated_debug = format!("{populated_deps:?}");
///
/// // Assert
/// assert!(empty_debug.contains("PaymentCallDeps"));
/// assert!(empty_debug.contains("members: []"));
/// assert!(populated_debug.contains("PaymentCallDeps"));
/// assert!(populated_debug.contains("[\"native\"]"));
/// assert!(!populated_debug.contains("DocPort"));
/// ```
#[derive(Clone)]
pub struct PaymentCallDeps {
    /// Constructed dynamically dispatchable `payment-port` handles keyed by closed-set [`PaymentIdentifier`].
    pub members: BTreeMap<PaymentIdentifier, Arc<dyn IPaymentPort>>,
}

/// Family-call stage parameters pairing the selected [`PaymentIdentifier`] with fold-admitted [`PaymentPlanParams`] (`LC-05`, `LC-10`, `RO-02`, `BS28`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentCallParams {
    /// Target `payment-port` family member (`Native` or `ContractAsset`, `BS28`, `LC-10`).
    pub identifier: PaymentIdentifier,
    /// Fold-admitted stage plan parameters governing operation, funding mode, chain, `CAIP-19` `bytes64` payment asset, settlement tier floor, lock expiry ceiling, call deadline, and outcome-record version.
    pub plan_params: PaymentPlanParams,
}

/// Direct two-arm family-call return aliasing [`PaymentPortInvokeReturn`] with zero per-function return wrapper (`LC-05`, `LC-10`, `RO-02`, `BS28`).
pub type PaymentCallReturn = PaymentPortInvokeReturn;

/// Heap-allocated [`Send`] family-call future aliasing [`PaymentPortInvokeFuture`] (`LC-05`, `LC-10`, `RO-02`, `BS28`).
pub type PaymentCallFuture<'a> = PaymentPortInvokeFuture<'a>;

/// Function-pointer alias for [`super::call_payment`] across any borrowed [`PaymentCallDeps`] lifetime.
pub type PaymentCallFn =
    for<'a> fn(&'a PaymentCallDeps, PaymentCallParams, PaymentCallPayload) -> PaymentCallFuture<'a>;
