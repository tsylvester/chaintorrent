//! Public family-call dependency map, parameter struct, and named signature aliases for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::declaration::{
    RedirectExecutionPayload, RedirectIdentifier, RedirectOutput, RedirectStagePlanParams,
};
use crate::error::RedirectError;
use crate::port::IRedirectPort;

/// Thread-safe shared handle to a dynamically dispatched [`IRedirectPort`] implementation (`SI-07`, `IC-06`).
pub type RedirectPortHandle = Arc<dyn IRedirectPort>;

/// Canonical `Ord`-keyed map from closed [`RedirectIdentifier`] members to shared [`RedirectPortHandle`] instances (`SI-07`, `IC-06`).
pub type RedirectMemberMap = BTreeMap<RedirectIdentifier, RedirectPortHandle>;

/// Family call dependency map carrying dynamically dispatched [`IRedirectPort`] handles without requiring `Debug` on implementers (`SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07@v3, IC-06@v3, BRANCH-CALL-DEPS-DEBUG-AND-PARAMS-ORDER
/// // Contract: RedirectCallDeps formats secret-free Debug output from registered RedirectIdentifier::name spellings and RedirectCallParams orders deterministically by (identifier, plan_params).
/// // Arrange: a RedirectCallDeps with one registered Npm port handle and two distinct RedirectCallParams values.
/// // Act: format RedirectCallDeps via Debug and insert both RedirectCallParams into a BTreeSet.
/// // Assert: Debug output names "npm" without adapter internals and BTreeSet orders User ahead of Project.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
///
/// use redirect_port::call::{RedirectCallDeps, RedirectCallParams, RedirectPortHandle};
/// use redirect_port::declaration::{
///     RedirectBackupPolicy, RedirectExecutionPayload, RedirectFinalityMode, RedirectIdentifier,
///     RedirectLoopbackPort, RedirectLoopbackPortConstructorParams, RedirectOperationKind,
///     RedirectScope, RedirectStagePlanParams,
/// };
/// use redirect_port::error::{
///     RedirectError, RedirectLiveRefusalDetail, RedirectPreEffectDisposition,
///     RedirectPreEffectRefusalDetailParams,
/// };
/// use redirect_port::port::{
///     IRedirectPort, RedirectObserveParams, RedirectObservePayload, RedirectPortCallFuture,
///     RedirectPortObserveFuture, RedirectPortParams, RedirectSettlementObservation,
/// };
///
/// struct DocPort;
///
/// impl IRedirectPort for DocPort {
///     fn invoke<'a>(
///         &'a self,
///         _params: RedirectPortParams,
///         payload: RedirectExecutionPayload,
///     ) -> RedirectPortCallFuture<'a> {
///         Box::pin(async move {
///             Err(RedirectError::from_pre_effect_refusal_detail(
///                 RedirectPreEffectRefusalDetailParams {
///                     disposition: RedirectPreEffectDisposition::ValueRefusal,
///                     detail: RedirectLiveRefusalDetail::LiveLeaseConflict,
///                     unconsumed_single_use: payload.into_unconsumed_single_use(),
///                 },
///             ))
///         })
///     }
///
///     fn observe_settlement<'a>(
///         &'a self,
///         _params: RedirectObserveParams,
///         _payload: RedirectObservePayload,
///     ) -> RedirectPortObserveFuture<'a> {
///         Box::pin(async move { Ok(RedirectSettlementObservation::UnappliedOnHost) })
///     }
/// }
///
/// // Arrange
/// let port: RedirectPortHandle = Arc::new(DocPort);
/// let deps = RedirectCallDeps {
///     members: BTreeMap::from([(RedirectIdentifier::Npm, port)]),
/// };
/// let loopback = RedirectLoopbackPort::try_new(RedirectLoopbackPortConstructorParams {
///     port: 4_873,
/// })?;
/// let user_params = RedirectCallParams {
///     identifier: RedirectIdentifier::Npm,
///     plan_params: RedirectStagePlanParams {
///         operation: RedirectOperationKind::BackupAndApply,
///         scope: RedirectScope::User,
///         backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
///         finality_mode: RedirectFinalityMode::Compensable,
///         compensation_wired: true,
///         finalizer_wired: true,
///         allow_crash_repetition: false,
///         loopback_port: loopback,
///     },
/// };
/// let project_params = RedirectCallParams {
///     identifier: RedirectIdentifier::Npm,
///     plan_params: RedirectStagePlanParams {
///         scope: RedirectScope::Project,
///         ..user_params.plan_params
///     },
/// };
///
/// // Act
/// let debug_text = format!("{deps:?}");
/// let ordered: Vec<RedirectCallParams> = BTreeSet::from([project_params, user_params])
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert!(debug_text.contains("RedirectCallDeps"));
/// assert!(debug_text.contains("npm"));
/// assert_eq!(ordered, vec![user_params, project_params]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct RedirectCallDeps {
    /// Registered package-manager redirect port members keyed by [`RedirectIdentifier`].
    pub members: RedirectMemberMap,
}

/// Family call parameters selecting the closed [`RedirectIdentifier`] member and [`RedirectStagePlanParams`] (`SI-07`, `IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectCallParams {
    /// Target package-manager redirect member identifier.
    pub identifier: RedirectIdentifier,
    /// Stage plan parameters governing operation, scope, backup policy, finality mode, and loopback port.
    pub plan_params: RedirectStagePlanParams,
}

/// Direct two-arm family call outcome returning [`RedirectOutput`] or concrete-independent [`RedirectError`].
pub type RedirectCallReturn = Result<RedirectOutput, RedirectError>;

/// Heap-allocated sendable future returned by [`super::call_redirect`].
pub type RedirectCallFuture<'a> = Pin<Box<dyn Future<Output = RedirectCallReturn> + Send + 'a>>;

/// Function-pointer type matching [`super::call_redirect`].
pub type RedirectCallFn = for<'a> fn(
    &'a RedirectCallDeps,
    RedirectCallParams,
    RedirectExecutionPayload,
) -> RedirectCallFuture<'a>;
