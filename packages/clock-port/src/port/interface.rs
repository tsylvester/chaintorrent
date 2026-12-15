//! Named port return and sendable call-future aliases, fixed 3-arity invocation parameter and envelope payload types, and dynamically dispatchable [`IClockPort`] trait for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::declaration::{ClockRequestProduct, ClockStagePlanParams, ClockTimestampProduct};
use crate::error::ClockError;

/// Direct two-arm return alias for [`IClockPort::invoke`] returning either [`ClockTimestampProduct`] on [`crate::declaration::CLOCK_TIMESTAMP_OUTPUT_SLOT`] or [`ClockError`].
pub type ClockPortReturn = Result<ClockTimestampProduct, ClockError>;

/// Heap-allocated, pinned, sendable future resolving to [`ClockPortReturn`] for the port borrow lifetime `'a`.
pub type ClockCallFuture<'a> = Pin<Box<dyn Future<Output = ClockPortReturn> + Send + 'a>>;

/// Control-parameter struct consumed by [`IClockPort::invoke`] carrying fold-admitted [`ClockStagePlanParams`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockPortParams {
    /// Fold-admitted stage plan parameters fixing required authority scope and requested clock input form.
    pub plan_params: ClockStagePlanParams,
}

/// Closed two-arm stage invocation envelope carried by [`ClockPortPayload`].
///
/// # Examples
///
/// ```
/// // Covers: XA-06, XA-10
/// // Contract: ClockInvocationEnvelope separates Fresh(ClockRequestProduct) on CLOCK_REQUEST_INPUT_SLOT from key-only ResumeByKey with structural equality.
/// // Arrange: an encoded MonotonicSample ClockRequestProduct wrapped in ClockInvocationEnvelope::Fresh alongside ClockInvocationEnvelope::ResumeByKey.
/// // Act: compare Fresh against ResumeByKey and decode the Fresh product under ClockRequestForm::MonotonicSample.
/// // Assert: Fresh and ResumeByKey compare unequal and the Fresh arm decodes back to ClockRequestView::MonotonicSample with 4-byte V1 framing.
/// use clock_port::declaration::{
///     ClockDeclarationError, ClockRequestForm, ClockRequestProduct, ClockRequestView,
///     EncodeClockRequestParams,
/// };
/// use clock_port::port::ClockInvocationEnvelope;
///
/// // Arrange
/// let product = ClockRequestProduct::encode(EncodeClockRequestParams {
///     form: ClockRequestForm::MonotonicSample,
///     view: ClockRequestView::MonotonicSample,
/// })?;
/// let fresh = ClockInvocationEnvelope::Fresh(product);
/// let resume = ClockInvocationEnvelope::ResumeByKey;
///
/// // Act
/// let are_equal = fresh == resume;
/// let decoded = match &fresh {
///     ClockInvocationEnvelope::Fresh(request) => {
///         Some((request.encoded_byte_length(), request.decode_receipt(ClockRequestForm::MonotonicSample)?))
///     }
///     ClockInvocationEnvelope::ResumeByKey => None,
/// };
///
/// // Assert
/// assert!(!are_equal);
/// assert_eq!(decoded, Some((4_usize, ClockRequestView::MonotonicSample)));
/// Ok::<(), ClockDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClockInvocationEnvelope {
    /// Fresh invocation carrying an additive-versioned [`ClockRequestProduct`] on [`crate::declaration::CLOCK_REQUEST_INPUT_SLOT`].
    Fresh(ClockRequestProduct),
    /// Key-only store-custody resume invocation carrying zero inline request product (refused fail-closed on receipt by non-irreversible `clock-port` members).
    ResumeByKey,
}

/// Owned per-stage invocation payload consumed by [`IClockPort::invoke`] pairing [`StageIdempotencyKey`] with [`ClockInvocationEnvelope`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClockPortPayload {
    /// Owned run- and stage-scoped correlation and issue-time execution key.
    pub idempotency_key: StageIdempotencyKey,
    /// Stage invocation envelope supplying either a fresh [`ClockRequestProduct`] or a key-only resume marker.
    pub envelope: ClockInvocationEnvelope,
}

/// Cohesive, dynamically dispatchable process-boundary clock port for wall-clock sampling, monotonic sampling, `XA-06` freshness checks, and cancel-safe `XA-10` retry waits.
///
/// # Examples
///
/// ```
/// // Covers: XA-06
/// // Contract: &dyn IClockPort evaluates an XA-06 FreshnessWindowCheck under a stricter local policy cap after receipt acceptance and refuses ResumeByKey fail-closed before decode.
/// // Arrange: a holder-scoped IClockPort behind &dyn IClockPort at unix_millis 1_700_000_016_000 with declared window 60_000 ms and stricter local cap 15_000 ms, a Fresh anchor 1_700_000_000_000 request, and a ResumeByKey payload.
/// // Act: invoke &dyn IClockPort with both payloads and poll each ClockCallFuture with Waker::noop().
/// // Assert: Fresh decodes to StalePastWindow with delta_millis 16_000 under the 15_000 ms cap, and ResumeByKey returns Err(ClockError) with ValueRefusal and ReceiptFormRefusal on RequestInput.
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams,
///     ClockFreshnessVerdict, ClockIdentifier, ClockRequestForm, ClockRequestProduct,
///     ClockRequestView, ClockStagePlanParams, ClockTimestampForm, ClockTimestampProduct,
///     ClockTimestampView, EncodeClockRequestParams, EncodeClockTimestampParams,
///     EvaluateFreshnessParams, FreshnessEvaluation, FreshnessWindowBounds,
///     FreshnessWindowBoundsParams,
/// };
/// use clock_port::error::{
///     ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams,
///     ClockProductSlot, ClockRefusalDetail,
/// };
/// use clock_port::port::{
///     ClockCallFuture, ClockInvocationEnvelope, ClockPortParams, ClockPortPayload, IClockPort,
/// };
///
/// struct DeterministicFreshnessClock {
///     declaration: ClockDeclaration,
///     sampled_unix_millis: u64,
///     sampled_monotonic_millis: u64,
/// }
///
/// impl IClockPort for DeterministicFreshnessClock {
///     fn invoke<'a>(
///         &'a self,
///         params: ClockPortParams,
///         payload: ClockPortPayload,
///     ) -> ClockCallFuture<'a> {
///         Box::pin(async move {
///             let refusal = || {
///                 ClockError::new(ClockErrorConstructorParams {
///                     disposition: ClockDisposition::ValueRefusal,
///                     cause: ClockErrorCause::RefusalDetail(
///                         ClockRefusalDetail::ReceiptFormRefusal {
///                             expected_slot: ClockProductSlot::RequestInput,
///                         },
///                     ),
///                 })
///             };
///             let requested_form = params.plan_params.requested_form;
///             if !params
///                 .plan_params
///                 .required_authority_scope
///                 .permits_operation(requested_form.operation_kind())
///                 || !self
///                     .declaration
///                     .granted_authority_scope()
///                     .permits_scope(params.plan_params.required_authority_scope)
///                 || !self.declaration.accepts_request_form(requested_form)
///             {
///                 return Err(refusal());
///             }
///             let request = match payload.envelope {
///                 ClockInvocationEnvelope::Fresh(product) => product,
///                 ClockInvocationEnvelope::ResumeByKey => return Err(refusal()),
///             };
///             if !self.declaration.accepts_request_form(request.form())
///                 || request.form() != requested_form
///             {
///                 return Err(refusal());
///             }
///             let decoded = request.decode_receipt(requested_form).map_err(|err| {
///                 ClockError::new(ClockErrorConstructorParams {
///                     disposition: ClockDisposition::ValueRefusal,
///                     cause: ClockErrorCause::from_member_error(err),
///                 })
///             })?;
///             let output_form = requested_form.expected_output_form();
///             let bounds = match output_form {
///                 ClockTimestampForm::FreshnessEvaluated(bounds) => bounds,
///                 ClockTimestampForm::WallClock
///                 | ClockTimestampForm::Monotonic
///                 | ClockTimestampForm::RetryWindowCompleted(_) => return Err(refusal()),
///             };
///             let (anchor_millis, require_nonzero_unix_anchor) = match decoded {
///                 ClockRequestView::FreshnessWindowCheck {
///                     anchor_millis,
///                     require_nonzero_unix_anchor,
///                 } => (anchor_millis, require_nonzero_unix_anchor),
///                 ClockRequestView::WallClockSample
///                 | ClockRequestView::MonotonicSample
///                 | ClockRequestView::RetryBackoffWait { .. } => return Err(refusal()),
///             };
///             let evaluated_millis = if require_nonzero_unix_anchor {
///                 self.sampled_unix_millis
///             } else {
///                 self.sampled_monotonic_millis
///             };
///             let evaluation = bounds
///                 .evaluate_freshness(EvaluateFreshnessParams {
///                     anchor_millis,
///                     evaluated_millis,
///                     require_nonzero_unix_anchor,
///                 })
///                 .map_err(|err| {
///                     ClockError::new(ClockErrorConstructorParams {
///                         disposition: ClockDisposition::ValueRefusal,
///                         cause: ClockErrorCause::from_member_error(err),
///                     })
///                 })?;
///             let view = ClockTimestampView::FreshnessEvaluated {
///                 anchor_millis,
///                 evaluated_unix_millis: self.sampled_unix_millis,
///                 evaluated_monotonic_millis: self.sampled_monotonic_millis,
///                 require_nonzero_unix_anchor,
///                 evaluation,
///             };
///             ClockTimestampProduct::encode(EncodeClockTimestampParams {
///                 form: output_form,
///                 view,
///             })
///             .map_err(|err| {
///                 ClockError::new(ClockErrorConstructorParams {
///                     disposition: ClockDisposition::ValueRefusal,
///                     cause: ClockErrorCause::from_member_error(err),
///                 })
///             })
///         })
///     }
/// }
///
/// // Arrange
/// let bounds = FreshnessWindowBounds::try_new(FreshnessWindowBoundsParams {
///     declared_window_millis: 60_000_u64,
///     stricter_local_cap_millis: Some(15_000_u64),
/// })?;
/// let form = ClockRequestForm::FreshnessWindowCheck(bounds);
/// let clock = DeterministicFreshnessClock {
///     declaration: ClockDeclaration::try_new(ClockDeclarationConstructorParams {
///         identifier: ClockIdentifier::OsClock,
///         granted_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
///         accepted_request_forms: std::collections::BTreeSet::from([form]),
///         can_raise_post_admission_refusal_or_failure: true,
///     })?,
///     sampled_unix_millis: 1_700_000_016_000_u64,
///     sampled_monotonic_millis: 25_000_u64,
/// };
/// let port: &dyn IClockPort = &clock;
/// let params = ClockPortParams {
///     plan_params: ClockStagePlanParams {
///         required_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
///         requested_form: form,
///     },
/// };
/// let request = ClockRequestProduct::encode(EncodeClockRequestParams {
///     form,
///     view: ClockRequestView::FreshnessWindowCheck {
///         anchor_millis: 1_700_000_000_000_u64,
///         require_nonzero_unix_anchor: true,
///     },
/// })?;
/// let fresh_payload = ClockPortPayload {
///     idempotency_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///         scope_kind: IdempotencyScopeKind::StageExecution,
///         correlation_id: [0x33_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x44_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000_u64,
///     })?,
///     envelope: ClockInvocationEnvelope::Fresh(request),
/// };
/// let resume_payload = ClockPortPayload {
///     idempotency_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///         scope_kind: IdempotencyScopeKind::StageExecution,
///         correlation_id: [0x33_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x44_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000_u64,
///     })?,
///     envelope: ClockInvocationEnvelope::ResumeByKey,
/// };
/// let mut context = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut fresh_future = port.invoke(params, fresh_payload);
/// let fresh_poll = fresh_future.as_mut().poll(&mut context);
/// let mut resume_future = port.invoke(params, resume_payload);
/// let resume_poll = resume_future.as_mut().poll(&mut context);
///
/// // Assert
/// let decoded_fresh = match fresh_poll {
///     Poll::Ready(Ok(product)) => Some(product.decode_receipt(ClockTimestampForm::FreshnessEvaluated(bounds))?),
///     Poll::Ready(Err(_)) | Poll::Pending => None,
/// };
/// assert_eq!(
///     decoded_fresh,
///     Some(ClockTimestampView::FreshnessEvaluated {
///         anchor_millis: 1_700_000_000_000_u64,
///         evaluated_unix_millis: 1_700_000_016_000_u64,
///         evaluated_monotonic_millis: 25_000_u64,
///         require_nonzero_unix_anchor: true,
///         evaluation: FreshnessEvaluation {
///             verdict: ClockFreshnessVerdict::StalePastWindow,
///             delta_millis: 16_000_u64,
///         },
///     })
/// );
/// assert_eq!(
///     resume_poll,
///     Poll::Ready(Err(ClockError::new(ClockErrorConstructorParams {
///         disposition: ClockDisposition::ValueRefusal,
///         cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
///             expected_slot: ClockProductSlot::RequestInput,
///         }),
///     })))
/// );
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// ```
/// // Covers: XA-10
/// // Contract: Box<dyn IClockPort> dispatches an XA-10 RetryBackoffWait across a boxed sendable ClockCallFuture using checked monotonic addition and emits RetryWindowCompleted.
/// // Arrange: a holder-scoped IClockPort inside Box<dyn IClockPort> at started_monotonic_millis 10_000 with RetryBackoffBounds (base 200 ms, ceiling 2_000 ms, 5 attempts) and attempt 2 with 50 ms jitter (computed wait 850 ms).
/// // Act: invoke Box<dyn IClockPort>, poll ClockCallFuture to completion via Waker::noop(), and decode the emitted ClockTimestampProduct.
/// // Assert: decoded view equals RetryWindowCompleted { started_monotonic_millis: 10_000, completed_monotonic_millis: 10_850, waited_millis: 850 } with 48-byte V1 framing.
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams,
///     ClockDeclarationError, ClockIdentifier, ClockRequestForm, ClockRequestProduct,
///     ClockRequestView, ClockStagePlanParams, ClockTimestampForm, ClockTimestampProduct,
///     ClockTimestampView, EncodeClockRequestParams, EncodeClockTimestampParams,
///     RetryBackoffBounds, RetryBackoffBoundsParams,
/// };
/// use clock_port::error::{
///     ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams,
///     ClockProductSlot, ClockRefusalDetail,
/// };
/// use clock_port::port::{
///     ClockCallFuture, ClockInvocationEnvelope, ClockPortParams, ClockPortPayload, IClockPort,
/// };
///
/// struct DeterministicRetryClock {
///     declaration: ClockDeclaration,
///     started_monotonic_millis: u64,
/// }
///
/// impl IClockPort for DeterministicRetryClock {
///     fn invoke<'a>(
///         &'a self,
///         params: ClockPortParams,
///         payload: ClockPortPayload,
///     ) -> ClockCallFuture<'a> {
///         Box::pin(async move {
///             let refusal = || {
///                 ClockError::new(ClockErrorConstructorParams {
///                     disposition: ClockDisposition::ValueRefusal,
///                     cause: ClockErrorCause::RefusalDetail(
///                         ClockRefusalDetail::ReceiptFormRefusal {
///                             expected_slot: ClockProductSlot::RequestInput,
///                         },
///                     ),
///                 })
///             };
///             let requested_form = params.plan_params.requested_form;
///             if !params
///                 .plan_params
///                 .required_authority_scope
///                 .permits_operation(requested_form.operation_kind())
///                 || !self
///                     .declaration
///                     .granted_authority_scope()
///                     .permits_scope(params.plan_params.required_authority_scope)
///                 || !self.declaration.accepts_request_form(requested_form)
///             {
///                 return Err(refusal());
///             }
///             let request = match payload.envelope {
///                 ClockInvocationEnvelope::Fresh(product) => product,
///                 ClockInvocationEnvelope::ResumeByKey => return Err(refusal()),
///             };
///             if !self.declaration.accepts_request_form(request.form())
///                 || request.form() != requested_form
///             {
///                 return Err(refusal());
///             }
///             let decoded = request.decode_receipt(requested_form).map_err(|err| {
///                 ClockError::new(ClockErrorConstructorParams {
///                     disposition: ClockDisposition::ValueRefusal,
///                     cause: ClockErrorCause::from_member_error(err),
///                 })
///             })?;
///             let computed_wait_millis = match decoded {
///                 ClockRequestView::RetryBackoffWait {
///                     computed_wait_millis,
///                     ..
///                 } => computed_wait_millis,
///                 ClockRequestView::WallClockSample
///                 | ClockRequestView::MonotonicSample
///                 | ClockRequestView::FreshnessWindowCheck { .. } => return Err(refusal()),
///             };
///             let completed_monotonic_millis = self
///                 .started_monotonic_millis
///                 .checked_add(computed_wait_millis)
///                 .ok_or_else(|| {
///                     ClockError::new(ClockErrorConstructorParams {
///                         disposition: ClockDisposition::ValueRefusal,
///                         cause: ClockErrorCause::from_member_error(
///                             ClockDeclarationError::TimestampArithmeticOverflow,
///                         ),
///                     })
///                 })?;
///             ClockTimestampProduct::encode(EncodeClockTimestampParams {
///                 form: requested_form.expected_output_form(),
///                 view: ClockTimestampView::RetryWindowCompleted {
///                     started_monotonic_millis: self.started_monotonic_millis,
///                     completed_monotonic_millis,
///                     waited_millis: computed_wait_millis,
///                 },
///             })
///             .map_err(|err| {
///                 ClockError::new(ClockErrorConstructorParams {
///                     disposition: ClockDisposition::ValueRefusal,
///                     cause: ClockErrorCause::from_member_error(err),
///                 })
///             })
///         })
///     }
/// }
///
/// // Arrange
/// let bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
///     base_delay_millis: 200_u64,
///     max_ceiling_millis: 2_000_u64,
///     max_attempts: 5_u32,
/// })?;
/// let form = ClockRequestForm::RetryBackoffWait(bounds);
/// let port: Box<dyn IClockPort> = Box::new(DeterministicRetryClock {
///     declaration: ClockDeclaration::try_new(ClockDeclarationConstructorParams {
///         identifier: ClockIdentifier::OsClock,
///         granted_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
///         accepted_request_forms: std::collections::BTreeSet::from([form]),
///         can_raise_post_admission_refusal_or_failure: true,
///     })?,
///     started_monotonic_millis: 10_000_u64,
/// });
/// let params = ClockPortParams {
///     plan_params: ClockStagePlanParams {
///         required_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
///         requested_form: form,
///     },
/// };
/// let request = ClockRequestProduct::encode(EncodeClockRequestParams {
///     form,
///     view: ClockRequestView::RetryBackoffWait {
///         attempt_index: 2_u32,
///         jitter_millis: 50_u64,
///         computed_wait_millis: 850_u64,
///     },
/// })?;
/// let payload = ClockPortPayload {
///     idempotency_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///         scope_kind: IdempotencyScopeKind::InnerFamilyCall,
///         correlation_id: [0x55_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x66_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_500_u64,
///     })?,
///     envelope: ClockInvocationEnvelope::Fresh(request),
/// };
/// let mut context = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut future = port.invoke(params, payload);
/// let polled = future.as_mut().poll(&mut context);
///
/// // Assert
/// let decoded = match polled {
///     Poll::Ready(Ok(product)) => Some((
///         product.encoded_byte_length(),
///         product.decode_receipt(ClockTimestampForm::RetryWindowCompleted(bounds))?,
///     )),
///     Poll::Ready(Err(_)) | Poll::Pending => None,
/// };
/// assert_eq!(
///     decoded,
///     Some((
///         48_usize,
///         ClockTimestampView::RetryWindowCompleted {
///             started_monotonic_millis: 10_000_u64,
///             completed_monotonic_millis: 10_850_u64,
///             waited_millis: 850_u64,
///         },
///     ))
/// );
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IClockPort: Send + Sync {
    /// Executes one holder-scoped clock operation after verifying receipt acceptance against the member's [`crate::declaration::ClockDeclaration`] before decoding [`ClockRequestProduct`].
    fn invoke<'a>(
        &'a self,
        params: ClockPortParams,
        payload: ClockPortPayload,
    ) -> ClockCallFuture<'a>;
}
