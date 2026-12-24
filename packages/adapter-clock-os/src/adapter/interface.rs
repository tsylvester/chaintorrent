//! Public instrumentation span constant, constructor parameters, return alias, and [`OsClockAdapter`] struct for [`super`].

#[cfg(test)]
use std::time::Duration;

use crate::declaration::{OsClockDeclaration, OsClockDeclarationError};
#[cfg(test)]
use crate::error::OsClockDomain;
use crate::settings::OsClockSettings;

/// Direct `tracing` span name attached to every `<OsClockAdapter as IClockPort>::invoke` future (`"adapter_clock_os.invoke"`).
pub const OS_CLOCK_ADAPTER_SPAN_NAME: &str = "adapter_clock_os.invoke";

/// Constructor parameters consumed by [`OsClockAdapter::try_new`], pairing admitted [`OsClockSettings`] with static [`OsClockDeclaration`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OsClockAdapterConstructorParams {
    /// Admitted holder-scoped operational settings carrying authority ceiling and `call_deadline_millis`.
    pub settings: OsClockSettings,
    /// Validated static `ClockIdentifier::OsClock` declaration advertising granted authority and accepted request forms.
    pub declaration: OsClockDeclaration,
}

/// Two-arm construction outcome returned by [`OsClockAdapter::try_new`].
pub type OsClockAdapterReturn = Result<OsClockAdapter, OsClockDeclarationError>;

/// Private `#[cfg(test)]`-only deterministic fault-injection clock backend carrying zero `Arc` or `Rc` and compiled out of non-test builds.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InternalClockBackend {
    /// Live operating-system wall-clock and `tokio::time` monotonic/timer backend.
    Live,
    /// Deterministic fixed wall-clock and monotonic readings in milliseconds.
    FixedReadings {
        /// Fixed calendar wall-clock Unix reading in milliseconds.
        wall_unix_millis: u64,
        /// Fixed monotonic elapsed reading in milliseconds.
        monotonic_millis: u64,
    },
    /// Simulates a pre-epoch `std::time::SystemTimeError` underflow of `underflow_millis` milliseconds.
    WallClockSystemTimeError {
        /// Milliseconds before `std::time::UNIX_EPOCH`.
        underflow_millis: u64,
    },
    /// Returns a custom raw `Duration` for wall-clock elapsed-since-epoch conversion (covering `0` ms and `> OS_CLOCK_MAX_REPRESENTABLE_MILLIS` / `u64::try_from` overflow).
    WallClockDuration(Duration),
    /// Returns a custom raw `Duration` for monotonic elapsed conversion (covering `> OS_CLOCK_MAX_REPRESENTABLE_MILLIS`, `u64::try_from` overflow, and retry `checked_add` overflow).
    MonotonicDuration(Duration),
    /// Simulates monotonic clock regression (`checked_duration_since` returning `None`).
    MonotonicRegression,
    /// Simulates a clock or timer subsystem unavailability fault for the specified [`OsClockDomain`].
    TimerSubsystemFault {
        /// Clock domain that observed the timer subsystem fault.
        domain: OsClockDomain,
    },
    /// Simulates an elapsed call duration past the operational call deadline.
    OperationalDeadlineExpired,
    /// Simulates `tokio::time::Instant::checked_add` overflow during `RetryBackoffWait` deadline calculation.
    RetryInstantAddOverflow,
    /// Simulates post-wait monotonic regression so `ClockTimestampProduct::encode` returns `ClockDeclarationError::MonotonicCompletionRegression`.
    RetryPostWaitMonotonicRegression {
        /// Pre-wait monotonic reading returned both before and after waiting.
        started_monotonic_millis: u64,
    },
}

/// Process-boundary operating-system [`clock_port::port::IClockPort`] adapter over non-blocking wall-clock, monotonic, `XA-06` freshness-window, and cancel-safe `XA-10` retry-backoff timers.
///
/// # Examples
///
/// ```
/// // Covers: XA-06, XA-10, BRANCH-OS-CLOCK-ADAPTER-TRY-NEW-AUTHORITY-WIDENING-REFUSED, BRANCH-OS-CLOCK-ADAPTER-TRY-NEW-VALID, BRANCH-OS-CLOCK-ADAPTER-INSPECT-SETTINGS, BRANCH-OS-CLOCK-ADAPTER-INSPECT-DECLARATION, BRANCH-OS-CLOCK-ADAPTER-INSPECT-CLOCK-DECLARATION, BRANCH-OS-CLOCK-ADAPTER-DEBUG, BRANCH-OS-CLOCK-INVOKE-WALL-CLOCK-SAMPLE, BRANCH-OS-CLOCK-INVOKE-MONOTONIC-SAMPLE, BRANCH-OS-CLOCK-INVOKE-FRESHNESS-WINDOW-CHECK, BRANCH-OS-CLOCK-INVOKE-RESUME-BY-KEY-REFUSED, BRANCH-OS-CLOCK-INVOKE-RECEIPT-FORM-REFUSED
/// // Contract: OsClockAdapter::try_new refuses scope widening, constructs an adapter exposing settings/declaration/Debug, executes WallClockSample/MonotonicSample/FreshnessWindowCheck via &dyn IClockPort, and refuses ResumeByKey and unaccepted forms fail-closed on RequestInput.
/// // Arrange: admitted WallAndMonotonicReadOnly settings, narrower WallClockReadOnly settings, a matching three-form declaration, and WallClockSample, MonotonicSample, FreshnessWindowCheck, ResumeByKey, and undeclared RetryBackoffWait invocations.
/// // Act: attempt mismatched try_new, construct valid OsClockAdapter, inspect accessors and Debug, and invoke &dyn IClockPort across all five envelopes inside a single-threaded Tokio runtime.
/// // Assert: mismatched try_new returns AuthorityScopeWideningRefused; accessors return the admitted settings, declaration, and clock declaration; Debug contains "OsClockAdapter", "settings", "declaration", and ".."; WallClockSample decodes with unix_millis >= 1, MonotonicSample decodes as Monotonic, and FreshnessWindowCheck decodes as FreshnessEvaluated with anchor_millis 1; ResumeByKey and undeclared form equal ValueRefusal ReceiptFormRefusal on RequestInput with member_source() None.
/// use std::collections::BTreeSet;
/// use adapter_clock_os::adapter::{OsClockAdapter, OsClockAdapterConstructorParams};
/// use adapter_clock_os::declaration::{
///     DeclareOsClockDeps, DeclareOsClockParams, DeclareOsClockPayload, OsClockDeclarationError,
///     declare_os_clock,
/// };
/// use adapter_clock_os::settings::{
///     AdmitOsClockSettingsDeps, AdmitOsClockSettingsParams, admit_os_clock_settings,
/// };
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockRequestForm, ClockRequestProduct, ClockRequestView,
///     ClockStagePlanParams, ClockTimestampForm, ClockTimestampView, EncodeClockRequestParams,
///     FreshnessWindowBounds, FreshnessWindowBoundsParams, RetryBackoffBounds,
///     RetryBackoffBoundsParams,
/// };
/// use clock_port::error::{
///     ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
///     ClockRefusalDetail,
/// };
/// use clock_port::port::{
///     ClockInvocationEnvelope, ClockPortParams, ClockPortPayload, IClockPort,
/// };
///
/// // Arrange
/// let settings = admit_os_clock_settings(
///     &AdmitOsClockSettingsDeps {},
///     AdmitOsClockSettingsParams {
///         holder_scope_ceiling: ClockAuthorityScope::WallAndMonotonicReadOnly,
///     },
///     serde_json::json!({ "authority_scope": "wall_and_monotonic_read_only" }),
/// )?;
/// let narrower_settings = admit_os_clock_settings(
///     &AdmitOsClockSettingsDeps {},
///     AdmitOsClockSettingsParams {
///         holder_scope_ceiling: ClockAuthorityScope::WallClockReadOnly,
///     },
///     serde_json::json!({ "authority_scope": "wall_clock_read_only" }),
/// )?;
/// let freshness_bounds = FreshnessWindowBounds::try_new(FreshnessWindowBoundsParams {
///     declared_window_millis: 60_000_u64,
///     stricter_local_cap_millis: Some(15_000_u64),
/// })?;
/// let freshness_form = ClockRequestForm::FreshnessWindowCheck(freshness_bounds);
/// let declaration = declare_os_clock(
///     &DeclareOsClockDeps {},
///     DeclareOsClockParams {
///         settings,
///         narrowed_authority_scope: None,
///     },
///     DeclareOsClockPayload {
///         accepted_request_forms: BTreeSet::from([
///             ClockRequestForm::WallClockSample,
///             ClockRequestForm::MonotonicSample,
///             freshness_form,
///         ]),
///     },
/// )?;
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000_u64,
/// })?;
/// let runtime = tokio::runtime::Builder::new_current_thread()
///     .enable_time()
///     .start_paused(true)
///     .build()?;
///
/// // Act
/// let widening_err = OsClockAdapter::try_new(OsClockAdapterConstructorParams {
///     settings: narrower_settings,
///     declaration: declaration.clone(),
/// });
/// let adapter = runtime.block_on(async {
///     OsClockAdapter::try_new(OsClockAdapterConstructorParams {
///         settings,
///         declaration: declaration.clone(),
///     })
/// })?;
/// let debug_text = format!("{adapter:?}");
/// let port: &dyn IClockPort = &adapter;
/// let (wall_out, mono_out, fresh_out, resume_err, unaccepted_err) = runtime.block_on(async {
///     let wall_req = ClockRequestProduct::encode(EncodeClockRequestParams {
///         form: ClockRequestForm::WallClockSample,
///         view: ClockRequestView::WallClockSample,
///     })
///     .expect("valid wall request");
///     let wall = port
///         .invoke(
///             ClockPortParams {
///                 plan_params: ClockStagePlanParams {
///                     required_authority_scope: ClockAuthorityScope::WallClockReadOnly,
///                     requested_form: ClockRequestForm::WallClockSample,
///                 },
///             },
///             ClockPortPayload {
///                 idempotency_key: key,
///                 envelope: ClockInvocationEnvelope::Fresh(wall_req),
///             },
///         )
///         .await;
///     let mono_req = ClockRequestProduct::encode(EncodeClockRequestParams {
///         form: ClockRequestForm::MonotonicSample,
///         view: ClockRequestView::MonotonicSample,
///     })
///     .expect("valid monotonic request");
///     let mono = port
///         .invoke(
///             ClockPortParams {
///                 plan_params: ClockStagePlanParams {
///                     required_authority_scope: ClockAuthorityScope::MonotonicReadOnly,
///                     requested_form: ClockRequestForm::MonotonicSample,
///                 },
///             },
///             ClockPortPayload {
///                 idempotency_key: key,
///                 envelope: ClockInvocationEnvelope::Fresh(mono_req),
///             },
///         )
///         .await;
///     let fresh_req = ClockRequestProduct::encode(EncodeClockRequestParams {
///         form: freshness_form,
///         view: ClockRequestView::FreshnessWindowCheck {
///             anchor_millis: 1_u64,
///             require_nonzero_unix_anchor: true,
///         },
///     })
///     .expect("valid freshness request");
///     let fresh = port
///         .invoke(
///             ClockPortParams {
///                 plan_params: ClockStagePlanParams {
///                     required_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
///                     requested_form: freshness_form,
///                 },
///             },
///             ClockPortPayload {
///                 idempotency_key: key,
///                 envelope: ClockInvocationEnvelope::Fresh(fresh_req),
///             },
///         )
///         .await;
///     let resume = port
///         .invoke(
///             ClockPortParams {
///                 plan_params: ClockStagePlanParams {
///                     required_authority_scope: ClockAuthorityScope::WallClockReadOnly,
///                     requested_form: ClockRequestForm::WallClockSample,
///                 },
///             },
///             ClockPortPayload {
///                 idempotency_key: key,
///                 envelope: ClockInvocationEnvelope::ResumeByKey,
///             },
///         )
///         .await;
///     let retry_bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
///         base_delay_millis: 100_u64,
///         max_ceiling_millis: 1_000_u64,
///         max_attempts: 3_u32,
///     })
///     .expect("valid retry bounds");
///     let retry_form = ClockRequestForm::RetryBackoffWait(retry_bounds);
///     let retry_req = ClockRequestProduct::encode(EncodeClockRequestParams {
///         form: retry_form,
///         view: ClockRequestView::RetryBackoffWait {
///             attempt_index: 0_u32,
///             jitter_millis: 0_u64,
///             computed_wait_millis: 100_u64,
///         },
///     })
///     .expect("valid retry request");
///     let unaccepted = port
///         .invoke(
///             ClockPortParams {
///                 plan_params: ClockStagePlanParams {
///                     required_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
///                     requested_form: retry_form,
///                 },
///             },
///             ClockPortPayload {
///                 idempotency_key: key,
///                 envelope: ClockInvocationEnvelope::Fresh(retry_req),
///             },
///         )
///         .await;
///     (wall, mono, fresh, resume, unaccepted)
/// });
///
/// // Assert
/// assert_eq!(
///     widening_err.err(),
///     Some(OsClockDeclarationError::AuthorityScopeWideningRefused {
///         current_scope: ClockAuthorityScope::WallClockReadOnly,
///         requested_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
///     })
/// );
/// assert_eq!(adapter.settings(), settings);
/// assert_eq!(adapter.declaration(), &declaration);
/// assert_eq!(adapter.clock_declaration(), declaration.clock_declaration());
/// assert!(debug_text.contains("OsClockAdapter"));
/// assert!(debug_text.contains("settings"));
/// assert!(debug_text.contains("declaration"));
/// assert!(debug_text.contains(".."));
/// assert!(matches!(
///     wall_out?.decode_receipt(ClockTimestampForm::WallClock)?,
///     ClockTimestampView::WallClock { unix_millis } if unix_millis >= 1_u64
/// ));
/// assert!(matches!(
///     mono_out?.decode_receipt(ClockTimestampForm::Monotonic)?,
///     ClockTimestampView::Monotonic { .. }
/// ));
/// assert!(matches!(
///     fresh_out?.decode_receipt(ClockTimestampForm::FreshnessEvaluated(freshness_bounds))?,
///     ClockTimestampView::FreshnessEvaluated { anchor_millis: 1_u64, .. }
/// ));
/// let expected_receipt_refusal = ClockError::new(ClockErrorConstructorParams {
///     disposition: ClockDisposition::ValueRefusal,
///     cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
///         expected_slot: ClockProductSlot::RequestInput,
///     }),
/// });
/// let resume_error = resume_err.unwrap_err();
/// assert_eq!(resume_error, expected_receipt_refusal);
/// assert_eq!(resume_error.disposition(), ClockDisposition::ValueRefusal);
/// assert_eq!(
///     resume_error.refusal_detail(),
///     Some(&ClockRefusalDetail::ReceiptFormRefusal {
///         expected_slot: ClockProductSlot::RequestInput,
///     })
/// );
/// assert!(resume_error.member_source().is_none());
/// let unaccepted_error = unaccepted_err.unwrap_err();
/// assert_eq!(unaccepted_error, expected_receipt_refusal);
/// assert_eq!(unaccepted_error.disposition(), ClockDisposition::ValueRefusal);
/// assert_eq!(
///     unaccepted_error.refusal_detail(),
///     Some(&ClockRefusalDetail::ReceiptFormRefusal {
///         expected_slot: ClockProductSlot::RequestInput,
///     })
/// );
/// assert!(unaccepted_error.member_source().is_none());
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// ```
/// // Covers: XA-10, BRANCH-OS-CLOCK-INVOKE-RETRY-BACKOFF-WAIT, BRANCH-OS-CLOCK-INVOKE-CALL-DEADLINE-EXCEEDED@v2
/// // Contract: OsClockAdapter completes RetryBackoffWait within call_deadline_millis and refuses computed_wait_millis > call_deadline_millis fail-closed with CallDeadlineExceeded.
/// // Arrange: MonotonicReadAndWait adapter with call_deadline_millis = 500 ms and RetryBackoffBounds (base 200 ms, ceiling 1_000 ms, 4 attempts) under Tokio's paused virtual clock.
/// // Act: invoke RetryBackoffWait for 200 ms (within deadline) and 800 ms (exceeding 500 ms deadline).
/// // Assert: 200 ms completes with waited_millis == 200 and completed_monotonic_millis >= started_monotonic_millis + 200; 800 ms equals expected PreEffectFailure ClockError with refusal_detail() None and downcasts to expected OsClockError with CallDeadlineExceeded { operation: RetryBackoffWait, deadline_millis: 500 }.
/// use std::collections::BTreeSet;
/// use adapter_clock_os::adapter::{OsClockAdapter, OsClockAdapterConstructorParams};
/// use adapter_clock_os::declaration::{
///     DeclareOsClockDeps, DeclareOsClockParams, DeclareOsClockPayload, declare_os_clock,
/// };
/// use adapter_clock_os::error::{
///     OsClockError, OsClockErrorConstructorParams, OsClockErrorDetail,
/// };
/// use adapter_clock_os::settings::{
///     AdmitOsClockSettingsDeps, AdmitOsClockSettingsParams, admit_os_clock_settings,
/// };
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockOperationKind, ClockRequestForm, ClockRequestProduct,
///     ClockRequestView, ClockStagePlanParams, ClockTimestampForm, ClockTimestampView,
///     EncodeClockRequestParams, RetryBackoffBounds, RetryBackoffBoundsParams,
/// };
/// use clock_port::error::ClockDisposition;
/// use clock_port::port::{
///     ClockInvocationEnvelope, ClockPortParams, ClockPortPayload, IClockPort,
/// };
///
/// // Arrange
/// let settings = admit_os_clock_settings(
///     &AdmitOsClockSettingsDeps {},
///     AdmitOsClockSettingsParams {
///         holder_scope_ceiling: ClockAuthorityScope::MonotonicReadAndWait,
///     },
///     serde_json::json!({
///         "authority_scope": "monotonic_read_and_wait",
///         "call_deadline_millis": 500
///     }),
/// )?;
/// let retry_bounds = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
///     base_delay_millis: 200_u64,
///     max_ceiling_millis: 1_000_u64,
///     max_attempts: 4_u32,
/// })?;
/// let retry_form = ClockRequestForm::RetryBackoffWait(retry_bounds);
/// let declaration = declare_os_clock(
///     &DeclareOsClockDeps {},
///     DeclareOsClockParams {
///         settings,
///         narrowed_authority_scope: None,
///     },
///     DeclareOsClockPayload {
///         accepted_request_forms: BTreeSet::from([retry_form]),
///     },
/// )?;
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::InnerFamilyCall,
///     correlation_id: [0x33_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x44_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000_u64,
/// })?;
/// let runtime = tokio::runtime::Builder::new_current_thread()
///     .enable_time()
///     .start_paused(true)
///     .build()?;
///
/// // Act
/// let (ok_out, deadline_err) = runtime.block_on(async {
///     let adapter = OsClockAdapter::try_new(OsClockAdapterConstructorParams {
///         settings,
///         declaration,
///     })
///     .expect("valid adapter");
///     let plan_params = ClockStagePlanParams {
///         required_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
///         requested_form: retry_form,
///     };
///     let ok_req = ClockRequestProduct::encode(EncodeClockRequestParams {
///         form: retry_form,
///         view: ClockRequestView::RetryBackoffWait {
///             attempt_index: 0_u32,
///             jitter_millis: 0_u64,
///             computed_wait_millis: 200_u64,
///         },
///     })
///     .expect("valid retry request");
///     let over_req = ClockRequestProduct::encode(EncodeClockRequestParams {
///         form: retry_form,
///         view: ClockRequestView::RetryBackoffWait {
///             attempt_index: 2_u32,
///             jitter_millis: 0_u64,
///             computed_wait_millis: 800_u64,
///         },
///     })
///     .expect("valid over-deadline retry request");
///     let ok_outcome = adapter
///         .invoke(
///             ClockPortParams { plan_params },
///             ClockPortPayload {
///                 idempotency_key: key,
///                 envelope: ClockInvocationEnvelope::Fresh(ok_req),
///             },
///         )
///         .await;
///     let deadline_outcome = adapter
///         .invoke(
///             ClockPortParams { plan_params },
///             ClockPortPayload {
///                 idempotency_key: key,
///                 envelope: ClockInvocationEnvelope::Fresh(over_req),
///             },
///         )
///         .await;
///     (ok_outcome, deadline_outcome)
/// });
///
/// // Assert
/// let decoded = ok_out?.decode_receipt(ClockTimestampForm::RetryWindowCompleted(retry_bounds))?;
/// assert!(matches!(
///     decoded,
///     ClockTimestampView::RetryWindowCompleted {
///         started_monotonic_millis,
///         completed_monotonic_millis,
///         waited_millis: 200_u64,
///     } if completed_monotonic_millis >= started_monotonic_millis + 200_u64
/// ));
/// let expected_os_error = OsClockError::new(OsClockErrorConstructorParams {
///     detail: OsClockErrorDetail::CallDeadlineExceeded {
///         operation: ClockOperationKind::RetryBackoffWait,
///         deadline_millis: 500_u64,
///     },
/// });
/// let err = deadline_err.unwrap_err();
/// assert_eq!(err, expected_os_error.into_clock_error());
/// assert_eq!(err.disposition(), ClockDisposition::PreEffectFailure);
/// assert_eq!(err.refusal_detail(), None);
/// assert_eq!(
///     err.downcast_member_source::<OsClockError>(),
///     Some(&expected_os_error)
/// );
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct OsClockAdapter {
    pub(super) settings: OsClockSettings,
    pub(super) declaration: OsClockDeclaration,
    pub(super) monotonic_origin: tokio::time::Instant,
    #[cfg(test)]
    pub(super) backend: InternalClockBackend,
}
