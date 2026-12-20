//! Move-only unconsumed boundary input custody, cause views, validation error, constructor parameter records, and uniquely owned thread-safe [`IpcError`] types for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;

use crate::declaration::{IpcControlPrincipalProduct, IpcIdentifier, SingleUsePresenceNonce};

use super::interface::{
    IpcDisposition, IpcLiveRefusalDetail, IpcPostCustodyDisposition, IpcPreEffectDisposition,
    IpcRefusalDetail, IpcSettledFailureDisposition,
};

/// Move-only container holding unconsumed boundary inputs for pre-effect caller and saga recovery (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, XA-04, BRANCH-UNCONSUMED-INPUTS-EMPTY, BRANCH-UNCONSUMED-INPUTS-SECRET-FORM-ABSENT, BRANCH-UNCONSUMED-INPUTS-SINGLE-USE-FORM-ABSENT, BRANCH-UNCONSUMED-INPUTS-METADATA-ONLY-FORMAT
/// // Contract: IpcUnconsumedInputs::empty() reports empty custody with absent secret and single-use form descriptors and renders secret-free metadata.
/// // Arrange: construct an empty IpcUnconsumedInputs container.
/// // Act: inspect is_empty(), token secret form, presence nonce single-use form, and Display output.
/// // Assert: is_empty() is true, both form projections return None, and Display renders none for both slots.
/// use ipc_port::error::IpcUnconsumedInputs;
///
/// // Arrange
/// let inputs = IpcUnconsumedInputs::empty();
///
/// // Act
/// let empty = inputs.is_empty();
/// let secret_form = inputs.control_principal_token_secret_form();
/// let single_use_form = inputs.presence_nonce_single_use_form();
/// let rendered = format!("{inputs}");
///
/// // Assert
/// assert!(empty);
/// assert_eq!(secret_form, None);
/// assert_eq!(single_use_form, None);
/// assert!(rendered.contains("control_principal=none"));
/// assert!(rendered.contains("presence_nonce=none"));
/// ```
pub struct IpcUnconsumedInputs {
    /// Unconsumed caller control-principal product carrying optional memory-only `VerificationSecret` material.
    pub control_principal: Option<IpcControlPrincipalProduct>,
    /// Unconsumed move-only single-use `XA-02` local-presence confirmation nonce.
    pub presence_nonce: Option<SingleUsePresenceNonce>,
}

/// Uniquely owned thread-safe opaque concrete or adapter member error source.
pub type OpaqueIpcMemberError = Box<dyn Error + Send + Sync + 'static>;

/// Boundary cause parameters passed into [`IpcError::try_new`].
pub enum IpcErrorCauseParams {
    /// Live concrete or adapter member error source attributed to `member_id`.
    MemberSource {
        /// Closed `ipc-port` member identifier that produced `source`.
        member_id: IpcIdentifier,
        /// Uniquely owned opaque member error source.
        source: OpaqueIpcMemberError,
    },
    /// Family-level refusal detail optionally attributed to `member_id`.
    RefusalDetail {
        /// Optional `ipc-port` member identifier when a member was selected.
        member_id: Option<IpcIdentifier>,
        /// Closed family-level refusal detail.
        detail: IpcRefusalDetail,
    },
}

/// Uniquely owned two-arm cause carried inside [`IpcError`] and [`IpcErrorParts`].
pub enum IpcErrorCause {
    /// Live concrete or adapter member error preserved behind an opaque thread-safe trait object.
    MemberSource {
        /// Closed `ipc-port` member identifier that produced `source`.
        member_id: IpcIdentifier,
        /// Uniquely owned opaque member error source.
        source: OpaqueIpcMemberError,
    },
    /// Closed family-level refusal detail where no live member error exists.
    RefusalDetail(IpcRefusalDetail),
}

/// Borrowed two-arm cause view returned by [`IpcError::cause`].
#[derive(Clone, Copy, Debug)]
pub enum IpcErrorCauseRef<'a> {
    /// Shared reference to a live opaque concrete or adapter member error source.
    MemberSource {
        /// Closed `ipc-port` member identifier that produced `source`.
        member_id: IpcIdentifier,
        /// Borrowed opaque member error source.
        source: &'a (dyn Error + Send + Sync + 'static),
    },
    /// Shared reference to a closed family-level refusal detail.
    RefusalDetail(&'a IpcRefusalDetail),
}

/// Secret-free validation refusal reason paired inside [`IpcErrorConstructionError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpcErrorValidationReason {
    /// Post-custody or ambiguous in-flight disposition refused non-empty [`IpcUnconsumedInputs`].
    UnconsumedInputsForbiddenForPostCustodyDisposition {
        /// Post-custody or in-flight disposition that forbade input recovery.
        disposition: IpcDisposition,
    },
    /// Durable `ReplayedFailure` record refused non-empty [`IpcUnconsumedInputs`].
    UnconsumedInputsForbiddenForReplayedFailure,
    /// Durable `ReplayedFailure` record refused a pre-store or unsettled in-flight disposition.
    InvalidDispositionForReplayedFailure {
        /// Non-replayable disposition rejected for `ReplayedFailure`.
        disposition: IpcDisposition,
    },
}

/// Constructor parameters for [`IpcErrorConstructionError::new`].
pub struct IpcErrorConstructionErrorParams {
    /// Secret-free invariant violation reason.
    pub reason: IpcErrorValidationReason,
    /// Preserved move-only boundary inputs returned to the caller intact.
    pub unconsumed_inputs: IpcUnconsumedInputs,
}

/// Move-only validation refusal returned by [`IpcError::try_new`] preserving unconsumed inputs intact (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct IpcErrorConstructionError {
    pub(super) reason: IpcErrorValidationReason,
    pub(super) unconsumed_inputs: Box<IpcUnconsumedInputs>,
}

/// Fallible boundary constructor parameters consumed by [`IpcError::try_new`].
pub struct IpcErrorConstructorParams {
    /// Concrete-independent family failure disposition.
    pub disposition: IpcDisposition,
    /// Cause arm carrying either an opaque member error source or a closed family refusal detail.
    pub cause: IpcErrorCauseParams,
    /// Unconsumed move-only boundary inputs (must be empty on post-custody dispositions and `ReplayedFailure`).
    pub unconsumed_inputs: IpcUnconsumedInputs,
}

/// Two-arm fallible boundary construction return type for [`IpcError::try_new`].
pub type IpcErrorReturn = Result<IpcError, IpcErrorConstructionError>;

/// Infallible constructor parameters for [`IpcError::from_pre_effect_member_source`].
pub struct PreEffectMemberSourceErrorParams {
    /// Narrowed pre-effect disposition admitting unconsumed move-only input recovery.
    pub disposition: IpcPreEffectDisposition,
    /// Closed `ipc-port` member identifier that produced `source`.
    pub member_id: IpcIdentifier,
    /// Uniquely owned opaque member error source.
    pub source: OpaqueIpcMemberError,
    /// Unconsumed move-only boundary inputs returned for caller recovery.
    pub unconsumed_inputs: IpcUnconsumedInputs,
}

/// Infallible constructor parameters for [`IpcError::from_post_custody_member_source`].
pub struct PostCustodyMemberSourceErrorParams {
    /// Narrowed post-custody disposition forbidding unconsumed single-use wrappers.
    pub disposition: IpcPostCustodyDisposition,
    /// Closed `ipc-port` member identifier that produced `source`.
    pub member_id: IpcIdentifier,
    /// Uniquely owned opaque member error source.
    pub source: OpaqueIpcMemberError,
}

/// Infallible constructor parameters for [`IpcError::from_pre_effect_refusal`].
pub struct PreEffectRefusalErrorParams {
    /// Narrowed pre-effect disposition admitting unconsumed move-only input recovery.
    pub disposition: IpcPreEffectDisposition,
    /// Optional `ipc-port` member identifier when a member was selected.
    pub member_id: Option<IpcIdentifier>,
    /// Narrowed non-replayed live family refusal detail.
    pub refusal_detail: IpcLiveRefusalDetail,
    /// Unconsumed move-only boundary inputs returned for caller recovery.
    pub unconsumed_inputs: IpcUnconsumedInputs,
}

/// Infallible constructor parameters for [`IpcError::from_post_custody_refusal`].
pub struct PostCustodyRefusalErrorParams {
    /// Narrowed post-custody disposition forbidding unconsumed single-use wrappers.
    pub disposition: IpcPostCustodyDisposition,
    /// Optional `ipc-port` member identifier when a member was selected.
    pub member_id: Option<IpcIdentifier>,
    /// Narrowed non-replayed live family refusal detail.
    pub refusal_detail: IpcLiveRefusalDetail,
}

/// Infallible constructor parameters for [`IpcError::from_replayed_failure`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayedFailureErrorParams {
    /// Narrowed settled-failure disposition admissible on durable `ReplayedFailure` records.
    pub disposition: IpcSettledFailureDisposition,
    /// Optional `ipc-port` member identifier associated with the settled record.
    pub member_id: Option<IpcIdentifier>,
    /// Data-only settled external-service failure observation with zero stored error objects.
    pub outcome: ObservedSettlementOutcome,
}

/// Decomposed owned parts returned by [`IpcError::into_parts`].
pub struct IpcErrorParts {
    /// Concrete-independent failure disposition.
    pub disposition: IpcDisposition,
    /// Optional `ipc-port` member identifier.
    pub member_id: Option<IpcIdentifier>,
    /// Uniquely owned two-arm failure cause.
    pub cause: IpcErrorCause,
    /// Unconsumed move-only boundary inputs recovered by move.
    pub unconsumed_inputs: IpcUnconsumedInputs,
}

pub(super) struct IpcErrorInner {
    pub(super) disposition: IpcDisposition,
    pub(super) member_id: Option<IpcIdentifier>,
    pub(super) cause: IpcErrorCause,
    pub(super) unconsumed_inputs: IpcUnconsumedInputs,
}

/// Uniquely owned thread-safe `ipc-port` family error carrying opaque member sources, `XA-04` classifications, `XA-09` threat attributions, and pre-effect move-only input recovery (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, XA-04, XA-09, BRANCH-FROM-PRE-EFFECT-REFUSAL, BRANCH-INSPECT-REFUSAL-DETAIL-CAUSE, BRANCH-CLASSIFY-FRAME-BOUNDARY, BRANCH-EXTRACT-UNCONSUMED-INPUTS, BRANCH-ERROR-DISPLAY-AND-DEBUG-SECRET-SAFE
/// // Contract: IpcError::from_pre_effect_refusal constructs a pre-effect family refusal exposing XA-04 classifications, secret-free Display, and by-move input recovery.
/// // Arrange: construct PreParseFrameBoundExceeded for an inbound frame exceeding 512 bytes with empty unconsumed inputs.
/// // Act: construct IpcError via from_pre_effect_refusal, inspect accessors and Display, and extract unconsumed inputs by move.
/// // Assert: disposition, capability, recovery action, threat, refusal detail, and extracted unconsumed inputs match exact expectations.
/// use ipc_port::declaration::{
///     IpcFrameDirection, IpcIdentifier, IpcSupplyChainThreatKind,
/// };
/// use ipc_port::error::{
///     IpcDisposition, IpcError, IpcFailedCapability, IpcLiveRefusalDetail,
///     IpcPreEffectDisposition, IpcRecoveryAction, IpcRefusalDetail, IpcUnconsumedInputs,
///     PreEffectRefusalErrorParams,
/// };
///
/// // Arrange
/// let params = PreEffectRefusalErrorParams {
///     disposition: IpcPreEffectDisposition::ValueRefusal,
///     member_id: Some(IpcIdentifier::UnixSocket),
///     refusal_detail: IpcLiveRefusalDetail::PreParseFrameBoundExceeded {
///         direction: IpcFrameDirection::Inbound,
///         actual_bytes: 1_024,
///         max_bound_bytes: 512,
///     },
///     unconsumed_inputs: IpcUnconsumedInputs::empty(),
/// };
///
/// // Act
/// let error = IpcError::from_pre_effect_refusal(params);
/// let rendered = format!("{error}");
/// let capability = error.failed_capability();
/// let recovery = error.recovery_action();
/// let threat = error.countered_threat();
/// let detail = error.refusal_detail().cloned();
/// let recovered = error.into_unconsumed_inputs();
///
/// // Assert
/// assert_eq!(capability, IpcFailedCapability::FrameBoundaryValidation);
/// assert_eq!(recovery, IpcRecoveryAction::SendValidBoundedIpcFrame);
/// assert_eq!(threat, Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse));
/// assert_eq!(
///     detail,
///     Some(IpcRefusalDetail::PreParseFrameBoundExceeded {
///         direction: IpcFrameDirection::Inbound,
///         actual_bytes: 1_024,
///         max_bound_bytes: 512,
///     })
/// );
/// assert!(rendered.contains(IpcDisposition::ValueRefusal.name()));
/// assert!(rendered.contains(IpcRecoveryAction::SendValidBoundedIpcFrame.name()));
/// assert!(recovered.is_empty());
/// ```
pub struct IpcError {
    pub(super) inner: Box<IpcErrorInner>,
}

/// Concrete-independent `test-support` member error fixture verifying opaque source preservation and reference-based downcasting (`Send + Sync + 'static`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SampleIpcMemberError {
    /// Closed `ipc-port` member identifier associated with this sample error.
    pub member_id: IpcIdentifier,
    /// Deterministic numeric sample error code.
    pub detail_code: u16,
}
