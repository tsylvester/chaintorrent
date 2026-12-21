//! Closed family refusal details, opaque member-error cause, uniquely owned thread-safe [`RedirectError`], typed constructor params, split/parts views, and validation error surface for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitError, SingleUseWrapper};

use crate::declaration::{RedirectDeclarationError, RedirectIdentifier};

use super::interface::{
    RedirectDisposition, RedirectPostCustodyDisposition, RedirectPreEffectDisposition,
    RedirectReceiptSlot, RedirectReplayDisposition,
};

/// Closed live non-replay family-level refusal detail excluding `ReplayedFailure` by construction (`SI-07`, `IC-06`, `XA-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectLiveRefusalDetail {
    /// Input, execution-key, or output receipt form refusal naming the closed slot and any underlying [`RedirectDeclarationError`].
    ReceiptFormRefusal {
        /// Closed receipt slot that failed validation.
        expected_slot: RedirectReceiptSlot,
        /// Underlying declaration or product receipt-decoder error when present (`None` on pre-decode acceptance form refusals).
        declaration_error: Option<RedirectDeclarationError>,
    },
    /// Request targeted a [`RedirectIdentifier`] not selected in the active stage plan.
    UnselectedIdentifier {
        /// Unselected package-manager redirect member identifier.
        identifier: RedirectIdentifier,
    },
    /// Another active caller holds an unexpired idempotency lease for the execution key.
    LiveLeaseConflict,
    /// Retry execution key collided with a durable record carrying a different `InputFingerprint`.
    KeyPayloadMismatch,
    /// Single-use settled output was already claimed once and erased from durable storage.
    AlreadyClaimedSingleUseOutput,
}

/// Closed family-level refusal detail covering live non-replay refusals and data-only settled [`ObservedSettlementOutcome`] replays (`SI-07`, `IC-06`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, IC-06, BRANCH-REFUSAL-DETAIL-KIND-AND-DECLARATION-ERROR, BRANCH-REFUSAL-DETAIL-LIVE-WIDEN-AND-NARROW
/// // Contract: RedirectLiveRefusalDetail widens infallibly into RedirectRefusalDetail preserving kind(), declaration_error(), and Live narrowing.
/// // Arrange: a live ReceiptFormRefusal carrying InputScopeTarget and PrivilegedOrZeroLoopbackPort { port: 80 }.
/// // Act: widen via into_refusal_detail, inspect kind(), declaration_error(), and replayed_outcome(), and narrow via into_narrowing.
/// // Assert: kind equals ReceiptFormRefusal, declaration_error borrows the inner error, replayed_outcome is None, and narrowing recovers Live.
/// use redirect_port::declaration::RedirectDeclarationError;
/// use redirect_port::error::{
///     RedirectLiveRefusalDetail, RedirectReceiptSlot, RedirectRefusalDetailNarrowing,
///     RedirectRefusalKind,
/// };
///
/// // Arrange
/// let decl_err = RedirectDeclarationError::PrivilegedOrZeroLoopbackPort { port: 80 };
/// let live = RedirectLiveRefusalDetail::ReceiptFormRefusal {
///     expected_slot: RedirectReceiptSlot::InputScopeTarget,
///     declaration_error: Some(decl_err.clone()),
/// };
///
/// // Act
/// let widened = live.clone().into_refusal_detail();
/// let kind = widened.kind();
/// let borrowed_decl = widened.declaration_error().cloned();
/// let replayed = widened.replayed_outcome().cloned();
/// let narrowed = widened.into_narrowing();
///
/// // Assert
/// assert_eq!(kind, RedirectRefusalKind::ReceiptFormRefusal);
/// assert_eq!(borrowed_decl, Some(decl_err));
/// assert_eq!(replayed, None);
/// assert_eq!(narrowed, RedirectRefusalDetailNarrowing::Live(live));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectRefusalDetail {
    /// Input, execution-key, or output receipt form refusal naming the closed slot and any underlying [`RedirectDeclarationError`].
    ReceiptFormRefusal {
        /// Closed receipt slot that failed validation.
        expected_slot: RedirectReceiptSlot,
        /// Underlying declaration or product receipt-decoder error when present (`None` on pre-decode acceptance form refusals).
        declaration_error: Option<RedirectDeclarationError>,
    },
    /// Request targeted a [`RedirectIdentifier`] not selected in the active stage plan.
    UnselectedIdentifier {
        /// Unselected package-manager redirect member identifier.
        identifier: RedirectIdentifier,
    },
    /// Data-only settled failure observation replayed from durable idempotency storage without reconstructing a member error.
    ReplayedFailure {
        /// Narrowed data-only [`ObservedSettlementOutcome`] recorded on settlement.
        outcome: ObservedSettlementOutcome,
    },
    /// Another active caller holds an unexpired idempotency lease for the execution key.
    LiveLeaseConflict,
    /// Retry execution key collided with a durable record carrying a different `InputFingerprint`.
    KeyPayloadMismatch,
    /// Single-use settled output was already claimed once and erased from durable storage.
    AlreadyClaimedSingleUseOutput,
}

/// Closed consuming narrowing sum partitioning [`RedirectRefusalDetail`] into live non-replay refusals vs settled [`ObservedSettlementOutcome`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectRefusalDetailNarrowing {
    /// Live non-replay family refusal detail.
    Live(RedirectLiveRefusalDetail),
    /// Settled data-only failure observation.
    ReplayedFailure(ObservedSettlementOutcome),
}

/// Uniquely owned thread-safe opaque concrete or adapter member error boxed across the `redirect-port` boundary.
pub type RedirectOpaqueMemberError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Closed family-error cause holding either a uniquely owned opaque member source or a closed [`RedirectRefusalDetail`].
#[derive(Debug)]
pub enum RedirectErrorCause {
    /// Uniquely owned opaque concrete or adapter error recoverable by typed reference downcasting.
    MemberSource(RedirectOpaqueMemberError),
    /// Closed family-level refusal detail carrying zero concrete-specific variants.
    RefusalDetail(RedirectRefusalDetail),
}

/// Uniquely owned thread-safe (`Send + Sync + 'static`, `!Clone`, `!Copy`) `redirect-port` family error with opaque member-source downcasting and pre-effect single-use input recovery (`SI-07`, `IC-06`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, IC-06, XA-04, BRANCH-INFALLIBLE-PRE-EFFECT-CONSTRUCTORS, BRANCH-ERROR-DISPOSITION-CAUSE-AND-MEMBER-DELEGATION, BRANCH-ERROR-SINGLE-USE-DESCRIPTOR-INSPECTION, BRANCH-ERROR-CONSUMING-SINGLE-USE-RECOVERY, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// // Contract: from_pre_effect_refusal_detail attaches an unconsumed SingleUseWrapper whose descriptor is inspected without leaking raw bytes and recovered via take_unconsumed_single_use while keeping RedirectError intact.
/// // Arrange: a 16-byte PublicUnscoped PresenceConfirmationNonce SingleUseWrapper carrying ASCII sentinel bytes and a pre-effect KeyPayloadMismatch detail.
/// // Act: construct RedirectError via from_pre_effect_refusal_detail, format Debug and Display, inspect single-use descriptors, and split via take_unconsumed_single_use.
/// // Assert: Debug and Display omit the raw sentinel bytes, unconsumed_single_use_form matches PublicUnscoped PresenceConfirmationNonce, and take_unconsumed_single_use returns Some(wrapper) alongside an intact RedirectError carrying None.
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams, SingleUseWrapperError,
/// };
/// use redirect_port::error::{
///     RedirectDisposition, RedirectError, RedirectErrorCauseKind, RedirectLiveRefusalDetail,
///     RedirectPreEffectDisposition, RedirectPreEffectRefusalDetailParams, RedirectRefusalDetail,
/// };
///
/// // Arrange
/// let descriptor = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///     declared_byte_length: 16,
/// };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: descriptor,
///     material: SingleUseMaterial::Public(b"SENSITIVE_NONCE!".to_vec()),
/// })?;
///
/// // Act
/// let error = RedirectError::from_pre_effect_refusal_detail(
///     RedirectPreEffectRefusalDetailParams {
///         disposition: RedirectPreEffectDisposition::ValueRefusal,
///         detail: RedirectLiveRefusalDetail::KeyPayloadMismatch,
///         unconsumed_single_use: Some(wrapper),
///     },
/// );
/// let debug_text = format!("{error:?}");
/// let display_text = format!("{error}");
/// let inspected_form = error.unconsumed_single_use_form();
/// let inspected_secret_form = error.unconsumed_secret_form();
/// let split = error.take_unconsumed_single_use();
///
/// // Assert
/// assert!(!debug_text.contains("SENSITIVE_NONCE!"));
/// assert!(!display_text.contains("SENSITIVE_NONCE!"));
/// assert_eq!(inspected_form, Some(descriptor));
/// assert_eq!(inspected_secret_form, None);
/// assert!(split.unconsumed_single_use.is_some());
/// assert!(!split.error.has_unconsumed_single_use());
/// assert_eq!(split.error.disposition(), RedirectDisposition::ValueRefusal);
/// assert_eq!(split.error.cause_kind(), RedirectErrorCauseKind::RefusalDetail);
/// assert_eq!(
///     split.error.refusal_detail(),
///     Some(&RedirectRefusalDetail::KeyPayloadMismatch)
/// );
/// # Ok::<(), SingleUseWrapperError>(())
/// ```
///
/// ```
/// // Covers: SI-07, XA-04, BRANCH-TRY-NEW-POST-CUSTODY-SINGLE-USE-REFUSED, BRANCH-VALIDATION-ERROR-SINGLE-USE-SOME
/// // Contract: RedirectError::try_new refuses attaching an unconsumed SingleUseWrapper to a post-custody disposition and returns the wrapper intact inside RedirectErrorValidationError.
/// // Arrange: SettledPostEffectFailure, a LiveLeaseConflict cause, and a 16-byte PresenceConfirmationNonce SingleUseWrapper.
/// // Act: invoke RedirectError::try_new and recover the wrapper from RedirectErrorValidationError via into_unconsumed_single_use.
/// // Assert: try_new returns Err(PostCustodyCarriesSingleUse), has_unconsumed_single_use() is true, unconsumed_single_use_form() matches descriptor, and into_unconsumed_single_use() returns Some(wrapper).
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams, SingleUseWrapperError,
/// };
/// use redirect_port::error::{
///     RedirectDisposition, RedirectError, RedirectErrorCause, RedirectErrorConstructorParams,
///     RedirectErrorValidationError, RedirectRefusalDetail,
/// };
///
/// // Arrange
/// let descriptor = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///     declared_byte_length: 16,
/// };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: descriptor,
///     material: SingleUseMaterial::Public(vec![0x33_u8; 16]),
/// })?;
///
/// // Act
/// let refused = RedirectError::try_new(RedirectErrorConstructorParams {
///     disposition: RedirectDisposition::SettledPostEffectFailure,
///     cause: RedirectErrorCause::RefusalDetail(RedirectRefusalDetail::LiveLeaseConflict),
///     unconsumed_single_use: Some(wrapper),
/// });
///
/// // Assert
/// let validation_err = refused
///     .expect_err("post-custody disposition with unconsumed single-use wrapper must be refused");
/// assert!(matches!(
///     validation_err,
///     RedirectErrorValidationError::PostCustodyCarriesSingleUse {
///         disposition: RedirectDisposition::SettledPostEffectFailure,
///         ..
///     }
/// ));
/// assert!(validation_err.has_unconsumed_single_use());
/// assert_eq!(validation_err.unconsumed_single_use_form(), Some(descriptor));
/// assert!(validation_err.into_unconsumed_single_use().is_some());
/// # Ok::<(), SingleUseWrapperError>(())
/// ```
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RedirectError {
    pub(super) disposition: RedirectDisposition,
    pub(super) cause: RedirectErrorCause,
    pub(super) unconsumed_single_use: Option<SingleUseWrapper>,
}

/// Boundary admission parameters for [`RedirectError::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RedirectErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: RedirectDisposition,
    /// Closed error cause (opaque member source or family-level refusal detail).
    pub cause: RedirectErrorCause,
    /// Optional unconsumed move-only single-use wrapper admitted strictly on pre-effect non-replay errors.
    pub unconsumed_single_use: Option<SingleUseWrapper>,
}

/// Two-arm boundary admission outcome returned by [`RedirectError::try_new`].
pub type RedirectErrorTryNewReturn = Result<RedirectError, RedirectErrorValidationError>;

/// Infallible constructor parameters for [`RedirectError::from_pre_effect_member`].
#[derive(Debug)]
pub struct RedirectPreEffectMemberErrorParams {
    /// Narrowed pre-effect disposition admitting optional single-use recovery.
    pub disposition: RedirectPreEffectDisposition,
    /// Uniquely owned opaque concrete or adapter member error.
    pub member_source: RedirectOpaqueMemberError,
    /// Optional unconsumed move-only single-use wrapper preserved for pre-effect recovery.
    pub unconsumed_single_use: Option<SingleUseWrapper>,
}

/// Infallible constructor parameters for [`RedirectError::from_post_custody_member`].
#[derive(Debug)]
pub struct RedirectPostCustodyMemberErrorParams {
    /// Narrowed post-custody disposition forbidding unconsumed single-use attachment.
    pub disposition: RedirectPostCustodyDisposition,
    /// Uniquely owned opaque concrete or adapter member error.
    pub member_source: RedirectOpaqueMemberError,
}

/// Infallible constructor parameters for [`RedirectError::from_pre_effect_refusal_detail`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RedirectPreEffectRefusalDetailParams {
    /// Narrowed pre-effect disposition admitting optional single-use recovery.
    pub disposition: RedirectPreEffectDisposition,
    /// Closed live non-replay family-level refusal detail.
    pub detail: RedirectLiveRefusalDetail,
    /// Optional unconsumed move-only single-use wrapper preserved for pre-effect recovery.
    pub unconsumed_single_use: Option<SingleUseWrapper>,
}

/// Infallible constructor parameters for [`RedirectError::from_post_custody_refusal_detail`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectPostCustodyRefusalDetailParams {
    /// Narrowed post-custody disposition forbidding unconsumed single-use attachment.
    pub disposition: RedirectPostCustodyDisposition,
    /// Closed live non-replay family-level refusal detail.
    pub detail: RedirectLiveRefusalDetail,
}

/// Infallible constructor parameters for [`RedirectError::from_replayed_failure`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectReplayedFailureParams {
    /// Narrowed settled replay disposition (`ValueRefusal` or `SettledPostEffectFailure`).
    pub disposition: RedirectReplayDisposition,
    /// Data-only settled external-service failure observation.
    pub outcome: ObservedSettlementOutcome,
}

/// Infallible constructor parameters for [`RedirectError::from_single_use_commit_error`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RedirectSingleUseCommitErrorParams {
    /// Narrowed pre-effect disposition classifying the refused single-use commit.
    pub disposition: RedirectPreEffectDisposition,
    /// Move-only [`SingleUseCommitError`] pairing the typed refusal reason with the intact unconsumed wrapper.
    pub commit_error: SingleUseCommitError,
}

/// Owned split returned by [`RedirectError::take_unconsumed_single_use`] separating any unconsumed wrapper while preserving [`RedirectError`] intact.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RedirectErrorSingleUseSplit {
    /// Intact [`RedirectError`] carrying the original disposition and cause with `unconsumed_single_use == None`.
    pub error: RedirectError,
    /// Extracted unconsumed move-only [`SingleUseWrapper`] when present.
    pub unconsumed_single_use: Option<SingleUseWrapper>,
}

/// Owned decomposition returned by [`RedirectError::into_parts`] moving disposition, cause, and any unconsumed wrapper out by value.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct RedirectErrorParts {
    /// Concrete-independent failure disposition.
    pub disposition: RedirectDisposition,
    /// Closed family-error cause.
    pub cause: RedirectErrorCause,
    /// Extracted unconsumed move-only [`SingleUseWrapper`] when present.
    pub unconsumed_single_use: Option<SingleUseWrapper>,
}

/// Move-only constructor invariant-validation error returned by [`RedirectError::try_new`], returning any rejected [`SingleUseWrapper`] intact by move.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum RedirectErrorValidationError {
    /// Post-custody disposition (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`) refused an unconsumed [`SingleUseWrapper`].
    PostCustodyCarriesSingleUse {
        /// Post-custody disposition that refused single-use attachment.
        disposition: RedirectDisposition,
        /// Rejected unconsumed [`SingleUseWrapper`] returned intact by move.
        unconsumed_single_use: SingleUseWrapper,
    },
    /// Settled `ReplayedFailure` refused an unconsumed [`SingleUseWrapper`] ahead of disposition admission.
    ReplayedFailureCarriesSingleUse {
        /// Rejected unconsumed [`SingleUseWrapper`] returned intact by move.
        unconsumed_single_use: SingleUseWrapper,
    },
    /// `ReplayedFailure` rejected a non-settled disposition (`PreEffectFailure` or `AmbiguousInFlightFailure`).
    InvalidReplayedFailureDisposition {
        /// Rejected pre-custody or unsettled in-flight disposition.
        disposition: RedirectDisposition,
    },
}
