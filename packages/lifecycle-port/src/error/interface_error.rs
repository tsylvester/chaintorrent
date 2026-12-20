//! Refusal detail, cause, verified-spec, constructor-parameter, decomposition-parts, construction-refusal, and family error types for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;

use crate::declaration::{LifecycleIdentifier, SingleUseLifecycleAuthorizationProduct};

use super::interface::{
    LifecycleDisposition, LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition,
    LifecycleReceiptSlot,
};

/// Narrowed pre-custody family refusal detail subset excluding `ReplayedFailure` so [`LifecycleError::new`] cannot pair a replayed failure with an unconsumed single-use authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleVerifiedPreCustodyRefusalDetail {
    /// Product receipt verification failed on `expected_slot`.
    ReceiptFormRefusal {
        /// Closed lifecycle slot whose receipt conformance check failed.
        expected_slot: LifecycleReceiptSlot,
    },
    /// Lifecycle member `identifier` is not selected by the active plan.
    UnselectedIdentifier {
        /// Unselected lifecycle member identifier supplied by the caller.
        identifier: LifecycleIdentifier,
    },
    /// Another active lease currently holds the stage idempotency key.
    LiveLeaseConflict,
    /// Presented payload fingerprint differed from the recorded idempotency key payload.
    KeyPayloadMismatch,
    /// Single-use settled output was already claimed once and erased.
    AlreadyClaimedSingleUseOutput,
}

/// Closed family-level refusal detail used when no live member error source exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LifecycleRefusalDetail {
    /// Product receipt verification failed on `expected_slot`.
    ReceiptFormRefusal {
        /// Closed lifecycle slot whose receipt conformance check failed.
        expected_slot: LifecycleReceiptSlot,
    },
    /// Lifecycle member `identifier` is not selected by the active plan.
    UnselectedIdentifier {
        /// Unselected lifecycle member identifier supplied by the caller.
        identifier: LifecycleIdentifier,
    },
    /// Durable idempotency store replayed a settled failure observation carrying zero stored error objects or codes.
    ReplayedFailure {
        /// Data-only lease-fenced external-service settlement observation.
        outcome: ObservedSettlementOutcome,
    },
    /// Another active lease currently holds the stage idempotency key.
    LiveLeaseConflict,
    /// Presented payload fingerprint differed from the recorded idempotency key payload.
    KeyPayloadMismatch,
    /// Single-use settled output was already claimed once and erased.
    AlreadyClaimedSingleUseOutput,
}

/// Move-only owned cause sum carried inside [`LifecycleError`].
#[derive(Debug)]
pub enum LifecycleErrorCause {
    /// Uniquely owned thread-safe opaque concrete or adapter member error source.
    MemberSource(Box<dyn std::error::Error + Send + Sync + 'static>),
    /// Closed family-level refusal detail where no live member error exists.
    RefusalDetail(LifecycleRefusalDetail),
}

/// Borrowed projection of [`LifecycleErrorCause`] returned by [`LifecycleError::cause`] and [`LifecycleErrorCause::as_ref`].
#[derive(Clone, Copy, Debug)]
pub enum LifecycleErrorCauseRef<'a> {
    /// Shared reference to the opaque member error source.
    MemberSource(&'a (dyn std::error::Error + Send + Sync + 'static)),
    /// Shared reference to the closed family-level refusal detail.
    RefusalDetail(&'a LifecycleRefusalDetail),
}

/// Closed invariant-preserving specification consumed by [`LifecycleError::new`] so post-custody and replayed-failure single-use authorization attachment is unrepresentable at compile time.
#[derive(Debug)]
pub enum LifecycleErrorSpec {
    /// Pre-custody failure carrying an opaque member error source and optional unconsumed single-use authorization.
    PreCustodyMemberSource {
        /// Narrowed pre-custody failure disposition.
        disposition: LifecyclePreCustodyDisposition,
        /// Uniquely owned thread-safe opaque concrete or adapter member error.
        member_source: Box<dyn std::error::Error + Send + Sync + 'static>,
        /// Optional unconsumed single-use lifecycle authorization returned by move.
        unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
    },
    /// Post-custody failure carrying an opaque member error source with zero unconsumed single-use authorization.
    PostCustodyMemberSource {
        /// Narrowed post-custody failure disposition.
        disposition: LifecyclePostCustodyDisposition,
        /// Uniquely owned thread-safe opaque concrete or adapter member error.
        member_source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },
    /// Pre-custody family refusal carrying a verified non-replay refusal detail and optional unconsumed single-use authorization.
    PreCustodyRefusal {
        /// Narrowed pre-custody failure disposition.
        disposition: LifecyclePreCustodyDisposition,
        /// Narrowed non-replay family refusal detail.
        detail: LifecycleVerifiedPreCustodyRefusalDetail,
        /// Optional unconsumed single-use lifecycle authorization returned by move.
        unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
    },
    /// Post-custody family refusal carrying a verified non-replay refusal detail with zero unconsumed single-use authorization.
    PostCustodyRefusal {
        /// Narrowed post-custody failure disposition.
        disposition: LifecyclePostCustodyDisposition,
        /// Narrowed non-replay family refusal detail.
        detail: LifecycleVerifiedPreCustodyRefusalDetail,
    },
    /// Replayed settled failure observation carrying zero unconsumed single-use authorization.
    ReplayedFailure {
        /// Failure disposition reported for the replayed settled failure.
        disposition: LifecycleDisposition,
        /// Data-only lease-fenced external-service settlement observation.
        outcome: ObservedSettlementOutcome,
    },
}

/// Verified constructor parameter wrapper for infallible [`LifecycleError::new`].
#[derive(Debug)]
pub struct LifecycleErrorVerifiedParams {
    /// Closed invariant-preserving lifecycle error specification.
    pub spec: LifecycleErrorSpec,
}

/// Boundary constructor input parameters validated by [`LifecycleError::try_new`].
pub struct LifecycleErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: LifecycleDisposition,
    /// Owned member error source or family refusal detail.
    pub cause: LifecycleErrorCause,
    /// Optional unconsumed single-use lifecycle authorization returned by move on live pre-custody refusal.
    pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Consuming decomposition record returned by [`LifecycleError::into_parts`].
pub struct LifecycleErrorParts {
    /// Concrete-independent failure disposition.
    pub disposition: LifecycleDisposition,
    /// Owned member error source or family refusal detail.
    pub cause: LifecycleErrorCause,
    /// Optional unconsumed single-use lifecycle authorization moved out intact.
    pub unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Closed invariant-violation classification carried by [`LifecycleErrorConstructionError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleErrorInvariantViolation {
    /// Unconsumed single-use authorization cannot attach to a post-custody disposition.
    PostCustodyDisposition {
        /// Narrowed post-custody disposition that refused single-use attachment.
        disposition: LifecyclePostCustodyDisposition,
    },
    /// Unconsumed single-use authorization cannot attach to a `ReplayedFailure` refusal.
    ReplayedFailure {
        /// Narrowed pre-custody disposition paired with `ReplayedFailure`.
        disposition: LifecyclePreCustodyDisposition,
    },
}

/// Move-only boundary construction refusal returned by [`LifecycleError::try_new`], preserving unconsumed single-use authorization custody by move.
pub struct LifecycleErrorConstructionError {
    pub(super) reason: LifecycleErrorInvariantViolation,
    pub(super) unconsumed_authorization: SingleUseLifecycleAuthorizationProduct,
}

/// Two-arm boundary constructor return type for [`LifecycleError::try_new`].
pub type LifecycleErrorTryNewReturn = Result<LifecycleError, LifecycleErrorConstructionError>;

/// Uniquely owned thread-safe concrete-independent `lifecycle-port` family error carrying an opaque member source or closed refusal detail and optional pre-custody single-use authorization recovery.
///
/// # Examples
///
/// ```
/// // Covers: SI-06, IC-03, XA-04, BRANCH-ERROR-NEW-VERIFIED, BRANCH-ERROR-CAUSE-AND-AUTHORIZATION-PROJECTIONS, BRANCH-ERROR-RECOVERY-ACTION-MAPPING, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE, BRANCH-ERROR-STD-SOURCE-REFUSAL-NONE
/// // Contract: LifecycleError::new seals a verified pre-custody refusal, projects capability/disposition/recovery action, reports None for Error::source, and renders secret-free identifier Display text.
/// // Arrange: LifecycleErrorVerifiedParams carrying a PreCustodyRefusal for ReceiptFormRefusal on Command without authorization.
/// // Act: construct LifecycleError via LifecycleError::new and inspect projections, Display, and Error::source.
/// // Assert: capability_name is "lifecycle", disposition is ValueRefusal, recovery_action is SupplyAcceptedLifecycleForm, source is None, and Display names canonical identifiers.
/// use std::error::Error;
/// use lifecycle_port::error::{
///     LIFECYCLE_CAPABILITY_NAME, LifecycleCauseKind, LifecycleDisposition, LifecycleError,
///     LifecycleErrorSpec, LifecycleErrorVerifiedParams, LifecyclePreCustodyDisposition,
///     LifecycleReceiptSlot, LifecycleRecoveryAction, LifecycleRefusalDetail,
///     LifecycleVerifiedPreCustodyRefusalDetail,
/// };
///
/// // Arrange
/// let params = LifecycleErrorVerifiedParams {
///     spec: LifecycleErrorSpec::PreCustodyRefusal {
///         disposition: LifecyclePreCustodyDisposition::ValueRefusal,
///         detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
///             expected_slot: LifecycleReceiptSlot::Command,
///         },
///         unconsumed_authorization: None,
///     },
/// };
///
/// // Act
/// let error = LifecycleError::new(params);
/// let rendered = error.to_string();
///
/// // Assert
/// assert_eq!(error.capability_name(), LIFECYCLE_CAPABILITY_NAME);
/// assert_eq!(error.disposition(), LifecycleDisposition::ValueRefusal);
/// assert_eq!(error.cause_kind(), LifecycleCauseKind::RefusalDetail);
/// assert_eq!(
///     error.refusal_detail(),
///     Some(&LifecycleRefusalDetail::ReceiptFormRefusal {
///         expected_slot: LifecycleReceiptSlot::Command,
///     })
/// );
/// assert_eq!(
///     error.recovery_action(),
///     LifecycleRecoveryAction::SupplyAcceptedLifecycleForm
/// );
/// assert!(error.source().is_none());
/// assert!(rendered.contains("capability=lifecycle"));
/// assert!(rendered.contains("disposition=value_refusal"));
/// assert!(rendered.contains("recovery_action=supply_accepted_lifecycle_form"));
/// ```
pub struct LifecycleError {
    pub(super) disposition: LifecycleDisposition,
    pub(super) cause: LifecycleErrorCause,
    pub(super) unconsumed_authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}
