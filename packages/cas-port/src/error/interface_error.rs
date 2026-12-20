//! Uniquely owned opaque member-source types, `CasError`, infallible and fallible constructor parameter types, invariant-violation errors, and single-use recovery split types for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use crate::declaration::{CasIdentifier, CasOperationKind, CasReadOnlyOperationKind};

use super::interface::{
    CasDisposition, CasIrreversibleOperationTarget, CasPostCustodyDisposition,
    CasPreEffectDisposition,
};
use super::interface_refusal::{
    CasPostCustodyEligibleRefusalDetail, CasRefusalDetail, CasTicketEligibleRefusalDetail,
    CasTicketlessIrreversibleRefusalDetail,
};

/// Uniquely owned thread-safe opaque member error source (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`).
pub type CasMemberErrorSource = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Boundary cause input supplied to [`CasError::try_new`].
#[derive(Debug)]
pub enum CasErrorCauseInput {
    /// Opaque concrete or adapter member error attributed to a selected [`CasIdentifier`].
    Member {
        /// Selected CAS member identifier whose adapter emitted `source`.
        identifier: CasIdentifier,
        /// Uniquely owned opaque member error source.
        source: CasMemberErrorSource,
    },
    /// Concrete-independent family-level refusal with optional selected member attribution.
    Refusal {
        /// Optional selected CAS member identifier (must be `None` for `UnselectedIdentifier`).
        member: Option<CasIdentifier>,
        /// Closed concrete-independent refusal detail.
        detail: CasRefusalDetail,
    },
}

/// Borrowed read-only view of a [`CasError`]'s cause.
#[derive(Clone, Copy, Debug)]
pub enum CasErrorCauseRef<'a> {
    /// Borrowed opaque member error source attributed to a selected [`CasIdentifier`].
    Member {
        /// Selected CAS member identifier.
        identifier: CasIdentifier,
        /// Borrowed opaque member error reference.
        source: &'a (dyn std::error::Error + Send + Sync + 'static),
    },
    /// Borrowed family-level refusal detail with optional selected member attribution.
    Refusal {
        /// Optional selected CAS member identifier.
        member: Option<CasIdentifier>,
        /// Borrowed family-level refusal detail.
        detail: &'a CasRefusalDetail,
    },
}

/// Internal owned cause representation stored privately inside [`CasError`].
pub(super) enum CasErrorCause {
    Member {
        identifier: CasIdentifier,
        source: CasMemberErrorSource,
    },
    Refusal {
        member: Option<CasIdentifier>,
        detail: CasRefusalDetail,
    },
}

/// Thread-safe, uniquely owned (`!Clone`, `!Copy`, `Send + Sync + 'static`) concrete-independent CAS family error carrying opaque member sources and pre-effect single-use input recovery (`PR-04`, `PR-05`, `PR-06`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: PR-04, XA-04, BRANCH-CAS-ERROR-FROM-VALID, BRANCH-CAS-ERROR-EXTRACT-RECOVERY-SPLIT, BRANCH-ERROR-DIAGNOSTICS-SECRET-FREE
/// // Contract: CasError::from_pre_effect_refusal builds an actionable secret-free error and into_recovery_split extracts the unconsumed SingleUseWrapper by move while preserving error metadata.
/// // Arrange: pre-effect SymlinkEntryRejected refusal carrying a non-secret PublicUnscoped SingleUseWrapper with marker bytes.
/// // Act: format Display, inspect recovery_action, and split via into_recovery_split.
/// // Assert: Display names "cas", "commit_artifact", "value_refusal", and recovery_action without leaking raw ticket bytes, recovery_action is DiscardStagedBytesAndRefetchVerifiedSource, and split preserves ValueRefusal with None residual ticket on split.error while moving Some SingleUseWrapper.
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use cas_port::declaration::{CasIdentifier, CasOperationKind};
/// use cas_port::error::{
///     CasDisposition, CasError, CasPreEffectDisposition, CasPreEffectRefusalErrorParams,
///     CasRecoveryAction, CasTicketEligibleRefusalDetail,
/// };
///
/// // Arrange
/// let ticket = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::SignedIntent,
///         declared_byte_length: 16,
///     },
///     material: SingleUseMaterial::Public(b"PRIVATE_MARKER_!".to_vec()),
/// })?;
/// let error = CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
///     disposition: CasPreEffectDisposition::ValueRefusal,
///     operation: CasOperationKind::CommitArtifact,
///     member: Some(CasIdentifier::Filesystem),
///     detail: CasTicketEligibleRefusalDetail::SymlinkEntryRejected,
///     unconsumed_single_use_ticket: Some(ticket),
/// });
///
/// // Act
/// let rendered = error.to_string();
/// let action = error.recovery_action();
/// let split = error.into_recovery_split();
///
/// // Assert
/// assert!(rendered.contains("cas"));
/// assert!(rendered.contains("commit_artifact"));
/// assert!(rendered.contains("value_refusal"));
/// assert!(rendered.contains(action.name()));
/// assert!(!rendered.contains("PRIVATE_MARKER_!"));
/// assert_eq!(
///     action,
///     CasRecoveryAction::DiscardStagedBytesAndRefetchVerifiedSource
/// );
/// assert_eq!(split.error.disposition(), CasDisposition::ValueRefusal);
/// assert!(split.error.unconsumed_single_use_ticket().is_none());
/// assert!(split.unconsumed_single_use_ticket.is_some());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct CasError {
    pub(super) disposition: CasDisposition,
    pub(super) operation: CasOperationKind,
    pub(super) cause: CasErrorCause,
    pub(super) unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Valid-by-construction parameters for a pre-effect opaque member error (`CasError::from_pre_effect_member`).
#[derive(Debug)]
pub struct CasPreEffectMemberErrorParams {
    /// Narrowed pre-effect failure disposition.
    pub disposition: CasPreEffectDisposition,
    /// CAS operation on which the member failed.
    pub operation: CasOperationKind,
    /// Selected CAS member identifier.
    pub member: CasIdentifier,
    /// Uniquely owned opaque member error source.
    pub source: CasMemberErrorSource,
    /// Optional unconsumed single-use ticket returned intact by move.
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Valid-by-construction parameters for a post-custody opaque member error on a mutating operation (`CasError::from_post_custody_member`).
#[derive(Debug)]
pub struct CasPostCustodyMemberErrorParams {
    /// Narrowed post-custody failure disposition.
    pub disposition: CasPostCustodyDisposition,
    /// Mutating CAS operation target.
    pub operation: CasIrreversibleOperationTarget,
    /// Selected CAS member identifier.
    pub member: CasIdentifier,
    /// Uniquely owned opaque member error source.
    pub source: CasMemberErrorSource,
}

/// Valid-by-construction parameters for an unselected-member pre-effect refusal (`CasError::from_unselected_member`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CasUnselectedMemberErrorParams {
    /// Narrowed pre-effect failure disposition.
    pub disposition: CasPreEffectDisposition,
    /// CAS operation for which `identifier` was not selected.
    pub operation: CasOperationKind,
    /// Unselected CAS member identifier.
    pub identifier: CasIdentifier,
    /// Optional unconsumed single-use ticket returned intact by move.
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Valid-by-construction parameters for refusing `ResumeByKey` on a read-only CAS operation (`CasError::from_read_only_resume_refusal`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasReadOnlyResumeRefusalErrorParams {
    /// Narrowed pre-effect failure disposition.
    pub disposition: CasPreEffectDisposition,
    /// Read-only CAS operation refusing `ResumeByKey`.
    pub operation: CasReadOnlyOperationKind,
    /// Optional selected CAS member identifier.
    pub member: Option<CasIdentifier>,
}

/// Valid-by-construction parameters for a pre-effect ticket-eligible refusal (`CasError::from_pre_effect_refusal`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CasPreEffectRefusalErrorParams {
    /// Narrowed pre-effect failure disposition.
    pub disposition: CasPreEffectDisposition,
    /// CAS operation that refused before durable custody.
    pub operation: CasOperationKind,
    /// Optional selected CAS member identifier.
    pub member: Option<CasIdentifier>,
    /// Narrowed ticket-eligible refusal detail.
    pub detail: CasTicketEligibleRefusalDetail,
    /// Optional unconsumed single-use ticket returned intact by move.
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Valid-by-construction parameters for a pre-effect live-lease conflict on a mutating operation (`CasError::from_live_lease_refusal`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CasLiveLeaseRefusalErrorParams {
    /// Narrowed pre-effect failure disposition.
    pub disposition: CasPreEffectDisposition,
    /// Mutating CAS operation blocked by an active lease.
    pub operation: CasIrreversibleOperationTarget,
    /// Optional selected CAS member identifier.
    pub member: Option<CasIdentifier>,
    /// Optional unconsumed single-use ticket returned intact by move.
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Valid-by-construction parameters for a ticketless irreversible saga-custody refusal (`CasError::from_ticketless_irreversible_refusal`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasTicketlessIrreversibleErrorParams {
    /// Concrete-independent failure disposition (pre-effect or post-custody).
    pub disposition: CasDisposition,
    /// Mutating CAS operation target.
    pub operation: CasIrreversibleOperationTarget,
    /// Optional selected CAS member identifier.
    pub member: Option<CasIdentifier>,
    /// Narrowed ticketless irreversible refusal detail.
    pub detail: CasTicketlessIrreversibleRefusalDetail,
}

/// Valid-by-construction parameters for a post-custody refusal on a mutating operation (`CasError::from_post_custody_refusal`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasPostCustodyRefusalErrorParams {
    /// Narrowed post-custody failure disposition.
    pub disposition: CasPostCustodyDisposition,
    /// Mutating CAS operation target.
    pub operation: CasIrreversibleOperationTarget,
    /// Optional selected CAS member identifier.
    pub member: Option<CasIdentifier>,
    /// Narrowed post-custody-eligible refusal detail.
    pub detail: CasPostCustodyEligibleRefusalDetail,
}

/// Closed eight-arm valid-by-construction sum consumed infallibly by [`CasError::from_valid`].
#[derive(Debug)]
pub enum CasValidErrorParams {
    /// Pre-effect opaque member error with optional single-use ticket recovery.
    PreEffectMember(CasPreEffectMemberErrorParams),
    /// Post-custody opaque member error on a mutating operation with zero residual ticket.
    PostCustodyMember(CasPostCustodyMemberErrorParams),
    /// Pre-effect unselected-member refusal with optional single-use ticket recovery.
    UnselectedMember(CasUnselectedMemberErrorParams),
    /// Pre-effect `ResumeByKey` refusal on a read-only operation with zero residual ticket.
    ReadOnlyResumeRefusal(CasReadOnlyResumeRefusalErrorParams),
    /// Pre-effect ticket-eligible refusal with optional single-use ticket recovery.
    PreEffectRefusal(CasPreEffectRefusalErrorParams),
    /// Pre-effect live-lease conflict on a mutating operation with optional single-use ticket recovery.
    LiveLeaseRefusal(CasLiveLeaseRefusalErrorParams),
    /// Ticketless irreversible saga-custody refusal with zero residual ticket.
    TicketlessIrreversibleRefusal(CasTicketlessIrreversibleErrorParams),
    /// Post-custody refusal on a mutating operation with zero residual ticket.
    PostCustodyRefusal(CasPostCustodyRefusalErrorParams),
}

/// Boundary constructor input validated by [`CasError::try_new`].
#[derive(Debug)]
pub struct CasErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: CasDisposition,
    /// CAS operation on which the failure occurred.
    pub operation: CasOperationKind,
    /// Opaque member source or family-level refusal detail.
    pub cause: CasErrorCauseInput,
    /// Optional unconsumed single-use ticket (admitted only on ticket-eligible pre-effect failures).
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Two-arm boundary construction outcome returned by [`CasError::try_new`].
pub type CasErrorTryNewReturn = Result<CasError, CasErrorConstructorError>;

/// Closed invariant-violation reason explaining why [`CasError::try_new`] refused a boundary construction request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CasErrorInvariantViolation {
    /// Post-custody disposition was supplied for a side-effect-free read-only CAS operation.
    PostCustodyDispositionOnReadOnlyOperation {
        /// Rejected post-custody disposition.
        disposition: CasPostCustodyDisposition,
        /// Read-only CAS operation that forbids post-custody dispositions.
        operation: CasReadOnlyOperationKind,
    },
    /// Unconsumed single-use ticket was attached to a post-custody disposition.
    PostCustodyDispositionCarriesSingleUseTicket {
        /// Rejected post-custody disposition.
        disposition: CasPostCustodyDisposition,
    },
    /// `UnselectedIdentifier` refusal either named a selected member or used a post-custody disposition.
    UnselectedIdentifierInvalidContext,
    /// Irreversible saga-custody refusal detail was paired with a read-only CAS operation.
    IrreversibleRefusalOnReadOnlyOperation {
        /// Read-only CAS operation that forbids mutating saga-custody refusals.
        operation: CasReadOnlyOperationKind,
    },
    /// Read-only `ResumeByKey` refusal detail was paired with a mutating CAS operation.
    ReadOnlyResumeRefusalOnIrreversibleOperation {
        /// Mutating CAS operation that forbids `ResumeByKeyRefusedOnReadOnlyOperation`.
        operation: CasIrreversibleOperationTarget,
    },
    /// Settled replay, duplicate claim, or `ResumeByKey` refusal carried an unconsumed single-use ticket.
    TicketlessRefusalCarriesSingleUseTicket,
}

/// Move-only boundary-refusal error returned by [`CasError::try_new`] preserving any supplied [`SingleUseWrapper`] intact for move recovery (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct CasErrorConstructorError {
    pub(super) reason: CasErrorInvariantViolation,
    pub(super) unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Consuming split returned by [`CasError::into_recovery_split`], transferring any unconsumed [`SingleUseWrapper`] out by move while preserving `error` and its opaque member source intact.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CasErrorRecoverySplit {
    /// Original [`CasError`] with `unconsumed_single_use_ticket` set to `None` and disposition, operation, and cause preserved intact.
    pub error: CasError,
    /// Moved optional unconsumed [`SingleUseWrapper`] extracted from the original error.
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}
