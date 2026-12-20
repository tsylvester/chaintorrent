//! Validation error, construction-recovery error, cause arms, constructor parameter records, decomposed parts, and move-only [`IngestError`] for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use crate::declaration::{IngestIdentifier, IngestInputSlot, IngestOperationKind};

use super::interface_identifiers::{
    IngestDisposition, IngestErrorDomain, IngestFailedCapability, IngestRecoveryAction,
    PostCustodyIngestDisposition, PreEffectIngestDisposition,
};
use super::interface_refusal::{
    IngestRefusalDetail, NonRecoverableIngestRefusalDetail, RecoverableIngestRefusalDetail,
};

/// Secret-free validation error returned by boundary identifier admissions and embedded inside [`IngestErrorConstructionError`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngestErrorValidationError {
    /// Boundary spelling matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Target closed error-identifier domain.
        domain: IngestErrorDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary wire byte matched no closed variant in `domain` (including reserved `0_u8`).
    UnknownWireCode {
        /// Target closed error-identifier domain.
        domain: IngestErrorDomain,
        /// Unrecognized boundary wire byte.
        wire_code: u8,
    },
    /// Non-empty unconsumed single-use inputs were attached to a post-custody [`IngestDisposition`].
    SingleUseInputsForbiddenForDisposition {
        /// Post-custody disposition forbidding single-use input attachment.
        disposition: IngestDisposition,
        /// Number of rejected unconsumed single-use input slots.
        slot_count: usize,
    },
    /// Non-empty unconsumed single-use inputs were attached to a non-recoverable [`IngestRefusalDetail`] (`ReplayedFailure` or `AlreadyClaimedSingleUseOutput`).
    SingleUseInputsForbiddenForRefusalDetail {
        /// Number of rejected unconsumed single-use input slots.
        slot_count: usize,
    },
    /// Explicit `(disposition, failed_capability, recovery_action)` metadata disagreed with a [`IngestRefusalDetail`]'s canonical projections.
    RefusalDetailMetadataMismatch {
        /// Canonical disposition projected from the refusal detail.
        expected_disposition: IngestDisposition,
        /// Contradictory disposition supplied by the caller.
        actual_disposition: IngestDisposition,
        /// Canonical failed capability projected from the refusal detail.
        expected_capability: IngestFailedCapability,
        /// Contradictory failed capability supplied by the caller.
        actual_capability: IngestFailedCapability,
        /// Canonical safe recovery action projected from the refusal detail.
        expected_recovery: IngestRecoveryAction,
        /// Contradictory safe recovery action supplied by the caller.
        actual_recovery: IngestRecoveryAction,
    },
}

/// Move-only boundary construction refusal returned by [`IngestError::try_new`] preserving rejected unconsumed [`SingleUseWrapper`] inputs intact (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct IngestErrorConstructionError {
    pub(super) reason: IngestErrorValidationError,
    pub(super) unconsumed_single_use_inputs: BTreeMap<IngestInputSlot, SingleUseWrapper>,
}

/// Public owned two-arm cause supplied to [`IngestError::try_new`] and returned by [`IngestError::decompose`].
pub enum IngestErrorCauseInput {
    /// Concrete or adapter member error preserved unchanged behind an opaque uniquely owned thread-safe trait object.
    MemberSource(Box<dyn std::error::Error + Send + Sync + 'static>),
    /// Closed family-level refusal detail where no live member error exists.
    RefusalDetail(IngestRefusalDetail),
}

/// Borrowed two-arm cause view returned by [`IngestError::cause`].
#[derive(Clone, Copy, Debug)]
pub enum IngestErrorCauseRef<'a> {
    /// Borrowed reference to an opaque thread-safe member error source.
    MemberSource(&'a (dyn std::error::Error + Send + Sync + 'static)),
    /// Borrowed reference to a closed family-level refusal detail.
    RefusalDetail(&'a IngestRefusalDetail),
}

/// Infallible constructor parameters for [`IngestError::from_pre_effect_member_source`].
pub struct PreEffectMemberIngestErrorParams {
    /// Closed upstream ingest source identifier.
    pub source_id: IngestIdentifier,
    /// Closed ingest operation kind active when the failure arose.
    pub operation_kind: IngestOperationKind,
    /// Optional stage idempotency key bound to the failed call.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Narrowed pre-effect failure disposition admitting single-use input recovery.
    pub disposition: PreEffectIngestDisposition,
    /// Closed failed ingest capability identifier.
    pub failed_capability: IngestFailedCapability,
    /// Closed fail-closed safe recovery action identifier.
    pub recovery_action: IngestRecoveryAction,
    /// Uniquely owned thread-safe opaque member error source.
    pub member_source: Box<dyn std::error::Error + Send + Sync + 'static>,
    /// Unconsumed move-only single-use inputs keyed by [`IngestInputSlot`].
    pub unconsumed_single_use_inputs: BTreeMap<IngestInputSlot, SingleUseWrapper>,
}

/// Infallible constructor parameters for [`IngestError::from_post_custody_member_source`].
pub struct PostCustodyMemberIngestErrorParams {
    /// Closed upstream ingest source identifier.
    pub source_id: IngestIdentifier,
    /// Closed ingest operation kind active when the failure arose.
    pub operation_kind: IngestOperationKind,
    /// Optional stage idempotency key bound to the failed call.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Narrowed post-custody disposition sealing an empty single-use input map.
    pub disposition: PostCustodyIngestDisposition,
    /// Closed failed ingest capability identifier.
    pub failed_capability: IngestFailedCapability,
    /// Closed fail-closed safe recovery action identifier.
    pub recovery_action: IngestRecoveryAction,
    /// Uniquely owned thread-safe opaque member error source.
    pub member_source: Box<dyn std::error::Error + Send + Sync + 'static>,
}

/// Infallible constructor parameters for [`IngestError::from_recoverable_refusal`].
pub struct RecoverableRefusalIngestErrorParams {
    /// Closed upstream ingest source identifier.
    pub source_id: IngestIdentifier,
    /// Closed ingest operation kind active when the refusal arose.
    pub operation_kind: IngestOperationKind,
    /// Optional stage idempotency key bound to the refused call.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Narrowed pre-effect refusal detail whose canonical metadata is projected automatically.
    pub detail: RecoverableIngestRefusalDetail,
    /// Unconsumed move-only single-use inputs keyed by [`IngestInputSlot`].
    pub unconsumed_single_use_inputs: BTreeMap<IngestInputSlot, SingleUseWrapper>,
}

/// Infallible constructor parameters for [`IngestError::from_non_recoverable_refusal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonRecoverableRefusalIngestErrorParams {
    /// Closed upstream ingest source identifier.
    pub source_id: IngestIdentifier,
    /// Closed ingest operation kind active when the refusal arose.
    pub operation_kind: IngestOperationKind,
    /// Optional stage idempotency key bound to the refused call.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Narrowed non-recoverable refusal detail sealing an empty single-use input map.
    pub detail: NonRecoverableIngestRefusalDetail,
}

/// Fallible boundary constructor parameters consumed by [`IngestError::try_new`].
pub struct IngestErrorConstructorParams {
    /// Closed upstream ingest source identifier.
    pub source_id: IngestIdentifier,
    /// Closed ingest operation kind active when the failure arose.
    pub operation_kind: IngestOperationKind,
    /// Optional stage idempotency key bound to the failed call.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Concrete-independent four-arm failure disposition.
    pub disposition: IngestDisposition,
    /// Closed failed ingest capability identifier.
    pub failed_capability: IngestFailedCapability,
    /// Closed fail-closed safe recovery action identifier.
    pub recovery_action: IngestRecoveryAction,
    /// Owned two-arm cause carrying either an opaque member error source or a family refusal detail.
    pub cause: IngestErrorCauseInput,
    /// Unconsumed move-only single-use inputs keyed by [`IngestInputSlot`].
    pub unconsumed_single_use_inputs: BTreeMap<IngestInputSlot, SingleUseWrapper>,
}

/// Two-arm fallible boundary constructor return type for [`IngestError::try_new`].
pub type IngestErrorTryNewReturn = Result<IngestError, IngestErrorConstructionError>;

/// Owned decomposition returned by [`IngestError::decompose`].
pub struct DecomposedIngestError {
    /// Closed upstream ingest source identifier.
    pub source_id: IngestIdentifier,
    /// Closed ingest operation kind active when the failure arose.
    pub operation_kind: IngestOperationKind,
    /// Optional stage idempotency key bound to the failed call.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Concrete-independent four-arm failure disposition.
    pub disposition: IngestDisposition,
    /// Closed failed ingest capability identifier.
    pub failed_capability: IngestFailedCapability,
    /// Closed fail-closed safe recovery action identifier.
    pub recovery_action: IngestRecoveryAction,
    /// Owned two-arm cause moved out of [`IngestError`].
    pub cause: IngestErrorCauseInput,
    /// Unconsumed move-only single-use inputs moved out of [`IngestError`].
    pub unconsumed_single_use_inputs: BTreeMap<IngestInputSlot, SingleUseWrapper>,
}

pub(super) enum IngestErrorCause {
    MemberSource(Box<dyn std::error::Error + Send + Sync + 'static>),
    RefusalDetail(IngestRefusalDetail),
}

pub(super) struct IngestErrorInner {
    pub(super) source_id: IngestIdentifier,
    pub(super) operation_kind: IngestOperationKind,
    pub(super) stage_idempotency_key: Option<StageIdempotencyKey>,
    pub(super) disposition: IngestDisposition,
    pub(super) failed_capability: IngestFailedCapability,
    pub(super) recovery_action: IngestRecoveryAction,
    pub(super) cause: IngestErrorCause,
    pub(super) unconsumed_single_use_inputs: BTreeMap<IngestInputSlot, SingleUseWrapper>,
}

/// Uniquely owned thread-safe `ingest-port` family error carrying opaque member sources, closed refusal details, and pre-effect single-use input recovery (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, `FF-01`, `PC-02`, `XA-04`, `LC08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, PC-02, XA-04, BRANCH-FROM-RECOVERABLE-REFUSAL, BRANCH-CAUSE-AND-OPAQUE-MEMBER-DOWNCAST, BRANCH-SINGLE-USE-INSPECTION-AND-CONSUMING-RECOVERY, BRANCH-DISPLAY-AND-DEBUG-SECRET-FREE
/// // Contract: IngestError::from_recoverable_refusal projects canonical metadata from RecoverableIngestRefusalDetail, renders secret-free diagnostics, and recovers moved SingleUseWrapper inputs intact.
/// // Arrange: RecoverableRefusalIngestErrorParams for UpstreamPackageNotFound with empty unconsumed single-use inputs.
/// // Act: construct IngestError via from_recoverable_refusal, inspect metadata, refusal_detail, Display, and recover unconsumed single-use inputs.
/// // Assert: metadata matches UpstreamPackageNotFound projections, member_source is None, Display includes canonical spellings, and recovered input map is empty.
/// use std::collections::BTreeMap;
///
/// use ingest_port::declaration::{IngestIdentifier, IngestOperationKind};
/// use ingest_port::error::{
///     IngestDisposition, IngestError, IngestFailedCapability, IngestRecoveryAction,
///     IngestRefusalDetail, RecoverableIngestRefusalDetail, RecoverableRefusalIngestErrorParams,
/// };
///
/// // Arrange
/// let params = RecoverableRefusalIngestErrorParams {
///     source_id: IngestIdentifier::Npm,
///     operation_kind: IngestOperationKind::FetchUpstreamTarball,
///     stage_idempotency_key: None,
///     detail: RecoverableIngestRefusalDetail::UpstreamPackageNotFound {
///         source_id: IngestIdentifier::Npm,
///     },
///     unconsumed_single_use_inputs: BTreeMap::new(),
/// };
///
/// // Act
/// let error = IngestError::from_recoverable_refusal(params);
/// let disposition = error.disposition();
/// let capability = error.failed_capability();
/// let recovery = error.recovery_action();
/// let rendered = format!("{error}");
/// let detail = error.refusal_detail().cloned();
/// let member = error.member_source().is_some();
/// let has_inputs = error.has_unconsumed_single_use_inputs();
/// let recovered = error.into_unconsumed_single_use_inputs();
///
/// // Assert
/// assert_eq!(disposition, IngestDisposition::ValueRefusal);
/// assert_eq!(capability, IngestFailedCapability::UpstreamTransport);
/// assert_eq!(recovery, IngestRecoveryAction::FallbackToSwarmGrantOrCache);
/// assert_eq!(
///     detail,
///     Some(IngestRefusalDetail::UpstreamPackageNotFound {
///         source_id: IngestIdentifier::Npm,
///     })
/// );
/// assert!(!member);
/// assert!(!has_inputs);
/// assert!(rendered.contains(IngestDisposition::ValueRefusal.name()));
/// assert!(rendered.contains(IngestFailedCapability::UpstreamTransport.name()));
/// assert!(rendered.contains(IngestRecoveryAction::FallbackToSwarmGrantOrCache.name()));
/// assert!(recovered.is_empty());
/// ```
pub struct IngestError {
    pub(super) inner: Box<IngestErrorInner>,
}

/// Secret-free synthetic concrete member error for `test-support` opaque-source preservation and downcasting checks (`Send + Sync + 'static`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyntheticIngestMemberError {
    /// Closed ingest operation kind active when the synthetic member error arose.
    pub failed_operation: IngestOperationKind,
    /// Deterministic numeric detail code distinguishing synthetic member errors.
    pub detail_code: u16,
}
