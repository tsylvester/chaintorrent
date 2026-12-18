//! Settled-record conflict, claim-once output refusal, `IdempotencyStorePreCustodyRefusal`, and `IdempotencyStoreRefusalDetail` implementations for [`super`].

use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, ObservedSettlementFactKind, OutputSlotCustodyMode, SettlementOutcomeKind,
    StageIdempotencyKey,
};

use crate::declaration::{
    ClassifiedOutcomeRecord, IdempotencyNamespace, IdempotencyOutcomeRecord,
    IdempotencyRecordTableKind, ObservedSettlementOutcomeRecord,
};

use super::interface::{
    AlreadyClaimedOutputContext, AlreadyClaimedOutputContextConstructorParams,
    AlreadyClaimedOutputContextReturn, AlreadyClaimedOutputFromSlotParams,
    DeduplicationConflictProjection, IdempotencyStoreErrorBuildReason,
    IdempotencyStorePreCustodyRefusal, IdempotencyStoreRefusalDetail,
    IdempotencyStoreRefusalDetailReturn, IdempotencyStoreRefusalKind, RecordAlreadySettledContext,
    RecordAlreadySettledContextConstructorParams, RecordAlreadySettledContextReturn,
    RecordAlreadySettledFromRecordParams, SettledRecordConflictSource,
};

impl SettledRecordConflictSource {
    /// Borrows the confining holder [`IdempotencyNamespace`].
    #[must_use]
    pub fn namespace(&self) -> &IdempotencyNamespace {
        match self {
            Self::StageOutcome(record) => record.namespace(),
            Self::SagaRun(record) => record.namespace(),
        }
    }

    /// Returns the durable [`IdempotencyRecordTableKind`] owning this settled record.
    #[must_use]
    pub const fn table_kind(&self) -> IdempotencyRecordTableKind {
        match self {
            Self::StageOutcome(_) => IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            Self::SagaRun(_) => IdempotencyRecordTableKind::SagaRuns,
        }
    }

    /// Returns the settled stage or saga [`StageIdempotencyKey`].
    #[must_use]
    pub fn stage_key(&self) -> StageIdempotencyKey {
        match self {
            Self::StageOutcome(record) => record.stage_key(),
            Self::SagaRun(record) => record.run_key(),
        }
    }

    /// Returns the authoritative [`FencingToken`] under which the record settled.
    #[must_use]
    pub fn settled_fencing_token(&self) -> FencingToken {
        match self {
            Self::StageOutcome(record) => record.fencing_token(),
            Self::SagaRun(record) => record.fencing_token(),
        }
    }

    /// Returns the settlement or checkpoint Unix timestamp in milliseconds.
    #[must_use]
    pub fn settled_at_unix_millis(&self) -> u64 {
        match self {
            Self::StageOutcome(record) => record.settled_at_unix_millis(),
            Self::SagaRun(record) => record.updated_at_unix_millis(),
        }
    }

    /// Projects `Some(outcome_kind)` on `StageOutcome` and `None` on `SagaRun`.
    #[must_use]
    pub fn outcome_kind(&self) -> Option<SettlementOutcomeKind> {
        match self {
            Self::StageOutcome(record) => Some(record.outcome_kind()),
            Self::SagaRun(_) => None,
        }
    }
}

impl RecordAlreadySettledContext {
    /// Projects a [`RecordAlreadySettledContext`] infallibly from a [`SettledRecordConflictSource`].
    #[must_use]
    pub fn from_settled_record(params: RecordAlreadySettledFromRecordParams) -> Self {
        Self {
            namespace: params.source.namespace().clone(),
            table_kind: params.source.table_kind(),
            stage_key: params.source.stage_key(),
            settled_fencing_token: params.source.settled_fencing_token(),
            settled_at_unix_millis: params.source.settled_at_unix_millis(),
            outcome_kind: params.source.outcome_kind(),
        }
    }

    /// Validates table-scope isolation, `settled_at_unix_millis >= stage_key.issued_at_unix_millis()`, and table-aligned `outcome_kind`.
    pub fn try_new(
        params: RecordAlreadySettledContextConstructorParams,
    ) -> RecordAlreadySettledContextReturn {
        let scope_kind = params.stage_key.scope_kind();
        if !params.table_kind.admits_scope_kind(scope_kind) {
            return Err(IdempotencyStoreErrorBuildReason::ScopeNotAdmittedByTable {
                table_kind: params.table_kind,
                scope_kind,
            });
        }
        let issued_at_unix_millis = params.stage_key.issued_at_unix_millis();
        if params.settled_at_unix_millis < issued_at_unix_millis {
            return Err(
                IdempotencyStoreErrorBuildReason::SettlementPrecedesKeyIssue {
                    issued_at_unix_millis,
                    settled_at_unix_millis: params.settled_at_unix_millis,
                },
            );
        }
        match (params.table_kind, params.outcome_kind) {
            (IdempotencyRecordTableKind::StageLeasesAndOutcomes, None)
            | (IdempotencyRecordTableKind::SagaRuns, Some(_)) => {
                Err(IdempotencyStoreErrorBuildReason::OutcomeKindTableMismatch {
                    table_kind: params.table_kind,
                })
            }
            (IdempotencyRecordTableKind::StageLeasesAndOutcomes, Some(_))
            | (IdempotencyRecordTableKind::SagaRuns, None) => Ok(Self {
                namespace: params.namespace,
                table_kind: params.table_kind,
                stage_key: params.stage_key,
                settled_fencing_token: params.settled_fencing_token,
                settled_at_unix_millis: params.settled_at_unix_millis,
                outcome_kind: params.outcome_kind,
            }),
        }
    }

    /// Borrows the confining holder [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        &self.namespace
    }

    /// Returns the durable [`IdempotencyRecordTableKind`].
    #[must_use]
    pub const fn table_kind(&self) -> IdempotencyRecordTableKind {
        self.table_kind
    }

    /// Returns the settled [`StageIdempotencyKey`].
    #[must_use]
    pub const fn stage_key(&self) -> StageIdempotencyKey {
        self.stage_key
    }

    /// Returns the authoritative [`FencingToken`] under which the record settled.
    #[must_use]
    pub const fn settled_fencing_token(&self) -> FencingToken {
        self.settled_fencing_token
    }

    /// Returns the settlement or checkpoint Unix timestamp in milliseconds.
    #[must_use]
    pub const fn settled_at_unix_millis(&self) -> u64 {
        self.settled_at_unix_millis
    }

    /// Returns `Some(outcome_kind)` on `StageLeasesAndOutcomes` and `None` on `SagaRuns`.
    #[must_use]
    pub const fn outcome_kind(&self) -> Option<SettlementOutcomeKind> {
        self.outcome_kind
    }
}

impl AlreadyClaimedOutputContext {
    /// Projects an [`AlreadyClaimedOutputContext`] infallibly from a narrowed [`AlreadyClaimedOutputFromSlotParams`].
    #[must_use]
    pub fn from_claimed_slot(params: AlreadyClaimedOutputFromSlotParams) -> Self {
        let parts = params.stage_key.into_record_key().into_parts();
        Self {
            namespace: parts.namespace,
            stage_key: parts.key,
            slot_index: params.slot_index,
            custody_mode: params.custody_mode.to_custody_mode(),
        }
    }

    /// Validates `StageLeasesAndOutcomes` scope admission and `custody_mode.is_single_use()`.
    pub fn try_new(
        params: AlreadyClaimedOutputContextConstructorParams,
    ) -> AlreadyClaimedOutputContextReturn {
        let scope_kind = params.stage_key.scope_kind();
        if !IdempotencyRecordTableKind::StageLeasesAndOutcomes.admits_scope_kind(scope_kind) {
            return Err(IdempotencyStoreErrorBuildReason::ScopeNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                scope_kind,
            });
        }
        if !params.custody_mode.is_single_use() {
            return Err(
                IdempotencyStoreErrorBuildReason::MultiUseOutputCannotBeAlreadyClaimed {
                    custody_mode: params.custody_mode,
                },
            );
        }
        Ok(Self {
            namespace: params.namespace,
            stage_key: params.stage_key,
            slot_index: params.slot_index,
            custody_mode: params.custody_mode,
        })
    }

    /// Borrows the confining holder [`IdempotencyNamespace`].
    #[must_use]
    pub const fn namespace(&self) -> &IdempotencyNamespace {
        &self.namespace
    }

    /// Returns the stage [`StageIdempotencyKey`].
    #[must_use]
    pub const fn stage_key(&self) -> StageIdempotencyKey {
        self.stage_key
    }

    /// Returns the already-claimed zero-based output slot index.
    #[must_use]
    pub const fn slot_index(&self) -> u16 {
        self.slot_index
    }

    /// Returns the single-use [`OutputSlotCustodyMode`].
    #[must_use]
    pub const fn custody_mode(&self) -> OutputSlotCustodyMode {
        self.custody_mode
    }
}

impl IdempotencyStorePreCustodyRefusal {
    /// Classifies which closed [`IdempotencyStoreRefusalKind`] this pre-custody refusal represents.
    #[must_use]
    pub const fn refusal_kind(&self) -> IdempotencyStoreRefusalKind {
        match self {
            Self::UnselectedIdentifier { .. } => IdempotencyStoreRefusalKind::UnselectedIdentifier,
            Self::LiveLeaseConflict(_) => IdempotencyStoreRefusalKind::LiveLeaseConflict,
            Self::SupersededFencingToken(_) => IdempotencyStoreRefusalKind::SupersededFencingToken,
            Self::LeaseLapsed(_) => IdempotencyStoreRefusalKind::LeaseLapsed,
            Self::KeyPayloadMismatch(_) => IdempotencyStoreRefusalKind::KeyPayloadMismatch,
            Self::RecordNotFound(_) => IdempotencyStoreRefusalKind::RecordNotFound,
            Self::RecordNotSettled(_) => IdempotencyStoreRefusalKind::RecordNotSettled,
            Self::RecordAlreadySettled(_) => IdempotencyStoreRefusalKind::RecordAlreadySettled,
            Self::AlreadyClaimedSingleUseOutput(_) => {
                IdempotencyStoreRefusalKind::AlreadyClaimedSingleUseOutput
            }
        }
    }

    /// Widens this pre-custody refusal into [`IdempotencyStoreRefusalDetail`].
    #[must_use]
    pub fn into_refusal_detail(self) -> IdempotencyStoreRefusalDetail {
        match self {
            Self::UnselectedIdentifier { identifier } => {
                IdempotencyStoreRefusalDetail::UnselectedIdentifier { identifier }
            }
            Self::LiveLeaseConflict(ctx) => IdempotencyStoreRefusalDetail::LiveLeaseConflict(ctx),
            Self::SupersededFencingToken(ctx) => {
                IdempotencyStoreRefusalDetail::SupersededFencingToken(ctx)
            }
            Self::LeaseLapsed(ctx) => IdempotencyStoreRefusalDetail::LeaseLapsed(ctx),
            Self::KeyPayloadMismatch(ctx) => IdempotencyStoreRefusalDetail::KeyPayloadMismatch(ctx),
            Self::RecordNotFound(ctx) => IdempotencyStoreRefusalDetail::RecordNotFound(ctx),
            Self::RecordNotSettled(ctx) => IdempotencyStoreRefusalDetail::RecordNotSettled(ctx),
            Self::RecordAlreadySettled(ctx) => {
                IdempotencyStoreRefusalDetail::RecordAlreadySettled(ctx)
            }
            Self::AlreadyClaimedSingleUseOutput(ctx) => {
                IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(ctx)
            }
        }
    }
}

impl IdempotencyStoreRefusalDetail {
    /// Wraps a narrowed [`ObservedSettlementOutcomeRecord`] infallibly into `IdempotencyStoreRefusalDetail::ReplayedFailure`.
    #[must_use]
    pub fn from_replayed_failure(observed_outcome: ObservedSettlementOutcomeRecord) -> Self {
        Self::ReplayedFailure(Box::new(observed_outcome))
    }

    /// Classifies `outcome` via [`ObservedSettlementOutcomeRecord::classify`], refusing `OutputProducts` settlements fail-closed.
    pub fn try_replayed_failure(
        outcome: IdempotencyOutcomeRecord,
    ) -> IdempotencyStoreRefusalDetailReturn {
        match ObservedSettlementOutcomeRecord::classify(outcome) {
            ClassifiedOutcomeRecord::OutputProducts(_) => {
                Err(IdempotencyStoreErrorBuildReason::ReplayedFailureRequiresObservedSettlement)
            }
            ClassifiedOutcomeRecord::ObservedSettlement(observed) => {
                Ok(Self::ReplayedFailure(observed))
            }
        }
    }

    /// Classifies which closed [`IdempotencyStoreRefusalKind`] this refusal detail represents.
    #[must_use]
    pub const fn refusal_kind(&self) -> IdempotencyStoreRefusalKind {
        match self {
            Self::ReceiptFormRefusal(_) => IdempotencyStoreRefusalKind::ReceiptFormRefusal,
            Self::UnselectedIdentifier { .. } => IdempotencyStoreRefusalKind::UnselectedIdentifier,
            Self::LiveLeaseConflict(_) => IdempotencyStoreRefusalKind::LiveLeaseConflict,
            Self::SupersededFencingToken(_) => IdempotencyStoreRefusalKind::SupersededFencingToken,
            Self::LeaseLapsed(_) => IdempotencyStoreRefusalKind::LeaseLapsed,
            Self::KeyPayloadMismatch(_) => IdempotencyStoreRefusalKind::KeyPayloadMismatch,
            Self::RecordNotFound(_) => IdempotencyStoreRefusalKind::RecordNotFound,
            Self::RecordNotSettled(_) => IdempotencyStoreRefusalKind::RecordNotSettled,
            Self::RecordAlreadySettled(_) => IdempotencyStoreRefusalKind::RecordAlreadySettled,
            Self::AlreadyClaimedSingleUseOutput(_) => {
                IdempotencyStoreRefusalKind::AlreadyClaimedSingleUseOutput
            }
            Self::ReplayedFailure(_) => IdempotencyStoreRefusalKind::ReplayedFailure,
        }
    }

    /// Projects the [`ObservedSettlementFactKind`] on `ReplayedFailure`, or `None` on all other variants.
    #[must_use]
    pub fn observed_fact_kind(&self) -> Option<ObservedSettlementFactKind> {
        match self {
            Self::ReplayedFailure(observed) => Some(observed.fact_kind()),
            Self::ReceiptFormRefusal(_)
            | Self::UnselectedIdentifier { .. }
            | Self::LiveLeaseConflict(_)
            | Self::SupersededFencingToken(_)
            | Self::LeaseLapsed(_)
            | Self::KeyPayloadMismatch(_)
            | Self::RecordNotFound(_)
            | Self::RecordNotSettled(_)
            | Self::RecordAlreadySettled(_)
            | Self::AlreadyClaimedSingleUseOutput(_) => None,
        }
    }

    /// Projects form-descriptor-only [`DeduplicationConflictProjection`] on `KeyPayloadMismatch`, or `None` on all other variants.
    #[must_use]
    pub fn deduplication_conflict(&self) -> Option<DeduplicationConflictProjection> {
        match self {
            Self::KeyPayloadMismatch(ctx) => Some(ctx.project_deduplication_descriptors()),
            Self::ReceiptFormRefusal(_)
            | Self::UnselectedIdentifier { .. }
            | Self::LiveLeaseConflict(_)
            | Self::SupersededFencingToken(_)
            | Self::LeaseLapsed(_)
            | Self::RecordNotFound(_)
            | Self::RecordNotSettled(_)
            | Self::RecordAlreadySettled(_)
            | Self::AlreadyClaimedSingleUseOutput(_)
            | Self::ReplayedFailure(_) => None,
        }
    }
}

impl Display for IdempotencyStoreRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let kind_name = self.refusal_kind().name();
        match self {
            Self::ReceiptFormRefusal(ctx) => write!(
                f,
                "{kind_name}(operation={}, slot={})",
                ctx.operation_kind().name(),
                ctx.rejected_slot().name()
            ),
            Self::UnselectedIdentifier { identifier } => {
                write!(f, "{kind_name}(identifier={})", identifier.name())
            }
            Self::LiveLeaseConflict(ctx) => write!(
                f,
                "{kind_name}(namespace={}, table={}, token={}, expires_at={})",
                ctx.namespace().as_str(),
                ctx.table_kind().name(),
                ctx.active_fencing_token().sequence(),
                ctx.lease_expires_at_unix_millis()
            ),
            Self::SupersededFencingToken(ctx) => write!(
                f,
                "{kind_name}(namespace={}, table={}, presented={}, grant={}, comparison={})",
                ctx.namespace().as_str(),
                ctx.table_kind().name(),
                ctx.presented_token().sequence(),
                ctx.current_grant().sequence(),
                ctx.comparison().name()
            ),
            Self::LeaseLapsed(ctx) => write!(
                f,
                "{kind_name}(namespace={}, table={}, token={}, expires_at={}, observed_at={})",
                ctx.namespace().as_str(),
                ctx.table_kind().name(),
                ctx.lapsed_fencing_token().sequence(),
                ctx.lease_expires_at_unix_millis(),
                ctx.observed_at_unix_millis()
            ),
            Self::KeyPayloadMismatch(ctx) => write!(
                f,
                "{kind_name}(namespace={}, fingerprints_differ={}, deduplication_conflict={:?})",
                ctx.namespace().as_str(),
                ctx.fingerprints_differ(),
                ctx.project_deduplication_descriptors()
            ),
            Self::RecordNotFound(ctx) => write!(
                f,
                "{kind_name}(namespace={}, table={})",
                ctx.namespace().as_str(),
                ctx.table_kind().name()
            ),
            Self::RecordNotSettled(ctx) => write!(
                f,
                "{kind_name}(namespace={}, grant={}, expires_at={})",
                ctx.namespace().as_str(),
                ctx.current_grant().sequence(),
                ctx.lease_expires_at_unix_millis()
            ),
            Self::RecordAlreadySettled(ctx) => write!(
                f,
                "{kind_name}(namespace={}, table={}, token={}, settled_at={})",
                ctx.namespace().as_str(),
                ctx.table_kind().name(),
                ctx.settled_fencing_token().sequence(),
                ctx.settled_at_unix_millis()
            ),
            Self::AlreadyClaimedSingleUseOutput(ctx) => write!(
                f,
                "{kind_name}(namespace={}, slot_index={}, custody_mode={})",
                ctx.namespace().as_str(),
                ctx.slot_index(),
                ctx.custody_mode().name()
            ),
            Self::ReplayedFailure(observed) => write!(
                f,
                "{kind_name}(namespace={}, fact_kind={}, version={}, settled_at={})",
                observed.namespace().as_str(),
                observed.fact_kind().name(),
                observed.record_version().name(),
                observed.settled_at_unix_millis()
            ),
        }
    }
}
