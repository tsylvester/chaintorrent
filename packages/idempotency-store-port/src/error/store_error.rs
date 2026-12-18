//! Total and fallible `IdempotencyStoreError` constructors, single-use extractors, telemetry summary, outer equality, and formatting implementations for [`super`].

use std::fmt::{Debug, Display, Formatter};

use crate::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, SingleUseCustodySlot,
};

use super::interface::{
    DynErrorSourceRef, IdempotencyStoreCause, IdempotencyStoreCauseKind,
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreErrorBuildReason,
    IdempotencyStoreErrorConstructorParams, IdempotencyStoreErrorInstrumentationView,
    IdempotencyStoreErrorRejectedError, IdempotencyStoreErrorRejectedParams,
    IdempotencyStoreErrorSplit, IdempotencyStoreErrorTryNewReturn, IdempotencyStoreRefusalDetail,
    IdempotencyStoreRefusalKind, IdempotencyStoreSlotKind, IdempotencyStoreUniversalSlotKind,
    OperationScopedReceiptSlot, PostCustodyEmittedOutputRefusalParams,
    PostCustodyMemberErrorParams, PreCustodyMemberErrorParams, PreCustodyReceiptRefusalErrorParams,
    PreCustodyRefusalErrorParams, ReceiptFormRefusalContext, RecoveredSingleUseInputs,
    RecoveredSingleUseSlotSummary, ReplayedFailureErrorParams, ScopedReceiptFormRefusalParams,
};
use super::store_error_params_and_rejected::summarize_slots;

impl IdempotencyStoreError {
    /// Validates disposition-cause compatibility, operation alignment, and single-use recovery rules, returning unconsumed slots intact inside [`IdempotencyStoreErrorRejectedError`] on any rejection.
    pub fn try_new(
        params: IdempotencyStoreErrorConstructorParams,
    ) -> IdempotencyStoreErrorTryNewReturn {
        let permits_recovery = params.disposition.permits_single_use_recovery();
        if !permits_recovery && let IdempotencyStoreCause::RefusalDetail(detail) = &params.cause {
            let is_post_emitted_output = match detail {
                IdempotencyStoreRefusalDetail::ReceiptFormRefusal(ctx) => {
                    ctx.rejected_slot() == IdempotencyStoreSlotKind::EmittedOutputForm
                }
                IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
                | IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)
                | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
                | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
                | IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)
                | IdempotencyStoreRefusalDetail::RecordNotFound(_)
                | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
                | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
                | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_)
                | IdempotencyStoreRefusalDetail::ReplayedFailure(_) => false,
            };
            if !is_post_emitted_output {
                let refusal_kind = detail.refusal_kind();
                return Err(IdempotencyStoreErrorRejectedError::from_parts(
                    IdempotencyStoreErrorRejectedParams {
                        reason: IdempotencyStoreErrorBuildReason::RefusalDetailRequiresPreEffectOrValueDisposition {
                            disposition: params.disposition,
                            refusal_kind,
                        },
                        unconsumed_single_use_slots: params.unconsumed_single_use_slots,
                    },
                ));
            }
        }

        if let IdempotencyStoreCause::RefusalDetail(
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(ctx),
        ) = &params.cause
            && ctx.operation_kind() != params.operation_kind
        {
            let detail_operation = ctx.operation_kind();
            return Err(IdempotencyStoreErrorRejectedError::from_parts(
                IdempotencyStoreErrorRejectedParams {
                    reason: IdempotencyStoreErrorBuildReason::OperationKindMismatch {
                        error_operation: params.operation_kind,
                        detail_operation,
                    },
                    unconsumed_single_use_slots: params.unconsumed_single_use_slots,
                },
            ));
        }

        if let IdempotencyStoreCause::RefusalDetail(IdempotencyStoreRefusalDetail::ReplayedFailure(
            _,
        )) = &params.cause
            && !params.unconsumed_single_use_slots.is_empty()
        {
            let slot_count = params.unconsumed_single_use_slots.len();
            return Err(IdempotencyStoreErrorRejectedError::from_parts(
                IdempotencyStoreErrorRejectedParams {
                    reason:
                        IdempotencyStoreErrorBuildReason::ReplayedFailureForbidsSingleUseRecovery {
                            slot_count,
                        },
                    unconsumed_single_use_slots: params.unconsumed_single_use_slots,
                },
            ));
        }

        if !permits_recovery && !params.unconsumed_single_use_slots.is_empty() {
            let slot_count = params.unconsumed_single_use_slots.len();
            return Err(IdempotencyStoreErrorRejectedError::from_parts(
                IdempotencyStoreErrorRejectedParams {
                    reason:
                        IdempotencyStoreErrorBuildReason::SingleUseRecoveryForbiddenForDisposition {
                            disposition: params.disposition,
                            slot_count,
                        },
                    unconsumed_single_use_slots: params.unconsumed_single_use_slots,
                },
            ));
        }

        Ok(Self {
            disposition: params.disposition,
            operation_kind: params.operation_kind,
            member_identifier: params.member_identifier,
            cause: params.cause,
            unconsumed_single_use_slots: params.unconsumed_single_use_slots,
        })
    }

    /// Constructs a pre-custody member-source error infallibly, preserving `unconsumed_single_use_slots` verbatim in encounter order.
    #[must_use]
    pub fn from_pre_custody_member(params: PreCustodyMemberErrorParams) -> Self {
        Self {
            disposition: params.disposition.to_disposition(),
            operation_kind: params.operation_kind,
            member_identifier: params.member_identifier,
            cause: IdempotencyStoreCause::MemberSource(params.source),
            unconsumed_single_use_slots: params.unconsumed_single_use_slots,
        }
    }

    /// Constructs a pre-custody receipt/form refusal error infallibly, deriving `operation_kind` from `receipt_refusal.operation_kind()`.
    #[must_use]
    pub fn from_pre_custody_receipt_refusal(params: PreCustodyReceiptRefusalErrorParams) -> Self {
        let operation_kind = params.receipt_refusal.operation_kind();
        Self {
            disposition: params.disposition.to_disposition(),
            operation_kind,
            member_identifier: params.member_identifier,
            cause: IdempotencyStoreCause::RefusalDetail(
                IdempotencyStoreRefusalDetail::ReceiptFormRefusal(Box::new(params.receipt_refusal)),
            ),
            unconsumed_single_use_slots: params.unconsumed_single_use_slots,
        }
    }

    /// Constructs a pre-custody protocol refusal error infallibly, preserving `unconsumed_single_use_slots` verbatim in encounter order.
    #[must_use]
    pub fn from_pre_custody_refusal(params: PreCustodyRefusalErrorParams) -> Self {
        Self {
            disposition: params.disposition.to_disposition(),
            operation_kind: params.operation_kind,
            member_identifier: params.member_identifier,
            cause: IdempotencyStoreCause::RefusalDetail(params.refusal.into_refusal_detail()),
            unconsumed_single_use_slots: params.unconsumed_single_use_slots,
        }
    }

    /// Constructs a zero-slot `ReplayedFailure` error infallibly from a narrowed [`crate::declaration::ObservedSettlementOutcomeRecord`].
    #[must_use]
    pub fn from_replayed_failure(params: ReplayedFailureErrorParams) -> Self {
        Self {
            disposition: params.disposition.to_disposition(),
            operation_kind: params.operation_kind,
            member_identifier: params.member_identifier,
            cause: IdempotencyStoreCause::RefusalDetail(
                IdempotencyStoreRefusalDetail::from_replayed_failure(params.observed_outcome),
            ),
            unconsumed_single_use_slots: Vec::new(),
        }
    }

    /// Constructs a zero-slot post-custody member-source error infallibly.
    #[must_use]
    pub fn from_post_custody_member(params: PostCustodyMemberErrorParams) -> Self {
        Self {
            disposition: params.disposition.to_disposition(),
            operation_kind: params.operation_kind,
            member_identifier: params.member_identifier,
            cause: IdempotencyStoreCause::MemberSource(params.source),
            unconsumed_single_use_slots: Vec::new(),
        }
    }

    /// Constructs a zero-slot post-custody `EmittedOutputForm` receipt refusal error infallibly.
    #[must_use]
    pub fn from_post_custody_emitted_output_refusal(
        params: PostCustodyEmittedOutputRefusalParams,
    ) -> Self {
        let receipt_ctx =
            ReceiptFormRefusalContext::from_scoped_slot(ScopedReceiptFormRefusalParams {
                target: OperationScopedReceiptSlot::Universal {
                    operation_kind: params.operation_kind,
                    rejected_slot: IdempotencyStoreUniversalSlotKind::EmittedOutputForm,
                },
                declaration_error: params.declaration_error,
            });
        Self {
            disposition: params.disposition.to_disposition(),
            operation_kind: params.operation_kind,
            member_identifier: params.member_identifier,
            cause: IdempotencyStoreCause::RefusalDetail(
                IdempotencyStoreRefusalDetail::ReceiptFormRefusal(Box::new(receipt_ctx)),
            ),
            unconsumed_single_use_slots: Vec::new(),
        }
    }

    /// Returns the concrete-independent [`IdempotencyStoreDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> IdempotencyStoreDisposition {
        self.disposition
    }

    /// Returns the [`IdempotencyStoreOperationKind`] on which this error occurred.
    #[must_use]
    pub const fn operation_kind(&self) -> IdempotencyStoreOperationKind {
        self.operation_kind
    }

    /// Returns the optional [`IdempotencyStoreIdentifier`].
    #[must_use]
    pub const fn member_identifier(&self) -> Option<IdempotencyStoreIdentifier> {
        self.member_identifier
    }

    /// Borrows the closed [`IdempotencyStoreCause`].
    #[must_use]
    pub const fn cause(&self) -> &IdempotencyStoreCause {
        &self.cause
    }

    /// Returns the [`IdempotencyStoreCauseKind`] classification.
    #[must_use]
    pub const fn cause_kind(&self) -> IdempotencyStoreCauseKind {
        self.cause.cause_kind()
    }

    /// Borrows the [`IdempotencyStoreRefusalDetail`] when `cause_kind == RefusalDetail`.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&IdempotencyStoreRefusalDetail> {
        self.cause.refusal_detail()
    }

    /// Projects the [`IdempotencyStoreRefusalKind`] when `cause_kind == RefusalDetail`.
    #[must_use]
    pub const fn refusal_kind(&self) -> Option<IdempotencyStoreRefusalKind> {
        self.cause.refusal_kind()
    }

    /// Recovers a typed shared reference `&E` to the opaque member error when `cause` holds `E`.
    #[must_use]
    pub fn downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E> {
        self.cause.downcast_member_ref::<E>()
    }

    /// Borrows the unconsumed single-use custody slots without consuming `self`.
    #[must_use]
    pub fn unconsumed_single_use_slots(&self) -> &[SingleUseCustodySlot] {
        &self.unconsumed_single_use_slots
    }

    /// Reports whether this error carries at least one unconsumed single-use custody slot.
    #[must_use]
    pub fn has_unconsumed_single_use_inputs(&self) -> bool {
        !self.unconsumed_single_use_slots.is_empty()
    }

    /// Projects form-descriptor-only [`RecoveredSingleUseSlotSummary`] entries in encounter order.
    #[must_use]
    pub fn unconsumed_slot_summaries(&self) -> Vec<RecoveredSingleUseSlotSummary> {
        summarize_slots(&self.unconsumed_single_use_slots)
    }

    /// Projects a secret-free [`IdempotencyStoreErrorInstrumentationView`] exclusively from closed identifiers and form descriptors.
    #[must_use]
    pub fn instrumentation_summary(&self) -> IdempotencyStoreErrorInstrumentationView {
        let (refusal_kind, rejected_slot, replayed_fact_kind, deduplication_conflict) =
            match &self.cause {
                IdempotencyStoreCause::MemberSource(_) => (None, None, None, None),
                IdempotencyStoreCause::RefusalDetail(detail) => {
                    let slot = match detail {
                        IdempotencyStoreRefusalDetail::ReceiptFormRefusal(ctx) => {
                            Some(ctx.rejected_slot())
                        }
                        IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
                        | IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)
                        | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
                        | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
                        | IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)
                        | IdempotencyStoreRefusalDetail::RecordNotFound(_)
                        | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
                        | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
                        | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_)
                        | IdempotencyStoreRefusalDetail::ReplayedFailure(_) => None,
                    };
                    (
                        Some(detail.refusal_kind()),
                        slot,
                        detail.observed_fact_kind(),
                        detail.deduplication_conflict(),
                    )
                }
            };
        IdempotencyStoreErrorInstrumentationView {
            disposition: self.disposition,
            operation_kind: self.operation_kind,
            member_identifier: self.member_identifier,
            cause_kind: self.cause.cause_kind(),
            refusal_kind,
            rejected_slot,
            replayed_fact_kind,
            deduplication_conflict,
            unconsumed_slots: self.unconsumed_slot_summaries(),
        }
    }

    /// Consumes this error and extracts `unconsumed_single_use_slots` in encounter order.
    #[must_use]
    pub fn into_unconsumed_single_use_slots(self) -> Vec<SingleUseCustodySlot> {
        self.unconsumed_single_use_slots
    }

    /// Consumes this error and partitions `unconsumed_single_use_slots` into [`RecoveredSingleUseInputs`].
    #[must_use]
    pub fn into_partitioned_single_use_inputs(self) -> RecoveredSingleUseInputs {
        RecoveredSingleUseInputs::from_custody_slots(self.unconsumed_single_use_slots)
    }

    /// Splits unconsumed single-use inputs out by move while retaining this error and any `!Clone` [`super::BoxedMemberError`] intact.
    #[must_use]
    pub fn split_unconsumed_single_use_inputs(self) -> IdempotencyStoreErrorSplit {
        let recovered_inputs =
            RecoveredSingleUseInputs::from_custody_slots(self.unconsumed_single_use_slots);
        let error_without_inputs = Self {
            disposition: self.disposition,
            operation_kind: self.operation_kind,
            member_identifier: self.member_identifier,
            cause: self.cause,
            unconsumed_single_use_slots: Vec::new(),
        };
        IdempotencyStoreErrorSplit {
            error_without_inputs,
            recovered_inputs,
        }
    }
}

impl PartialEq for IdempotencyStoreError {
    fn eq(&self, other: &Self) -> bool {
        let base_equal = self.disposition == other.disposition
            && self.operation_kind == other.operation_kind
            && self.member_identifier == other.member_identifier
            && self.cause == other.cause;
        if !base_equal {
            return false;
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            self.unconsumed_single_use_slots == other.unconsumed_single_use_slots
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            self.unconsumed_single_use_slots.len() == other.unconsumed_single_use_slots.len()
                && self
                    .unconsumed_single_use_slots
                    .iter()
                    .zip(other.unconsumed_single_use_slots.iter())
                    .all(|(lhs, rhs)| {
                        lhs.slot_index() == rhs.slot_index() && lhs.slot_form() == rhs.slot_form()
                    })
        }
    }
}

impl Eq for IdempotencyStoreError {}

impl Debug for IdempotencyStoreError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdempotencyStoreError")
            .field("disposition", &self.disposition.name())
            .field("operation_kind", &self.operation_kind.name())
            .field(
                "member_identifier",
                &self.member_identifier.map(IdempotencyStoreIdentifier::name),
            )
            .field("cause", &self.cause)
            .field("unconsumed_slots", &self.unconsumed_slot_summaries())
            .finish()
    }
}

impl Display for IdempotencyStoreError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let summaries = self.unconsumed_slot_summaries();
        match self.member_identifier {
            Some(member) => write!(
                f,
                "idempotency store {} {} [member={}, unconsumed_slots={}]: {}",
                self.operation_kind.name(),
                self.disposition.name(),
                member.name(),
                summaries.len(),
                self.cause
            ),
            None => write!(
                f,
                "idempotency store {} {} [unconsumed_slots={}]: {}",
                self.operation_kind.name(),
                self.disposition.name(),
                summaries.len(),
                self.cause
            ),
        }
    }
}

impl std::error::Error for IdempotencyStoreError {
    fn source(&self) -> Option<DynErrorSourceRef<'_>> {
        match &self.cause {
            IdempotencyStoreCause::MemberSource(source) => {
                let err_ref: DynErrorSourceRef<'_> = source.as_ref();
                Some(err_ref)
            }
            IdempotencyStoreCause::RefusalDetail(detail) => match detail {
                IdempotencyStoreRefusalDetail::ReceiptFormRefusal(ctx) => {
                    match ctx.declaration_error() {
                        Some(decl_err) => {
                            let err_ref: DynErrorSourceRef<'_> = decl_err;
                            Some(err_ref)
                        }
                        None => None,
                    }
                }
                IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
                | IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)
                | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
                | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
                | IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)
                | IdempotencyStoreRefusalDetail::RecordNotFound(_)
                | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
                | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
                | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_)
                | IdempotencyStoreRefusalDetail::ReplayedFailure(_) => None,
            },
        }
    }
}

impl Debug for IdempotencyStoreErrorSplit {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdempotencyStoreErrorSplit")
            .field("error_without_inputs", &self.error_without_inputs)
            .field("recovered_inputs", &self.recovered_inputs)
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for IdempotencyStoreErrorSplit {
    fn eq(&self, other: &Self) -> bool {
        self.error_without_inputs == other.error_without_inputs
            && self.recovered_inputs == other.recovered_inputs
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for IdempotencyStoreErrorSplit {}
