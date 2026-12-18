//! `IdempotencyStoreErrorRejectedError` and move-only error constructor parameter formatting and test-support equality implementations for [`super`].

use std::fmt::{Debug, Display, Formatter};

use crate::declaration::{IdempotencyStoreIdentifier, SingleUseCustodySlot};

use super::interface::{
    DynErrorSourceRef, IdempotencyStoreErrorBuildReason, IdempotencyStoreErrorConstructorParams,
    IdempotencyStoreErrorRejectedError, IdempotencyStoreErrorRejectedParams,
    PostCustodyMemberErrorParams, PreCustodyMemberErrorParams, PreCustodyReceiptRefusalErrorParams,
    PreCustodyRefusalErrorParams, RecoveredSingleUseSlotSummary,
};

pub(super) fn summarize_slots(
    slots: &[SingleUseCustodySlot],
) -> Vec<RecoveredSingleUseSlotSummary> {
    slots
        .iter()
        .map(|slot| {
            RecoveredSingleUseSlotSummary::from_slot_form(slot.slot_index(), slot.slot_form())
        })
        .collect()
}

impl Debug for IdempotencyStoreErrorRejectedParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdempotencyStoreErrorRejectedParams")
            .field("reason", &self.reason)
            .field(
                "unconsumed_slot_summaries",
                &summarize_slots(&self.unconsumed_single_use_slots),
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for IdempotencyStoreErrorRejectedParams {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && self.unconsumed_single_use_slots == other.unconsumed_single_use_slots
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for IdempotencyStoreErrorRejectedParams {}

impl IdempotencyStoreErrorRejectedError {
    /// Constructs [`IdempotencyStoreErrorRejectedError`] infallibly from [`IdempotencyStoreErrorRejectedParams`].
    #[must_use]
    pub fn from_parts(params: IdempotencyStoreErrorRejectedParams) -> Self {
        Self {
            reason: params.reason,
            unconsumed_single_use_slots: params.unconsumed_single_use_slots,
        }
    }

    /// Borrows the secret-free [`IdempotencyStoreErrorBuildReason`] explaining why error construction was rejected.
    #[must_use]
    pub const fn reason(&self) -> &IdempotencyStoreErrorBuildReason {
        &self.reason
    }

    /// Borrows the unconsumed move-only single-use custody slots without consuming `self`.
    #[must_use]
    pub fn unconsumed_single_use_slots(&self) -> &[SingleUseCustodySlot] {
        &self.unconsumed_single_use_slots
    }

    /// Consumes this rejection error and recovers the intact unconsumed single-use custody slots by move.
    #[must_use]
    pub fn into_unconsumed_single_use_slots(self) -> Vec<SingleUseCustodySlot> {
        self.unconsumed_single_use_slots
    }
}

impl Debug for IdempotencyStoreErrorRejectedError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdempotencyStoreErrorRejectedError")
            .field("reason", &self.reason)
            .field(
                "unconsumed_slot_summaries",
                &summarize_slots(&self.unconsumed_single_use_slots),
            )
            .finish()
    }
}

impl Display for IdempotencyStoreErrorRejectedError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "idempotency store error construction rejected (unconsumed_slots={}): {}",
            self.unconsumed_single_use_slots.len(),
            self.reason
        )
    }
}

impl std::error::Error for IdempotencyStoreErrorRejectedError {
    fn source(&self) -> Option<DynErrorSourceRef<'_>> {
        Some(&self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for IdempotencyStoreErrorRejectedError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && self.unconsumed_single_use_slots == other.unconsumed_single_use_slots
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for IdempotencyStoreErrorRejectedError {}

impl Debug for IdempotencyStoreErrorConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdempotencyStoreErrorConstructorParams")
            .field("disposition", &self.disposition.name())
            .field("operation_kind", &self.operation_kind.name())
            .field(
                "member_identifier",
                &self.member_identifier.map(IdempotencyStoreIdentifier::name),
            )
            .field("cause", &self.cause)
            .field(
                "unconsumed_slot_summaries",
                &summarize_slots(&self.unconsumed_single_use_slots),
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for IdempotencyStoreErrorConstructorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.operation_kind == other.operation_kind
            && self.member_identifier == other.member_identifier
            && self.cause == other.cause
            && self.unconsumed_single_use_slots == other.unconsumed_single_use_slots
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for IdempotencyStoreErrorConstructorParams {}

impl Debug for PreCustodyMemberErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreCustodyMemberErrorParams")
            .field("disposition", &self.disposition.name())
            .field("operation_kind", &self.operation_kind.name())
            .field(
                "member_identifier",
                &self.member_identifier.map(IdempotencyStoreIdentifier::name),
            )
            .field("source", &self.source)
            .field(
                "unconsumed_slot_summaries",
                &summarize_slots(&self.unconsumed_single_use_slots),
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for PreCustodyMemberErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.operation_kind == other.operation_kind
            && self.member_identifier == other.member_identifier
            && self.unconsumed_single_use_slots == other.unconsumed_single_use_slots
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for PreCustodyMemberErrorParams {}

impl Debug for PreCustodyReceiptRefusalErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreCustodyReceiptRefusalErrorParams")
            .field("disposition", &self.disposition.name())
            .field(
                "member_identifier",
                &self.member_identifier.map(IdempotencyStoreIdentifier::name),
            )
            .field("receipt_refusal", &self.receipt_refusal)
            .field(
                "unconsumed_slot_summaries",
                &summarize_slots(&self.unconsumed_single_use_slots),
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for PreCustodyReceiptRefusalErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.member_identifier == other.member_identifier
            && self.receipt_refusal == other.receipt_refusal
            && self.unconsumed_single_use_slots == other.unconsumed_single_use_slots
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for PreCustodyReceiptRefusalErrorParams {}

impl Debug for PreCustodyRefusalErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreCustodyRefusalErrorParams")
            .field("disposition", &self.disposition.name())
            .field("operation_kind", &self.operation_kind.name())
            .field(
                "member_identifier",
                &self.member_identifier.map(IdempotencyStoreIdentifier::name),
            )
            .field("refusal", &self.refusal)
            .field(
                "unconsumed_slot_summaries",
                &summarize_slots(&self.unconsumed_single_use_slots),
            )
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for PreCustodyRefusalErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.operation_kind == other.operation_kind
            && self.member_identifier == other.member_identifier
            && self.refusal == other.refusal
            && self.unconsumed_single_use_slots == other.unconsumed_single_use_slots
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for PreCustodyRefusalErrorParams {}

impl Debug for PostCustodyMemberErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostCustodyMemberErrorParams")
            .field("disposition", &self.disposition.name())
            .field("operation_kind", &self.operation_kind.name())
            .field(
                "member_identifier",
                &self.member_identifier.map(IdempotencyStoreIdentifier::name),
            )
            .field("source", &self.source)
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for PostCustodyMemberErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.operation_kind == other.operation_kind
            && self.member_identifier == other.member_identifier
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for PostCustodyMemberErrorParams {}
