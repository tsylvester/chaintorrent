//! `RedbIdempotencyStoreCause`, `RedbTypedFailureCause`, `RedbIdempotencyStoreErrorRejectedError`, and move-only error-parameter trait implementations for [`super`].

use std::fmt::{Debug, Display, Formatter};

use at_rest_cipher_port::error::AtRestCipherError;
use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use clock_port::error::ClockError;
use filesystem_port::error::FilesystemError;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreDeclarationError, SingleUseCustodySlot,
};
use idempotency_store_port::error::RecoveredSingleUseSlotSummary;

use crate::declaration::{RedbDeclarationError, RedbInnerFamilyKind};

use super::interface::{
    OptionalErrorSourceRef, PreCustodyRedbErrorParams, RedbErrorBuildReason, RedbErrorCauseKind,
    RedbIdempotencyStoreCause, RedbIdempotencyStoreErrorConstructorParams,
    RedbIdempotencyStoreErrorRejectedError, RedbIdempotencyStoreErrorRejectedParams,
    RedbStorageFailureDetail, RedbStorageFailureDetailParams, RedbTypedFailureCause,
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

pub(super) fn slots_eq(lhs: &[SingleUseCustodySlot], rhs: &[SingleUseCustodySlot]) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    {
        lhs == rhs
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        lhs.len() == rhs.len()
            && lhs.iter().zip(rhs.iter()).all(|(left, right)| {
                left.slot_index() == right.slot_index() && left.slot_form() == right.slot_form()
            })
    }
}

pub(super) fn fmt_slot_summaries(
    f: &mut Formatter<'_>,
    summaries: &[RecoveredSingleUseSlotSummary],
) -> std::fmt::Result {
    write!(f, "[")?;
    for (idx, summary) in summaries.iter().enumerate() {
        if idx > 0 {
            write!(f, ", ")?;
        }
        write!(
            f,
            "(slot_index={}, slot_form={:?})",
            summary.slot_index, summary.slot_form
        )?;
    }
    write!(f, "]")
}

impl RedbIdempotencyStoreCause {
    /// Classifies this cause into its copyable [`RedbErrorCauseKind`].
    #[must_use]
    pub const fn kind(&self) -> RedbErrorCauseKind {
        match self {
            Self::Storage(_) => RedbErrorCauseKind::Storage,
            Self::Clock(_) => RedbErrorCauseKind::Clock,
            Self::Filesystem(_) => RedbErrorCauseKind::Filesystem,
            Self::AtRestCipher(_) => RedbErrorCauseKind::AtRestCipher,
            Self::Declaration(_) => RedbErrorCauseKind::Declaration,
            Self::PortDeclaration(_) => RedbErrorCauseKind::PortDeclaration,
            Self::Primitive(_) => RedbErrorCauseKind::Primitive,
            Self::SingleUseWrapper(_) => RedbErrorCauseKind::SingleUseWrapper,
            Self::SecretWrapper(_) => RedbErrorCauseKind::SecretWrapper,
        }
    }

    /// Projects the inner family kind when `self` wraps an inner `clock-port`, `filesystem-port`, or `at-rest-cipher-port` family error.
    #[must_use]
    pub const fn inner_family_kind(&self) -> Option<RedbInnerFamilyKind> {
        self.kind().inner_family_kind()
    }

    /// Returns the confined [`RedbStorageFailureDetail`] when `self` is `Storage`, or `None` otherwise.
    #[must_use]
    pub const fn storage_failure(&self) -> Option<RedbStorageFailureDetail> {
        match self {
            Self::Storage(detail) => Some(*detail),
            Self::Clock(_)
            | Self::Filesystem(_)
            | Self::AtRestCipher(_)
            | Self::Declaration(_)
            | Self::PortDeclaration(_)
            | Self::Primitive(_)
            | Self::SingleUseWrapper(_)
            | Self::SecretWrapper(_) => None,
        }
    }

    /// Borrows the inner [`ClockError`] when `self` is `Clock`, or `None` otherwise.
    #[must_use]
    pub fn clock_error(&self) -> Option<&ClockError> {
        match self {
            Self::Clock(inner) => Some(inner.as_ref()),
            Self::Storage(_)
            | Self::Filesystem(_)
            | Self::AtRestCipher(_)
            | Self::Declaration(_)
            | Self::PortDeclaration(_)
            | Self::Primitive(_)
            | Self::SingleUseWrapper(_)
            | Self::SecretWrapper(_) => None,
        }
    }

    /// Borrows the inner [`FilesystemError`] when `self` is `Filesystem`, or `None` otherwise.
    #[must_use]
    pub fn filesystem_error(&self) -> Option<&FilesystemError> {
        match self {
            Self::Filesystem(inner) => Some(inner.as_ref()),
            Self::Storage(_)
            | Self::Clock(_)
            | Self::AtRestCipher(_)
            | Self::Declaration(_)
            | Self::PortDeclaration(_)
            | Self::Primitive(_)
            | Self::SingleUseWrapper(_)
            | Self::SecretWrapper(_) => None,
        }
    }

    /// Borrows the inner [`AtRestCipherError`] when `self` is `AtRestCipher`, or `None` otherwise.
    #[must_use]
    pub fn at_rest_cipher_error(&self) -> Option<&AtRestCipherError> {
        match self {
            Self::AtRestCipher(inner) => Some(inner.as_ref()),
            Self::Storage(_)
            | Self::Clock(_)
            | Self::Filesystem(_)
            | Self::Declaration(_)
            | Self::PortDeclaration(_)
            | Self::Primitive(_)
            | Self::SingleUseWrapper(_)
            | Self::SecretWrapper(_) => None,
        }
    }

    /// Borrows the inner [`RedbDeclarationError`] when `self` is `Declaration`, or `None` otherwise.
    #[must_use]
    pub fn declaration_error(&self) -> Option<&RedbDeclarationError> {
        match self {
            Self::Declaration(inner) => Some(inner.as_ref()),
            Self::Storage(_)
            | Self::Clock(_)
            | Self::Filesystem(_)
            | Self::AtRestCipher(_)
            | Self::PortDeclaration(_)
            | Self::Primitive(_)
            | Self::SingleUseWrapper(_)
            | Self::SecretWrapper(_) => None,
        }
    }

    /// Borrows the inner [`IdempotencyStoreDeclarationError`] when `self` is `PortDeclaration`, or `None` otherwise.
    #[must_use]
    pub fn port_declaration_error(&self) -> Option<&IdempotencyStoreDeclarationError> {
        match self {
            Self::PortDeclaration(inner) => Some(inner.as_ref()),
            Self::Storage(_)
            | Self::Clock(_)
            | Self::Filesystem(_)
            | Self::AtRestCipher(_)
            | Self::Declaration(_)
            | Self::Primitive(_)
            | Self::SingleUseWrapper(_)
            | Self::SecretWrapper(_) => None,
        }
    }

    /// Returns the copied [`IdempotencyPrimitiveError`] when `self` is `Primitive`, or `None` otherwise.
    #[must_use]
    pub const fn primitive_error(&self) -> Option<IdempotencyPrimitiveError> {
        match self {
            Self::Primitive(inner) => Some(*inner),
            Self::Storage(_)
            | Self::Clock(_)
            | Self::Filesystem(_)
            | Self::AtRestCipher(_)
            | Self::Declaration(_)
            | Self::PortDeclaration(_)
            | Self::SingleUseWrapper(_)
            | Self::SecretWrapper(_) => None,
        }
    }

    /// Returns the copied [`SingleUseWrapperError`] when `self` is `SingleUseWrapper`, or `None` otherwise.
    #[must_use]
    pub const fn single_use_wrapper_error(&self) -> Option<SingleUseWrapperError> {
        match self {
            Self::SingleUseWrapper(inner) => Some(*inner),
            Self::Storage(_)
            | Self::Clock(_)
            | Self::Filesystem(_)
            | Self::AtRestCipher(_)
            | Self::Declaration(_)
            | Self::PortDeclaration(_)
            | Self::Primitive(_)
            | Self::SecretWrapper(_) => None,
        }
    }

    /// Returns the copied [`SecretWrapperError`] when `self` is `SecretWrapper`, or `None` otherwise.
    #[must_use]
    pub const fn secret_wrapper_error(&self) -> Option<SecretWrapperError> {
        match self {
            Self::SecretWrapper(inner) => Some(*inner),
            Self::Storage(_)
            | Self::Clock(_)
            | Self::Filesystem(_)
            | Self::AtRestCipher(_)
            | Self::Declaration(_)
            | Self::PortDeclaration(_)
            | Self::Primitive(_)
            | Self::SingleUseWrapper(_) => None,
        }
    }

    /// Exposes the carried inner error as [`OptionalErrorSourceRef`] for [`std::error::Error::source`], returning `None` on locally confined `Storage`.
    #[must_use]
    pub fn source_error(&self) -> OptionalErrorSourceRef<'_> {
        match self {
            Self::Storage(_) => None,
            Self::Clock(inner) => Some(inner.as_ref()),
            Self::Filesystem(inner) => Some(inner.as_ref()),
            Self::AtRestCipher(inner) => Some(inner.as_ref()),
            Self::Declaration(inner) => Some(inner.as_ref()),
            Self::PortDeclaration(inner) => Some(inner.as_ref()),
            Self::Primitive(inner) => Some(inner),
            Self::SingleUseWrapper(inner) => Some(inner),
            Self::SecretWrapper(inner) => Some(inner),
        }
    }
}

impl Display for RedbIdempotencyStoreCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let kind_name = self.kind().name();
        match self {
            Self::Storage(detail) => write!(f, "{kind_name}: {detail}"),
            Self::Clock(inner) => write!(f, "{kind_name}: {inner}"),
            Self::Filesystem(inner) => write!(f, "{kind_name}: {inner}"),
            Self::AtRestCipher(inner) => write!(f, "{kind_name}: {inner}"),
            Self::Declaration(inner) => write!(f, "{kind_name}: {inner}"),
            Self::PortDeclaration(inner) => write!(f, "{kind_name}: {inner}"),
            Self::Primitive(inner) => write!(f, "{kind_name}: {inner}"),
            Self::SingleUseWrapper(inner) => write!(f, "{kind_name}: {inner}"),
            Self::SecretWrapper(inner) => write!(f, "{kind_name}: {inner}"),
        }
    }
}

impl RedbTypedFailureCause {
    pub(super) fn into_cause(
        self,
        context_table: Option<IdempotencyRecordTableKind>,
    ) -> RedbIdempotencyStoreCause {
        match self {
            Self::Storage {
                failure_kind,
                use_context_table,
            } => RedbIdempotencyStoreCause::Storage(RedbStorageFailureDetail::new(
                RedbStorageFailureDetailParams {
                    failure_kind,
                    table_kind: if use_context_table {
                        context_table
                    } else {
                        None
                    },
                },
            )),
            Self::Clock(inner) => RedbIdempotencyStoreCause::Clock(inner),
            Self::Filesystem(inner) => RedbIdempotencyStoreCause::Filesystem(inner),
            Self::AtRestCipher(inner) => RedbIdempotencyStoreCause::AtRestCipher(inner),
            Self::Declaration(inner) => RedbIdempotencyStoreCause::Declaration(inner),
            Self::PortDeclaration(inner) => RedbIdempotencyStoreCause::PortDeclaration(inner),
            Self::Primitive(inner) => RedbIdempotencyStoreCause::Primitive(inner),
            Self::SingleUseWrapper(inner) => RedbIdempotencyStoreCause::SingleUseWrapper(inner),
            Self::SecretWrapper(inner) => RedbIdempotencyStoreCause::SecretWrapper(inner),
        }
    }
}

impl Debug for RedbIdempotencyStoreErrorRejectedParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbIdempotencyStoreErrorRejectedParams")
            .field("reason", &self.reason)
            .field(
                "unconsumed_slot_summaries",
                &summarize_slots(&self.unconsumed_single_use_slots),
            )
            .finish()
    }
}

impl PartialEq for RedbIdempotencyStoreErrorRejectedParams {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && slots_eq(
                &self.unconsumed_single_use_slots,
                &other.unconsumed_single_use_slots,
            )
    }
}

impl Eq for RedbIdempotencyStoreErrorRejectedParams {}

impl RedbIdempotencyStoreErrorRejectedError {
    /// Constructs [`RedbIdempotencyStoreErrorRejectedError`] infallibly from [`RedbIdempotencyStoreErrorRejectedParams`].
    #[must_use]
    pub fn from_parts(params: RedbIdempotencyStoreErrorRejectedParams) -> Self {
        Self {
            reason: params.reason,
            unconsumed_single_use_slots: params.unconsumed_single_use_slots,
        }
    }

    /// Borrows the secret-free [`RedbErrorBuildReason`] explaining why error construction was rejected.
    #[must_use]
    pub const fn reason(&self) -> &RedbErrorBuildReason {
        &self.reason
    }

    /// Borrows the unconsumed move-only single-use custody slots without consuming `self`.
    #[must_use]
    pub fn unconsumed_single_use_slots(&self) -> &[SingleUseCustodySlot] {
        &self.unconsumed_single_use_slots
    }

    /// Consumes this rejection error and returns all unconsumed single-use custody slots intact by move (`CR-07`).
    #[must_use]
    pub fn into_unconsumed_single_use_slots(self) -> Vec<SingleUseCustodySlot> {
        self.unconsumed_single_use_slots
    }
}

impl Debug for RedbIdempotencyStoreErrorRejectedError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbIdempotencyStoreErrorRejectedError")
            .field("reason", &self.reason)
            .field(
                "unconsumed_slot_summaries",
                &summarize_slots(&self.unconsumed_single_use_slots),
            )
            .finish()
    }
}

impl Display for RedbIdempotencyStoreErrorRejectedError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let summaries = summarize_slots(&self.unconsumed_single_use_slots);
        write!(
            f,
            "redb idempotency store error construction rejected ({}; unconsumed_slots=",
            self.reason
        )?;
        fmt_slot_summaries(f, &summaries)?;
        write!(f, ")")
    }
}

impl std::error::Error for RedbIdempotencyStoreErrorRejectedError {
    fn source(&self) -> OptionalErrorSourceRef<'_> {
        Some(&self.reason)
    }
}

impl PartialEq for RedbIdempotencyStoreErrorRejectedError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && slots_eq(
                &self.unconsumed_single_use_slots,
                &other.unconsumed_single_use_slots,
            )
    }
}

impl Eq for RedbIdempotencyStoreErrorRejectedError {}

impl Debug for PreCustodyRedbErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreCustodyRedbErrorParams")
            .field("disposition", &self.disposition.name())
            .field("operation_context", &self.operation_context)
            .field("cause", &self.cause)
            .field(
                "unconsumed_slot_summaries",
                &summarize_slots(&self.unconsumed_single_use_slots),
            )
            .finish()
    }
}

impl PartialEq for PreCustodyRedbErrorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.operation_context == other.operation_context
            && self.cause == other.cause
            && slots_eq(
                &self.unconsumed_single_use_slots,
                &other.unconsumed_single_use_slots,
            )
    }
}

impl Eq for PreCustodyRedbErrorParams {}

impl Debug for RedbIdempotencyStoreErrorConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbIdempotencyStoreErrorConstructorParams")
            .field("disposition", &self.disposition.name())
            .field("operation_context", &self.operation_context)
            .field("cause", &self.cause)
            .field(
                "unconsumed_slot_summaries",
                &summarize_slots(&self.unconsumed_single_use_slots),
            )
            .finish()
    }
}

impl PartialEq for RedbIdempotencyStoreErrorConstructorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.operation_context == other.operation_context
            && self.cause == other.cause
            && slots_eq(
                &self.unconsumed_single_use_slots,
                &other.unconsumed_single_use_slots,
            )
    }
}

impl Eq for RedbIdempotencyStoreErrorConstructorParams {}
