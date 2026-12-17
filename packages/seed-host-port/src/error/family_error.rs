//! [`super::SeedHostErrorConstructorParams`], [`super::SeedHostError`], and [`super::SeedHostErrorParts`] implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::declaration::{
    SeedHostIdentifier, SeedHostMoveRecoveryError, SeedHostOperationKind, SeedHostSingleUseTicket,
};

use super::interface::{
    SeedHostBoundaryError, SeedHostDisposition, SeedHostError, SeedHostErrorCause,
    SeedHostErrorCauseKind, SeedHostErrorConstructionError, SeedHostErrorConstructionErrorInner,
    SeedHostErrorConstructorParams, SeedHostErrorInner, SeedHostErrorParts,
    SeedHostErrorTryNewReturn, SeedHostMoveRecoveryParams, SeedHostRefusalDetail,
    SeedHostValidationError,
};

fn outer_cause_eq(lhs: &SeedHostErrorCause, rhs: &SeedHostErrorCause) -> bool {
    match (lhs, rhs) {
        (SeedHostErrorCause::MemberSource(_), SeedHostErrorCause::MemberSource(_)) => true,
        (SeedHostErrorCause::RefusalDetail(left), SeedHostErrorCause::RefusalDetail(right)) => {
            left == right
        }
        (SeedHostErrorCause::MemberSource(_), SeedHostErrorCause::RefusalDetail(_))
        | (SeedHostErrorCause::RefusalDetail(_), SeedHostErrorCause::MemberSource(_)) => false,
    }
}

pub(super) fn single_use_ticket_outer_eq(
    lhs: &Option<SeedHostSingleUseTicket>,
    rhs: &Option<SeedHostSingleUseTicket>,
) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    {
        lhs == rhs
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        lhs.as_ref()
            .map(SeedHostSingleUseTicket::single_use_form_descriptor)
            == rhs
                .as_ref()
                .map(SeedHostSingleUseTicket::single_use_form_descriptor)
    }
}

fn format_error_fields_debug(
    struct_name: &'static str,
    disposition: SeedHostDisposition,
    member_id: Option<SeedHostIdentifier>,
    operation: Option<SeedHostOperationKind>,
    cause: &SeedHostErrorCause,
    ticket_form: Option<SingleUseFormDescriptor>,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    f.debug_struct(struct_name)
        .field("disposition", &disposition.name())
        .field("member_id", &member_id.map(SeedHostIdentifier::name))
        .field("operation", &operation.map(SeedHostOperationKind::name))
        .field("cause_kind", &cause.kind().name())
        .field("cause", cause)
        .field("unconsumed_single_use_ticket_form", &ticket_form)
        .finish()
}

fn format_error_fields_display(
    disposition: SeedHostDisposition,
    member_id: Option<SeedHostIdentifier>,
    operation: Option<SeedHostOperationKind>,
    cause: &SeedHostErrorCause,
    ticket_form: Option<SingleUseFormDescriptor>,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    let member_label = member_id.map_or("unattributed", SeedHostIdentifier::name);
    let operation_label = operation.map_or("unspecified", SeedHostOperationKind::name);
    match ticket_form {
        Some(form) => write!(
            f,
            "seed-host {} (member={}, operation={}, unconsumed_ticket={}): {}",
            disposition.name(),
            member_label,
            operation_label,
            form,
            cause
        ),
        None => write!(
            f,
            "seed-host {} (member={}, operation={}): {}",
            disposition.name(),
            member_label,
            operation_label,
            cause
        ),
    }
}

impl SeedHostErrorConstructorParams {
    /// Translates a pre-effect [`SeedHostMoveRecoveryError`] into `ValueRefusal` `BoundaryValidation(Declaration(reason))` constructor parameters while preserving any unconsumed [`SeedHostSingleUseTicket`] by move.
    #[must_use]
    pub fn from_move_recovery(params: SeedHostMoveRecoveryParams) -> Self {
        let parts = params.error.into_parts();
        Self {
            disposition: SeedHostDisposition::ValueRefusal,
            member_id: params.member_id,
            operation: params.operation,
            cause: SeedHostErrorCause::from_refusal_detail(
                SeedHostRefusalDetail::BoundaryValidation {
                    slot: params.slot,
                    source: SeedHostBoundaryError::Declaration(parts.reason),
                },
            ),
            unconsumed_single_use_ticket: parts.unconsumed_ticket,
        }
    }
}

impl From<SeedHostMoveRecoveryError> for SeedHostErrorConstructorParams {
    fn from(error: SeedHostMoveRecoveryError) -> Self {
        Self::from_move_recovery(SeedHostMoveRecoveryParams {
            member_id: None,
            operation: None,
            slot: None,
            error,
        })
    }
}

impl PartialEq for SeedHostErrorConstructorParams {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.member_id == other.member_id
            && self.operation == other.operation
            && outer_cause_eq(&self.cause, &other.cause)
            && single_use_ticket_outer_eq(
                &self.unconsumed_single_use_ticket,
                &other.unconsumed_single_use_ticket,
            )
    }
}

impl Eq for SeedHostErrorConstructorParams {}

impl SeedHostError {
    /// Validates single-use ticket recovery gating, member attribution, and cause-disposition compatibility to construct a [`SeedHostError`].
    pub fn try_new(params: SeedHostErrorConstructorParams) -> SeedHostErrorTryNewReturn {
        if params.unconsumed_single_use_ticket.is_some()
            && !params.disposition.admits_single_use_recovery()
        {
            return Err(SeedHostErrorConstructionError {
                inner: Box::new(SeedHostErrorConstructionErrorInner {
                    reason: SeedHostValidationError::SingleUseRecoveryForbiddenForDisposition {
                        disposition: params.disposition,
                    },
                    unconsumed_single_use_ticket: params.unconsumed_single_use_ticket,
                }),
            });
        }

        if params.unconsumed_single_use_ticket.is_some()
            && let SeedHostErrorCause::RefusalDetail(detail) = &params.cause
            && !detail.admits_single_use_recovery()
        {
            let reason = match &**detail {
                SeedHostRefusalDetail::ReplayedFailure { .. } => {
                    SeedHostValidationError::ReplayedFailureCarriesSingleUseTicket
                }
                SeedHostRefusalDetail::AlreadyClaimedSingleUseOutput { .. }
                | SeedHostRefusalDetail::ReceiptFormRefusal { .. }
                | SeedHostRefusalDetail::BoundaryValidation { .. }
                | SeedHostRefusalDetail::AuthorityScopeDenied { .. }
                | SeedHostRefusalDetail::UnselectedIdentifier { .. }
                | SeedHostRefusalDetail::LiveLeaseConflict { .. }
                | SeedHostRefusalDetail::SupersededLeaseToken { .. }
                | SeedHostRefusalDetail::ResumeCustodyNotFound { .. }
                | SeedHostRefusalDetail::KeyPayloadMismatch { .. }
                | SeedHostRefusalDetail::CapacityQuotaExceeded { .. }
                | SeedHostRefusalDetail::HoldingStateConflict(_)
                | SeedHostRefusalDetail::CustodyChallengeFailed(_) => {
                    SeedHostValidationError::AlreadyClaimedOutputCarriesSingleUseTicket
                }
            };
            return Err(SeedHostErrorConstructionError {
                inner: Box::new(SeedHostErrorConstructionErrorInner {
                    reason,
                    unconsumed_single_use_ticket: params.unconsumed_single_use_ticket,
                }),
            });
        }

        match &params.cause {
            SeedHostErrorCause::MemberSource(_) => {
                if params.member_id.is_none() {
                    return Err(SeedHostErrorConstructionError {
                        inner: Box::new(SeedHostErrorConstructionErrorInner {
                            reason: SeedHostValidationError::MissingMemberIdForMemberSource,
                            unconsumed_single_use_ticket: params.unconsumed_single_use_ticket,
                        }),
                    });
                }
            }
            SeedHostErrorCause::RefusalDetail(detail) => match &**detail {
                SeedHostRefusalDetail::UnselectedIdentifier { identifier } => {
                    if let Some(attributed_member_id) = params.member_id
                        && attributed_member_id != *identifier
                    {
                        return Err(SeedHostErrorConstructionError {
                            inner: Box::new(SeedHostErrorConstructionErrorInner {
                                reason: SeedHostValidationError::ContradictoryUnselectedMemberId {
                                    attributed_member_id,
                                    unselected_identifier: *identifier,
                                },
                                unconsumed_single_use_ticket: params.unconsumed_single_use_ticket,
                            }),
                        });
                    }
                }
                SeedHostRefusalDetail::ReceiptFormRefusal { .. }
                | SeedHostRefusalDetail::BoundaryValidation { .. }
                | SeedHostRefusalDetail::AuthorityScopeDenied { .. }
                | SeedHostRefusalDetail::ReplayedFailure { .. }
                | SeedHostRefusalDetail::LiveLeaseConflict { .. }
                | SeedHostRefusalDetail::SupersededLeaseToken { .. }
                | SeedHostRefusalDetail::ResumeCustodyNotFound { .. }
                | SeedHostRefusalDetail::KeyPayloadMismatch { .. }
                | SeedHostRefusalDetail::AlreadyClaimedSingleUseOutput { .. }
                | SeedHostRefusalDetail::CapacityQuotaExceeded { .. }
                | SeedHostRefusalDetail::HoldingStateConflict(_)
                | SeedHostRefusalDetail::CustodyChallengeFailed(_) => {}
            },
        }

        if !params.cause.admits_disposition(params.disposition) {
            return Err(SeedHostErrorConstructionError {
                inner: Box::new(SeedHostErrorConstructionErrorInner {
                    reason: SeedHostValidationError::DispositionIncompatibleWithRefusalDetail {
                        disposition: params.disposition,
                    },
                    unconsumed_single_use_ticket: params.unconsumed_single_use_ticket,
                }),
            });
        }

        Ok(Self {
            inner: Box::new(SeedHostErrorInner {
                disposition: params.disposition,
                member_id: params.member_id,
                operation: params.operation,
                cause: params.cause,
                unconsumed_single_use_ticket: params.unconsumed_single_use_ticket,
            }),
        })
    }

    /// Returns the concrete-independent failure disposition.
    #[must_use]
    pub fn disposition(&self) -> SeedHostDisposition {
        self.inner.disposition
    }

    /// Returns any attributed selectable member identifier.
    #[must_use]
    pub fn member_id(&self) -> Option<SeedHostIdentifier> {
        self.inner.member_id
    }

    /// Returns any attributed stage operation kind.
    #[must_use]
    pub fn operation(&self) -> Option<SeedHostOperationKind> {
        self.inner.operation
    }

    /// Borrows the uniquely owned [`SeedHostErrorCause`].
    #[must_use]
    pub fn cause(&self) -> &SeedHostErrorCause {
        &self.inner.cause
    }

    /// Projects [`SeedHostErrorCauseKind`] without consuming `self`.
    #[must_use]
    pub fn cause_kind(&self) -> SeedHostErrorCauseKind {
        self.inner.cause.kind()
    }

    /// Borrows `Some(&SeedHostRefusalDetail)` when `cause` is `RefusalDetail`, or `None` on `MemberSource`.
    #[must_use]
    pub fn refusal_detail(&self) -> Option<&SeedHostRefusalDetail> {
        self.inner.cause.refusal_detail()
    }

    /// Borrows `Some(&(dyn Error + Send + Sync + 'static))` when `cause` is `MemberSource`, or `None` on `RefusalDetail`.
    #[must_use]
    pub fn member_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        self.inner.cause.member_source()
    }

    /// Downcasts an opaque `MemberSource` cause by reference to `&E` when `E` matches the concrete or adapter member error type.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        self.inner.cause.downcast_member_source::<E>()
    }

    /// Returns `true` when `self` carries an unconsumed single-use stage ticket.
    #[must_use]
    pub fn has_unconsumed_single_use_ticket(&self) -> bool {
        self.inner.unconsumed_single_use_ticket.is_some()
    }

    /// Projects the closed [`SingleUseFormDescriptor`] of any held single-use stage ticket without reading payload bytes.
    #[must_use]
    pub fn unconsumed_single_use_ticket_form(&self) -> Option<SingleUseFormDescriptor> {
        self.inner
            .unconsumed_single_use_ticket
            .as_ref()
            .map(SeedHostSingleUseTicket::single_use_form_descriptor)
    }

    /// Consumes `self` and moves any unconsumed [`SeedHostSingleUseTicket`] out by value.
    #[must_use]
    pub fn into_unconsumed_single_use_ticket(self) -> Option<SeedHostSingleUseTicket> {
        let inner = *self.inner;
        inner.unconsumed_single_use_ticket
    }

    /// Consumes `self` and decomposes it into owned [`SeedHostErrorParts`].
    #[must_use]
    pub fn into_parts(self) -> SeedHostErrorParts {
        let inner = *self.inner;
        SeedHostErrorParts {
            disposition: inner.disposition,
            member_id: inner.member_id,
            operation: inner.operation,
            cause: inner.cause,
            unconsumed_single_use_ticket: inner.unconsumed_single_use_ticket,
        }
    }
}

impl PartialEq for SeedHostError {
    fn eq(&self, other: &Self) -> bool {
        self.inner.disposition == other.inner.disposition
            && self.inner.member_id == other.inner.member_id
            && self.inner.operation == other.inner.operation
            && outer_cause_eq(&self.inner.cause, &other.inner.cause)
            && single_use_ticket_outer_eq(
                &self.inner.unconsumed_single_use_ticket,
                &other.inner.unconsumed_single_use_ticket,
            )
    }
}

impl Eq for SeedHostError {}

impl Debug for SeedHostError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        format_error_fields_debug(
            "SeedHostError",
            self.inner.disposition,
            self.inner.member_id,
            self.inner.operation,
            &self.inner.cause,
            self.unconsumed_single_use_ticket_form(),
            f,
        )
    }
}

impl Display for SeedHostError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        format_error_fields_display(
            self.inner.disposition,
            self.inner.member_id,
            self.inner.operation,
            &self.inner.cause,
            self.unconsumed_single_use_ticket_form(),
            f,
        )
    }
}

impl Error for SeedHostError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.inner.cause {
            SeedHostErrorCause::MemberSource(source) => {
                let err: &(dyn Error + 'static) = &**source;
                Some(err)
            }
            SeedHostErrorCause::RefusalDetail(detail) => match &**detail {
                SeedHostRefusalDetail::BoundaryValidation { source, .. } => Some(source),
                SeedHostRefusalDetail::ReceiptFormRefusal { .. }
                | SeedHostRefusalDetail::AuthorityScopeDenied { .. }
                | SeedHostRefusalDetail::UnselectedIdentifier { .. }
                | SeedHostRefusalDetail::ReplayedFailure { .. }
                | SeedHostRefusalDetail::LiveLeaseConflict { .. }
                | SeedHostRefusalDetail::SupersededLeaseToken { .. }
                | SeedHostRefusalDetail::ResumeCustodyNotFound { .. }
                | SeedHostRefusalDetail::KeyPayloadMismatch { .. }
                | SeedHostRefusalDetail::AlreadyClaimedSingleUseOutput { .. }
                | SeedHostRefusalDetail::CapacityQuotaExceeded { .. }
                | SeedHostRefusalDetail::HoldingStateConflict(_)
                | SeedHostRefusalDetail::CustodyChallengeFailed(_) => None,
            },
        }
    }
}

impl PartialEq for SeedHostErrorParts {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.member_id == other.member_id
            && self.operation == other.operation
            && outer_cause_eq(&self.cause, &other.cause)
            && single_use_ticket_outer_eq(
                &self.unconsumed_single_use_ticket,
                &other.unconsumed_single_use_ticket,
            )
    }
}

impl Eq for SeedHostErrorParts {}

impl Debug for SeedHostErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let ticket_form = self
            .unconsumed_single_use_ticket
            .as_ref()
            .map(SeedHostSingleUseTicket::single_use_form_descriptor);
        format_error_fields_debug(
            "SeedHostErrorParts",
            self.disposition,
            self.member_id,
            self.operation,
            &self.cause,
            ticket_form,
            f,
        )
    }
}

impl Display for SeedHostErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let ticket_form = self
            .unconsumed_single_use_ticket
            .as_ref()
            .map(SeedHostSingleUseTicket::single_use_form_descriptor);
        format_error_fields_display(
            self.disposition,
            self.member_id,
            self.operation,
            &self.cause,
            ticket_form,
            f,
        )
    }
}
