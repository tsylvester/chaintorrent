//! Infallible and fallible `CasError` constructors (`from_valid`, eight single-struct constructors, and `try_new`) for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use crate::declaration::{
    CasOperationKind, CasPrimaryIrreversibleOperationKind, CasReadOnlyOperationKind,
};

use super::interface::{
    CasDispositionNarrowing, CasIrreversibleOperationTarget, CasPostCustodyDisposition,
    CasPreEffectDisposition,
};
use super::interface_error::{
    CasError, CasErrorCause, CasErrorCauseInput, CasErrorConstructorError,
    CasErrorConstructorParams, CasErrorInvariantViolation, CasErrorTryNewReturn,
    CasLiveLeaseRefusalErrorParams, CasPostCustodyMemberErrorParams,
    CasPostCustodyRefusalErrorParams, CasPreEffectMemberErrorParams,
    CasPreEffectRefusalErrorParams, CasReadOnlyResumeRefusalErrorParams,
    CasTicketlessIrreversibleErrorParams, CasUnselectedMemberErrorParams, CasValidErrorParams,
};
use super::interface_refusal::{
    CasPostCustodyEligibleRefusalDetail, CasRefusalDetail, CasRefusalDetailNarrowing,
};

enum OperationPartition {
    ReadOnly(CasReadOnlyOperationKind),
    Irreversible(CasIrreversibleOperationTarget),
}

const fn partition_operation(operation: CasOperationKind) -> OperationPartition {
    match operation {
        CasOperationKind::ServeHit => {
            OperationPartition::ReadOnly(CasReadOnlyOperationKind::ServeHit)
        }
        CasOperationKind::InspectCachePolicy => {
            OperationPartition::ReadOnly(CasReadOnlyOperationKind::InspectCachePolicy)
        }
        CasOperationKind::CommitArtifact => {
            OperationPartition::Irreversible(CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::CommitArtifact,
            ))
        }
        CasOperationKind::PinProject => {
            OperationPartition::Irreversible(CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::PinProject,
            ))
        }
        CasOperationKind::UnpinProject => {
            OperationPartition::Irreversible(CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::UnpinProject,
            ))
        }
        CasOperationKind::FinalizeCommit => {
            OperationPartition::Irreversible(CasIrreversibleOperationTarget::FinalizeCommit)
        }
        CasOperationKind::CompensateCommit => {
            OperationPartition::Irreversible(CasIrreversibleOperationTarget::CompensateCommit)
        }
        CasOperationKind::EnforceQuotaEviction => {
            OperationPartition::Irreversible(CasIrreversibleOperationTarget::EnforceQuotaEviction)
        }
    }
}

fn reject_constructor(
    reason: CasErrorInvariantViolation,
    unconsumed_single_use_ticket: Option<SingleUseWrapper>,
) -> CasErrorTryNewReturn {
    Err(CasErrorConstructorError {
        reason,
        unconsumed_single_use_ticket,
    })
}

fn try_new_post_custody(
    post: CasPostCustodyDisposition,
    irreversible_op: CasIrreversibleOperationTarget,
    cause: CasErrorCauseInput,
) -> CasErrorTryNewReturn {
    match cause {
        CasErrorCauseInput::Member { identifier, source } => Ok(CasError::from_valid(
            CasValidErrorParams::PostCustodyMember(CasPostCustodyMemberErrorParams {
                disposition: post,
                operation: irreversible_op,
                member: identifier,
                source,
            }),
        )),
        CasErrorCauseInput::Refusal { member, detail } => match detail.into_narrowing() {
            CasRefusalDetailNarrowing::UnselectedIdentifier { .. } => reject_constructor(
                CasErrorInvariantViolation::UnselectedIdentifierInvalidContext,
                None,
            ),
            CasRefusalDetailNarrowing::ResumeByKeyRefusedOnReadOnlyOperation => reject_constructor(
                CasErrorInvariantViolation::ReadOnlyResumeRefusalOnIrreversibleOperation {
                    operation: irreversible_op,
                },
                None,
            ),
            CasRefusalDetailNarrowing::LiveLeaseConflict => Ok(CasError::from_valid(
                CasValidErrorParams::PostCustodyRefusal(CasPostCustodyRefusalErrorParams {
                    disposition: post,
                    operation: irreversible_op,
                    member,
                    detail: CasPostCustodyEligibleRefusalDetail::LiveLeaseConflict,
                }),
            )),
            CasRefusalDetailNarrowing::TicketEligible(ticket_detail) => Ok(CasError::from_valid(
                CasValidErrorParams::PostCustodyRefusal(CasPostCustodyRefusalErrorParams {
                    disposition: post,
                    operation: irreversible_op,
                    member,
                    detail: CasPostCustodyEligibleRefusalDetail::TicketEligible(ticket_detail),
                }),
            )),
            CasRefusalDetailNarrowing::TicketlessIrreversible(ticketless_detail) => Ok(
                CasError::from_valid(CasValidErrorParams::TicketlessIrreversibleRefusal(
                    CasTicketlessIrreversibleErrorParams {
                        disposition: post.into_disposition(),
                        operation: irreversible_op,
                        member,
                        detail: ticketless_detail,
                    },
                )),
            ),
        },
    }
}

fn try_new_pre_effect(
    pre: CasPreEffectDisposition,
    operation: CasOperationKind,
    op_partition: OperationPartition,
    cause: CasErrorCauseInput,
    unconsumed_single_use_ticket: Option<SingleUseWrapper>,
) -> CasErrorTryNewReturn {
    match cause {
        CasErrorCauseInput::Member { identifier, source } => Ok(CasError::from_valid(
            CasValidErrorParams::PreEffectMember(CasPreEffectMemberErrorParams {
                disposition: pre,
                operation,
                member: identifier,
                source,
                unconsumed_single_use_ticket,
            }),
        )),
        CasErrorCauseInput::Refusal { member, detail } => match detail.into_narrowing() {
            CasRefusalDetailNarrowing::UnselectedIdentifier { identifier } => {
                if member.is_some() {
                    return reject_constructor(
                        CasErrorInvariantViolation::UnselectedIdentifierInvalidContext,
                        unconsumed_single_use_ticket,
                    );
                }
                Ok(CasError::from_valid(CasValidErrorParams::UnselectedMember(
                    CasUnselectedMemberErrorParams {
                        disposition: pre,
                        operation,
                        identifier,
                        unconsumed_single_use_ticket,
                    },
                )))
            }
            CasRefusalDetailNarrowing::ResumeByKeyRefusedOnReadOnlyOperation => {
                match op_partition {
                    OperationPartition::Irreversible(irreversible_op) => reject_constructor(
                        CasErrorInvariantViolation::ReadOnlyResumeRefusalOnIrreversibleOperation {
                            operation: irreversible_op,
                        },
                        unconsumed_single_use_ticket,
                    ),
                    OperationPartition::ReadOnly(read_only_op) => {
                        if unconsumed_single_use_ticket.is_some() {
                            return reject_constructor(
                                CasErrorInvariantViolation::TicketlessRefusalCarriesSingleUseTicket,
                                unconsumed_single_use_ticket,
                            );
                        }
                        Ok(CasError::from_valid(
                            CasValidErrorParams::ReadOnlyResumeRefusal(
                                CasReadOnlyResumeRefusalErrorParams {
                                    disposition: pre,
                                    operation: read_only_op,
                                    member,
                                },
                            ),
                        ))
                    }
                }
            }
            CasRefusalDetailNarrowing::LiveLeaseConflict => match op_partition {
                OperationPartition::ReadOnly(read_only_op) => reject_constructor(
                    CasErrorInvariantViolation::IrreversibleRefusalOnReadOnlyOperation {
                        operation: read_only_op,
                    },
                    unconsumed_single_use_ticket,
                ),
                OperationPartition::Irreversible(irreversible_op) => Ok(CasError::from_valid(
                    CasValidErrorParams::LiveLeaseRefusal(CasLiveLeaseRefusalErrorParams {
                        disposition: pre,
                        operation: irreversible_op,
                        member,
                        unconsumed_single_use_ticket,
                    }),
                )),
            },
            CasRefusalDetailNarrowing::TicketEligible(ticket_detail) => Ok(CasError::from_valid(
                CasValidErrorParams::PreEffectRefusal(CasPreEffectRefusalErrorParams {
                    disposition: pre,
                    operation,
                    member,
                    detail: ticket_detail,
                    unconsumed_single_use_ticket,
                }),
            )),
            CasRefusalDetailNarrowing::TicketlessIrreversible(ticketless_detail) => {
                match op_partition {
                    OperationPartition::ReadOnly(read_only_op) => reject_constructor(
                        CasErrorInvariantViolation::IrreversibleRefusalOnReadOnlyOperation {
                            operation: read_only_op,
                        },
                        unconsumed_single_use_ticket,
                    ),
                    OperationPartition::Irreversible(irreversible_op) => {
                        if unconsumed_single_use_ticket.is_some() {
                            return reject_constructor(
                                CasErrorInvariantViolation::TicketlessRefusalCarriesSingleUseTicket,
                                unconsumed_single_use_ticket,
                            );
                        }
                        Ok(CasError::from_valid(
                            CasValidErrorParams::TicketlessIrreversibleRefusal(
                                CasTicketlessIrreversibleErrorParams {
                                    disposition: pre.into_disposition(),
                                    operation: irreversible_op,
                                    member,
                                    detail: ticketless_detail,
                                },
                            ),
                        ))
                    }
                }
            }
        },
    }
}

impl CasError {
    /// Constructs a valid [`CasError`] infallibly from any closed [`CasValidErrorParams`] arm with zero runtime checks.
    #[must_use]
    pub fn from_valid(params: CasValidErrorParams) -> Self {
        match params {
            CasValidErrorParams::PreEffectMember(inner) => Self {
                disposition: inner.disposition.into_disposition(),
                operation: inner.operation,
                cause: CasErrorCause::Member {
                    identifier: inner.member,
                    source: inner.source,
                },
                unconsumed_single_use_ticket: inner.unconsumed_single_use_ticket,
            },
            CasValidErrorParams::PostCustodyMember(inner) => Self {
                disposition: inner.disposition.into_disposition(),
                operation: inner.operation.into_operation_kind(),
                cause: CasErrorCause::Member {
                    identifier: inner.member,
                    source: inner.source,
                },
                unconsumed_single_use_ticket: None,
            },
            CasValidErrorParams::UnselectedMember(inner) => Self {
                disposition: inner.disposition.into_disposition(),
                operation: inner.operation,
                cause: CasErrorCause::Refusal {
                    member: None,
                    detail: CasRefusalDetail::UnselectedIdentifier {
                        identifier: inner.identifier,
                    },
                },
                unconsumed_single_use_ticket: inner.unconsumed_single_use_ticket,
            },
            CasValidErrorParams::ReadOnlyResumeRefusal(inner) => Self {
                disposition: inner.disposition.into_disposition(),
                operation: inner.operation.into_operation_kind(),
                cause: CasErrorCause::Refusal {
                    member: inner.member,
                    detail: CasRefusalDetail::ResumeByKeyRefusedOnReadOnlyOperation,
                },
                unconsumed_single_use_ticket: None,
            },
            CasValidErrorParams::PreEffectRefusal(inner) => Self {
                disposition: inner.disposition.into_disposition(),
                operation: inner.operation,
                cause: CasErrorCause::Refusal {
                    member: inner.member,
                    detail: inner.detail.into_refusal_detail(),
                },
                unconsumed_single_use_ticket: inner.unconsumed_single_use_ticket,
            },
            CasValidErrorParams::LiveLeaseRefusal(inner) => Self {
                disposition: inner.disposition.into_disposition(),
                operation: inner.operation.into_operation_kind(),
                cause: CasErrorCause::Refusal {
                    member: inner.member,
                    detail: CasRefusalDetail::LiveLeaseConflict,
                },
                unconsumed_single_use_ticket: inner.unconsumed_single_use_ticket,
            },
            CasValidErrorParams::TicketlessIrreversibleRefusal(inner) => Self {
                disposition: inner.disposition,
                operation: inner.operation.into_operation_kind(),
                cause: CasErrorCause::Refusal {
                    member: inner.member,
                    detail: inner.detail.into_refusal_detail(),
                },
                unconsumed_single_use_ticket: None,
            },
            CasValidErrorParams::PostCustodyRefusal(inner) => Self {
                disposition: inner.disposition.into_disposition(),
                operation: inner.operation.into_operation_kind(),
                cause: CasErrorCause::Refusal {
                    member: inner.member,
                    detail: inner.detail.into_refusal_detail(),
                },
                unconsumed_single_use_ticket: None,
            },
        }
    }

    /// Constructs a pre-effect opaque member [`CasError`] infallibly by delegating to [`Self::from_valid`].
    #[must_use]
    pub fn from_pre_effect_member(params: CasPreEffectMemberErrorParams) -> Self {
        Self::from_valid(CasValidErrorParams::PreEffectMember(params))
    }

    /// Constructs a post-custody opaque member [`CasError`] infallibly with zero residual single-use ticket.
    #[must_use]
    pub fn from_post_custody_member(params: CasPostCustodyMemberErrorParams) -> Self {
        Self::from_valid(CasValidErrorParams::PostCustodyMember(params))
    }

    /// Constructs an unselected-member pre-effect [`CasError`] infallibly by delegating to [`Self::from_valid`].
    #[must_use]
    pub fn from_unselected_member(params: CasUnselectedMemberErrorParams) -> Self {
        Self::from_valid(CasValidErrorParams::UnselectedMember(params))
    }

    /// Constructs a read-only `ResumeByKey` refusal [`CasError`] infallibly with zero residual single-use ticket.
    #[must_use]
    pub fn from_read_only_resume_refusal(params: CasReadOnlyResumeRefusalErrorParams) -> Self {
        Self::from_valid(CasValidErrorParams::ReadOnlyResumeRefusal(params))
    }

    /// Constructs a pre-effect ticket-eligible refusal [`CasError`] infallibly by delegating to [`Self::from_valid`].
    #[must_use]
    pub fn from_pre_effect_refusal(params: CasPreEffectRefusalErrorParams) -> Self {
        Self::from_valid(CasValidErrorParams::PreEffectRefusal(params))
    }

    /// Constructs a pre-effect live-lease conflict [`CasError`] infallibly by delegating to [`Self::from_valid`].
    #[must_use]
    pub fn from_live_lease_refusal(params: CasLiveLeaseRefusalErrorParams) -> Self {
        Self::from_valid(CasValidErrorParams::LiveLeaseRefusal(params))
    }

    /// Constructs a ticketless irreversible saga-custody refusal [`CasError`] infallibly with zero residual ticket.
    #[must_use]
    pub fn from_ticketless_irreversible_refusal(
        params: CasTicketlessIrreversibleErrorParams,
    ) -> Self {
        Self::from_valid(CasValidErrorParams::TicketlessIrreversibleRefusal(params))
    }

    /// Constructs a post-custody refusal [`CasError`] infallibly with zero residual single-use ticket.
    #[must_use]
    pub fn from_post_custody_refusal(params: CasPostCustodyRefusalErrorParams) -> Self {
        Self::from_valid(CasValidErrorParams::PostCustodyRefusal(params))
    }

    /// Validates all operation, disposition, refusal-context, and single-use-recovery invariants at a boundary and constructs [`CasError`] via [`Self::from_valid`], moving any supplied [`SingleUseWrapper`] intact into [`CasErrorConstructorError`] on rejection.
    pub fn try_new(params: CasErrorConstructorParams) -> CasErrorTryNewReturn {
        let CasErrorConstructorParams {
            disposition,
            operation,
            cause,
            unconsumed_single_use_ticket,
        } = params;

        let op_partition = partition_operation(operation);
        match (op_partition, disposition.into_narrowing()) {
            (
                OperationPartition::ReadOnly(read_only_op),
                CasDispositionNarrowing::PostCustody(post_custody),
            ) => reject_constructor(
                CasErrorInvariantViolation::PostCustodyDispositionOnReadOnlyOperation {
                    disposition: post_custody,
                    operation: read_only_op,
                },
                unconsumed_single_use_ticket,
            ),
            (
                OperationPartition::Irreversible(irreversible_op),
                CasDispositionNarrowing::PostCustody(post_custody),
            ) => {
                if unconsumed_single_use_ticket.is_some() {
                    return reject_constructor(
                        CasErrorInvariantViolation::PostCustodyDispositionCarriesSingleUseTicket {
                            disposition: post_custody,
                        },
                        unconsumed_single_use_ticket,
                    );
                }
                try_new_post_custody(post_custody, irreversible_op, cause)
            }
            (op_partition, CasDispositionNarrowing::PreEffect(pre)) => try_new_pre_effect(
                pre,
                operation,
                op_partition,
                cause,
                unconsumed_single_use_ticket,
            ),
        }
    }
}
