//! Boundary `try_new` validation, inspection projections, opaque member-source downcasting, and outer equality for [`TransportResumableWindowProgress`] and [`TransportError`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::piece_geometry::{PieceGeometryForm, PieceIndex};

use crate::declaration::{TransportIdentifier, TransportOperationKind};

use super::interface::{
    OptionalBorrowedTransportMemberError, TransportDisposition, TransportError,
    TransportErrorCause, TransportErrorCauseView, TransportErrorConstructorParams,
    TransportErrorTryNewReturn, TransportErrorValidationError, TransportReceiptFormMismatch,
    TransportRefusalDetail, TransportResumableWindowProgress,
    TransportResumableWindowProgressConstructorParams,
    TransportResumableWindowProgressTryNewReturn, ValidateRefusalDetailInvariantsReturn,
    ValidateRefusalDetailInvariantsSuccessReturn,
};

impl TransportResumableWindowProgress {
    /// Validates verified-piece accounting and missing-piece resumption cursor bounds via checked subtraction (`SW-06@v3`).
    pub const fn try_new(
        params: TransportResumableWindowProgressConstructorParams,
    ) -> TransportResumableWindowProgressTryNewReturn {
        let Some(remaining_piece_count) = params
            .total_piece_count
            .checked_sub(params.verified_piece_count)
        else {
            return Err(
                TransportErrorValidationError::VerifiedPieceCountExceedsTotal {
                    verified_piece_count: params.verified_piece_count,
                    total_piece_count: params.total_piece_count,
                },
            );
        };
        if remaining_piece_count == 0 {
            if let Some(next_missing_piece_index) = params.next_missing_piece_index {
                return Err(
                    TransportErrorValidationError::UnexpectedMissingPieceWhenComplete {
                        next_missing_piece_index,
                        total_piece_count: params.total_piece_count,
                    },
                );
            }
        } else {
            match params.next_missing_piece_index {
                None => {
                    return Err(
                        TransportErrorValidationError::MissingNextPieceIndexForIncompleteWindow {
                            verified_piece_count: params.verified_piece_count,
                            total_piece_count: params.total_piece_count,
                        },
                    );
                }
                Some(index) => {
                    if index.index() >= params.total_piece_count {
                        return Err(
                            TransportErrorValidationError::NextMissingPieceIndexOutOfRange {
                                next_missing_piece_index: index,
                                total_piece_count: params.total_piece_count,
                            },
                        );
                    }
                }
            }
        }
        Ok(Self {
            geometry_form: params.geometry_form,
            total_piece_count: params.total_piece_count,
            verified_piece_count: params.verified_piece_count,
            remaining_piece_count,
            next_missing_piece_index: params.next_missing_piece_index,
        })
    }

    /// Returns the piece geometry form descriptor governing piece indexing.
    #[must_use]
    pub const fn geometry_form(&self) -> PieceGeometryForm {
        self.geometry_form
    }

    /// Returns the declared total piece count of the target swarm object.
    #[must_use]
    pub const fn total_piece_count(&self) -> u64 {
        self.total_piece_count
    }

    /// Returns the count of streaming-Merkle-verified pieces completed before interruption.
    #[must_use]
    pub const fn verified_piece_count(&self) -> u64 {
        self.verified_piece_count
    }

    /// Returns the remaining unfetched piece count (`total_piece_count - verified_piece_count`).
    #[must_use]
    pub const fn remaining_piece_count(&self) -> u64 {
        self.remaining_piece_count
    }

    /// Returns the next missing piece cursor (`None` when complete, `Some(PieceIndex)` when incomplete).
    #[must_use]
    pub const fn next_missing_piece_index(&self) -> Option<PieceIndex> {
        self.next_missing_piece_index
    }
}

fn validate_refusal_detail_invariants(
    member_identifier: Option<TransportIdentifier>,
    detail: &TransportRefusalDetail,
) -> ValidateRefusalDetailInvariantsReturn {
    match detail {
        TransportRefusalDetail::ReceiptFormRefusal { mismatch } => match mismatch {
            TransportReceiptFormMismatch::InputEnvelopeForm {
                expected_form,
                actual_form,
            } => {
                if expected_form == actual_form {
                    return Err(TransportErrorValidationError::IdenticalInputEnvelopeForms {
                        form: *expected_form,
                    });
                }
            }
            TransportReceiptFormMismatch::OutputEnvelopeForm {
                expected_form,
                actual_form,
            } => {
                if expected_form == actual_form {
                    return Err(
                        TransportErrorValidationError::IdenticalOutputEnvelopeForms {
                            form: *expected_form,
                        },
                    );
                }
            }
            TransportReceiptFormMismatch::InputSlotCapability { .. }
            | TransportReceiptFormMismatch::SlotRelation { .. } => {}
        },
        TransportRefusalDetail::PieceMerkleVerificationRefusal {
            object_scope,
            commitment_scheme_id,
            ..
        } => {
            let root_scheme_id = object_scope.object_root().scheme_id();
            if root_scheme_id != *commitment_scheme_id {
                return Err(
                    TransportErrorValidationError::PieceVerificationSchemeDisagreement {
                        root_scheme_id,
                        declared_scheme_id: *commitment_scheme_id,
                    },
                );
            }
        }
        TransportRefusalDetail::ResumableTransferInterrupted { operation_kind, .. } => {
            if !operation_kind.uses_network_peers() {
                return Err(
                    TransportErrorValidationError::NonNetworkOperationCannotInterruptTransfer {
                        operation_kind: *operation_kind,
                    },
                );
            }
        }
        TransportRefusalDetail::UnselectedIdentifier { identifier } => {
            if let Some(outer_identifier) = member_identifier
                && outer_identifier != *identifier
            {
                return Err(
                    TransportErrorValidationError::ConflictingMemberIdentifierContext {
                        outer_identifier,
                        detail_identifier: *identifier,
                    },
                );
            }
        }
        TransportRefusalDetail::KeyPayloadMismatch {
            expected_fingerprint,
            actual_fingerprint,
            ..
        } => {
            if expected_fingerprint == actual_fingerprint {
                return Err(TransportErrorValidationError::IdenticalKeyPayloadFingerprints);
            }
        }
        TransportRefusalDetail::HolderScopeRefusal { .. }
        | TransportRefusalDetail::DeclarationValidation { .. }
        | TransportRefusalDetail::ReplayedFailure { .. }
        | TransportRefusalDetail::LiveLeaseConflict { .. }
        | TransportRefusalDetail::AlreadyClaimedSingleUseOutput { .. } => {}
    }
    Ok(ValidateRefusalDetailInvariantsSuccessReturn)
}

impl TransportError {
    /// Enforces refusal-detail invariants, disposition compatibility, and non-conflicting operation or idempotency-key context (`SW-01@v2`, `SW-06@v3`).
    pub fn try_new(params: TransportErrorConstructorParams) -> TransportErrorTryNewReturn {
        match &params.cause {
            TransportErrorCause::MemberSource { .. } => Ok(Self {
                disposition: params.disposition,
                operation_kind: params.operation_kind,
                idempotency_key: params.idempotency_key,
                cause: params.cause,
            }),
            TransportErrorCause::RefusalDetail {
                member_identifier,
                detail,
            } => {
                validate_refusal_detail_invariants(*member_identifier, detail)?;
                if !detail.admits_disposition(params.disposition) {
                    return Err(
                        TransportErrorValidationError::IncompatibleRefusalDisposition {
                            disposition: params.disposition,
                            default_disposition: detail.default_disposition(),
                        },
                    );
                }
                let implied_op = detail.implied_operation_kind();
                if let (Some(outer_operation_kind), Some(detail_operation_kind)) =
                    (params.operation_kind, implied_op)
                    && outer_operation_kind != detail_operation_kind
                {
                    return Err(
                        TransportErrorValidationError::ConflictingOperationKindContext {
                            outer_operation_kind,
                            detail_operation_kind,
                        },
                    );
                }
                let implied_key = detail.implied_idempotency_key();
                if let (Some(outer_key), Some(detail_key)) = (params.idempotency_key, implied_key)
                    && outer_key != detail_key
                {
                    return Err(
                        TransportErrorValidationError::ConflictingIdempotencyKeyContext {
                            outer_key: Box::new(outer_key),
                            detail_key: Box::new(detail_key),
                        },
                    );
                }
                Ok(Self {
                    disposition: params.disposition,
                    operation_kind: params.operation_kind.or(implied_op),
                    idempotency_key: params.idempotency_key.or(implied_key),
                    cause: params.cause,
                })
            }
        }
    }

    /// Returns the concrete-independent failure disposition.
    #[must_use]
    pub const fn disposition(&self) -> TransportDisposition {
        self.disposition
    }

    /// Returns the stage operation kind associated with this transport failure, if known.
    #[must_use]
    pub const fn operation_kind(&self) -> Option<TransportOperationKind> {
        self.operation_kind
    }

    /// Returns the stage idempotency key associated with this transport failure, if known.
    #[must_use]
    pub const fn idempotency_key(&self) -> Option<StageIdempotencyKey> {
        self.idempotency_key
    }

    /// Returns the selected or unselected transport member identifier associated with this failure, if any.
    #[must_use]
    pub const fn member_identifier(&self) -> Option<TransportIdentifier> {
        match &self.cause {
            TransportErrorCause::MemberSource {
                member_identifier, ..
            } => Some(*member_identifier),
            TransportErrorCause::RefusalDetail {
                member_identifier,
                detail,
            } => match &**detail {
                TransportRefusalDetail::UnselectedIdentifier { identifier } => Some(*identifier),
                TransportRefusalDetail::ReceiptFormRefusal { .. }
                | TransportRefusalDetail::HolderScopeRefusal { .. }
                | TransportRefusalDetail::DeclarationValidation { .. }
                | TransportRefusalDetail::PieceMerkleVerificationRefusal { .. }
                | TransportRefusalDetail::ResumableTransferInterrupted { .. }
                | TransportRefusalDetail::ReplayedFailure { .. }
                | TransportRefusalDetail::LiveLeaseConflict { .. }
                | TransportRefusalDetail::KeyPayloadMismatch { .. }
                | TransportRefusalDetail::AlreadyClaimedSingleUseOutput { .. } => {
                    *member_identifier
                }
            },
        }
    }

    /// Projects a borrowed view over the underlying [`TransportErrorCause`].
    #[must_use]
    pub fn cause(&self) -> TransportErrorCauseView<'_> {
        match &self.cause {
            TransportErrorCause::MemberSource {
                member_identifier,
                source,
            } => TransportErrorCauseView::MemberSource {
                member_identifier: *member_identifier,
                source: source.as_ref(),
            },
            TransportErrorCause::RefusalDetail {
                member_identifier,
                detail,
            } => TransportErrorCauseView::RefusalDetail {
                member_identifier: *member_identifier,
                detail: detail.as_ref(),
            },
        }
    }

    /// Borrows the [`TransportRefusalDetail`] when this error carries a family refusal detail.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&TransportRefusalDetail> {
        match &self.cause {
            TransportErrorCause::MemberSource { .. } => None,
            TransportErrorCause::RefusalDetail { detail, .. } => Some(&**detail),
        }
    }

    /// Borrows the opaque thread-safe adapter error when this error carries a `MemberSource`.
    #[must_use]
    pub fn member_source(&self) -> OptionalBorrowedTransportMemberError<'_> {
        match &self.cause {
            TransportErrorCause::MemberSource { source, .. } => Some(source.as_ref()),
            TransportErrorCause::RefusalDetail { .. } => None,
        }
    }

    /// Downcasts the opaque adapter error by shared reference when `E` matches the member's error type.
    #[must_use]
    pub fn downcast_member_source_ref<E: std::error::Error + 'static>(&self) -> Option<&E> {
        match &self.cause {
            TransportErrorCause::MemberSource { source, .. } => source.downcast_ref::<E>(),
            TransportErrorCause::RefusalDetail { .. } => None,
        }
    }
}

impl PartialEq for TransportError {
    fn eq(&self, other: &Self) -> bool {
        if self.disposition != other.disposition
            || self.operation_kind != other.operation_kind
            || self.idempotency_key != other.idempotency_key
        {
            return false;
        }
        match (&self.cause, &other.cause) {
            (
                TransportErrorCause::MemberSource {
                    member_identifier: left_member,
                    ..
                },
                TransportErrorCause::MemberSource {
                    member_identifier: right_member,
                    ..
                },
            ) => left_member == right_member,
            (
                TransportErrorCause::RefusalDetail {
                    member_identifier: left_member,
                    detail: left,
                },
                TransportErrorCause::RefusalDetail {
                    member_identifier: right_member,
                    detail: right,
                },
            ) => left_member == right_member && left == right,
            (
                TransportErrorCause::MemberSource { .. },
                TransportErrorCause::RefusalDetail { .. },
            )
            | (
                TransportErrorCause::RefusalDetail { .. },
                TransportErrorCause::MemberSource { .. },
            ) => false,
        }
    }
}

impl Eq for TransportError {}
