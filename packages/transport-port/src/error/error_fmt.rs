//! Secret-free [`Display`] and [`std::error::Error`] implementations for [`TransportError`] and [`TransportErrorValidationError`].

use std::fmt::{Display, Formatter};

use super::interface::{
    TransportError, TransportErrorCause, TransportErrorValidationError,
    TransportReceiptFormMismatch, TransportRefusalDetail,
};

impl Display for TransportError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "transport error ({}", self.disposition.name())?;
        if let Some(op) = self.operation_kind {
            write!(f, ", operation {}", op.name())?;
        }
        if let Some(member) = self.member_identifier() {
            write!(f, ", member {}", member.name())?;
        }
        write!(f, "): ")?;
        match &self.cause {
            TransportErrorCause::MemberSource { source, .. } => write!(f, "{source}"),
            TransportErrorCause::RefusalDetail { detail, .. } => match detail.as_ref() {
                TransportRefusalDetail::ReceiptFormRefusal { mismatch } => match mismatch {
                    TransportReceiptFormMismatch::InputEnvelopeForm {
                        expected_form,
                        actual_form,
                    } => write!(
                        f,
                        "input envelope form refusal (expected {}, actual {})",
                        expected_form.operation_kind().name(),
                        actual_form.operation_kind().name()
                    ),
                    TransportReceiptFormMismatch::InputSlotCapability {
                        slot,
                        capability_field,
                    } => write!(
                        f,
                        "input slot {} capability refusal on {}",
                        slot.name(),
                        capability_field.name()
                    ),
                    TransportReceiptFormMismatch::SlotRelation { violated_relation } => write!(
                        f,
                        "input slot relation refusal ({})",
                        violated_relation.name()
                    ),
                    TransportReceiptFormMismatch::OutputEnvelopeForm {
                        expected_form,
                        actual_form,
                    } => write!(
                        f,
                        "emitted output form refusal (expected {}, actual {})",
                        expected_form.operation_kind().name(),
                        actual_form.operation_kind().name()
                    ),
                },
                TransportRefusalDetail::HolderScopeRefusal {
                    violated_field,
                    operation_kind,
                    object_kind,
                    locator_kind,
                    peer_dial_policy,
                } => {
                    let policy_name = match peer_dial_policy {
                        Some(policy) => policy.name(),
                        None => "none",
                    };
                    write!(
                        f,
                        "holder scope refusal on {} (operation {}, object {}, locator {}, policy {})",
                        violated_field.name(),
                        operation_kind.name(),
                        object_kind.name(),
                        locator_kind.name(),
                        policy_name
                    )
                }
                TransportRefusalDetail::DeclarationValidation { boundary, error } => write!(
                    f,
                    "declaration receipt validation refusal at {}: {error}",
                    boundary.name()
                ),
                TransportRefusalDetail::PieceMerkleVerificationRefusal {
                    object_scope,
                    commitment_scheme_id,
                    merkle_codec_kind,
                    swarm_codec_kind,
                    offending_piece_index,
                    reason,
                } => match offending_piece_index {
                    Some(piece_index) => write!(
                        f,
                        "streaming Merkle verification refusal ({}) on {} piece {} under {}/{}/{}",
                        reason.name(),
                        object_scope.object_kind().name(),
                        piece_index.index(),
                        commitment_scheme_id.name(),
                        merkle_codec_kind.name(),
                        swarm_codec_kind.name()
                    ),
                    None => write!(
                        f,
                        "streaming Merkle verification refusal ({}) on {} empty root leaf under {}/{}/{}",
                        reason.name(),
                        object_scope.object_kind().name(),
                        commitment_scheme_id.name(),
                        merkle_codec_kind.name(),
                        swarm_codec_kind.name()
                    ),
                },
                TransportRefusalDetail::ResumableTransferInterrupted {
                    operation_kind,
                    object_scope,
                    locator_kind,
                    reason,
                    progress,
                } => write!(
                    f,
                    "resumable transfer interrupted ({}) during {} on {} via {} ({}/{} pieces verified, {} remaining)",
                    reason.name(),
                    operation_kind.name(),
                    object_scope.object_kind().name(),
                    locator_kind.name(),
                    progress.verified_piece_count(),
                    progress.total_piece_count(),
                    progress.remaining_piece_count()
                ),
                TransportRefusalDetail::UnselectedIdentifier { identifier } => write!(
                    f,
                    "unselected transport member identifier {}",
                    identifier.name()
                ),
                TransportRefusalDetail::ReplayedFailure { outcome, .. } => write!(
                    f,
                    "replayed settled failure ({}, token {})",
                    outcome.record_version().name(),
                    outcome.fencing_token().sequence()
                ),
                TransportRefusalDetail::LiveLeaseConflict {
                    active_fencing_token,
                    ..
                } => write!(
                    f,
                    "live in-flight lease conflict under active fencing token {}",
                    active_fencing_token.sequence()
                ),
                TransportRefusalDetail::KeyPayloadMismatch { .. } => {
                    write!(
                        f,
                        "stage idempotency key reused with mismatched payload fingerprint"
                    )
                }
                TransportRefusalDetail::AlreadyClaimedSingleUseOutput { .. } => {
                    write!(
                        f,
                        "repeat claim against already-claimed single-use output slot"
                    )
                }
            },
        }
    }
}

impl std::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.cause {
            TransportErrorCause::MemberSource { source, .. } => Some(source.as_ref()),
            TransportErrorCause::RefusalDetail { detail, .. } => match detail.as_ref() {
                TransportRefusalDetail::DeclarationValidation { error, .. } => Some(error),
                TransportRefusalDetail::ReceiptFormRefusal { .. }
                | TransportRefusalDetail::HolderScopeRefusal { .. }
                | TransportRefusalDetail::PieceMerkleVerificationRefusal { .. }
                | TransportRefusalDetail::ResumableTransferInterrupted { .. }
                | TransportRefusalDetail::UnselectedIdentifier { .. }
                | TransportRefusalDetail::ReplayedFailure { .. }
                | TransportRefusalDetail::LiveLeaseConflict { .. }
                | TransportRefusalDetail::KeyPayloadMismatch { .. }
                | TransportRefusalDetail::AlreadyClaimedSingleUseOutput { .. } => None,
            },
        }
    }
}

impl Display for TransportErrorValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling ({} bytes)",
                domain.name(),
                unrecognized_name.len()
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unrecognized {} wire code {wire_code}", domain.name())
            }
            Self::VerifiedPieceCountExceedsTotal {
                verified_piece_count,
                total_piece_count,
            } => write!(
                f,
                "verified piece count {verified_piece_count} exceeds total piece count {total_piece_count}"
            ),
            Self::UnexpectedMissingPieceWhenComplete {
                next_missing_piece_index,
                total_piece_count,
            } => write!(
                f,
                "unexpected next_missing_piece_index {} on completed window of {total_piece_count} pieces",
                next_missing_piece_index.index()
            ),
            Self::MissingNextPieceIndexForIncompleteWindow {
                verified_piece_count,
                total_piece_count,
            } => write!(
                f,
                "missing next_missing_piece_index for incomplete window ({verified_piece_count}/{total_piece_count} pieces verified)"
            ),
            Self::NextMissingPieceIndexOutOfRange {
                next_missing_piece_index,
                total_piece_count,
            } => write!(
                f,
                "next_missing_piece_index {} is out of range for total piece count {total_piece_count}",
                next_missing_piece_index.index()
            ),
            Self::IdenticalInputEnvelopeForms { form } => write!(
                f,
                "input envelope form refusal carried identical expected and actual form for {}",
                form.operation_kind().name()
            ),
            Self::IdenticalOutputEnvelopeForms { form } => write!(
                f,
                "output envelope form refusal carried identical expected and actual form for {}",
                form.operation_kind().name()
            ),
            Self::PieceVerificationSchemeDisagreement {
                root_scheme_id,
                declared_scheme_id,
            } => write!(
                f,
                "piece verification scheme disagreement (object root {}, declared {})",
                root_scheme_id.name(),
                declared_scheme_id.name()
            ),
            Self::NonNetworkOperationCannotInterruptTransfer { operation_kind } => write!(
                f,
                "non-network operation {} cannot raise ResumableTransferInterrupted",
                operation_kind.name()
            ),
            Self::ConflictingMemberIdentifierContext {
                outer_identifier,
                detail_identifier,
            } => write!(
                f,
                "outer member_identifier {} conflicted with UnselectedIdentifier {}",
                outer_identifier.name(),
                detail_identifier.name()
            ),
            Self::ReplayedFailureCarriesOutputProducts => write!(
                f,
                "ReplayedFailure outcome envelope must carry ObservedSettlement rather than OutputProducts"
            ),
            Self::IdenticalKeyPayloadFingerprints => write!(
                f,
                "KeyPayloadMismatch carried identical expected and actual input fingerprints"
            ),
            Self::IncompatibleRefusalDisposition {
                disposition,
                default_disposition,
            } => write!(
                f,
                "disposition {} is incompatible with refusal detail (default {})",
                disposition.name(),
                default_disposition.name()
            ),
            Self::ConflictingOperationKindContext {
                outer_operation_kind,
                detail_operation_kind,
            } => write!(
                f,
                "outer operation_kind {} conflicted with detail operation_kind {}",
                outer_operation_kind.name(),
                detail_operation_kind.name()
            ),
            Self::ConflictingIdempotencyKeyContext { .. } => write!(
                f,
                "outer idempotency_key conflicted with detail idempotency_key"
            ),
        }
    }
}

impl std::error::Error for TransportErrorValidationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::VerifiedPieceCountExceedsTotal { .. }
            | Self::UnexpectedMissingPieceWhenComplete { .. }
            | Self::MissingNextPieceIndexForIncompleteWindow { .. }
            | Self::NextMissingPieceIndexOutOfRange { .. }
            | Self::IdenticalInputEnvelopeForms { .. }
            | Self::IdenticalOutputEnvelopeForms { .. }
            | Self::PieceVerificationSchemeDisagreement { .. }
            | Self::NonNetworkOperationCannotInterruptTransfer { .. }
            | Self::ConflictingMemberIdentifierContext { .. }
            | Self::ReplayedFailureCarriesOutputProducts
            | Self::IdenticalKeyPayloadFingerprints
            | Self::IncompatibleRefusalDisposition { .. }
            | Self::ConflictingOperationKindContext { .. }
            | Self::ConflictingIdempotencyKeyContext { .. } => None,
        }
    }
}
