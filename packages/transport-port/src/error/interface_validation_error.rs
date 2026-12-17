//! Secret-free, uniquely owned, thread-safe [`TransportErrorValidationError`] enum for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::piece_geometry::PieceIndex;

use crate::declaration::{
    TransportIdentifier, TransportOperationKind, TransportTransferEnvelopeForm,
    TransportVerifiedOutputForm,
};

use super::interface::{TransportDisposition, TransportErrorDomain};

/// Secret-free, uniquely owned, thread-safe validation error for [`super`] identifiers, progress windows, and [`super::TransportError::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportErrorValidationError {
    /// Boundary text matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed error identifier domain scanned.
        domain: TransportErrorDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary wire code matched no closed variant in `domain` (including `0_u8`).
    UnknownWireCode {
        /// Closed error identifier domain scanned.
        domain: TransportErrorDomain,
        /// Rejected wire code byte.
        wire_code: u8,
    },
    /// `verified_piece_count` exceeded `total_piece_count` on [`super::TransportResumableWindowProgress::try_new`].
    VerifiedPieceCountExceedsTotal {
        /// Rejected verified piece count.
        verified_piece_count: u64,
        /// Declared total piece count.
        total_piece_count: u64,
    },
    /// `next_missing_piece_index` was `Some(_)` when `verified_piece_count == total_piece_count`.
    UnexpectedMissingPieceWhenComplete {
        /// Unexpected missing-piece cursor supplied on a complete window.
        next_missing_piece_index: PieceIndex,
        /// Declared total piece count.
        total_piece_count: u64,
    },
    /// `next_missing_piece_index` was `None` while `verified_piece_count < total_piece_count`.
    MissingNextPieceIndexForIncompleteWindow {
        /// Completed verified piece count.
        verified_piece_count: u64,
        /// Declared total piece count.
        total_piece_count: u64,
    },
    /// `next_missing_piece_index.index()` was `>= total_piece_count` on an incomplete window.
    NextMissingPieceIndexOutOfRange {
        /// Out-of-bounds missing-piece cursor.
        next_missing_piece_index: PieceIndex,
        /// Declared total piece count.
        total_piece_count: u64,
    },
    /// `InputEnvelopeForm` carried `expected_form == actual_form`.
    IdenticalInputEnvelopeForms {
        /// Duplicated [`TransportTransferEnvelopeForm`].
        form: TransportTransferEnvelopeForm,
    },
    /// `OutputEnvelopeForm` carried `expected_form == actual_form`.
    IdenticalOutputEnvelopeForms {
        /// Duplicated [`TransportVerifiedOutputForm`].
        form: TransportVerifiedOutputForm,
    },
    /// `PieceMerkleVerificationRefusal` declared `commitment_scheme_id` disagreeing with `object_scope.object_root().scheme_id()`.
    PieceVerificationSchemeDisagreement {
        /// Commitment scheme carried by `object_scope.object_root()`.
        root_scheme_id: CommitmentSchemeId,
        /// Contradictory declared `commitment_scheme_id`.
        declared_scheme_id: CommitmentSchemeId,
    },
    /// `ResumableTransferInterrupted` named a non-network operation (`!operation_kind.uses_network_peers()`).
    NonNetworkOperationCannotInterruptTransfer {
        /// Non-network operation kind (`TranslateRootToLocator`).
        operation_kind: TransportOperationKind,
    },
    /// `UnselectedIdentifier` disagreed with an explicit outer `member_identifier`.
    ConflictingMemberIdentifierContext {
        /// Outer `member_identifier` supplied on `RefusalDetail`.
        outer_identifier: TransportIdentifier,
        /// Inner `identifier` carried by `UnselectedIdentifier`.
        detail_identifier: TransportIdentifier,
    },
    /// `KeyPayloadMismatch` carried `expected_fingerprint == actual_fingerprint`.
    IdenticalKeyPayloadFingerprints,
    /// `params.disposition` is not admitted by `detail.admits_disposition(params.disposition)`.
    IncompatibleRefusalDisposition {
        /// Rejected outer disposition.
        disposition: TransportDisposition,
        /// Canonical default disposition of `detail`.
        default_disposition: TransportDisposition,
    },
    /// Explicit outer `params.operation_kind` disagreed with `detail.implied_operation_kind()`.
    ConflictingOperationKindContext {
        /// Explicit outer operation kind.
        outer_operation_kind: TransportOperationKind,
        /// Operation kind implied by `detail`.
        detail_operation_kind: TransportOperationKind,
    },
    /// Explicit outer `params.idempotency_key` disagreed with `detail.implied_idempotency_key()`.
    ConflictingIdempotencyKeyContext {
        /// Explicit outer stage idempotency key.
        outer_key: Box<StageIdempotencyKey>,
        /// Stage idempotency key implied by `detail`.
        detail_key: Box<StageIdempotencyKey>,
    },
}
