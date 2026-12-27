//! Package-internal closed identifiers, target and verified-span value types, verified piece
//! output, four-slot verification signature types, and uniquely owned [`PieceVerifierError`] for
//! [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use hashing_port::call::HashingCallDeps;
use hashing_port::declaration::{HashingOperationKind, HashingVerifiedBytesProduct};
use hashing_port::error::HashingError;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootProduct, MerkleVerifiedSliceProduct,
};
use protocol_products::piece_geometry::{PieceGeometry, PieceIndex};

use crate::declaration::RqbitTransportDeclarationError;
use crate::error::RqbitVerificationDefectKind;

/// Closed identifier naming every identifier domain in [`super`] for typed unknown-spelling and
/// invalid-wire-code refusals without raw domain-name strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum PieceVerifierIdentifierDomain {
    /// Closed [`PieceVerifierIdentifierDomain`] domain (`"domain"`, wire code `1`).
    Domain,
    /// Closed [`RqbitVerifiedObjectRole`] domain (`"object_role"`, wire code `2`).
    ObjectRole,
    /// Closed `PieceVerificationTargetKind` domain (`"target_kind"`, wire code `3`).
    TargetKind,
}

/// Two-arm boundary admission return type for [`PieceVerifierIdentifierDomain`].
pub(crate) type PieceVerifierIdentifierDomainAdmissionReturn =
    Result<PieceVerifierIdentifierDomain, PieceVerifierError>;

/// Closed identifier narrowing [`protocol_products::merkle_commitment::MerkleObjectRole`] to
/// swarm-transportable encrypted payload and sidecar roles so `Plaintext` and `ClaimSet` are
/// unrepresentable on verified outputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum RqbitVerifiedObjectRole {
    /// Swarm-transportable encrypted ciphertext object (`"ciphertext"`, wire code `1`).
    Ciphertext,
    /// Swarm-transportable independent verification sidecar object (`"sidecar"`, wire code `2`).
    Sidecar,
}

/// Two-arm boundary admission return type for [`RqbitVerifiedObjectRole`].
pub(crate) type RqbitVerifiedObjectRoleAdmissionReturn =
    Result<RqbitVerifiedObjectRole, PieceVerifierError>;

/// Closed identifier classifying `0`-byte root-leaf verification versus indexed piece verification.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum PieceVerificationTargetKind {
    /// `0`-byte `EmptyObjectRootLeaf` verification target (`"empty_leaf"`, wire code `1`).
    EmptyLeaf,
    /// Indexed piece verification target (`"indexed_piece"`, wire code `2`).
    IndexedPiece,
}

/// Two-arm boundary admission return type for [`PieceVerificationTargetKind`].
#[cfg(test)]
pub(crate) type PieceVerificationTargetKindAdmissionReturn =
    Result<PieceVerificationTargetKind, PieceVerifierError>;

/// Closed verification target selecting either a `0`-byte `EmptyObjectRootLeaf` or a specific
/// zero-based [`PieceIndex`] within a committed object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum PieceVerificationTarget {
    /// `0`-byte empty object root leaf (`piece_count() == 0`, `total_bytes() == 0`).
    EmptyObjectRootLeaf,
    /// Indexed piece within a non-empty committed object.
    IndexedPiece {
        /// Validated zero-based piece index.
        piece_index: PieceIndex,
    },
}

/// Closed verified byte span returned inside [`VerifiedPieceOutput`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum VerifiedPieceSpan {
    /// Verified `0`-byte empty object root leaf (`byte_offset == 0`, `byte_length == 0`).
    EmptyObjectRootLeaf,
    /// Verified indexed piece span covering `[byte_offset .. byte_offset + byte_length)`.
    IndexedPiece {
        /// Verified zero-based piece index.
        piece_index: PieceIndex,
        /// Verified starting byte offset within the committed object.
        byte_offset: u64,
        /// Verified occupied byte length of this piece.
        byte_length: u32,
    },
}

/// Verified piece output value object constructed solely as the authenticated output of
/// [`super::verify_transport_piece`] (or `#[cfg(test)]` builders).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedPieceOutput {
    pub(super) verified_bytes: HashingVerifiedBytesProduct,
    pub(super) verified_root: MerkleRoot,
    pub(super) object_role: RqbitVerifiedObjectRole,
    pub(super) commitment_scheme_id: CommitmentSchemeId,
    pub(super) verified_span: VerifiedPieceSpan,
}

/// Collaborator slot for [`super::verify_transport_piece`] holding the constructed
/// [`hashing_port::call`] collaborator map alone.
#[derive(Clone, Debug)]
pub(crate) struct VerifyPieceDeps {
    /// Wired `hashing-port` collaborator map dispatching `VerifySliceProof`.
    pub(crate) hashing_deps: HashingCallDeps,
}

/// Trusted parameter slot for [`super::verify_transport_piece`] carrying validated
/// [`PieceGeometry`] and the requested [`PieceVerificationTarget`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifyPieceParams {
    /// Validated manifest piece geometry governing total extent and piece-span resolution.
    pub(crate) piece_geometry: PieceGeometry,
    /// Requested `EmptyObjectRootLeaf` or indexed piece verification target.
    pub(crate) target: PieceVerificationTarget,
}

/// Payload slot for [`super::verify_transport_piece`] carrying the caller-issued
/// [`StageIdempotencyKey`], authenticated [`MerkleRootProduct`], and untrusted candidate
/// [`MerkleVerifiedSliceProduct`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifyPiecePayload {
    /// Caller-issued stage idempotency key forwarded into `hashing-port/call`.
    pub(crate) idempotency_key: StageIdempotencyKey,
    /// Authenticated expected Merkle root commitment product.
    pub(crate) expected_root: MerkleRootProduct,
    /// Untrusted candidate verified-slice proof product received from swarm peers.
    pub(crate) candidate_slice: MerkleVerifiedSliceProduct,
}

/// Direct two-arm verification return yielding [`VerifiedPieceOutput`] or [`PieceVerifierError`].
pub(crate) type VerifyPieceReturn = Result<VerifiedPieceOutput, PieceVerifierError>;

/// Standalone four-slot function-pointer signature implemented by [`super::verify_transport_piece`].
#[cfg(test)]
pub(crate) type VerifyPieceFn =
    fn(&VerifyPieceDeps, VerifyPieceParams, VerifyPiecePayload) -> VerifyPieceReturn;

/// Uniquely owned thread-safe internal verification error (`!Clone`, `!Copy`, `Send + Sync + 'static`,
/// zero `Arc` or `Rc`, zero raw secret bytes, zero `librqbit` types, zero production `Default`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PieceVerifierError {
    /// Boundary text matched no canonical spelling in `domain`.
    UnrecognizedName {
        /// Closed identifier domain rejecting `unrecognized_name`.
        domain: PieceVerifierIdentifierDomain,
        /// Unrecognized boundary text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no nonzero variant in `domain`.
    InvalidWireCode {
        /// Closed identifier domain rejecting `wire_code`.
        domain: PieceVerifierIdentifierDomain,
        /// Unrecognized or reserved zero `u8` wire code.
        wire_code: u8,
    },
    /// Wired inner `hashing-port` member declaration failed `RqbitInnerHashingSelection::accepts_hashing_member`.
    Declaration(RqbitTransportDeclarationError),
    /// Pre-dispatch or post-call role/scheme alignment, receipt framing, root/extent agreement,
    /// `EmptyObjectRootLeaf` length, or `PieceSpan` coverage refusal.
    VerificationDefect {
        /// Closed verification defect kind directly liftable into `RqbitTransportError::from_verification_defect`.
        defect: RqbitVerificationDefectKind,
        /// Offending piece index (`None` for `EmptyObjectRootLeaf`, `Some(piece_index)` for a piece).
        offending_piece_index: Option<u64>,
    },
    /// Inner `hashing-port/call` failure preserving `HashingOperationKind` and boxed [`HashingError`] unchanged.
    Hashing {
        /// Inner `hashing-port` operation that failed.
        operation: HashingOperationKind,
        /// Intact boxed [`HashingError`].
        source: Box<HashingError>,
    },
}
