//! Closed-set identifier projections and boundary admissions, value-object accessors, and
//! [`PieceVerifierError`] inspection, `Display`, and `std::error::Error` implementations for
//! [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

#[cfg(test)]
use hashing_port::declaration::HashingVerifiedBytesProduct;
#[cfg(test)]
use hashing_port::error::HashingError;
#[cfg(test)]
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleObjectRole, MerkleRoot};

#[cfg(test)]
use crate::declaration::RqbitTransportDeclarationError;
#[cfg(test)]
use crate::error::RqbitVerificationDefectKind;

use super::interface::{
    PieceVerificationTarget, PieceVerifierError, PieceVerifierIdentifierDomain,
    PieceVerifierIdentifierDomainAdmissionReturn, RqbitVerifiedObjectRole,
    RqbitVerifiedObjectRoleAdmissionReturn,
};
#[cfg(test)]
use super::interface::{
    PieceVerificationTargetKind, PieceVerificationTargetKindAdmissionReturn, VerifiedPieceOutput,
    VerifiedPieceSpan,
};

impl PieceVerifierIdentifierDomain {
    /// Complete closed domain set in declaration and strictly ascending nonzero wire-code order.
    pub(crate) const ALL: [Self; 3] = [Self::Domain, Self::ObjectRole, Self::TargetKind];

    /// Canonical lowercase snake-case identifier spelling.
    #[must_use]
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::ObjectRole => "object_role",
            Self::TargetKind => "target_kind",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`; `0_u8` reserved outside `ALL`).
    #[must_use]
    pub(crate) const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::ObjectRole => 2_u8,
            Self::TargetKind => 3_u8,
        }
    }

    /// Admits boundary text into [`PieceVerifierIdentifierDomain`] failing closed on unknown names.
    pub(crate) fn try_from_name(name: &str) -> PieceVerifierIdentifierDomainAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(PieceVerifierError::UnrecognizedName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` wire code into [`PieceVerifierIdentifierDomain`] failing closed on
    /// `0_u8` or out-of-range codes.
    pub(crate) fn try_from_wire_code(
        wire_code: u8,
    ) -> PieceVerifierIdentifierDomainAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(PieceVerifierError::InvalidWireCode {
            domain: Self::Domain,
            wire_code,
        })
    }
}

impl TryFrom<&str> for PieceVerifierIdentifierDomain {
    type Error = PieceVerifierError;

    fn try_from(value: &str) -> PieceVerifierIdentifierDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PieceVerifierIdentifierDomain {
    type Error = PieceVerifierError;

    fn try_from(value: u8) -> PieceVerifierIdentifierDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl RqbitVerifiedObjectRole {
    /// Complete closed swarm-transportable object-role set in declaration and strictly ascending
    /// nonzero wire-code order.
    pub(crate) const ALL: [Self; 2] = [Self::Ciphertext, Self::Sidecar];

    /// Canonical lowercase snake-case identifier spelling.
    #[must_use]
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Ciphertext => "ciphertext",
            Self::Sidecar => "sidecar",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`; `0_u8` reserved outside `ALL`).
    #[must_use]
    pub(crate) const fn wire_code(self) -> u8 {
        match self {
            Self::Ciphertext => 1_u8,
            Self::Sidecar => 2_u8,
        }
    }

    /// Projects this swarm-transportable role onto [`MerkleObjectRole`].
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn into_merkle_object_role(self) -> MerkleObjectRole {
        match self {
            Self::Ciphertext => MerkleObjectRole::Ciphertext,
            Self::Sidecar => MerkleObjectRole::Sidecar,
        }
    }

    /// Admits boundary text into [`RqbitVerifiedObjectRole`] failing closed on unknown names.
    pub(crate) fn try_from_name(name: &str) -> RqbitVerifiedObjectRoleAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(PieceVerifierError::UnrecognizedName {
            domain: PieceVerifierIdentifierDomain::ObjectRole,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` wire code into [`RqbitVerifiedObjectRole`] failing closed on `0_u8`
    /// or out-of-range codes.
    pub(crate) fn try_from_wire_code(wire_code: u8) -> RqbitVerifiedObjectRoleAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(PieceVerifierError::InvalidWireCode {
            domain: PieceVerifierIdentifierDomain::ObjectRole,
            wire_code,
        })
    }
}

impl TryFrom<&str> for RqbitVerifiedObjectRole {
    type Error = PieceVerifierError;

    fn try_from(value: &str) -> RqbitVerifiedObjectRoleAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for RqbitVerifiedObjectRole {
    type Error = PieceVerifierError;

    fn try_from(value: u8) -> RqbitVerifiedObjectRoleAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

#[cfg(test)]
impl PieceVerificationTargetKind {
    /// Complete closed target-kind set in declaration and strictly ascending nonzero wire-code
    /// order.
    pub(crate) const ALL: [Self; 2] = [Self::EmptyLeaf, Self::IndexedPiece];

    /// Canonical lowercase snake-case identifier spelling.
    #[must_use]
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::EmptyLeaf => "empty_leaf",
            Self::IndexedPiece => "indexed_piece",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`; `0_u8` reserved outside `ALL`).
    #[must_use]
    pub(crate) const fn wire_code(self) -> u8 {
        match self {
            Self::EmptyLeaf => 1_u8,
            Self::IndexedPiece => 2_u8,
        }
    }

    /// Admits boundary text into [`PieceVerificationTargetKind`] failing closed on unknown names.
    pub(crate) fn try_from_name(name: &str) -> PieceVerificationTargetKindAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(PieceVerifierError::UnrecognizedName {
            domain: PieceVerifierIdentifierDomain::TargetKind,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero `u8` wire code into [`PieceVerificationTargetKind`] failing closed on
    /// `0_u8` or out-of-range codes.
    pub(crate) fn try_from_wire_code(wire_code: u8) -> PieceVerificationTargetKindAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(PieceVerifierError::InvalidWireCode {
            domain: PieceVerifierIdentifierDomain::TargetKind,
            wire_code,
        })
    }
}

#[cfg(test)]
impl TryFrom<&str> for PieceVerificationTargetKind {
    type Error = PieceVerifierError;

    fn try_from(value: &str) -> PieceVerificationTargetKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

#[cfg(test)]
impl TryFrom<u8> for PieceVerificationTargetKind {
    type Error = PieceVerifierError;

    fn try_from(value: u8) -> PieceVerificationTargetKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PieceVerificationTarget {
    /// Returns the closed target-kind classification for this verification target.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn kind(&self) -> PieceVerificationTargetKind {
        match self {
            Self::EmptyObjectRootLeaf => PieceVerificationTargetKind::EmptyLeaf,
            Self::IndexedPiece { .. } => PieceVerificationTargetKind::IndexedPiece,
        }
    }

    /// Returns `None` for `EmptyObjectRootLeaf` or `Some(piece_index.index())` for `IndexedPiece`.
    #[must_use]
    pub(crate) const fn offending_piece_index(&self) -> Option<u64> {
        match self {
            Self::EmptyObjectRootLeaf => None,
            Self::IndexedPiece { piece_index } => Some(piece_index.index()),
        }
    }
}

#[cfg(test)]
impl VerifiedPieceSpan {
    /// Returns the closed target-kind classification for this verified span.
    #[must_use]
    pub(crate) const fn kind(&self) -> PieceVerificationTargetKind {
        match self {
            Self::EmptyObjectRootLeaf => PieceVerificationTargetKind::EmptyLeaf,
            Self::IndexedPiece { .. } => PieceVerificationTargetKind::IndexedPiece,
        }
    }

    /// Returns the verified starting byte offset (`0` for `EmptyObjectRootLeaf`).
    #[must_use]
    pub(crate) const fn byte_offset(&self) -> u64 {
        match self {
            Self::EmptyObjectRootLeaf => 0_u64,
            Self::IndexedPiece { byte_offset, .. } => *byte_offset,
        }
    }

    /// Returns the verified occupied byte length (`0` for `EmptyObjectRootLeaf`).
    #[must_use]
    pub(crate) const fn byte_length(&self) -> u32 {
        match self {
            Self::EmptyObjectRootLeaf => 0_u32,
            Self::IndexedPiece { byte_length, .. } => *byte_length,
        }
    }
}

#[cfg(test)]
impl VerifiedPieceOutput {
    /// Borrows the verified slice-bytes product emitted by `hashing-port/call`.
    #[must_use]
    pub(crate) fn verified_bytes(&self) -> &HashingVerifiedBytesProduct {
        &self.verified_bytes
    }

    /// Consumes `self` and returns the verified slice-bytes product without cloning.
    #[must_use]
    pub(crate) fn into_verified_bytes(self) -> HashingVerifiedBytesProduct {
        self.verified_bytes
    }

    /// Returns the authenticated `bytes64` [`MerkleRoot`] verified against the candidate slice.
    #[must_use]
    pub(crate) const fn verified_root(&self) -> MerkleRoot {
        self.verified_root
    }

    /// Returns the verified swarm-transportable object role (`Ciphertext` or `Sidecar`).
    #[must_use]
    pub(crate) const fn object_role(&self) -> RqbitVerifiedObjectRole {
        self.object_role
    }

    /// Returns the verified [`CommitmentSchemeId`].
    #[must_use]
    pub(crate) const fn commitment_scheme_id(&self) -> CommitmentSchemeId {
        self.commitment_scheme_id
    }

    /// Returns the verified byte span (`EmptyObjectRootLeaf` or `IndexedPiece`).
    #[must_use]
    pub(crate) const fn verified_span(&self) -> VerifiedPieceSpan {
        self.verified_span
    }
}

#[cfg(test)]
impl PieceVerifierError {
    /// Borrows the preserved [`RqbitTransportDeclarationError`] when `self` is `Declaration`.
    #[must_use]
    pub(crate) const fn declaration_error(&self) -> Option<&RqbitTransportDeclarationError> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::UnrecognizedName { .. }
            | Self::InvalidWireCode { .. }
            | Self::VerificationDefect { .. }
            | Self::Hashing { .. } => None,
        }
    }

    /// Returns the closed [`RqbitVerificationDefectKind`] when `self` is `VerificationDefect`.
    #[must_use]
    pub(crate) const fn verification_defect(&self) -> Option<RqbitVerificationDefectKind> {
        match self {
            Self::VerificationDefect { defect, .. } => Some(*defect),
            Self::UnrecognizedName { .. }
            | Self::InvalidWireCode { .. }
            | Self::Declaration(_)
            | Self::Hashing { .. } => None,
        }
    }

    /// Returns the optional offending piece index when `self` is `VerificationDefect`.
    #[must_use]
    pub(crate) const fn offending_piece_index(&self) -> Option<u64> {
        match self {
            Self::VerificationDefect {
                offending_piece_index,
                ..
            } => *offending_piece_index,
            Self::UnrecognizedName { .. }
            | Self::InvalidWireCode { .. }
            | Self::Declaration(_)
            | Self::Hashing { .. } => None,
        }
    }

    /// Borrows the intact [`HashingError`] when `self` is `Hashing`.
    #[must_use]
    pub(crate) fn hashing_error(&self) -> Option<&HashingError> {
        match self {
            Self::Hashing { source, .. } => Some(source.as_ref()),
            Self::UnrecognizedName { .. }
            | Self::InvalidWireCode { .. }
            | Self::Declaration(_)
            | Self::VerificationDefect { .. } => None,
        }
    }
}

impl Display for PieceVerifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnrecognizedName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized piece_verifier identifier name in domain {}: {}",
                domain.name(),
                unrecognized_name
            ),
            Self::InvalidWireCode { domain, wire_code } => write!(
                f,
                "invalid piece_verifier wire code {} in domain {}",
                wire_code,
                domain.name()
            ),
            Self::Declaration(err) => write!(f, "inner hashing declaration refused: {err}"),
            Self::VerificationDefect {
                defect,
                offending_piece_index: Some(piece_index),
            } => write!(
                f,
                "piece verification defect {} at piece_index {}",
                defect.name(),
                piece_index
            ),
            Self::VerificationDefect {
                defect,
                offending_piece_index: None,
            } => write!(
                f,
                "piece verification defect {} on empty_object_root_leaf",
                defect.name()
            ),
            Self::Hashing { operation, source } => write!(
                f,
                "inner hashing call {} failed: {}",
                operation.name(),
                source
            ),
        }
    }
}

impl Error for PieceVerifierError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::Hashing { source, .. } => Some(source.as_ref()),
            Self::UnrecognizedName { .. }
            | Self::InvalidWireCode { .. }
            | Self::VerificationDefect { .. } => None,
        }
    }
}
