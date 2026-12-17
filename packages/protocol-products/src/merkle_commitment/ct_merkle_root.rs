//! Boundary validation, projections, infallible widening, and consuming narrowing for [`CtMerkle512Root`] and
//! [`MerkleRootNarrowing`].

use super::interface::{
    CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParams,
    CtMerkle512RootTryNewReturn, MERKLE_ROOT_BYTE_LENGTH, MerkleCommitmentError, MerkleRoot,
    MerkleRootNarrowing,
};

impl CtMerkle512Root {
    /// Validates canonical non-zero `64`-byte `CT-MERKLE-512-4K-V1` commitment bytes to construct a
    /// [`CtMerkle512Root`].
    pub fn try_new(params: CtMerkle512RootConstructorParams) -> CtMerkle512RootTryNewReturn {
        if params.bytes == [0_u8; MERKLE_ROOT_BYTE_LENGTH] {
            return Err(MerkleCommitmentError::AllZeroMerkleRoot {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            });
        }
        Ok(Self {
            bytes: params.bytes,
        })
    }

    /// Returns [`CommitmentSchemeId::CtMerkle512_4kV1`].
    #[must_use]
    pub const fn scheme_id(&self) -> CommitmentSchemeId {
        CommitmentSchemeId::CtMerkle512_4kV1
    }

    /// Borrows the canonical `64`-byte `CT-MERKLE-512-4K-V1` root buffer.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; MERKLE_ROOT_BYTE_LENGTH] {
        &self.bytes
    }

    /// Copies the canonical `64`-byte `CT-MERKLE-512-4K-V1` root buffer by value.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; MERKLE_ROOT_BYTE_LENGTH] {
        self.bytes
    }

    /// Widens this narrowed `CT-MERKLE-512-4K-V1` root infallibly into [`MerkleRoot`] with zero runtime checks.
    #[must_use]
    pub const fn into_merkle_root(self) -> MerkleRoot {
        MerkleRoot {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            bytes: self.bytes,
        }
    }
}

impl MerkleRoot {
    /// Consumes this validated [`MerkleRoot`] and partitions it into [`MerkleRootNarrowing`] via one exhaustive
    /// `match` on `self.scheme_id` without checking any field again.
    #[must_use]
    pub const fn into_narrowing(self) -> MerkleRootNarrowing {
        match self.scheme_id {
            CommitmentSchemeId::CtMerkle512_4kV1 => {
                MerkleRootNarrowing::CtMerkle512_4kV1(CtMerkle512Root { bytes: self.bytes })
            }
            CommitmentSchemeId::Blake3Bao1k => MerkleRootNarrowing::Blake3Bao1k(self),
        }
    }
}
