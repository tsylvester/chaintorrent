//! Narrowed `CommitmentSchemeId::CtMerkle512_4kV1` root commitment value type, constructor parameters, return alias,
//! and consuming [`MerkleRoot`] narrowing sum for [`super`].

use super::interface::{MERKLE_ROOT_BYTE_LENGTH, MerkleCommitmentError, MerkleRoot};

/// Constructor input for [`CtMerkle512Root::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CtMerkle512RootConstructorParams {
    /// Fixed `64`-byte non-zero canonical `CT-MERKLE-512-4K-V1` root buffer.
    pub bytes: [u8; MERKLE_ROOT_BYTE_LENGTH],
}

/// Narrowed non-zero `64`-byte [`super::CommitmentSchemeId::CtMerkle512_4kV1`] Merkle commitment value object.
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v4, XA-01@v4, BRANCH-CT-MERKLE-512-ROOT-ALL-ZERO-REFUSED, BRANCH-CT-MERKLE-512-ROOT-VALID-AND-WIDENING
/// // Contract: CtMerkle512Root::try_new refuses all-zero 64-byte commitments and seals non-zero 64-byte commitments with deterministic projections and infallible widening to MerkleRoot.
/// // Arrange: all-zero 64-byte buffer and non-zero 64-byte buffer [0x4B_u8; 64].
/// // Act: evaluate CtMerkle512Root::try_new on both buffers, inspect scheme_id, as_bytes, and to_bytes, and widen via into_merkle_root.
/// // Assert: all-zero refuses with AllZeroMerkleRoot (CtMerkle512_4kV1) and non-zero projects CtMerkle512_4kV1, &ct_bytes, ct_bytes, and matching widened MerkleRoot.
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParams,
///     MERKLE_ROOT_BYTE_LENGTH, MerkleCommitmentError,
/// };
///
/// // Arrange
/// let zero_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
/// let ct_bytes = [0x4B_u8; MERKLE_ROOT_BYTE_LENGTH];
///
/// // Act
/// let zero_outcome = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
///     bytes: zero_bytes,
/// });
/// let ct_root = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams { bytes: ct_bytes })?;
/// let widened = ct_root.into_merkle_root();
///
/// // Assert
/// assert_eq!(
///     zero_outcome,
///     Err(MerkleCommitmentError::AllZeroMerkleRoot {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     })
/// );
/// assert_eq!(ct_root.scheme_id(), CommitmentSchemeId::CtMerkle512_4kV1);
/// assert_eq!(ct_root.as_bytes(), &ct_bytes);
/// assert_eq!(ct_root.to_bytes(), ct_bytes);
/// assert_eq!(widened.scheme_id(), CommitmentSchemeId::CtMerkle512_4kV1);
/// assert_eq!(widened.to_bytes(), ct_bytes);
/// # Ok::<(), MerkleCommitmentError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CtMerkle512Root {
    pub(super) bytes: [u8; MERKLE_ROOT_BYTE_LENGTH],
}

/// Closed consuming root-narrowing sum partitioning a validated [`MerkleRoot`] by commitment scheme without fallible
/// re-validation.
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v4, XA-01@v4, BRANCH-MERKLE-ROOT-NARROW-CT-MERKLE-512, BRANCH-MERKLE-ROOT-NARROW-BLAKE3-BAO
/// // Contract: MerkleRoot::into_narrowing partitions validated CtMerkle512_4kV1 and Blake3Bao1k roots into MerkleRootNarrowing without fallible re-validation.
/// // Arrange: validated CtMerkle512_4kV1 MerkleRoot and zero-right-padded Blake3Bao1k MerkleRoot.
/// // Act: consume both MerkleRoot instances via MerkleRoot::into_narrowing.
/// // Assert: CtMerkle512_4kV1 yields MerkleRootNarrowing::CtMerkle512_4kV1 preserving bytes and Blake3Bao1k yields MerkleRootNarrowing::Blake3Bao1k unchanged.
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCommitmentError, MerkleRoot,
///     MerkleRootConstructorParams, MerkleRootNarrowing,
/// };
///
/// // Arrange
/// let ct_bytes = [0x6E_u8; MERKLE_ROOT_BYTE_LENGTH];
/// let mut bao_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
/// bao_bytes[..32].copy_from_slice(&[0x93_u8; 32]);
/// let ct_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: ct_bytes,
/// })?;
/// let bao_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::Blake3Bao1k,
///     bytes: bao_bytes,
/// })?;
///
/// // Act
/// let narrowed_ct = ct_root.into_narrowing();
/// let narrowed_bao = bao_root.into_narrowing();
///
/// // Assert
/// match narrowed_ct {
///     MerkleRootNarrowing::CtMerkle512_4kV1(ct_only) => {
///         assert_eq!(ct_only.scheme_id(), CommitmentSchemeId::CtMerkle512_4kV1);
///         assert_eq!(ct_only.to_bytes(), ct_bytes);
///     }
///     MerkleRootNarrowing::Blake3Bao1k(_) => {
///         return Err(MerkleCommitmentError::ViewDoesNotMatchForm);
///     }
/// }
/// assert_eq!(narrowed_bao, MerkleRootNarrowing::Blake3Bao1k(bao_root));
/// # Ok::<(), MerkleCommitmentError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MerkleRootNarrowing {
    /// Narrowed validated `64`-byte [`CtMerkle512Root`] under [`super::CommitmentSchemeId::CtMerkle512_4kV1`].
    CtMerkle512_4kV1(CtMerkle512Root),
    /// Unchanged validated [`MerkleRoot`] under [`super::CommitmentSchemeId::Blake3Bao1k`].
    Blake3Bao1k(MerkleRoot),
}

/// Two-arm outcome returned by [`CtMerkle512Root::try_new`].
pub type CtMerkle512RootTryNewReturn = Result<CtMerkle512Root, MerkleCommitmentError>;
