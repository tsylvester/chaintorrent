//! Reusable `test-support` builders for [`super`].

use super::interface_descriptors::{CtMerkleHashingErrorParams, CtMerkleSingleUseRecovery};

/// Optional field overrides for [`build_ct_merkle_hashing_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CtMerkleHashingErrorParamsOverrides {
    /// Optional replacement move-only [`CtMerkleSingleUseRecovery`] (defaults to
    /// [`CtMerkleSingleUseRecovery::Empty`]).
    pub recovery: Option<CtMerkleSingleUseRecovery>,
}

/// Builds a valid move-only [`CtMerkleHashingErrorParams`] defaulting `recovery` to
/// [`CtMerkleSingleUseRecovery::Empty`].
#[must_use]
pub fn build_ct_merkle_hashing_error_params(
    overrides: CtMerkleHashingErrorParamsOverrides,
) -> CtMerkleHashingErrorParams {
    CtMerkleHashingErrorParams {
        recovery: overrides
            .recovery
            .unwrap_or(CtMerkleSingleUseRecovery::Empty),
    }
}
