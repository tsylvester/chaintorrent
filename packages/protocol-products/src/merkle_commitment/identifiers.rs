//! Closed commitment-scheme, disclosure-mode, codec-kind, and object-role projections and overflow-free Bao
//! binary-tree geometry calculators.

use canonical_codec::field_frame::MERKLE_U64LE_BYTES;

use super::interface::{
    BLAKE3_BAO_1K_LEAF_BYTES, BLAKE3_BAO_CHAINING_VALUE_BYTES, BLAKE3_BAO_PARENT_NODE_BYTES,
    CT_MERKLE_512_4K_LEAF_BYTES, CT_MERKLE_512_CHAINING_VALUE_BYTES,
    CT_MERKLE_512_PARENT_NODE_BYTES, CommitmentSchemeId, CommitmentSchemeIdAdmitReturn,
    LeafGeometryParams, MAX_CHALLENGE_PATH_BYTES, MAX_OUTBOARD_PAYLOAD_BYTES,
    MAX_SLICE_PROOF_BYTES, MerkleCodecKind, MerkleCodecKindAdmitReturn,
    MerkleCommitmentEncodingVersion, MerkleCommitmentEncodingVersionAdmitReturn,
    MerkleCommitmentError, MerkleObjectRole, PlaintextRootDisclosureMode,
    PlaintextRootDisclosureModeAdmitReturn, SliceGeometryParams,
};

fn count_spanned_bao_parent_nodes(sub_leaves: u64, rel_first: u64, rel_last: u64) -> Option<u64> {
    if sub_leaves <= 1 {
        return Some(0);
    }
    if rel_first == 0 && rel_last.checked_add(1) == Some(sub_leaves) {
        return sub_leaves.checked_sub(1);
    }
    let shift = 63_u32.checked_sub(sub_leaves.checked_sub(1)?.leading_zeros())?;
    let left_leaves = 1_u64.checked_shl(shift)?;
    let mut total: u64 = 1;
    if rel_first < left_leaves {
        let left_end = rel_last.min(left_leaves.checked_sub(1)?);
        total = total.checked_add(count_spanned_bao_parent_nodes(
            left_leaves,
            rel_first,
            left_end,
        )?)?;
    }
    if rel_last >= left_leaves {
        let right_leaves = sub_leaves.checked_sub(left_leaves)?;
        let right_start = if rel_first >= left_leaves {
            rel_first.checked_sub(left_leaves)?
        } else {
            0
        };
        let right_end = rel_last.checked_sub(left_leaves)?;
        total = total.checked_add(count_spanned_bao_parent_nodes(
            right_leaves,
            right_start,
            right_end,
        )?)?;
    }
    Some(total)
}

impl CommitmentSchemeId {
    /// Complete ordered list of all closed [`CommitmentSchemeId`] variants.
    pub const ALL: [Self; 2] = [Self::CtMerkle512_4kV1, Self::Blake3Bao1k];

    /// Returns the total canonical snake-case spelling for this commitment scheme.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CtMerkle512_4kV1 => "ct_merkle_512_4k_v1",
            Self::Blake3Bao1k => "blake3_bao_1k",
        }
    }

    /// Admits boundary text into its owning [`CommitmentSchemeId`] by comparing against [`Self::ALL`].
    pub fn try_from_name(name: &str) -> CommitmentSchemeIdAdmitReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(MerkleCommitmentError::UnknownCommitmentSchemeName {
            unrecognized_name: name.to_owned(),
        })
    }

    /// Returns the distinct nonzero `u8` wire code for this commitment scheme.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CtMerkle512_4kV1 => 1_u8,
            Self::Blake3Bao1k => 2_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CommitmentSchemeId`] by comparing against [`Self::ALL`].
    pub fn try_from_wire_code(wire_code: u8) -> CommitmentSchemeIdAdmitReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(MerkleCommitmentError::UnknownCommitmentSchemeWireCode {
            unrecognized_wire_code: wire_code,
        })
    }

    /// Returns the fixed leaf chunk byte width (`4_096` or `1_024`) for this commitment scheme.
    #[must_use]
    pub const fn leaf_byte_length(self) -> usize {
        match self {
            Self::CtMerkle512_4kV1 => CT_MERKLE_512_4K_LEAF_BYTES,
            Self::Blake3Bao1k => BLAKE3_BAO_1K_LEAF_BYTES,
        }
    }

    /// Returns the fixed chaining-value byte width (`64` or `32`) for this commitment scheme.
    #[must_use]
    pub const fn chaining_value_byte_length(self) -> usize {
        match self {
            Self::CtMerkle512_4kV1 => CT_MERKLE_512_CHAINING_VALUE_BYTES,
            Self::Blake3Bao1k => BLAKE3_BAO_CHAINING_VALUE_BYTES,
        }
    }

    /// Returns the fixed parent-node byte width (`128` or `64`) for this commitment scheme.
    #[must_use]
    pub const fn parent_node_byte_length(self) -> usize {
        match self {
            Self::CtMerkle512_4kV1 => CT_MERKLE_512_PARENT_NODE_BYTES,
            Self::Blake3Bao1k => BLAKE3_BAO_PARENT_NODE_BYTES,
        }
    }

    /// Computes the overflow-free leaf count for an object of `total_byte_length` (`1` when `total_byte_length == 0`).
    #[must_use]
    pub fn total_leaf_count(self, total_byte_length: u64) -> u64 {
        if total_byte_length == 0 {
            1_u64
        } else {
            let leaf_bytes = u64::try_from(self.leaf_byte_length()).unwrap_or(1_u64);
            total_byte_length.div_ceil(leaf_bytes)
        }
    }

    /// Computes the exact pre-order Bao outboard byte length (`MERKLE_U64LE_BYTES + (leaf_count - 1) * parent_node_bytes`) when within
    /// [`MAX_OUTBOARD_PAYLOAD_BYTES`].
    #[must_use]
    pub fn expected_outboard_byte_length(self, total_byte_length: u64) -> Option<usize> {
        let leaf_count = self.total_leaf_count(total_byte_length);
        let parent_nodes = leaf_count.checked_sub(1)?;
        let parent_bytes = u64::try_from(self.parent_node_byte_length()).ok()?;
        let header_bytes = u64::try_from(MERKLE_U64LE_BYTES).ok()?;
        let total_u64 = parent_nodes
            .checked_mul(parent_bytes)?
            .checked_add(header_bytes)?;
        let expected = usize::try_from(total_u64).ok()?;
        if expected > MAX_OUTBOARD_PAYLOAD_BYTES {
            None
        } else {
            Some(expected)
        }
    }

    /// Computes the exact payload byte width of `params.leaf_index` for an object of `params.total_byte_length`.
    #[must_use]
    pub fn expected_leaf_byte_length(self, params: LeafGeometryParams) -> Option<u32> {
        let total_leaves = self.total_leaf_count(params.total_byte_length);
        if params.leaf_index >= total_leaves {
            return None;
        }
        if params.total_byte_length == 0 {
            return Some(0_u32);
        }
        let leaf_bytes_u64 = u64::try_from(self.leaf_byte_length()).ok()?;
        let next_leaf = params.leaf_index.checked_add(1)?;
        let leaf_len = if next_leaf < total_leaves {
            leaf_bytes_u64
        } else {
            params
                .total_byte_length
                .checked_sub(1)?
                .checked_rem(leaf_bytes_u64)?
                .checked_add(1)?
        };
        u32::try_from(leaf_len).ok()
    }

    /// Computes the exact single-leaf root-to-leaf Bao path byte length (`MERKLE_U64LE_BYTES + depth * parent_node_bytes`) along the
    /// left-balanced binary split.
    #[must_use]
    pub fn expected_single_leaf_path_byte_length(
        self,
        params: LeafGeometryParams,
    ) -> Option<usize> {
        let total_leaves = self.total_leaf_count(params.total_byte_length);
        if params.leaf_index >= total_leaves {
            return None;
        }
        let mut remaining_leaves = total_leaves;
        let mut relative_index = params.leaf_index;
        let mut depth: usize = 0;
        while remaining_leaves > 1 {
            let shift = 63_u32.checked_sub(remaining_leaves.checked_sub(1)?.leading_zeros())?;
            let left_leaves = 1_u64.checked_shl(shift)?;
            depth = depth.checked_add(1)?;
            if relative_index < left_leaves {
                remaining_leaves = left_leaves;
            } else {
                relative_index = relative_index.checked_sub(left_leaves)?;
                remaining_leaves = remaining_leaves.checked_sub(left_leaves)?;
            }
        }
        let expected = depth
            .checked_mul(self.parent_node_byte_length())?
            .checked_add(MERKLE_U64LE_BYTES)?;
        if expected > MAX_CHALLENGE_PATH_BYTES {
            None
        } else {
            Some(expected)
        }
    }

    /// Computes the exact pre-order Bao slice-proof byte length spanning `[first_leaf_index..=last_leaf_index]` within
    /// [`MAX_SLICE_PROOF_BYTES`].
    #[must_use]
    pub fn expected_slice_proof_byte_length(self, params: SliceGeometryParams) -> Option<usize> {
        let total_leaves = self.total_leaf_count(params.total_byte_length);
        if params.first_leaf_index > params.last_leaf_index
            || params.last_leaf_index >= total_leaves
        {
            return None;
        }
        let parent_nodes = count_spanned_bao_parent_nodes(
            total_leaves,
            params.first_leaf_index,
            params.last_leaf_index,
        )?;
        let parent_bytes = u64::try_from(self.parent_node_byte_length()).ok()?;
        let header_bytes = u64::try_from(MERKLE_U64LE_BYTES).ok()?;
        let total_u64 = parent_nodes
            .checked_mul(parent_bytes)?
            .checked_add(header_bytes)?;
        let expected = usize::try_from(total_u64).ok()?;
        if expected > MAX_SLICE_PROOF_BYTES {
            None
        } else {
            Some(expected)
        }
    }
}

impl TryFrom<&str> for CommitmentSchemeId {
    type Error = MerkleCommitmentError;

    fn try_from(value: &str) -> CommitmentSchemeIdAdmitReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CommitmentSchemeId {
    type Error = MerkleCommitmentError;

    fn try_from(value: u8) -> CommitmentSchemeIdAdmitReturn {
        Self::try_from_wire_code(value)
    }
}

impl PlaintextRootDisclosureMode {
    /// Complete ordered list of all closed [`PlaintextRootDisclosureMode`] variants.
    pub const ALL: [Self; 3] = [Self::Public, Self::Keyed, Self::Absent];

    /// Returns the total canonical spelling for this disclosure mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Keyed => "keyed",
            Self::Absent => "absent",
        }
    }

    /// Admits boundary text into its owning [`PlaintextRootDisclosureMode`].
    pub fn try_from_name(name: &str) -> PlaintextRootDisclosureModeAdmitReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(MerkleCommitmentError::UnknownDisclosureModeName {
            unrecognized_name: name.to_owned(),
        })
    }

    /// Returns the distinct nonzero `u8` wire code (`1..=3`) for this disclosure mode.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Public => 1_u8,
            Self::Keyed => 2_u8,
            Self::Absent => 3_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`PlaintextRootDisclosureMode`].
    pub fn try_from_wire_code(wire_code: u8) -> PlaintextRootDisclosureModeAdmitReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(MerkleCommitmentError::UnknownDisclosureModeWireCode {
            unrecognized_wire_code: wire_code,
        })
    }
}

impl TryFrom<&str> for PlaintextRootDisclosureMode {
    type Error = MerkleCommitmentError;

    fn try_from(value: &str) -> PlaintextRootDisclosureModeAdmitReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PlaintextRootDisclosureMode {
    type Error = MerkleCommitmentError;

    fn try_from(value: u8) -> PlaintextRootDisclosureModeAdmitReturn {
        Self::try_from_wire_code(value)
    }
}

impl MerkleCodecKind {
    /// Complete ordered list of all closed [`MerkleCodecKind`] variants.
    pub const ALL: [Self; 2] = [Self::FieldFrame, Self::EvmAbi];

    /// Returns the total canonical spelling for this codec kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FieldFrame => "field_frame",
            Self::EvmAbi => "evm_abi",
        }
    }

    /// Admits boundary text into its owning [`MerkleCodecKind`].
    pub fn try_from_name(name: &str) -> MerkleCodecKindAdmitReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(MerkleCommitmentError::UnknownCodecKindName {
            unrecognized_name: name.to_owned(),
        })
    }

    /// Returns the distinct nonzero `u8` wire code (`1..=2`) for this codec kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::FieldFrame => 1_u8,
            Self::EvmAbi => 2_u8,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`MerkleCodecKind`].
    pub fn try_from_wire_code(wire_code: u8) -> MerkleCodecKindAdmitReturn {
        for candidate in Self::ALL {
            if candidate.wire_code() == wire_code {
                return Ok(candidate);
            }
        }
        Err(MerkleCommitmentError::UnknownCodecKindWireCode {
            unrecognized_wire_code: wire_code,
        })
    }
}

impl TryFrom<&str> for MerkleCodecKind {
    type Error = MerkleCommitmentError;

    fn try_from(value: &str) -> MerkleCodecKindAdmitReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for MerkleCodecKind {
    type Error = MerkleCommitmentError;

    fn try_from(value: u8) -> MerkleCodecKindAdmitReturn {
        Self::try_from_wire_code(value)
    }
}

impl MerkleObjectRole {
    /// Complete ordered list of all closed [`MerkleObjectRole`] variants.
    pub const ALL: [Self; 4] = [
        Self::Plaintext,
        Self::Ciphertext,
        Self::Sidecar,
        Self::ClaimSet,
    ];

    /// Returns the total canonical spelling for this object role.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Plaintext => "plaintext",
            Self::Ciphertext => "ciphertext",
            Self::Sidecar => "sidecar",
            Self::ClaimSet => "claim_set",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1..=4`) for this object role.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Plaintext => 1_u8,
            Self::Ciphertext => 2_u8,
            Self::Sidecar => 3_u8,
            Self::ClaimSet => 4_u8,
        }
    }
}

impl MerkleCommitmentEncodingVersion {
    /// Complete ordered list of all closed [`MerkleCommitmentEncodingVersion`] variants.
    pub const ALL: [Self; 2] = [Self::V1, Self::V2];

    /// Returns the total canonical lowercase ASCII spelling for this encoding version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
            Self::V2 => "v2",
        }
    }

    /// Returns the distinct nonzero `1`-byte wire tag (`1_u8` or `2_u8`) for this encoding version.
    #[must_use]
    pub const fn wire_tag(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
            Self::V2 => 2_u8,
        }
    }

    /// Admits a boundary `u8` wire tag into its owning [`MerkleCommitmentEncodingVersion`] by comparing against [`Self::ALL`].
    pub fn try_from_wire_tag(wire_tag: u8) -> MerkleCommitmentEncodingVersionAdmitReturn {
        for candidate in Self::ALL {
            if candidate.wire_tag() == wire_tag {
                return Ok(candidate);
            }
        }
        Err(MerkleCommitmentError::UnsupportedEncodingVersion {
            unsupported_wire_tag: wire_tag,
        })
    }
}

impl TryFrom<u8> for MerkleCommitmentEncodingVersion {
    type Error = MerkleCommitmentError;

    fn try_from(value: u8) -> MerkleCommitmentEncodingVersionAdmitReturn {
        Self::try_from_wire_tag(value)
    }
}
