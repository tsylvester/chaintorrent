//! `CT-MERKLE-512-4K-V1` tree-compression admission, `CtMerkleRoot64`, left-balanced Bao geometry
//! formulas, pre-order slot navigation, and `TreeHasher` sponge primitives for [`super`].

use ct_boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
};
use ct_canonical_frame::field_frame::{MerkleU64LeLength, MerkleU64LeLengthConstructorParams};
use subtle::{Choice, ConstantTimeEq};
use tiny_keccak::{CShake, Hasher, Kmac};

use crate::primitives::Digest64;

use super::interface::{
    BoundedOutboardLengthParams, BoundedOutboardLengthReturn, CT_MERKLE_CHAINING_VALUE_BYTES,
    CT_MERKLE_CSHAKE_FUNCTION_NAME, CT_MERKLE_DERIVED_TREE_KEY_BYTES, CT_MERKLE_HEADER_BYTES,
    CT_MERKLE_IS_ROOT_FLAG_BYTE, CT_MERKLE_KEYED_PLAINTEXT_CUSTOMIZATION, CT_MERKLE_LEAF_BYTES,
    CT_MERKLE_LEAF_DOMAIN_BYTE, CT_MERKLE_MAX_INCLUSION_PATH_BYTES,
    CT_MERKLE_MAX_SLICE_PROOF_BYTES, CT_MERKLE_MAX_VERIFIED_SLICE_BYTES,
    CT_MERKLE_NON_ROOT_FLAG_BYTE, CT_MERKLE_PARENT_DOMAIN_BYTE, CT_MERKLE_PARENT_NODE_BYTES,
    CT_MERKLE_TREE_CUSTOMIZATION, CT_MERKLE_VERIFICATION_SECRET_BYTES, CtMerkleCompressionMode,
    CtMerkleCompressionModeAdmissionReturn, CtMerkleEmptyRootCheckReturn, CtMerkleError,
    CtMerkleGeometry, CtMerkleLeafPositionParams, CtMerkleRoot64, CtMerkleRoot64ConstructorParams,
    CtMerkleRoot64Return, CtMerkleSliceGeometry, CtMerkleSliceGeometryReturn,
    CtMerkleSliceRangeParams, VerifyEmptyStreamRootParams,
};
use super::interface_ops::{DerivedTreeKey, ParentNodeSlices, TreeHasher};

pub(super) fn admit_tree_hasher(
    compression_mode: CtMerkleCompressionMode,
    verification_secret: Option<&SecretWrapper>,
) -> Result<TreeHasher, CtMerkleError> {
    match compression_mode {
        CtMerkleCompressionMode::UnkeyedCshake => {
            if verification_secret.is_some() {
                return Err(CtMerkleError::UnexpectedVerificationSecret);
            }
            Ok(TreeHasher::Unkeyed)
        }
        CtMerkleCompressionMode::KeyedKmac => {
            let Some(secret) = verification_secret else {
                return Err(CtMerkleError::MissingVerificationSecret);
            };
            let actual_form = secret.form_descriptor();
            let expected_form = SecretFormDescriptor::VerificationSecret {
                declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
            };
            if actual_form.material_kind() != SecretMaterialKind::VerificationSecret
                || actual_form.custody_class() != SecretCustodyClass::MemoryOnly
            {
                return Err(CtMerkleError::InvalidVerificationSecretForm {
                    expected: expected_form,
                    actual: actual_form,
                });
            }
            let declared_bytes = actual_form.declared_byte_length();
            if declared_bytes != CT_MERKLE_VERIFICATION_SECRET_BYTES {
                return Err(CtMerkleError::VerificationSecretLengthMismatch {
                    expected_bytes: CT_MERKLE_VERIFICATION_SECRET_BYTES,
                    actual_bytes: declared_bytes,
                });
            }
            let actual_bytes = secret.expose_secret_bytes().len();
            if actual_bytes != CT_MERKLE_VERIFICATION_SECRET_BYTES {
                return Err(CtMerkleError::VerificationSecretLengthMismatch {
                    expected_bytes: CT_MERKLE_VERIFICATION_SECRET_BYTES,
                    actual_bytes,
                });
            }
            let mut key = DerivedTreeKey([0_u8; CT_MERKLE_DERIVED_TREE_KEY_BYTES]);
            let mut kdf = Kmac::v256(
                secret.expose_secret_bytes(),
                CT_MERKLE_KEYED_PLAINTEXT_CUSTOMIZATION,
            );
            kdf.update(b"");
            kdf.finalize(&mut key.0);
            Ok(TreeHasher::Keyed(key))
        }
    }
}

impl TreeHasher {
    fn absorb_leaf_frame<H: Hasher>(
        hasher: &mut H,
        leaf_index: u64,
        is_root: bool,
        total_byte_length: u64,
        leaf_byte_length: u32,
        leaf_bytes: &[u8],
    ) {
        hasher.update(&[CT_MERKLE_LEAF_DOMAIN_BYTE]);
        if is_root {
            hasher.update(&[CT_MERKLE_IS_ROOT_FLAG_BYTE]);
            hasher.update(&total_byte_length.to_le_bytes());
        } else {
            hasher.update(&[CT_MERKLE_NON_ROOT_FLAG_BYTE]);
        }
        hasher.update(&leaf_index.to_le_bytes());
        hasher.update(&leaf_byte_length.to_le_bytes());
        if !leaf_bytes.is_empty() {
            hasher.update(leaf_bytes);
        }
    }

    fn absorb_parent_frame<H: Hasher>(
        hasher: &mut H,
        is_root: bool,
        total_byte_length: u64,
        left_cv: &[u8],
        right_cv: &[u8],
    ) {
        hasher.update(&[CT_MERKLE_PARENT_DOMAIN_BYTE]);
        if is_root {
            hasher.update(&[CT_MERKLE_IS_ROOT_FLAG_BYTE]);
            hasher.update(&total_byte_length.to_le_bytes());
        } else {
            hasher.update(&[CT_MERKLE_NON_ROOT_FLAG_BYTE]);
        }
        hasher.update(left_cv);
        hasher.update(right_cv);
    }

    pub(super) fn hash_leaf(
        &self,
        leaf_index: u64,
        is_root: bool,
        total_byte_length: u64,
        leaf_bytes: &[u8],
    ) -> Option<[u8; CT_MERKLE_CHAINING_VALUE_BYTES]> {
        let leaf_len_u32 = u32::try_from(leaf_bytes.len()).ok()?;
        let mut out = [0_u8; CT_MERKLE_CHAINING_VALUE_BYTES];
        match self {
            Self::Unkeyed => {
                let mut h =
                    CShake::v256(CT_MERKLE_CSHAKE_FUNCTION_NAME, CT_MERKLE_TREE_CUSTOMIZATION);
                Self::absorb_leaf_frame(
                    &mut h,
                    leaf_index,
                    is_root,
                    total_byte_length,
                    leaf_len_u32,
                    leaf_bytes,
                );
                h.finalize(&mut out);
            }
            Self::Keyed(derived_key) => {
                let mut h = Kmac::v256(&derived_key.0, CT_MERKLE_TREE_CUSTOMIZATION);
                Self::absorb_leaf_frame(
                    &mut h,
                    leaf_index,
                    is_root,
                    total_byte_length,
                    leaf_len_u32,
                    leaf_bytes,
                );
                h.finalize(&mut out);
            }
        }
        Some(out)
    }

    pub(super) fn hash_parent(
        &self,
        is_root: bool,
        total_byte_length: u64,
        left_cv: &[u8],
        right_cv: &[u8],
    ) -> [u8; CT_MERKLE_CHAINING_VALUE_BYTES] {
        let mut out = [0_u8; CT_MERKLE_CHAINING_VALUE_BYTES];
        match self {
            Self::Unkeyed => {
                let mut h =
                    CShake::v256(CT_MERKLE_CSHAKE_FUNCTION_NAME, CT_MERKLE_TREE_CUSTOMIZATION);
                Self::absorb_parent_frame(&mut h, is_root, total_byte_length, left_cv, right_cv);
                h.finalize(&mut out);
            }
            Self::Keyed(derived_key) => {
                let mut h = Kmac::v256(&derived_key.0, CT_MERKLE_TREE_CUSTOMIZATION);
                Self::absorb_parent_frame(&mut h, is_root, total_byte_length, left_cv, right_cv);
                h.finalize(&mut out);
            }
        }
        out
    }
}

/// Computes the left-balanced Bao left-subtree leaf count for `sub_leaves >= 2`.
pub(super) fn left_subtree_leaves(sub_leaves: u64) -> Option<u64> {
    let sub_minus_one = sub_leaves.checked_sub(1)?;
    let shift = 63_u32.checked_sub(sub_minus_one.leading_zeros())?;
    1_u64.checked_shl(shift)
}

/// Locates the exact pre-order parent slot (`0..total_leaf_count - 1`) for an internal subtree
/// `(target_first_leaf, target_sub_leaves)` in `O(log N)` checked iterations.
pub(super) fn preorder_parent_slot(
    total_leaf_count: u64,
    target_first_leaf: u64,
    target_sub_leaves: u64,
) -> Option<u64> {
    if target_sub_leaves < 2 || total_leaf_count < target_sub_leaves {
        return None;
    }
    let mut cur_first: u64 = 0;
    let mut cur_leaves = total_leaf_count;
    let mut cur_slot: u64 = 0;
    while cur_first != target_first_leaf || cur_leaves != target_sub_leaves {
        if cur_leaves <= target_sub_leaves {
            return None;
        }
        let left_leaves = left_subtree_leaves(cur_leaves)?;
        let split_leaf = cur_first.checked_add(left_leaves)?;
        if target_first_leaf < split_leaf {
            cur_slot = cur_slot.checked_add(1)?;
            cur_leaves = left_leaves;
        } else {
            cur_slot = cur_slot.checked_add(left_leaves)?;
            cur_first = split_leaf;
            cur_leaves = cur_leaves.checked_sub(left_leaves)?;
        }
    }
    Some(cur_slot)
}

/// Decodes the leading `8`-byte canonical `u64le` length header via [`MerkleU64LeLength`].
pub(super) fn decode_u64le_header(bytes: &[u8]) -> Result<u64, CtMerkleError> {
    let prefix = bytes.get(..CT_MERKLE_HEADER_BYTES).unwrap_or(bytes);
    let parsed = MerkleU64LeLength::try_new(MerkleU64LeLengthConstructorParams {
        little_endian_bytes: prefix.to_vec(),
    })
    .map_err(CtMerkleError::EndianBoundary)?;
    Ok(parsed.value())
}

/// Reads the `128`-byte `(CV_L, CV_R)` parent node at pre-order slot `parent_slot`.
pub(super) fn read_parent_node(
    outboard_bytes: &[u8],
    parent_slot: u64,
) -> Option<ParentNodeSlices<'_>> {
    let slot_usize = usize::try_from(parent_slot).ok()?;
    let byte_offset = slot_usize
        .checked_mul(CT_MERKLE_PARENT_NODE_BYTES)?
        .checked_add(CT_MERKLE_HEADER_BYTES)?;
    let node_end = byte_offset.checked_add(CT_MERKLE_PARENT_NODE_BYTES)?;
    let node_bytes = outboard_bytes.get(byte_offset..node_end)?;
    let left_cv = node_bytes.get(..CT_MERKLE_CHAINING_VALUE_BYTES)?;
    let right_cv = node_bytes.get(CT_MERKLE_CHAINING_VALUE_BYTES..CT_MERKLE_PARENT_NODE_BYTES)?;
    Some(ParentNodeSlices {
        node_bytes,
        left_cv,
        right_cv,
    })
}

/// Borrows the exact leaf payload slice for `leaf_index` from `object_bytes`.
pub(super) fn leaf_slice_from_object(
    object_bytes: &[u8],
    total_byte_length: u64,
    leaf_index: u64,
) -> Option<&[u8]> {
    let leaf_len_u32 = CtMerkleGeometry::expected_leaf_byte_length(CtMerkleLeafPositionParams {
        total_byte_length,
        leaf_index,
    })?;
    let leaf_len = usize::try_from(leaf_len_u32).ok()?;
    if total_byte_length == 0 {
        return object_bytes.get(..0);
    }
    let leaf_index_usize = usize::try_from(leaf_index).ok()?;
    let start = leaf_index_usize.checked_mul(CT_MERKLE_LEAF_BYTES)?;
    let end = start.checked_add(leaf_len)?;
    object_bytes.get(start..end)
}

fn count_slice_preorder_parents(
    first_leaf: u64,
    sub_leaves: u64,
    target_first: u64,
    target_last: u64,
) -> Option<u64> {
    if sub_leaves <= 1 {
        return Some(0);
    }
    let sub_last = first_leaf.checked_add(sub_leaves)?.checked_sub(1)?;
    if target_first <= first_leaf && target_last >= sub_last {
        return sub_leaves.checked_sub(1);
    }
    let left_leaves = left_subtree_leaves(sub_leaves)?;
    let right_leaves = sub_leaves.checked_sub(left_leaves)?;
    let split_leaf = first_leaf.checked_add(left_leaves)?;
    let mut count: u64 = 1;
    if target_first < split_leaf {
        let left_count =
            count_slice_preorder_parents(first_leaf, left_leaves, target_first, target_last)?;
        count = count.checked_add(left_count)?;
    }
    if target_last >= split_leaf {
        let right_count =
            count_slice_preorder_parents(split_leaf, right_leaves, target_first, target_last)?;
        count = count.checked_add(right_count)?;
    }
    Some(count)
}

impl CtMerkleCompressionMode {
    /// Complete ordered array of closed [`CtMerkleCompressionMode`] variants.
    pub const ALL: [Self; 2] = [Self::UnkeyedCshake, Self::KeyedKmac];

    /// Returns the total canonical snake-case spelling for this compression mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnkeyedCshake => "unkeyed_cshake256_512",
            Self::KeyedKmac => "keyed_kmac256_512",
        }
    }

    /// Admits boundary text into its owning [`CtMerkleCompressionMode`] variant.
    pub fn try_from_name(name: &str) -> CtMerkleCompressionModeAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(CtMerkleError::UnknownCompressionModeName {
            unrecognized_name: name.to_owned(),
        })
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::UnkeyedCshake => 1,
            Self::KeyedKmac => 2,
        }
    }

    /// Admits a boundary `u8` wire code into its owning [`CtMerkleCompressionMode`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CtMerkleCompressionModeAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == wire_code {
                return Ok(variant);
            }
        }
        Err(CtMerkleError::UnknownCompressionModeWireCode { wire_code })
    }

    /// Returns `true` strictly on [`CtMerkleCompressionMode::KeyedKmac`].
    #[must_use]
    pub const fn requires_verification_secret(self) -> bool {
        match self {
            Self::UnkeyedCshake => false,
            Self::KeyedKmac => true,
        }
    }
}

impl TryFrom<&str> for CtMerkleCompressionMode {
    type Error = CtMerkleError;

    fn try_from(value: &str) -> CtMerkleCompressionModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CtMerkleCompressionMode {
    type Error = CtMerkleError;

    fn try_from(value: u8) -> CtMerkleCompressionModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ConstantTimeEq for CtMerkleRoot64 {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.bytes.ct_eq(&other.bytes)
    }
}

impl PartialEq for CtMerkleRoot64 {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl core::hash::Hash for CtMerkleRoot64 {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl CtMerkleRoot64 {
    /// Admits a non-zero `64`-byte `CT-MERKLE-512-4K-V1` root commitment.
    pub fn try_new(params: CtMerkleRoot64ConstructorParams) -> CtMerkleRoot64Return {
        if bool::from(params.bytes.ct_eq(&[0_u8; CT_MERKLE_CHAINING_VALUE_BYTES])) {
            return Err(CtMerkleError::AllZeroRoot);
        }
        Ok(Self {
            bytes: params.bytes,
        })
    }

    /// Computes the canonical non-zero unkeyed `0`-byte empty-leaf root
    /// `CV_leaf(0, 0x01 || u64le(0), b"")`.
    #[must_use]
    pub fn canonical_unkeyed_empty_root() -> Self {
        let mut h = CShake::v256(CT_MERKLE_CSHAKE_FUNCTION_NAME, CT_MERKLE_TREE_CUSTOMIZATION);
        h.update(&[CT_MERKLE_LEAF_DOMAIN_BYTE, CT_MERKLE_IS_ROOT_FLAG_BYTE]);
        h.update(&0_u64.to_le_bytes());
        h.update(&0_u64.to_le_bytes());
        h.update(&0_u32.to_le_bytes());
        let mut bytes = [0_u8; CT_MERKLE_CHAINING_VALUE_BYTES];
        h.finalize(&mut bytes);
        Self { bytes }
    }

    /// Returns `true` in constant time iff `self` equals [`Self::canonical_unkeyed_empty_root`].
    #[must_use]
    pub fn is_canonical_unkeyed_empty_root(&self) -> bool {
        let empty = Self::canonical_unkeyed_empty_root();
        bool::from(self.ct_eq(&empty))
    }

    /// Verifies in constant time that `self` equals the canonical `0`-byte empty-leaf root under
    /// `params.compression_mode` and `params.verification_secret`.
    pub fn verify_empty_stream_root(
        &self,
        params: VerifyEmptyStreamRootParams<'_>,
    ) -> CtMerkleEmptyRootCheckReturn {
        let hasher = admit_tree_hasher(params.compression_mode, params.verification_secret)?;
        let Some(expected_bytes) = hasher.hash_leaf(0, true, 0, b"") else {
            return Err(CtMerkleError::EmptyLeafRootMismatch);
        };
        if bool::from(self.bytes.ct_eq(&expected_bytes)) {
            Ok(())
        } else {
            Err(CtMerkleError::EmptyLeafRootMismatch)
        }
    }

    /// Borrows the non-zero `64`-byte root array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; CT_MERKLE_CHAINING_VALUE_BYTES] {
        &self.bytes
    }

    /// Copies out the non-zero `64`-byte root array by value.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; CT_MERKLE_CHAINING_VALUE_BYTES] {
        self.bytes
    }

    /// Projects the `64`-byte root onto [`Digest64`].
    #[must_use]
    pub const fn to_digest64(self) -> Digest64 {
        Digest64::from_bytes(self.bytes)
    }
}

impl CtMerkleGeometry {
    /// Returns total `4 KiB` leaf count (`1` when `total_byte_length == 0`, else
    /// `total_byte_length.div_ceil(4_096)`).
    #[must_use]
    pub fn total_leaf_count(total_byte_length: u64) -> u64 {
        if total_byte_length == 0 {
            return 1;
        }
        let leaf_u64 = u64::try_from(CT_MERKLE_LEAF_BYTES).unwrap_or(4_096);
        total_byte_length.div_ceil(leaf_u64)
    }

    /// Computes the exact unbounded `u64` `3.125%` pre-order Bao outboard byte length
    /// `8 + (total_leaf_count - 1) * 128` (with zero `64 MiB` ceiling).
    #[must_use]
    pub fn exact_outboard_byte_length(total_byte_length: u64) -> Option<u64> {
        let leaves = Self::total_leaf_count(total_byte_length);
        let parents = leaves.checked_sub(1)?;
        let parent_bytes = u64::try_from(CT_MERKLE_PARENT_NODE_BYTES).ok()?;
        let header_bytes = u64::try_from(CT_MERKLE_HEADER_BYTES).ok()?;
        parents.checked_mul(parent_bytes)?.checked_add(header_bytes)
    }

    /// Validates that `exact_outboard_byte_length` fits within `params.max_outboard_bytes`.
    pub fn bounded_outboard_byte_length(
        params: BoundedOutboardLengthParams,
    ) -> BoundedOutboardLengthReturn {
        let Some(required_u64) = Self::exact_outboard_byte_length(params.total_byte_length) else {
            return Err(CtMerkleError::OutboardCapacityExceeded {
                max_outboard_bytes: params.max_outboard_bytes,
                required_outboard_bytes: u64::MAX,
            });
        };
        let Ok(required_usize) = usize::try_from(required_u64) else {
            return Err(CtMerkleError::OutboardCapacityExceeded {
                max_outboard_bytes: params.max_outboard_bytes,
                required_outboard_bytes: required_u64,
            });
        };
        if required_usize > params.max_outboard_bytes {
            return Err(CtMerkleError::OutboardCapacityExceeded {
                max_outboard_bytes: params.max_outboard_bytes,
                required_outboard_bytes: required_u64,
            });
        }
        Ok(required_usize)
    }

    /// Computes expected payload byte width of `params.leaf_index` (`0` on `0`-byte root leaf,
    /// `4_096` on interior leaves, `1..=4_096` on the final leaf).
    #[must_use]
    pub fn expected_leaf_byte_length(params: CtMerkleLeafPositionParams) -> Option<u32> {
        let total_leaves = Self::total_leaf_count(params.total_byte_length);
        if params.leaf_index >= total_leaves {
            return None;
        }
        if params.total_byte_length == 0 {
            return Some(0);
        }
        let leaf_u64 = u64::try_from(CT_MERKLE_LEAF_BYTES).ok()?;
        let next_leaf = params.leaf_index.checked_add(1)?;
        if next_leaf < total_leaves {
            return u32::try_from(CT_MERKLE_LEAF_BYTES).ok();
        }
        let rem = params
            .total_byte_length
            .checked_sub(1)?
            .checked_rem(leaf_u64)?
            .checked_add(1)?;
        u32::try_from(rem).ok()
    }

    /// Computes exact root-to-leaf Bao inclusion path byte length (`8 + depth * 128`) within
    /// [`CT_MERKLE_MAX_INCLUSION_PATH_BYTES`].
    #[must_use]
    pub fn expected_inclusion_path_byte_length(
        params: CtMerkleLeafPositionParams,
    ) -> Option<usize> {
        let total_leaves = Self::total_leaf_count(params.total_byte_length);
        if params.leaf_index >= total_leaves {
            return None;
        }
        let mut remaining_leaves = total_leaves;
        let mut relative_leaf = params.leaf_index;
        let mut depth: usize = 0;
        while remaining_leaves > 1 {
            let left_leaves = left_subtree_leaves(remaining_leaves)?;
            if relative_leaf < left_leaves {
                remaining_leaves = left_leaves;
            } else {
                relative_leaf = relative_leaf.checked_sub(left_leaves)?;
                remaining_leaves = remaining_leaves.checked_sub(left_leaves)?;
            }
            depth = depth.checked_add(1)?;
        }
        let path_bytes = depth
            .checked_mul(CT_MERKLE_PARENT_NODE_BYTES)?
            .checked_add(CT_MERKLE_HEADER_BYTES)?;
        if path_bytes > CT_MERKLE_MAX_INCLUSION_PATH_BYTES {
            return None;
        }
        Some(path_bytes)
    }

    /// Validates `<= 1 MiB` slice bounds and computes leaf interval, boundary-leaf witness widths,
    /// and pre-order Bao slice proof byte length.
    pub fn compute_slice_geometry(params: CtMerkleSliceRangeParams) -> CtMerkleSliceGeometryReturn {
        let max_slice_u32 = u32::try_from(CT_MERKLE_MAX_VERIFIED_SLICE_BYTES).unwrap_or(u32::MAX);
        let slice_len_usize = usize::try_from(params.slice_byte_length).unwrap_or(usize::MAX);
        if slice_len_usize > CT_MERKLE_MAX_VERIFIED_SLICE_BYTES {
            return Err(CtMerkleError::SliceLengthExceedsCeiling {
                max_slice_bytes: max_slice_u32,
                actual_slice_bytes: slice_len_usize,
            });
        }
        let Some(slice_end) = params
            .slice_start
            .checked_add(u64::from(params.slice_byte_length))
        else {
            return Err(CtMerkleError::SliceRangeOverflow {
                slice_start: params.slice_start,
                slice_byte_length: params.slice_byte_length,
            });
        };
        if params.total_byte_length > 0 && params.slice_byte_length == 0 {
            return Err(CtMerkleError::EmptySliceOnNonEmptyObject {
                total_byte_length: params.total_byte_length,
                slice_start: params.slice_start,
            });
        }
        if (params.total_byte_length == 0
            && (params.slice_start != 0 || params.slice_byte_length != 0))
            || slice_end > params.total_byte_length
        {
            return Err(CtMerkleError::SliceOutOfBounds {
                total_byte_length: params.total_byte_length,
                slice_start: params.slice_start,
                slice_byte_length: params.slice_byte_length,
            });
        }
        if params.total_byte_length == 0 {
            return Ok(CtMerkleSliceGeometry {
                first_leaf_index: 0,
                last_leaf_index: 0,
                spanned_leaf_count: 1,
                final_leaf_byte_length: 0,
                leading_leaf_prefix_bytes: 0,
                trailing_leaf_suffix_bytes: 0,
                expected_proof_bytes: CT_MERKLE_HEADER_BYTES,
            });
        }

        let out_of_bounds = || CtMerkleError::SliceOutOfBounds {
            total_byte_length: params.total_byte_length,
            slice_start: params.slice_start,
            slice_byte_length: params.slice_byte_length,
        };
        let leaf_u64 = u64::try_from(CT_MERKLE_LEAF_BYTES).map_err(|_| out_of_bounds())?;
        let last_byte = slice_end.checked_sub(1).ok_or_else(out_of_bounds)?;
        let first_leaf_index = params
            .slice_start
            .checked_div(leaf_u64)
            .ok_or_else(out_of_bounds)?;
        let last_leaf_index = last_byte.checked_div(leaf_u64).ok_or_else(out_of_bounds)?;
        let span_u64 = last_leaf_index
            .checked_sub(first_leaf_index)
            .and_then(|d| d.checked_add(1))
            .ok_or_else(out_of_bounds)?;
        let spanned_leaf_count = u32::try_from(span_u64).map_err(|_| out_of_bounds())?;
        let final_leaf_byte_length = Self::expected_leaf_byte_length(CtMerkleLeafPositionParams {
            total_byte_length: params.total_byte_length,
            leaf_index: last_leaf_index,
        })
        .ok_or_else(out_of_bounds)?;

        let first_leaf_start = first_leaf_index
            .checked_mul(leaf_u64)
            .ok_or_else(out_of_bounds)?;
        let leading_u64 = params
            .slice_start
            .checked_sub(first_leaf_start)
            .ok_or_else(out_of_bounds)?;
        let last_leaf_end = last_leaf_index
            .checked_mul(leaf_u64)
            .and_then(|s| s.checked_add(u64::from(final_leaf_byte_length)))
            .ok_or_else(out_of_bounds)?;
        let trailing_u64 = last_leaf_end
            .checked_sub(slice_end)
            .ok_or_else(out_of_bounds)?;
        let leading_leaf_prefix_bytes =
            usize::try_from(leading_u64).map_err(|_| out_of_bounds())?;
        let trailing_leaf_suffix_bytes =
            usize::try_from(trailing_u64).map_err(|_| out_of_bounds())?;

        let total_leaves = Self::total_leaf_count(params.total_byte_length);
        let parent_nodes =
            count_slice_preorder_parents(0, total_leaves, first_leaf_index, last_leaf_index)
                .ok_or(CtMerkleError::SliceProofByteLengthMismatch {
                    expected_proof_bytes: CT_MERKLE_MAX_SLICE_PROOF_BYTES,
                    actual_proof_bytes: CT_MERKLE_MAX_SLICE_PROOF_BYTES,
                })?;
        let expected_proof_bytes = usize::try_from(parent_nodes)
            .ok()
            .and_then(|n| n.checked_mul(CT_MERKLE_PARENT_NODE_BYTES))
            .and_then(|b| b.checked_add(CT_MERKLE_HEADER_BYTES))
            .filter(|&b| b <= CT_MERKLE_MAX_SLICE_PROOF_BYTES)
            .ok_or(CtMerkleError::SliceProofByteLengthMismatch {
                expected_proof_bytes: CT_MERKLE_MAX_SLICE_PROOF_BYTES,
                actual_proof_bytes: CT_MERKLE_MAX_SLICE_PROOF_BYTES,
            })?;

        Ok(CtMerkleSliceGeometry {
            first_leaf_index,
            last_leaf_index,
            spanned_leaf_count,
            final_leaf_byte_length,
            leading_leaf_prefix_bytes,
            trailing_leaf_suffix_bytes,
            expected_proof_bytes,
        })
    }
}
