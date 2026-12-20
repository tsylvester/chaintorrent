//! Internal Option H1 `tiny-keccak` (`cSHAKE256-512`, `KMAC256`, and `SHAKE256`) hashing primitives, zeroize-on-drop
//! derived tree key custody, left-balanced Bao geometry helpers, and `DigestBytes64`/`ExpandXof` execution for
//! [`super`].

use boundary_wrappers::secret_wrapper::{
    MIN_SECRET_BYTE_LENGTH, SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
    SecretWrapper, SecretWrapperConstructorParams,
};
use protocol_products::merkle_commitment::LeafGeometryParams;
use tiny_keccak::{CShake, Hasher, Kmac, Shake};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::declaration::{
    CT_MERKLE_CHAINING_VALUE_BYTES, CT_MERKLE_COMMITMENT_SCHEME_ID, CT_MERKLE_CSHAKE_FUNCTION_NAME,
    CT_MERKLE_DERIVED_TREE_KEY_BYTES, CT_MERKLE_IS_ROOT_FLAG_BYTE,
    CT_MERKLE_KEYED_PLAINTEXT_CUSTOMIZATION, CT_MERKLE_LEAF_BYTES, CT_MERKLE_LEAF_NODE_DOMAIN_BYTE,
    CT_MERKLE_MAX_DOMAIN_TAG_BYTES, CT_MERKLE_MAX_SECRET_XOF_OUTPUT_BYTES,
    CT_MERKLE_MAX_XOF_OUTPUT_BYTES, CT_MERKLE_NON_ROOT_FLAG_BYTE, CT_MERKLE_PARENT_NODE_BYTES,
    CT_MERKLE_PARENT_NODE_DOMAIN_BYTE, CT_MERKLE_UNKEYED_TREE_CUSTOMIZATION,
    CT_MERKLE_VERIFICATION_SECRET_BYTES, CtMerkleDeclarationError, CtMerkleSpongeMode,
    CtMerkleTreeCompressionMode,
};
use crate::error::CtMerkleError;

use super::interface::{
    AdmitCompressionSecretReturn, AdmittedCompressionSecret, CtMerkleCheckReturn,
    CtMerkleDigestBytes64Output, CtMerkleDigestBytes64Payload, CtMerkleDigestOutputTarget,
    CtMerkleExpandXofOutput, CtMerkleExpandXofPayload, CtMerkleXofOutputTarget,
    ExecuteCtMerkleTreeEngineReturn, ExecuteCtMerkleTreeEngineSuccessReturn, ParentNodeSlices,
};

/// Fixed `8`-byte `u64le(total_byte_length)` header prefix on Bao outboards, slice proofs, and audit paths.
pub(super) const OUTBOARD_HEADER_BYTES: usize = 8;

/// Local zeroize-on-drop `64`-byte derived Option H1 `KMAC256` tree key.
pub(super) struct DerivedTreeKey([u8; CT_MERKLE_DERIVED_TREE_KEY_BYTES]);

impl Drop for DerivedTreeKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for DerivedTreeKey {}

/// Active pure-Rust `CT-MERKLE-512-4K-V1` node compression engine (`cSHAKE256-512` or `KMAC256`).
pub(super) enum TreeHasher {
    Unkeyed,
    Keyed(DerivedTreeKey),
}

/// Validates compression mode and optional verification secret pairing ahead of key derivation or sponge work.
pub(super) fn admit_compression_secret<'a>(
    compression_mode: CtMerkleTreeCompressionMode,
    verification_secret: Option<&'a SecretWrapper>,
) -> AdmitCompressionSecretReturn<'a> {
    match compression_mode {
        CtMerkleTreeCompressionMode::AbsentSentinel => {
            Err(CtMerkleError::AbsentDisclosureForbidsTreeProof)
        }
        CtMerkleTreeCompressionMode::UnkeyedCshake256_512 => {
            if !compression_mode.requires_verification_secret() && verification_secret.is_some() {
                return Err(CtMerkleError::UnexpectedVerificationSecret {
                    compression_mode: CtMerkleTreeCompressionMode::UnkeyedCshake256_512,
                });
            }
            Ok(AdmittedCompressionSecret::Unkeyed)
        }
        CtMerkleTreeCompressionMode::KeyedKmac256_512 => {
            let Some(secret) = verification_secret else {
                return Err(CtMerkleError::MissingKeyedVerificationSecret);
            };
            let actual_form = secret.form_descriptor();
            if actual_form.material_kind() != SecretMaterialKind::VerificationSecret
                || actual_form.custody_class() != SecretCustodyClass::MemoryOnly
            {
                return Err(CtMerkleError::Declaration(
                    CtMerkleDeclarationError::InvalidVerificationSecretForm {
                        expected: SecretFormDescriptor::VerificationSecret {
                            declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
                        },
                        actual: actual_form,
                    },
                ));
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
            Ok(AdmittedCompressionSecret::Keyed(secret))
        }
    }
}

impl TreeHasher {
    /// Derives the local zeroize-on-drop `512`-bit `KMAC256` tree key when `admitted_secret` is `Keyed`.
    pub(super) fn from_admitted_secret(admitted_secret: AdmittedCompressionSecret<'_>) -> Self {
        match admitted_secret {
            AdmittedCompressionSecret::Unkeyed => Self::Unkeyed,
            AdmittedCompressionSecret::Keyed(secret) => {
                let mut key = DerivedTreeKey([0_u8; CT_MERKLE_DERIVED_TREE_KEY_BYTES]);
                let mut kdf = Kmac::v256(
                    secret.expose_secret_bytes(),
                    CT_MERKLE_KEYED_PLAINTEXT_CUSTOMIZATION,
                );
                kdf.update(b"");
                kdf.finalize(&mut key.0);
                Self::Keyed(key)
            }
        }
    }

    fn absorb_leaf_frame<H: Hasher>(
        hasher: &mut H,
        leaf_index: u64,
        is_root: bool,
        total_byte_length: u64,
        leaf_byte_length: u32,
        segments: [&[u8]; 3],
    ) {
        hasher.update(&[CT_MERKLE_LEAF_NODE_DOMAIN_BYTE]);
        if is_root {
            hasher.update(&[CT_MERKLE_IS_ROOT_FLAG_BYTE]);
            hasher.update(&total_byte_length.to_le_bytes());
        } else {
            hasher.update(&[CT_MERKLE_NON_ROOT_FLAG_BYTE]);
        }
        hasher.update(&leaf_index.to_le_bytes());
        hasher.update(&leaf_byte_length.to_le_bytes());
        for segment in segments {
            if !segment.is_empty() {
                hasher.update(segment);
            }
        }
    }

    fn absorb_parent_frame<H: Hasher>(
        hasher: &mut H,
        is_root: bool,
        total_byte_length: u64,
        left_cv: &[u8],
        right_cv: &[u8],
    ) {
        hasher.update(&[CT_MERKLE_PARENT_NODE_DOMAIN_BYTE]);
        if is_root {
            hasher.update(&[CT_MERKLE_IS_ROOT_FLAG_BYTE]);
            hasher.update(&total_byte_length.to_le_bytes());
        } else {
            hasher.update(&[CT_MERKLE_NON_ROOT_FLAG_BYTE]);
        }
        hasher.update(left_cv);
        hasher.update(right_cv);
    }

    /// Computes `CV_leaf(leaf_index, b_root, segments)` streaming directly across up to three segments.
    pub(super) fn hash_leaf_segments(
        &self,
        leaf_index: u64,
        is_root: bool,
        total_byte_length: u64,
        leaf_byte_length: u32,
        segments: [&[u8]; 3],
    ) -> [u8; CT_MERKLE_CHAINING_VALUE_BYTES] {
        let mut out = [0_u8; CT_MERKLE_CHAINING_VALUE_BYTES];
        match self {
            Self::Unkeyed => {
                let mut h = CShake::v256(
                    CT_MERKLE_CSHAKE_FUNCTION_NAME,
                    CT_MERKLE_UNKEYED_TREE_CUSTOMIZATION,
                );
                Self::absorb_leaf_frame(
                    &mut h,
                    leaf_index,
                    is_root,
                    total_byte_length,
                    leaf_byte_length,
                    segments,
                );
                h.finalize(&mut out);
            }
            Self::Keyed(derived_key) => {
                let mut h = Kmac::v256(&derived_key.0, CT_MERKLE_UNKEYED_TREE_CUSTOMIZATION);
                Self::absorb_leaf_frame(
                    &mut h,
                    leaf_index,
                    is_root,
                    total_byte_length,
                    leaf_byte_length,
                    segments,
                );
                h.finalize(&mut out);
            }
        }
        out
    }

    /// Computes `CV_leaf(leaf_index, b_root, leaf_bytes)` for one contiguous leaf slice.
    pub(super) fn hash_leaf(
        &self,
        leaf_index: u64,
        is_root: bool,
        total_byte_length: u64,
        leaf_bytes: &[u8],
    ) -> Option<[u8; CT_MERKLE_CHAINING_VALUE_BYTES]> {
        let leaf_len_u32 = u32::try_from(leaf_bytes.len()).ok()?;
        Some(self.hash_leaf_segments(
            leaf_index,
            is_root,
            total_byte_length,
            leaf_len_u32,
            [leaf_bytes, b"", b""],
        ))
    }

    /// Computes `CV_parent(b_root, left_cv, right_cv)`.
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
                let mut h = CShake::v256(
                    CT_MERKLE_CSHAKE_FUNCTION_NAME,
                    CT_MERKLE_UNKEYED_TREE_CUSTOMIZATION,
                );
                Self::absorb_parent_frame(&mut h, is_root, total_byte_length, left_cv, right_cv);
                h.finalize(&mut out);
            }
            Self::Keyed(derived_key) => {
                let mut h = Kmac::v256(&derived_key.0, CT_MERKLE_UNKEYED_TREE_CUSTOMIZATION);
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

/// Computes the unbounded expected outboard byte length for error reporting when `total_byte_length` exceeds
/// `CT_MERKLE_MAX_OUTBOARD_BYTES`.
pub(super) fn compute_unbounded_outboard_bytes(total_byte_length: u64) -> usize {
    let total_leaves = CT_MERKLE_COMMITMENT_SCHEME_ID.total_leaf_count(total_byte_length);
    total_leaves
        .checked_sub(1)
        .and_then(|parents| {
            let parent_bytes = u64::try_from(CT_MERKLE_PARENT_NODE_BYTES).ok()?;
            parents.checked_mul(parent_bytes)
        })
        .and_then(|body| {
            let header_bytes = u64::try_from(OUTBOARD_HEADER_BYTES).ok()?;
            body.checked_add(header_bytes)
        })
        .and_then(|total| usize::try_from(total).ok())
        .unwrap_or(usize::MAX)
}

/// Reads the leading `8`-byte `u64le` length header from an outboard, slice proof, or audit path.
pub(super) fn read_outboard_header(bytes: &[u8]) -> Option<u64> {
    let prefix = bytes.get(..OUTBOARD_HEADER_BYTES)?;
    let header_arr: [u8; OUTBOARD_HEADER_BYTES] = prefix.try_into().ok()?;
    Some(u64::from_le_bytes(header_arr))
}

/// Reads the `128`-byte `(CV_L, CV_R)` parent node at pre-order slot `parent_slot` from `outboard_bytes`.
pub(super) fn read_parent_node(
    outboard_bytes: &[u8],
    parent_slot: u64,
) -> Option<ParentNodeSlices<'_>> {
    let slot_usize = usize::try_from(parent_slot).ok()?;
    let byte_offset = slot_usize
        .checked_mul(CT_MERKLE_PARENT_NODE_BYTES)?
        .checked_add(OUTBOARD_HEADER_BYTES)?;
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

/// Borrows the exact payload byte slice for `leaf_index` from `object_bytes`.
pub(super) fn leaf_slice_from_object(
    object_bytes: &[u8],
    total_byte_length: u64,
    leaf_index: u64,
) -> Option<&[u8]> {
    let leaf_len_u32 =
        CT_MERKLE_COMMITMENT_SCHEME_ID.expected_leaf_byte_length(LeafGeometryParams {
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

fn validate_sponge_customization(
    sponge_mode: CtMerkleSpongeMode,
    domain_tag: &[u8],
) -> CtMerkleCheckReturn {
    match sponge_mode {
        CtMerkleSpongeMode::UncustomizedShake256 => {
            if !domain_tag.is_empty() {
                return Err(CtMerkleError::InvalidSpongeCustomization {
                    sponge_mode,
                    domain_tag_bytes: domain_tag.len(),
                    max_domain_tag_bytes: CT_MERKLE_MAX_DOMAIN_TAG_BYTES,
                });
            }
            Ok(())
        }
        CtMerkleSpongeMode::DomainSeparatedCshake256 => {
            if domain_tag.is_empty() || domain_tag.len() > CT_MERKLE_MAX_DOMAIN_TAG_BYTES {
                return Err(CtMerkleError::InvalidSpongeCustomization {
                    sponge_mode,
                    domain_tag_bytes: domain_tag.len(),
                    max_domain_tag_bytes: CT_MERKLE_MAX_DOMAIN_TAG_BYTES,
                });
            }
            Ok(())
        }
    }
}

fn squeeze_sponge(
    sponge_mode: CtMerkleSpongeMode,
    domain_tag: &[u8],
    input_bytes: &[u8],
    output: &mut [u8],
) {
    match sponge_mode {
        CtMerkleSpongeMode::UncustomizedShake256 => {
            let mut shake = Shake::v256();
            shake.update(input_bytes);
            shake.finalize(output);
        }
        CtMerkleSpongeMode::DomainSeparatedCshake256 => {
            let mut cshake = CShake::v256(CT_MERKLE_CSHAKE_FUNCTION_NAME, domain_tag);
            cshake.update(input_bytes);
            cshake.finalize(output);
        }
    }
}

/// Executes [`super::interface::CtMerkleTreeEngineOperation::DigestBytes64`].
pub(super) fn execute_digest_bytes64(
    payload: CtMerkleDigestBytes64Payload<'_>,
) -> ExecuteCtMerkleTreeEngineReturn {
    validate_sponge_customization(payload.sponge_mode, payload.domain_tag)?;
    match payload.output_target {
        CtMerkleDigestOutputTarget::PublicFixed => {
            let mut out = [0_u8; CT_MERKLE_CHAINING_VALUE_BYTES];
            squeeze_sponge(
                payload.sponge_mode,
                payload.domain_tag,
                payload.input_bytes,
                &mut out,
            );
            Ok(ExecuteCtMerkleTreeEngineSuccessReturn::DigestedBytes64(
                CtMerkleDigestBytes64Output::PublicFixed(out),
            ))
        }
        CtMerkleDigestOutputTarget::SecretWrapped { output_secret_form } => {
            let actual_bytes = output_secret_form.declared_byte_length();
            if actual_bytes != CT_MERKLE_CHAINING_VALUE_BYTES {
                return Err(CtMerkleError::XofOutputLengthOutOfRange {
                    min_bytes: CT_MERKLE_CHAINING_VALUE_BYTES,
                    max_bytes: CT_MERKLE_CHAINING_VALUE_BYTES,
                    actual_bytes,
                });
            }
            let mut buf = vec![0_u8; CT_MERKLE_CHAINING_VALUE_BYTES];
            squeeze_sponge(
                payload.sponge_mode,
                payload.domain_tag,
                payload.input_bytes,
                &mut buf,
            );
            let wrapper = match SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: output_secret_form,
                secret_bytes: buf,
            }) {
                Ok(wrapper) => wrapper,
                Err(_) => {
                    return Err(CtMerkleError::XofOutputLengthOutOfRange {
                        min_bytes: CT_MERKLE_CHAINING_VALUE_BYTES,
                        max_bytes: CT_MERKLE_CHAINING_VALUE_BYTES,
                        actual_bytes,
                    });
                }
            };
            Ok(ExecuteCtMerkleTreeEngineSuccessReturn::DigestedBytes64(
                CtMerkleDigestBytes64Output::SecretWrapped(wrapper),
            ))
        }
    }
}

/// Executes [`super::interface::CtMerkleTreeEngineOperation::ExpandXof`].
pub(super) fn execute_expand_xof(
    payload: CtMerkleExpandXofPayload<'_>,
) -> ExecuteCtMerkleTreeEngineReturn {
    validate_sponge_customization(payload.sponge_mode, payload.domain_tag)?;
    match payload.output_target {
        CtMerkleXofOutputTarget::PublicStream { output_byte_length } => {
            if !(MIN_SECRET_BYTE_LENGTH..=CT_MERKLE_MAX_XOF_OUTPUT_BYTES)
                .contains(&output_byte_length)
            {
                return Err(CtMerkleError::XofOutputLengthOutOfRange {
                    min_bytes: MIN_SECRET_BYTE_LENGTH,
                    max_bytes: CT_MERKLE_MAX_XOF_OUTPUT_BYTES,
                    actual_bytes: output_byte_length,
                });
            }
            let mut out = vec![0_u8; output_byte_length];
            squeeze_sponge(
                payload.sponge_mode,
                payload.domain_tag,
                payload.input_bytes,
                &mut out,
            );
            Ok(ExecuteCtMerkleTreeEngineSuccessReturn::ExpandedXof(
                CtMerkleExpandXofOutput::PublicStream(out),
            ))
        }
        CtMerkleXofOutputTarget::SecretWrapped { output_secret_form } => {
            let actual_bytes = output_secret_form.declared_byte_length();
            if !(MIN_SECRET_BYTE_LENGTH..=CT_MERKLE_MAX_SECRET_XOF_OUTPUT_BYTES)
                .contains(&actual_bytes)
            {
                return Err(CtMerkleError::XofOutputLengthOutOfRange {
                    min_bytes: MIN_SECRET_BYTE_LENGTH,
                    max_bytes: CT_MERKLE_MAX_SECRET_XOF_OUTPUT_BYTES,
                    actual_bytes,
                });
            }
            let mut buf = vec![0_u8; actual_bytes];
            squeeze_sponge(
                payload.sponge_mode,
                payload.domain_tag,
                payload.input_bytes,
                &mut buf,
            );
            let wrapper = match SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: output_secret_form,
                secret_bytes: buf,
            }) {
                Ok(wrapper) => wrapper,
                Err(_) => {
                    return Err(CtMerkleError::XofOutputLengthOutOfRange {
                        min_bytes: MIN_SECRET_BYTE_LENGTH,
                        max_bytes: CT_MERKLE_MAX_SECRET_XOF_OUTPUT_BYTES,
                        actual_bytes,
                    });
                }
            };
            Ok(ExecuteCtMerkleTreeEngineSuccessReturn::ExpandedXof(
                CtMerkleExpandXofOutput::SecretWrapped(wrapper),
            ))
        }
    }
}
