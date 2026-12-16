//! Canonical `V1` encoder (`try_new`) and receipt decoder (`decode_receipt`) for [`HashingVerifiedBytesProduct`].

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MAX_VERIFIED_SLICE_BYTES, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot,
    MerkleRootConstructorParams,
};

use super::interface::{
    DecodeHashingVerifiedBytesParams, DecodeHashingVerifiedBytesReturn,
    DecodeHashingVerifiedBytesSuccessReturn, HashingBoundedField, HashingDeclarationError,
    HashingEncodingVersion, HashingVerifiedBytesForm, HashingVerifiedBytesProduct,
    HashingVerifiedBytesProductConstructorParams, HashingVerifiedBytesProductTryNewReturn,
    HashingVerifiedBytesView, MAX_HASHING_VERIFIED_BYTES_ENCODED_BYTES,
};
use super::public_products::{read_u32_le_at, read_u64_le_at};

const VERIFIED_BYTES_V1_HEADER_BYTES: usize = 91;

fn check_verified_slice_bounds(
    max_slice_bytes_u32: u32,
    total_byte_length: u64,
    slice_start: u64,
    verified_len: usize,
) -> Option<HashingDeclarationError> {
    let Ok(max_slice) = usize::try_from(max_slice_bytes_u32) else {
        return Some(HashingDeclarationError::FormBoundOutOfRange {
            field: HashingBoundedField::SliceMaxBytes,
            min_bytes: 0,
            max_bytes: MAX_VERIFIED_SLICE_BYTES,
            actual_bytes: usize::MAX,
        });
    };
    if max_slice > MAX_VERIFIED_SLICE_BYTES {
        return Some(HashingDeclarationError::FormBoundOutOfRange {
            field: HashingBoundedField::SliceMaxBytes,
            min_bytes: 0,
            max_bytes: MAX_VERIFIED_SLICE_BYTES,
            actual_bytes: max_slice,
        });
    }
    if verified_len > max_slice {
        return Some(HashingDeclarationError::PayloadExceedsFormBound {
            max_bytes: max_slice,
            actual_bytes: verified_len,
        });
    }
    if total_byte_length == 0 {
        if slice_start != 0 || verified_len != 0 {
            return Some(HashingDeclarationError::VerifiedSliceOutOfObjectBounds {
                total_byte_length,
                slice_start,
                slice_byte_length: verified_len,
            });
        }
    } else {
        if verified_len == 0 {
            return Some(HashingDeclarationError::VerifiedSliceOutOfObjectBounds {
                total_byte_length,
                slice_start,
                slice_byte_length: 0,
            });
        }
        let Ok(len_u64) = u64::try_from(verified_len) else {
            return Some(HashingDeclarationError::VerifiedSliceOutOfObjectBounds {
                total_byte_length,
                slice_start,
                slice_byte_length: verified_len,
            });
        };
        let Some(slice_end) = slice_start.checked_add(len_u64) else {
            return Some(HashingDeclarationError::VerifiedSliceOutOfObjectBounds {
                total_byte_length,
                slice_start,
                slice_byte_length: verified_len,
            });
        };
        if slice_end > total_byte_length {
            return Some(HashingDeclarationError::VerifiedSliceOutOfObjectBounds {
                total_byte_length,
                slice_start,
                slice_byte_length: verified_len,
            });
        }
    }
    None
}

impl HashingVerifiedBytesProduct {
    /// Enforces Option C1 `CtMerkle512_4kV1` on `PlaintextPublic`, closed `(form, view)` variant and `MerkleRoot`
    /// agreement, [`MAX_VERIFIED_SLICE_BYTES`], and `0`-byte vs non-empty object bounds, encoding the `91`-byte `V1`
    /// header plus `verified_bytes`.
    pub fn try_new(
        params: HashingVerifiedBytesProductConstructorParams,
    ) -> HashingVerifiedBytesProductTryNewReturn {
        let max_slice = usize::try_from(params.form.max_slice_bytes()).map_err(|_| {
            HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::SliceMaxBytes,
                min_bytes: 0,
                max_bytes: MAX_VERIFIED_SLICE_BYTES,
                actual_bytes: usize::MAX,
            }
        })?;
        if max_slice > MAX_VERIFIED_SLICE_BYTES {
            return Err(HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::SliceMaxBytes,
                min_bytes: 0,
                max_bytes: MAX_VERIFIED_SLICE_BYTES,
                actual_bytes: max_slice,
            });
        }

        let (root, total_byte_length, slice_start, verified_bytes) =
            match (params.form, &params.view) {
                (
                    HashingVerifiedBytesForm::PlaintextPublic { .. },
                    HashingVerifiedBytesView::PlaintextPublic {
                        root,
                        total_byte_length,
                        slice_start,
                        verified_bytes,
                    },
                ) => {
                    if root.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1 {
                        return Err(
                            HashingDeclarationError::PublicOrClaimSetRequiresCtMerkle512 {
                                actual_scheme_id: root.scheme_id(),
                            },
                        );
                    }
                    (
                        *root,
                        *total_byte_length,
                        *slice_start,
                        verified_bytes.as_slice(),
                    )
                }
                (
                    HashingVerifiedBytesForm::PlaintextKeyed {
                        scheme_id: form_scheme,
                        ..
                    },
                    HashingVerifiedBytesView::PlaintextKeyed {
                        scheme_id: view_scheme,
                        root,
                        total_byte_length,
                        slice_start,
                        verified_bytes,
                    },
                )
                | (
                    HashingVerifiedBytesForm::Ciphertext {
                        scheme_id: form_scheme,
                        ..
                    },
                    HashingVerifiedBytesView::Ciphertext {
                        scheme_id: view_scheme,
                        root,
                        total_byte_length,
                        slice_start,
                        verified_bytes,
                    },
                )
                | (
                    HashingVerifiedBytesForm::Sidecar {
                        scheme_id: form_scheme,
                        ..
                    },
                    HashingVerifiedBytesView::Sidecar {
                        scheme_id: view_scheme,
                        root,
                        total_byte_length,
                        slice_start,
                        verified_bytes,
                    },
                ) => {
                    if form_scheme != *view_scheme || root.scheme_id() != form_scheme {
                        return Err(HashingDeclarationError::ViewDoesNotMatchForm);
                    }
                    (
                        *root,
                        *total_byte_length,
                        *slice_start,
                        verified_bytes.as_slice(),
                    )
                }
                (
                    HashingVerifiedBytesForm::PlaintextPublic { .. },
                    HashingVerifiedBytesView::PlaintextKeyed { .. }
                    | HashingVerifiedBytesView::Ciphertext { .. }
                    | HashingVerifiedBytesView::Sidecar { .. },
                )
                | (
                    HashingVerifiedBytesForm::PlaintextKeyed { .. },
                    HashingVerifiedBytesView::PlaintextPublic { .. }
                    | HashingVerifiedBytesView::Ciphertext { .. }
                    | HashingVerifiedBytesView::Sidecar { .. },
                )
                | (
                    HashingVerifiedBytesForm::Ciphertext { .. },
                    HashingVerifiedBytesView::PlaintextPublic { .. }
                    | HashingVerifiedBytesView::PlaintextKeyed { .. }
                    | HashingVerifiedBytesView::Sidecar { .. },
                )
                | (
                    HashingVerifiedBytesForm::Sidecar { .. },
                    HashingVerifiedBytesView::PlaintextPublic { .. }
                    | HashingVerifiedBytesView::PlaintextKeyed { .. }
                    | HashingVerifiedBytesView::Ciphertext { .. },
                ) => return Err(HashingDeclarationError::ViewDoesNotMatchForm),
            };

        if let Some(err) = check_verified_slice_bounds(
            params.form.max_slice_bytes(),
            total_byte_length,
            slice_start,
            verified_bytes.len(),
        ) {
            return Err(err);
        }

        let verified_len_u32 = u32::try_from(verified_bytes.len()).map_err(|_| {
            HashingDeclarationError::PayloadExceedsFormBound {
                max_bytes: max_slice,
                actual_bytes: verified_bytes.len(),
            }
        })?;
        let encoded_len = VERIFIED_BYTES_V1_HEADER_BYTES
            .checked_add(verified_bytes.len())
            .ok_or(HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_VERIFIED_BYTES_ENCODED_BYTES,
                actual_encoded_bytes: usize::MAX,
            })?;
        if encoded_len > MAX_HASHING_VERIFIED_BYTES_ENCODED_BYTES {
            return Err(HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_VERIFIED_BYTES_ENCODED_BYTES,
                actual_encoded_bytes: encoded_len,
            });
        }

        let mut canonical_bytes = Vec::with_capacity(encoded_len);
        canonical_bytes.push(HashingEncodingVersion::V1.wire_tag());
        canonical_bytes.push(params.form.variant_wire_code());
        canonical_bytes.push(params.form.scheme_id().wire_code());
        canonical_bytes.extend_from_slice(&params.form.max_slice_bytes().to_le_bytes());
        canonical_bytes.extend_from_slice(&root.to_bytes());
        canonical_bytes.extend_from_slice(&total_byte_length.to_le_bytes());
        canonical_bytes.extend_from_slice(&slice_start.to_le_bytes());
        canonical_bytes.extend_from_slice(&verified_len_u32.to_le_bytes());
        canonical_bytes.extend_from_slice(verified_bytes);

        Ok(Self {
            form: params.form,
            canonical_bytes,
        })
    }

    /// Returns this product's closed [`HashingVerifiedBytesForm`] without touching encoded bytes.
    #[must_use]
    pub const fn form(&self) -> HashingVerifiedBytesForm {
        self.form
    }

    /// Verifies `self.form == params.accepted_form` and decodes the `91`-byte `V1` header plus `verified_bytes` into
    /// the matching [`HashingVerifiedBytesView`] variant.
    pub fn decode_receipt(
        &self,
        params: DecodeHashingVerifiedBytesParams,
    ) -> DecodeHashingVerifiedBytesReturn {
        if self.form != params.accepted_form {
            return Err(HashingDeclarationError::FormDescriptorMismatch);
        }
        let version_tag = self
            .canonical_bytes
            .first()
            .copied()
            .ok_or(HashingDeclarationError::EmptyCanonicalEncoding)?;
        let actual_len = self.canonical_bytes.len();
        if actual_len > MAX_HASHING_VERIFIED_BYTES_ENCODED_BYTES {
            return Err(HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_VERIFIED_BYTES_ENCODED_BYTES,
                actual_encoded_bytes: actual_len,
            });
        }
        match HashingEncodingVersion::try_from_wire_tag(version_tag)? {
            HashingEncodingVersion::V1 => {
                if actual_len < VERIFIED_BYTES_V1_HEADER_BYTES {
                    return Err(HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: VERIFIED_BYTES_V1_HEADER_BYTES,
                        actual_bytes: actual_len,
                    });
                }
                let variant_wire_code = self.canonical_bytes.get(1).copied().ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: VERIFIED_BYTES_V1_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                if !(1_u8..=4_u8).contains(&variant_wire_code)
                    || variant_wire_code != params.accepted_form.variant_wire_code()
                {
                    return Err(HashingDeclarationError::EncodedHeaderTagMismatch);
                }
                let scheme_wire_code = self.canonical_bytes.get(2).copied().ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: VERIFIED_BYTES_V1_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let decoded_scheme = CommitmentSchemeId::try_from_wire_code(scheme_wire_code)
                    .map_err(HashingDeclarationError::MerkleCommitment)?;
                if matches!(
                    params.accepted_form,
                    HashingVerifiedBytesForm::PlaintextPublic { .. }
                ) && decoded_scheme != CommitmentSchemeId::CtMerkle512_4kV1
                {
                    return Err(
                        HashingDeclarationError::PublicOrClaimSetRequiresCtMerkle512 {
                            actual_scheme_id: decoded_scheme,
                        },
                    );
                }
                if decoded_scheme != params.accepted_form.scheme_id() {
                    return Err(HashingDeclarationError::EncodedHeaderTagMismatch);
                }
                let header_max_u32 = read_u32_le_at(&self.canonical_bytes, 3).ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: VERIFIED_BYTES_V1_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                if header_max_u32 != params.accepted_form.max_slice_bytes() {
                    return Err(HashingDeclarationError::EncodedHeaderTagMismatch);
                }
                let root_slice = self.canonical_bytes.get(7..71).ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: VERIFIED_BYTES_V1_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let root_bytes: [u8; MERKLE_ROOT_BYTE_LENGTH] =
                    root_slice.try_into().map_err(|_| {
                        HashingDeclarationError::TruncatedCanonicalFrame {
                            minimum_bytes: VERIFIED_BYTES_V1_HEADER_BYTES,
                            actual_bytes: actual_len,
                        }
                    })?;
                let root = MerkleRoot::try_new(MerkleRootConstructorParams {
                    scheme_id: decoded_scheme,
                    bytes: root_bytes,
                })
                .map_err(HashingDeclarationError::MerkleCommitment)?;

                let total_byte_length = read_u64_le_at(&self.canonical_bytes, 71).ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: VERIFIED_BYTES_V1_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let slice_start = read_u64_le_at(&self.canonical_bytes, 79).ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: VERIFIED_BYTES_V1_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let verified_len_u32 = read_u32_le_at(&self.canonical_bytes, 87).ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: VERIFIED_BYTES_V1_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let verified_len = usize::try_from(verified_len_u32).map_err(|_| {
                    HashingDeclarationError::PayloadByteLengthMismatch {
                        expected_bytes: usize::MAX,
                        actual_bytes: actual_len,
                    }
                })?;
                let expected_total = VERIFIED_BYTES_V1_HEADER_BYTES
                    .checked_add(verified_len)
                    .ok_or(HashingDeclarationError::PayloadByteLengthMismatch {
                        expected_bytes: usize::MAX,
                        actual_bytes: actual_len,
                    })?;
                if actual_len != expected_total {
                    return Err(HashingDeclarationError::PayloadByteLengthMismatch {
                        expected_bytes: expected_total,
                        actual_bytes: actual_len,
                    });
                }
                if let Some(err) = check_verified_slice_bounds(
                    header_max_u32,
                    total_byte_length,
                    slice_start,
                    verified_len,
                ) {
                    return Err(err);
                }

                let payload_slice = self
                    .canonical_bytes
                    .get(VERIFIED_BYTES_V1_HEADER_BYTES..)
                    .ok_or(HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: VERIFIED_BYTES_V1_HEADER_BYTES,
                        actual_bytes: actual_len,
                    })?;
                let verified_bytes = payload_slice.to_vec();
                let view = match params.accepted_form {
                    HashingVerifiedBytesForm::PlaintextPublic { .. } => {
                        HashingVerifiedBytesView::PlaintextPublic {
                            root,
                            total_byte_length,
                            slice_start,
                            verified_bytes,
                        }
                    }
                    HashingVerifiedBytesForm::PlaintextKeyed { scheme_id, .. } => {
                        HashingVerifiedBytesView::PlaintextKeyed {
                            scheme_id,
                            root,
                            total_byte_length,
                            slice_start,
                            verified_bytes,
                        }
                    }
                    HashingVerifiedBytesForm::Ciphertext { scheme_id, .. } => {
                        HashingVerifiedBytesView::Ciphertext {
                            scheme_id,
                            root,
                            total_byte_length,
                            slice_start,
                            verified_bytes,
                        }
                    }
                    HashingVerifiedBytesForm::Sidecar { scheme_id, .. } => {
                        HashingVerifiedBytesView::Sidecar {
                            scheme_id,
                            root,
                            total_byte_length,
                            slice_start,
                            verified_bytes,
                        }
                    }
                };

                Ok(DecodeHashingVerifiedBytesSuccessReturn { view })
            }
        }
    }
}
