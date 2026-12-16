//! Canonical `V1` encoders (`try_new`) and receipt decoders (`decode_receipt`) for [`HashingByteInputProduct`] and
//! [`HashingSliceRangeProduct`].

use protocol_products::merkle_commitment::MAX_VERIFIED_SLICE_BYTES;

use super::interface::{
    DecodeHashingByteInputParams, DecodeHashingByteInputReturn,
    DecodeHashingByteInputSuccessReturn, DecodeHashingSliceRangeParams,
    DecodeHashingSliceRangeReturn, DecodeHashingSliceRangeSuccessReturn, HashingBoundedField,
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputProductTryNewReturn, HashingByteInputRole, HashingByteInputView,
    HashingDeclarationError, HashingEncodingVersion, HashingSliceRangeForm,
    HashingSliceRangeProduct, HashingSliceRangeProductConstructorParams,
    HashingSliceRangeProductTryNewReturn, HashingSliceRangeView, MAX_HASHING_PUBLIC_INPUT_BYTES,
    MAX_HASHING_PUBLIC_INPUT_ENCODED_BYTES, MAX_HASHING_SLICE_RANGE_ENCODED_BYTES,
};

const BYTE_INPUT_V1_HEADER_BYTES: usize = 10;
const SLICE_RANGE_V1_FRAME_BYTES: usize = 17;

pub(super) fn read_u32_le_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

pub(super) fn read_u64_le_at(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let slice = bytes.get(offset..end)?;
    let arr: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

impl HashingByteInputProduct {
    /// Validates `params.form` and `params.view` against [`MAX_HASHING_PUBLIC_INPUT_BYTES`] and encodes the `V1`
    /// canonical byte-input frame.
    pub fn try_new(
        params: HashingByteInputProductConstructorParams,
    ) -> HashingByteInputProductTryNewReturn {
        let max_bytes = usize::try_from(params.form.max_payload_bytes).map_err(|_| {
            HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::ByteInputMaxPayloadBytes,
                min_bytes: 0,
                max_bytes: MAX_HASHING_PUBLIC_INPUT_BYTES,
                actual_bytes: usize::MAX,
            }
        })?;
        if max_bytes > MAX_HASHING_PUBLIC_INPUT_BYTES {
            return Err(HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::ByteInputMaxPayloadBytes,
                min_bytes: 0,
                max_bytes: MAX_HASHING_PUBLIC_INPUT_BYTES,
                actual_bytes: max_bytes,
            });
        }
        if params.view.input_role != params.form.input_role {
            return Err(HashingDeclarationError::ViewDoesNotMatchForm);
        }
        let payload_len = params.view.payload_bytes.len();
        if payload_len > max_bytes {
            return Err(HashingDeclarationError::PayloadExceedsFormBound {
                max_bytes,
                actual_bytes: payload_len,
            });
        }
        let payload_len_u32 = u32::try_from(payload_len).map_err(|_| {
            HashingDeclarationError::PayloadExceedsFormBound {
                max_bytes,
                actual_bytes: payload_len,
            }
        })?;
        let encoded_len = BYTE_INPUT_V1_HEADER_BYTES.checked_add(payload_len).ok_or(
            HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_PUBLIC_INPUT_ENCODED_BYTES,
                actual_encoded_bytes: usize::MAX,
            },
        )?;
        if encoded_len > MAX_HASHING_PUBLIC_INPUT_ENCODED_BYTES {
            return Err(HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_PUBLIC_INPUT_ENCODED_BYTES,
                actual_encoded_bytes: encoded_len,
            });
        }

        let mut canonical_bytes = Vec::with_capacity(encoded_len);
        canonical_bytes.push(HashingEncodingVersion::V1.wire_tag());
        canonical_bytes.push(params.form.input_role.wire_code());
        canonical_bytes.extend_from_slice(&params.form.max_payload_bytes.to_le_bytes());
        canonical_bytes.extend_from_slice(&payload_len_u32.to_le_bytes());
        canonical_bytes.extend_from_slice(&params.view.payload_bytes);

        Ok(Self {
            form: params.form,
            canonical_bytes,
        })
    }

    /// Returns this product's closed [`HashingByteInputForm`] without touching encoded bytes.
    #[must_use]
    pub const fn form(&self) -> HashingByteInputForm {
        self.form
    }

    /// Verifies `self.form == params.accepted_form` and decodes the `V1` canonical byte-input frame into a
    /// [`HashingByteInputView`].
    pub fn decode_receipt(
        &self,
        params: DecodeHashingByteInputParams,
    ) -> DecodeHashingByteInputReturn {
        if self.form != params.accepted_form {
            return Err(HashingDeclarationError::FormDescriptorMismatch);
        }
        let version_tag = self
            .canonical_bytes
            .first()
            .copied()
            .ok_or(HashingDeclarationError::EmptyCanonicalEncoding)?;
        let actual_len = self.canonical_bytes.len();
        if actual_len > MAX_HASHING_PUBLIC_INPUT_ENCODED_BYTES {
            return Err(HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_PUBLIC_INPUT_ENCODED_BYTES,
                actual_encoded_bytes: actual_len,
            });
        }
        match HashingEncodingVersion::try_from_wire_tag(version_tag)? {
            HashingEncodingVersion::V1 => {
                if actual_len < BYTE_INPUT_V1_HEADER_BYTES {
                    return Err(HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: BYTE_INPUT_V1_HEADER_BYTES,
                        actual_bytes: actual_len,
                    });
                }
                let role_code = self.canonical_bytes.get(1).copied().ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: BYTE_INPUT_V1_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let header_role = HashingByteInputRole::try_from_wire_code(role_code)?;
                let header_max_u32 = read_u32_le_at(&self.canonical_bytes, 2).ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: BYTE_INPUT_V1_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                if header_role != params.accepted_form.input_role
                    || header_max_u32 != params.accepted_form.max_payload_bytes
                {
                    return Err(HashingDeclarationError::EncodedHeaderTagMismatch);
                }
                let header_max = usize::try_from(header_max_u32).map_err(|_| {
                    HashingDeclarationError::FormBoundOutOfRange {
                        field: HashingBoundedField::ByteInputMaxPayloadBytes,
                        min_bytes: 0,
                        max_bytes: MAX_HASHING_PUBLIC_INPUT_BYTES,
                        actual_bytes: usize::MAX,
                    }
                })?;
                if header_max > MAX_HASHING_PUBLIC_INPUT_BYTES {
                    return Err(HashingDeclarationError::FormBoundOutOfRange {
                        field: HashingBoundedField::ByteInputMaxPayloadBytes,
                        min_bytes: 0,
                        max_bytes: MAX_HASHING_PUBLIC_INPUT_BYTES,
                        actual_bytes: header_max,
                    });
                }
                let payload_len_u32 = read_u32_le_at(&self.canonical_bytes, 6).ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: BYTE_INPUT_V1_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let payload_len = usize::try_from(payload_len_u32).map_err(|_| {
                    HashingDeclarationError::PayloadExceedsFormBound {
                        max_bytes: header_max,
                        actual_bytes: usize::MAX,
                    }
                })?;
                if payload_len > header_max {
                    return Err(HashingDeclarationError::PayloadExceedsFormBound {
                        max_bytes: header_max,
                        actual_bytes: payload_len,
                    });
                }
                let expected_total = BYTE_INPUT_V1_HEADER_BYTES.checked_add(payload_len).ok_or(
                    HashingDeclarationError::PayloadByteLengthMismatch {
                        expected_bytes: usize::MAX,
                        actual_bytes: actual_len,
                    },
                )?;
                if actual_len != expected_total {
                    return Err(HashingDeclarationError::PayloadByteLengthMismatch {
                        expected_bytes: expected_total,
                        actual_bytes: actual_len,
                    });
                }
                let payload_slice = self
                    .canonical_bytes
                    .get(BYTE_INPUT_V1_HEADER_BYTES..)
                    .ok_or(HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: BYTE_INPUT_V1_HEADER_BYTES,
                        actual_bytes: actual_len,
                    })?;
                Ok(DecodeHashingByteInputSuccessReturn {
                    view: HashingByteInputView {
                        input_role: header_role,
                        payload_bytes: payload_slice.to_vec(),
                    },
                })
            }
        }
    }
}

impl HashingSliceRangeProduct {
    /// Validates `params.form` and `params.view` against [`MAX_VERIFIED_SLICE_BYTES`] and checked `u64` offset addition,
    /// encoding the `17`-byte `V1` slice-range frame.
    pub fn try_new(
        params: HashingSliceRangeProductConstructorParams,
    ) -> HashingSliceRangeProductTryNewReturn {
        let max_bytes = usize::try_from(params.form.max_slice_bytes).map_err(|_| {
            HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::SliceMaxBytes,
                min_bytes: 0,
                max_bytes: MAX_VERIFIED_SLICE_BYTES,
                actual_bytes: usize::MAX,
            }
        })?;
        if max_bytes > MAX_VERIFIED_SLICE_BYTES {
            return Err(HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::SliceMaxBytes,
                min_bytes: 0,
                max_bytes: MAX_VERIFIED_SLICE_BYTES,
                actual_bytes: max_bytes,
            });
        }
        if params.view.slice_byte_length > params.form.max_slice_bytes {
            let actual_bytes = usize::try_from(params.view.slice_byte_length).unwrap_or(usize::MAX);
            return Err(HashingDeclarationError::PayloadExceedsFormBound {
                max_bytes,
                actual_bytes,
            });
        }
        if params
            .view
            .slice_start
            .checked_add(u64::from(params.view.slice_byte_length))
            .is_none()
        {
            return Err(HashingDeclarationError::SliceOffsetOverflow {
                slice_start: params.view.slice_start,
                slice_byte_length: params.view.slice_byte_length,
            });
        }

        let mut canonical_bytes = Vec::with_capacity(SLICE_RANGE_V1_FRAME_BYTES);
        canonical_bytes.push(HashingEncodingVersion::V1.wire_tag());
        canonical_bytes.extend_from_slice(&params.form.max_slice_bytes.to_le_bytes());
        canonical_bytes.extend_from_slice(&params.view.slice_start.to_le_bytes());
        canonical_bytes.extend_from_slice(&params.view.slice_byte_length.to_le_bytes());

        Ok(Self {
            form: params.form,
            canonical_bytes,
        })
    }

    /// Returns this product's closed [`HashingSliceRangeForm`] without touching encoded bytes.
    #[must_use]
    pub const fn form(&self) -> HashingSliceRangeForm {
        self.form
    }

    /// Verifies `self.form == params.accepted_form` and decodes the `17`-byte `V1` slice-range frame.
    pub fn decode_receipt(
        &self,
        params: DecodeHashingSliceRangeParams,
    ) -> DecodeHashingSliceRangeReturn {
        if self.form != params.accepted_form {
            return Err(HashingDeclarationError::FormDescriptorMismatch);
        }
        let version_tag = self
            .canonical_bytes
            .first()
            .copied()
            .ok_or(HashingDeclarationError::EmptyCanonicalEncoding)?;
        let actual_len = self.canonical_bytes.len();
        if actual_len > MAX_HASHING_SLICE_RANGE_ENCODED_BYTES {
            return Err(HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_SLICE_RANGE_ENCODED_BYTES,
                actual_encoded_bytes: actual_len,
            });
        }
        match HashingEncodingVersion::try_from_wire_tag(version_tag)? {
            HashingEncodingVersion::V1 => {
                if actual_len < SLICE_RANGE_V1_FRAME_BYTES {
                    return Err(HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: SLICE_RANGE_V1_FRAME_BYTES,
                        actual_bytes: actual_len,
                    });
                }
                if actual_len != SLICE_RANGE_V1_FRAME_BYTES {
                    return Err(HashingDeclarationError::PayloadByteLengthMismatch {
                        expected_bytes: SLICE_RANGE_V1_FRAME_BYTES,
                        actual_bytes: actual_len,
                    });
                }
                let header_max_u32 = read_u32_le_at(&self.canonical_bytes, 1).ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: SLICE_RANGE_V1_FRAME_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                if header_max_u32 != params.accepted_form.max_slice_bytes {
                    return Err(HashingDeclarationError::EncodedHeaderTagMismatch);
                }
                let max_bytes = usize::try_from(header_max_u32).map_err(|_| {
                    HashingDeclarationError::FormBoundOutOfRange {
                        field: HashingBoundedField::SliceMaxBytes,
                        min_bytes: 0,
                        max_bytes: MAX_VERIFIED_SLICE_BYTES,
                        actual_bytes: usize::MAX,
                    }
                })?;
                if max_bytes > MAX_VERIFIED_SLICE_BYTES {
                    return Err(HashingDeclarationError::FormBoundOutOfRange {
                        field: HashingBoundedField::SliceMaxBytes,
                        min_bytes: 0,
                        max_bytes: MAX_VERIFIED_SLICE_BYTES,
                        actual_bytes: max_bytes,
                    });
                }
                let slice_start = read_u64_le_at(&self.canonical_bytes, 5).ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: SLICE_RANGE_V1_FRAME_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let slice_byte_length = read_u32_le_at(&self.canonical_bytes, 13).ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: SLICE_RANGE_V1_FRAME_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                if slice_byte_length > header_max_u32 {
                    let actual_bytes = usize::try_from(slice_byte_length).unwrap_or(usize::MAX);
                    return Err(HashingDeclarationError::PayloadExceedsFormBound {
                        max_bytes,
                        actual_bytes,
                    });
                }
                if slice_start
                    .checked_add(u64::from(slice_byte_length))
                    .is_none()
                {
                    return Err(HashingDeclarationError::SliceOffsetOverflow {
                        slice_start,
                        slice_byte_length,
                    });
                }
                Ok(DecodeHashingSliceRangeSuccessReturn {
                    view: HashingSliceRangeView {
                        slice_start,
                        slice_byte_length,
                    },
                })
            }
        }
    }
}
