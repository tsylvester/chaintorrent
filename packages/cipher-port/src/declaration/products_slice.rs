//! `CipherSliceView` block-bound projections and window validation, and `CipherSliceProduct` `V1` canonical encoder, receipt decoder, and chunk-folded `keyed_digest` (`CR-01`).

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, DeploymentIdView,
};
use protocol_products::piece_geometry::{
    CounterLayout, GroupIndex, GroupIndexConstructorParams, MIN_PIECE_SIZE_BYTES,
};

use super::interface::{
    CIPHER_BLOCK_BYTES, CIPHER_SLICE_V1_PREFIX_BYTES, CipherBlockCountReturn,
    CipherBlockIndexReturn, CipherCounterWindow, CipherCounterWindowCheckReturn,
    CipherDeclarationError, CipherEncodingVersion, CipherKeyedDigestReturn,
    CipherPublicKeyedDigestParams, CipherSliceDecodeReceiptReturn, CipherSliceFormDescriptor,
    CipherSlicePayloadKind, CipherSliceProduct, CipherSliceProductConstructorParams,
    CipherSliceProductTryNewReturn, CipherSliceReceiptParams, CipherSliceView,
    MAX_CIPHER_SLICE_BYTES, MAX_CIPHER_SLICE_ENCODED_BYTES, MAX_PIECE_GROUP_SIZE_BYTES,
};
use super::interface_products::InternalUnitReturn;
use super::keyed_digest_and_error::{PRODUCT_TAG_CIPHER_SLICE, compute_cipher_public_keyed_digest};

impl CipherSliceView {
    /// Projects the closed [`CipherSliceFormDescriptor`] from `(self.payload_kind, self.counter_layout)`.
    #[must_use]
    pub const fn form_descriptor(&self) -> CipherSliceFormDescriptor {
        CipherSliceFormDescriptor::resolve(self.payload_kind, self.counter_layout)
    }

    /// Computes the checked count of `16`-byte AES-CTR cipher blocks covered by `self.slice_bytes`.
    pub fn block_count(&self) -> CipherBlockCountReturn {
        if self.slice_bytes.is_empty() {
            return Err(CipherDeclarationError::EmptySlicePayload);
        }
        let max_slice_usize = usize::try_from(MAX_CIPHER_SLICE_BYTES)
            .map_err(|_| CipherDeclarationError::ArithmeticOverflow)?;
        if self.slice_bytes.len() > max_slice_usize {
            return Err(CipherDeclarationError::SliceLengthExceedsMaximum {
                max_bytes: MAX_CIPHER_SLICE_BYTES,
                actual_bytes: self.slice_bytes.len(),
            });
        }
        let slice_len_u32 = u32::try_from(self.slice_bytes.len())
            .map_err(|_| CipherDeclarationError::ArithmeticOverflow)?;
        let full_blocks = slice_len_u32
            .checked_div(CIPHER_BLOCK_BYTES)
            .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
        let rem = slice_len_u32
            .checked_rem(CIPHER_BLOCK_BYTES)
            .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
        if rem == 0 {
            Ok(full_blocks)
        } else {
            full_blocks
                .checked_add(1)
                .ok_or(CipherDeclarationError::ArithmeticOverflow)
        }
    }

    /// Computes the checked inclusive ending `16`-byte AES-CTR block counter index, refusing counter wraparound.
    pub fn ending_block_index(&self) -> CipherBlockIndexReturn {
        let block_count = self.block_count()?;
        let span_minus_one = block_count
            .checked_sub(1)
            .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
        let Some(ending) = self
            .starting_block_index
            .checked_add(u64::from(span_minus_one))
        else {
            return Err(CipherDeclarationError::CounterBlockOverflow {
                counter_layout: self.counter_layout,
                starting_block_index: self.starting_block_index,
                block_count,
            });
        };
        if u128::from(ending) >= self.counter_layout.max_blocks() {
            return Err(CipherDeclarationError::CounterBlockOverflow {
                counter_layout: self.counter_layout,
                starting_block_index: self.starting_block_index,
                block_count,
            });
        }
        Ok(ending)
    }

    /// Returns `Some(1..=15)` when `self.slice_bytes` ends with a partial `16`-byte block, or `None` when block-aligned.
    #[must_use]
    pub fn trailing_partial_block_bytes(&self) -> Option<u8> {
        let len_u32 = u32::try_from(self.slice_bytes.len()).ok()?;
        let rem = len_u32.checked_rem(CIPHER_BLOCK_BYTES)?;
        if rem == 0 {
            None
        } else {
            u8::try_from(rem).ok()
        }
    }

    /// Verifies exact counter-layout, group-index, group-offset, starting-block, length, and final-flag agreement against `window`.
    pub fn validate_against_window(
        &self,
        window: &CipherCounterWindow,
    ) -> CipherCounterWindowCheckReturn {
        if self.counter_layout != window.counter_layout() {
            return Err(CipherDeclarationError::CounterLayoutMismatch {
                expected_layout: window.counter_layout(),
                actual_layout: self.counter_layout,
            });
        }
        let slice_len_u32 = u32::try_from(self.slice_bytes.len())
            .map_err(|_| CipherDeclarationError::ArithmeticOverflow)?;
        if self.group_index != window.group_index()
            || self.group_byte_offset != window.group_byte_offset()
            || self.starting_block_index != window.starting_block_index()
            || slice_len_u32 != window.slice_byte_length()
            || self.is_final_deployment_slice != window.is_final_deployment_slice()
        {
            return Err(CipherDeclarationError::SliceWindowMismatch {
                expected_starting_block_index: window.starting_block_index(),
                actual_starting_block_index: self.starting_block_index,
                expected_byte_length: window.slice_byte_length(),
                actual_byte_length: slice_len_u32,
                expected_is_final: window.is_final_deployment_slice(),
                actual_is_final: self.is_final_deployment_slice,
            });
        }
        let ending = self.ending_block_index()?;
        if ending != window.ending_block_index() {
            return Err(CipherDeclarationError::SliceWindowMismatch {
                expected_starting_block_index: window.starting_block_index(),
                actual_starting_block_index: self.starting_block_index,
                expected_byte_length: window.slice_byte_length(),
                actual_byte_length: slice_len_u32,
                expected_is_final: window.is_final_deployment_slice(),
                actual_is_final: self.is_final_deployment_slice,
            });
        }
        Ok(*window)
    }
}

fn validate_cipher_slice_geometry_and_bounds(
    counter_layout: CounterLayout,
    group_index: GroupIndex,
    group_byte_offset: u32,
    starting_block_index: u64,
    is_final_deployment_slice: bool,
    slice_bytes: &[u8],
) -> InternalUnitReturn {
    if slice_bytes.is_empty() {
        return Err(CipherDeclarationError::EmptySlicePayload);
    }
    let max_slice_usize = usize::try_from(MAX_CIPHER_SLICE_BYTES)
        .map_err(|_| CipherDeclarationError::ArithmeticOverflow)?;
    if slice_bytes.len() > max_slice_usize {
        return Err(CipherDeclarationError::SliceLengthExceedsMaximum {
            max_bytes: MAX_CIPHER_SLICE_BYTES,
            actual_bytes: slice_bytes.len(),
        });
    }
    let slice_byte_length =
        u32::try_from(slice_bytes.len()).map_err(|_| CipherDeclarationError::ArithmeticOverflow)?;
    if group_byte_offset.checked_rem(CIPHER_BLOCK_BYTES) != Some(0) {
        return Err(CipherDeclarationError::GroupOffsetNotBlockAligned {
            block_bytes: CIPHER_BLOCK_BYTES,
            group_byte_offset,
        });
    }
    let rem_u32 = slice_byte_length
        .checked_rem(CIPHER_BLOCK_BYTES)
        .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
    if !is_final_deployment_slice && rem_u32 != 0 {
        return Err(CipherDeclarationError::NonTerminalSliceNotBlockAligned {
            block_bytes: CIPHER_BLOCK_BYTES,
            slice_byte_length,
        });
    }
    let slice_end_in_group = u64::from(group_byte_offset)
        .checked_add(u64::from(slice_byte_length))
        .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
    if slice_end_in_group > u64::from(MAX_PIECE_GROUP_SIZE_BYTES) {
        return Err(CipherDeclarationError::SliceExceedsGroupBounds {
            group_index: group_index.index(),
            group_byte_length: MAX_PIECE_GROUP_SIZE_BYTES,
            group_byte_offset,
            slice_byte_length,
        });
    }
    let offset_blocks = u64::from(
        group_byte_offset
            .checked_div(CIPHER_BLOCK_BYTES)
            .ok_or(CipherDeclarationError::ArithmeticOverflow)?,
    );
    let min_blocks_per_group = u64::from(
        MIN_PIECE_SIZE_BYTES
            .checked_div(CIPHER_BLOCK_BYTES)
            .ok_or(CipherDeclarationError::ArithmeticOverflow)?,
    );
    let max_blocks_per_group = u64::from(
        MAX_PIECE_GROUP_SIZE_BYTES
            .checked_div(CIPHER_BLOCK_BYTES)
            .ok_or(CipherDeclarationError::ArithmeticOverflow)?,
    );
    if group_index.index() == 0 {
        if starting_block_index != offset_blocks {
            return Err(CipherDeclarationError::GroupCounterOffsetMismatch {
                group_index: 0,
                group_byte_offset,
                starting_block_index,
            });
        }
    } else {
        let Some(group_start_block) = starting_block_index.checked_sub(offset_blocks) else {
            return Err(CipherDeclarationError::GroupCounterOffsetMismatch {
                group_index: group_index.index(),
                group_byte_offset,
                starting_block_index,
            });
        };
        if group_start_block.checked_rem(group_index.index()) != Some(0) {
            return Err(CipherDeclarationError::GroupCounterOffsetMismatch {
                group_index: group_index.index(),
                group_byte_offset,
                starting_block_index,
            });
        }
        let blocks_per_group = group_start_block
            .checked_div(group_index.index())
            .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
        if blocks_per_group < min_blocks_per_group
            || blocks_per_group > max_blocks_per_group
            || blocks_per_group.checked_rem(min_blocks_per_group) != Some(0)
        {
            return Err(CipherDeclarationError::GroupCounterOffsetMismatch {
                group_index: group_index.index(),
                group_byte_offset,
                starting_block_index,
            });
        }
        let implied_group_bytes_u64 = blocks_per_group
            .checked_mul(u64::from(CIPHER_BLOCK_BYTES))
            .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
        let implied_group_bytes = u32::try_from(implied_group_bytes_u64)
            .map_err(|_| CipherDeclarationError::ArithmeticOverflow)?;
        if slice_end_in_group > u64::from(implied_group_bytes) {
            return Err(CipherDeclarationError::SliceExceedsGroupBounds {
                group_index: group_index.index(),
                group_byte_length: implied_group_bytes,
                group_byte_offset,
                slice_byte_length,
            });
        }
    }
    let deployment_start_byte = u128::from(starting_block_index)
        .checked_mul(u128::from(CIPHER_BLOCK_BYTES))
        .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
    let deployment_end_byte = deployment_start_byte
        .checked_add(u128::from(slice_byte_length))
        .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
    let max_addressable_bytes = counter_layout.max_addressable_bytes();
    if u128::from(starting_block_index) >= counter_layout.max_blocks() {
        return Err(CipherDeclarationError::ExtentExceedsMaxAddressableBytes {
            counter_layout,
            max_addressable_bytes,
            actual_end_byte: deployment_end_byte,
        });
    }
    let full_blocks = slice_byte_length
        .checked_div(CIPHER_BLOCK_BYTES)
        .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
    let block_count = if rem_u32 == 0 {
        full_blocks
    } else {
        full_blocks
            .checked_add(1)
            .ok_or(CipherDeclarationError::ArithmeticOverflow)?
    };
    let span_minus_one = block_count
        .checked_sub(1)
        .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
    let Some(ending_block_index) = starting_block_index.checked_add(u64::from(span_minus_one))
    else {
        return Err(CipherDeclarationError::CounterBlockOverflow {
            counter_layout,
            starting_block_index,
            block_count,
        });
    };
    if u128::from(ending_block_index) >= counter_layout.max_blocks() {
        return Err(CipherDeclarationError::CounterBlockOverflow {
            counter_layout,
            starting_block_index,
            block_count,
        });
    }
    if deployment_end_byte > max_addressable_bytes {
        return Err(CipherDeclarationError::ExtentExceedsMaxAddressableBytes {
            counter_layout,
            max_addressable_bytes,
            actual_end_byte: deployment_end_byte,
        });
    }
    Ok(())
}

impl CipherSliceProduct {
    /// Validates alignment, group containment, and counter bounds and serializes the `93 + N`-byte `V1` canonical encoding.
    pub fn try_new(params: CipherSliceProductConstructorParams) -> CipherSliceProductTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(CipherDeclarationError::SliceFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        let deployment_view = params
            .view
            .deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            })
            .map_err(CipherDeclarationError::DeploymentIdentity)?;
        validate_cipher_slice_geometry_and_bounds(
            params.view.counter_layout,
            params.view.group_index,
            params.view.group_byte_offset,
            params.view.starting_block_index,
            params.view.is_final_deployment_slice,
            &params.view.slice_bytes,
        )?;
        let slice_len_u32 = u32::try_from(params.view.slice_bytes.len())
            .map_err(|_| CipherDeclarationError::ArithmeticOverflow)?;
        let total_len = CIPHER_SLICE_V1_PREFIX_BYTES
            .checked_add(params.view.slice_bytes.len())
            .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
        if total_len > MAX_CIPHER_SLICE_ENCODED_BYTES {
            return Err(CipherDeclarationError::ProductEncodingExceedsMaximum {
                max_bytes: MAX_CIPHER_SLICE_ENCODED_BYTES,
                actual_bytes: total_len,
            });
        }
        let mut encoding = Vec::with_capacity(total_len);
        encoding.push(CipherEncodingVersion::V1.wire_code());
        encoding.push(params.form_descriptor.wire_code());
        encoding.push(params.view.payload_kind.wire_code());
        encoding.push(params.view.counter_layout.wire_code());
        encoding.extend_from_slice(&deployment_view.bytes);
        encoding.extend_from_slice(&params.view.group_index.index().to_be_bytes());
        encoding.extend_from_slice(&params.view.group_byte_offset.to_be_bytes());
        encoding.extend_from_slice(&params.view.starting_block_index.to_be_bytes());
        encoding.push(u8::from(params.view.is_final_deployment_slice));
        encoding.extend_from_slice(&slice_len_u32.to_be_bytes());
        encoding.extend_from_slice(&params.view.slice_bytes);
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Returns the closed [`CipherSliceFormDescriptor`] without reading encoded bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> CipherSliceFormDescriptor {
        self.form_descriptor
    }

    /// Enforces pre-parse byte ceiling, `V1` version admission, header agreement, alignment, group containment, and counter bounds, returning [`CipherSliceView`].
    pub fn decode_receipt(
        &self,
        params: CipherSliceReceiptParams,
    ) -> CipherSliceDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(CipherDeclarationError::SliceFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let Some(&version_byte) = self.encoding.first() else {
            return Err(CipherDeclarationError::EmptyProductEncoding);
        };
        if self.encoding.len() > MAX_CIPHER_SLICE_ENCODED_BYTES {
            return Err(CipherDeclarationError::ProductEncodingExceedsMaximum {
                max_bytes: MAX_CIPHER_SLICE_ENCODED_BYTES,
                actual_bytes: self.encoding.len(),
            });
        }
        let version = CipherEncodingVersion::try_from_wire_code(version_byte).map_err(|_| {
            CipherDeclarationError::UnsupportedEncodingVersion {
                wire_code: version_byte,
            }
        })?;
        match version {
            CipherEncodingVersion::V1 => {
                if self.encoding.len() < CIPHER_SLICE_V1_PREFIX_BYTES {
                    return Err(CipherDeclarationError::TruncatedProductEncoding {
                        min_bytes: CIPHER_SLICE_V1_PREFIX_BYTES,
                        actual_bytes: self.encoding.len(),
                    });
                }
                let wire_form = CipherSliceFormDescriptor::try_from_wire_code(self.encoding[1])?;
                if wire_form != params.accepted_form {
                    return Err(CipherDeclarationError::SliceFormMismatch {
                        expected_form: params.accepted_form,
                        actual_form: wire_form,
                    });
                }
                let wire_payload_kind =
                    CipherSlicePayloadKind::try_from_wire_code(self.encoding[2])?;
                if wire_payload_kind != params.accepted_form.payload_kind() {
                    return Err(CipherDeclarationError::SlicePayloadKindMismatch {
                        expected_kind: params.accepted_form.payload_kind(),
                        actual_kind: wire_payload_kind,
                    });
                }
                let wire_layout = CounterLayout::try_from_wire_code(self.encoding[3])
                    .map_err(CipherDeclarationError::PieceGeometry)?;
                if wire_layout != params.accepted_form.counter_layout() {
                    return Err(CipherDeclarationError::CounterLayoutMismatch {
                        expected_layout: params.accepted_form.counter_layout(),
                        actual_layout: wire_layout,
                    });
                }
                let is_final_deployment_slice = match self.encoding[88] {
                    0_u8 => false,
                    1_u8 => true,
                    wire_byte => {
                        return Err(CipherDeclarationError::NonCanonicalBooleanFlag { wire_byte });
                    }
                };
                let mut declared_len_bytes = [0_u8; 4];
                declared_len_bytes.copy_from_slice(&self.encoding[89..93]);
                let declared_len_u32 = u32::from_be_bytes(declared_len_bytes);
                if declared_len_u32 == 0 {
                    return Err(CipherDeclarationError::EmptySlicePayload);
                }
                let declared_len_usize = usize::try_from(declared_len_u32)
                    .map_err(|_| CipherDeclarationError::ArithmeticOverflow)?;
                if declared_len_u32 > MAX_CIPHER_SLICE_BYTES {
                    return Err(CipherDeclarationError::SliceLengthExceedsMaximum {
                        max_bytes: MAX_CIPHER_SLICE_BYTES,
                        actual_bytes: declared_len_usize,
                    });
                }
                let expected_bytes = CIPHER_SLICE_V1_PREFIX_BYTES
                    .checked_add(declared_len_usize)
                    .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
                if self.encoding.len() != expected_bytes {
                    return Err(CipherDeclarationError::InvalidProductEncodingLength {
                        expected_bytes,
                        actual_bytes: self.encoding.len(),
                    });
                }
                let mut deployment_id_bytes = [0_u8; BYTES64_IDENTIFIER_BYTES];
                deployment_id_bytes.copy_from_slice(&self.encoding[4..68]);
                let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
                    form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
                    view: DeploymentIdView {
                        bytes: deployment_id_bytes,
                    },
                })
                .map_err(CipherDeclarationError::DeploymentIdentity)?;
                let mut group_index_bytes = [0_u8; 8];
                group_index_bytes.copy_from_slice(&self.encoding[68..76]);
                let group_index = GroupIndex::try_new(GroupIndexConstructorParams {
                    index: u64::from_be_bytes(group_index_bytes),
                })
                .map_err(CipherDeclarationError::PieceGeometry)?;
                let mut group_offset_bytes = [0_u8; 4];
                group_offset_bytes.copy_from_slice(&self.encoding[76..80]);
                let group_byte_offset = u32::from_be_bytes(group_offset_bytes);
                let mut starting_block_bytes = [0_u8; 8];
                starting_block_bytes.copy_from_slice(&self.encoding[80..88]);
                let starting_block_index = u64::from_be_bytes(starting_block_bytes);
                let slice_payload = &self.encoding[CIPHER_SLICE_V1_PREFIX_BYTES..];
                validate_cipher_slice_geometry_and_bounds(
                    wire_layout,
                    group_index,
                    group_byte_offset,
                    starting_block_index,
                    is_final_deployment_slice,
                    slice_payload,
                )?;
                Ok(CipherSliceView {
                    payload_kind: wire_payload_kind,
                    counter_layout: wire_layout,
                    deployment_id,
                    group_index,
                    group_byte_offset,
                    starting_block_index,
                    is_final_deployment_slice,
                    slice_bytes: slice_payload.to_vec(),
                })
            }
        }
    }

    /// Computes a chunk-folded domain-separated `64`-byte `NIST SP 800-185` `KMAC256` digest with product tag `2_u8`.
    pub fn keyed_digest(
        &self,
        params: CipherPublicKeyedDigestParams<'_>,
    ) -> CipherKeyedDigestReturn {
        compute_cipher_public_keyed_digest(
            PRODUCT_TAG_CIPHER_SLICE,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
