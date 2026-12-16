//! Disjoint-field `CipherCounterBlock` arithmetic and `CipherCounterWindow` alignment and `2^68`-byte extent resolution (`CR-01`).

use protocol_products::compatibility_suite::PayloadCipherIv;
use protocol_products::piece_geometry::{CounterLayout, GroupIndex};

use super::interface::{
    AES_CTR_COUNTER_BLOCK_BYTES, CIPHER_BLOCK_BYTES, CipherCounterBlock,
    CipherCounterBlockConstructorParams, CipherCounterBlockTryNewReturn, CipherCounterWindow,
    CipherDeclarationError, MAX_CIPHER_SLICE_BYTES, MIN_CIPHER_SLICE_BYTES,
    ResolveCipherCounterWindowParams, ResolveCipherCounterWindowReturn,
};
use super::interface_products::{InternalWindowBlockBoundsReturn, ResolvedWindowBlockBounds};

impl CipherCounterBlock {
    /// Constructs a validated `16`-byte AES-CTR counter block splitting IV and big-endian counter into disjoint byte fields.
    pub fn try_new(params: CipherCounterBlockConstructorParams) -> CipherCounterBlockTryNewReturn {
        let counter_layout = params.initialization_vector.counter_layout();
        let mut bytes = [0_u8; AES_CTR_COUNTER_BLOCK_BYTES];
        match counter_layout {
            CounterLayout::SixtyFourIvSixtyFour => {
                bytes[0..8].copy_from_slice(params.initialization_vector.as_bytes());
                bytes[8..16].copy_from_slice(&params.block_counter.to_be_bytes());
            }
            CounterLayout::NinetySixIvThirtyTwo => {
                let counter_u32 = u32::try_from(params.block_counter).map_err(|_| {
                    CipherDeclarationError::CounterBlockOverflow {
                        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                        starting_block_index: params.block_counter,
                        block_count: 1,
                    }
                })?;
                bytes[0..12].copy_from_slice(params.initialization_vector.as_bytes());
                bytes[12..16].copy_from_slice(&counter_u32.to_be_bytes());
            }
        }
        Ok(Self {
            counter_layout,
            initialization_vector: params.initialization_vector,
            block_counter: params.block_counter,
            bytes,
        })
    }

    /// Returns the governing [`CounterLayout`].
    #[must_use]
    pub const fn counter_layout(&self) -> CounterLayout {
        self.counter_layout
    }

    /// Returns the validated [`PayloadCipherIv`] occupying the high-order disjoint IV bytes.
    #[must_use]
    pub const fn initialization_vector(&self) -> PayloadCipherIv {
        self.initialization_vector
    }

    /// Returns the zero-based block counter occupying the low-order big-endian counter bytes.
    #[must_use]
    pub const fn block_counter(&self) -> u64 {
        self.block_counter
    }

    /// Borrows the canonical `16`-byte `[IV || BE counter]` counter-block array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; AES_CTR_COUNTER_BLOCK_BYTES] {
        &self.bytes
    }

    /// Advances the low-order block counter by `blocks` using checked arithmetic, refusing wraparound past `u64::MAX` (`64/64`) or `u32::MAX` (`96/32`).
    pub fn advance(&self, blocks: u64) -> CipherCounterBlockTryNewReturn {
        let reported_block_count = u32::try_from(blocks).unwrap_or(u32::MAX);
        let Some(next_counter) = self.block_counter.checked_add(blocks) else {
            return Err(CipherDeclarationError::CounterBlockOverflow {
                counter_layout: self.counter_layout,
                starting_block_index: self.block_counter,
                block_count: reported_block_count,
            });
        };
        Self::try_new(CipherCounterBlockConstructorParams {
            initialization_vector: self.initialization_vector,
            block_counter: next_counter,
        })
        .map_err(|_| CipherDeclarationError::CounterBlockOverflow {
            counter_layout: self.counter_layout,
            starting_block_index: self.block_counter,
            block_count: reported_block_count,
        })
    }
}

/// Validates `deployment_end_byte <= counter_layout.max_addressable_bytes()` and derives checked starting/ending block bounds.
pub(super) fn validate_window_extent_and_counter_bounds(
    counter_layout: CounterLayout,
    initialization_vector: PayloadCipherIv,
    deployment_start_byte: u128,
    deployment_end_byte: u128,
    slice_byte_length: u32,
) -> InternalWindowBlockBoundsReturn {
    let max_addressable_bytes = counter_layout.max_addressable_bytes();
    if deployment_end_byte > max_addressable_bytes {
        return Err(CipherDeclarationError::ExtentExceedsMaxAddressableBytes {
            counter_layout,
            max_addressable_bytes,
            actual_end_byte: deployment_end_byte,
        });
    }
    if slice_byte_length == 0 {
        return Err(CipherDeclarationError::ArithmeticOverflow);
    }
    let full_blocks = slice_byte_length
        .checked_div(CIPHER_BLOCK_BYTES)
        .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
    let rem_u32 = slice_byte_length
        .checked_rem(CIPHER_BLOCK_BYTES)
        .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
    let (block_count, trailing_partial_block_bytes) = if rem_u32 == 0 {
        (full_blocks, None)
    } else {
        let total = full_blocks
            .checked_add(1)
            .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
        let partial_u8 =
            u8::try_from(rem_u32).map_err(|_| CipherDeclarationError::ArithmeticOverflow)?;
        (total, Some(partial_u8))
    };
    let starting_block_u128 = deployment_start_byte
        .checked_div(u128::from(CIPHER_BLOCK_BYTES))
        .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
    if starting_block_u128 >= counter_layout.max_blocks() {
        let capped_start = u64::try_from(starting_block_u128).unwrap_or(u64::MAX);
        return Err(CipherDeclarationError::CounterBlockOverflow {
            counter_layout,
            starting_block_index: capped_start,
            block_count,
        });
    }
    let starting_block_index = u64::try_from(starting_block_u128).map_err(|_| {
        CipherDeclarationError::CounterBlockOverflow {
            counter_layout,
            starting_block_index: u64::MAX,
            block_count,
        }
    })?;
    let block_span_minus_one = block_count
        .checked_sub(1)
        .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
    let Some(ending_block_index) =
        starting_block_index.checked_add(u64::from(block_span_minus_one))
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
    let _ = CipherCounterBlock::try_new(CipherCounterBlockConstructorParams {
        initialization_vector,
        block_counter: starting_block_index,
    })
    .map_err(|_| CipherDeclarationError::CounterBlockOverflow {
        counter_layout,
        starting_block_index,
        block_count,
    })?;
    let _ = CipherCounterBlock::try_new(CipherCounterBlockConstructorParams {
        initialization_vector,
        block_counter: ending_block_index,
    })
    .map_err(|_| CipherDeclarationError::CounterBlockOverflow {
        counter_layout,
        starting_block_index,
        block_count,
    })?;
    Ok(ResolvedWindowBlockBounds {
        starting_block_index,
        ending_block_index,
        block_count,
        trailing_partial_block_bytes,
    })
}

impl CipherCounterWindow {
    /// Resolves and validates a non-wrapping counter-block window and deployment byte span against `params.geometry`.
    pub fn resolve(
        params: ResolveCipherCounterWindowParams<'_>,
    ) -> ResolveCipherCounterWindowReturn {
        let counter_layout = params.geometry.counter_layout();
        if params.initialization_vector.counter_layout() != counter_layout {
            return Err(CipherDeclarationError::CounterLayoutMismatch {
                expected_layout: counter_layout,
                actual_layout: params.initialization_vector.counter_layout(),
            });
        }
        if params.slice_byte_length < MIN_CIPHER_SLICE_BYTES {
            return Err(CipherDeclarationError::EmptySlicePayload);
        }
        if params.slice_byte_length > MAX_CIPHER_SLICE_BYTES {
            let actual_bytes = usize::try_from(params.slice_byte_length)
                .map_err(|_| CipherDeclarationError::ArithmeticOverflow)?;
            return Err(CipherDeclarationError::SliceLengthExceedsMaximum {
                max_bytes: MAX_CIPHER_SLICE_BYTES,
                actual_bytes,
            });
        }
        let group_count = params.geometry.group_count();
        if params.group_index.index() >= group_count {
            return Err(CipherDeclarationError::GroupIndexOutOfRange {
                group_index: params.group_index.index(),
                group_count,
            });
        }
        if params.group_byte_offset.checked_rem(CIPHER_BLOCK_BYTES) != Some(0) {
            return Err(CipherDeclarationError::GroupOffsetNotBlockAligned {
                block_bytes: CIPHER_BLOCK_BYTES,
                group_byte_offset: params.group_byte_offset,
            });
        }
        let total_bytes = params.geometry.addressable_extent().total_bytes();
        let piece_group_size_u128 = u128::from(params.geometry.piece_group_size().bytes());
        let group_start_byte = u128::from(params.group_index.index())
            .checked_mul(piece_group_size_u128)
            .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
        let remaining_deployment_bytes = total_bytes
            .checked_sub(group_start_byte)
            .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
        let group_byte_length =
            u32::try_from(remaining_deployment_bytes.min(piece_group_size_u128))
                .map_err(|_| CipherDeclarationError::ArithmeticOverflow)?;
        let slice_end_in_group = u64::from(params.group_byte_offset)
            .checked_add(u64::from(params.slice_byte_length))
            .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
        if slice_end_in_group > u64::from(group_byte_length) {
            return Err(CipherDeclarationError::SliceExceedsGroupBounds {
                group_index: params.group_index.index(),
                group_byte_length,
                group_byte_offset: params.group_byte_offset,
                slice_byte_length: params.slice_byte_length,
            });
        }
        let deployment_start_byte = group_start_byte
            .checked_add(u128::from(params.group_byte_offset))
            .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
        let deployment_end_byte = deployment_start_byte
            .checked_add(u128::from(params.slice_byte_length))
            .ok_or(CipherDeclarationError::ArithmeticOverflow)?;
        let is_final_deployment_slice = deployment_end_byte == total_bytes;
        if !is_final_deployment_slice
            && params.slice_byte_length.checked_rem(CIPHER_BLOCK_BYTES) != Some(0)
        {
            return Err(CipherDeclarationError::NonTerminalSliceNotBlockAligned {
                block_bytes: CIPHER_BLOCK_BYTES,
                slice_byte_length: params.slice_byte_length,
            });
        }
        let bounds = validate_window_extent_and_counter_bounds(
            counter_layout,
            params.initialization_vector,
            deployment_start_byte,
            deployment_end_byte,
            params.slice_byte_length,
        )?;
        Ok(Self {
            counter_layout,
            initialization_vector: params.initialization_vector,
            group_index: params.group_index,
            group_byte_offset: params.group_byte_offset,
            slice_byte_length: params.slice_byte_length,
            deployment_start_byte,
            deployment_end_byte,
            starting_block_index: bounds.starting_block_index,
            ending_block_index: bounds.ending_block_index,
            block_count: bounds.block_count,
            trailing_partial_block_bytes: bounds.trailing_partial_block_bytes,
            is_final_deployment_slice,
        })
    }

    /// Returns the governing [`CounterLayout`].
    #[must_use]
    pub const fn counter_layout(&self) -> CounterLayout {
        self.counter_layout
    }

    /// Returns the deployment [`PayloadCipherIv`].
    #[must_use]
    pub const fn initialization_vector(&self) -> PayloadCipherIv {
        self.initialization_vector
    }

    /// Returns the containing [`GroupIndex`].
    #[must_use]
    pub const fn group_index(&self) -> GroupIndex {
        self.group_index
    }

    /// Returns the `16`-byte-aligned intra-group starting byte offset.
    #[must_use]
    pub const fn group_byte_offset(&self) -> u32 {
        self.group_byte_offset
    }

    /// Returns the validated slice payload byte length (`1..=MAX_CIPHER_SLICE_BYTES`).
    #[must_use]
    pub const fn slice_byte_length(&self) -> u32 {
        self.slice_byte_length
    }

    /// Returns the exact starting byte offset in the deployment stream.
    #[must_use]
    pub const fn deployment_start_byte(&self) -> u128 {
        self.deployment_start_byte
    }

    /// Returns the exclusive ending byte offset in the deployment stream (`<= max_addressable_bytes`).
    #[must_use]
    pub const fn deployment_end_byte(&self) -> u128 {
        self.deployment_end_byte
    }

    /// Returns the starting `16`-byte AES-CTR block counter index.
    #[must_use]
    pub const fn starting_block_index(&self) -> u64 {
        self.starting_block_index
    }

    /// Returns the inclusive ending `16`-byte AES-CTR block counter index.
    #[must_use]
    pub const fn ending_block_index(&self) -> u64 {
        self.ending_block_index
    }

    /// Returns the total count of `16`-byte AES-CTR cipher blocks covered by this slice (`>= 1`).
    #[must_use]
    pub const fn block_count(&self) -> u32 {
        self.block_count
    }

    /// Returns `Some(1..=15)` when this final slice truncates its trailing keystream block, or `None` when block-aligned.
    #[must_use]
    pub const fn trailing_partial_block_bytes(&self) -> Option<u8> {
        self.trailing_partial_block_bytes
    }

    /// Returns `true` when `deployment_end_byte == geometry.addressable_extent().total_bytes()`.
    #[must_use]
    pub const fn is_final_deployment_slice(&self) -> bool {
        self.is_final_deployment_slice
    }

    /// Constructs the initial `128`-bit [`CipherCounterBlock`] at `block_offset == 0`.
    pub fn initial_counter_block(&self) -> CipherCounterBlockTryNewReturn {
        self.counter_block_at(0)
    }

    /// Constructs the `128`-bit [`CipherCounterBlock`] at `block_offset` (`0..self.block_count`).
    pub fn counter_block_at(&self, block_offset: u32) -> CipherCounterBlockTryNewReturn {
        if block_offset >= self.block_count {
            return Err(CipherDeclarationError::BlockOffsetOutOfRange {
                block_offset,
                block_count: self.block_count,
            });
        }
        let block_counter = self
            .starting_block_index
            .checked_add(u64::from(block_offset))
            .ok_or(CipherDeclarationError::CounterBlockOverflow {
                counter_layout: self.counter_layout,
                starting_block_index: self.starting_block_index,
                block_count: self.block_count,
            })?;
        CipherCounterBlock::try_new(CipherCounterBlockConstructorParams {
            initialization_vector: self.initialization_vector,
            block_counter,
        })
    }
}
