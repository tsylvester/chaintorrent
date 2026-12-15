//! Piece and piece-group byte-window and non-wrapping `64`-bit AES-CTR block-counter resolution (`PieceGeometry::resolve_piece` and `PieceGeometry::resolve_group`).

use super::geometry::checked_ceil_div_u128;
use super::interface::{
    AES_CTR_BLOCK_BYTES, GroupIndex, GroupIndexConstructorParams, GroupSpan, PieceGeometry,
    PieceGeometryError, PieceIndex, PieceIndexConstructorParams, PieceSpan, ResolveGroupSpanParams,
    ResolveGroupSpanReturn, ResolvePieceSpanParams, ResolvePieceSpanReturn,
};

impl PieceGeometry {
    /// Resolves group membership, byte window, and non-wrapping `64`-bit AES-CTR block-counter bounds for one piece.
    pub fn resolve_piece(&self, params: ResolvePieceSpanParams) -> ResolvePieceSpanReturn {
        let raw_index = params.piece_index.index();
        if raw_index >= self.piece_count {
            return Err(PieceGeometryError::PieceIndexOutOfRange {
                index: raw_index,
                piece_count: self.piece_count,
            });
        }
        let ppg_u64 = u64::from(self.pieces_per_group);
        let raw_group_index = raw_index
            .checked_div(ppg_u64)
            .ok_or(PieceGeometryError::ArithmeticOverflow)?;
        let containing_group_index = GroupIndex::try_new(GroupIndexConstructorParams {
            index: raw_group_index,
        })?;
        let rem_u64 = raw_index
            .checked_rem(ppg_u64)
            .ok_or(PieceGeometryError::ArithmeticOverflow)?;
        let piece_offset_in_group =
            u32::try_from(rem_u64).map_err(|_| PieceGeometryError::ArithmeticOverflow)?;
        let piece_bytes_u128 = u128::from(self.piece_size.bytes());
        let byte_offset = u128::from(raw_index)
            .checked_mul(piece_bytes_u128)
            .ok_or(PieceGeometryError::ArithmeticOverflow)?;
        let remaining_bytes = self
            .addressable_extent
            .total_bytes()
            .checked_sub(byte_offset)
            .ok_or(PieceGeometryError::ArithmeticOverflow)?;
        let byte_length = u32::try_from(piece_bytes_u128.min(remaining_bytes))
            .map_err(|_| PieceGeometryError::ArithmeticOverflow)?;
        let block_bytes_u128 = u128::from(AES_CTR_BLOCK_BYTES);
        let starting_u128 = byte_offset
            .checked_div(block_bytes_u128)
            .ok_or(PieceGeometryError::ArithmeticOverflow)?;
        let starting_block_index =
            u64::try_from(starting_u128).map_err(|_| PieceGeometryError::ArithmeticOverflow)?;
        let block_count_u128 = checked_ceil_div_u128(u128::from(byte_length), block_bytes_u128)?;
        let block_count =
            u32::try_from(block_count_u128).map_err(|_| PieceGeometryError::ArithmeticOverflow)?;
        let delta_blocks = block_count
            .checked_sub(1_u32)
            .ok_or(PieceGeometryError::ArithmeticOverflow)?;
        let ending_block_index = starting_block_index
            .checked_add(u64::from(delta_blocks))
            .ok_or(PieceGeometryError::ArithmeticOverflow)?;
        Ok(PieceSpan {
            piece_index: params.piece_index,
            containing_group_index,
            piece_offset_in_group,
            byte_offset,
            byte_length,
            starting_block_index,
            block_count,
            ending_block_index,
        })
    }

    /// Resolves piece window, byte window, and non-wrapping `64`-bit AES-CTR block-counter bounds for one piece group.
    pub fn resolve_group(&self, params: ResolveGroupSpanParams) -> ResolveGroupSpanReturn {
        let raw_group = params.group_index.index();
        if raw_group >= self.group_count {
            return Err(PieceGeometryError::GroupIndexOutOfRange {
                index: raw_group,
                group_count: self.group_count,
            });
        }
        let ppg_u64 = u64::from(self.pieces_per_group);
        let raw_first_piece = raw_group
            .checked_mul(ppg_u64)
            .ok_or(PieceGeometryError::ArithmeticOverflow)?;
        let first_piece_index = PieceIndex::try_new(PieceIndexConstructorParams {
            index: raw_first_piece,
        })?;
        let remaining_pieces = self
            .piece_count
            .checked_sub(raw_first_piece)
            .ok_or(PieceGeometryError::ArithmeticOverflow)?;
        let piece_count_in_group = u32::try_from(ppg_u64.min(remaining_pieces))
            .map_err(|_| PieceGeometryError::ArithmeticOverflow)?;
        let group_bytes_u128 = u128::from(self.piece_group_size.bytes());
        let byte_offset = u128::from(raw_group)
            .checked_mul(group_bytes_u128)
            .ok_or(PieceGeometryError::ArithmeticOverflow)?;
        let remaining_bytes = self
            .addressable_extent
            .total_bytes()
            .checked_sub(byte_offset)
            .ok_or(PieceGeometryError::ArithmeticOverflow)?;
        let byte_length = u32::try_from(group_bytes_u128.min(remaining_bytes))
            .map_err(|_| PieceGeometryError::ArithmeticOverflow)?;
        let block_bytes_u128 = u128::from(AES_CTR_BLOCK_BYTES);
        let starting_u128 = byte_offset
            .checked_div(block_bytes_u128)
            .ok_or(PieceGeometryError::ArithmeticOverflow)?;
        let starting_block_index =
            u64::try_from(starting_u128).map_err(|_| PieceGeometryError::ArithmeticOverflow)?;
        let block_count_u128 = checked_ceil_div_u128(u128::from(byte_length), block_bytes_u128)?;
        let block_count =
            u32::try_from(block_count_u128).map_err(|_| PieceGeometryError::ArithmeticOverflow)?;
        let delta_blocks = block_count
            .checked_sub(1_u32)
            .ok_or(PieceGeometryError::ArithmeticOverflow)?;
        let ending_block_index = starting_block_index
            .checked_add(u64::from(delta_blocks))
            .ok_or(PieceGeometryError::ArithmeticOverflow)?;
        Ok(GroupSpan {
            group_index: params.group_index,
            first_piece_index,
            piece_count_in_group,
            byte_offset,
            byte_length,
            starting_block_index,
            block_count,
            ending_block_index,
        })
    }
}
