//! Closed form-descriptor projections and boundary text admissions for `GroupIndexForm` and `PieceGeometryForm`.

use super::interface::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, GroupIndexFormTryFromNameReturn,
    PieceGeometryError, PieceGeometryForm, PieceGeometryFormTryFromNameReturn,
    PieceGeometryWireEncoding,
};

impl GroupIndexForm {
    /// Returns the unique canonical lowercase ASCII spelling for this closed `GroupIndexForm`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::FieldFrame => "group_index_field_frame",
            Self::EvmAbi => "group_index_evm_abi",
        }
    }

    /// Projects this form descriptor onto its closed `PieceGeometryWireEncoding`.
    pub const fn wire_encoding(self) -> PieceGeometryWireEncoding {
        match self {
            Self::FieldFrame => PieceGeometryWireEncoding::FieldFrame,
            Self::EvmAbi => PieceGeometryWireEncoding::EvmAbi,
        }
    }

    /// Admits boundary text into its owning `GroupIndexForm` by comparing against `GroupIndexForm::ALL`.
    pub fn try_from_name(name: &str) -> GroupIndexFormTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(PieceGeometryError::UnknownGroupIndexFormName {
            unrecognized_name: String::from(name),
        })
    }
}

impl TryFrom<&str> for GroupIndexForm {
    type Error = PieceGeometryError;

    fn try_from(value: &str) -> GroupIndexFormTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl PieceGeometryForm {
    /// Returns the unique canonical lowercase ASCII spelling for this closed `PieceGeometryForm`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::FieldFrame {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            } => "piece_geometry_field_frame_aes_ctr_64_iv_64_block_uint64",
            Self::FieldFrame {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::TwoFiftySix,
            } => "piece_geometry_field_frame_aes_ctr_64_iv_64_block_uint256",
            Self::FieldFrame {
                counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                extent_width: ExtentWireWidth::SixtyFour,
            } => "piece_geometry_field_frame_aes_ctr_96_iv_32_block_uint64",
            Self::FieldFrame {
                counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                extent_width: ExtentWireWidth::TwoFiftySix,
            } => "piece_geometry_field_frame_aes_ctr_96_iv_32_block_uint256",
            Self::EvmAbi {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            } => "piece_geometry_evm_abi_aes_ctr_64_iv_64_block_uint64",
            Self::EvmAbi {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::TwoFiftySix,
            } => "piece_geometry_evm_abi_aes_ctr_64_iv_64_block_uint256",
            Self::EvmAbi {
                counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                extent_width: ExtentWireWidth::SixtyFour,
            } => "piece_geometry_evm_abi_aes_ctr_96_iv_32_block_uint64",
            Self::EvmAbi {
                counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                extent_width: ExtentWireWidth::TwoFiftySix,
            } => "piece_geometry_evm_abi_aes_ctr_96_iv_32_block_uint256",
        }
    }

    /// Projects this form descriptor onto its closed `PieceGeometryWireEncoding`.
    pub const fn wire_encoding(self) -> PieceGeometryWireEncoding {
        match self {
            Self::FieldFrame { .. } => PieceGeometryWireEncoding::FieldFrame,
            Self::EvmAbi { .. } => PieceGeometryWireEncoding::EvmAbi,
        }
    }

    /// Returns the declared `CounterLayout` fixed by this form descriptor.
    pub const fn counter_layout(self) -> CounterLayout {
        match self {
            Self::FieldFrame { counter_layout, .. } | Self::EvmAbi { counter_layout, .. } => {
                counter_layout
            }
        }
    }

    /// Returns the declared `ExtentWireWidth` fixed by this form descriptor.
    pub const fn extent_width(self) -> ExtentWireWidth {
        match self {
            Self::FieldFrame { extent_width, .. } | Self::EvmAbi { extent_width, .. } => {
                extent_width
            }
        }
    }

    /// Admits boundary text into its owning `PieceGeometryForm` by comparing against `PieceGeometryForm::ALL`.
    pub fn try_from_name(name: &str) -> PieceGeometryFormTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(PieceGeometryError::UnknownPieceGeometryFormName {
            unrecognized_name: String::from(name),
        })
    }
}

impl TryFrom<&str> for PieceGeometryForm {
    type Error = PieceGeometryError;

    fn try_from(value: &str) -> PieceGeometryFormTryFromNameReturn {
        Self::try_from_name(value)
    }
}
