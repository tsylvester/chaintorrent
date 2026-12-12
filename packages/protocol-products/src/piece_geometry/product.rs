//! Closed form-descriptor projections, canonical product encoders, and receipt-decoder conformance checks.

use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    CanonicalCodecError, DecodeFrameParams, DecodeFramePayload, EncodeFrameParams,
    EncodeFramePayload, FieldDescriptor, FieldFrame, FieldFrameCodec,
    FieldFrameCodecConstructorParams, FieldFrameConstructorParams, FieldFrameSchema,
    FieldFrameSchemaConstructorParams, FieldKind, FieldValue, ICanonicalWordCodec,
};

use super::interface::{
    AddressableExtent, AddressableExtentConstructorParams, CounterLayout,
    DecodeGroupIndexReceiptParams, DecodeGroupIndexReceiptReturn, DecodePieceGeometryReceiptParams,
    DecodePieceGeometryReceiptReturn, EncodeGroupIndexParams, EncodeGroupIndexReturn,
    EncodePieceGeometryParams, EncodePieceGeometryReturn, ExtentWireWidth,
    GROUP_INDEX_MAX_ENCODED_BYTES, GroupIndex, GroupIndexConstructorParams, GroupIndexForm,
    GroupIndexFormTryFromNameReturn, GroupIndexProduct, GroupIndexView,
    PIECE_GEOMETRY_MAX_ENCODED_BYTES, PieceGeometry, PieceGeometryConstructorParams,
    PieceGeometryError, PieceGeometryForm, PieceGeometryFormTryFromNameReturn,
    PieceGeometryProduct, PieceGeometryView, PieceGeometryWireEncoding, PieceGroupSize,
    PieceGroupSizeConstructorParams, PieceSize, PieceSizeConstructorParams, Uint256BeWords,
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
                counter_layout: CounterLayout::AesCtr64Iv64Block,
                extent_width: ExtentWireWidth::Uint64,
            } => "piece_geometry_field_frame_aes_ctr_64_iv_64_block_uint64",
            Self::FieldFrame {
                counter_layout: CounterLayout::AesCtr64Iv64Block,
                extent_width: ExtentWireWidth::Uint256,
            } => "piece_geometry_field_frame_aes_ctr_64_iv_64_block_uint256",
            Self::FieldFrame {
                counter_layout: CounterLayout::AesCtr96Iv32Block,
                extent_width: ExtentWireWidth::Uint64,
            } => "piece_geometry_field_frame_aes_ctr_96_iv_32_block_uint64",
            Self::FieldFrame {
                counter_layout: CounterLayout::AesCtr96Iv32Block,
                extent_width: ExtentWireWidth::Uint256,
            } => "piece_geometry_field_frame_aes_ctr_96_iv_32_block_uint256",
            Self::EvmAbi {
                counter_layout: CounterLayout::AesCtr64Iv64Block,
                extent_width: ExtentWireWidth::Uint64,
            } => "piece_geometry_evm_abi_aes_ctr_64_iv_64_block_uint64",
            Self::EvmAbi {
                counter_layout: CounterLayout::AesCtr64Iv64Block,
                extent_width: ExtentWireWidth::Uint256,
            } => "piece_geometry_evm_abi_aes_ctr_64_iv_64_block_uint256",
            Self::EvmAbi {
                counter_layout: CounterLayout::AesCtr96Iv32Block,
                extent_width: ExtentWireWidth::Uint64,
            } => "piece_geometry_evm_abi_aes_ctr_96_iv_32_block_uint64",
            Self::EvmAbi {
                counter_layout: CounterLayout::AesCtr96Iv32Block,
                extent_width: ExtentWireWidth::Uint256,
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

fn build_group_index_schema() -> Result<FieldFrameSchema, PieceGeometryError> {
    FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors: vec![FieldDescriptor::Uint64],
        max_encoded_bytes: GROUP_INDEX_MAX_ENCODED_BYTES,
    })
    .map_err(PieceGeometryError::CanonicalCodec)
}

fn build_piece_geometry_schema(
    extent_width: ExtentWireWidth,
) -> Result<FieldFrameSchema, PieceGeometryError> {
    let extent_descriptor = match extent_width {
        ExtentWireWidth::Uint64 => FieldDescriptor::Uint64,
        ExtentWireWidth::Uint256 => FieldDescriptor::Uint256,
    };
    FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors: vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint32,
            FieldDescriptor::Uint32,
            extent_descriptor,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint64,
        ],
        max_encoded_bytes: PIECE_GEOMETRY_MAX_ENCODED_BYTES,
    })
    .map_err(PieceGeometryError::CanonicalCodec)
}

fn encode_frame_for_wire(
    wire_encoding: PieceGeometryWireEncoding,
    schema: FieldFrameSchema,
    frame: &FieldFrame,
) -> Result<Vec<u8>, PieceGeometryError> {
    let params = EncodeFrameParams { schema };
    let payload = EncodeFramePayload { frame };
    let encoded = match wire_encoding {
        PieceGeometryWireEncoding::FieldFrame => {
            FieldFrameCodec::new(FieldFrameCodecConstructorParams).encode_frame(params, payload)
        }
        PieceGeometryWireEncoding::EvmAbi => {
            EvmAbiCodec::new(EvmAbiCodecConstructorParams).encode_frame(params, payload)
        }
    }
    .map_err(PieceGeometryError::CanonicalCodec)?;
    Ok(encoded.bytes)
}

fn decode_frame_for_wire(
    wire_encoding: PieceGeometryWireEncoding,
    schema: FieldFrameSchema,
    bytes: &[u8],
) -> Result<FieldFrame, PieceGeometryError> {
    let params = DecodeFrameParams { schema };
    let payload = DecodeFramePayload { bytes };
    let decoded = match wire_encoding {
        PieceGeometryWireEncoding::FieldFrame => {
            FieldFrameCodec::new(FieldFrameCodecConstructorParams).decode_frame(params, payload)
        }
        PieceGeometryWireEncoding::EvmAbi => {
            EvmAbiCodec::new(EvmAbiCodecConstructorParams).decode_frame(params, payload)
        }
    }
    .map_err(PieceGeometryError::CanonicalCodec)?;
    Ok(decoded.frame)
}

impl GroupIndexProduct {
    /// Returns the closed bounded `GroupIndexForm` governing this product's private encoding.
    pub const fn form(&self) -> GroupIndexForm {
        self.form
    }

    /// Canonically encodes `params.view` into a `GroupIndexProduct` under `params.form`.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: CR-01, XA-01, BRANCH-GROUP-INDEX-FORM-NAME, BRANCH-ENCODE-GROUP-INDEX-FIELD-FRAME, BRANCH-DECODE-GROUP-INDEX-VALID
    /// // Contract: GroupIndexProduct encodes a validated GroupIndex into a private FieldFrame encoding and decodes its receipt under the accepted form.
    /// // Arrange: GroupIndex at MAX_GROUP_INDEX and GroupIndexForm::FieldFrame.
    /// // Act: encode GroupIndexView into GroupIndexProduct and invoke decode_receipt with GroupIndexForm::FieldFrame.
    /// // Assert: form spelling is "group_index_field_frame" and decoded GroupIndexView equals the input view.
    /// use protocol_products::piece_geometry::{
    ///     DecodeGroupIndexReceiptParams, EncodeGroupIndexParams, GroupIndex,
    ///     GroupIndexConstructorParams, GroupIndexForm, GroupIndexProduct, GroupIndexView,
    ///     MAX_GROUP_INDEX,
    /// };
    ///
    /// // Arrange
    /// let group_index = GroupIndex::try_new(GroupIndexConstructorParams { index: MAX_GROUP_INDEX })?;
    /// let view = GroupIndexView { group_index };
    /// let form = GroupIndexForm::FieldFrame;
    ///
    /// // Act
    /// let product = GroupIndexProduct::encode(EncodeGroupIndexParams { form, view })?;
    /// let decoded = product.decode_receipt(DecodeGroupIndexReceiptParams { accepted_form: form })?;
    ///
    /// // Assert
    /// assert_eq!(product.form().name(), "group_index_field_frame");
    /// assert_eq!(decoded, view);
    /// # Ok::<(), protocol_products::piece_geometry::PieceGeometryError>(())
    /// ```
    pub fn encode(params: EncodeGroupIndexParams) -> EncodeGroupIndexReturn {
        let schema = build_group_index_schema()?;
        let frame = FieldFrame::try_new(FieldFrameConstructorParams {
            fields: vec![FieldValue::Uint64(params.view.group_index.index())],
        })
        .map_err(PieceGeometryError::CanonicalCodec)?;
        let encoding = encode_frame_for_wire(params.form.wire_encoding(), schema, &frame)?;
        Ok(Self {
            form: params.form,
            encoding,
        })
    }

    /// Validates `self.form == params.accepted_form`, decodes canonical wire bytes, and enforces `0..=MAX_GROUP_INDEX`.
    pub fn decode_receipt(
        &self,
        params: DecodeGroupIndexReceiptParams,
    ) -> DecodeGroupIndexReceiptReturn {
        if self.form != params.accepted_form {
            return Err(PieceGeometryError::GroupIndexFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form,
            });
        }
        let schema = build_group_index_schema()?;
        let frame =
            decode_frame_for_wire(params.accepted_form.wire_encoding(), schema, &self.encoding)?;
        let [FieldValue::Uint64(raw_index)] = frame.fields() else {
            return Err(PieceGeometryError::CanonicalCodec(
                CanonicalCodecError::FieldCountMismatch {
                    expected_fields: 1,
                    actual_fields: frame.field_count(),
                },
            ));
        };
        let group_index = GroupIndex::try_new(GroupIndexConstructorParams { index: *raw_index })?;
        Ok(GroupIndexView { group_index })
    }
}

fn u128_to_be_uint256(total_bytes: u128) -> [u8; 32] {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
    ] = total_bytes.to_be_bytes();
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b0, b1, b2, b3, b4, b5, b6, b7, b8, b9,
        b10, b11, b12, b13, b14, b15,
    ]
}

fn split_uint256_be_words(raw_be_bytes: [u8; 32]) -> Uint256BeWords {
    let [
        u0,
        u1,
        u2,
        u3,
        u4,
        u5,
        u6,
        u7,
        u8_,
        u9,
        u10,
        u11,
        u12,
        u13,
        u14,
        u15,
        l0,
        l1,
        l2,
        l3,
        l4,
        l5,
        l6,
        l7,
        l8,
        l9,
        l10,
        l11,
        l12,
        l13,
        l14,
        l15,
    ] = raw_be_bytes;
    Uint256BeWords {
        upper_be_bytes: [
            u0, u1, u2, u3, u4, u5, u6, u7, u8_, u9, u10, u11, u12, u13, u14, u15,
        ],
        lower_be_bytes: [
            l0, l1, l2, l3, l4, l5, l6, l7, l8, l9, l10, l11, l12, l13, l14, l15,
        ],
    }
}

impl PieceGeometryProduct {
    /// Returns the closed bounded `PieceGeometryForm` governing this product's private encoding.
    pub const fn form(&self) -> PieceGeometryForm {
        self.form
    }

    /// Validates counter-layout alignment and extent wire width, then canonically encodes `params.view`.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: CR-01, CR-06, XA-01, BRANCH-PIECE-GEOMETRY-FORM-NAME, BRANCH-ENCODE-GEOMETRY-EVM-ABI, BRANCH-DECODE-GEOMETRY-VALID
    /// // Contract: PieceGeometryProduct encodes a 2^68-byte 64/64 PieceGeometry into private 192-byte EVM ABI words and decodes its receipt losslessly.
    /// // Arrange: 16 KiB piece, 4 MiB PQ group, 2^68-byte AesCtr64Iv64Block extent, and EvmAbi Uint256 PieceGeometryForm.
    /// // Act: encode PieceGeometryView into PieceGeometryProduct and invoke decode_receipt with the accepted form.
    /// // Assert: form name matches canonical EVM ABI Uint256 spelling, highest_block_index is Some(u64::MAX), and decoded view equals input.
    /// use protocol_products::piece_geometry::{
    ///     AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AddressableExtent,
    ///     AddressableExtentConstructorParams, CounterLayout, DecodePieceGeometryReceiptParams,
    ///     EncodePieceGeometryParams, ExtentWireWidth, MIN_PIECE_SIZE_BYTES,
    ///     PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, PieceGeometry, PieceGeometryConstructorParams,
    ///     PieceGeometryForm, PieceGeometryProduct, PieceGeometryView, PieceGroupSize,
    ///     PieceGroupSizeConstructorParams, PieceSize, PieceSizeConstructorParams,
    /// };
    ///
    /// // Arrange
    /// let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
    ///     piece_size: PieceSize::try_new(PieceSizeConstructorParams { bytes: MIN_PIECE_SIZE_BYTES })?,
    ///     piece_group_size: PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
    ///         bytes: PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
    ///     })?,
    ///     addressable_extent: AddressableExtent::try_new(AddressableExtentConstructorParams {
    ///         counter_layout: CounterLayout::AesCtr64Iv64Block,
    ///         total_bytes: AES_CTR_64_64_MAX_ADDRESSABLE_BYTES,
    ///     })?,
    /// })?;
    /// let form = PieceGeometryForm::EvmAbi {
    ///     counter_layout: CounterLayout::AesCtr64Iv64Block,
    ///     extent_width: ExtentWireWidth::Uint256,
    /// };
    /// let view = PieceGeometryView { geometry };
    ///
    /// // Act
    /// let product = PieceGeometryProduct::encode(EncodePieceGeometryParams { form, view })?;
    /// let decoded = product.decode_receipt(DecodePieceGeometryReceiptParams { accepted_form: form })?;
    ///
    /// // Assert
    /// assert_eq!(
    ///     product.form().name(),
    ///     "piece_geometry_evm_abi_aes_ctr_64_iv_64_block_uint256"
    /// );
    /// assert_eq!(decoded.geometry.highest_block_index(), Some(u64::MAX));
    /// assert_eq!(decoded, view);
    /// # Ok::<(), protocol_products::piece_geometry::PieceGeometryError>(())
    /// ```
    pub fn encode(params: EncodePieceGeometryParams) -> EncodePieceGeometryReturn {
        let expected_layout = params.form.counter_layout();
        let actual_layout = params.view.geometry.counter_layout();
        if actual_layout != expected_layout {
            return Err(PieceGeometryError::CounterLayoutMismatch {
                expected_layout,
                actual_layout,
            });
        }
        let extent = params.view.geometry.addressable_extent();
        let extent_field = match params.form.extent_width() {
            ExtentWireWidth::Uint64 => {
                let Some(total_u64) = extent.total_bytes_u64() else {
                    return Err(PieceGeometryError::ExtentExceedsUint64WireWidth {
                        total_bytes: extent.total_bytes(),
                    });
                };
                FieldValue::Uint64(total_u64)
            }
            ExtentWireWidth::Uint256 => {
                FieldValue::Uint256(u128_to_be_uint256(extent.total_bytes()))
            }
        };
        let schema = build_piece_geometry_schema(params.form.extent_width())?;
        let frame = FieldFrame::try_new(FieldFrameConstructorParams {
            fields: vec![
                FieldValue::Uint8(expected_layout.wire_code()),
                FieldValue::Uint32(params.view.geometry.piece_size().bytes()),
                FieldValue::Uint32(params.view.geometry.piece_group_size().bytes()),
                extent_field,
                FieldValue::Uint64(params.view.geometry.piece_count()),
                FieldValue::Uint64(params.view.geometry.group_count()),
            ],
        })
        .map_err(PieceGeometryError::CanonicalCodec)?;
        let encoding = encode_frame_for_wire(params.form.wire_encoding(), schema, &frame)?;
        Ok(Self {
            form: params.form,
            encoding,
        })
    }

    /// Validates form equality, canonical wire framing, counter layout, piece/group alignment, addressable extent,
    /// and derived piece/group count consistency.
    pub fn decode_receipt(
        &self,
        params: DecodePieceGeometryReceiptParams,
    ) -> DecodePieceGeometryReceiptReturn {
        if self.form != params.accepted_form {
            return Err(PieceGeometryError::PieceGeometryFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form,
            });
        }
        let schema = build_piece_geometry_schema(params.accepted_form.extent_width())?;
        let frame =
            decode_frame_for_wire(params.accepted_form.wire_encoding(), schema, &self.encoding)?;
        let [
            FieldValue::Uint8(wire_code),
            FieldValue::Uint32(raw_piece_size),
            FieldValue::Uint32(raw_group_size),
            extent_slot,
            FieldValue::Uint64(declared_piece_count),
            FieldValue::Uint64(declared_group_count),
        ] = frame.fields()
        else {
            return Err(PieceGeometryError::CanonicalCodec(
                CanonicalCodecError::FieldCountMismatch {
                    expected_fields: 6,
                    actual_fields: frame.field_count(),
                },
            ));
        };

        let actual_layout = CounterLayout::try_from_wire_code(*wire_code)?;
        let expected_layout = params.accepted_form.counter_layout();
        if actual_layout != expected_layout {
            return Err(PieceGeometryError::CounterLayoutMismatch {
                expected_layout,
                actual_layout,
            });
        }

        let piece_size = PieceSize::try_new(PieceSizeConstructorParams {
            bytes: *raw_piece_size,
        })?;
        let piece_group_size = PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
            bytes: *raw_group_size,
        })?;
        // Enforce piece-to-group multiple alignment via PieceGeometry::try_new ahead of slot 3 extent checks.
        let zero_extent = AddressableExtent::try_new(AddressableExtentConstructorParams {
            counter_layout: actual_layout,
            total_bytes: 0,
        })?;
        let _validated_multiple = PieceGeometry::try_new(PieceGeometryConstructorParams {
            piece_size,
            piece_group_size,
            addressable_extent: zero_extent,
        })?;

        let total_bytes = match extent_slot {
            FieldValue::Uint64(raw_u64) => u128::from(*raw_u64),
            FieldValue::Uint256(raw_be_bytes) => {
                let words = split_uint256_be_words(*raw_be_bytes);
                if words.upper_be_bytes != [0_u8; 16] {
                    return Err(PieceGeometryError::Uint256ExtentOverflow {
                        upper_be_bytes: words.upper_be_bytes,
                    });
                }
                u128::from_be_bytes(words.lower_be_bytes)
            }
            other => {
                return Err(PieceGeometryError::CanonicalCodec(
                    CanonicalCodecError::FieldKindMismatch {
                        index: 3,
                        expected_kind: match params.accepted_form.extent_width() {
                            ExtentWireWidth::Uint64 => FieldKind::Uint64,
                            ExtentWireWidth::Uint256 => FieldKind::Uint256,
                        },
                        actual_kind: other.kind(),
                    },
                ));
            }
        };

        let addressable_extent = AddressableExtent::try_new(AddressableExtentConstructorParams {
            counter_layout: actual_layout,
            total_bytes,
        })?;
        let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
            piece_size,
            piece_group_size,
            addressable_extent,
        })?;

        if *declared_piece_count != geometry.piece_count() {
            return Err(PieceGeometryError::PieceCountMismatch {
                expected_piece_count: geometry.piece_count(),
                actual_piece_count: *declared_piece_count,
            });
        }
        if *declared_group_count != geometry.group_count() {
            return Err(PieceGeometryError::GroupCountMismatch {
                expected_group_count: geometry.group_count(),
                actual_group_count: *declared_group_count,
            });
        }

        Ok(PieceGeometryView { geometry })
    }
}
