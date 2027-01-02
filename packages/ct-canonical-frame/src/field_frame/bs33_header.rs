//! `BS33` canonical wire header (`4`-B magic + `1`-B `@v1` + `u16be` `FIELD_COUNT`), `<= 2 MiB`
//! pre-parse ceiling, headed positional frame codec, `OptionSlot<T>`, `ClosedEnumTagU8`,
//! `CanonicalSortedByteSet`, zero trailing-byte enforcement, and `Bs33FrameError` formatting.

use std::cmp::Ordering;
use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{
    ByteLengthBounds, EncodeFrameSuccessReturn, FieldDescriptor, FieldFrame,
    FieldFrameConstructorParams, FieldKind, FieldValue, MAX_FIELD_FRAME_FIELDS,
    ValidateFieldFrameDeps, ValidateFieldFrameParams, ValidateFieldFramePayload,
};
use super::interface_bs33_header::{
    BS33_HEADER_BYTES, BS33_MAGIC_BYTES, Bs33EncodingVersion, Bs33EncodingVersionFromTagReturn,
    Bs33FrameError, Bs33FrameHeader, Bs33FrameHeaderConstructorParams, Bs33FrameHeaderTryNewReturn,
    CanonicalSortedByteSet, CanonicalSortedByteSetConstructorParams,
    CanonicalSortedByteSetTryNewReturn, ClosedEnumTagU8, ClosedEnumTagU8AdmitReturn,
    DecodeBs33HeadedFrameParams, DecodeBs33HeadedFramePayload, DecodeBs33HeadedFrameReturn,
    DecodeBs33HeadedFrameSuccessReturn, DecodeBs33HeaderParams, DecodeBs33HeaderPayload,
    DecodeBs33HeaderReturn, DecodeBs33HeaderSuccessReturn, DecodeCanonicalSortedByteSetParams,
    EncodeBs33HeadedFrameParams, EncodeBs33HeadedFramePayload, EncodeBs33HeadedFrameReturn,
    EnsureZeroTrailingBytesReturn, MAX_SORTED_SET_ITEMS, MAX_WIRE_FRAME_BYTES,
    OPTION_SLOT_NONE_TAG, OPTION_SLOT_SOME_TAG, OptionSlot,
};
use super::validate_field_frame;

impl Bs33EncodingVersion {
    /// Complete ordered array of all retained [`Bs33EncodingVersion`] variants in ascending `tag` and `Ord` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the total canonical lowercase ASCII spelling for this `BS33` encoding version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Returns the distinct nonzero `1`-byte wire tag for this `BS33` encoding version.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::V1 => 0x01,
        }
    }

    /// Admits a `1`-byte `BS33` version wire tag into [`Bs33EncodingVersion`], refusing unrecognized tags fail-closed.
    pub const fn from_tag(tag: u8) -> Bs33EncodingVersionFromTagReturn {
        match tag {
            0x01 => Ok(Self::V1),
            0x00 | 0x02..=u8::MAX => {
                Err(Bs33FrameError::UnsupportedEncodingVersion { version_tag: tag })
            }
        }
    }
}

impl Bs33FrameHeader {
    /// Validates non-zero `4`-B magic and `field_count` in `1..=MAX_FIELD_FRAME_FIELDS` and constructs [`Bs33FrameHeader`].
    pub fn try_new(params: Bs33FrameHeaderConstructorParams) -> Bs33FrameHeaderTryNewReturn {
        if params.magic == [0_u8; BS33_MAGIC_BYTES] {
            return Err(Bs33FrameError::ZeroHeaderMagic);
        }
        let actual_fields = usize::from(params.field_count);
        if actual_fields == 0 || actual_fields > MAX_FIELD_FRAME_FIELDS {
            return Err(Bs33FrameError::HeaderFieldCountOutOfBounds {
                min_fields: 1,
                max_fields: MAX_FIELD_FRAME_FIELDS,
                actual_fields,
            });
        }
        Ok(Self {
            magic: params.magic,
            version: params.version,
            field_count: params.field_count,
        })
    }

    /// Borrows the validated non-zero `4`-byte magic prefix.
    #[must_use]
    pub const fn magic(&self) -> &[u8; BS33_MAGIC_BYTES] {
        &self.magic
    }

    /// Returns the validated [`Bs33EncodingVersion`].
    #[must_use]
    pub const fn version(&self) -> Bs33EncodingVersion {
        self.version
    }

    /// Returns the validated `u16be` positional field count (`1..=MAX_FIELD_FRAME_FIELDS`).
    #[must_use]
    pub const fn field_count(&self) -> u16 {
        self.field_count
    }

    /// Encodes this `BS33` header into its canonical `7`-byte `[magic(4), version(1), field_count_u16be(2)]` array.
    #[must_use]
    pub const fn encode(&self) -> [u8; BS33_HEADER_BYTES] {
        let [m0, m1, m2, m3] = self.magic;
        let [f0, f1] = self.field_count.to_be_bytes();
        [m0, m1, m2, m3, self.version.tag(), f0, f1]
    }
}

/// Enforces pre-parse `max_frame_bytes <= 2 MiB`, `7`-B header presence, `4`-B magic match, `1`-B `@v1`, and `u16be` `FIELD_COUNT`.
pub fn decode_bs33_header<'a>(
    params: DecodeBs33HeaderParams,
    payload: DecodeBs33HeaderPayload<'a>,
) -> DecodeBs33HeaderReturn<'a> {
    if params.max_frame_bytes == 0 || params.max_frame_bytes > MAX_WIRE_FRAME_BYTES {
        return Err(Bs33FrameError::FrameByteLimitOutOfBounds {
            min_bytes: 1,
            max_bytes: MAX_WIRE_FRAME_BYTES,
            actual_bytes: params.max_frame_bytes,
        });
    }
    if params.expected_magic == [0_u8; BS33_MAGIC_BYTES] {
        return Err(Bs33FrameError::ZeroHeaderMagic);
    }
    let expected_fields_usize = usize::from(params.expected_field_count);
    if expected_fields_usize == 0 || expected_fields_usize > MAX_FIELD_FRAME_FIELDS {
        return Err(Bs33FrameError::HeaderFieldCountOutOfBounds {
            min_fields: 1,
            max_fields: MAX_FIELD_FRAME_FIELDS,
            actual_fields: expected_fields_usize,
        });
    }
    if payload.bytes.len() > params.max_frame_bytes {
        return Err(Bs33FrameError::FrameExceedsByteLimit {
            max_frame_bytes: params.max_frame_bytes,
            actual_bytes: payload.bytes.len(),
        });
    }
    let Some((raw_header, remaining)) = payload.bytes.split_first_chunk::<BS33_HEADER_BYTES>()
    else {
        return Err(Bs33FrameError::TruncatedBs33Header {
            needed_bytes: BS33_HEADER_BYTES,
            actual_bytes: payload.bytes.len(),
        });
    };
    let [m0, m1, m2, m3, version_tag, fc0, fc1] = *raw_header;
    let actual_magic = [m0, m1, m2, m3];
    if actual_magic != params.expected_magic {
        return Err(Bs33FrameError::HeaderMagicMismatch {
            expected_magic: params.expected_magic,
            actual_magic,
        });
    }
    let version = Bs33EncodingVersion::from_tag(version_tag)?;
    let actual_fields = u16::from_be_bytes([fc0, fc1]);
    if actual_fields != params.expected_field_count {
        return Err(Bs33FrameError::HeaderFieldCountMismatch {
            expected_fields: params.expected_field_count,
            actual_fields,
        });
    }
    Ok(DecodeBs33HeaderSuccessReturn {
        header: Bs33FrameHeader {
            magic: actual_magic,
            version,
            field_count: actual_fields,
        },
        remaining,
    })
}

/// Refuses any unconsumed trailing bytes remaining after decoding all declared `BS33` positional slots.
pub const fn ensure_zero_trailing_bytes(remaining: &[u8]) -> EnsureZeroTrailingBytesReturn {
    if remaining.is_empty() {
        Ok(())
    } else {
        Err(Bs33FrameError::TrailingBytes {
            trailing_bytes: remaining.len(),
        })
    }
}

fn positional_slot_byte_len(field: &FieldValue) -> Option<usize> {
    match field {
        FieldValue::Bool(_) | FieldValue::Uint8(_) => Some(1),
        FieldValue::Uint16(_) => Some(2),
        FieldValue::Uint32(_) => Some(4),
        FieldValue::Uint64(_) => Some(8),
        FieldValue::Bytes20(_) => Some(20),
        FieldValue::Uint256(_) | FieldValue::Bytes32(_) => Some(32),
        FieldValue::Bytes64(_) => Some(64),
        FieldValue::Bytes(slice) => 4_usize.checked_add(slice.len()),
    }
}

/// Validates `payload.frame` against `params.schema` and serializes a `7`-byte `BS33` header plus untagged positional slots.
pub fn encode_bs33_headed_frame(
    params: EncodeBs33HeadedFrameParams,
    payload: EncodeBs33HeadedFramePayload<'_>,
) -> EncodeBs33HeadedFrameReturn {
    let field_count_u16 = u16::try_from(params.schema.field_count()).map_err(|_| {
        Bs33FrameError::HeaderFieldCountOutOfBounds {
            min_fields: 1,
            max_fields: MAX_FIELD_FRAME_FIELDS,
            actual_fields: params.schema.field_count(),
        }
    })?;
    let header = Bs33FrameHeader::try_new(Bs33FrameHeaderConstructorParams {
        magic: params.magic,
        version: params.version,
        field_count: field_count_u16,
    })?;
    let max_frame_bytes = params.schema.max_encoded_bytes();
    validate_field_frame(
        &ValidateFieldFrameDeps,
        ValidateFieldFrameParams {
            schema: params.schema,
        },
        ValidateFieldFramePayload {
            frame: payload.frame,
        },
    )
    .map_err(Bs33FrameError::FrameValidation)?;

    let Some(actual_bytes) =
        payload
            .frame
            .fields()
            .iter()
            .try_fold(BS33_HEADER_BYTES, |acc, field| {
                let slot_len = positional_slot_byte_len(field)?;
                acc.checked_add(slot_len)
            })
    else {
        return Err(Bs33FrameError::FrameExceedsByteLimit {
            max_frame_bytes,
            actual_bytes: usize::MAX,
        });
    };
    if actual_bytes > max_frame_bytes {
        return Err(Bs33FrameError::FrameExceedsByteLimit {
            max_frame_bytes,
            actual_bytes,
        });
    }

    let mut bytes = Vec::with_capacity(actual_bytes);
    bytes.extend_from_slice(&header.encode());
    for (index, field) in payload.frame.fields().iter().enumerate() {
        match field {
            FieldValue::Bool(flag) => bytes.push(u8::from(*flag)),
            FieldValue::Uint8(v) => bytes.push(*v),
            FieldValue::Uint16(v) => bytes.extend_from_slice(&v.to_be_bytes()),
            FieldValue::Uint32(v) => bytes.extend_from_slice(&v.to_be_bytes()),
            FieldValue::Uint64(v) => bytes.extend_from_slice(&v.to_be_bytes()),
            FieldValue::Uint256(v) => bytes.extend_from_slice(v),
            FieldValue::Bytes20(v) => bytes.extend_from_slice(v),
            FieldValue::Bytes32(v) => bytes.extend_from_slice(v),
            FieldValue::Bytes64(v) => bytes.extend_from_slice(v),
            FieldValue::Bytes(slice) => {
                let len_u32 = u32::try_from(slice.len()).map_err(|_| {
                    Bs33FrameError::SlotLengthOutOfBounds {
                        index,
                        min_bytes: 0,
                        max_bytes: MAX_WIRE_FRAME_BYTES,
                        actual_bytes: slice.len(),
                    }
                })?;
                bytes.extend_from_slice(&len_u32.to_be_bytes());
                bytes.extend_from_slice(slice);
            }
        }
    }
    Ok(EncodeFrameSuccessReturn { bytes })
}

fn take_slot_fixed<const N: usize>(
    index: usize,
    remaining: &mut &[u8],
) -> Result<[u8; N], Bs33FrameError> {
    let Some((chunk, rest)) = remaining.split_first_chunk::<N>() else {
        return Err(Bs33FrameError::TruncatedSlot {
            index,
            needed_bytes: N,
            remaining_bytes: remaining.len(),
        });
    };
    *remaining = rest;
    Ok(*chunk)
}

fn decode_positional_slot(
    index: usize,
    descriptor: FieldDescriptor,
    remaining: &mut &[u8],
) -> Result<FieldValue, Bs33FrameError> {
    match descriptor {
        FieldDescriptor::Bool => match take_slot_fixed::<1>(index, remaining)?[0] {
            0x00 => Ok(FieldValue::Bool(false)),
            0x01 => Ok(FieldValue::Bool(true)),
            0x02..=u8::MAX => Err(Bs33FrameError::NonCanonicalSlotEncoding {
                index,
                kind: FieldKind::Bool,
            }),
        },
        FieldDescriptor::Uint8 => Ok(FieldValue::Uint8(
            take_slot_fixed::<1>(index, remaining)?[0],
        )),
        FieldDescriptor::Uint16 => Ok(FieldValue::Uint16(u16::from_be_bytes(
            take_slot_fixed::<2>(index, remaining)?,
        ))),
        FieldDescriptor::Uint32 => Ok(FieldValue::Uint32(u32::from_be_bytes(
            take_slot_fixed::<4>(index, remaining)?,
        ))),
        FieldDescriptor::Uint64 => Ok(FieldValue::Uint64(u64::from_be_bytes(
            take_slot_fixed::<8>(index, remaining)?,
        ))),
        FieldDescriptor::Uint256 => Ok(FieldValue::Uint256(take_slot_fixed::<32>(
            index, remaining,
        )?)),
        FieldDescriptor::Bytes20 => Ok(FieldValue::Bytes20(take_slot_fixed::<20>(
            index, remaining,
        )?)),
        FieldDescriptor::Bytes32 => Ok(FieldValue::Bytes32(take_slot_fixed::<32>(
            index, remaining,
        )?)),
        FieldDescriptor::Bytes64 => Ok(FieldValue::Bytes64(take_slot_fixed::<64>(
            index, remaining,
        )?)),
        FieldDescriptor::Bytes(bounds) => {
            let raw_len = u32::from_be_bytes(take_slot_fixed::<4>(index, remaining)?);
            let actual_bytes = usize::try_from(raw_len).unwrap_or(usize::MAX);
            if actual_bytes < bounds.min_bytes || actual_bytes > bounds.max_bytes {
                return Err(Bs33FrameError::SlotLengthOutOfBounds {
                    index,
                    min_bytes: bounds.min_bytes,
                    max_bytes: bounds.max_bytes,
                    actual_bytes,
                });
            }
            let Some((slice, rest)) = remaining.split_at_checked(actual_bytes) else {
                return Err(Bs33FrameError::TruncatedSlot {
                    index,
                    needed_bytes: actual_bytes,
                    remaining_bytes: remaining.len(),
                });
            };
            *remaining = rest;
            Ok(FieldValue::Bytes(slice.to_vec()))
        }
    }
}

/// Decodes a `7`-byte `BS33` header and all positional schema slots with lowest-index refusals and zero trailing bytes.
pub fn decode_bs33_headed_frame(
    params: DecodeBs33HeadedFrameParams,
    payload: DecodeBs33HeadedFramePayload<'_>,
) -> DecodeBs33HeadedFrameReturn {
    let expected_field_count = u16::try_from(params.schema.field_count()).map_err(|_| {
        Bs33FrameError::HeaderFieldCountOutOfBounds {
            min_fields: 1,
            max_fields: MAX_FIELD_FRAME_FIELDS,
            actual_fields: params.schema.field_count(),
        }
    })?;
    let header_ok = decode_bs33_header(
        DecodeBs33HeaderParams {
            expected_magic: params.expected_magic,
            expected_field_count,
            max_frame_bytes: params.schema.max_encoded_bytes(),
        },
        DecodeBs33HeaderPayload {
            bytes: payload.bytes,
        },
    )?;
    let mut remaining = header_ok.remaining;
    let mut fields = Vec::with_capacity(params.schema.field_count());
    for (index, descriptor) in params.schema.descriptors().iter().copied().enumerate() {
        let value = decode_positional_slot(index, descriptor, &mut remaining)?;
        fields.push(value);
    }
    ensure_zero_trailing_bytes(remaining)?;
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .map_err(Bs33FrameError::FrameValidation)?;
    Ok(DecodeBs33HeadedFrameSuccessReturn {
        header: header_ok.header,
        frame,
    })
}

impl<T> OptionSlot<T> {
    /// Returns the canonical `1`-byte wire tag (`0x00` for `None`, `0x01` for `Some`).
    #[must_use]
    pub const fn tag(&self) -> u8 {
        match self {
            Self::None => OPTION_SLOT_NONE_TAG,
            Self::Some(_) => OPTION_SLOT_SOME_TAG,
        }
    }

    /// Returns `true` when this slot is `OptionSlot::Some(_)`.
    #[must_use]
    pub const fn is_some(&self) -> bool {
        match self {
            Self::None => false,
            Self::Some(_) => true,
        }
    }

    /// Returns `true` when this slot is `OptionSlot::None`.
    #[must_use]
    pub const fn is_none(&self) -> bool {
        match self {
            Self::None => true,
            Self::Some(_) => false,
        }
    }

    /// Borrows the inner value as `Option<&T>`.
    #[must_use]
    pub const fn as_ref(&self) -> Option<&T> {
        match self {
            Self::None => None,
            Self::Some(value) => Some(value),
        }
    }

    /// Converts this `OptionSlot<T>` into standard `Option<T>`.
    #[must_use]
    pub fn into_option(self) -> Option<T> {
        match self {
            Self::None => None,
            Self::Some(value) => Some(value),
        }
    }

    /// Constructs `OptionSlot<T>` from standard `Option<T>`.
    #[must_use]
    pub fn from_option(option: Option<T>) -> Self {
        match option {
            None => Self::None,
            Some(value) => Self::Some(value),
        }
    }

    /// Appends `0x00` (zero payload bytes) for `None` or `0x01` followed by `encode_some` payload bytes for `Some`.
    pub fn encode_into<F>(&self, out: &mut Vec<u8>, encode_some: F)
    where
        F: FnOnce(&T, &mut Vec<u8>),
    {
        match self {
            Self::None => out.push(OPTION_SLOT_NONE_TAG),
            Self::Some(value) => {
                out.push(OPTION_SLOT_SOME_TAG);
                encode_some(value, out);
            }
        }
    }

    /// Decodes a `1`-byte `BS33` option tag (`0x00` or `0x01`), refusing empty slices and `0x02..=0xFF` fail-closed.
    pub fn decode_from<'a, F>(
        slot_index: usize,
        remaining: &mut &'a [u8],
        decode_some: F,
    ) -> Result<Self, Bs33FrameError>
    where
        F: FnOnce(usize, &mut &'a [u8]) -> Result<T, Bs33FrameError>,
    {
        let Some((&tag, after_tag)) = remaining.split_first() else {
            return Err(Bs33FrameError::TruncatedSlot {
                index: slot_index,
                needed_bytes: 1,
                remaining_bytes: 0,
            });
        };
        match tag {
            OPTION_SLOT_NONE_TAG => {
                *remaining = after_tag;
                Ok(Self::None)
            }
            OPTION_SLOT_SOME_TAG => {
                *remaining = after_tag;
                let value = decode_some(slot_index, remaining)?;
                Ok(Self::Some(value))
            }
            0x02..=u8::MAX => Err(Bs33FrameError::InvalidOptionSlotTag {
                index: slot_index,
                tag,
            }),
        }
    }
}

impl<T> From<Option<T>> for OptionSlot<T> {
    fn from(value: Option<T>) -> Self {
        Self::from_option(value)
    }
}

impl ClosedEnumTagU8 {
    /// Admits `raw_tag` if and only if it appears in `allowed_tags`, refusing unassigned tags with `UnassignedEnumTag`.
    pub fn admit(
        slot_index: usize,
        raw_tag: u8,
        allowed_tags: &[u8],
    ) -> ClosedEnumTagU8AdmitReturn {
        if allowed_tags.contains(&raw_tag) {
            Ok(Self { tag: raw_tag })
        } else {
            Err(Bs33FrameError::UnassignedEnumTag {
                index: slot_index,
                tag: raw_tag,
            })
        }
    }

    /// Reads `1` byte from `remaining` and admits it against `allowed_tags`, refusing empty slices or unassigned tags.
    pub fn decode_from(
        slot_index: usize,
        remaining: &mut &[u8],
        allowed_tags: &[u8],
    ) -> ClosedEnumTagU8AdmitReturn {
        let Some((&raw_tag, rest)) = remaining.split_first() else {
            return Err(Bs33FrameError::TruncatedSlot {
                index: slot_index,
                needed_bytes: 1,
                remaining_bytes: 0,
            });
        };
        let admitted = Self::admit(slot_index, raw_tag, allowed_tags)?;
        *remaining = rest;
        Ok(admitted)
    }

    /// Returns the admitted `1`-byte closed-enum discriminant tag.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.tag
    }

    /// Appends the admitted `1`-byte discriminant tag to `out`.
    pub fn encode_into(self, out: &mut Vec<u8>) {
        out.push(self.tag);
    }
}

fn validate_set_bounds(
    slot_index: usize,
    min_items: usize,
    max_items: usize,
    item_bounds: ByteLengthBounds,
) -> Result<(), Bs33FrameError> {
    if min_items > max_items || max_items > MAX_SORTED_SET_ITEMS {
        return Err(Bs33FrameError::InvalidSetItemCountBounds {
            index: slot_index,
            min_items,
            max_items,
            max_allowed_items: MAX_SORTED_SET_ITEMS,
        });
    }
    if item_bounds.min_bytes > item_bounds.max_bytes || item_bounds.max_bytes > MAX_WIRE_FRAME_BYTES
    {
        return Err(Bs33FrameError::InvalidSetElementByteBounds {
            index: slot_index,
            min_bytes: item_bounds.min_bytes,
            max_bytes: item_bounds.max_bytes,
            max_allowed_bytes: MAX_WIRE_FRAME_BYTES,
        });
    }
    Ok(())
}

impl CanonicalSortedByteSet {
    /// Validates cardinality bounds, per-element byte bounds, strict ascending duplicate-free order (`a < b`), and `<= 2 MiB` wire size.
    pub fn try_new(
        params: CanonicalSortedByteSetConstructorParams,
    ) -> CanonicalSortedByteSetTryNewReturn {
        validate_set_bounds(
            params.slot_index,
            params.min_items,
            params.max_items,
            params.item_bounds,
        )?;
        let actual_items = params.items.len();
        if actual_items < params.min_items || actual_items > params.max_items {
            return Err(Bs33FrameError::SetItemCountOutOfBounds {
                index: params.slot_index,
                min_items: params.min_items,
                max_items: params.max_items,
                actual_items,
            });
        }
        let mut encoded_bytes: usize = 2;
        let mut previous: Option<&[u8]> = None;
        for (element_index, item) in params.items.iter().enumerate() {
            let actual_bytes = item.len();
            if actual_bytes < params.item_bounds.min_bytes
                || actual_bytes > params.item_bounds.max_bytes
            {
                return Err(Bs33FrameError::SetElementLengthOutOfBounds {
                    index: params.slot_index,
                    element_index,
                    min_bytes: params.item_bounds.min_bytes,
                    max_bytes: params.item_bounds.max_bytes,
                    actual_bytes,
                });
            }
            if let Some(prev_bytes) = previous {
                match prev_bytes.cmp(item.as_slice()) {
                    Ordering::Less => {}
                    Ordering::Equal => {
                        return Err(Bs33FrameError::DuplicateSetElement {
                            index: params.slot_index,
                            element_index,
                        });
                    }
                    Ordering::Greater => {
                        return Err(Bs33FrameError::UnsortedSetElement {
                            index: params.slot_index,
                            element_index,
                        });
                    }
                }
            }
            let Some(with_prefix) = 4_usize.checked_add(actual_bytes) else {
                return Err(Bs33FrameError::FrameExceedsByteLimit {
                    max_frame_bytes: MAX_WIRE_FRAME_BYTES,
                    actual_bytes: usize::MAX,
                });
            };
            let Some(next_total) = encoded_bytes.checked_add(with_prefix) else {
                return Err(Bs33FrameError::FrameExceedsByteLimit {
                    max_frame_bytes: MAX_WIRE_FRAME_BYTES,
                    actual_bytes: usize::MAX,
                });
            };
            if next_total > MAX_WIRE_FRAME_BYTES {
                return Err(Bs33FrameError::FrameExceedsByteLimit {
                    max_frame_bytes: MAX_WIRE_FRAME_BYTES,
                    actual_bytes: next_total,
                });
            }
            encoded_bytes = next_total;
            previous = Some(item.as_slice());
        }
        Ok(Self {
            items: params.items,
        })
    }

    /// Borrows the validated strictly ascending duplicate-free elements.
    #[must_use]
    pub fn items(&self) -> &[Vec<u8>] {
        &self.items
    }

    /// Returns the number of elements in this set.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns `true` when this set contains zero elements.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Encodes `u16be` item count followed by `u32be` byte length + element bytes for each sorted element.
    pub fn encode_into(&self, slot_index: usize, out: &mut Vec<u8>) -> Result<(), Bs33FrameError> {
        let count_u16 = u16::try_from(self.items.len()).map_err(|_| {
            Bs33FrameError::SetItemCountOutOfBounds {
                index: slot_index,
                min_items: 0,
                max_items: MAX_SORTED_SET_ITEMS,
                actual_items: self.items.len(),
            }
        })?;
        out.extend_from_slice(&count_u16.to_be_bytes());
        for (element_index, item) in self.items.iter().enumerate() {
            let len_u32 = u32::try_from(item.len()).map_err(|_| {
                Bs33FrameError::SetElementLengthOutOfBounds {
                    index: slot_index,
                    element_index,
                    min_bytes: 0,
                    max_bytes: MAX_WIRE_FRAME_BYTES,
                    actual_bytes: item.len(),
                }
            })?;
            out.extend_from_slice(&len_u32.to_be_bytes());
            out.extend_from_slice(item);
        }
        Ok(())
    }

    /// Decodes a `u16be`-counted, `u32be`-element-prefixed byte set, enforcing bounds and strict ascending duplicate-free order on the fly.
    pub fn decode_from(
        params: DecodeCanonicalSortedByteSetParams,
        remaining: &mut &[u8],
    ) -> CanonicalSortedByteSetTryNewReturn {
        validate_set_bounds(
            params.slot_index,
            params.min_items,
            params.max_items,
            params.item_bounds,
        )?;
        let count_bytes = take_slot_fixed::<2>(params.slot_index, remaining)?;
        let actual_items = usize::from(u16::from_be_bytes(count_bytes));
        if actual_items < params.min_items || actual_items > params.max_items {
            return Err(Bs33FrameError::SetItemCountOutOfBounds {
                index: params.slot_index,
                min_items: params.min_items,
                max_items: params.max_items,
                actual_items,
            });
        }
        let mut items: Vec<Vec<u8>> = Vec::with_capacity(actual_items);
        for element_index in 0..actual_items {
            let raw_len = u32::from_be_bytes(take_slot_fixed::<4>(params.slot_index, remaining)?);
            let actual_bytes = usize::try_from(raw_len).unwrap_or(usize::MAX);
            if actual_bytes < params.item_bounds.min_bytes
                || actual_bytes > params.item_bounds.max_bytes
            {
                return Err(Bs33FrameError::SetElementLengthOutOfBounds {
                    index: params.slot_index,
                    element_index,
                    min_bytes: params.item_bounds.min_bytes,
                    max_bytes: params.item_bounds.max_bytes,
                    actual_bytes,
                });
            }
            let Some((slice, rest)) = remaining.split_at_checked(actual_bytes) else {
                return Err(Bs33FrameError::TruncatedSlot {
                    index: params.slot_index,
                    needed_bytes: actual_bytes,
                    remaining_bytes: remaining.len(),
                });
            };
            if let Some(prev) = items.last() {
                match prev.as_slice().cmp(slice) {
                    Ordering::Less => {}
                    Ordering::Equal => {
                        return Err(Bs33FrameError::DuplicateSetElement {
                            index: params.slot_index,
                            element_index,
                        });
                    }
                    Ordering::Greater => {
                        return Err(Bs33FrameError::UnsortedSetElement {
                            index: params.slot_index,
                            element_index,
                        });
                    }
                }
            }
            *remaining = rest;
            items.push(slice.to_vec());
        }
        Ok(Self { items })
    }
}

impl Display for Bs33FrameError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FrameByteLimitOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "BS33 frame byte limit {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::FrameExceedsByteLimit {
                max_frame_bytes,
                actual_bytes,
            } => write!(
                f,
                "BS33 frame {actual_bytes} bytes exceeds limit {max_frame_bytes}"
            ),
            Self::ZeroHeaderMagic => write!(f, "BS33 header 4-byte magic must not be all zeros"),
            Self::HeaderFieldCountOutOfBounds {
                min_fields,
                max_fields,
                actual_fields,
            } => write!(
                f,
                "BS33 header field count {actual_fields} outside {min_fields}..={max_fields}"
            ),
            Self::TruncatedBs33Header {
                needed_bytes,
                actual_bytes,
            } => write!(
                f,
                "truncated BS33 header: needed {needed_bytes} bytes, got {actual_bytes}"
            ),
            Self::HeaderMagicMismatch {
                expected_magic,
                actual_magic,
            } => write!(
                f,
                "BS33 header magic mismatch: expected {expected_magic:02x?}, got {actual_magic:02x?}"
            ),
            Self::UnsupportedEncodingVersion { version_tag } => {
                write!(
                    f,
                    "unsupported BS33 encoding version tag 0x{version_tag:02x}"
                )
            }
            Self::HeaderFieldCountMismatch {
                expected_fields,
                actual_fields,
            } => write!(
                f,
                "BS33 header field count mismatch: expected {expected_fields}, got {actual_fields}"
            ),
            Self::TruncatedSlot {
                index,
                needed_bytes,
                remaining_bytes,
            } => write!(
                f,
                "truncated BS33 slot {index}: needed {needed_bytes} bytes, {remaining_bytes} remaining"
            ),
            Self::InvalidOptionSlotTag { index, tag } => {
                write!(
                    f,
                    "BS33 option slot {index} carries invalid tag 0x{tag:02x}"
                )
            }
            Self::UnassignedEnumTag { index, tag } => {
                write!(
                    f,
                    "BS33 closed-enum slot {index} carries unassigned tag 0x{tag:02x}"
                )
            }
            Self::NonCanonicalSlotEncoding { index, kind } => write!(
                f,
                "BS33 slot {index} violates canonical {} encoding",
                kind.name()
            ),
            Self::SlotLengthOutOfBounds {
                index,
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "BS33 slot {index} byte length {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::InvalidSetItemCountBounds {
                index,
                min_items,
                max_items,
                max_allowed_items,
            } => write!(
                f,
                "BS33 set slot {index} item bounds {min_items}..={max_items} invalid (max {max_allowed_items})"
            ),
            Self::InvalidSetElementByteBounds {
                index,
                min_bytes,
                max_bytes,
                max_allowed_bytes,
            } => write!(
                f,
                "BS33 set slot {index} element byte bounds {min_bytes}..={max_bytes} invalid (max {max_allowed_bytes})"
            ),
            Self::SetItemCountOutOfBounds {
                index,
                min_items,
                max_items,
                actual_items,
            } => write!(
                f,
                "BS33 set slot {index} item count {actual_items} outside {min_items}..={max_items}"
            ),
            Self::SetElementLengthOutOfBounds {
                index,
                element_index,
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "BS33 set slot {index} element {element_index} byte length {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::DuplicateSetElement {
                index,
                element_index,
            } => write!(
                f,
                "BS33 set slot {index} contains duplicate element at index {element_index}"
            ),
            Self::UnsortedSetElement {
                index,
                element_index,
            } => write!(
                f,
                "BS33 set slot {index} contains unsorted element at index {element_index}"
            ),
            Self::TrailingBytes { trailing_bytes } => write!(
                f,
                "unconsumed trailing bytes at end of BS33 frame: {trailing_bytes}"
            ),
            Self::FrameValidation(inner) => write!(f, "{inner}"),
        }
    }
}

impl Error for Bs33FrameError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::FrameValidation(inner) => Some(inner),
            Self::FrameByteLimitOutOfBounds { .. }
            | Self::FrameExceedsByteLimit { .. }
            | Self::ZeroHeaderMagic
            | Self::HeaderFieldCountOutOfBounds { .. }
            | Self::TruncatedBs33Header { .. }
            | Self::HeaderMagicMismatch { .. }
            | Self::UnsupportedEncodingVersion { .. }
            | Self::HeaderFieldCountMismatch { .. }
            | Self::TruncatedSlot { .. }
            | Self::InvalidOptionSlotTag { .. }
            | Self::UnassignedEnumTag { .. }
            | Self::NonCanonicalSlotEncoding { .. }
            | Self::SlotLengthOutOfBounds { .. }
            | Self::InvalidSetItemCountBounds { .. }
            | Self::InvalidSetElementByteBounds { .. }
            | Self::SetItemCountOutOfBounds { .. }
            | Self::SetElementLengthOutOfBounds { .. }
            | Self::DuplicateSetElement { .. }
            | Self::UnsortedSetElement { .. }
            | Self::TrailingBytes { .. } => None,
        }
    }
}
