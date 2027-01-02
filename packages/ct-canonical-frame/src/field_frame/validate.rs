//! Canonical `FieldKind` boundary admission, `FieldDescriptor`/`FieldValue` projection, `FieldFrameSchema` and
//! `FieldFrame` invariant constructors, and four-slot `validate_field_frame`.

use super::interface::{
    CanonicalCodecError, FieldDescriptor, FieldFrame, FieldFrameConstructorParams,
    FieldFrameSchema, FieldFrameSchemaConstructorParams, FieldFrameSchemaTryNewReturn,
    FieldFrameTryNewReturn, FieldKind, FieldKindTryFromNameReturn, FieldValue,
    MAX_FIELD_FRAME_BYTES, MAX_FIELD_FRAME_FIELDS, ValidateFieldFrameDeps,
    ValidateFieldFrameParams, ValidateFieldFramePayload, ValidateFieldFrameReturn,
    ValidateFieldFrameSuccessReturn,
};

impl FieldKind {
    /// Returns the unique canonical lowercase ASCII spelling for this closed `FieldKind`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bool => "bool",
            Self::Uint8 => "uint8",
            Self::Uint16 => "uint16",
            Self::Uint32 => "uint32",
            Self::Uint64 => "uint64",
            Self::Uint256 => "uint256",
            Self::Bytes20 => "bytes20",
            Self::Bytes32 => "bytes32",
            Self::Bytes64 => "bytes64",
            Self::Bytes => "bytes",
        }
    }

    /// Admits boundary text into its owning `FieldKind` by comparing against `FieldKind::ALL`.
    pub fn try_from_name(name: &str) -> FieldKindTryFromNameReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(CanonicalCodecError::UnknownFieldKindName {
            unrecognized_name: String::from(name),
        })
    }
}

impl TryFrom<&str> for FieldKind {
    type Error = CanonicalCodecError;

    fn try_from(value: &str) -> FieldKindTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl FieldDescriptor {
    /// Projects this schema descriptor onto its closed `FieldKind` identifier.
    pub const fn kind(&self) -> FieldKind {
        match self {
            Self::Bool => FieldKind::Bool,
            Self::Uint8 => FieldKind::Uint8,
            Self::Uint16 => FieldKind::Uint16,
            Self::Uint32 => FieldKind::Uint32,
            Self::Uint64 => FieldKind::Uint64,
            Self::Uint256 => FieldKind::Uint256,
            Self::Bytes20 => FieldKind::Bytes20,
            Self::Bytes32 => FieldKind::Bytes32,
            Self::Bytes64 => FieldKind::Bytes64,
            Self::Bytes(_) => FieldKind::Bytes,
        }
    }
}

impl FieldValue {
    /// Projects this field value onto its closed `FieldKind` identifier.
    pub const fn kind(&self) -> FieldKind {
        match self {
            Self::Bool(_) => FieldKind::Bool,
            Self::Uint8(_) => FieldKind::Uint8,
            Self::Uint16(_) => FieldKind::Uint16,
            Self::Uint32(_) => FieldKind::Uint32,
            Self::Uint64(_) => FieldKind::Uint64,
            Self::Uint256(_) => FieldKind::Uint256,
            Self::Bytes20(_) => FieldKind::Bytes20,
            Self::Bytes32(_) => FieldKind::Bytes32,
            Self::Bytes64(_) => FieldKind::Bytes64,
            Self::Bytes(_) => FieldKind::Bytes,
        }
    }
}

impl FieldFrameSchema {
    /// Validates descriptor count, encoded byte ceiling, and ascending per-index `ByteLengthBounds`.
    pub fn try_new(params: FieldFrameSchemaConstructorParams) -> FieldFrameSchemaTryNewReturn {
        let actual_fields = params.descriptors.len();
        if actual_fields == 0 || actual_fields > MAX_FIELD_FRAME_FIELDS {
            return Err(CanonicalCodecError::SchemaFieldCountOutOfBounds {
                min_fields: 1,
                max_fields: MAX_FIELD_FRAME_FIELDS,
                actual_fields,
            });
        }
        let actual_bytes = params.max_encoded_bytes;
        if actual_bytes == 0 || actual_bytes > MAX_FIELD_FRAME_BYTES {
            return Err(CanonicalCodecError::SchemaByteLimitOutOfBounds {
                min_bytes: 1,
                max_bytes: MAX_FIELD_FRAME_BYTES,
                actual_bytes,
            });
        }
        for (index, descriptor) in params.descriptors.iter().enumerate() {
            if let FieldDescriptor::Bytes(bounds) = *descriptor
                && (bounds.min_bytes > bounds.max_bytes || bounds.max_bytes > MAX_FIELD_FRAME_BYTES)
            {
                return Err(CanonicalCodecError::SchemaDescriptorBounds {
                    index,
                    min_bytes: bounds.min_bytes,
                    max_bytes: bounds.max_bytes,
                    max_allowed_bytes: MAX_FIELD_FRAME_BYTES,
                });
            }
        }
        Ok(Self {
            descriptors: params.descriptors,
            max_encoded_bytes: params.max_encoded_bytes,
        })
    }

    /// Returns the validated ordered per-index field descriptors.
    pub fn descriptors(&self) -> &[FieldDescriptor] {
        &self.descriptors
    }

    /// Returns the number of descriptors in this schema (`1..=MAX_FIELD_FRAME_FIELDS`).
    pub fn field_count(&self) -> usize {
        self.descriptors.len()
    }

    /// Returns the maximum permitted encoded frame byte length (`1..=MAX_FIELD_FRAME_BYTES`).
    pub const fn max_encoded_bytes(&self) -> usize {
        self.max_encoded_bytes
    }
}

impl FieldFrame {
    /// Validates field count and ascending per-index `FieldValue::Bytes` byte ceilings.
    pub fn try_new(params: FieldFrameConstructorParams) -> FieldFrameTryNewReturn {
        let actual_fields = params.fields.len();
        if actual_fields == 0 || actual_fields > MAX_FIELD_FRAME_FIELDS {
            return Err(CanonicalCodecError::FrameFieldCountOutOfBounds {
                min_fields: 1,
                max_fields: MAX_FIELD_FRAME_FIELDS,
                actual_fields,
            });
        }
        for (index, field) in params.fields.iter().enumerate() {
            if let FieldValue::Bytes(bytes) = field
                && bytes.len() > MAX_FIELD_FRAME_BYTES
            {
                return Err(CanonicalCodecError::FrameFieldBytesExceedMax {
                    index,
                    max_bytes: MAX_FIELD_FRAME_BYTES,
                    actual_bytes: bytes.len(),
                });
            }
        }
        Ok(Self {
            fields: params.fields,
        })
    }

    /// Returns the validated ordered field payloads.
    pub fn fields(&self) -> &[FieldValue] {
        &self.fields
    }

    /// Returns the number of fields in this frame (`1..=MAX_FIELD_FRAME_FIELDS`).
    pub fn field_count(&self) -> usize {
        self.fields.len()
    }
}

/// Validates deterministic field-count equality ahead of ascending per-index `FieldKind` and `ByteLengthBounds` checks.
pub fn validate_field_frame(
    _deps: &ValidateFieldFrameDeps,
    params: ValidateFieldFrameParams,
    payload: ValidateFieldFramePayload<'_>,
) -> ValidateFieldFrameReturn {
    let expected_fields = params.schema.field_count();
    let actual_fields = payload.frame.field_count();
    if actual_fields != expected_fields {
        return Err(CanonicalCodecError::FieldCountMismatch {
            expected_fields,
            actual_fields,
        });
    }
    for (index, (descriptor, value)) in params
        .schema
        .descriptors()
        .iter()
        .zip(payload.frame.fields().iter())
        .enumerate()
    {
        let expected_kind = descriptor.kind();
        let actual_kind = value.kind();
        if actual_kind != expected_kind {
            return Err(CanonicalCodecError::FieldKindMismatch {
                index,
                expected_kind,
                actual_kind,
            });
        }
        if let (FieldDescriptor::Bytes(bounds), FieldValue::Bytes(bytes)) = (descriptor, value) {
            let actual_bytes = bytes.len();
            if actual_bytes < bounds.min_bytes || actual_bytes > bounds.max_bytes {
                return Err(CanonicalCodecError::FieldLengthOutOfBounds {
                    index,
                    min_bytes: bounds.min_bytes,
                    max_bytes: bounds.max_bytes,
                    actual_bytes,
                });
            }
        }
    }
    Ok(ValidateFieldFrameSuccessReturn {
        validated_field_count: expected_fields,
    })
}
