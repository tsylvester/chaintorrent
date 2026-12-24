//! Implementations of `PlanIntakePrimitiveError`, `PlanDocumentVersion`, `PlanDocumentByteCeilingPreset`, `PlanDocumentByteCeiling`, `PlanName`, `StageParameterKey`, and `BoundedPlanText` for [`super`].

use std::fmt::{Display, Formatter};
use std::num::NonZeroUsize;

use crate::error::{
    ConfigurationRefusal, ValidatedIntakeConfigurationRefusalDetail,
    ValidatedIntakeConfigurationRefusalParams,
};

use super::interface::{
    BoundedPlanText, BoundedPlanTextConstructorParams, BoundedPlanTextReturn,
    DEFAULT_MAX_PLAN_DOCUMENT_BYTES, MAX_PLAN_DOCUMENT_BYTE_CEILING, MAX_PLAN_NAME_BYTE_LENGTH,
    MAX_STAGE_PARAMETER_KEY_BYTE_LENGTH, MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH,
    MIN_PLAN_DOCUMENT_BYTE_CEILING, PlanDocumentByteCeiling, PlanDocumentByteCeilingParams,
    PlanDocumentByteCeilingPreset, PlanDocumentByteCeilingPresetParams,
    PlanDocumentByteCeilingReturn, PlanDocumentVersion, PlanDocumentVersionAdmissionReturn,
    PlanIntakePrimitiveError, PlanName, PlanNameConstructorParams, PlanNameReturn,
    StageParameterKey, StageParameterKeyConstructorParams, StageParameterKeyReturn,
};

const MIN_CEILING_NON_ZERO: NonZeroUsize =
    NonZeroUsize::MIN.saturating_add(MIN_PLAN_DOCUMENT_BYTE_CEILING.saturating_sub(1));
const STANDARD_CEILING_NON_ZERO: NonZeroUsize =
    NonZeroUsize::MIN.saturating_add(DEFAULT_MAX_PLAN_DOCUMENT_BYTES.saturating_sub(1));
const MAX_CEILING_NON_ZERO: NonZeroUsize =
    NonZeroUsize::MIN.saturating_add(MAX_PLAN_DOCUMENT_BYTE_CEILING.saturating_sub(1));

impl Display for PlanIntakePrimitiveError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::ByteCeilingBelowMinimum {
                actual_byte_ceiling,
                min_byte_ceiling,
            } => write!(
                formatter,
                "plan document byte ceiling {actual_byte_ceiling} is below minimum {min_byte_ceiling}"
            ),
            Self::ByteCeilingExceedsMaximum {
                actual_byte_ceiling,
                max_byte_ceiling,
            } => write!(
                formatter,
                "plan document byte ceiling {actual_byte_ceiling} exceeds maximum {max_byte_ceiling}"
            ),
            Self::EmptyPlanName => formatter.write_str("plan name must not be empty"),
            Self::PlanNameExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                formatter,
                "plan name byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::InvalidPlanNameByte { byte_index, byte } => write!(
                formatter,
                "plan name contains invalid byte 0x{byte:02x} at byte index {byte_index}"
            ),
            Self::EmptyParameterKey => formatter.write_str("stage parameter key must not be empty"),
            Self::ParameterKeyExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                formatter,
                "stage parameter key byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::InvalidParameterKeyByte { byte_index, byte } => write!(
                formatter,
                "stage parameter key contains invalid byte 0x{byte:02x} at byte index {byte_index}"
            ),
            Self::PlanTextExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                formatter,
                "plan text byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::InvalidPlanTextControlByte { byte_index, byte } => write!(
                formatter,
                "plan text contains disallowed ASCII control byte 0x{byte:02x} at byte index {byte_index}"
            ),
        }
    }
}

impl std::error::Error for PlanIntakePrimitiveError {}

impl PlanDocumentVersion {
    /// All closed additive plan-document schema versions in strictly ascending `Ord` order.
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the canonical lowercase schema-version spelling for this variant.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Admits a canonical schema-version spelling at an untrusted intake boundary, refusing unrecognized spellings infallibly without echoing untrusted text.
    pub fn try_from_name(name: &str) -> PlanDocumentVersionAdmissionReturn {
        match name {
            "v1" => Ok(Self::V1),
            _ => Err(ConfigurationRefusal::from_intake(
                ValidatedIntakeConfigurationRefusalParams {
                    detail: ValidatedIntakeConfigurationRefusalDetail::UnsupportedSchemaVersion {
                        declared_version_byte_length: name.len(),
                    },
                },
            )),
        }
    }
}

impl PlanDocumentByteCeilingPreset {
    /// All `3` closed pre-parse byte-ceiling presets in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [Self::Minimum, Self::Standard, Self::Maximum];

    /// Returns the canonical lowercase spelling for this byte-ceiling preset.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Minimum => "minimum",
            Self::Standard => "standard",
            Self::Maximum => "maximum",
        }
    }

    /// Returns the declared pre-parse byte ceiling for this preset.
    #[must_use]
    pub const fn byte_ceiling(self) -> usize {
        match self {
            Self::Minimum => MIN_PLAN_DOCUMENT_BYTE_CEILING,
            Self::Standard => DEFAULT_MAX_PLAN_DOCUMENT_BYTES,
            Self::Maximum => MAX_PLAN_DOCUMENT_BYTE_CEILING,
        }
    }
}

impl PlanDocumentByteCeiling {
    /// Validates and constructs a bounded pre-parse [`PlanDocumentByteCeiling`] in `MIN_PLAN_DOCUMENT_BYTE_CEILING..=MAX_PLAN_DOCUMENT_BYTE_CEILING`.
    pub fn try_new(params: PlanDocumentByteCeilingParams) -> PlanDocumentByteCeilingReturn {
        if params.max_bytes < MIN_PLAN_DOCUMENT_BYTE_CEILING {
            return Err(PlanIntakePrimitiveError::ByteCeilingBelowMinimum {
                actual_byte_ceiling: params.max_bytes,
                min_byte_ceiling: MIN_PLAN_DOCUMENT_BYTE_CEILING,
            });
        }
        if params.max_bytes > MAX_PLAN_DOCUMENT_BYTE_CEILING {
            return Err(PlanIntakePrimitiveError::ByteCeilingExceedsMaximum {
                actual_byte_ceiling: params.max_bytes,
                max_byte_ceiling: MAX_PLAN_DOCUMENT_BYTE_CEILING,
            });
        }
        let Some(max_bytes) = NonZeroUsize::new(params.max_bytes) else {
            return Err(PlanIntakePrimitiveError::ByteCeilingBelowMinimum {
                actual_byte_ceiling: params.max_bytes,
                min_byte_ceiling: MIN_PLAN_DOCUMENT_BYTE_CEILING,
            });
        };
        Ok(Self { max_bytes })
    }

    /// Infallibly constructs a [`PlanDocumentByteCeiling`] from a closed [`PlanDocumentByteCeilingPreset`].
    #[must_use]
    pub const fn from_preset(params: PlanDocumentByteCeilingPresetParams) -> Self {
        let max_bytes = match params.preset {
            PlanDocumentByteCeilingPreset::Minimum => MIN_CEILING_NON_ZERO,
            PlanDocumentByteCeilingPreset::Standard => STANDARD_CEILING_NON_ZERO,
            PlanDocumentByteCeilingPreset::Maximum => MAX_CEILING_NON_ZERO,
        };
        Self { max_bytes }
    }

    /// Returns the stored positive byte ceiling as [`NonZeroUsize`].
    #[must_use]
    pub const fn as_non_zero(self) -> NonZeroUsize {
        self.max_bytes
    }

    /// Returns the stored positive byte ceiling as `usize`.
    #[must_use]
    pub const fn as_usize(self) -> usize {
        self.max_bytes.get()
    }
}

impl PlanName {
    /// Validates and constructs a bounded canonical lowercase [`PlanName`] (`1..=MAX_PLAN_NAME_BYTE_LENGTH`, `[a-z][a-z0-9_-]*`).
    pub fn try_new(params: PlanNameConstructorParams) -> PlanNameReturn {
        if params.raw.is_empty() {
            return Err(PlanIntakePrimitiveError::EmptyPlanName);
        }
        if params.raw.len() > MAX_PLAN_NAME_BYTE_LENGTH {
            return Err(PlanIntakePrimitiveError::PlanNameExceedsMaximum {
                actual_byte_length: params.raw.len(),
                max_byte_length: MAX_PLAN_NAME_BYTE_LENGTH,
            });
        }
        for (byte_index, byte) in params.raw.bytes().enumerate() {
            let valid = if byte_index == 0 {
                byte.is_ascii_lowercase()
            } else {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
            };
            if !valid {
                return Err(PlanIntakePrimitiveError::InvalidPlanNameByte { byte_index, byte });
            }
        }
        Ok(Self { raw: params.raw })
    }

    /// Borrows the validated canonical plan name slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

impl Display for PlanName {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.raw)
    }
}

impl StageParameterKey {
    /// Validates and constructs a bounded canonical snake-case [`StageParameterKey`] (`1..=MAX_STAGE_PARAMETER_KEY_BYTE_LENGTH`, `[a-z][a-z0-9_]*`).
    pub fn try_new(params: StageParameterKeyConstructorParams) -> StageParameterKeyReturn {
        if params.raw.is_empty() {
            return Err(PlanIntakePrimitiveError::EmptyParameterKey);
        }
        if params.raw.len() > MAX_STAGE_PARAMETER_KEY_BYTE_LENGTH {
            return Err(PlanIntakePrimitiveError::ParameterKeyExceedsMaximum {
                actual_byte_length: params.raw.len(),
                max_byte_length: MAX_STAGE_PARAMETER_KEY_BYTE_LENGTH,
            });
        }
        for (byte_index, byte) in params.raw.bytes().enumerate() {
            let valid = if byte_index == 0 {
                byte.is_ascii_lowercase()
            } else {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
            };
            if !valid {
                return Err(PlanIntakePrimitiveError::InvalidParameterKeyByte { byte_index, byte });
            }
        }
        Ok(Self { raw: params.raw })
    }

    /// Borrows the validated canonical snake-case parameter key slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

impl Display for StageParameterKey {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.raw)
    }
}

impl BoundedPlanText {
    /// Validates and constructs a bounded control-byte-free [`BoundedPlanText`] (`0..=MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH`, forbidding `< 0x20` and `0x7F`).
    pub fn try_new(params: BoundedPlanTextConstructorParams) -> BoundedPlanTextReturn {
        if params.raw.len() > MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH {
            return Err(PlanIntakePrimitiveError::PlanTextExceedsMaximum {
                actual_byte_length: params.raw.len(),
                max_byte_length: MAX_STAGE_PARAMETER_STRING_BYTE_LENGTH,
            });
        }
        for (byte_index, byte) in params.raw.bytes().enumerate() {
            if byte < 0x20 || byte == 0x7F {
                return Err(PlanIntakePrimitiveError::InvalidPlanTextControlByte {
                    byte_index,
                    byte,
                });
            }
        }
        Ok(Self { raw: params.raw })
    }

    /// Borrows the validated bounded plan text slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

impl Display for BoundedPlanText {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.raw)
    }
}
