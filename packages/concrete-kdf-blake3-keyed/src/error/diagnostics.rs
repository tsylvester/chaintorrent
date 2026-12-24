//! Closed-set diagnostic classifier constants and spellings (`ALL`, `name`),
//! `Blake3KeyedKdfFailureDetail` classification/formatting/error-source chaining, and
//! form-descriptor-only `Debug`, `Display`, and `std::error::Error` implementations for
//! [`super::Blake3KeyedKdfError`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface::{
    Blake3KeyedFramingReason, Blake3KeyedFramingStage, Blake3KeyedKdfError,
    Blake3KeyedKdfErrorKind, Blake3KeyedKdfFailureDetail,
};

impl Blake3KeyedFramingStage {
    /// Complete ordered array of all four closed [`Blake3KeyedFramingStage`] variants in strictly
    /// ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::DomainCustomization,
        Self::KeyMaterial,
        Self::PublicTranscript,
        Self::OutputDescriptor,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this framing stage.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DomainCustomization => "domain_customization",
            Self::KeyMaterial => "key_material",
            Self::PublicTranscript => "public_transcript",
            Self::OutputDescriptor => "output_descriptor",
        }
    }
}

impl Blake3KeyedFramingReason {
    /// Complete ordered array of all four closed [`Blake3KeyedFramingReason`] variants in strictly
    /// ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::LengthPrefixOverflow,
        Self::BufferLimitExceeded,
        Self::MalformedContextEncoding,
        Self::FieldCountMismatch,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this framing refusal
    /// reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LengthPrefixOverflow => "length_prefix_overflow",
            Self::BufferLimitExceeded => "buffer_limit_exceeded",
            Self::MalformedContextEncoding => "malformed_context_encoding",
            Self::FieldCountMismatch => "field_count_mismatch",
        }
    }
}

impl Blake3KeyedKdfErrorKind {
    /// Complete ordered array of all thirteen closed [`Blake3KeyedKdfErrorKind`] variants in
    /// strictly ascending `Ord` order.
    pub const ALL: [Self; 13] = [
        Self::OperationModeRefused,
        Self::DomainProfileRefused,
        Self::ContextKindRefused,
        Self::SecondaryKeyForbidden,
        Self::PrimaryKeyLengthInvalid,
        Self::CustomizationLabelInvalid,
        Self::DerivationContextEmpty,
        Self::DerivationContextOversized,
        Self::OutputWidthInvalid,
        Self::CanonicalFramingFailed,
        Self::KeyMaterialScheduleFailed,
        Self::SecretBoundaryCustody,
        Self::SingleUseBoundaryCustody,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this failure kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OperationModeRefused => "operation_mode_refused",
            Self::DomainProfileRefused => "domain_profile_refused",
            Self::ContextKindRefused => "context_kind_refused",
            Self::SecondaryKeyForbidden => "secondary_key_forbidden",
            Self::PrimaryKeyLengthInvalid => "primary_key_length_invalid",
            Self::CustomizationLabelInvalid => "customization_label_invalid",
            Self::DerivationContextEmpty => "derivation_context_empty",
            Self::DerivationContextOversized => "derivation_context_oversized",
            Self::OutputWidthInvalid => "output_width_invalid",
            Self::CanonicalFramingFailed => "canonical_framing_failed",
            Self::KeyMaterialScheduleFailed => "key_material_schedule_failed",
            Self::SecretBoundaryCustody => "secret_boundary_custody",
            Self::SingleUseBoundaryCustody => "single_use_boundary_custody",
        }
    }
}

impl Blake3KeyedKdfFailureDetail {
    /// Classifies this failure detail onto its closed [`Blake3KeyedKdfErrorKind`].
    #[must_use]
    pub const fn kind(self) -> Blake3KeyedKdfErrorKind {
        match self {
            Self::OperationModeRefused { .. } => Blake3KeyedKdfErrorKind::OperationModeRefused,
            Self::DomainProfileRefused { .. } => Blake3KeyedKdfErrorKind::DomainProfileRefused,
            Self::ContextKindRefused { .. } => Blake3KeyedKdfErrorKind::ContextKindRefused,
            Self::SecondaryKeyForbidden => Blake3KeyedKdfErrorKind::SecondaryKeyForbidden,
            Self::PrimaryKeyLengthInvalid { .. } => {
                Blake3KeyedKdfErrorKind::PrimaryKeyLengthInvalid
            }
            Self::CustomizationLabelInvalid { .. } => {
                Blake3KeyedKdfErrorKind::CustomizationLabelInvalid
            }
            Self::DerivationContextEmpty { .. } => Blake3KeyedKdfErrorKind::DerivationContextEmpty,
            Self::DerivationContextOversized { .. } => {
                Blake3KeyedKdfErrorKind::DerivationContextOversized
            }
            Self::OutputWidthInvalid { .. } => Blake3KeyedKdfErrorKind::OutputWidthInvalid,
            Self::CanonicalFramingFailed { .. } => Blake3KeyedKdfErrorKind::CanonicalFramingFailed,
            Self::KeyMaterialScheduleFailed { .. } => {
                Blake3KeyedKdfErrorKind::KeyMaterialScheduleFailed
            }
            Self::SecretBoundaryCustody { .. } => Blake3KeyedKdfErrorKind::SecretBoundaryCustody,
            Self::SingleUseBoundaryCustody { .. } => {
                Blake3KeyedKdfErrorKind::SingleUseBoundaryCustody
            }
        }
    }
}

impl Display for Blake3KeyedKdfFailureDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let kind_name = self.kind().name();
        match *self {
            Self::OperationModeRefused { operation_mode } => {
                write!(f, "{kind_name}(operation_mode={})", operation_mode.name())
            }
            Self::DomainProfileRefused { domain_profile } => {
                write!(f, "{kind_name}(domain_profile={})", domain_profile.name())
            }
            Self::ContextKindRefused { context_kind } => {
                write!(f, "{kind_name}(context_kind={})", context_kind.name())
            }
            Self::SecondaryKeyForbidden => f.write_str(kind_name),
            Self::PrimaryKeyLengthInvalid {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "{kind_name}(actual_bytes={actual_bytes}, min_bytes={min_bytes}, max_bytes={max_bytes})"
            ),
            Self::CustomizationLabelInvalid {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "{kind_name}(actual_bytes={actual_bytes}, min_bytes={min_bytes}, max_bytes={max_bytes})"
            ),
            Self::DerivationContextEmpty { context_kind } => {
                write!(f, "{kind_name}(context_kind={})", context_kind.name())
            }
            Self::DerivationContextOversized {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "{kind_name}(actual_bytes={actual_bytes}, max_bytes={max_bytes})"
            ),
            Self::OutputWidthInvalid {
                requested_bytes,
                expected_min_bytes,
                expected_max_bytes,
            } => write!(
                f,
                "{kind_name}(requested_bytes={requested_bytes}, expected_min_bytes={expected_min_bytes}, expected_max_bytes={expected_max_bytes})"
            ),
            Self::CanonicalFramingFailed {
                stage,
                reason,
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "{kind_name}(stage={}, reason={}, actual_bytes={actual_bytes}, max_bytes={max_bytes})",
                stage.name(),
                reason.name()
            ),
            Self::KeyMaterialScheduleFailed {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "{kind_name}(expected_bytes={expected_bytes}, actual_bytes={actual_bytes})"
            ),
            Self::SecretBoundaryCustody { source } => {
                write!(f, "{kind_name}(source={source})")
            }
            Self::SingleUseBoundaryCustody { source } => {
                write!(f, "{kind_name}(source={source})")
            }
        }
    }
}

impl Error for Blake3KeyedKdfFailureDetail {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretBoundaryCustody { source } => Some(source),
            Self::SingleUseBoundaryCustody { source } => Some(source),
            Self::OperationModeRefused { .. }
            | Self::DomainProfileRefused { .. }
            | Self::ContextKindRefused { .. }
            | Self::SecondaryKeyForbidden
            | Self::PrimaryKeyLengthInvalid { .. }
            | Self::CustomizationLabelInvalid { .. }
            | Self::DerivationContextEmpty { .. }
            | Self::DerivationContextOversized { .. }
            | Self::OutputWidthInvalid { .. }
            | Self::CanonicalFramingFailed { .. }
            | Self::KeyMaterialScheduleFailed { .. } => None,
        }
    }
}

impl Debug for Blake3KeyedKdfError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Blake3KeyedKdfError")
            .field("member", &self.state.member)
            .field("domain_profile", &self.state.domain_profile)
            .field("detail", &self.state.detail)
            .field("unconsumed_inputs", &self.state.unconsumed_inputs)
            .finish()
    }
}

impl Display for Blake3KeyedKdfError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let profile_name = match self.state.domain_profile {
            Some(profile) => profile.name(),
            None => "none",
        };
        write!(
            f,
            "concrete-kdf-blake3-keyed error (member={}, domain_profile={profile_name}, detail={}, {})",
            self.state.member.name(),
            self.state.detail,
            self.state.unconsumed_inputs,
        )
    }
}

impl Error for Blake3KeyedKdfError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.state.detail.source()
    }
}
