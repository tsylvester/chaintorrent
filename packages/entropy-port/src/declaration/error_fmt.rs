//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`EntropyDeclarationError`].

use super::interface::{EntropyDeclarationError, MIN_ENTROPY_DRAW_BYTE_LENGTH};

impl std::fmt::Display for EntropyDeclarationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierSpelling => {
                f.write_str("unknown entropy member identifier boundary spelling")
            }
            Self::ZeroMinDrawByteLength => write!(
                f,
                "minimum entropy draw byte length must be at least {MIN_ENTROPY_DRAW_BYTE_LENGTH}"
            ),
            Self::MaxDrawByteLengthExceedsFamilyCeiling {
                max_draw_byte_length,
                ceiling_byte_length,
            } => write!(
                f,
                "maximum entropy draw byte length {max_draw_byte_length} exceeds family ceiling {ceiling_byte_length}"
            ),
            Self::InvertedDrawBounds {
                min_draw_byte_length,
                max_draw_byte_length,
            } => write!(
                f,
                "minimum entropy draw byte length {min_draw_byte_length} exceeds maximum {max_draw_byte_length}"
            ),
            Self::HandleScopeExceedsBounds {
                allowed_bounds,
                requested_bounds,
            } => write!(
                f,
                "requested entropy handle scope [{}..={}] exceeds allowed bounds [{}..={}]",
                requested_bounds.min_draw_byte_length(),
                requested_bounds.max_draw_byte_length(),
                allowed_bounds.min_draw_byte_length(),
                allowed_bounds.max_draw_byte_length()
            ),
            Self::ZeroDrawByteLength => write!(
                f,
                "entropy draw byte length must be at least {MIN_ENTROPY_DRAW_BYTE_LENGTH}"
            ),
            Self::DrawByteLengthExceedsMaximum {
                draw_byte_length,
                max_byte_length,
            } => write!(
                f,
                "entropy draw byte length {draw_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::RequestViewWidthMismatch {
                descriptor_byte_length,
                view_byte_length,
            } => write!(
                f,
                "entropy request view width {view_byte_length} disagrees with descriptor width {descriptor_byte_length}"
            ),
            Self::RequestFormMismatch { expected, actual } => write!(
                f,
                "entropy request form descriptor {actual} disagrees with accepted form {expected}"
            ),
            Self::InvalidRequestEncodingLength {
                expected_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "entropy request encoding byte length {actual_byte_length} disagrees with expected {expected_byte_length}"
            ),
            Self::InvalidRequestEncodingTag {
                expected_tag,
                actual_tag,
            } => write!(
                f,
                "entropy request encoding tag {actual_tag} disagrees with expected {expected_tag}"
            ),
            Self::UnsupportedRequestEncodingVersion { actual_version } => write!(
                f,
                "unsupported entropy request encoding version {actual_version}"
            ),
            Self::RequestEncodedWidthMismatch {
                expected_byte_length,
                encoded_byte_length,
            } => write!(
                f,
                "entropy request encoded width {encoded_byte_length} disagrees with accepted width {expected_byte_length}"
            ),
            Self::UnexpectedSecretMaterialKind { actual_kind } => write!(
                f,
                "unexpected secret material kind {} for entropy draw product",
                actual_kind.name()
            ),
            Self::DrawViewWidthMismatch {
                descriptor_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "entropy draw view width {actual_byte_length} disagrees with descriptor width {descriptor_byte_length}"
            ),
            Self::DrawFormMismatch { expected, actual } => write!(
                f,
                "entropy draw form descriptor {actual} disagrees with accepted form {expected}"
            ),
            Self::TruncatedDrawEncodingHeader {
                actual_byte_length,
                header_byte_length,
            } => write!(
                f,
                "truncated entropy draw encoding length {actual_byte_length} is shorter than header {header_byte_length}"
            ),
            Self::InvalidDrawEncodingTag {
                expected_tag,
                actual_tag,
            } => write!(
                f,
                "entropy draw encoding tag {actual_tag} disagrees with expected {expected_tag}"
            ),
            Self::UnsupportedDrawEncodingVersion { actual_version } => write!(
                f,
                "unsupported entropy draw encoding version {actual_version}"
            ),
            Self::DrawEncodedWidthMismatch {
                expected_byte_length,
                encoded_byte_length,
            } => write!(
                f,
                "entropy draw encoded width {encoded_byte_length} disagrees with accepted width {expected_byte_length}"
            ),
            Self::InvalidDrawPayloadByteLength {
                expected_total_byte_length,
                actual_total_byte_length,
            } => write!(
                f,
                "entropy draw total byte length {actual_total_byte_length} disagrees with expected {expected_total_byte_length}"
            ),
            Self::SecretWrapper(inner) => write!(f, "entropy secret wrapper failure: {inner}"),
        }
    }
}

impl std::error::Error for EntropyDeclarationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SecretWrapper(inner) => Some(inner),
            Self::UnknownIdentifierSpelling
            | Self::ZeroMinDrawByteLength
            | Self::MaxDrawByteLengthExceedsFamilyCeiling { .. }
            | Self::InvertedDrawBounds { .. }
            | Self::HandleScopeExceedsBounds { .. }
            | Self::ZeroDrawByteLength
            | Self::DrawByteLengthExceedsMaximum { .. }
            | Self::RequestViewWidthMismatch { .. }
            | Self::RequestFormMismatch { .. }
            | Self::InvalidRequestEncodingLength { .. }
            | Self::InvalidRequestEncodingTag { .. }
            | Self::UnsupportedRequestEncodingVersion { .. }
            | Self::RequestEncodedWidthMismatch { .. }
            | Self::UnexpectedSecretMaterialKind { .. }
            | Self::DrawViewWidthMismatch { .. }
            | Self::DrawFormMismatch { .. }
            | Self::TruncatedDrawEncodingHeader { .. }
            | Self::InvalidDrawEncodingTag { .. }
            | Self::UnsupportedDrawEncodingVersion { .. }
            | Self::DrawEncodedWidthMismatch { .. }
            | Self::InvalidDrawPayloadByteLength { .. } => None,
        }
    }
}
