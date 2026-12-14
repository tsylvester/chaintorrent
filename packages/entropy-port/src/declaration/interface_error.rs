//! Secret-free typed error surface and two-arm outcome return aliases for [`super`].

use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretMaterialKind, SecretWrapperError};

#[cfg(doc)]
use super::interface::{
    ENTROPY_DRAW_ENCODING_TAG, ENTROPY_DRAW_HEADER_BYTE_LENGTH,
    ENTROPY_REQUEST_ENCODING_BYTE_LENGTH, ENTROPY_REQUEST_ENCODING_TAG,
    MAX_ENTROPY_DRAW_BYTE_LENGTH, MIN_ENTROPY_DRAW_BYTE_LENGTH,
};
use super::interface::{
    EntropyDeclaration, EntropyDrawBounds, EntropyDrawFormDescriptor, EntropyDrawProduct,
    EntropyDrawView, EntropyHandleScope, EntropyIdentifier, EntropyRequestFormDescriptor,
    EntropyRequestProduct, EntropyRequestView,
};

/// Secret-free typed error returned by identifier admission, draw bounds, handle scopes, product encoders/decoders, and declarations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EntropyDeclarationError {
    /// Boundary text matched no closed [`EntropyIdentifier`] spelling.
    UnknownIdentifierSpelling,
    /// `min_draw_byte_length` was `0`, below [`MIN_ENTROPY_DRAW_BYTE_LENGTH`].
    ZeroMinDrawByteLength,
    /// `max_draw_byte_length` exceeded [`MAX_ENTROPY_DRAW_BYTE_LENGTH`].
    MaxDrawByteLengthExceedsFamilyCeiling {
        /// Rejected upper draw byte length bound.
        max_draw_byte_length: usize,
        /// Family ceiling ([`MAX_ENTROPY_DRAW_BYTE_LENGTH`]).
        ceiling_byte_length: usize,
    },
    /// `min_draw_byte_length` exceeded `max_draw_byte_length`.
    InvertedDrawBounds {
        /// Rejected lower draw byte length bound.
        min_draw_byte_length: usize,
        /// Rejected upper draw byte length bound.
        max_draw_byte_length: usize,
    },
    /// Requested handle scope widened beyond the enclosing draw-width interval.
    HandleScopeExceedsBounds {
        /// Enclosing draw-width interval that refused widening.
        allowed_bounds: EntropyDrawBounds,
        /// Requested draw-width interval that exceeded `allowed_bounds`.
        requested_bounds: EntropyDrawBounds,
    },
    /// Form descriptor `draw_byte_length` was `0`, below [`MIN_ENTROPY_DRAW_BYTE_LENGTH`].
    ZeroDrawByteLength,
    /// Form descriptor `draw_byte_length` exceeded [`MAX_ENTROPY_DRAW_BYTE_LENGTH`].
    DrawByteLengthExceedsMaximum {
        /// Rejected draw byte length.
        draw_byte_length: usize,
        /// Maximum permitted draw byte length ([`MAX_ENTROPY_DRAW_BYTE_LENGTH`]).
        max_byte_length: usize,
    },
    /// [`EntropyRequestView::draw_byte_length`] disagreed with [`EntropyRequestFormDescriptor::draw_byte_length`].
    RequestViewWidthMismatch {
        /// Draw byte length declared by the request form descriptor.
        descriptor_byte_length: usize,
        /// Draw byte length carried by the request view.
        view_byte_length: usize,
    },
    /// [`EntropyRequestProduct`] form descriptor disagreed with `accepted_form`.
    RequestFormMismatch {
        /// Accepted request form descriptor.
        expected: EntropyRequestFormDescriptor,
        /// Actual form descriptor attached to the product.
        actual: EntropyRequestFormDescriptor,
    },
    /// [`EntropyRequestProduct`] canonical frame length differed from [`ENTROPY_REQUEST_ENCODING_BYTE_LENGTH`].
    InvalidRequestEncodingLength {
        /// Expected canonical request frame byte length.
        expected_byte_length: usize,
        /// Actual encoded byte length.
        actual_byte_length: usize,
    },
    /// [`EntropyRequestProduct`] frame carried an unrecognized leading tag byte.
    InvalidRequestEncodingTag {
        /// Expected request framing tag ([`ENTROPY_REQUEST_ENCODING_TAG`]).
        expected_tag: u8,
        /// Actual leading tag byte.
        actual_tag: u8,
    },
    /// [`EntropyRequestProduct`] frame carried an unsupported canonical encoding version.
    UnsupportedRequestEncodingVersion {
        /// Actual unsupported encoding version byte.
        actual_version: u8,
    },
    /// [`EntropyRequestProduct`] framed `u32` draw width disagreed with `accepted_form`.
    RequestEncodedWidthMismatch {
        /// Expected draw byte length from `accepted_form`.
        expected_byte_length: usize,
        /// Decoded little-endian `u32` width from the request frame.
        encoded_byte_length: u32,
    },
    /// [`boundary_wrappers::secret_wrapper::SecretWrapper`] carried a [`SecretMaterialKind`] other than [`SecretMaterialKind::EntropyDraw`].
    UnexpectedSecretMaterialKind {
        /// Actual non-entropy secret material kind.
        actual_kind: SecretMaterialKind,
    },
    /// [`EntropyDrawView`] secret byte length disagreed with [`EntropyDrawFormDescriptor::draw_byte_length`].
    DrawViewWidthMismatch {
        /// Draw byte length declared by the draw form descriptor.
        descriptor_byte_length: usize,
        /// Actual declared byte length of the secret wrapper in the view.
        actual_byte_length: usize,
    },
    /// [`EntropyDrawProduct`] form descriptor disagreed with `accepted_form`.
    DrawFormMismatch {
        /// Accepted draw form descriptor.
        expected: EntropyDrawFormDescriptor,
        /// Actual form descriptor attached to the product.
        actual: EntropyDrawFormDescriptor,
    },
    /// [`EntropyDrawProduct`] secret frame was shorter than [`ENTROPY_DRAW_HEADER_BYTE_LENGTH`].
    TruncatedDrawEncodingHeader {
        /// Actual byte length of the truncated secret frame.
        actual_byte_length: usize,
        /// Required canonical draw header byte length ([`ENTROPY_DRAW_HEADER_BYTE_LENGTH`]).
        header_byte_length: usize,
    },
    /// [`EntropyDrawProduct`] secret frame carried an unrecognized leading tag byte.
    InvalidDrawEncodingTag {
        /// Expected draw framing tag ([`ENTROPY_DRAW_ENCODING_TAG`]).
        expected_tag: u8,
        /// Actual leading tag byte.
        actual_tag: u8,
    },
    /// [`EntropyDrawProduct`] secret frame carried an unsupported canonical encoding version.
    UnsupportedDrawEncodingVersion {
        /// Actual unsupported encoding version byte.
        actual_version: u8,
    },
    /// [`EntropyDrawProduct`] framed `u32` draw width disagreed with `accepted_form`.
    DrawEncodedWidthMismatch {
        /// Expected draw byte length from `accepted_form`.
        expected_byte_length: usize,
        /// Decoded little-endian `u32` width from the draw header.
        encoded_byte_length: u32,
    },
    /// [`EntropyDrawProduct`] total framed byte length disagreed with `ENTROPY_DRAW_HEADER_BYTE_LENGTH + draw_byte_length`.
    InvalidDrawPayloadByteLength {
        /// Expected total framed byte length.
        expected_total_byte_length: usize,
        /// Actual total framed byte length.
        actual_total_byte_length: usize,
    },
    /// Underlying [`boundary_wrappers::secret_wrapper::SecretWrapper`] construction or keyed-digest operation refused its input.
    SecretWrapper(SecretWrapperError),
}

/// Two-arm outcome returned by [`EntropyIdentifier::try_from_name`].
pub type EntropyIdentifierReturn = Result<EntropyIdentifier, EntropyDeclarationError>;

/// Two-arm outcome returned by [`EntropyDrawBounds::try_new`].
pub type EntropyDrawBoundsReturn = Result<EntropyDrawBounds, EntropyDeclarationError>;

/// Two-arm outcome returned by [`EntropyHandleScope::try_new`] and [`EntropyHandleScope::try_narrow`].
pub type EntropyHandleScopeReturn = Result<EntropyHandleScope, EntropyDeclarationError>;

/// Two-arm outcome returned by [`EntropyRequestProduct::encode`].
pub type EntropyRequestProductReturn = Result<EntropyRequestProduct, EntropyDeclarationError>;

/// Two-arm outcome returned by [`EntropyRequestProduct::decode_receipt`].
pub type EntropyRequestViewReturn = Result<EntropyRequestView, EntropyDeclarationError>;

/// Two-arm outcome returned by [`EntropyDrawProduct::encode`].
pub type EntropyDrawProductReturn = Result<EntropyDrawProduct, EntropyDeclarationError>;

/// Two-arm outcome returned by [`EntropyDrawProduct::decode_receipt`].
pub type EntropyDrawViewReturn = Result<EntropyDrawView, EntropyDeclarationError>;

/// Two-arm outcome returned by [`EntropyDrawProduct::keyed_digest`].
pub type EntropyDrawDigestReturn = Result<KeyedDigest, EntropyDeclarationError>;

/// Two-arm outcome returned by [`EntropyDeclaration::try_new`] and [`EntropyDeclaration::try_with_handle_scope`].
pub type EntropyDeclarationReturn = Result<EntropyDeclaration, EntropyDeclarationError>;
