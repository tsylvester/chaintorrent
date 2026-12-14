//! Request and secret-draw boundary product encoders, receipt decoders, keyed fingerprinting, descriptor-only formatting, slot projections, and test-support constant-time equality for [`super`].

use boundary_wrappers::secret_wrapper::{
    KeyedDigestParams, SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
    SecretWrapperConstructorParams,
};

use super::interface::{
    ENTROPY_DRAW_ENCODING_TAG, ENTROPY_DRAW_HEADER_BYTE_LENGTH, ENTROPY_ENCODING_VERSION_V1,
    ENTROPY_REQUEST_ENCODING_BYTE_LENGTH, ENTROPY_REQUEST_ENCODING_TAG, EncodeEntropyDrawParams,
    EncodeEntropyRequestParams, EntropyDeclarationError, EntropyDrawDigestReturn,
    EntropyDrawFormDescriptor, EntropyDrawProduct, EntropyDrawProductReturn, EntropyDrawView,
    EntropyDrawViewReturn, EntropyInput, EntropyInputForms, EntropyOutput, EntropyOutputForms,
    EntropyRequestFormDescriptor, EntropyRequestProduct, EntropyRequestProductReturn,
    EntropyRequestView, EntropyRequestViewReturn, MAX_ENTROPY_DRAW_BYTE_LENGTH,
    MIN_ENTROPY_DRAW_BYTE_LENGTH,
};

const fn validate_draw_width(draw_byte_length: usize) -> Result<usize, EntropyDeclarationError> {
    if draw_byte_length < MIN_ENTROPY_DRAW_BYTE_LENGTH {
        return Err(EntropyDeclarationError::ZeroDrawByteLength);
    }
    if draw_byte_length > MAX_ENTROPY_DRAW_BYTE_LENGTH {
        return Err(EntropyDeclarationError::DrawByteLengthExceedsMaximum {
            draw_byte_length,
            max_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
        });
    }
    Ok(draw_byte_length)
}

impl EntropyRequestProduct {
    /// Validates `params` and frames the `6`-byte additive-versioned canonical request encoding.
    pub fn encode(params: EncodeEntropyRequestParams) -> EntropyRequestProductReturn {
        let draw_byte_length = validate_draw_width(params.form_descriptor.draw_byte_length())?;
        if params.view.draw_byte_length != draw_byte_length {
            return Err(EntropyDeclarationError::RequestViewWidthMismatch {
                descriptor_byte_length: draw_byte_length,
                view_byte_length: params.view.draw_byte_length,
            });
        }
        let Ok(width_u32) = u32::try_from(draw_byte_length) else {
            return Err(EntropyDeclarationError::DrawByteLengthExceedsMaximum {
                draw_byte_length,
                max_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
            });
        };
        let [b0, b1, b2, b3] = width_u32.to_le_bytes();
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding: vec![
                ENTROPY_REQUEST_ENCODING_TAG,
                ENTROPY_ENCODING_VERSION_V1,
                b0,
                b1,
                b2,
                b3,
            ],
        })
    }

    /// Returns this product's closed [`EntropyRequestFormDescriptor`] without exposing private encoding bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> EntropyRequestFormDescriptor {
        self.form_descriptor
    }

    /// Validates this request product against `accepted_form` and decodes its [`EntropyRequestView`].
    pub fn decode_receipt(
        &self,
        accepted_form: EntropyRequestFormDescriptor,
    ) -> EntropyRequestViewReturn {
        let draw_byte_length = validate_draw_width(accepted_form.draw_byte_length())?;
        if self.form_descriptor != accepted_form {
            return Err(EntropyDeclarationError::RequestFormMismatch {
                expected: accepted_form,
                actual: self.form_descriptor,
            });
        }
        let &[tag, version, b0, b1, b2, b3] = self.encoding.as_slice() else {
            return Err(EntropyDeclarationError::InvalidRequestEncodingLength {
                expected_byte_length: ENTROPY_REQUEST_ENCODING_BYTE_LENGTH,
                actual_byte_length: self.encoding.len(),
            });
        };
        if tag != ENTROPY_REQUEST_ENCODING_TAG {
            return Err(EntropyDeclarationError::InvalidRequestEncodingTag {
                expected_tag: ENTROPY_REQUEST_ENCODING_TAG,
                actual_tag: tag,
            });
        }
        if version != ENTROPY_ENCODING_VERSION_V1 {
            return Err(EntropyDeclarationError::UnsupportedRequestEncodingVersion {
                actual_version: version,
            });
        }
        let encoded_byte_length = u32::from_le_bytes([b0, b1, b2, b3]);
        if usize::try_from(encoded_byte_length).ok() != Some(draw_byte_length) {
            return Err(EntropyDeclarationError::RequestEncodedWidthMismatch {
                expected_byte_length: draw_byte_length,
                encoded_byte_length,
            });
        }
        Ok(EntropyRequestView { draw_byte_length })
    }
}

impl EntropyDrawProduct {
    /// Validates `params`, frames the additive-versioned secret draw payload under `SecretFormDescriptor::EntropyDraw`, and drops `params.view`.
    pub fn encode(params: EncodeEntropyDrawParams) -> EntropyDrawProductReturn {
        let draw_byte_length = validate_draw_width(params.form_descriptor.draw_byte_length())?;
        let actual_kind = params.view.random_bytes.form_descriptor().material_kind();
        if actual_kind != SecretMaterialKind::EntropyDraw {
            return Err(EntropyDeclarationError::UnexpectedSecretMaterialKind { actual_kind });
        }
        let actual_byte_length = params
            .view
            .random_bytes
            .form_descriptor()
            .declared_byte_length();
        if actual_byte_length != draw_byte_length {
            return Err(EntropyDeclarationError::DrawViewWidthMismatch {
                descriptor_byte_length: draw_byte_length,
                actual_byte_length,
            });
        }
        let (Some(total_byte_length), Ok(width_u32)) = (
            ENTROPY_DRAW_HEADER_BYTE_LENGTH.checked_add(draw_byte_length),
            u32::try_from(draw_byte_length),
        ) else {
            return Err(EntropyDeclarationError::DrawByteLengthExceedsMaximum {
                draw_byte_length,
                max_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
            });
        };
        let mut framed_bytes = Vec::with_capacity(total_byte_length);
        framed_bytes.push(ENTROPY_DRAW_ENCODING_TAG);
        framed_bytes.push(ENTROPY_ENCODING_VERSION_V1);
        framed_bytes.extend_from_slice(&width_u32.to_le_bytes());
        framed_bytes.extend_from_slice(params.view.random_bytes.expose_secret_bytes());
        drop(params.view);
        let encoding = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::EntropyDraw {
                declared_byte_length: total_byte_length,
            },
            secret_bytes: framed_bytes,
        })
        .map_err(EntropyDeclarationError::SecretWrapper)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Returns this product's closed [`EntropyDrawFormDescriptor`] without accessing private secret bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> EntropyDrawFormDescriptor {
        self.form_descriptor
    }

    /// Validates this secret draw product against `accepted_form` and decodes its memory-only [`EntropyDrawView`].
    pub fn decode_receipt(
        &self,
        accepted_form: EntropyDrawFormDescriptor,
    ) -> EntropyDrawViewReturn {
        let draw_byte_length = validate_draw_width(accepted_form.draw_byte_length())?;
        if self.form_descriptor != accepted_form {
            return Err(EntropyDeclarationError::DrawFormMismatch {
                expected: accepted_form,
                actual: self.form_descriptor,
            });
        }
        let actual_kind = self.encoding.form_descriptor().material_kind();
        if actual_kind != SecretMaterialKind::EntropyDraw {
            return Err(EntropyDeclarationError::UnexpectedSecretMaterialKind { actual_kind });
        }
        let encoded_bytes = self.encoding.expose_secret_bytes();
        let Some((&[tag, version, b0, b1, b2, b3], payload_bytes)) =
            encoded_bytes.split_first_chunk::<ENTROPY_DRAW_HEADER_BYTE_LENGTH>()
        else {
            return Err(EntropyDeclarationError::TruncatedDrawEncodingHeader {
                actual_byte_length: encoded_bytes.len(),
                header_byte_length: ENTROPY_DRAW_HEADER_BYTE_LENGTH,
            });
        };
        if tag != ENTROPY_DRAW_ENCODING_TAG {
            return Err(EntropyDeclarationError::InvalidDrawEncodingTag {
                expected_tag: ENTROPY_DRAW_ENCODING_TAG,
                actual_tag: tag,
            });
        }
        if version != ENTROPY_ENCODING_VERSION_V1 {
            return Err(EntropyDeclarationError::UnsupportedDrawEncodingVersion {
                actual_version: version,
            });
        }
        let encoded_byte_length = u32::from_le_bytes([b0, b1, b2, b3]);
        if usize::try_from(encoded_byte_length).ok() != Some(draw_byte_length) {
            return Err(EntropyDeclarationError::DrawEncodedWidthMismatch {
                expected_byte_length: draw_byte_length,
                encoded_byte_length,
            });
        }
        let Some(expected_total_byte_length) =
            ENTROPY_DRAW_HEADER_BYTE_LENGTH.checked_add(draw_byte_length)
        else {
            return Err(EntropyDeclarationError::DrawByteLengthExceedsMaximum {
                draw_byte_length,
                max_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
            });
        };
        let actual_total_byte_length = encoded_bytes.len();
        if actual_total_byte_length != expected_total_byte_length {
            return Err(EntropyDeclarationError::InvalidDrawPayloadByteLength {
                expected_total_byte_length,
                actual_total_byte_length,
            });
        }
        let random_bytes = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: accepted_form.secret_form_descriptor(),
            secret_bytes: payload_bytes.to_vec(),
        })
        .map_err(EntropyDeclarationError::SecretWrapper)?;
        Ok(EntropyDrawView { random_bytes })
    }

    /// Computes a domain-separated `64`-byte `KMAC256` [`boundary_wrappers::secret_wrapper::KeyedDigest`] without exposing raw secret bytes.
    pub fn keyed_digest(&self, params: KeyedDigestParams<'_>) -> EntropyDrawDigestReturn {
        self.encoding
            .keyed_digest(params)
            .map_err(EntropyDeclarationError::SecretWrapper)
    }
}

impl std::fmt::Display for EntropyDrawView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "EntropyDrawView({})",
            self.random_bytes.form_descriptor()
        )
    }
}

impl std::fmt::Debug for EntropyDrawProduct {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntropyDrawProduct")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}

impl std::fmt::Display for EntropyDrawProduct {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EntropyDrawProduct({})", self.form_descriptor)
    }
}

impl EntropyInput {
    /// Projects `self.request.form_descriptor()` into [`EntropyInputForms`] without decoding request bytes.
    #[must_use]
    pub const fn input_forms(&self) -> EntropyInputForms {
        EntropyInputForms {
            request: self.request.form_descriptor(),
        }
    }
}

impl EntropyOutput {
    /// Projects `self.random_bytes.form_descriptor()` into [`EntropyOutputForms`] without accessing secret bytes.
    #[must_use]
    pub const fn output_forms(&self) -> EntropyOutputForms {
        EntropyOutputForms {
            random_bytes: self.random_bytes.form_descriptor(),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for EntropyDrawView {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.random_bytes.ct_eq(&other.random_bytes)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for EntropyDrawView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for EntropyDrawView {}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for EncodeEntropyDrawParams {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let width_match = self
            .form_descriptor
            .draw_byte_length()
            .ct_eq(&other.form_descriptor.draw_byte_length());
        let view_match = self.view.ct_eq(&other.view);
        width_match & view_match
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for EncodeEntropyDrawParams {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for EncodeEntropyDrawParams {}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for EntropyDrawProduct {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let width_match = self
            .form_descriptor
            .draw_byte_length()
            .ct_eq(&other.form_descriptor.draw_byte_length());
        let encoding_match = self.encoding.ct_eq(&other.encoding);
        width_match & encoding_match
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for EntropyDrawProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for EntropyDrawProduct {}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for EntropyOutput {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.random_bytes.ct_eq(&other.random_bytes)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for EntropyOutput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for EntropyOutput {}
