//! Canonical `V1` encoders (`try_new`) and receipt decoders (`decode_receipt`) for [`HashingBytes64DigestProduct`]
//! and [`HashingXofOutputProduct`].

use super::interface::{
    BYTES64_DIGEST_BYTE_LENGTH, DecodeHashingBytes64DigestParams, DecodeHashingBytes64DigestReturn,
    DecodeHashingBytes64DigestSuccessReturn, DecodeHashingXofOutputParams,
    DecodeHashingXofOutputReturn, DecodeHashingXofOutputSuccessReturn, HashingBoundedField,
    HashingBytes64DigestForm, HashingBytes64DigestProduct,
    HashingBytes64DigestProductConstructorParams, HashingBytes64DigestProductTryNewReturn,
    HashingBytes64DigestView, HashingCustomizationMode, HashingDeclarationError,
    HashingEncodingVersion, HashingSecurityTier, HashingXofOutputForm, HashingXofOutputProduct,
    HashingXofOutputProductConstructorParams, HashingXofOutputProductTryNewReturn,
    HashingXofOutputView, MAX_HASHING_BYTES64_DIGEST_ENCODED_BYTES, MAX_HASHING_XOF_OUTPUT_BYTES,
    MAX_HASHING_XOF_OUTPUT_ENCODED_BYTES,
};
use super::public_products::read_u32_le_at;

const BYTES64_DIGEST_V1_FRAME_BYTES: usize = 67;
const XOF_OUTPUT_V1_HEADER_BYTES: usize = 7;

impl HashingBytes64DigestProduct {
    /// Validates `params.form` and `params.view` metadata agreement and encodes the `67`-byte `V1` digest frame.
    pub fn try_new(
        params: HashingBytes64DigestProductConstructorParams,
    ) -> HashingBytes64DigestProductTryNewReturn {
        if params.view.security_tier != params.form.security_tier
            || params.view.customization_mode != params.form.customization_mode
        {
            return Err(HashingDeclarationError::ViewDoesNotMatchForm);
        }
        let mut canonical_bytes = Vec::with_capacity(BYTES64_DIGEST_V1_FRAME_BYTES);
        canonical_bytes.push(HashingEncodingVersion::V1.wire_tag());
        canonical_bytes.push(params.form.security_tier.wire_code());
        canonical_bytes.push(params.form.customization_mode.wire_code());
        canonical_bytes.extend_from_slice(&params.view.digest_bytes);

        Ok(Self {
            form: params.form,
            canonical_bytes,
        })
    }

    /// Returns this product's closed [`HashingBytes64DigestForm`] without touching encoded bytes.
    #[must_use]
    pub const fn form(&self) -> HashingBytes64DigestForm {
        self.form
    }

    /// Verifies `self.form == params.accepted_form` and decodes the `67`-byte `V1` digest frame.
    pub fn decode_receipt(
        &self,
        params: DecodeHashingBytes64DigestParams,
    ) -> DecodeHashingBytes64DigestReturn {
        if self.form != params.accepted_form {
            return Err(HashingDeclarationError::FormDescriptorMismatch);
        }
        let version_tag = self
            .canonical_bytes
            .first()
            .copied()
            .ok_or(HashingDeclarationError::EmptyCanonicalEncoding)?;
        let actual_len = self.canonical_bytes.len();
        if actual_len > MAX_HASHING_BYTES64_DIGEST_ENCODED_BYTES {
            return Err(HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_BYTES64_DIGEST_ENCODED_BYTES,
                actual_encoded_bytes: actual_len,
            });
        }
        match HashingEncodingVersion::try_from_wire_tag(version_tag)? {
            HashingEncodingVersion::V1 => {
                if actual_len < BYTES64_DIGEST_V1_FRAME_BYTES {
                    return Err(HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: BYTES64_DIGEST_V1_FRAME_BYTES,
                        actual_bytes: actual_len,
                    });
                }
                if actual_len != BYTES64_DIGEST_V1_FRAME_BYTES {
                    return Err(HashingDeclarationError::PayloadByteLengthMismatch {
                        expected_bytes: BYTES64_DIGEST_V1_FRAME_BYTES,
                        actual_bytes: actual_len,
                    });
                }
                let tier_code = self.canonical_bytes.get(1).copied().ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: BYTES64_DIGEST_V1_FRAME_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let mode_code = self.canonical_bytes.get(2).copied().ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: BYTES64_DIGEST_V1_FRAME_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let security_tier = HashingSecurityTier::try_from_wire_code(tier_code)?;
                let customization_mode = HashingCustomizationMode::try_from_wire_code(mode_code)?;
                if security_tier != params.accepted_form.security_tier
                    || customization_mode != params.accepted_form.customization_mode
                {
                    return Err(HashingDeclarationError::EncodedHeaderTagMismatch);
                }
                let digest_slice = self
                    .canonical_bytes
                    .get(3..BYTES64_DIGEST_V1_FRAME_BYTES)
                    .ok_or(HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: BYTES64_DIGEST_V1_FRAME_BYTES,
                        actual_bytes: actual_len,
                    })?;
                let digest_bytes: [u8; BYTES64_DIGEST_BYTE_LENGTH] = digest_slice
                    .try_into()
                    .map_err(|_| HashingDeclarationError::PayloadByteLengthMismatch {
                        expected_bytes: BYTES64_DIGEST_V1_FRAME_BYTES,
                        actual_bytes: actual_len,
                    })?;
                Ok(DecodeHashingBytes64DigestSuccessReturn {
                    view: HashingBytes64DigestView {
                        security_tier,
                        customization_mode,
                        digest_bytes,
                    },
                })
            }
        }
    }
}

impl HashingXofOutputProduct {
    /// Validates `params.form` and `params.view` against `1..=MAX_HASHING_XOF_OUTPUT_BYTES` and encodes the `V1` XOF
    /// frame.
    pub fn try_new(
        params: HashingXofOutputProductConstructorParams,
    ) -> HashingXofOutputProductTryNewReturn {
        let declared = usize::try_from(params.form.output_byte_length).map_err(|_| {
            HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::XofOutputByteLength,
                min_bytes: 1,
                max_bytes: MAX_HASHING_XOF_OUTPUT_BYTES,
                actual_bytes: usize::MAX,
            }
        })?;
        if declared == 0 || declared > MAX_HASHING_XOF_OUTPUT_BYTES {
            return Err(HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::XofOutputByteLength,
                min_bytes: 1,
                max_bytes: MAX_HASHING_XOF_OUTPUT_BYTES,
                actual_bytes: declared,
            });
        }
        if params.view.security_tier != params.form.security_tier
            || params.view.customization_mode != params.form.customization_mode
        {
            return Err(HashingDeclarationError::ViewDoesNotMatchForm);
        }
        if params.view.output_bytes.len() != declared {
            return Err(HashingDeclarationError::PayloadByteLengthMismatch {
                expected_bytes: declared,
                actual_bytes: params.view.output_bytes.len(),
            });
        }
        let encoded_len = XOF_OUTPUT_V1_HEADER_BYTES.checked_add(declared).ok_or(
            HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_XOF_OUTPUT_ENCODED_BYTES,
                actual_encoded_bytes: usize::MAX,
            },
        )?;
        if encoded_len > MAX_HASHING_XOF_OUTPUT_ENCODED_BYTES {
            return Err(HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_XOF_OUTPUT_ENCODED_BYTES,
                actual_encoded_bytes: encoded_len,
            });
        }

        let mut canonical_bytes = Vec::with_capacity(encoded_len);
        canonical_bytes.push(HashingEncodingVersion::V1.wire_tag());
        canonical_bytes.push(params.form.security_tier.wire_code());
        canonical_bytes.push(params.form.customization_mode.wire_code());
        canonical_bytes.extend_from_slice(&params.form.output_byte_length.to_le_bytes());
        canonical_bytes.extend_from_slice(&params.view.output_bytes);

        Ok(Self {
            form: params.form,
            canonical_bytes,
        })
    }

    /// Returns this product's closed [`HashingXofOutputForm`] without touching encoded bytes.
    #[must_use]
    pub const fn form(&self) -> HashingXofOutputForm {
        self.form
    }

    /// Verifies `self.form == params.accepted_form` and decodes the `V1` canonical XOF output frame.
    pub fn decode_receipt(
        &self,
        params: DecodeHashingXofOutputParams,
    ) -> DecodeHashingXofOutputReturn {
        if self.form != params.accepted_form {
            return Err(HashingDeclarationError::FormDescriptorMismatch);
        }
        let version_tag = self
            .canonical_bytes
            .first()
            .copied()
            .ok_or(HashingDeclarationError::EmptyCanonicalEncoding)?;
        let actual_len = self.canonical_bytes.len();
        if actual_len > MAX_HASHING_XOF_OUTPUT_ENCODED_BYTES {
            return Err(HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_XOF_OUTPUT_ENCODED_BYTES,
                actual_encoded_bytes: actual_len,
            });
        }
        match HashingEncodingVersion::try_from_wire_tag(version_tag)? {
            HashingEncodingVersion::V1 => {
                if actual_len < XOF_OUTPUT_V1_HEADER_BYTES {
                    return Err(HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: XOF_OUTPUT_V1_HEADER_BYTES,
                        actual_bytes: actual_len,
                    });
                }
                let tier_code = self.canonical_bytes.get(1).copied().ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: XOF_OUTPUT_V1_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let mode_code = self.canonical_bytes.get(2).copied().ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: XOF_OUTPUT_V1_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let security_tier = HashingSecurityTier::try_from_wire_code(tier_code)?;
                let customization_mode = HashingCustomizationMode::try_from_wire_code(mode_code)?;
                let header_len_u32 = read_u32_le_at(&self.canonical_bytes, 3).ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: XOF_OUTPUT_V1_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                if security_tier != params.accepted_form.security_tier
                    || customization_mode != params.accepted_form.customization_mode
                    || header_len_u32 != params.accepted_form.output_byte_length
                {
                    return Err(HashingDeclarationError::EncodedHeaderTagMismatch);
                }
                let header_len = usize::try_from(header_len_u32).map_err(|_| {
                    HashingDeclarationError::FormBoundOutOfRange {
                        field: HashingBoundedField::XofOutputByteLength,
                        min_bytes: 1,
                        max_bytes: MAX_HASHING_XOF_OUTPUT_BYTES,
                        actual_bytes: usize::MAX,
                    }
                })?;
                if header_len == 0 || header_len > MAX_HASHING_XOF_OUTPUT_BYTES {
                    return Err(HashingDeclarationError::FormBoundOutOfRange {
                        field: HashingBoundedField::XofOutputByteLength,
                        min_bytes: 1,
                        max_bytes: MAX_HASHING_XOF_OUTPUT_BYTES,
                        actual_bytes: header_len,
                    });
                }
                let expected_total = XOF_OUTPUT_V1_HEADER_BYTES.checked_add(header_len).ok_or(
                    HashingDeclarationError::PayloadByteLengthMismatch {
                        expected_bytes: usize::MAX,
                        actual_bytes: actual_len,
                    },
                )?;
                if actual_len != expected_total {
                    return Err(HashingDeclarationError::PayloadByteLengthMismatch {
                        expected_bytes: expected_total,
                        actual_bytes: actual_len,
                    });
                }
                let output_slice = self
                    .canonical_bytes
                    .get(XOF_OUTPUT_V1_HEADER_BYTES..)
                    .ok_or(HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: XOF_OUTPUT_V1_HEADER_BYTES,
                        actual_bytes: actual_len,
                    })?;
                Ok(DecodeHashingXofOutputSuccessReturn {
                    view: HashingXofOutputView {
                        security_tier,
                        customization_mode,
                        output_bytes: output_slice.to_vec(),
                    },
                })
            }
        }
    }
}
