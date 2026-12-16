//! Zeroize-on-drop `SecretWrapper` boundary product implementation, keyed fingerprinting, secret-free
//! `Debug`/`Display` rendering, and test-configuration constant-time equality for [`HashingSecretXofOutputProduct`].

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    KeyedDigestParams, SecretWrapper, SecretWrapperConstructorParams,
};

use super::interface::{
    DecodeHashingSecretXofOutputParams, DecodeHashingSecretXofOutputReturn,
    DecodeHashingSecretXofOutputSuccessReturn, HASHING_SECRET_XOF_HEADER_BYTES,
    HashingBoundedField, HashingCustomizationMode, HashingDeclarationError, HashingEncodingVersion,
    HashingKeyedDigestReturn, HashingSecretXofOutputForm, HashingSecretXofOutputProduct,
    HashingSecretXofOutputProductConstructorParams, HashingSecretXofOutputProductTryNewReturn,
    HashingSecretXofOutputView, HashingSecurityTier, MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
    MAX_HASHING_SECRET_XOF_OUTPUT_ENCODED_BYTES,
};
use super::public_products::read_u32_le_at;
use super::secret_and_single_use_products::secret_form_with_byte_length;

impl HashingSecretXofOutputProduct {
    /// Validates `params.form` (`1..=MAX_HASHING_SECRET_XOF_OUTPUT_BYTES`) and `params.view`, writing one
    /// exact-capacity `V1`-prefixed `9`-byte header plus secret bytes buffer and moving it directly into
    /// [`SecretWrapper`] custody.
    pub fn try_new(
        params: HashingSecretXofOutputProductConstructorParams,
    ) -> HashingSecretXofOutputProductTryNewReturn {
        let declared = params.form.output_secret_form.declared_byte_length();
        if declared == 0 || declared > MAX_HASHING_SECRET_XOF_OUTPUT_BYTES {
            return Err(HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::SecretXofDeclaredBytes,
                min_bytes: 1,
                max_bytes: MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
                actual_bytes: declared,
            });
        }
        if params.view.security_tier != params.form.security_tier
            || params.view.customization_mode != params.form.customization_mode
            || params.view.output_secret.form_descriptor() != params.form.output_secret_form
        {
            return Err(HashingDeclarationError::ViewDoesNotMatchForm);
        }
        let declared_u32 =
            u32::try_from(declared).map_err(|_| HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::SecretXofDeclaredBytes,
                min_bytes: 1,
                max_bytes: MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
                actual_bytes: declared,
            })?;
        let encoded_len = HASHING_SECRET_XOF_HEADER_BYTES
            .checked_add(declared)
            .ok_or(HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_SECRET_XOF_OUTPUT_ENCODED_BYTES,
                actual_encoded_bytes: usize::MAX,
            })?;
        if encoded_len > MAX_HASHING_SECRET_XOF_OUTPUT_ENCODED_BYTES {
            return Err(HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_SECRET_XOF_OUTPUT_ENCODED_BYTES,
                actual_encoded_bytes: encoded_len,
            });
        }

        let mut frame = Vec::with_capacity(encoded_len);
        frame.push(HashingEncodingVersion::V1.wire_tag());
        frame.push(params.form.security_tier.wire_code());
        frame.push(params.form.customization_mode.wire_code());
        frame.push(params.form.output_secret_form.material_kind().tag());
        frame.push(params.form.output_secret_form.custody_class().tag());
        frame.extend_from_slice(&declared_u32.to_le_bytes());
        frame.extend_from_slice(params.view.output_secret.expose_secret_bytes());

        let encoded_form =
            secret_form_with_byte_length(params.form.output_secret_form, encoded_len);
        let encoded_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: encoded_form,
            secret_bytes: frame,
        })
        .map_err(HashingDeclarationError::SecretWrapper)?;

        Ok(Self {
            form: params.form,
            encoded_secret,
        })
    }

    /// Returns this product's closed [`HashingSecretXofOutputForm`] without touching secret bytes.
    #[must_use]
    pub const fn form(&self) -> HashingSecretXofOutputForm {
        self.form
    }

    /// Computes a `64`-byte domain-separated `KMAC256` digest by delegating directly to the private [`SecretWrapper`].
    pub fn keyed_digest(&self, params: KeyedDigestParams<'_>) -> HashingKeyedDigestReturn {
        self.encoded_secret
            .keyed_digest(params)
            .map_err(HashingDeclarationError::SecretWrapper)
    }

    /// Validates `V1` `9`-byte header, bounds, and exact canonical length in place on the borrowed slice and moves an
    /// exact-capacity secret payload into a fresh [`SecretWrapper`].
    pub fn decode_receipt(
        &self,
        params: DecodeHashingSecretXofOutputParams,
    ) -> DecodeHashingSecretXofOutputReturn {
        if self.form != params.accepted_form {
            return Err(HashingDeclarationError::FormDescriptorMismatch);
        }
        let exposed = self.encoded_secret.expose_secret_bytes();
        let actual_len = exposed.len();
        if actual_len > MAX_HASHING_SECRET_XOF_OUTPUT_ENCODED_BYTES {
            return Err(HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_SECRET_XOF_OUTPUT_ENCODED_BYTES,
                actual_encoded_bytes: actual_len,
            });
        }
        let version_tag = exposed
            .first()
            .copied()
            .ok_or(HashingDeclarationError::EmptyCanonicalEncoding)?;
        match HashingEncodingVersion::try_from_wire_tag(version_tag)? {
            HashingEncodingVersion::V1 => {
                if actual_len < HASHING_SECRET_XOF_HEADER_BYTES {
                    return Err(HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: HASHING_SECRET_XOF_HEADER_BYTES,
                        actual_bytes: actual_len,
                    });
                }
                let tier_code = exposed.get(1).copied().ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: HASHING_SECRET_XOF_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let mode_code = exposed.get(2).copied().ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: HASHING_SECRET_XOF_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let mat_tag = exposed.get(3).copied().ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: HASHING_SECRET_XOF_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let cust_tag = exposed.get(4).copied().ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: HASHING_SECRET_XOF_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let header_declared_u32 = read_u32_le_at(exposed, 5).ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: HASHING_SECRET_XOF_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let Ok(security_tier) = HashingSecurityTier::try_from_wire_code(tier_code) else {
                    return Err(HashingDeclarationError::EncodedHeaderTagMismatch);
                };
                let Ok(customization_mode) =
                    HashingCustomizationMode::try_from_wire_code(mode_code)
                else {
                    return Err(HashingDeclarationError::EncodedHeaderTagMismatch);
                };
                let header_declared = usize::try_from(header_declared_u32).map_err(|_| {
                    HashingDeclarationError::FormBoundOutOfRange {
                        field: HashingBoundedField::SecretXofDeclaredBytes,
                        min_bytes: 1,
                        max_bytes: MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
                        actual_bytes: usize::MAX,
                    }
                })?;
                if header_declared == 0 || header_declared > MAX_HASHING_SECRET_XOF_OUTPUT_BYTES {
                    return Err(HashingDeclarationError::FormBoundOutOfRange {
                        field: HashingBoundedField::SecretXofDeclaredBytes,
                        min_bytes: 1,
                        max_bytes: MAX_HASHING_SECRET_XOF_OUTPUT_BYTES,
                        actual_bytes: header_declared,
                    });
                }
                let accepted_secret = params.accepted_form.output_secret_form;
                if security_tier != params.accepted_form.security_tier
                    || customization_mode != params.accepted_form.customization_mode
                    || mat_tag != accepted_secret.material_kind().tag()
                    || cust_tag != accepted_secret.custody_class().tag()
                    || header_declared != accepted_secret.declared_byte_length()
                    || self.encoded_secret.form_descriptor().material_kind()
                        != accepted_secret.material_kind()
                    || self.encoded_secret.form_descriptor().custody_class()
                        != accepted_secret.custody_class()
                {
                    return Err(HashingDeclarationError::EncodedHeaderTagMismatch);
                }
                let expected_total = HASHING_SECRET_XOF_HEADER_BYTES
                    .checked_add(header_declared)
                    .ok_or(HashingDeclarationError::PayloadByteLengthMismatch {
                        expected_bytes: usize::MAX,
                        actual_bytes: actual_len,
                    })?;
                if actual_len != expected_total {
                    return Err(HashingDeclarationError::PayloadByteLengthMismatch {
                        expected_bytes: expected_total,
                        actual_bytes: actual_len,
                    });
                }
                let payload_slice = exposed.get(HASHING_SECRET_XOF_HEADER_BYTES..).ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: HASHING_SECRET_XOF_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let mut secret_payload = Vec::with_capacity(header_declared);
                secret_payload.extend_from_slice(payload_slice);
                let output_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                    form_descriptor: accepted_secret,
                    secret_bytes: secret_payload,
                })
                .map_err(HashingDeclarationError::SecretWrapper)?;

                Ok(DecodeHashingSecretXofOutputSuccessReturn {
                    view: HashingSecretXofOutputView {
                        security_tier,
                        customization_mode,
                        output_secret,
                    },
                })
            }
        }
    }
}

impl Debug for HashingSecretXofOutputProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HashingSecretXofOutputProduct")
            .field("form", &self.form)
            .field("encoded_secret", &self.encoded_secret)
            .finish()
    }
}

impl Display for HashingSecretXofOutputProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "HashingSecretXofOutputProduct(tier={}, mode={}, form={}, encoded={})",
            self.form.security_tier.name(),
            self.form.customization_mode.name(),
            self.form.output_secret_form,
            self.encoded_secret
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for HashingSecretXofOutputProduct {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let tier_eq = self
            .form
            .security_tier
            .wire_code()
            .ct_eq(&other.form.security_tier.wire_code());
        let mode_eq = self
            .form
            .customization_mode
            .wire_code()
            .ct_eq(&other.form.customization_mode.wire_code());
        let mat_eq = self
            .form
            .output_secret_form
            .material_kind()
            .tag()
            .ct_eq(&other.form.output_secret_form.material_kind().tag());
        let cust_eq = self
            .form
            .output_secret_form
            .custody_class()
            .tag()
            .ct_eq(&other.form.output_secret_form.custody_class().tag());
        let len_eq = self
            .form
            .output_secret_form
            .declared_byte_length()
            .ct_eq(&other.form.output_secret_form.declared_byte_length());
        tier_eq
            & mode_eq
            & mat_eq
            & cust_eq
            & len_eq
            & self.encoded_secret.ct_eq(&other.encoded_secret)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for HashingSecretXofOutputProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for HashingSecretXofOutputProduct {}
