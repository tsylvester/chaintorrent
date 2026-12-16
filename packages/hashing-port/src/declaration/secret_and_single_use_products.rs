//! Zeroize-on-drop `SecretWrapper` boundary product implementation, keyed fingerprinting, secret-free
//! `Debug`/`Display` rendering, and test-configuration constant-time equality for [`HashingSecretInputProduct`].

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    KeyedDigestParams, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};

use super::interface::{
    DecodeHashingSecretInputParams, DecodeHashingSecretInputReturn,
    DecodeHashingSecretInputSuccessReturn, HASHING_SECRET_INPUT_HEADER_BYTES, HashingBoundedField,
    HashingDeclarationError, HashingEncodingVersion, HashingKeyedDigestReturn,
    HashingSecretInputForm, HashingSecretInputProduct, HashingSecretInputProductConstructorParams,
    HashingSecretInputProductTryNewReturn, HashingSecretInputView, MAX_HASHING_SECRET_INPUT_BYTES,
    MAX_HASHING_SECRET_INPUT_ENCODED_BYTES,
};
use super::public_products::read_u32_le_at;

pub(super) fn secret_form_with_byte_length(
    base: SecretFormDescriptor,
    declared_byte_length: usize,
) -> SecretFormDescriptor {
    match base {
        SecretFormDescriptor::IdentitySigningKey { .. } => {
            SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length,
            }
        }
        SecretFormDescriptor::PostQuantumAnchorKey { .. } => {
            SecretFormDescriptor::PostQuantumAnchorKey {
                declared_byte_length,
            }
        }
        SecretFormDescriptor::RecipientEnvelopeSecret { .. } => {
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length,
            }
        }
        SecretFormDescriptor::IssuanceSecret { .. } => SecretFormDescriptor::IssuanceSecret {
            declared_byte_length,
        },
        SecretFormDescriptor::HolderSeed { .. } => SecretFormDescriptor::HolderSeed {
            declared_byte_length,
        },
        SecretFormDescriptor::PublisherDerivationSeed { .. } => {
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length,
            }
        }
        SecretFormDescriptor::WrappingKey { .. } => SecretFormDescriptor::WrappingKey {
            declared_byte_length,
        },
        SecretFormDescriptor::DecryptedCredential { .. } => {
            SecretFormDescriptor::DecryptedCredential {
                declared_byte_length,
            }
        }
        SecretFormDescriptor::PieceGroupKey { .. } => SecretFormDescriptor::PieceGroupKey {
            declared_byte_length,
        },
        SecretFormDescriptor::VerificationSecret { .. } => {
            SecretFormDescriptor::VerificationSecret {
                declared_byte_length,
            }
        }
        SecretFormDescriptor::CipherState { .. } => SecretFormDescriptor::CipherState {
            declared_byte_length,
        },
        SecretFormDescriptor::EphemeralPairingSecret { .. } => {
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length,
            }
        }
        SecretFormDescriptor::TrapdoorSetupIntermediate { .. } => {
            SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length,
            }
        }
        SecretFormDescriptor::ProtocolWitness { .. } => SecretFormDescriptor::ProtocolWitness {
            declared_byte_length,
        },
        SecretFormDescriptor::DerivedKeyMaterial { .. } => {
            SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length,
            }
        }
        SecretFormDescriptor::EntropyDraw { .. } => SecretFormDescriptor::EntropyDraw {
            declared_byte_length,
        },
    }
}

impl HashingSecretInputProduct {
    /// Validates `params.form` (`1..=MAX_HASHING_SECRET_INPUT_BYTES`) and `params.view`, writing one exact-capacity
    /// `V1`-prefixed `7`-byte header plus secret bytes buffer and moving it directly into [`SecretWrapper`] custody.
    pub fn try_new(
        params: HashingSecretInputProductConstructorParams,
    ) -> HashingSecretInputProductTryNewReturn {
        let declared = params.form.secret_form.declared_byte_length();
        if declared == 0 || declared > MAX_HASHING_SECRET_INPUT_BYTES {
            return Err(HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::SecretInputDeclaredBytes,
                min_bytes: 1,
                max_bytes: MAX_HASHING_SECRET_INPUT_BYTES,
                actual_bytes: declared,
            });
        }
        if params.view.secret_bytes.form_descriptor() != params.form.secret_form {
            return Err(HashingDeclarationError::ViewDoesNotMatchForm);
        }
        let declared_u32 =
            u32::try_from(declared).map_err(|_| HashingDeclarationError::FormBoundOutOfRange {
                field: HashingBoundedField::SecretInputDeclaredBytes,
                min_bytes: 1,
                max_bytes: MAX_HASHING_SECRET_INPUT_BYTES,
                actual_bytes: declared,
            })?;
        let encoded_len = HASHING_SECRET_INPUT_HEADER_BYTES
            .checked_add(declared)
            .ok_or(HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_SECRET_INPUT_ENCODED_BYTES,
                actual_encoded_bytes: usize::MAX,
            })?;
        if encoded_len > MAX_HASHING_SECRET_INPUT_ENCODED_BYTES {
            return Err(HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_SECRET_INPUT_ENCODED_BYTES,
                actual_encoded_bytes: encoded_len,
            });
        }

        let mut frame = Vec::with_capacity(encoded_len);
        frame.push(HashingEncodingVersion::V1.wire_tag());
        frame.push(params.form.secret_form.material_kind().tag());
        frame.push(params.form.secret_form.custody_class().tag());
        frame.extend_from_slice(&declared_u32.to_le_bytes());
        frame.extend_from_slice(params.view.secret_bytes.expose_secret_bytes());

        let encoded_form = secret_form_with_byte_length(params.form.secret_form, encoded_len);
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

    /// Returns this product's closed [`HashingSecretInputForm`] without touching secret bytes.
    #[must_use]
    pub const fn form(&self) -> HashingSecretInputForm {
        self.form
    }

    /// Computes a `64`-byte domain-separated `KMAC256` digest by delegating directly to the private [`SecretWrapper`].
    pub fn keyed_digest(&self, params: KeyedDigestParams<'_>) -> HashingKeyedDigestReturn {
        self.encoded_secret
            .keyed_digest(params)
            .map_err(HashingDeclarationError::SecretWrapper)
    }

    /// Validates `V1` header, bounds, and exact canonical length in place on the borrowed slice and moves an
    /// exact-capacity secret payload into a fresh [`SecretWrapper`].
    pub fn decode_receipt(
        &self,
        params: DecodeHashingSecretInputParams,
    ) -> DecodeHashingSecretInputReturn {
        if self.form != params.accepted_form {
            return Err(HashingDeclarationError::FormDescriptorMismatch);
        }
        let exposed = self.encoded_secret.expose_secret_bytes();
        let actual_len = exposed.len();
        if actual_len > MAX_HASHING_SECRET_INPUT_ENCODED_BYTES {
            return Err(HashingDeclarationError::EncodedFrameExceedsCeiling {
                max_encoded_bytes: MAX_HASHING_SECRET_INPUT_ENCODED_BYTES,
                actual_encoded_bytes: actual_len,
            });
        }
        let version_tag = exposed
            .first()
            .copied()
            .ok_or(HashingDeclarationError::EmptyCanonicalEncoding)?;
        match HashingEncodingVersion::try_from_wire_tag(version_tag)? {
            HashingEncodingVersion::V1 => {
                if actual_len < HASHING_SECRET_INPUT_HEADER_BYTES {
                    return Err(HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: HASHING_SECRET_INPUT_HEADER_BYTES,
                        actual_bytes: actual_len,
                    });
                }
                let accepted_secret_form = params.accepted_form.secret_form;
                let mat_tag = exposed.get(1).copied().ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: HASHING_SECRET_INPUT_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let cust_tag = exposed.get(2).copied().ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: HASHING_SECRET_INPUT_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let header_declared_u32 = read_u32_le_at(exposed, 3).ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: HASHING_SECRET_INPUT_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let header_declared = usize::try_from(header_declared_u32).map_err(|_| {
                    HashingDeclarationError::FormBoundOutOfRange {
                        field: HashingBoundedField::SecretInputDeclaredBytes,
                        min_bytes: 1,
                        max_bytes: MAX_HASHING_SECRET_INPUT_BYTES,
                        actual_bytes: usize::MAX,
                    }
                })?;
                if header_declared == 0 || header_declared > MAX_HASHING_SECRET_INPUT_BYTES {
                    return Err(HashingDeclarationError::FormBoundOutOfRange {
                        field: HashingBoundedField::SecretInputDeclaredBytes,
                        min_bytes: 1,
                        max_bytes: MAX_HASHING_SECRET_INPUT_BYTES,
                        actual_bytes: header_declared,
                    });
                }
                if mat_tag != accepted_secret_form.material_kind().tag()
                    || cust_tag != accepted_secret_form.custody_class().tag()
                    || header_declared != accepted_secret_form.declared_byte_length()
                    || self.encoded_secret.form_descriptor().material_kind()
                        != accepted_secret_form.material_kind()
                    || self.encoded_secret.form_descriptor().custody_class()
                        != accepted_secret_form.custody_class()
                {
                    return Err(HashingDeclarationError::EncodedHeaderTagMismatch);
                }
                let expected_total = HASHING_SECRET_INPUT_HEADER_BYTES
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
                let payload_slice = exposed.get(HASHING_SECRET_INPUT_HEADER_BYTES..).ok_or(
                    HashingDeclarationError::TruncatedCanonicalFrame {
                        minimum_bytes: HASHING_SECRET_INPUT_HEADER_BYTES,
                        actual_bytes: actual_len,
                    },
                )?;
                let mut secret_payload = Vec::with_capacity(header_declared);
                secret_payload.extend_from_slice(payload_slice);
                let secret_bytes = SecretWrapper::try_new(SecretWrapperConstructorParams {
                    form_descriptor: accepted_secret_form,
                    secret_bytes: secret_payload,
                })
                .map_err(HashingDeclarationError::SecretWrapper)?;

                Ok(DecodeHashingSecretInputSuccessReturn {
                    view: HashingSecretInputView { secret_bytes },
                })
            }
        }
    }
}

impl Debug for HashingSecretInputProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HashingSecretInputProduct")
            .field("form", &self.form)
            .field("encoded_secret", &self.encoded_secret)
            .finish()
    }
}

impl Display for HashingSecretInputProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "HashingSecretInputProduct(form={}, encoded={})",
            self.form.secret_form, self.encoded_secret
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for HashingSecretInputProduct {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let mat_eq = self
            .form
            .secret_form
            .material_kind()
            .tag()
            .ct_eq(&other.form.secret_form.material_kind().tag());
        let cust_eq = self
            .form
            .secret_form
            .custody_class()
            .tag()
            .ct_eq(&other.form.secret_form.custody_class().tag());
        let len_eq = self
            .form
            .secret_form
            .declared_byte_length()
            .ct_eq(&other.form.secret_form.declared_byte_length());
        mat_eq & cust_eq & len_eq & self.encoded_secret.ct_eq(&other.encoded_secret)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for HashingSecretInputProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for HashingSecretInputProduct {}
