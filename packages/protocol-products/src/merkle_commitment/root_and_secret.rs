//! Form encoders, receipt-decoder conformance checks, secret-free diagnostic formatting, and test-configuration
//! constant-time equality for [`MerkleRootProduct`] and [`MerkleVerificationSecretProduct`].

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    KeyedDigestParams, SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
    SecretWrapperConstructorParams,
};
use canonical_codec::field_frame::FieldValue;
use zeroize::Zeroize;

use super::codec_framing::{
    decode_canonical_frame, encode_canonical_frame, root_frame_schema, secret_frame_schema,
};
use super::interface::{
    CommitmentSchemeId, DecodeMerkleRootReturn, DecodeMerkleVerificationSecretReturn,
    MERKLE_ROOT_BYTE_LENGTH, MerkleCommitmentError, MerkleKeyedDigestReturn, MerkleRoot,
    MerkleRootConstructorParams, MerkleRootProductTryNewReturn,
    MerkleVerificationSecretProductTryNewReturn, PlaintextRootDisclosureMode,
    VERIFICATION_SECRET_BYTE_LENGTH,
};
use super::interface_products::{
    DecodeMerkleRootParams, DecodeMerkleRootSuccessReturn, DecodeMerkleVerificationSecretParams,
    DecodeMerkleVerificationSecretSuccessReturn, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView, MerkleVerificationSecretForm,
    MerkleVerificationSecretProduct, MerkleVerificationSecretProductConstructorParams,
    MerkleVerificationSecretView,
};

fn validate_root_view_for_form(
    form: MerkleRootForm,
    view: MerkleRootView,
) -> Result<[u8; MERKLE_ROOT_BYTE_LENGTH], MerkleCommitmentError> {
    match form {
        MerkleRootForm::PlaintextPublic { .. } => match view {
            MerkleRootView::PlaintextPublic { root } => {
                if root.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1 {
                    return Err(MerkleCommitmentError::PublicPlaintextRequiresCtMerkle512 {
                        actual_scheme_id: root.scheme_id(),
                    });
                }
                Ok(root.to_bytes())
            }
            MerkleRootView::PlaintextKeyed { .. }
            | MerkleRootView::PlaintextAbsent
            | MerkleRootView::Ciphertext { .. }
            | MerkleRootView::Sidecar { .. }
            | MerkleRootView::ClaimSet { .. } => Err(MerkleCommitmentError::ViewDoesNotMatchForm),
        },
        MerkleRootForm::PlaintextKeyed {
            scheme_id: form_scheme,
            ..
        } => match view {
            MerkleRootView::PlaintextKeyed {
                scheme_id: view_scheme,
                root,
            } if form_scheme == view_scheme && root.scheme_id() == form_scheme => {
                Ok(root.to_bytes())
            }
            MerkleRootView::PlaintextPublic { .. }
            | MerkleRootView::PlaintextKeyed { .. }
            | MerkleRootView::PlaintextAbsent
            | MerkleRootView::Ciphertext { .. }
            | MerkleRootView::Sidecar { .. }
            | MerkleRootView::ClaimSet { .. } => Err(MerkleCommitmentError::ViewDoesNotMatchForm),
        },
        MerkleRootForm::PlaintextAbsent { .. } => match view {
            MerkleRootView::PlaintextAbsent => Ok([0_u8; MERKLE_ROOT_BYTE_LENGTH]),
            MerkleRootView::PlaintextPublic { .. }
            | MerkleRootView::PlaintextKeyed { .. }
            | MerkleRootView::Ciphertext { .. }
            | MerkleRootView::Sidecar { .. }
            | MerkleRootView::ClaimSet { .. } => Err(MerkleCommitmentError::ViewDoesNotMatchForm),
        },
        MerkleRootForm::Ciphertext {
            scheme_id: form_scheme,
            ..
        } => match view {
            MerkleRootView::Ciphertext {
                scheme_id: view_scheme,
                root,
            } if form_scheme == view_scheme && root.scheme_id() == form_scheme => {
                Ok(root.to_bytes())
            }
            MerkleRootView::PlaintextPublic { .. }
            | MerkleRootView::PlaintextKeyed { .. }
            | MerkleRootView::PlaintextAbsent
            | MerkleRootView::Ciphertext { .. }
            | MerkleRootView::Sidecar { .. }
            | MerkleRootView::ClaimSet { .. } => Err(MerkleCommitmentError::ViewDoesNotMatchForm),
        },
        MerkleRootForm::Sidecar {
            scheme_id: form_scheme,
            ..
        } => match view {
            MerkleRootView::Sidecar {
                scheme_id: view_scheme,
                root,
            } if form_scheme == view_scheme && root.scheme_id() == form_scheme => {
                Ok(root.to_bytes())
            }
            MerkleRootView::PlaintextPublic { .. }
            | MerkleRootView::PlaintextKeyed { .. }
            | MerkleRootView::PlaintextAbsent
            | MerkleRootView::Ciphertext { .. }
            | MerkleRootView::Sidecar { .. }
            | MerkleRootView::ClaimSet { .. } => Err(MerkleCommitmentError::ViewDoesNotMatchForm),
        },
        MerkleRootForm::ClaimSet { .. } => match view {
            MerkleRootView::ClaimSet { root }
                if root.scheme_id() == CommitmentSchemeId::CtMerkle512_4kV1 =>
            {
                Ok(root.to_bytes())
            }
            MerkleRootView::PlaintextPublic { .. }
            | MerkleRootView::PlaintextKeyed { .. }
            | MerkleRootView::PlaintextAbsent
            | MerkleRootView::Ciphertext { .. }
            | MerkleRootView::Sidecar { .. }
            | MerkleRootView::ClaimSet { .. } => Err(MerkleCommitmentError::ViewDoesNotMatchForm),
        },
    }
}

fn build_root_frame_fields(
    form: MerkleRootForm,
    root_or_zero: [u8; MERKLE_ROOT_BYTE_LENGTH],
) -> Vec<FieldValue> {
    let role_code = form.role().wire_code();
    let scheme_code = form.scheme_id().map_or(0_u8, CommitmentSchemeId::wire_code);
    let disclosure_code = form
        .disclosure_mode()
        .map_or(0_u8, PlaintextRootDisclosureMode::wire_code);
    vec![
        FieldValue::Uint8(role_code),
        FieldValue::Uint8(scheme_code),
        FieldValue::Uint8(disclosure_code),
        FieldValue::Bytes64(root_or_zero),
    ]
}

impl MerkleRootProduct {
    /// Validates `(params.form, params.view)` and encodes a canonical [`MerkleRootProduct`].
    pub fn try_new(params: MerkleRootProductConstructorParams) -> MerkleRootProductTryNewReturn {
        let root_or_zero = validate_root_view_for_form(params.form, params.view)?;
        let schema = root_frame_schema()?;
        let fields = build_root_frame_fields(params.form, root_or_zero);
        let canonical_bytes = encode_canonical_frame(params.form.codec_kind(), schema, fields)?;
        Ok(Self {
            form: params.form,
            canonical_bytes,
        })
    }

    /// Returns the closed [`MerkleRootForm`] descriptor of this product.
    #[must_use]
    pub const fn form(&self) -> MerkleRootForm {
        self.form
    }

    /// Validates `params.accepted_form`, canonical framing, header tags, and domain invariants to project
    /// [`MerkleRootView`].
    pub fn decode_receipt(&self, params: DecodeMerkleRootParams) -> DecodeMerkleRootReturn {
        let accepted = params.accepted_form;
        if self.form != accepted {
            return Err(MerkleCommitmentError::FormDescriptorMismatch);
        }
        let schema = root_frame_schema()?;
        let frame =
            decode_canonical_frame(accepted.codec_kind(), schema.clone(), &self.canonical_bytes)?;
        let [
            FieldValue::Uint8(role_code),
            FieldValue::Uint8(scheme_code),
            FieldValue::Uint8(disclosure_code),
            FieldValue::Bytes64(root_bytes),
        ] = frame.fields()
        else {
            return Err(MerkleCommitmentError::EncodedHeaderTagMismatch);
        };
        let expected_role = accepted.role().wire_code();
        let expected_scheme = accepted
            .scheme_id()
            .map_or(0_u8, CommitmentSchemeId::wire_code);
        let expected_disclosure = accepted
            .disclosure_mode()
            .map_or(0_u8, PlaintextRootDisclosureMode::wire_code);
        if *role_code != expected_role
            || *scheme_code != expected_scheme
            || *disclosure_code != expected_disclosure
        {
            return Err(MerkleCommitmentError::EncodedHeaderTagMismatch);
        }

        let view = match accepted {
            MerkleRootForm::PlaintextAbsent { .. } => {
                if *root_bytes != [0_u8; MERKLE_ROOT_BYTE_LENGTH] {
                    return Err(MerkleCommitmentError::AbsentPlaintextCarriesNonZeroRoot);
                }
                MerkleRootView::PlaintextAbsent
            }
            MerkleRootForm::PlaintextPublic { .. } => MerkleRootView::PlaintextPublic {
                root: MerkleRoot::try_new(MerkleRootConstructorParams {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    bytes: *root_bytes,
                })?,
            },
            MerkleRootForm::PlaintextKeyed { scheme_id, .. } => MerkleRootView::PlaintextKeyed {
                scheme_id,
                root: MerkleRoot::try_new(MerkleRootConstructorParams {
                    scheme_id,
                    bytes: *root_bytes,
                })?,
            },
            MerkleRootForm::Ciphertext { scheme_id, .. } => MerkleRootView::Ciphertext {
                scheme_id,
                root: MerkleRoot::try_new(MerkleRootConstructorParams {
                    scheme_id,
                    bytes: *root_bytes,
                })?,
            },
            MerkleRootForm::Sidecar { scheme_id, .. } => MerkleRootView::Sidecar {
                scheme_id,
                root: MerkleRoot::try_new(MerkleRootConstructorParams {
                    scheme_id,
                    bytes: *root_bytes,
                })?,
            },
            MerkleRootForm::ClaimSet { .. } => MerkleRootView::ClaimSet {
                root: MerkleRoot::try_new(MerkleRootConstructorParams {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    bytes: *root_bytes,
                })?,
            },
        };

        let reencoded = encode_canonical_frame(
            accepted.codec_kind(),
            schema,
            build_root_frame_fields(accepted, *root_bytes),
        )?;
        if reencoded != self.canonical_bytes {
            return Err(MerkleCommitmentError::NonCanonicalReencoding);
        }
        Ok(DecodeMerkleRootSuccessReturn { view })
    }
}

impl MerkleVerificationSecretProduct {
    /// Validates a non-zero `32`-byte `VerificationSecret` [`SecretWrapper`] and moves its canonical frame encoding
    /// into a private [`SecretWrapper`].
    pub fn try_new(
        params: MerkleVerificationSecretProductConstructorParams,
    ) -> MerkleVerificationSecretProductTryNewReturn {
        if params.view.scheme_id != params.form.scheme_id {
            return Err(MerkleCommitmentError::ViewDoesNotMatchForm);
        }
        let actual_descriptor = params.view.verification_secret.form_descriptor();
        if actual_descriptor
            != (SecretFormDescriptor::VerificationSecret {
                declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
            })
        {
            return Err(MerkleCommitmentError::InvalidVerificationSecretDescriptor {
                expected_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
                actual_descriptor,
            });
        }
        let borrowed = params.view.verification_secret.expose_secret_bytes();
        let Ok(mut key_arr) = <[u8; VERIFICATION_SECRET_BYTE_LENGTH]>::try_from(borrowed) else {
            return Err(MerkleCommitmentError::InvalidVerificationSecretDescriptor {
                expected_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
                actual_descriptor,
            });
        };
        if key_arr == [0_u8; VERIFICATION_SECRET_BYTE_LENGTH] {
            key_arr.zeroize();
            return Err(MerkleCommitmentError::AllZeroVerificationSecret);
        }
        let schema = match secret_frame_schema() {
            Ok(schema) => schema,
            Err(err) => {
                key_arr.zeroize();
                return Err(err);
            }
        };
        let encoded_result = encode_canonical_frame(
            params.form.codec_kind,
            schema,
            vec![
                FieldValue::Uint8(params.form.scheme_id.wire_code()),
                FieldValue::Bytes32(key_arr),
            ],
        );
        key_arr.zeroize();
        let canonical_bytes = encoded_result?;
        let declared_byte_length = canonical_bytes.len();
        let encoded_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::VerificationSecret {
                declared_byte_length,
            },
            secret_bytes: canonical_bytes,
        })
        .map_err(MerkleCommitmentError::SecretWrapper)?;
        Ok(Self {
            form: params.form,
            encoded_secret,
        })
    }

    /// Returns the closed [`MerkleVerificationSecretForm`] descriptor of this product.
    #[must_use]
    pub const fn form(&self) -> MerkleVerificationSecretForm {
        self.form
    }

    /// Computes a domain-separated `KMAC256` keyed digest over the private secret frame without exposing raw secret bytes.
    pub fn keyed_digest(&self, params: KeyedDigestParams<'_>) -> MerkleKeyedDigestReturn {
        self.encoded_secret
            .keyed_digest(params)
            .map_err(MerkleCommitmentError::SecretWrapper)
    }

    /// Validates `params.accepted_form`, canonical framing, header tags, and non-zero key invariants, scrubbing all
    /// temporary buffers in place.
    pub fn decode_receipt(
        &self,
        params: DecodeMerkleVerificationSecretParams,
    ) -> DecodeMerkleVerificationSecretReturn {
        let accepted = params.accepted_form;
        if self.form != accepted {
            return Err(MerkleCommitmentError::FormDescriptorMismatch);
        }
        let actual_descriptor = self.encoded_secret.form_descriptor();
        if actual_descriptor.material_kind() != SecretMaterialKind::VerificationSecret {
            return Err(MerkleCommitmentError::InvalidVerificationSecretDescriptor {
                expected_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
                actual_descriptor,
            });
        }
        let schema = secret_frame_schema()?;
        let frame = decode_canonical_frame(
            accepted.codec_kind,
            schema.clone(),
            self.encoded_secret.expose_secret_bytes(),
        )?;
        let [
            FieldValue::Uint8(scheme_wire_code),
            FieldValue::Bytes32(raw_key),
        ] = frame.fields()
        else {
            return Err(MerkleCommitmentError::EncodedHeaderTagMismatch);
        };
        let observed_scheme_code = *scheme_wire_code;
        let mut decoded_key = *raw_key;
        drop(frame);

        if observed_scheme_code != accepted.scheme_id.wire_code() {
            decoded_key.zeroize();
            return Err(MerkleCommitmentError::EncodedHeaderTagMismatch);
        }
        if decoded_key == [0_u8; VERIFICATION_SECRET_BYTE_LENGTH] {
            decoded_key.zeroize();
            return Err(MerkleCommitmentError::AllZeroVerificationSecret);
        }

        let mut reencoded = match encode_canonical_frame(
            accepted.codec_kind,
            schema,
            vec![
                FieldValue::Uint8(observed_scheme_code),
                FieldValue::Bytes32(decoded_key),
            ],
        ) {
            Ok(bytes) => bytes,
            Err(err) => {
                decoded_key.zeroize();
                return Err(err);
            }
        };
        if reencoded.as_slice() != self.encoded_secret.expose_secret_bytes() {
            reencoded.zeroize();
            decoded_key.zeroize();
            return Err(MerkleCommitmentError::NonCanonicalReencoding);
        }
        reencoded.zeroize();

        let secret_vec = decoded_key.to_vec();
        decoded_key.zeroize();
        let verification_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
            },
            secret_bytes: secret_vec,
        })
        .map_err(MerkleCommitmentError::SecretWrapper)?;
        Ok(DecodeMerkleVerificationSecretSuccessReturn {
            view: MerkleVerificationSecretView {
                scheme_id: accepted.scheme_id,
                verification_secret,
            },
        })
    }
}

impl Debug for MerkleVerificationSecretProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MerkleVerificationSecretProduct")
            .field("form", &self.form)
            .field("encoded_secret", &self.encoded_secret)
            .finish()
    }
}

impl Display for MerkleVerificationSecretProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "MerkleVerificationSecretProduct(scheme={}, codec={}, secret={})",
            self.form.scheme_id.name(),
            self.form.codec_kind.name(),
            self.encoded_secret
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for MerkleVerificationSecretProduct {
    fn eq(&self, other: &Self) -> bool {
        let form_diff = (self.form.scheme_id.wire_code() ^ other.form.scheme_id.wire_code())
            | (self.form.codec_kind.wire_code() ^ other.form.codec_kind.wire_code());
        let form_match = u8::from(bool::from(subtle::ConstantTimeEq::ct_eq(&form_diff, &0_u8)));
        let secret_match = u8::from(SecretWrapper::eq(
            &self.encoded_secret,
            &other.encoded_secret,
        ));
        (form_match & secret_match) == 1_u8
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for MerkleVerificationSecretProduct {}
