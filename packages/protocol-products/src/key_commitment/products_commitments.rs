//! Form encoders (`try_new`), form-descriptor readers (`form_descriptor`), receipt-decoder conformance checks (`decode_receipt`), and `KMAC256` fingerprinters (`keyed_digest`) for [`HandshakeKeyCommitment`] and [`PqKeyCommitment`].

use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    CanonicalCodecError, DecodeFrameParams, DecodeFramePayload, EncodeFrameParams,
    EncodeFramePayload, FieldFrame, FieldFrameConstructorParams, FieldFrameSchema, FieldValue,
    ICanonicalWordCodec,
};

use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES, MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
    PRODUCT_DIGEST_HEADER_BYTES, PRODUCT_DIGEST_LENGTH_PREFIX_BYTES, ProductKeyedDigestParams,
};

use super::interface::{
    HandshakeKeyCommitmentFormDescriptor, InternalBytesReturn, InternalFrameReturn,
    InternalTranscriptDimensionsReturn, InternalUnitReturn,
    KEY_COMMITMENT_KEYED_DIGEST_CUSTOMIZATION, KeyCommitmentEncodingVersion,
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, PqKeyCommitmentFormDescriptor,
    SignatureSchemeId, TranscriptDimensions,
};
use super::interface_error::KeyCommitmentError;
use super::interface_products::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentDecodeReceiptReturn, HandshakeKeyCommitmentReceiptParams,
    HandshakeKeyCommitmentTryNewReturn, HandshakeKeyCommitmentView, InitialPqKeyCommitmentView,
    KeyCommitmentKeyedDigestReturn, PqKeyCommitment, PqKeyCommitmentConstructorParams,
    PqKeyCommitmentDecodeReceiptReturn, PqKeyCommitmentReceiptParams, PqKeyCommitmentTryNewReturn,
    PqKeyCommitmentView, RotationGuardedPqKeyCommitmentView,
};

pub(super) const PRODUCT_TAG_HANDSHAKE_KEY_COMMITMENT: u8 = 1;
pub(super) const PRODUCT_TAG_PQ_KEY_COMMITMENT: u8 = 2;
pub(super) const PRODUCT_TAG_DID_DOCUMENT_ANCHOR: u8 = 3;
pub(super) const PRODUCT_TAG_TLS_PROFILE_DESCRIPTOR: u8 = 4;

pub(super) fn encode_versioned_evm_frame(
    schema: FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> InternalBytesReturn {
    let max_encoded_bytes = schema.max_encoded_bytes();
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .map_err(KeyCommitmentError::CanonicalCodec)?;
    let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
    let encoded = codec
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .map_err(KeyCommitmentError::CanonicalCodec)?;
    let total_len = ENCODING_VERSION_TAG_BYTES
        .checked_add(encoded.bytes.len())
        .ok_or(KeyCommitmentError::CanonicalCodec(
            CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes,
                actual_bytes: encoded.bytes.len(),
            },
        ))?;
    let mut versioned = Vec::with_capacity(total_len);
    versioned.push(KeyCommitmentEncodingVersion::V1.wire_code());
    versioned.extend_from_slice(&encoded.bytes);
    Ok(versioned)
}

pub(super) fn decode_versioned_evm_frame(
    schema: FieldFrameSchema,
    bytes: &[u8],
) -> InternalFrameReturn {
    let Some((&leading_byte, abi_bytes)) = bytes.split_first() else {
        return Err(KeyCommitmentError::EmptyProductEncoding);
    };
    let version = KeyCommitmentEncodingVersion::try_from_wire_code(leading_byte).map_err(|_| {
        KeyCommitmentError::UnsupportedEncodingVersion {
            wire_code: leading_byte,
        }
    })?;
    match version {
        KeyCommitmentEncodingVersion::V1 => {
            let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
            codec
                .decode_frame(
                    DecodeFrameParams { schema },
                    DecodeFramePayload { bytes: abi_bytes },
                )
                .map(|decoded| decoded.frame)
                .map_err(KeyCommitmentError::CanonicalCodec)
        }
    }
}

pub(super) fn checked_transcript_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
) -> InternalTranscriptDimensionsReturn {
    let overflow = || KeyCommitmentError::DigestTranscriptLengthOverflow {
        context_bytes,
        encoding_bytes,
    };
    let context_len_u32 = u32::try_from(context_bytes).map_err(|_| overflow())?;
    let encoding_len_u32 = u32::try_from(encoding_bytes).map_err(|_| overflow())?;
    let capacity = PRODUCT_DIGEST_HEADER_BYTES
        .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(context_bytes))
        .and_then(|n| n.checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES))
        .and_then(|n| n.checked_add(encoding_bytes))
        .ok_or_else(overflow)?;
    Ok(TranscriptDimensions {
        context_len_u32,
        encoding_len_u32,
        capacity,
    })
}

pub(super) fn compute_product_keyed_digest(
    product_kind_tag: u8,
    form_wire_code: u8,
    encoding: &[u8],
    params: ProductKeyedDigestParams<'_>,
) -> KeyCommitmentKeyedDigestReturn {
    if params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
        return Err(KeyCommitmentError::DigestContextExceedsMaximum {
            actual_bytes: params.context.len(),
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        });
    }
    let dims = checked_transcript_dimensions(params.context.len(), encoding.len())?;
    let mut transcript = Vec::with_capacity(dims.capacity);
    transcript.push(product_kind_tag);
    transcript.push(form_wire_code);
    transcript.extend_from_slice(&dims.context_len_u32.to_le_bytes());
    transcript.extend_from_slice(params.context);
    transcript.extend_from_slice(&dims.encoding_len_u32.to_le_bytes());
    transcript.extend_from_slice(encoding);
    params
        .secret
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: KEY_COMMITMENT_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(KeyCommitmentError::SecretWrapper)
}

impl HandshakeKeyCommitment {
    /// Validates and canonically ABI-encodes a scheme-tagged [`HandshakeKeyCommitmentView`].
    pub fn try_new(
        params: HandshakeKeyCommitmentConstructorParams,
    ) -> HandshakeKeyCommitmentTryNewReturn {
        if !params.form_descriptor.admits_scheme(params.view.scheme_id) {
            return Err(
                KeyCommitmentError::SignatureSchemeDisallowedForHandshakeForm {
                    form_descriptor: params.form_descriptor,
                    scheme_id: params.view.scheme_id,
                },
            );
        }
        if params.view.commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(KeyCommitmentError::ZeroHandshakeKeyCommitment);
        }
        let encoding = encode_versioned_evm_frame(
            params.form_descriptor.schema()?,
            vec![
                FieldValue::Uint16(params.view.scheme_id.wire_code()),
                FieldValue::Bytes64(params.view.commitment),
            ],
        )?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads the closed [`HandshakeKeyCommitmentFormDescriptor`] without exposing private `encoding` bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> HandshakeKeyCommitmentFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check returning [`HandshakeKeyCommitmentView`].
    pub fn decode_receipt(
        &self,
        params: HandshakeKeyCommitmentReceiptParams,
    ) -> HandshakeKeyCommitmentDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(KeyCommitmentError::HandshakeKeyCommitmentFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let frame = decode_versioned_evm_frame(params.accepted_form.schema()?, &self.encoding)?;
        let [
            FieldValue::Uint16(scheme_code),
            FieldValue::Bytes64(commitment),
        ] = frame.fields()
        else {
            return Err(KeyCommitmentError::CanonicalCodec(
                CanonicalCodecError::FieldCountMismatch {
                    expected_fields: 2,
                    actual_fields: frame.field_count(),
                },
            ));
        };
        let scheme_id = SignatureSchemeId::try_from_wire_code(*scheme_code)?;
        if !params.accepted_form.admits_scheme(scheme_id) {
            return Err(
                KeyCommitmentError::SignatureSchemeDisallowedForHandshakeForm {
                    form_descriptor: params.accepted_form,
                    scheme_id,
                },
            );
        }
        if *commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(KeyCommitmentError::ZeroHandshakeKeyCommitment);
        }
        Ok(HandshakeKeyCommitmentView {
            scheme_id,
            commitment: *commitment,
        })
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint without exposing raw secret or private encoding bytes.
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> KeyCommitmentKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_HANDSHAKE_KEY_COMMITMENT,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}

fn validate_mldsa87_anchor_scheme(scheme_id: SignatureSchemeId) -> InternalUnitReturn {
    if !scheme_id.has_pq_rotation_and_migration_authority() {
        return Err(KeyCommitmentError::NonMlDsa87PqAnchorScheme {
            actual_scheme: scheme_id,
        });
    }
    Ok(())
}

impl PqKeyCommitment {
    /// Validates and canonically ABI-encodes an initial or rotation-guarded `ML-DSA-87` [`PqKeyCommitmentView`].
    pub fn try_new(params: PqKeyCommitmentConstructorParams) -> PqKeyCommitmentTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(KeyCommitmentError::PqKeyCommitmentFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        let schema = params.form_descriptor.schema()?;
        let encoding = match params.view {
            PqKeyCommitmentView::InitialAnchor(initial) => {
                validate_mldsa87_anchor_scheme(initial.scheme_id)?;
                if initial.commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(KeyCommitmentError::ZeroPqKeyCommitment);
                }
                encode_versioned_evm_frame(
                    schema,
                    vec![
                        FieldValue::Uint16(initial.scheme_id.wire_code()),
                        FieldValue::Bytes64(initial.commitment),
                    ],
                )?
            }
            PqKeyCommitmentView::RotationGuarded(rotated) => {
                validate_mldsa87_anchor_scheme(rotated.scheme_id)?;
                if rotated.new_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(KeyCommitmentError::ZeroPqKeyCommitment);
                }
                if rotated.previous_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(KeyCommitmentError::ZeroPreviousPqKeyCommitment);
                }
                if rotated.previous_commitment == rotated.new_commitment {
                    return Err(KeyCommitmentError::UnchangedRotatedPqKeyCommitment);
                }
                if rotated.explicit_rotation_nonce == 0 {
                    return Err(KeyCommitmentError::ZeroExplicitRotationNonce);
                }
                if rotated.authorizing_mldsa87_public_key.len() != ML_DSA_87_PUBLIC_KEY_BYTES {
                    return Err(KeyCommitmentError::InvalidRotationMlDsa87PublicKeyLength {
                        expected_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
                        actual_bytes: rotated.authorizing_mldsa87_public_key.len(),
                    });
                }
                if rotated
                    .authorizing_mldsa87_public_key
                    .iter()
                    .all(|byte| *byte == 0)
                {
                    return Err(KeyCommitmentError::ZeroRotationMlDsa87PublicKey);
                }
                if rotated.mldsa87_self_signature.len() != ML_DSA_87_SIGNATURE_BYTES {
                    return Err(KeyCommitmentError::InvalidRotationMlDsa87SignatureLength {
                        expected_bytes: ML_DSA_87_SIGNATURE_BYTES,
                        actual_bytes: rotated.mldsa87_self_signature.len(),
                    });
                }
                if rotated.mldsa87_self_signature.iter().all(|byte| *byte == 0) {
                    return Err(KeyCommitmentError::ZeroRotationMlDsa87Signature);
                }
                encode_versioned_evm_frame(
                    schema,
                    vec![
                        FieldValue::Uint16(rotated.scheme_id.wire_code()),
                        FieldValue::Bytes64(rotated.previous_commitment),
                        FieldValue::Bytes64(rotated.new_commitment),
                        FieldValue::Uint64(rotated.explicit_rotation_nonce),
                        FieldValue::Bytes(rotated.authorizing_mldsa87_public_key),
                        FieldValue::Bytes(rotated.mldsa87_self_signature),
                    ],
                )?
            }
        };
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads the closed [`PqKeyCommitmentFormDescriptor`] without exposing private `encoding` bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> PqKeyCommitmentFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check returning [`PqKeyCommitmentView`].
    pub fn decode_receipt(
        &self,
        params: PqKeyCommitmentReceiptParams,
    ) -> PqKeyCommitmentDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(KeyCommitmentError::PqKeyCommitmentFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let frame = decode_versioned_evm_frame(params.accepted_form.schema()?, &self.encoding)?;
        match params.accepted_form {
            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor => {
                let [
                    FieldValue::Uint16(scheme_code),
                    FieldValue::Bytes64(commitment),
                ] = frame.fields()
                else {
                    return Err(KeyCommitmentError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 2,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                let scheme_id = SignatureSchemeId::try_from_wire_code(*scheme_code)?;
                validate_mldsa87_anchor_scheme(scheme_id)?;
                if *commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(KeyCommitmentError::ZeroPqKeyCommitment);
                }
                Ok(PqKeyCommitmentView::InitialAnchor(
                    InitialPqKeyCommitmentView {
                        scheme_id,
                        commitment: *commitment,
                    },
                ))
            }
            PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 => {
                let [
                    FieldValue::Uint16(scheme_code),
                    FieldValue::Bytes64(previous_commitment),
                    FieldValue::Bytes64(new_commitment),
                    FieldValue::Uint64(explicit_rotation_nonce),
                    FieldValue::Bytes(authorizing_mldsa87_public_key),
                    FieldValue::Bytes(mldsa87_self_signature),
                ] = frame.fields()
                else {
                    return Err(KeyCommitmentError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 6,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                let scheme_id = SignatureSchemeId::try_from_wire_code(*scheme_code)?;
                validate_mldsa87_anchor_scheme(scheme_id)?;
                if *new_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(KeyCommitmentError::ZeroPqKeyCommitment);
                }
                if *previous_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(KeyCommitmentError::ZeroPreviousPqKeyCommitment);
                }
                if *previous_commitment == *new_commitment {
                    return Err(KeyCommitmentError::UnchangedRotatedPqKeyCommitment);
                }
                if *explicit_rotation_nonce == 0 {
                    return Err(KeyCommitmentError::ZeroExplicitRotationNonce);
                }
                if authorizing_mldsa87_public_key.iter().all(|byte| *byte == 0) {
                    return Err(KeyCommitmentError::ZeroRotationMlDsa87PublicKey);
                }
                if mldsa87_self_signature.iter().all(|byte| *byte == 0) {
                    return Err(KeyCommitmentError::ZeroRotationMlDsa87Signature);
                }
                Ok(PqKeyCommitmentView::RotationGuarded(
                    RotationGuardedPqKeyCommitmentView {
                        scheme_id,
                        previous_commitment: *previous_commitment,
                        new_commitment: *new_commitment,
                        explicit_rotation_nonce: *explicit_rotation_nonce,
                        authorizing_mldsa87_public_key: authorizing_mldsa87_public_key.clone(),
                        mldsa87_self_signature: mldsa87_self_signature.clone(),
                    },
                ))
            }
        }
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint without exposing raw secret or private encoding bytes.
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> KeyCommitmentKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_PQ_KEY_COMMITMENT,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
