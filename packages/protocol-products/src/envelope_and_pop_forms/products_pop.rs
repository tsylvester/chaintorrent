//! [`PopStatementProduct`] form encoder, form-descriptor reader, receipt-decoder conformance check, and `KMAC256` keyed digest.

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES, PAIRING_SCALAR_BYTES,
};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProductKeyedDigestParams, ProtocolBytes64PrincipalView,
};
use crate::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentReceiptParams,
    HandshakeKeyCommitmentView, ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId,
};

use super::interface::{
    ExtractedPrincipalWire, ExtractedSignerCommitmentWire, InternalExtractedPrincipalReturn,
    InternalExtractedSignerReturn, InternalHandshakeCommitmentReturn, InternalPrincipalIdReturn,
    PopStatementFormDescriptor,
};
use super::interface_error::EnvelopeFormsError;
use super::interface_keys_and_pop::{
    AlternativeDDualPopStatementView, EnvelopeKeyedDigestReturn, MlweT1PopStatementView,
    PairwiseDeviceBindingPopView, PopStatementProduct, PopStatementProductConstructorParams,
    PopStatementProductDecodeReceiptReturn, PopStatementProductReceiptParams,
    PopStatementProductTryNewReturn, PopStatementView, SchnorrBls12_381PopStatementView,
    SchnorrBn254PopStatementView,
};
use super::products_public_key::{
    PRODUCT_TAG_POP_STATEMENT, compute_public_keyed_digest, copy_fixed_array,
    decode_initial_pq_anchor, decode_suite_id_product, decode_versioned_evm_frame,
    encode_versioned_evm_frame, extract_initial_pq_anchor, extract_suite_id_bytes,
    is_non_empty_all_zero, validate_eip2537_coordinate_padding, validate_wire_algebra_tag,
};

fn extract_principal_wire(principal: &PrincipalId) -> InternalExtractedPrincipalReturn {
    let form_descriptor = principal.form_descriptor();
    let decoded = principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: form_descriptor,
        })
        .map_err(EnvelopeFormsError::DeploymentIdentity)?;
    let bytes = match decoded {
        PrincipalIdView::EvmBytes20(evm) => evm.bytes.to_vec(),
        PrincipalIdView::ProtocolBytes64(proto) => proto.bytes.to_vec(),
    };
    Ok(ExtractedPrincipalWire {
        form_code: form_descriptor.wire_code(),
        bytes,
    })
}

fn decode_principal_wire(raw_form_code: u8, bytes: &[u8]) -> InternalPrincipalIdReturn {
    let form_descriptor = PrincipalIdFormDescriptor::try_from_wire_code(raw_form_code)
        .map_err(EnvelopeFormsError::DeploymentIdentity)?;
    let view = match form_descriptor {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            let Ok(arr) = <[u8; EVM_PRINCIPAL_ID_BYTES]>::try_from(bytes) else {
                return Err(EnvelopeFormsError::InvalidPrincipalByteWidth {
                    form_descriptor,
                    actual_bytes: bytes.len(),
                });
            };
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: arr })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            let Ok(arr) = <[u8; BYTES64_IDENTIFIER_BYTES]>::try_from(bytes) else {
                return Err(EnvelopeFormsError::InvalidPrincipalByteWidth {
                    form_descriptor,
                    actual_bytes: bytes.len(),
                });
            };
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes: arr })
        }
    };
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor,
        view,
    })
    .map_err(EnvelopeFormsError::DeploymentIdentity)
}

fn extract_signer_wire(signer: &HandshakeKeyCommitment) -> InternalExtractedSignerReturn {
    let form_descriptor = signer.form_descriptor();
    let view = signer
        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
            accepted_form: form_descriptor,
        })
        .map_err(EnvelopeFormsError::KeyCommitment)?;
    Ok(ExtractedSignerCommitmentWire {
        form_code: form_descriptor.wire_code(),
        scheme_code: view.scheme_id.wire_code(),
        commitment: view.commitment,
    })
}

fn decode_signer_wire(
    raw_form_code: u8,
    raw_scheme_code: u16,
    commitment: [u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalHandshakeCommitmentReturn {
    let form_descriptor = HandshakeKeyCommitmentFormDescriptor::try_from_wire_code(raw_form_code)
        .map_err(EnvelopeFormsError::KeyCommitment)?;
    let scheme_id = SignatureSchemeId::try_from_wire_code(raw_scheme_code)
        .map_err(EnvelopeFormsError::KeyCommitment)?;
    HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
        form_descriptor,
        view: HandshakeKeyCommitmentView {
            scheme_id,
            commitment,
        },
    })
    .map_err(EnvelopeFormsError::KeyCommitment)
}

fn build_registration_header_fields(
    alg_code: u8,
    suite_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    principal: ExtractedPrincipalWire,
    signer: ExtractedSignerCommitmentWire,
    public_key_digest: [u8; BYTES64_IDENTIFIER_BYTES],
) -> Vec<FieldValue> {
    vec![
        FieldValue::Uint8(alg_code),
        FieldValue::Bytes64(suite_bytes),
        FieldValue::Uint8(principal.form_code),
        FieldValue::Bytes(principal.bytes),
        FieldValue::Uint8(signer.form_code),
        FieldValue::Uint16(signer.scheme_code),
        FieldValue::Bytes64(signer.commitment),
        FieldValue::Bytes64(public_key_digest),
    ]
}

impl PopStatementProduct {
    /// Validates and canonically ABI-encodes a recipient registration PoP or `Q17g` pairwise device-binding [`PopStatementView`].
    pub fn try_new(
        params: PopStatementProductConstructorParams,
    ) -> PopStatementProductTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(EnvelopeFormsError::PopStatementFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        let alg_code = params.form_descriptor.envelope_algebra().wire_code();
        let schema = params.form_descriptor.schema()?;

        let fields = match params.view {
            PopStatementView::MlweCat5T1ShortKeyPop(m)
            | PopStatementView::MlweCat3T1ShortKeyPop(m) => {
                if m.public_key_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || is_non_empty_all_zero(&m.t1_pop_proof_bytes)
                {
                    return Err(EnvelopeFormsError::ZeroPopStatementComponent);
                }
                let suite_bytes = extract_suite_id_bytes(&m.suite_id)?;
                let principal = extract_principal_wire(&m.recipient_principal)?;
                let signer = extract_signer_wire(&m.signer_key_commitment)?;
                let mut f = build_registration_header_fields(
                    alg_code,
                    suite_bytes,
                    principal,
                    signer,
                    m.public_key_digest,
                );
                f.push(FieldValue::Bytes(m.t1_pop_proof_bytes));
                f
            }
            PopStatementView::SchnorrBls12_381Pop(m) => {
                if m.public_key_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || is_non_empty_all_zero(&m.commitment_r1_g1)
                    || m.response_s1 == [0_u8; PAIRING_SCALAR_BYTES]
                    || is_non_empty_all_zero(&m.commitment_r2_g2)
                    || m.response_s2 == [0_u8; PAIRING_SCALAR_BYTES]
                {
                    return Err(EnvelopeFormsError::ZeroPopStatementComponent);
                }
                validate_eip2537_coordinate_padding(&m.commitment_r1_g1)?;
                validate_eip2537_coordinate_padding(&m.commitment_r2_g2)?;
                let suite_bytes = extract_suite_id_bytes(&m.suite_id)?;
                let principal = extract_principal_wire(&m.recipient_principal)?;
                let signer = extract_signer_wire(&m.signer_key_commitment)?;
                let mut f = build_registration_header_fields(
                    alg_code,
                    suite_bytes,
                    principal,
                    signer,
                    m.public_key_digest,
                );
                f.extend([
                    FieldValue::Bytes(m.commitment_r1_g1.to_vec()),
                    FieldValue::Bytes32(m.response_s1),
                    FieldValue::Bytes(m.commitment_r2_g2.to_vec()),
                    FieldValue::Bytes32(m.response_s2),
                ]);
                f
            }
            PopStatementView::SchnorrBn254Pop(m) => {
                if m.public_key_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || is_non_empty_all_zero(&m.commitment_r1_g1)
                    || m.response_s1 == [0_u8; PAIRING_SCALAR_BYTES]
                    || is_non_empty_all_zero(&m.commitment_r2_g2)
                    || m.response_s2 == [0_u8; PAIRING_SCALAR_BYTES]
                {
                    return Err(EnvelopeFormsError::ZeroPopStatementComponent);
                }
                let suite_bytes = extract_suite_id_bytes(&m.suite_id)?;
                let principal = extract_principal_wire(&m.recipient_principal)?;
                let signer = extract_signer_wire(&m.signer_key_commitment)?;
                let mut f = build_registration_header_fields(
                    alg_code,
                    suite_bytes,
                    principal,
                    signer,
                    m.public_key_digest,
                );
                f.extend([
                    FieldValue::Bytes(m.commitment_r1_g1.to_vec()),
                    FieldValue::Bytes32(m.response_s1),
                    FieldValue::Bytes(m.commitment_r2_g2.to_vec()),
                    FieldValue::Bytes32(m.response_s2),
                ]);
                f
            }
            PopStatementView::AlternativeDDualPop(m) => {
                if m.public_key_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || is_non_empty_all_zero(&m.t1_pop_proof_bytes)
                    || is_non_empty_all_zero(&m.commitment_r1_g1)
                    || m.response_s1 == [0_u8; PAIRING_SCALAR_BYTES]
                    || is_non_empty_all_zero(&m.commitment_r2_g2)
                    || m.response_s2 == [0_u8; PAIRING_SCALAR_BYTES]
                {
                    return Err(EnvelopeFormsError::ZeroPopStatementComponent);
                }
                validate_eip2537_coordinate_padding(&m.commitment_r1_g1)?;
                validate_eip2537_coordinate_padding(&m.commitment_r2_g2)?;
                let suite_bytes = extract_suite_id_bytes(&m.suite_id)?;
                let principal = extract_principal_wire(&m.recipient_principal)?;
                let signer = extract_signer_wire(&m.signer_key_commitment)?;
                let mut f = build_registration_header_fields(
                    alg_code,
                    suite_bytes,
                    principal,
                    signer,
                    m.public_key_digest,
                );
                f.extend([
                    FieldValue::Bytes(m.t1_pop_proof_bytes),
                    FieldValue::Bytes(m.commitment_r1_g1.to_vec()),
                    FieldValue::Bytes32(m.response_s1),
                    FieldValue::Bytes(m.commitment_r2_g2.to_vec()),
                    FieldValue::Bytes32(m.response_s2),
                ]);
                f
            }
            PopStatementView::MlKem1024PairwiseDeviceBinding(m)
            | PopStatementView::MlKem1024P384PairwiseDeviceBinding(m) => {
                let pq = extract_initial_pq_anchor(&m.reader_pq_key_commitment)?;
                if m.ephemeral_public_key_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || m.session_commitment_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || is_non_empty_all_zero(&m.reader_mldsa87_signature)
                {
                    return Err(EnvelopeFormsError::ZeroPopStatementComponent);
                }
                if m.reader_mldsa87_signature.len() != ML_DSA_87_SIGNATURE_BYTES {
                    return Err(
                        EnvelopeFormsError::InvalidPairwisePopMlDsa87SignatureLength {
                            expected_bytes: ML_DSA_87_SIGNATURE_BYTES,
                            actual_bytes: m.reader_mldsa87_signature.len(),
                        },
                    );
                }
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Uint16(pq.scheme_code),
                    FieldValue::Bytes64(pq.commitment),
                    FieldValue::Bytes64(m.ephemeral_public_key_digest),
                    FieldValue::Bytes64(m.session_commitment_digest),
                    FieldValue::Bytes(m.reader_mldsa87_signature),
                ]
            }
        };

        let encoding = encode_versioned_evm_frame(schema, fields)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads this product's closed [`PopStatementFormDescriptor`] without exposing private `encoding` bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> PopStatementFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check returning [`PopStatementView`].
    pub fn decode_receipt(
        &self,
        params: PopStatementProductReceiptParams,
    ) -> PopStatementProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(EnvelopeFormsError::PopStatementFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let frame = decode_versioned_evm_frame(params.accepted_form.schema()?, &self.encoding)?;
        let expected_algebra = params.accepted_form.envelope_algebra();

        match params.accepted_form {
            PopStatementFormDescriptor::MlweCat5T1ShortKeyPop
            | PopStatementFormDescriptor::MlweCat3T1ShortKeyPop => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Bytes64(suite_bytes),
                    FieldValue::Uint8(prin_form),
                    FieldValue::Bytes(prin_bytes),
                    FieldValue::Uint8(sig_form),
                    FieldValue::Uint16(sig_scheme),
                    FieldValue::Bytes64(sig_comm),
                    FieldValue::Bytes64(pk_digest),
                    FieldValue::Bytes(t1_bytes),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 9,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_wire_algebra_tag(*raw_alg, expected_algebra)?;
                let suite_id = decode_suite_id_product(*suite_bytes)?;
                let recipient_principal = decode_principal_wire(*prin_form, prin_bytes)?;
                let signer_key_commitment = decode_signer_wire(*sig_form, *sig_scheme, *sig_comm)?;
                if *pk_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] || is_non_empty_all_zero(t1_bytes)
                {
                    return Err(EnvelopeFormsError::ZeroPopStatementComponent);
                }
                let inner = MlweT1PopStatementView {
                    suite_id,
                    recipient_principal,
                    signer_key_commitment,
                    public_key_digest: *pk_digest,
                    t1_pop_proof_bytes: t1_bytes.clone(),
                };
                if params.accepted_form == PopStatementFormDescriptor::MlweCat5T1ShortKeyPop {
                    Ok(PopStatementView::MlweCat5T1ShortKeyPop(inner))
                } else {
                    Ok(PopStatementView::MlweCat3T1ShortKeyPop(inner))
                }
            }
            PopStatementFormDescriptor::SchnorrBls12_381Pop => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Bytes64(suite_bytes),
                    FieldValue::Uint8(prin_form),
                    FieldValue::Bytes(prin_bytes),
                    FieldValue::Uint8(sig_form),
                    FieldValue::Uint16(sig_scheme),
                    FieldValue::Bytes64(sig_comm),
                    FieldValue::Bytes64(pk_digest),
                    FieldValue::Bytes(r1_raw),
                    FieldValue::Bytes32(s1_raw),
                    FieldValue::Bytes(r2_raw),
                    FieldValue::Bytes32(s2_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 12,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_wire_algebra_tag(*raw_alg, expected_algebra)?;
                let suite_id = decode_suite_id_product(*suite_bytes)?;
                let recipient_principal = decode_principal_wire(*prin_form, prin_bytes)?;
                let signer_key_commitment = decode_signer_wire(*sig_form, *sig_scheme, *sig_comm)?;
                if *pk_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || is_non_empty_all_zero(r1_raw)
                    || *s1_raw == [0_u8; PAIRING_SCALAR_BYTES]
                    || is_non_empty_all_zero(r2_raw)
                    || *s2_raw == [0_u8; PAIRING_SCALAR_BYTES]
                {
                    return Err(EnvelopeFormsError::ZeroPopStatementComponent);
                }
                validate_eip2537_coordinate_padding(r1_raw)?;
                validate_eip2537_coordinate_padding(r2_raw)?;
                Ok(PopStatementView::SchnorrBls12_381Pop(
                    SchnorrBls12_381PopStatementView {
                        suite_id,
                        recipient_principal,
                        signer_key_commitment,
                        public_key_digest: *pk_digest,
                        commitment_r1_g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(
                            r1_raw, 8,
                        )?,
                        response_s1: *s1_raw,
                        commitment_r2_g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(
                            r2_raw, 10,
                        )?,
                        response_s2: *s2_raw,
                    },
                ))
            }
            PopStatementFormDescriptor::SchnorrBn254Pop => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Bytes64(suite_bytes),
                    FieldValue::Uint8(prin_form),
                    FieldValue::Bytes(prin_bytes),
                    FieldValue::Uint8(sig_form),
                    FieldValue::Uint16(sig_scheme),
                    FieldValue::Bytes64(sig_comm),
                    FieldValue::Bytes64(pk_digest),
                    FieldValue::Bytes(r1_raw),
                    FieldValue::Bytes32(s1_raw),
                    FieldValue::Bytes(r2_raw),
                    FieldValue::Bytes32(s2_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 12,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_wire_algebra_tag(*raw_alg, expected_algebra)?;
                let suite_id = decode_suite_id_product(*suite_bytes)?;
                let recipient_principal = decode_principal_wire(*prin_form, prin_bytes)?;
                let signer_key_commitment = decode_signer_wire(*sig_form, *sig_scheme, *sig_comm)?;
                if *pk_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || is_non_empty_all_zero(r1_raw)
                    || *s1_raw == [0_u8; PAIRING_SCALAR_BYTES]
                    || is_non_empty_all_zero(r2_raw)
                    || *s2_raw == [0_u8; PAIRING_SCALAR_BYTES]
                {
                    return Err(EnvelopeFormsError::ZeroPopStatementComponent);
                }
                Ok(PopStatementView::SchnorrBn254Pop(
                    SchnorrBn254PopStatementView {
                        suite_id,
                        recipient_principal,
                        signer_key_commitment,
                        public_key_digest: *pk_digest,
                        commitment_r1_g1: copy_fixed_array::<BN254_EIP196_G1_BYTES>(r1_raw, 8)?,
                        response_s1: *s1_raw,
                        commitment_r2_g2: copy_fixed_array::<BN254_EIP197_G2_BYTES>(r2_raw, 10)?,
                        response_s2: *s2_raw,
                    },
                ))
            }
            PopStatementFormDescriptor::AlternativeDDualPop => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Bytes64(suite_bytes),
                    FieldValue::Uint8(prin_form),
                    FieldValue::Bytes(prin_bytes),
                    FieldValue::Uint8(sig_form),
                    FieldValue::Uint16(sig_scheme),
                    FieldValue::Bytes64(sig_comm),
                    FieldValue::Bytes64(pk_digest),
                    FieldValue::Bytes(t1_bytes),
                    FieldValue::Bytes(r1_raw),
                    FieldValue::Bytes32(s1_raw),
                    FieldValue::Bytes(r2_raw),
                    FieldValue::Bytes32(s2_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 13,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_wire_algebra_tag(*raw_alg, expected_algebra)?;
                let suite_id = decode_suite_id_product(*suite_bytes)?;
                let recipient_principal = decode_principal_wire(*prin_form, prin_bytes)?;
                let signer_key_commitment = decode_signer_wire(*sig_form, *sig_scheme, *sig_comm)?;
                if *pk_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || is_non_empty_all_zero(t1_bytes)
                    || is_non_empty_all_zero(r1_raw)
                    || *s1_raw == [0_u8; PAIRING_SCALAR_BYTES]
                    || is_non_empty_all_zero(r2_raw)
                    || *s2_raw == [0_u8; PAIRING_SCALAR_BYTES]
                {
                    return Err(EnvelopeFormsError::ZeroPopStatementComponent);
                }
                validate_eip2537_coordinate_padding(r1_raw)?;
                validate_eip2537_coordinate_padding(r2_raw)?;
                Ok(PopStatementView::AlternativeDDualPop(
                    AlternativeDDualPopStatementView {
                        suite_id,
                        recipient_principal,
                        signer_key_commitment,
                        public_key_digest: *pk_digest,
                        t1_pop_proof_bytes: t1_bytes.clone(),
                        commitment_r1_g1: copy_fixed_array::<BLS12_381_EIP2537_G1_BYTES>(
                            r1_raw, 9,
                        )?,
                        response_s1: *s1_raw,
                        commitment_r2_g2: copy_fixed_array::<BLS12_381_EIP2537_G2_BYTES>(
                            r2_raw, 11,
                        )?,
                        response_s2: *s2_raw,
                    },
                ))
            }
            PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding
            | PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Uint16(scheme_code),
                    FieldValue::Bytes64(anchor_bytes),
                    FieldValue::Bytes64(ephem_digest),
                    FieldValue::Bytes64(session_digest),
                    FieldValue::Bytes(sig_bytes),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 6,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                validate_wire_algebra_tag(*raw_alg, expected_algebra)?;
                let reader_pq_key_commitment =
                    decode_initial_pq_anchor(*scheme_code, *anchor_bytes)?;
                if *ephem_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || *session_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]
                    || is_non_empty_all_zero(sig_bytes)
                {
                    return Err(EnvelopeFormsError::ZeroPopStatementComponent);
                }
                let inner = PairwiseDeviceBindingPopView {
                    reader_pq_key_commitment,
                    ephemeral_public_key_digest: *ephem_digest,
                    session_commitment_digest: *session_digest,
                    reader_mldsa87_signature: sig_bytes.clone(),
                };
                if params.accepted_form
                    == PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding
                {
                    Ok(PopStatementView::MlKem1024PairwiseDeviceBinding(inner))
                } else {
                    Ok(PopStatementView::MlKem1024P384PairwiseDeviceBinding(inner))
                }
            }
        }
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint without exposing raw secrets.
    pub fn keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> EnvelopeKeyedDigestReturn {
        compute_public_keyed_digest(
            PRODUCT_TAG_POP_STATEMENT,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
