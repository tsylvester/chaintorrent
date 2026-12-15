//! [`DeliveryProofProduct::decode_receipt`] standalone and relational `(DeliveryStatementProduct, DeliveryProofProduct)` receipt-decoder conformance check across all `12` closed proof form descriptors.

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::credential_forms::{
    BN254_EIP197_G2_BYTES, CredentialForm, IdentityScope, PAIRING_SCALAR_BYTES,
};
use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::common_and_digest::{copy_fixed_array, decode_versioned_evm_frame};
use super::interface::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementVersion,
    InternalAdmissionReturn, SCHNORR_MINT_SCALAR_COUNT, SCHNORR_TRANSFER_SCALAR_COUNT,
    VerifierForm,
};
use super::interface_error::DeliveryStatementsError;
use super::interface_products::{
    AlternativeDConjunctiveMintProofView, AlternativeDConjunctiveTransferProofView,
    DeliveryProofDecodeReceiptReturn, DeliveryProofProduct, DeliveryProofReceiptParams,
    DeliveryProofView, DeliveryStatementReceiptParams, Lnp22VeProofView,
    SchnorrBn254G2FirstMessageMintProofView, SchnorrBn254G2FirstMessageTransferProofView,
    SchnorrG2DirectMintProofView, SchnorrG2DirectTransferProofView,
};
use super::products_proof::{
    validate_bn254_g2_first_messages, validate_lnp22_rounds_and_commitment,
    validate_schnorr_scalars,
};

fn validate_proof_wire_header(
    accepted_form: DeliveryProofFormDescriptor,
    fields: &[FieldValue],
) -> InternalAdmissionReturn<DeliveryPurpose> {
    let [
        FieldValue::Uint16(raw_version),
        FieldValue::Uint8(raw_verifier_form),
        FieldValue::Uint16(raw_purpose),
    ] = fields
    else {
        return Err(DeliveryStatementsError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 3,
                actual_fields: fields.len(),
            },
        ));
    };

    let actual_version = DeliveryStatementVersion::try_from_wire_code(*raw_version)?;
    let expected_version = accepted_form.statement_version();
    if actual_version != expected_version {
        return Err(DeliveryStatementsError::DeliveryStatementVersionMismatch {
            expected_version,
            actual_version,
        });
    }

    let actual_vf = VerifierForm::try_from_wire_code(*raw_verifier_form)?;
    let expected_vf = accepted_form.verifier_form();
    if actual_vf != expected_vf {
        return Err(DeliveryStatementsError::VerifierFormMismatch {
            expected_verifier_form: expected_vf,
            actual_verifier_form: actual_vf,
        });
    }

    let purpose = DeliveryPurpose::try_from_wire_code(*raw_purpose)?;
    if !accepted_form.admits_purpose(purpose) {
        if purpose == DeliveryPurpose::Grant && expected_vf.is_conjunctive_hybrid() {
            return Err(
                DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope {
                    credential_form: CredentialForm::AlternativeDDualEntitlement,
                    identity_scope: IdentityScope::Entitlement,
                },
            );
        }
        return Err(DeliveryStatementsError::PurposeDisallowedForForm { purpose });
    }

    Ok(purpose)
}

fn decode_lnp22_proof_body(
    vf: VerifierForm,
    purpose: DeliveryPurpose,
    body_fields: &[FieldValue],
    actual_fields: usize,
) -> Result<Lnp22VeProofView, DeliveryStatementsError> {
    let [
        FieldValue::Bytes64(d0),
        FieldValue::Bytes64(d1),
        FieldValue::Bytes64(d2),
        FieldValue::Bytes64(d3),
        FieldValue::Bytes(abdlop_raw),
    ] = body_fields
    else {
        return Err(DeliveryStatementsError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 8,
                actual_fields,
            },
        ));
    };
    let round_challenge_digests = [*d0, *d1, *d2, *d3];
    validate_lnp22_rounds_and_commitment(&round_challenge_digests, abdlop_raw)?;
    Ok(Lnp22VeProofView {
        verifier_form: vf,
        purpose,
        round_challenge_digests,
        abdlop_commitment_and_opening_bytes: abdlop_raw.clone(),
    })
}

fn decode_alt_d_mint_proof_body(
    vf: VerifierForm,
    purpose: DeliveryPurpose,
    body_fields: &[FieldValue],
    actual_fields: usize,
) -> Result<AlternativeDConjunctiveMintProofView, DeliveryStatementsError> {
    let [
        FieldValue::Bytes64(t3_digest),
        FieldValue::Bytes32(s0),
        FieldValue::Bytes32(s1),
        FieldValue::Bytes32(s2),
        FieldValue::Bytes32(s3),
        FieldValue::Bytes32(s4),
        FieldValue::Bytes64(d0),
        FieldValue::Bytes64(d1),
        FieldValue::Bytes64(d2),
        FieldValue::Bytes64(d3),
        FieldValue::Bytes(abdlop_raw),
    ] = body_fields
    else {
        return Err(DeliveryStatementsError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 14,
                actual_fields,
            },
        ));
    };
    if *t3_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(DeliveryStatementsError::ZeroSharedT3ContextDigest);
    }
    let schnorr_scalars: [[u8; PAIRING_SCALAR_BYTES]; SCHNORR_MINT_SCALAR_COUNT] =
        [*s0, *s1, *s2, *s3, *s4];
    let round_challenge_digests = [*d0, *d1, *d2, *d3];
    validate_schnorr_scalars(&schnorr_scalars, vf)?;
    validate_lnp22_rounds_and_commitment(&round_challenge_digests, abdlop_raw)?;
    Ok(AlternativeDConjunctiveMintProofView {
        verifier_form: vf,
        purpose,
        shared_t3_context_digest: *t3_digest,
        schnorr_scalars,
        round_challenge_digests,
        abdlop_commitment_and_opening_bytes: abdlop_raw.clone(),
    })
}

fn decode_alt_d_transfer_proof_body(
    vf: VerifierForm,
    purpose: DeliveryPurpose,
    body_fields: &[FieldValue],
    actual_fields: usize,
) -> Result<AlternativeDConjunctiveTransferProofView, DeliveryStatementsError> {
    let [
        FieldValue::Bytes64(t3_digest),
        FieldValue::Bytes32(s0),
        FieldValue::Bytes32(s1),
        FieldValue::Bytes32(s2),
        FieldValue::Bytes32(s3),
        FieldValue::Bytes32(s4),
        FieldValue::Bytes32(s5),
        FieldValue::Bytes64(d0),
        FieldValue::Bytes64(d1),
        FieldValue::Bytes64(d2),
        FieldValue::Bytes64(d3),
        FieldValue::Bytes(abdlop_raw),
    ] = body_fields
    else {
        return Err(DeliveryStatementsError::CanonicalCodec(
            CanonicalCodecError::FieldCountMismatch {
                expected_fields: 15,
                actual_fields,
            },
        ));
    };
    if *t3_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(DeliveryStatementsError::ZeroSharedT3ContextDigest);
    }
    let schnorr_scalars: [[u8; PAIRING_SCALAR_BYTES]; SCHNORR_TRANSFER_SCALAR_COUNT] =
        [*s0, *s1, *s2, *s3, *s4, *s5];
    let round_challenge_digests = [*d0, *d1, *d2, *d3];
    validate_schnorr_scalars(&schnorr_scalars, vf)?;
    validate_lnp22_rounds_and_commitment(&round_challenge_digests, abdlop_raw)?;
    Ok(AlternativeDConjunctiveTransferProofView {
        verifier_form: vf,
        purpose,
        shared_t3_context_digest: *t3_digest,
        schnorr_scalars,
        round_challenge_digests,
        abdlop_commitment_and_opening_bytes: abdlop_raw.clone(),
    })
}

impl DeliveryProofProduct {
    /// Receipt-decoder conformance check returning [`DeliveryProofView`], enforcing relational agreement when `params.expected_statement` is `Some`.
    pub fn decode_receipt(
        &self,
        params: DeliveryProofReceiptParams<'_>,
    ) -> DeliveryProofDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(DeliveryStatementsError::DeliveryProofFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let frame = decode_versioned_evm_frame(params.accepted_form.schema()?, &self.encoding)?;
        let all_fields = frame.fields();
        let actual_count = frame.field_count();
        let Some(header_fields) = all_fields.get(..3) else {
            return Err(DeliveryStatementsError::CanonicalCodec(
                CanonicalCodecError::FieldCountMismatch {
                    expected_fields: 3,
                    actual_fields: actual_count,
                },
            ));
        };
        let Some(body_fields) = all_fields.get(3..) else {
            return Err(DeliveryStatementsError::CanonicalCodec(
                CanonicalCodecError::FieldCountMismatch {
                    expected_fields: 3,
                    actual_fields: actual_count,
                },
            ));
        };

        let purpose = validate_proof_wire_header(params.accepted_form, header_fields)?;
        let vf = params.accepted_form.verifier_form();

        let proof_view =
            match params.accepted_form {
                DeliveryProofFormDescriptor::SchnorrG2DirectMint => {
                    let [
                        FieldValue::Bytes32(s0),
                        FieldValue::Bytes32(s1),
                        FieldValue::Bytes32(s2),
                        FieldValue::Bytes32(s3),
                        FieldValue::Bytes32(s4),
                    ] = body_fields
                    else {
                        return Err(DeliveryStatementsError::CanonicalCodec(
                            CanonicalCodecError::FieldCountMismatch {
                                expected_fields: 8,
                                actual_fields: actual_count,
                            },
                        ));
                    };
                    let schnorr_scalars: [[u8; PAIRING_SCALAR_BYTES]; SCHNORR_MINT_SCALAR_COUNT] =
                        [*s0, *s1, *s2, *s3, *s4];
                    validate_schnorr_scalars(&schnorr_scalars, vf)?;
                    DeliveryProofView::SchnorrG2DirectMint(SchnorrG2DirectMintProofView {
                        purpose,
                        schnorr_scalars,
                    })
                }
                DeliveryProofFormDescriptor::SchnorrG2DirectTransfer => {
                    let [
                        FieldValue::Bytes32(s0),
                        FieldValue::Bytes32(s1),
                        FieldValue::Bytes32(s2),
                        FieldValue::Bytes32(s3),
                        FieldValue::Bytes32(s4),
                        FieldValue::Bytes32(s5),
                    ] = body_fields
                    else {
                        return Err(DeliveryStatementsError::CanonicalCodec(
                            CanonicalCodecError::FieldCountMismatch {
                                expected_fields: 9,
                                actual_fields: actual_count,
                            },
                        ));
                    };
                    let schnorr_scalars: [[u8; PAIRING_SCALAR_BYTES];
                        SCHNORR_TRANSFER_SCALAR_COUNT] = [*s0, *s1, *s2, *s3, *s4, *s5];
                    validate_schnorr_scalars(&schnorr_scalars, vf)?;
                    DeliveryProofView::SchnorrG2DirectTransfer(SchnorrG2DirectTransferProofView {
                        purpose,
                        schnorr_scalars,
                    })
                }
                DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint => {
                    let [
                        FieldValue::Bytes32(s0),
                        FieldValue::Bytes32(s1),
                        FieldValue::Bytes32(s2),
                        FieldValue::Bytes32(s3),
                        FieldValue::Bytes32(s4),
                        FieldValue::Bytes(m0),
                        FieldValue::Bytes(m1),
                        FieldValue::Bytes(m2),
                    ] = body_fields
                    else {
                        return Err(DeliveryStatementsError::CanonicalCodec(
                            CanonicalCodecError::FieldCountMismatch {
                                expected_fields: 11,
                                actual_fields: actual_count,
                            },
                        ));
                    };
                    let schnorr_scalars: [[u8; PAIRING_SCALAR_BYTES]; SCHNORR_MINT_SCALAR_COUNT] =
                        [*s0, *s1, *s2, *s3, *s4];
                    let g2_first_messages = [
                        copy_fixed_array::<BN254_EIP197_G2_BYTES>(m0, 8)?,
                        copy_fixed_array::<BN254_EIP197_G2_BYTES>(m1, 9)?,
                        copy_fixed_array::<BN254_EIP197_G2_BYTES>(m2, 10)?,
                    ];
                    validate_schnorr_scalars(&schnorr_scalars, vf)?;
                    validate_bn254_g2_first_messages(&g2_first_messages)?;
                    DeliveryProofView::SchnorrBn254G2FirstMessageMint(
                        SchnorrBn254G2FirstMessageMintProofView {
                            purpose,
                            schnorr_scalars,
                            g2_first_messages,
                        },
                    )
                }
                DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer => {
                    let [
                        FieldValue::Bytes32(s0),
                        FieldValue::Bytes32(s1),
                        FieldValue::Bytes32(s2),
                        FieldValue::Bytes32(s3),
                        FieldValue::Bytes32(s4),
                        FieldValue::Bytes32(s5),
                        FieldValue::Bytes(m0),
                        FieldValue::Bytes(m1),
                        FieldValue::Bytes(m2),
                    ] = body_fields
                    else {
                        return Err(DeliveryStatementsError::CanonicalCodec(
                            CanonicalCodecError::FieldCountMismatch {
                                expected_fields: 12,
                                actual_fields: actual_count,
                            },
                        ));
                    };
                    let schnorr_scalars: [[u8; PAIRING_SCALAR_BYTES];
                        SCHNORR_TRANSFER_SCALAR_COUNT] = [*s0, *s1, *s2, *s3, *s4, *s5];
                    let g2_first_messages = [
                        copy_fixed_array::<BN254_EIP197_G2_BYTES>(m0, 9)?,
                        copy_fixed_array::<BN254_EIP197_G2_BYTES>(m1, 10)?,
                        copy_fixed_array::<BN254_EIP197_G2_BYTES>(m2, 11)?,
                    ];
                    validate_schnorr_scalars(&schnorr_scalars, vf)?;
                    validate_bn254_g2_first_messages(&g2_first_messages)?;
                    DeliveryProofView::SchnorrBn254G2FirstMessageTransfer(
                        SchnorrBn254G2FirstMessageTransferProofView {
                            purpose,
                            schnorr_scalars,
                            g2_first_messages,
                        },
                    )
                }
                DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB => {
                    DeliveryProofView::Lnp22VeCat5RegimeB(decode_lnp22_proof_body(
                        vf,
                        purpose,
                        body_fields,
                        actual_count,
                    )?)
                }
                DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA => {
                    DeliveryProofView::Lnp22VeCat5RegimeA(decode_lnp22_proof_body(
                        vf,
                        purpose,
                        body_fields,
                        actual_count,
                    )?)
                }
                DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB => {
                    DeliveryProofView::Lnp22VeCat3RegimeB(decode_lnp22_proof_body(
                        vf,
                        purpose,
                        body_fields,
                        actual_count,
                    )?)
                }
                DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA => {
                    DeliveryProofView::Lnp22VeCat3RegimeA(decode_lnp22_proof_body(
                        vf,
                        purpose,
                        body_fields,
                        actual_count,
                    )?)
                }
                DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint => {
                    DeliveryProofView::AlternativeDConjunctiveRegimeBMint(
                        decode_alt_d_mint_proof_body(vf, purpose, body_fields, actual_count)?,
                    )
                }
                DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint => {
                    DeliveryProofView::AlternativeDConjunctiveRegimeAMint(
                        decode_alt_d_mint_proof_body(vf, purpose, body_fields, actual_count)?,
                    )
                }
                DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer => {
                    DeliveryProofView::AlternativeDConjunctiveRegimeBTransfer(
                        decode_alt_d_transfer_proof_body(vf, purpose, body_fields, actual_count)?,
                    )
                }
                DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer => {
                    DeliveryProofView::AlternativeDConjunctiveRegimeATransfer(
                        decode_alt_d_transfer_proof_body(vf, purpose, body_fields, actual_count)?,
                    )
                }
            };

        if let Some(statement) = params.expected_statement {
            if statement.form_descriptor().expected_proof_form() != params.accepted_form {
                return Err(DeliveryStatementsError::StatementProofRelationMismatch);
            }
            let statement_view = statement.decode_receipt(DeliveryStatementReceiptParams {
                accepted_form: statement.form_descriptor(),
            })?;
            if statement_view.purpose() != proof_view.purpose()
                || statement_view.shared_t3_context_digest()
                    != proof_view.shared_t3_context_digest()
            {
                return Err(DeliveryStatementsError::StatementProofRelationMismatch);
            }
        }

        Ok(proof_view)
    }
}
