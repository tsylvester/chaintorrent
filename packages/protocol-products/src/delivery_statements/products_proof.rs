//! [`DeliveryProofProduct`] form encoder (`try_new`), form-descriptor reader (`form_descriptor`), chunk-folded `KMAC256` keyed digest (`keyed_digest`), and proof domain-invariant helpers.

use canonical_codec::field_frame::FieldValue;

use crate::credential_forms::{
    BN254_EIP197_G2_BYTES, CredentialForm, IdentityScope, PAIRING_SCALAR_BYTES,
};
use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ProductKeyedDigestParams};

use super::common_and_digest::{
    PRODUCT_TAG_DELIVERY_PROOF, compute_public_keyed_digest, encode_versioned_evm_frame,
    is_non_empty_all_zero,
};
use super::interface::{
    BLS12_381_SCALAR_MODULUS_BE, BN254_BASE_FIELD_MODULUS_BE, BN254_G2_FIRST_MESSAGE_COUNT,
    BN254_SCALAR_MODULUS_BE, DeliveryProofFormDescriptor, DeliveryPurpose, InternalUnitReturn,
    LNP22_FIAT_SHAMIR_ROUND_COUNT, VerifierForm,
};
use super::interface_error::DeliveryStatementsError;
use super::interface_products::{
    DeliveryKeyedDigestReturn, DeliveryProofConstructorParams, DeliveryProofProduct,
    DeliveryProofTryNewReturn, DeliveryProofView,
};

pub(super) fn validate_schnorr_scalars(
    scalars: &[[u8; PAIRING_SCALAR_BYTES]],
    verifier_form: VerifierForm,
) -> InternalUnitReturn {
    let modulus = match verifier_form {
        VerifierForm::SchnorrBn254G2FirstMessage => BN254_SCALAR_MODULUS_BE,
        VerifierForm::SchnorrG2Direct
        | VerifierForm::AlternativeDConjunctiveRegimeB
        | VerifierForm::AlternativeDConjunctiveRegimeA
        | VerifierForm::Lnp22VeCat5RegimeB
        | VerifierForm::Lnp22VeCat5RegimeA
        | VerifierForm::Lnp22VeCat3RegimeB
        | VerifierForm::Lnp22VeCat3RegimeA => BLS12_381_SCALAR_MODULUS_BE,
    };
    for scalar in scalars {
        if *scalar == [0_u8; PAIRING_SCALAR_BYTES] {
            return Err(DeliveryStatementsError::ZeroSchnorrScalar);
        }
        if *scalar >= modulus {
            return Err(DeliveryStatementsError::NonCanonicalSchnorrScalarModulus {
                verifier_form,
            });
        }
    }
    Ok(())
}

pub(super) fn validate_bn254_g2_first_messages(
    messages: &[[u8; BN254_EIP197_G2_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT],
) -> InternalUnitReturn {
    for msg in messages {
        if *msg == [0_u8; BN254_EIP197_G2_BYTES] {
            return Err(DeliveryStatementsError::ZeroBn254G2FirstMessage);
        }
        for coord in msg.as_chunks::<PAIRING_SCALAR_BYTES>().0 {
            if *coord >= BN254_BASE_FIELD_MODULUS_BE {
                return Err(DeliveryStatementsError::NonCanonicalBn254G2Coordinate);
            }
        }
    }
    Ok(())
}

pub(super) fn validate_lnp22_rounds_and_commitment(
    round_challenge_digests: &[[u8; BYTES64_IDENTIFIER_BYTES]; LNP22_FIAT_SHAMIR_ROUND_COUNT],
    abdlop_bytes: &[u8],
) -> InternalUnitReturn {
    for (round_index, digest) in round_challenge_digests.iter().enumerate() {
        if *digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(DeliveryStatementsError::ZeroLnp22RoundChallengeDigest { round_index });
        }
    }
    for first_round in 0..LNP22_FIAT_SHAMIR_ROUND_COUNT {
        let Some(next_round) = first_round.checked_add(1) else {
            break;
        };
        for second_round in next_round..LNP22_FIAT_SHAMIR_ROUND_COUNT {
            if round_challenge_digests[first_round] == round_challenge_digests[second_round] {
                return Err(
                    DeliveryStatementsError::DuplicateLnp22RoundChallengeDigest {
                        first_round,
                        second_round,
                    },
                );
            }
        }
    }
    if is_non_empty_all_zero(abdlop_bytes) {
        return Err(DeliveryStatementsError::ZeroLnp22CommitmentAndOpeningBytes);
    }
    Ok(())
}

fn validate_inner_proof_verifier(
    form: DeliveryProofFormDescriptor,
    view: &DeliveryProofView,
) -> InternalUnitReturn {
    let expected_vf = form.verifier_form();
    let actual_opt = match view {
        DeliveryProofView::Lnp22VeCat5RegimeB(m)
        | DeliveryProofView::Lnp22VeCat5RegimeA(m)
        | DeliveryProofView::Lnp22VeCat3RegimeB(m)
        | DeliveryProofView::Lnp22VeCat3RegimeA(m) => Some(m.verifier_form),
        DeliveryProofView::AlternativeDConjunctiveRegimeBMint(m)
        | DeliveryProofView::AlternativeDConjunctiveRegimeAMint(m) => Some(m.verifier_form),
        DeliveryProofView::AlternativeDConjunctiveRegimeBTransfer(m)
        | DeliveryProofView::AlternativeDConjunctiveRegimeATransfer(m) => Some(m.verifier_form),
        DeliveryProofView::SchnorrG2DirectMint(_)
        | DeliveryProofView::SchnorrG2DirectTransfer(_)
        | DeliveryProofView::SchnorrBn254G2FirstMessageMint(_)
        | DeliveryProofView::SchnorrBn254G2FirstMessageTransfer(_) => None,
    };
    if let Some(actual_vf) = actual_opt
        && actual_vf != expected_vf
    {
        return Err(DeliveryStatementsError::VerifierFormMismatch {
            expected_verifier_form: expected_vf,
            actual_verifier_form: actual_vf,
        });
    }
    Ok(())
}

impl DeliveryProofProduct {
    /// Validates and canonically V1+ABI-encodes a [`DeliveryProofView`] under `params.form_descriptor`.
    pub fn try_new(params: DeliveryProofConstructorParams) -> DeliveryProofTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(DeliveryStatementsError::DeliveryProofFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        validate_inner_proof_verifier(params.form_descriptor, &params.view)?;

        let vf = params.form_descriptor.verifier_form();
        let purpose = params.view.purpose();
        if !params.form_descriptor.admits_purpose(purpose) {
            if purpose == DeliveryPurpose::Grant && vf.is_conjunctive_hybrid() {
                return Err(
                    DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope {
                        credential_form: CredentialForm::AlternativeDDualEntitlement,
                        identity_scope: IdentityScope::Entitlement,
                    },
                );
            }
            return Err(DeliveryStatementsError::PurposeDisallowedForForm { purpose });
        }
        if params.form_descriptor.carries_shared_t3_context_digest()
            && params.view.shared_t3_context_digest() == Some([0_u8; BYTES64_IDENTIFIER_BYTES])
        {
            return Err(DeliveryStatementsError::ZeroSharedT3ContextDigest);
        }

        let schema = params.form_descriptor.schema()?;
        let mut fields = vec![
            FieldValue::Uint16(params.form_descriptor.statement_version().wire_code()),
            FieldValue::Uint8(vf.wire_code()),
            FieldValue::Uint16(purpose.wire_code()),
        ];

        match params.view {
            DeliveryProofView::SchnorrG2DirectMint(m) => {
                validate_schnorr_scalars(&m.schnorr_scalars, vf)?;
                for scalar in m.schnorr_scalars {
                    fields.push(FieldValue::Bytes32(scalar));
                }
            }
            DeliveryProofView::SchnorrG2DirectTransfer(m) => {
                validate_schnorr_scalars(&m.schnorr_scalars, vf)?;
                for scalar in m.schnorr_scalars {
                    fields.push(FieldValue::Bytes32(scalar));
                }
            }
            DeliveryProofView::SchnorrBn254G2FirstMessageMint(m) => {
                validate_schnorr_scalars(&m.schnorr_scalars, vf)?;
                validate_bn254_g2_first_messages(&m.g2_first_messages)?;
                for scalar in m.schnorr_scalars {
                    fields.push(FieldValue::Bytes32(scalar));
                }
                for msg in m.g2_first_messages {
                    fields.push(FieldValue::Bytes(msg.to_vec()));
                }
            }
            DeliveryProofView::SchnorrBn254G2FirstMessageTransfer(m) => {
                validate_schnorr_scalars(&m.schnorr_scalars, vf)?;
                validate_bn254_g2_first_messages(&m.g2_first_messages)?;
                for scalar in m.schnorr_scalars {
                    fields.push(FieldValue::Bytes32(scalar));
                }
                for msg in m.g2_first_messages {
                    fields.push(FieldValue::Bytes(msg.to_vec()));
                }
            }
            DeliveryProofView::Lnp22VeCat5RegimeB(m)
            | DeliveryProofView::Lnp22VeCat5RegimeA(m)
            | DeliveryProofView::Lnp22VeCat3RegimeB(m)
            | DeliveryProofView::Lnp22VeCat3RegimeA(m) => {
                validate_lnp22_rounds_and_commitment(
                    &m.round_challenge_digests,
                    &m.abdlop_commitment_and_opening_bytes,
                )?;
                for digest in m.round_challenge_digests {
                    fields.push(FieldValue::Bytes64(digest));
                }
                fields.push(FieldValue::Bytes(m.abdlop_commitment_and_opening_bytes));
            }
            DeliveryProofView::AlternativeDConjunctiveRegimeBMint(m)
            | DeliveryProofView::AlternativeDConjunctiveRegimeAMint(m) => {
                validate_schnorr_scalars(&m.schnorr_scalars, vf)?;
                validate_lnp22_rounds_and_commitment(
                    &m.round_challenge_digests,
                    &m.abdlop_commitment_and_opening_bytes,
                )?;
                fields.push(FieldValue::Bytes64(m.shared_t3_context_digest));
                for scalar in m.schnorr_scalars {
                    fields.push(FieldValue::Bytes32(scalar));
                }
                for digest in m.round_challenge_digests {
                    fields.push(FieldValue::Bytes64(digest));
                }
                fields.push(FieldValue::Bytes(m.abdlop_commitment_and_opening_bytes));
            }
            DeliveryProofView::AlternativeDConjunctiveRegimeBTransfer(m)
            | DeliveryProofView::AlternativeDConjunctiveRegimeATransfer(m) => {
                validate_schnorr_scalars(&m.schnorr_scalars, vf)?;
                validate_lnp22_rounds_and_commitment(
                    &m.round_challenge_digests,
                    &m.abdlop_commitment_and_opening_bytes,
                )?;
                fields.push(FieldValue::Bytes64(m.shared_t3_context_digest));
                for scalar in m.schnorr_scalars {
                    fields.push(FieldValue::Bytes32(scalar));
                }
                for digest in m.round_challenge_digests {
                    fields.push(FieldValue::Bytes64(digest));
                }
                fields.push(FieldValue::Bytes(m.abdlop_commitment_and_opening_bytes));
            }
        }

        let encoding = encode_versioned_evm_frame(schema, fields)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads this product's closed [`DeliveryProofFormDescriptor`] without exposing private `encoding` bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> DeliveryProofFormDescriptor {
        self.form_descriptor
    }

    /// Computes a chunk-folded domain-separated `64`-byte `KMAC256` fingerprint without exposing raw secrets or private `encoding` bytes.
    pub fn keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> DeliveryKeyedDigestReturn {
        compute_public_keyed_digest(
            PRODUCT_TAG_DELIVERY_PROOF,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
