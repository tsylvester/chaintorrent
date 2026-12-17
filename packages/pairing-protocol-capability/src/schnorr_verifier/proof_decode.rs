//! `decode_verification_anchor`, `decode_proof_product`, and shared post-response `BN254` batching-weight derivation for [`SchnorrVerifierCapability`].

use hash_to_scalar_capability::scalar_hash_trait::{
    HashBytesToScalarParams, HashBytesToScalarPayload, IHashToScalarCapability,
    ScalarHashDomainTag, ScalarHashDomainTagConstructorParams,
};
use pairing_capability::pairing_trait::{
    BN254_G2_EVM_BYTES, DecodePointParams, EncodedPointPayload, IPairingCapability,
    IdentityPointPolicy, PairingCapabilityError, SCALAR_CANONICAL_BYTES, SourceGroupEncodingFormat,
};
use protocol_products::delivery_statements::{
    BN254_G2_FIRST_MESSAGE_COUNT, DeliveryProofReceiptParams, DeliveryProofView,
};

use crate::schnorr_prover::{
    DecodeVerificationAnchorParams, DecodeVerificationAnchorPayload, ISchnorrProverCapability,
};

use super::capability_and_decode::{MINT_BN254_G2_SLOTS, TRANSFER_BN254_G2_SLOTS};
use super::interface::{
    DecodedBn254G2Triplet, DerivedBn254Weights, InternalBytesReturn, InternalCapacityReturn,
    InternalDecodedBn254G2TripletReturn, InternalDerivedWeightsReturn, InternalVerifierReturn,
    SCHNORR_BN254_PAIRING_WEIGHT_DOMAIN_TAG, SchnorrBn254WeightSlot, SchnorrFirstMessageSlot,
};
use super::interface_capability::{
    DecodeSchnorrProofProductParams, DecodeSchnorrProofProductPayload,
    DecodeSchnorrProofProductReturn, VerifierDecodeAnchorParams, VerifierDecodeAnchorPayload,
    VerifierDecodeAnchorReturn,
};
use super::interface_error::SchnorrVerifierError;
use super::interface_material::{
    SchnorrDecodedMintProof, SchnorrDecodedProof, SchnorrDecodedTransferProof,
    SchnorrVerifierCapability,
};

pub(super) fn compute_bn254_weight_payload_capacity(
    transcript_byte_length: usize,
    scalar_count: usize,
) -> InternalCapacityReturn {
    let _ = u32::try_from(transcript_byte_length).map_err(|_| {
        SchnorrVerifierError::WeightTranscriptLengthOverflow {
            component_byte_length: transcript_byte_length,
        }
    })?;
    let mut total = 1_usize
        .checked_add(4_usize)
        .and_then(|n| n.checked_add(transcript_byte_length))
        .ok_or(SchnorrVerifierError::WeightTranscriptLengthOverflow {
            component_byte_length: transcript_byte_length,
        })?;
    for _ in 0..scalar_count {
        total = total.checked_add(SCALAR_CANONICAL_BYTES).ok_or(
            SchnorrVerifierError::WeightTranscriptLengthOverflow {
                component_byte_length: SCALAR_CANONICAL_BYTES,
            },
        )?;
    }
    Ok(total)
}

pub(super) fn build_bn254_weight_transcript_payload(
    slot: SchnorrBn254WeightSlot,
    transcript_bytes: &[u8],
    scalars_be_bytes: &[[u8; SCALAR_CANONICAL_BYTES]],
) -> InternalBytesReturn {
    let capacity =
        compute_bn254_weight_payload_capacity(transcript_bytes.len(), scalars_be_bytes.len())?;
    let len_u32 = u32::try_from(transcript_bytes.len()).map_err(|_| {
        SchnorrVerifierError::WeightTranscriptLengthOverflow {
            component_byte_length: transcript_bytes.len(),
        }
    })?;
    let mut out = Vec::with_capacity(capacity);
    out.push(slot.tag());
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(transcript_bytes);
    for scalar_bytes in scalars_be_bytes {
        out.extend_from_slice(scalar_bytes);
    }
    Ok(out)
}

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> SchnorrVerifierCapability<P, H> {
    pub(super) fn decode_bn254_g2_slot(
        &self,
        slot: SchnorrFirstMessageSlot,
        bytes: &[u8; BN254_G2_EVM_BYTES],
    ) -> InternalVerifierReturn<P::G2Element> {
        self.pairing()
            .decode_g2(
                DecodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                    identity_policy: IdentityPointPolicy::Reject,
                },
                EncodedPointPayload { bytes },
            )
            .map_err(|err| match err {
                PairingCapabilityError::IdentityPointDisallowed { .. } => {
                    SchnorrVerifierError::IdentityProofFirstMessage { slot }
                }
                PairingCapabilityError::UnrecognizedIdentifier { .. }
                | PairingCapabilityError::VerifierFormIncompatibleWithCurve { .. }
                | PairingCapabilityError::TargetEncodingIncompatibleWithCurve { .. }
                | PairingCapabilityError::ScalarModulusIncompatibleWithCurve { .. }
                | PairingCapabilityError::CollaboratorCurveMismatch { .. }
                | PairingCapabilityError::CollaboratorVerifierFormMismatch { .. }
                | PairingCapabilityError::CollaboratorTargetEncodingMismatch { .. }
                | PairingCapabilityError::CollaboratorScalarModulusMismatch { .. }
                | PairingCapabilityError::InvalidScalarByteLength { .. }
                | PairingCapabilityError::NonCanonicalScalar { .. }
                | PairingCapabilityError::ZeroScalarDisallowed { .. }
                | PairingCapabilityError::InvalidPointByteLength { .. }
                | PairingCapabilityError::MalformedPointEncodingFlags { .. }
                | PairingCapabilityError::CoordinateOutOfField { .. }
                | PairingCapabilityError::PointNotOnCurve { .. }
                | PairingCapabilityError::PointOutsidePrimeSubgroup { .. }
                | PairingCapabilityError::EmptyMsmTerms { .. }
                | PairingCapabilityError::MsmTermsExceedMaximum { .. }
                | PairingCapabilityError::EmptyPairingTerms
                | PairingCapabilityError::PairingTermsExceedMaximum { .. }
                | PairingCapabilityError::SecretWrapper { .. } => {
                    SchnorrVerifierError::PairingCapability(err)
                }
            })
    }

    fn decode_bn254_g2_triplet(
        &self,
        slots: [SchnorrFirstMessageSlot; BN254_G2_FIRST_MESSAGE_COUNT],
        evm_bytes: [[u8; BN254_G2_EVM_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT],
    ) -> InternalDecodedBn254G2TripletReturn<P::G2Element> {
        let p0 = self.decode_bn254_g2_slot(slots[0], &evm_bytes[0])?;
        let p1 = self.decode_bn254_g2_slot(slots[1], &evm_bytes[1])?;
        let p2 = self.decode_bn254_g2_slot(slots[2], &evm_bytes[2])?;
        Ok(DecodedBn254G2Triplet {
            points: [p0, p1, p2],
            evm_bytes,
        })
    }

    pub(super) fn derive_bn254_batching_weights(
        &self,
        transcript_bytes: &[u8],
        scalars_be_bytes: &[[u8; SCALAR_CANONICAL_BYTES]],
    ) -> InternalDerivedWeightsReturn<P::Scalar> {
        let domain_tag = ScalarHashDomainTag::try_new(ScalarHashDomainTagConstructorParams {
            tag: String::from(SCHNORR_BN254_PAIRING_WEIGHT_DOMAIN_TAG),
        })
        .map_err(SchnorrVerifierError::ScalarHash)?;
        let modulus_id = self.declaration.scalar_modulus_id();

        let eta1_payload = build_bn254_weight_transcript_payload(
            SchnorrBn254WeightSlot::SecondG2EquationEta1,
            transcript_bytes,
            scalars_be_bytes,
        )?;
        let eta1_hashed = self
            .scalar_hash()
            .hash_bytes_to_scalar(
                HashBytesToScalarParams {
                    modulus_id,
                    domain_tag: domain_tag.clone(),
                },
                HashBytesToScalarPayload {
                    bytes: &eta1_payload,
                },
            )
            .map_err(SchnorrVerifierError::ScalarHash)?;
        let eta1_be_bytes = *eta1_hashed.scalar.as_be_bytes();
        let eta1 = self.decode_verified_scalar(&eta1_be_bytes)?;

        let eta2_payload = build_bn254_weight_transcript_payload(
            SchnorrBn254WeightSlot::ThirdG2EquationEta2,
            transcript_bytes,
            scalars_be_bytes,
        )?;
        let eta2_hashed = self
            .scalar_hash()
            .hash_bytes_to_scalar(
                HashBytesToScalarParams {
                    modulus_id,
                    domain_tag,
                },
                HashBytesToScalarPayload {
                    bytes: &eta2_payload,
                },
            )
            .map_err(SchnorrVerifierError::ScalarHash)?;
        let eta2_be_bytes = *eta2_hashed.scalar.as_be_bytes();
        let eta2 = self.decode_verified_scalar(&eta2_be_bytes)?;

        Ok(DerivedBn254Weights {
            eta1,
            eta1_be_bytes,
            eta2,
            eta2_be_bytes,
        })
    }

    pub(super) fn decode_verification_anchor_impl(
        &self,
        params: VerifierDecodeAnchorParams,
        payload: VerifierDecodeAnchorPayload<'_>,
    ) -> VerifierDecodeAnchorReturn<P::G1Element, P::G2Element> {
        self.prover
            .decode_verification_anchor(
                DecodeVerificationAnchorParams {
                    verifier_form: params.verifier_form,
                    identity_scope: params.identity_scope,
                },
                DecodeVerificationAnchorPayload {
                    parameter_set_digest_bytes: payload.parameter_set_digest_bytes,
                    hpub_g2_evm_bytes: payload.hpub_g2_evm_bytes,
                    target_point_f_i_g1_evm_bytes: payload.target_point_f_i_g1_evm_bytes,
                },
            )
            .map_err(SchnorrVerifierError::SchnorrProver)
    }

    pub(super) fn decode_proof_product_impl(
        &self,
        params: DecodeSchnorrProofProductParams,
        payload: DecodeSchnorrProofProductPayload<'_>,
    ) -> DecodeSchnorrProofProductReturn<P::G2Element, P::Scalar> {
        let actual_form = payload.proof_product.form_descriptor();
        if let Some(expected_form) = params.accepted_form
            && actual_form != expected_form
        {
            return Err(SchnorrVerifierError::ProofFormDisagreesWithExpected {
                expected_form,
                actual_form,
            });
        }
        let verifier_form = actual_form.verifier_form();
        if !verifier_form.uses_pairing_verifier() {
            return Err(SchnorrVerifierError::NonPairingVerifierForm { verifier_form });
        }
        if !self.declaration.admits_verifier_form(verifier_form) {
            return Err(SchnorrVerifierError::VerifierFormIncompatibleWithCurve {
                curve: self.declaration.curve(),
                verifier_form,
            });
        }

        let accepted_form = params.accepted_form.unwrap_or(actual_form);
        let view = payload
            .proof_product
            .decode_receipt(DeliveryProofReceiptParams {
                accepted_form,
                expected_statement: payload.expected_statement,
            })
            .map_err(SchnorrVerifierError::DeliveryStatements)?;

        let curve = self.declaration.curve();
        match view {
            DeliveryProofView::Lnp22VeCat5RegimeB(v)
            | DeliveryProofView::Lnp22VeCat5RegimeA(v)
            | DeliveryProofView::Lnp22VeCat3RegimeB(v)
            | DeliveryProofView::Lnp22VeCat3RegimeA(v) => {
                Err(SchnorrVerifierError::NonPairingVerifierForm {
                    verifier_form: v.verifier_form,
                })
            }
            DeliveryProofView::SchnorrG2DirectMint(v) => {
                let s = v.schnorr_scalars;
                Ok(SchnorrDecodedProof::MintRelation(SchnorrDecodedMintProof {
                    curve,
                    verifier_form,
                    purpose: v.purpose,
                    shared_t3_context_digest: None,
                    challenge_c: self.decode_verified_scalar(&s[0])?,
                    response_s_alpha: self.decode_verified_scalar(&s[1])?,
                    response_s_r: self.decode_verified_scalar(&s[2])?,
                    response_s_rho: self.decode_verified_scalar(&s[3])?,
                    response_s_sigma: self.decode_verified_scalar(&s[4])?,
                    scalars_be_bytes: s,
                    bn254_g2_first_messages: None,
                    bn254_g2_first_messages_evm_bytes: None,
                }))
            }
            DeliveryProofView::SchnorrBn254G2FirstMessageMint(v) => {
                let s = v.schnorr_scalars;
                let c = self.decode_verified_scalar(&s[0])?;
                let s_alpha = self.decode_verified_scalar(&s[1])?;
                let s_r = self.decode_verified_scalar(&s[2])?;
                let s_rho = self.decode_verified_scalar(&s[3])?;
                let s_sigma = self.decode_verified_scalar(&s[4])?;
                let g2 = self.decode_bn254_g2_triplet(MINT_BN254_G2_SLOTS, v.g2_first_messages)?;
                Ok(SchnorrDecodedProof::MintRelation(SchnorrDecodedMintProof {
                    curve,
                    verifier_form,
                    purpose: v.purpose,
                    shared_t3_context_digest: None,
                    challenge_c: c,
                    response_s_alpha: s_alpha,
                    response_s_r: s_r,
                    response_s_rho: s_rho,
                    response_s_sigma: s_sigma,
                    scalars_be_bytes: s,
                    bn254_g2_first_messages: Some(g2.points),
                    bn254_g2_first_messages_evm_bytes: Some(g2.evm_bytes),
                }))
            }
            DeliveryProofView::AlternativeDConjunctiveRegimeBMint(v)
            | DeliveryProofView::AlternativeDConjunctiveRegimeAMint(v) => {
                let s = v.schnorr_scalars;
                Ok(SchnorrDecodedProof::MintRelation(SchnorrDecodedMintProof {
                    curve,
                    verifier_form,
                    purpose: v.purpose,
                    shared_t3_context_digest: Some(v.shared_t3_context_digest),
                    challenge_c: self.decode_verified_scalar(&s[0])?,
                    response_s_alpha: self.decode_verified_scalar(&s[1])?,
                    response_s_r: self.decode_verified_scalar(&s[2])?,
                    response_s_rho: self.decode_verified_scalar(&s[3])?,
                    response_s_sigma: self.decode_verified_scalar(&s[4])?,
                    scalars_be_bytes: s,
                    bn254_g2_first_messages: None,
                    bn254_g2_first_messages_evm_bytes: None,
                }))
            }
            DeliveryProofView::SchnorrG2DirectTransfer(v) => {
                let s = v.schnorr_scalars;
                Ok(SchnorrDecodedProof::ChainedTransfer(
                    SchnorrDecodedTransferProof {
                        curve,
                        verifier_form,
                        purpose: v.purpose,
                        shared_t3_context_digest: None,
                        challenge_c: self.decode_verified_scalar(&s[0])?,
                        response_s_x_s: self.decode_verified_scalar(&s[1])?,
                        response_s_y_s: self.decode_verified_scalar(&s[2])?,
                        response_s_s: self.decode_verified_scalar(&s[3])?,
                        response_s_rho: self.decode_verified_scalar(&s[4])?,
                        response_s_sigma: self.decode_verified_scalar(&s[5])?,
                        scalars_be_bytes: s,
                        bn254_g2_first_messages: None,
                        bn254_g2_first_messages_evm_bytes: None,
                    },
                ))
            }
            DeliveryProofView::SchnorrBn254G2FirstMessageTransfer(v) => {
                let s = v.schnorr_scalars;
                let c = self.decode_verified_scalar(&s[0])?;
                let s_x_s = self.decode_verified_scalar(&s[1])?;
                let s_y_s = self.decode_verified_scalar(&s[2])?;
                let s_s = self.decode_verified_scalar(&s[3])?;
                let s_rho = self.decode_verified_scalar(&s[4])?;
                let s_sigma = self.decode_verified_scalar(&s[5])?;
                let g2 =
                    self.decode_bn254_g2_triplet(TRANSFER_BN254_G2_SLOTS, v.g2_first_messages)?;
                Ok(SchnorrDecodedProof::ChainedTransfer(
                    SchnorrDecodedTransferProof {
                        curve,
                        verifier_form,
                        purpose: v.purpose,
                        shared_t3_context_digest: None,
                        challenge_c: c,
                        response_s_x_s: s_x_s,
                        response_s_y_s: s_y_s,
                        response_s_s: s_s,
                        response_s_rho: s_rho,
                        response_s_sigma: s_sigma,
                        scalars_be_bytes: s,
                        bn254_g2_first_messages: Some(g2.points),
                        bn254_g2_first_messages_evm_bytes: Some(g2.evm_bytes),
                    },
                ))
            }
            DeliveryProofView::AlternativeDConjunctiveRegimeBTransfer(v)
            | DeliveryProofView::AlternativeDConjunctiveRegimeATransfer(v) => {
                let s = v.schnorr_scalars;
                Ok(SchnorrDecodedProof::ChainedTransfer(
                    SchnorrDecodedTransferProof {
                        curve,
                        verifier_form,
                        purpose: v.purpose,
                        shared_t3_context_digest: Some(v.shared_t3_context_digest),
                        challenge_c: self.decode_verified_scalar(&s[0])?,
                        response_s_x_s: self.decode_verified_scalar(&s[1])?,
                        response_s_y_s: self.decode_verified_scalar(&s[2])?,
                        response_s_s: self.decode_verified_scalar(&s[3])?,
                        response_s_rho: self.decode_verified_scalar(&s[4])?,
                        response_s_sigma: self.decode_verified_scalar(&s[5])?,
                        scalars_be_bytes: s,
                        bn254_g2_first_messages: None,
                        bn254_g2_first_messages_evm_bytes: None,
                    },
                ))
            }
        }
    }
}
