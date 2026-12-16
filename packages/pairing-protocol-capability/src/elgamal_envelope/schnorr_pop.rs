//! Dual-group Fiat–Shamir Schnorr proof-of-possession transcript framing and proving (`prove_schnorr_pop`) for [`super`].

use hash_to_scalar_capability::scalar_hash_trait::{
    HashBytesToScalarParams, HashBytesToScalarPayload, IHashToScalarCapability,
    ScalarHashDomainTag, ScalarHashDomainTagConstructorParams,
};
use pairing_capability::pairing_trait::{
    DecodeScalarParams, DecodeScalarPayload, EncodePointParams, EncodeScalarParams,
    GroupConstantParams, GroupConstantPayload, GroupInspectParams, GroupInspectPayload,
    GroupScalarMulParams, GroupScalarMulPayload, IPairingCapability, PairingGroupIdentifier,
    ScalarBinaryParams, ScalarBinaryPayload, ScalarInspectParams, ScalarInspectPayload,
    ScalarZeroPolicy, SourceGroupEncodingFormat,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use zeroize::Zeroize;

use super::interface::{
    BYTES64_DIGEST_LENGTH, ELGAMAL_SCHNORR_POP_CHALLENGE_DOMAIN_TAG, ElGamalPopContext,
    ElGamalSecretSlot, InternalBytesReturn, InternalScalarReturn,
    InternalTranscriptLengthStepReturn, TranscriptLengthStep,
};
use super::interface_capability::{
    ProveSchnorrPopParams, ProveSchnorrPopPayload, ProveSchnorrPopReturn,
};
use super::interface_error::ElGamalEnvelopeError;
use super::interface_material::{ElGamalEnvelopeCapability, SchnorrPopProofMaterial};

const FIXED_TRANSCRIPT_PREFIX_HEADER_BYTES: usize = 2_usize
    .saturating_add(BYTES64_DIGEST_LENGTH)
    .saturating_add(1)
    .saturating_add(2)
    .saturating_add(2)
    .saturating_add(BYTES64_DIGEST_LENGTH)
    .saturating_add(BYTES64_DIGEST_LENGTH);
const LENGTH_PREFIX_U32_BYTES: usize = 4;

pub(super) fn checked_transcript_component_len(
    component_byte_length: usize,
    running_total: usize,
) -> InternalTranscriptLengthStepReturn {
    let Ok(len_u32) = u32::try_from(component_byte_length) else {
        return Err(ElGamalEnvelopeError::PopTranscriptLengthOverflow {
            component_byte_length,
        });
    };
    let Some(next_total) = running_total
        .checked_add(LENGTH_PREFIX_U32_BYTES)
        .and_then(|sum| sum.checked_add(component_byte_length))
    else {
        return Err(ElGamalEnvelopeError::PopTranscriptLengthOverflow {
            component_byte_length,
        });
    };
    Ok(TranscriptLengthStep {
        len_u32,
        next_total,
    })
}

pub(super) struct TranscriptComponents<'a> {
    pub(super) curve_tag: u8,
    pub(super) envelope_algebra: EnvelopeAlgebraIdentifier,
    pub(super) pop_context: &'a ElGamalPopContext,
    pub(super) pk1_evm: &'a [u8],
    pub(super) pk2_evm: &'a [u8],
    pub(super) r1_evm: &'a [u8],
    pub(super) r2_evm: &'a [u8],
}

fn frame_schnorr_pop_transcript(components: TranscriptComponents<'_>) -> InternalBytesReturn {
    let principal = components.pop_context.recipient_principal();
    let principal_bytes = principal.as_bytes();
    let Some(base_total) = FIXED_TRANSCRIPT_PREFIX_HEADER_BYTES.checked_add(principal_bytes.len())
    else {
        return Err(ElGamalEnvelopeError::PopTranscriptLengthOverflow {
            component_byte_length: principal_bytes.len(),
        });
    };
    let step_pk1 = checked_transcript_component_len(components.pk1_evm.len(), base_total)?;
    let step_pk2 = checked_transcript_component_len(components.pk2_evm.len(), step_pk1.next_total)?;
    let step_r1 = checked_transcript_component_len(components.r1_evm.len(), step_pk2.next_total)?;
    let step_r2 = checked_transcript_component_len(components.r2_evm.len(), step_r1.next_total)?;

    let mut transcript = Vec::with_capacity(step_r2.next_total);
    transcript.extend_from_slice(&[
        components.curve_tag,
        components.envelope_algebra.wire_code(),
    ]);
    transcript.extend_from_slice(&components.pop_context.suite_id_bytes());
    transcript.push(principal.frame_tag());
    transcript.extend_from_slice(&principal.byte_length_u16().to_be_bytes());
    transcript.extend_from_slice(principal_bytes);
    transcript.extend_from_slice(&components.pop_context.signer_scheme_id().to_be_bytes());
    transcript.extend_from_slice(&components.pop_context.signer_key_commitment_bytes());
    transcript.extend_from_slice(&components.pop_context.public_key_digest());
    transcript.extend_from_slice(&step_pk1.len_u32.to_be_bytes());
    transcript.extend_from_slice(components.pk1_evm);
    transcript.extend_from_slice(&step_pk2.len_u32.to_be_bytes());
    transcript.extend_from_slice(components.pk2_evm);
    transcript.extend_from_slice(&step_r1.len_u32.to_be_bytes());
    transcript.extend_from_slice(components.r1_evm);
    transcript.extend_from_slice(&step_r2.len_u32.to_be_bytes());
    transcript.extend_from_slice(components.r2_evm);
    Ok(transcript)
}

impl<P: IPairingCapability, H: IHashToScalarCapability> ElGamalEnvelopeCapability<P, H> {
    pub(super) fn derive_schnorr_pop_challenge(
        &self,
        components: TranscriptComponents<'_>,
    ) -> InternalScalarReturn<P::Scalar> {
        let transcript = frame_schnorr_pop_transcript(components)?;
        let domain_tag = ScalarHashDomainTag::try_new(ScalarHashDomainTagConstructorParams {
            tag: String::from(ELGAMAL_SCHNORR_POP_CHALLENGE_DOMAIN_TAG),
        })
        .map_err(ElGamalEnvelopeError::ScalarHash)?;
        let hashed = self
            .scalar_hash
            .hash_bytes_to_scalar(
                HashBytesToScalarParams {
                    modulus_id: self.declaration.scalar_modulus_id(),
                    domain_tag,
                },
                HashBytesToScalarPayload { bytes: &transcript },
            )
            .map_err(ElGamalEnvelopeError::ScalarHash)?;
        self.pairing
            .decode_scalar(
                DecodeScalarParams {
                    zero_policy: ScalarZeroPolicy::Reject,
                },
                DecodeScalarPayload {
                    bytes: hashed.scalar.as_be_bytes(),
                },
            )
            .map_err(ElGamalEnvelopeError::PairingCapability)
    }

    pub(super) fn impl_prove_schnorr_pop(
        &self,
        params: ProveSchnorrPopParams,
        payload: ProveSchnorrPopPayload<'_, P::Scalar, P::G1Element, P::G2Element>,
    ) -> ProveSchnorrPopReturn<P::G1Element, P::G2Element, P::Scalar> {
        self.validate_envelope_algebra(params.envelope_algebra)?;
        self.validate_public_key_material(params.envelope_algebra, payload.public_key)?;
        self.validate_secret_key_material(params.envelope_algebra, payload.secret_key)?;
        if payload.pop_context.envelope_algebra() != params.envelope_algebra {
            return Err(ElGamalEnvelopeError::EnvelopeAlgebraDisagreement {
                expected_algebra: params.envelope_algebra,
                actual_algebra: payload.pop_context.envelope_algebra(),
            });
        }
        let g1 = self
            .pairing
            .g1_generator(GroupConstantParams, GroupConstantPayload);
        let g2 = self
            .pairing
            .g2_generator(GroupConstantParams, GroupConstantPayload);
        let expected_pk1 = self.pairing.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &g1,
                scalar: &payload.secret_key.scalar_x,
            },
        );
        if expected_pk1 != payload.public_key.pk1_g1 {
            return Err(ElGamalEnvelopeError::SecretKeyPublicKeyMismatch {
                group: PairingGroupIdentifier::G1,
            });
        }
        let expected_pk2 = self.pairing.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &g2,
                scalar: &payload.secret_key.scalar_y,
            },
        );
        if expected_pk2 != payload.public_key.pk2_g2 {
            return Err(ElGamalEnvelopeError::SecretKeyPublicKeyMismatch {
                group: PairingGroupIdentifier::G2,
            });
        }

        let mut nonces = self.decode_distinct_dual_seed_scalars(
            ElGamalSecretSlot::PopNonceK1,
            payload.nonce_k1_seed,
            ElGamalSecretSlot::PopNonceK2,
            payload.nonce_k2_seed,
            ElGamalEnvelopeError::DuplicatePopNonceScalars,
        )?;

        let commitment_r1_g1 = self.pairing.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &g1,
                scalar: &nonces.first,
            },
        );
        if self.pairing.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &commitment_r1_g1,
            },
        ) {
            nonces.first.zeroize();
            nonces.second.zeroize();
            return Err(ElGamalEnvelopeError::IdentityPopCommitmentElement {
                group: PairingGroupIdentifier::G1,
            });
        }
        let commitment_r2_g2 = self.pairing.g2_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &g2,
                scalar: &nonces.second,
            },
        );
        if self.pairing.g2_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &commitment_r2_g2,
            },
        ) {
            nonces.first.zeroize();
            nonces.second.zeroize();
            return Err(ElGamalEnvelopeError::IdentityPopCommitmentElement {
                group: PairingGroupIdentifier::G2,
            });
        }

        let r1_enc = self.pairing.encode_g1(
            EncodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
            GroupInspectPayload {
                element: &commitment_r1_g1,
            },
        );
        let r2_enc = self.pairing.encode_g2(
            EncodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
            GroupInspectPayload {
                element: &commitment_r2_g2,
            },
        );

        let challenge = match self.derive_schnorr_pop_challenge(TranscriptComponents {
            curve_tag: self.declaration.curve().tag(),
            envelope_algebra: params.envelope_algebra,
            pop_context: payload.pop_context,
            pk1_evm: &payload.public_key.pk1_g1_evm_bytes,
            pk2_evm: &payload.public_key.pk2_g2_evm_bytes,
            r1_evm: &r1_enc.bytes,
            r2_evm: &r2_enc.bytes,
        }) {
            Ok(c) => c,
            Err(err) => {
                nonces.first.zeroize();
                nonces.second.zeroize();
                return Err(err);
            }
        };

        let cx = self.pairing.scalar_mul(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &challenge,
                rhs: &payload.secret_key.scalar_x,
            },
        );
        let response_s1 = self.pairing.scalar_add(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &nonces.first,
                rhs: &cx,
            },
        );
        if self.pairing.scalar_is_zero(
            ScalarInspectParams,
            ScalarInspectPayload {
                scalar: &response_s1,
            },
        ) {
            nonces.first.zeroize();
            nonces.second.zeroize();
            return Err(ElGamalEnvelopeError::ZeroSchnorrPopResponse {
                group: PairingGroupIdentifier::G1,
            });
        }

        let cy = self.pairing.scalar_mul(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &challenge,
                rhs: &payload.secret_key.scalar_y,
            },
        );
        let response_s2 = self.pairing.scalar_add(
            ScalarBinaryParams,
            ScalarBinaryPayload {
                lhs: &nonces.second,
                rhs: &cy,
            },
        );
        nonces.first.zeroize();
        nonces.second.zeroize();
        if self.pairing.scalar_is_zero(
            ScalarInspectParams,
            ScalarInspectPayload {
                scalar: &response_s2,
            },
        ) {
            return Err(ElGamalEnvelopeError::ZeroSchnorrPopResponse {
                group: PairingGroupIdentifier::G2,
            });
        }

        let response_s1_be_bytes = self
            .pairing
            .encode_scalar(
                EncodeScalarParams,
                ScalarInspectPayload {
                    scalar: &response_s1,
                },
            )
            .bytes;
        let response_s2_be_bytes = self
            .pairing
            .encode_scalar(
                EncodeScalarParams,
                ScalarInspectPayload {
                    scalar: &response_s2,
                },
            )
            .bytes;

        Ok(SchnorrPopProofMaterial {
            curve: self.declaration.curve(),
            envelope_algebra: params.envelope_algebra,
            public_key_digest: payload.pop_context.public_key_digest(),
            commitment_r1_g1,
            response_s1,
            commitment_r2_g2,
            response_s2,
            commitment_r1_g1_evm_bytes: r1_enc.bytes,
            response_s1_be_bytes,
            commitment_r2_g2_evm_bytes: r2_enc.bytes,
            response_s2_be_bytes,
        })
    }
}
