//! `#[cfg(test)]` fault-injectable `IHashToScalarCapability` model for `schnorr_verifier` unit tests.

#![allow(clippy::arithmetic_side_effects)]

use hash_to_scalar_capability::scalar_hash_trait::{
    AlgorithmIdParams, AlgorithmIdPayload, EncodeDomainTaggedPayload,
    EncodeDomainTaggedPayloadDeps, EncodeDomainTaggedPayloadParams, HashBytesToScalarParams,
    HashBytesToScalarPayload, HashBytesToScalarReturn, HashBytesToScalarSuccessReturn,
    HashFrameToScalarParams, HashFrameToScalarPayload, HashFrameToScalarReturn,
    HashFrameToScalarSuccessReturn, HashToScalarAlgorithmId, IHashToScalarCapability,
    MAX_SCALAR_HASH_PAYLOAD_BYTES, RawBytesDomainPayload, SCALAR_FIELD_BYTE_LENGTH,
    ScalarFieldElement, ScalarFieldElementConstructorParams, ScalarFieldElementTryNewReturn,
    ScalarFieldModulusId, ScalarHashError, StructuredFrameDomainPayload,
    encode_domain_tagged_payload,
};

use super::interface::SCHNORR_BN254_PAIRING_WEIGHT_DOMAIN_TAG;
use super::test_support_field_math::{mod_add, mod_mul, mod_reduce_arbitrary_be};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum SyntheticScalarHashFault {
    Healthy,
    FailChallengeDomainTag,
    FailWeightDomainTag,
    ZeroWeightAtSlot(u8),
    DivergeWeightDomainTag,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SyntheticScalarHashBackend {
    pub(super) algorithm_id: HashToScalarAlgorithmId,
    pub(super) fault: SyntheticScalarHashFault,
}

impl SyntheticScalarHashBackend {
    pub(super) const fn healthy(algorithm_id: HashToScalarAlgorithmId) -> Self {
        Self {
            algorithm_id,
            fault: SyntheticScalarHashFault::Healthy,
        }
    }

    pub(super) const fn with_fault(
        algorithm_id: HashToScalarAlgorithmId,
        fault: SyntheticScalarHashFault,
    ) -> Self {
        Self {
            algorithm_id,
            fault,
        }
    }

    fn fold_framed_bytes(
        &self,
        modulus_id: ScalarFieldModulusId,
        framed_bytes: &[u8],
        diverge: bool,
    ) -> ScalarFieldElementTryNewReturn {
        let modulus_be = modulus_id.modulus_be_bytes();
        let mut acc = [0_u8; SCALAR_FIELD_BYTE_LENGTH];
        acc[SCALAR_FIELD_BYTE_LENGTH - 1] = self.algorithm_id.wire_code();
        let mut radix = [0_u8; SCALAR_FIELD_BYTE_LENGTH];
        radix[SCALAR_FIELD_BYTE_LENGTH - 1] = 131_u8;
        for chunk in framed_bytes.chunks(24) {
            let chunk_red = mod_reduce_arbitrary_be(chunk, &modulus_be);
            let scaled = mod_mul(&acc, &radix, &modulus_be);
            acc = mod_add(&scaled, &chunk_red, &modulus_be);
        }
        if acc == [0_u8; SCALAR_FIELD_BYTE_LENGTH] {
            acc[SCALAR_FIELD_BYTE_LENGTH - 1] = 1_u8;
        }
        if diverge {
            let mut one = [0_u8; SCALAR_FIELD_BYTE_LENGTH];
            one[SCALAR_FIELD_BYTE_LENGTH - 1] = 1_u8;
            acc = mod_add(&acc, &one, &modulus_be);
            if acc == [0_u8; SCALAR_FIELD_BYTE_LENGTH] {
                acc[SCALAR_FIELD_BYTE_LENGTH - 1] = 2_u8;
            }
        }
        ScalarFieldElement::try_new(ScalarFieldElementConstructorParams {
            modulus_id,
            canonical_be_bytes: acc,
        })
    }
}

impl IHashToScalarCapability for SyntheticScalarHashBackend {
    fn algorithm_id(&self, _: AlgorithmIdParams, _: AlgorithmIdPayload) -> HashToScalarAlgorithmId {
        self.algorithm_id
    }

    fn hash_bytes_to_scalar(
        &self,
        params: HashBytesToScalarParams,
        payload: HashBytesToScalarPayload<'_>,
    ) -> HashBytesToScalarReturn {
        let is_weight = params.domain_tag.as_str() == SCHNORR_BN254_PAIRING_WEIGHT_DOMAIN_TAG;
        match self.fault {
            SyntheticScalarHashFault::FailChallengeDomainTag if !is_weight => {
                return Err(ScalarHashError::PayloadBytesExceedMax {
                    max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
                    actual_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES + 1,
                });
            }
            SyntheticScalarHashFault::FailWeightDomainTag if is_weight => {
                return Err(ScalarHashError::PayloadBytesExceedMax {
                    max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
                    actual_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES + 1,
                });
            }
            SyntheticScalarHashFault::ZeroWeightAtSlot(slot_tag)
                if is_weight && payload.bytes.first().copied() == Some(slot_tag) =>
            {
                let zero = ScalarFieldElement::try_new(ScalarFieldElementConstructorParams {
                    modulus_id: params.modulus_id,
                    canonical_be_bytes: [0_u8; SCALAR_FIELD_BYTE_LENGTH],
                })?;
                return Ok(HashBytesToScalarSuccessReturn { scalar: zero });
            }
            SyntheticScalarHashFault::Healthy
            | SyntheticScalarHashFault::FailChallengeDomainTag
            | SyntheticScalarHashFault::FailWeightDomainTag
            | SyntheticScalarHashFault::ZeroWeightAtSlot(_)
            | SyntheticScalarHashFault::DivergeWeightDomainTag => {}
        }
        let diverge = is_weight && self.fault == SyntheticScalarHashFault::DivergeWeightDomainTag;
        let framed = encode_domain_tagged_payload(
            &EncodeDomainTaggedPayloadDeps,
            EncodeDomainTaggedPayloadParams {
                domain_tag: params.domain_tag,
            },
            EncodeDomainTaggedPayload::RawBytes(RawBytesDomainPayload {
                bytes: payload.bytes,
            }),
        )?;
        let scalar = self.fold_framed_bytes(params.modulus_id, &framed.framed_bytes, diverge)?;
        Ok(HashBytesToScalarSuccessReturn { scalar })
    }

    fn hash_frame_to_scalar(
        &self,
        params: HashFrameToScalarParams,
        payload: HashFrameToScalarPayload<'_>,
    ) -> HashFrameToScalarReturn {
        let framed = encode_domain_tagged_payload(
            &EncodeDomainTaggedPayloadDeps,
            EncodeDomainTaggedPayloadParams {
                domain_tag: params.domain_tag,
            },
            EncodeDomainTaggedPayload::StructuredFrame(StructuredFrameDomainPayload {
                schema: payload.schema,
                frame: payload.frame,
            }),
        )?;
        let scalar = self.fold_framed_bytes(params.modulus_id, &framed.framed_bytes, false)?;
        Ok(HashFrameToScalarSuccessReturn { scalar })
    }
}
