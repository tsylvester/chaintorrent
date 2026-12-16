//! `#[cfg(test)]` domain-tagged scalar-hash collaborator model for [`super`] unit and conformance tests.

#![allow(clippy::arithmetic_side_effects, clippy::expect_used)]

use hash_to_scalar_capability::scalar_hash_trait::{
    AlgorithmIdParams, AlgorithmIdPayload, EncodeDomainTaggedPayload,
    EncodeDomainTaggedPayloadDeps, EncodeDomainTaggedPayloadParams, HashBytesToScalarParams,
    HashBytesToScalarPayload, HashBytesToScalarReturn, HashBytesToScalarSuccessReturn,
    HashFrameToScalarParams, HashFrameToScalarPayload, HashFrameToScalarReturn,
    HashFrameToScalarSuccessReturn, HashToScalarAlgorithmId, IHashToScalarCapability,
    MAX_SCALAR_HASH_PAYLOAD_BYTES, RawBytesDomainPayload, SCALAR_FIELD_BYTE_LENGTH,
    ScalarFieldElement, ScalarFieldElementConstructorParams, ScalarHashError,
    StructuredFrameDomainPayload, encode_domain_tagged_payload,
};

use super::test_collaborators::{add_mod_32, mul_mod_32};

/// Closed fault injection selector for [`TestPolynomialScalarHasher`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TestHashFault {
    /// Conformant domain-framed modular reduction.
    Healthy,
    /// Reports the opposite [`HashToScalarAlgorithmId`].
    WrongAlgorithm,
    /// Fails `hash_bytes_to_scalar` with [`ScalarHashError::PayloadBytesExceedMax`].
    FailHashBytes,
}

/// Deterministic domain-tagged `IHashToScalarCapability` collaborator for unit and conformance tests.
#[derive(Debug)]
pub(super) struct TestPolynomialScalarHasher {
    algorithm: HashToScalarAlgorithmId,
    fault: TestHashFault,
}

impl TestPolynomialScalarHasher {
    pub(super) const fn new(algorithm: HashToScalarAlgorithmId, fault: TestHashFault) -> Self {
        Self { algorithm, fault }
    }

    pub(super) const fn healthy_keccak() -> Self {
        Self::new(HashToScalarAlgorithmId::Keccak256, TestHashFault::Healthy)
    }

    pub(super) const fn healthy_cshake() -> Self {
        Self::new(
            HashToScalarAlgorithmId::CShake256Wide,
            TestHashFault::Healthy,
        )
    }
}

fn fold_framed_bytes_to_scalar(
    framed_bytes: &[u8],
    modulus: [u8; SCALAR_FIELD_BYTE_LENGTH],
) -> [u8; SCALAR_FIELD_BYTE_LENGTH] {
    let mut radix = [0_u8; SCALAR_FIELD_BYTE_LENGTH];
    radix[SCALAR_FIELD_BYTE_LENGTH - 2] = 0x01;
    radix[SCALAR_FIELD_BYTE_LENGTH - 1] = 0x01;
    let mut acc = [0_u8; SCALAR_FIELD_BYTE_LENGTH];
    acc[SCALAR_FIELD_BYTE_LENGTH - 1] = 0x1D;
    for &byte in framed_bytes {
        let mut term = [0_u8; SCALAR_FIELD_BYTE_LENGTH];
        term[SCALAR_FIELD_BYTE_LENGTH - 1] = byte.wrapping_add(1);
        acc = add_mod_32(mul_mod_32(acc, radix, modulus), term, modulus);
    }
    if acc == [0_u8; SCALAR_FIELD_BYTE_LENGTH] {
        acc[SCALAR_FIELD_BYTE_LENGTH - 1] = 7;
    }
    acc
}

impl IHashToScalarCapability for TestPolynomialScalarHasher {
    fn algorithm_id(
        &self,
        _params: AlgorithmIdParams,
        _payload: AlgorithmIdPayload,
    ) -> HashToScalarAlgorithmId {
        if self.fault == TestHashFault::WrongAlgorithm {
            match self.algorithm {
                HashToScalarAlgorithmId::Keccak256 => HashToScalarAlgorithmId::CShake256Wide,
                HashToScalarAlgorithmId::CShake256Wide => HashToScalarAlgorithmId::Keccak256,
            }
        } else {
            self.algorithm
        }
    }

    fn hash_bytes_to_scalar(
        &self,
        params: HashBytesToScalarParams,
        payload: HashBytesToScalarPayload<'_>,
    ) -> HashBytesToScalarReturn {
        if self.fault == TestHashFault::FailHashBytes {
            return Err(ScalarHashError::PayloadBytesExceedMax {
                max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
                actual_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES + 1,
            });
        }
        let framed = encode_domain_tagged_payload(
            &EncodeDomainTaggedPayloadDeps,
            EncodeDomainTaggedPayloadParams {
                domain_tag: params.domain_tag,
            },
            EncodeDomainTaggedPayload::RawBytes(RawBytesDomainPayload {
                bytes: payload.bytes,
            }),
        )?;
        let canonical_be_bytes =
            fold_framed_bytes_to_scalar(&framed.framed_bytes, params.modulus_id.modulus_be_bytes());
        let scalar = ScalarFieldElement::try_new(ScalarFieldElementConstructorParams {
            modulus_id: params.modulus_id,
            canonical_be_bytes,
        })?;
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
        let canonical_be_bytes =
            fold_framed_bytes_to_scalar(&framed.framed_bytes, params.modulus_id.modulus_be_bytes());
        let scalar = ScalarFieldElement::try_new(ScalarFieldElementConstructorParams {
            modulus_id: params.modulus_id,
            canonical_be_bytes,
        })?;
        Ok(HashFrameToScalarSuccessReturn { scalar })
    }
}
