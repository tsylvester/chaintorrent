//! Declaration-only collaborator proxies for exercising [`super::Bb1KemCapability::try_new`] inside [`super::run_bb1_kem_conformance`].

use hash_to_scalar_capability::scalar_hash_trait::{
    AlgorithmIdParams, AlgorithmIdPayload, HashBytesToScalarParams, HashBytesToScalarPayload,
    HashBytesToScalarReturn, HashFrameToScalarParams, HashFrameToScalarPayload,
    HashFrameToScalarReturn, HashToScalarAlgorithmId, IHashToScalarCapability,
    MAX_SCALAR_HASH_PAYLOAD_BYTES, ScalarHashError,
};
use pairing_capability::pairing_trait::{
    CheckSubgroupParams, CheckSubgroupReturn, DeclarationParams, DeclarationPayload,
    DecodePointParams, DecodeScalarParams, DecodeScalarPayload, DecodeSecretScalarPayload,
    EncodePairingProductParams, EncodePointParams, EncodeScalarParams, EncodeSecretScalarParams,
    EncodedPoint, EncodedPointPayload, EncodedScalar, GroupBinaryParams, GroupBinaryPayload,
    GroupConstantParams, GroupConstantPayload, GroupInspectParams, GroupInspectPayload,
    GroupMsmParams, GroupMsmPayload, GroupScalarMulParams, GroupScalarMulPayload, GroupUnaryParams,
    GroupUnaryPayload, GroupValueReturn, IPairingCapability, PairingCapabilityDeclaration,
    PairingCapabilityError, PairingProductCheckReturn, PairingProductParams, PairingProductPayload,
    ReduceSecretWideScalarPayload, ReduceWideScalarParams, ReduceWideScalarPayload,
    SCALAR_CANONICAL_BYTES, ScalarBinaryParams, ScalarBinaryPayload, ScalarConstantParams,
    ScalarConstantPayload, ScalarInspectParams, ScalarInspectPayload, ScalarInvertParams,
    ScalarUnaryParams, ScalarUnaryPayload, ScalarValueReturn, SecretMaterialReturn,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct ProxyScalar([u8; SCALAR_CANONICAL_BYTES]);

impl std::fmt::Debug for ProxyScalar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProxyScalar([REDACTED])")
    }
}

impl ConstantTimeEq for ProxyScalar {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl Zeroize for ProxyScalar {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct DeclarationOnlyPairing {
    pub(super) declaration: PairingCapabilityDeclaration,
}

impl IPairingCapability for DeclarationOnlyPairing {
    type Scalar = ProxyScalar;
    type G1Element = u8;
    type G2Element = u8;

    fn declaration(
        &self,
        _: DeclarationParams,
        _: DeclarationPayload,
    ) -> PairingCapabilityDeclaration {
        self.declaration
    }
    fn scalar_zero(&self, _: ScalarConstantParams, _: ScalarConstantPayload) -> ProxyScalar {
        ProxyScalar([0_u8; SCALAR_CANONICAL_BYTES])
    }
    fn scalar_one(&self, _: ScalarConstantParams, _: ScalarConstantPayload) -> ProxyScalar {
        ProxyScalar([0_u8; SCALAR_CANONICAL_BYTES])
    }
    fn scalar_is_zero(
        &self,
        _: ScalarInspectParams,
        _: ScalarInspectPayload<'_, ProxyScalar>,
    ) -> bool {
        true
    }
    fn scalar_neg(
        &self,
        _: ScalarUnaryParams,
        _: ScalarUnaryPayload<'_, ProxyScalar>,
    ) -> ProxyScalar {
        ProxyScalar([0_u8; SCALAR_CANONICAL_BYTES])
    }
    fn scalar_add(
        &self,
        _: ScalarBinaryParams,
        _: ScalarBinaryPayload<'_, ProxyScalar>,
    ) -> ProxyScalar {
        ProxyScalar([0_u8; SCALAR_CANONICAL_BYTES])
    }
    fn scalar_sub(
        &self,
        _: ScalarBinaryParams,
        _: ScalarBinaryPayload<'_, ProxyScalar>,
    ) -> ProxyScalar {
        ProxyScalar([0_u8; SCALAR_CANONICAL_BYTES])
    }
    fn scalar_mul(
        &self,
        _: ScalarBinaryParams,
        _: ScalarBinaryPayload<'_, ProxyScalar>,
    ) -> ProxyScalar {
        ProxyScalar([0_u8; SCALAR_CANONICAL_BYTES])
    }
    fn scalar_invert(
        &self,
        _: ScalarInvertParams,
        _: ScalarUnaryPayload<'_, ProxyScalar>,
    ) -> ScalarValueReturn<ProxyScalar> {
        Err(PairingCapabilityError::ZeroScalarDisallowed {
            curve: self.declaration.curve(),
        })
    }
    fn decode_scalar(
        &self,
        _: DecodeScalarParams,
        _: DecodeScalarPayload<'_>,
    ) -> ScalarValueReturn<ProxyScalar> {
        Ok(ProxyScalar([0_u8; SCALAR_CANONICAL_BYTES]))
    }
    fn decode_secret_scalar(
        &self,
        _: DecodeScalarParams,
        _: DecodeSecretScalarPayload<'_>,
    ) -> ScalarValueReturn<ProxyScalar> {
        Ok(ProxyScalar([0_u8; SCALAR_CANONICAL_BYTES]))
    }
    fn reduce_wide_scalar(
        &self,
        _: ReduceWideScalarParams,
        _: ReduceWideScalarPayload<'_>,
    ) -> ScalarValueReturn<ProxyScalar> {
        Ok(ProxyScalar([0_u8; SCALAR_CANONICAL_BYTES]))
    }
    fn reduce_secret_wide_scalar(
        &self,
        _: ReduceWideScalarParams,
        _: ReduceSecretWideScalarPayload<'_>,
    ) -> ScalarValueReturn<ProxyScalar> {
        Ok(ProxyScalar([0_u8; SCALAR_CANONICAL_BYTES]))
    }
    fn encode_scalar(
        &self,
        _: EncodeScalarParams,
        _: ScalarInspectPayload<'_, ProxyScalar>,
    ) -> EncodedScalar {
        EncodedScalar {
            bytes: [0_u8; SCALAR_CANONICAL_BYTES],
        }
    }
    fn encode_secret_scalar(
        &self,
        _: EncodeSecretScalarParams,
        _: ScalarInspectPayload<'_, ProxyScalar>,
    ) -> SecretMaterialReturn {
        Err(PairingCapabilityError::EmptyPairingTerms)
    }
    fn g1_identity(&self, _: GroupConstantParams, _: GroupConstantPayload) -> u8 {
        0
    }
    fn g2_identity(&self, _: GroupConstantParams, _: GroupConstantPayload) -> u8 {
        0
    }
    fn g1_generator(&self, _: GroupConstantParams, _: GroupConstantPayload) -> u8 {
        1
    }
    fn g2_generator(&self, _: GroupConstantParams, _: GroupConstantPayload) -> u8 {
        1
    }
    fn g1_is_identity(&self, _: GroupInspectParams, p: GroupInspectPayload<'_, u8>) -> bool {
        *p.element == 0
    }
    fn g2_is_identity(&self, _: GroupInspectParams, p: GroupInspectPayload<'_, u8>) -> bool {
        *p.element == 0
    }
    fn g1_neg(&self, _: GroupUnaryParams, p: GroupUnaryPayload<'_, u8>) -> u8 {
        *p.element
    }
    fn g2_neg(&self, _: GroupUnaryParams, p: GroupUnaryPayload<'_, u8>) -> u8 {
        *p.element
    }
    fn g1_add(&self, _: GroupBinaryParams, p: GroupBinaryPayload<'_, u8>) -> u8 {
        *p.lhs
    }
    fn g2_add(&self, _: GroupBinaryParams, p: GroupBinaryPayload<'_, u8>) -> u8 {
        *p.lhs
    }
    fn g1_mul(&self, _: GroupScalarMulParams, p: GroupScalarMulPayload<'_, u8, ProxyScalar>) -> u8 {
        *p.element
    }
    fn g2_mul(&self, _: GroupScalarMulParams, p: GroupScalarMulPayload<'_, u8, ProxyScalar>) -> u8 {
        *p.element
    }
    fn g1_msm(
        &self,
        _: GroupMsmParams,
        _: GroupMsmPayload<'_, u8, ProxyScalar>,
    ) -> GroupValueReturn<u8> {
        Ok(0)
    }
    fn g2_msm(
        &self,
        _: GroupMsmParams,
        _: GroupMsmPayload<'_, u8, ProxyScalar>,
    ) -> GroupValueReturn<u8> {
        Ok(0)
    }
    fn check_g1_subgroup(
        &self,
        _: CheckSubgroupParams,
        _: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        Err(PairingCapabilityError::EmptyPairingTerms)
    }
    fn check_g2_subgroup(
        &self,
        _: CheckSubgroupParams,
        _: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn {
        Err(PairingCapabilityError::EmptyPairingTerms)
    }
    fn decode_g1(&self, _: DecodePointParams, _: EncodedPointPayload<'_>) -> GroupValueReturn<u8> {
        Ok(1)
    }
    fn decode_g2(&self, _: DecodePointParams, _: EncodedPointPayload<'_>) -> GroupValueReturn<u8> {
        Ok(1)
    }
    fn encode_g1(&self, _: EncodePointParams, _: GroupInspectPayload<'_, u8>) -> EncodedPoint {
        EncodedPoint { bytes: Vec::new() }
    }
    fn encode_g2(&self, _: EncodePointParams, _: GroupInspectPayload<'_, u8>) -> EncodedPoint {
        EncodedPoint { bytes: Vec::new() }
    }
    fn pairing_product_is_one(
        &self,
        _: PairingProductParams,
        _: PairingProductPayload<'_, u8, u8>,
    ) -> PairingProductCheckReturn {
        Ok(true)
    }
    fn encode_pairing_product(
        &self,
        _: EncodePairingProductParams,
        _: PairingProductPayload<'_, u8, u8>,
    ) -> SecretMaterialReturn {
        Err(PairingCapabilityError::EmptyPairingTerms)
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct AlgorithmOnlyHash {
    pub(super) algorithm: HashToScalarAlgorithmId,
}

impl IHashToScalarCapability for AlgorithmOnlyHash {
    fn algorithm_id(&self, _: AlgorithmIdParams, _: AlgorithmIdPayload) -> HashToScalarAlgorithmId {
        self.algorithm
    }

    fn hash_bytes_to_scalar(
        &self,
        _: HashBytesToScalarParams,
        _: HashBytesToScalarPayload<'_>,
    ) -> HashBytesToScalarReturn {
        Err(ScalarHashError::PayloadBytesExceedMax {
            max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
            actual_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
        })
    }

    fn hash_frame_to_scalar(
        &self,
        _: HashFrameToScalarParams,
        _: HashFrameToScalarPayload<'_>,
    ) -> HashFrameToScalarReturn {
        Err(ScalarHashError::PayloadBytesExceedMax {
            max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
            actual_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES,
        })
    }
}
