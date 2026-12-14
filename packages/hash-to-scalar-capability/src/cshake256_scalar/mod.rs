//! `cSHAKE256-512` domain-tagged wide-reduction scalar-field mapping algebraic capability implementation with constant-time `U512` modular reduction over [`canonical_codec::field_frame`] and [`crate::scalar_hash_trait`].
//!
//! This folder sits in the upstream plan-selectable algebraic-capability package `hash-to-scalar-capability` strictly below pairing-protocol capabilities and `Chain_PQ` `Alternative D` (`S32`) or pairing concrete and adapter packages, carrying zero `pairing-capability` and zero `alloy` dependencies. It operates strictly over owned value types rather than as a bounded product-transform family and never computes protocol-wide `bytes64` non-scalar digests.
//! Domain-tagged raw byte slices and schema-validated `FieldFrame` payloads map deterministically into the prime-order scalar field explicitly named by `params.modulus_id` (`ScalarFieldModulusId::Bn254` or `ScalarFieldModulusId::Bls12381`) rather than an ambient pairing, and raw `ScalarFieldElement` or `ScalarHashDomainTag` values never cross family boundaries outside an owning product wrapper's private canonical encoding.
//!
//! Requirements:
//! - `CR-08`
//! - `CR-10`
//! - `CR-11`
//! - `S32`
//! - `E93`
//!
//! Architectural surface and owned types:
//! - Sponge width and `NIST SP 800-185` `cSHAKE256` customization constants:
//!   - `CSHAKE256_WIDE_DIGEST_BYTE_LENGTH` (`64`, `512`-bit `cSHAKE256` output width ahead of wide modular reduction, providing `256`-bit classical collision resistance and `256`-bit post-quantum Grover preimage margin while bounding statistical modular-reduction bias modulo `254`-bit `BN254_SCALAR_MODULUS_BE` or `255`-bit `BLS12_381_SCALAR_MODULUS_BE` strictly below `2^{-257}` without variable-time rejection sampling).
//!   - `CSHAKE256_FUNCTION_NAME` (`b""`, empty `NIST SP 800-185` function-name `N` slice, because `NIST SP 800-185` reserves non-empty `N` strings exclusively for NIST-defined primitives) and `CSHAKE256_SCALAR_CUSTOMIZATION` (`b"CT-HASH-TO-SCALAR-V1"`, non-empty `NIST SP 800-185` customization `S` slice ensuring `tiny_keccak::CShake::v256` prepends the `136`-byte rate `bytepad(encode_string(N) || encode_string(S), 136)` block and `0x04` `cSHAKE` domain suffix rather than collapsing to uncustomized `FIPS 202` `SHAKE256` `0x1F` padding, isolating scalar-field mapping at the sponge customization block from `CT-MERKLE-512-4K-V1` tree commitments, `KMAC256` derivations, `bytes64` key commitments, and `E84` QROM Fiat–Shamir chains).
//! - Typed constructor-params struct `CShake256ScalarHasherConstructorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, with zero production `Default`) and stateless deterministic capability struct `CShake256ScalarHasher` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, holding private construction state with zero production `Default`), constructed exclusively via `CShake256ScalarHasher::new(params: CShake256ScalarHasherConstructorParams) -> CShake256ScalarHasher`, with zero standalone exported production functions beside `CShake256ScalarHasher`.
//! - `IHashToScalarCapability` implementation for `CShake256ScalarHasher` exposing fixed 3-arity methods `algorithm_id(&self, params: AlgorithmIdParams, payload: AlgorithmIdPayload) -> HashToScalarAlgorithmId`, `hash_bytes_to_scalar(&self, params: HashBytesToScalarParams, payload: HashBytesToScalarPayload<'_>) -> HashBytesToScalarReturn`, and `hash_frame_to_scalar(&self, params: HashFrameToScalarParams, payload: HashFrameToScalarPayload<'_>) -> HashFrameToScalarReturn`:
//!   - Injective domain-envelope framing through `encode_domain_tagged_payload` (`DOMAIN_PAYLOAD_MODE_RAW_BYTES` `0x00` for `EncodeDomainTaggedPayload::RawBytes` and `DOMAIN_PAYLOAD_MODE_STRUCTURED_FRAME` `0x01` for `EncodeDomainTaggedPayload::StructuredFrame`), enforcing `MAX_SCALAR_HASH_PAYLOAD_BYTES` (`1_048_576`) and inner `FieldFrameSchema` conformance ahead of `cSHAKE256` sponge absorption or `U512` wide modular reduction.
//!   - `NIST SP 800-185` `cSHAKE256-512` customized sponge hashing (`0x04` `cSHAKE` domain padding via `tiny_keccak::CShake::v256(CSHAKE256_FUNCTION_NAME, CSHAKE256_SCALAR_CUSTOMIZATION)` and `tiny_keccak::Hasher`, distinct from both uncustomized `FIPS 202` `SHAKE256` `0x1F` padding and `Keccak-256` `0x01` padding) over `framed_bytes`, squeezing a `64`-byte (`512`-bit) big-endian wide digest `[u8; CSHAKE256_WIDE_DIGEST_BYTE_LENGTH]`.
//!   - Constant-time `512`-bit unsigned wide modular reduction via `crypto_bigint::U512` (`NonZero<U512>`) reducing the `64`-byte big-endian `cSHAKE256` digest across `[0, 2^512)` modulo the zero-extended `512`-bit big-endian prime order (`[0_u8; SCALAR_FIELD_BYTE_LENGTH]` followed by `params.modulus_id.modulus_be_bytes()`, selecting `BN254_SCALAR_MODULUS_BE` for `ScalarFieldModulusId::Bn254` or `BLS12_381_SCALAR_MODULUS_BE` for `ScalarFieldModulusId::Bls12381`) without digest-dependent branching or numeric `as` casts, projecting the low `32` big-endian remainder bytes (`[u8; SCALAR_FIELD_BYTE_LENGTH]`, guaranteed strictly less than `params.modulus_id.modulus_be_bytes()`) into a validated `ScalarFieldElement` scoped to `params.modulus_id` via `ScalarFieldElement::try_new`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `CShake256ScalarHasherConstructorParamsOverrides` (`#[derive(Default)]`), `build_cshake256_scalar_hasher_constructor_params`, and `build_cshake256_scalar_hasher` (constructing a real `CShake256ScalarHasher` via `CShake256ScalarHasher::new`).
//!   - Conformance and unit tests executing `run_hash_to_scalar_conformance` over `ScalarHashConformanceCheck::ALL` and frozen independent `NIST SP 800-185` `cSHAKE256-512` `ScalarHashKnownAnswerVector` fixtures across `ScalarFieldModulusId::Bn254` and `ScalarFieldModulusId::Bls12381` (covering empty raw payloads, non-empty raw payloads, structured frames, and `512`-bit wide digests exceeding `2^256` and the target prime modulus that undergo non-trivial `U512` wide modular reduction and diverge from both uncustomized `FIPS 202` `SHAKE256` and `Keccak-256`).
//! - External `criterion` microbenchmark target at `src/cshake256_scalar/bench.rs` (`harness = false` `[[bench]]` target with `required-features = ["test-support"]`, never declared via `mod bench;` in `mod.rs`, exercising only the public and `test-support` surface across `ScalarFieldModulusId::Bn254` and `ScalarFieldModulusId::Bls12381` raw-byte and structured-frame `CShake256ScalarHasher` workloads).
//!
//! Branches (`CShake256ScalarHasher::new`):
//! - `BRANCH-HASHER-NEW`: Condition: caller supplies `CShake256ScalarHasherConstructorParams`.
//!   Decision: constructs stateless deterministic `cSHAKE256-512` and constant-time `U512` wide modular-reduction implementation of `IHashToScalarCapability`.
//!   Dependency: none.
//!   Outcome: returns `CShake256ScalarHasher`.
//!
//! Branches (`CShake256ScalarHasher::algorithm_id`):
//! - `BRANCH-ALGORITHM-ID`: Condition: caller queries `IHashToScalarCapability::algorithm_id` with `AlgorithmIdParams` and `AlgorithmIdPayload`.
//!   Decision: reports the closed scalar-hash algorithm identifier for `NIST SP 800-185` `cSHAKE256-512` with `512`-bit wide prime-order modular reduction.
//!   Dependency: none.
//!   Outcome: returns `HashToScalarAlgorithmId::CShake256Wide`.
//!
//! Branches (`CShake256ScalarHasher::hash_bytes_to_scalar`):
//! - `BRANCH-HASH-BYTES-EXCEED-MAX`: Condition: `payload.bytes.len() > MAX_SCALAR_HASH_PAYLOAD_BYTES`.
//!   Decision: `encode_domain_tagged_payload` rejects the oversized raw byte slice under `EncodeDomainTaggedPayload::RawBytes` ahead of outer frame serialization, `cSHAKE256` sponge absorption, or `U512` wide modular reduction.
//!   Dependency: `encode_domain_tagged_payload`.
//!   Outcome: returns `Err(ScalarHashError::PayloadBytesExceedMax { max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES, actual_bytes })` unchanged.
//! - `BRANCH-HASH-BYTES-SUCCESS`: Condition: `payload.bytes.len() <= MAX_SCALAR_HASH_PAYLOAD_BYTES`.
//!   Decision: frames `(DOMAIN_PAYLOAD_MODE_RAW_BYTES, params.domain_tag, payload.bytes)` injectively via `encode_domain_tagged_payload`, squeezes the `64`-byte `cSHAKE256-512` (`0x04`-padded) wide digest over `framed_bytes` via `tiny_keccak::CShake::v256(CSHAKE256_FUNCTION_NAME, CSHAKE256_SCALAR_CUSTOMIZATION)`, reduces the big-endian `512`-bit digest modulo the zero-extended `params.modulus_id.modulus_be_bytes()` in constant time via `crypto_bigint::U512`, and constructs the canonical reduced `ScalarFieldElement` scoped to `params.modulus_id`.
//!   Dependency: `encode_domain_tagged_payload`, `tiny_keccak::CShake::v256`, `tiny_keccak::Hasher`, `ScalarFieldModulusId::modulus_be_bytes`, `crypto_bigint::U512`, `ScalarFieldElement::try_new`.
//!   Outcome: returns `Ok(HashBytesToScalarSuccessReturn { scalar })` in `HashBytesToScalarReturn` carrying the reduced `ScalarFieldElement` with `scalar.modulus_id() == params.modulus_id` and `scalar.as_be_bytes() < &params.modulus_id.modulus_be_bytes()`.
//!
//! Branches (`CShake256ScalarHasher::hash_frame_to_scalar`):
//! - `BRANCH-HASH-FRAME-SCHEMA-REFUSAL`: Condition: `payload.frame` violates `payload.schema` by field-count mismatch, lowest-index `FieldKind` or `ByteLengthBounds` refusal, or schema encoded byte-limit overflow.
//!   Decision: `encode_domain_tagged_payload` refuses the non-conforming `payload.frame` against `payload.schema` under `EncodeDomainTaggedPayload::StructuredFrame` ahead of outer domain-envelope framing, `cSHAKE256` sponge absorption, or `U512` wide modular reduction.
//!   Dependency: `encode_domain_tagged_payload`.
//!   Outcome: returns `Err(ScalarHashError::CanonicalCodec(err))` carrying the `CanonicalCodecError` unchanged.
//! - `BRANCH-HASH-FRAME-EXCEEDS-MAX`: Condition: `payload.frame` conforms to `payload.schema`, and its canonical inner `FieldFrameCodec` serialized byte length exceeds `MAX_SCALAR_HASH_PAYLOAD_BYTES`.
//!   Decision: `encode_domain_tagged_payload` rejects the oversized serialized inner frame under `EncodeDomainTaggedPayload::StructuredFrame` ahead of outer domain-envelope framing, `cSHAKE256` sponge absorption, or `U512` wide modular reduction.
//!   Dependency: `encode_domain_tagged_payload`.
//!   Outcome: returns `Err(ScalarHashError::PayloadBytesExceedMax { max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES, actual_bytes })` unchanged.
//! - `BRANCH-HASH-FRAME-SUCCESS`: Condition: `payload.frame` conforms to `payload.schema` and its canonical inner `FieldFrameCodec` serialized byte length is at most `MAX_SCALAR_HASH_PAYLOAD_BYTES`.
//!   Decision: validates and frames `(DOMAIN_PAYLOAD_MODE_STRUCTURED_FRAME, params.domain_tag, payload.schema, payload.frame)` injectively via `encode_domain_tagged_payload`, squeezes the `64`-byte `cSHAKE256-512` (`0x04`-padded) wide digest over `framed_bytes` via `tiny_keccak::CShake::v256(CSHAKE256_FUNCTION_NAME, CSHAKE256_SCALAR_CUSTOMIZATION)`, reduces the big-endian `512`-bit digest modulo the zero-extended `params.modulus_id.modulus_be_bytes()` in constant time via `crypto_bigint::U512`, and constructs the canonical reduced `ScalarFieldElement` scoped to `params.modulus_id`.
//!   Dependency: `encode_domain_tagged_payload`, `tiny_keccak::CShake::v256`, `tiny_keccak::Hasher`, `ScalarFieldModulusId::modulus_be_bytes`, `crypto_bigint::U512`, `ScalarFieldElement::try_new`.
//!   Outcome: returns `Ok(HashFrameToScalarSuccessReturn { scalar })` in `HashFrameToScalarReturn` carrying the reduced `ScalarFieldElement` with `scalar.modulus_id() == params.modulus_id` and `scalar.as_be_bytes() < &params.modulus_id.modulus_be_bytes()`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_conformance;

use crypto_bigint::{Encoding, NonZero, U512};
use tiny_keccak::{CShake, Hasher};

use crate::scalar_hash_trait::{
    AlgorithmIdParams, AlgorithmIdPayload, EncodeDomainTaggedPayload,
    EncodeDomainTaggedPayloadDeps, EncodeDomainTaggedPayloadParams, HashBytesToScalarParams,
    HashBytesToScalarPayload, HashBytesToScalarReturn, HashBytesToScalarSuccessReturn,
    HashFrameToScalarParams, HashFrameToScalarPayload, HashFrameToScalarReturn,
    HashFrameToScalarSuccessReturn, HashToScalarAlgorithmId, IHashToScalarCapability,
    RawBytesDomainPayload, SCALAR_FIELD_BYTE_LENGTH, ScalarFieldElement,
    ScalarFieldElementConstructorParams, ScalarFieldElementTryNewReturn, ScalarFieldModulusId,
    ScalarHashError, StructuredFrameDomainPayload, encode_domain_tagged_payload,
};

pub use self::interface::{
    CSHAKE256_FUNCTION_NAME, CSHAKE256_SCALAR_CUSTOMIZATION, CSHAKE256_WIDE_DIGEST_BYTE_LENGTH,
    CShake256ScalarHasher, CShake256ScalarHasherConstructorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CShake256ScalarHasherConstructorParamsOverrides, build_cshake256_scalar_hasher,
    build_cshake256_scalar_hasher_constructor_params,
};

impl CShake256ScalarHasher {
    /// Constructs a stateless deterministic `NIST SP 800-185` `cSHAKE256-512` and constant-time `U512` wide
    /// modular-reduction implementation of [`IHashToScalarCapability`].
    #[must_use]
    pub const fn new(_params: CShake256ScalarHasherConstructorParams) -> Self {
        Self { _private: () }
    }
}

fn reduce_framed_bytes_cshake256_wide(
    modulus_id: ScalarFieldModulusId,
    framed_bytes: &[u8],
) -> ScalarFieldElementTryNewReturn {
    let mut cshake = CShake::v256(CSHAKE256_FUNCTION_NAME, CSHAKE256_SCALAR_CUSTOMIZATION);
    cshake.update(framed_bytes);
    let mut wide_digest = [0_u8; CSHAKE256_WIDE_DIGEST_BYTE_LENGTH];
    cshake.finalize(&mut wide_digest);

    let mut modulus_be_64 = [0_u8; CSHAKE256_WIDE_DIGEST_BYTE_LENGTH];
    if let Some((_, low_modulus_chunk)) =
        modulus_be_64.split_last_chunk_mut::<SCALAR_FIELD_BYTE_LENGTH>()
    {
        *low_modulus_chunk = modulus_id.modulus_be_bytes();
    }

    let digest_u512 = U512::from_be_bytes(wide_digest.into());
    let modulus_u512 = U512::from_be_bytes(modulus_be_64.into());
    let Some(nonzero_modulus) = NonZero::new(modulus_u512).into_option() else {
        return Err(ScalarHashError::ScalarBytesNotReduced { modulus_id });
    };
    let remainder_u512 = digest_u512.rem(&nonzero_modulus);
    let remainder_be_64 = remainder_u512.to_be_bytes();
    let Some((_, &canonical_be_bytes)) =
        remainder_be_64.split_last_chunk::<SCALAR_FIELD_BYTE_LENGTH>()
    else {
        return Err(ScalarHashError::ScalarBytesNotReduced { modulus_id });
    };

    ScalarFieldElement::try_new(ScalarFieldElementConstructorParams {
        modulus_id,
        canonical_be_bytes,
    })
}

impl IHashToScalarCapability for CShake256ScalarHasher {
    fn algorithm_id(
        &self,
        _params: AlgorithmIdParams,
        _payload: AlgorithmIdPayload,
    ) -> HashToScalarAlgorithmId {
        HashToScalarAlgorithmId::CShake256Wide
    }

    fn hash_bytes_to_scalar(
        &self,
        params: HashBytesToScalarParams,
        payload: HashBytesToScalarPayload<'_>,
    ) -> HashBytesToScalarReturn {
        let framed = encode_domain_tagged_payload(
            &EncodeDomainTaggedPayloadDeps,
            EncodeDomainTaggedPayloadParams {
                domain_tag: params.domain_tag,
            },
            EncodeDomainTaggedPayload::RawBytes(RawBytesDomainPayload {
                bytes: payload.bytes,
            }),
        )?;
        let scalar = reduce_framed_bytes_cshake256_wide(params.modulus_id, &framed.framed_bytes)?;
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
        let scalar = reduce_framed_bytes_cshake256_wide(params.modulus_id, &framed.framed_bytes)?;
        Ok(HashFrameToScalarSuccessReturn { scalar })
    }
}
