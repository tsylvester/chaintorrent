//! `keccak256` domain-tagged scalar-field mapping algebraic capability implementation with constant-time `U256`
//! modular reduction over [`canonical_codec::field_frame`] and [`crate::scalar_hash_trait`].
//!
//! This folder sits in the upstream algebraic-capability package `hash-to-scalar-capability` with zero
//! `pairing-capability` and zero `alloy` dependencies, operating strictly over owned value types below
//! pairing-protocol capabilities and classical `Base` pairing concrete packages (never as a bounded product-transform
//! family, and never computing protocol-wide `bytes64` non-scalar digests). Domain-tagged raw byte slices and
//! schema-validated `FieldFrame` payloads map deterministically into the prime-order scalar field explicitly named by
//! `params.modulus_id` (`ScalarFieldModulusId::Bn254` or `ScalarFieldModulusId::Bls12381`) rather than an ambient
//! pairing, and raw `ScalarFieldElement` or `ScalarHashDomainTag` values never cross family boundaries outside an
//! owning product wrapper's private canonical encoding.
//!
//! Requirements:
//! - `CR-08`
//! - `CR-10`
//! - `CR-11`
//! - `E93`
//!
//! Architectural surface and owned types:
//! - Typed constructor-params struct `Keccak256ScalarHasherConstructorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`,
//!   `Eq`) and stateless deterministic capability struct `Keccak256ScalarHasher` (`Clone`, `Copy`, `Debug`,
//!   `PartialEq`, `Eq`, `Send + Sync + 'static`, holding private construction state with zero production `Default`),
//!   constructed exclusively via
//!   `Keccak256ScalarHasher::new(params: Keccak256ScalarHasherConstructorParams) -> Keccak256ScalarHasher`, with zero
//!   standalone exported production functions beside `Keccak256ScalarHasher`.
//! - `IHashToScalarCapability` implementation for `Keccak256ScalarHasher` exposing fixed 3-arity methods
//!   `algorithm_id(&self, params: AlgorithmIdParams, payload: AlgorithmIdPayload) -> HashToScalarAlgorithmId`
//!   (returning `HashToScalarAlgorithmId::Keccak256`),
//!   `hash_bytes_to_scalar(&self, params: HashBytesToScalarParams, payload: HashBytesToScalarPayload<'_>) -> HashBytesToScalarReturn`
//!   (`Result<HashBytesToScalarSuccessReturn, ScalarHashError>` from [`crate::scalar_hash_trait`]), and
//!   `hash_frame_to_scalar(&self, params: HashFrameToScalarParams, payload: HashFrameToScalarPayload<'_>) -> HashFrameToScalarReturn`
//!   (`Result<HashFrameToScalarSuccessReturn, ScalarHashError>` from [`crate::scalar_hash_trait`]):
//!   - Injective domain-envelope framing through `encode_domain_tagged_payload` (`DOMAIN_PAYLOAD_MODE_RAW_BYTES`
//!     `0x00` for `EncodeDomainTaggedPayload::RawBytes` and `DOMAIN_PAYLOAD_MODE_STRUCTURED_FRAME` `0x01` for
//!     `EncodeDomainTaggedPayload::StructuredFrame`), enforcing `MAX_SCALAR_HASH_PAYLOAD_BYTES` (`1_048_576`) and
//!     inner `FieldFrameSchema` conformance ahead of sponge absorption or modular reduction.
//!   - Original Ethereum `Keccak-256` sponge hashing (`0x01` Keccak domain padding via `tiny_keccak::Keccak::v256()`
//!     and `tiny_keccak::Hasher`, distinct from `FIPS 202` `SHA3-256` `0x06` padding) over `framed_bytes`, producing a
//!     `32`-byte big-endian digest `[u8; SCALAR_FIELD_BYTE_LENGTH]`.
//!   - Constant-time `256`-bit unsigned modular reduction via `crypto_bigint::U256` (`NonZero<U256>`) reducing the
//!     big-endian `Keccak-256` digest modulo `params.modulus_id.modulus_be_bytes()` (`BN254_SCALAR_MODULUS_BE` or
//!     `BLS12_381_SCALAR_MODULUS_BE`) across the entire `[0, 2^256)` range without digest-dependent branching
//!     (reducing multi-multiple digests equal to or exceeding the prime order into `[0, r)`), wrapped into a validated
//!     `ScalarFieldElement` scoped to `params.modulus_id` via `ScalarFieldElement::try_new`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object
//!   `Keccak256ScalarHasherConstructorParamsOverrides` (`#[derive(Default)]`),
//!   `build_keccak256_scalar_hasher_constructor_params`, and `build_keccak256_scalar_hasher` (constructing a real
//!   `Keccak256ScalarHasher` via `Keccak256ScalarHasher::new`), with conformance tests executing
//!   `run_hash_to_scalar_conformance` over `ScalarHashConformanceCheck::ALL` and frozen independent `Keccak-256`
//!   `ScalarHashKnownAnswerVector` fixtures across `ScalarFieldModulusId::Bn254` and `ScalarFieldModulusId::Bls12381`
//!   (covering empty raw payloads, non-empty raw payloads, structured frames, and `256`-bit digests exceeding the
//!   prime modulus that undergo non-trivial modular reduction and diverge from `FIPS 202` `SHA3-256`).
//! - External `criterion` microbenchmark target at `src/keccak256_scalar/bench.rs` (`harness = false` `[[bench]]`
//!   target, never declared via `mod bench;` in `mod.rs`, exercising only the public and `test-support` surface across
//!   `ScalarFieldModulusId::Bn254` and `ScalarFieldModulusId::Bls12381` raw-byte and structured-frame
//!   `Keccak256ScalarHasher` workloads).
//!
//! Branches (`Keccak256ScalarHasher::new`):
//! - `BRANCH-HASHER-NEW`: Condition: caller supplies `Keccak256ScalarHasherConstructorParams`.
//!   Decision: constructs stateless deterministic `Keccak-256` and constant-time `U256` modular-reduction
//!   implementation of `IHashToScalarCapability`.
//!   Dependency: none.
//!   Outcome: returns `Keccak256ScalarHasher`.
//!
//! Branches (`Keccak256ScalarHasher::algorithm_id`):
//! - `BRANCH-ALGORITHM-ID`: Condition: caller queries `IHashToScalarCapability::algorithm_id` with
//!   `AlgorithmIdParams` and `AlgorithmIdPayload`.
//!   Decision: reports the closed scalar-hash algorithm identifier for `Keccak-256` with prime-order modular
//!   reduction.
//!   Dependency: none.
//!   Outcome: returns `HashToScalarAlgorithmId::Keccak256`.
//!
//! Branches (`Keccak256ScalarHasher::hash_bytes_to_scalar`):
//! - `BRANCH-HASH-BYTES-EXCEED-MAX`: Condition: `payload.bytes.len() > MAX_SCALAR_HASH_PAYLOAD_BYTES`.
//!   Decision: `encode_domain_tagged_payload` rejects the oversized raw byte slice under
//!   `EncodeDomainTaggedPayload::RawBytes` ahead of outer frame serialization, `Keccak-256` sponge absorption, or
//!   `U256` modular reduction.
//!   Dependency: `encode_domain_tagged_payload`.
//!   Outcome: returns
//!   `Err(ScalarHashError::PayloadBytesExceedMax { max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES, actual_bytes })`
//!   unchanged.
//! - `BRANCH-HASH-BYTES-SUCCESS`: Condition: `payload.bytes.len() <= MAX_SCALAR_HASH_PAYLOAD_BYTES`.
//!   Decision: frames `(DOMAIN_PAYLOAD_MODE_RAW_BYTES, params.domain_tag, payload.bytes)` injectively via
//!   `encode_domain_tagged_payload`, computes the `32`-byte `Keccak-256` (`0x01`-padded) digest over `framed_bytes`
//!   via `tiny_keccak::Keccak::v256()`, reduces the big-endian `256`-bit digest modulo
//!   `params.modulus_id.modulus_be_bytes()` in constant time via `crypto_bigint::U256`, and constructs the canonical
//!   reduced `ScalarFieldElement` scoped to `params.modulus_id` (`ScalarFieldModulusId::Bn254` or
//!   `ScalarFieldModulusId::Bls12381`).
//!   Dependency: `encode_domain_tagged_payload`, `tiny_keccak::Keccak::v256`, `tiny_keccak::Hasher`,
//!   `ScalarFieldModulusId::modulus_be_bytes`, `crypto_bigint::U256`, `ScalarFieldElement::try_new`.
//!   Outcome: returns `Ok(HashBytesToScalarSuccessReturn { scalar })` carrying the reduced `ScalarFieldElement` with
//!   `scalar.modulus_id() == params.modulus_id` and `scalar.as_be_bytes() < &params.modulus_id.modulus_be_bytes()`.
//!
//! Branches (`Keccak256ScalarHasher::hash_frame_to_scalar`):
//! - `BRANCH-HASH-FRAME-SCHEMA-REFUSAL`: Condition: `payload.frame` violates `payload.schema` by field-count
//!   mismatch, lowest-index `FieldKind` or `ByteLengthBounds` refusal, or schema encoded byte-limit overflow.
//!   Decision: `encode_domain_tagged_payload` refuses the non-conforming `payload.frame` against `payload.schema`
//!   under `EncodeDomainTaggedPayload::StructuredFrame` ahead of outer domain-envelope framing, `Keccak-256` sponge
//!   absorption, or `U256` modular reduction.
//!   Dependency: `encode_domain_tagged_payload`.
//!   Outcome: returns `Err(ScalarHashError::CanonicalCodec(err))` carrying the `CanonicalCodecError` unchanged.
//! - `BRANCH-HASH-FRAME-EXCEEDS-MAX`: Condition: `payload.frame` conforms to `payload.schema`, and its canonical
//!   inner `FieldFrameCodec` serialized byte length exceeds `MAX_SCALAR_HASH_PAYLOAD_BYTES`.
//!   Decision: `encode_domain_tagged_payload` rejects the oversized serialized inner frame under
//!   `EncodeDomainTaggedPayload::StructuredFrame` ahead of outer domain-envelope framing, `Keccak-256` sponge
//!   absorption, or `U256` modular reduction.
//!   Dependency: `encode_domain_tagged_payload`.
//!   Outcome: returns
//!   `Err(ScalarHashError::PayloadBytesExceedMax { max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES, actual_bytes })`
//!   unchanged.
//! - `BRANCH-HASH-FRAME-SUCCESS`: Condition: `payload.frame` conforms to `payload.schema` and its canonical inner
//!   `FieldFrameCodec` serialized byte length is at most `MAX_SCALAR_HASH_PAYLOAD_BYTES`.
//!   Decision: validates and frames
//!   `(DOMAIN_PAYLOAD_MODE_STRUCTURED_FRAME, params.domain_tag, payload.schema, payload.frame)` injectively via
//!   `encode_domain_tagged_payload`, computes the `32`-byte `Keccak-256` (`0x01`-padded) digest over `framed_bytes`
//!   via `tiny_keccak::Keccak::v256()`, reduces the big-endian `256`-bit digest modulo
//!   `params.modulus_id.modulus_be_bytes()` in constant time via `crypto_bigint::U256`, and constructs the canonical
//!   reduced `ScalarFieldElement` scoped to `params.modulus_id` (`ScalarFieldModulusId::Bn254` or
//!   `ScalarFieldModulusId::Bls12381`).
//!   Dependency: `encode_domain_tagged_payload`, `tiny_keccak::Keccak::v256`, `tiny_keccak::Hasher`,
//!   `ScalarFieldModulusId::modulus_be_bytes`, `crypto_bigint::U256`, `ScalarFieldElement::try_new`.
//!   Outcome: returns `Ok(HashFrameToScalarSuccessReturn { scalar })` carrying the reduced `ScalarFieldElement` with
//!   `scalar.modulus_id() == params.modulus_id` and `scalar.as_be_bytes() < &params.modulus_id.modulus_be_bytes()`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_refusals_and_conformance;

use crypto_bigint::{NonZero, U256};
use tiny_keccak::{Hasher, Keccak};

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

pub use self::interface::{Keccak256ScalarHasher, Keccak256ScalarHasherConstructorParams};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Keccak256ScalarHasherConstructorParamsOverrides, build_keccak256_scalar_hasher,
    build_keccak256_scalar_hasher_constructor_params,
};

impl Keccak256ScalarHasher {
    /// Constructs a stateless deterministic `Keccak-256` and constant-time `U256` modular-reduction implementation of
    /// [`IHashToScalarCapability`].
    #[must_use]
    pub const fn new(_params: Keccak256ScalarHasherConstructorParams) -> Self {
        Self { _private: () }
    }
}

fn keccak256_digest(framed_bytes: &[u8]) -> [u8; SCALAR_FIELD_BYTE_LENGTH] {
    let mut keccak = Keccak::v256();
    keccak.update(framed_bytes);
    let mut digest_be = [0_u8; SCALAR_FIELD_BYTE_LENGTH];
    keccak.finalize(&mut digest_be);
    digest_be
}

fn hash_framed_bytes_to_scalar(
    modulus_id: ScalarFieldModulusId,
    framed_bytes: &[u8],
) -> ScalarFieldElementTryNewReturn {
    let digest_be = keccak256_digest(framed_bytes);
    let modulus_be = modulus_id.modulus_be_bytes();
    let digest_u256 = U256::from_be_slice(&digest_be);
    let modulus_u256 = U256::from_be_slice(&modulus_be);
    let Some(nonzero_modulus) = Option::<NonZero<U256>>::from(NonZero::new(modulus_u256)) else {
        return Err(ScalarHashError::ScalarBytesNotReduced { modulus_id });
    };
    let reduced_u256 = digest_u256.rem(&nonzero_modulus);
    let canonical_be_bytes = <[u8; SCALAR_FIELD_BYTE_LENGTH]>::from(reduced_u256.to_be_bytes());
    ScalarFieldElement::try_new(ScalarFieldElementConstructorParams {
        modulus_id,
        canonical_be_bytes,
    })
}

impl IHashToScalarCapability for Keccak256ScalarHasher {
    fn algorithm_id(
        &self,
        _params: AlgorithmIdParams,
        _payload: AlgorithmIdPayload,
    ) -> HashToScalarAlgorithmId {
        HashToScalarAlgorithmId::Keccak256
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
        let scalar = hash_framed_bytes_to_scalar(params.modulus_id, &framed.framed_bytes)?;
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
        let scalar = hash_framed_bytes_to_scalar(params.modulus_id, &framed.framed_bytes)?;
        Ok(HashFrameToScalarSuccessReturn { scalar })
    }
}
