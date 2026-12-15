//! Generic domain-tagged scalar-field mapping algebraic capability surface over [`canonical_codec::field_frame`].
//!
//! This folder sits in the upstream algebraic-capability package `hash-to-scalar-capability` with zero
//! `pairing-capability` dependency and operates strictly over owned value types below pairing-protocol capabilities
//! and concrete and adapter packages (never as a bounded product-transform family). Target scalar fields are selected explicitly
//! through `params`-named modulus identifiers rather than an ambient pairing, and raw `ScalarFieldElement` or
//! `ScalarHashDomainTag` values never cross family boundaries outside an owning product wrapper's private canonical
//! encoding.
//!
//! Requirements:
//! - `CR-08`
//! - `CR-10`
//!
//! Architectural surface and owned types:
//! - Bounds, mode-tag, and prime-modulus constants:
//!   - Width and prime-modulus constants: `SCALAR_FIELD_BYTE_LENGTH` (`32`), `BN254_SCALAR_MODULUS_BE` (`0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001`), and `BLS12_381_SCALAR_MODULUS_BE` (`0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001`).
//!   - Bounds constants: `MAX_SCALAR_HASH_DOMAIN_TAG_BYTES` (`128`, bounding domain-separation label allocation while accommodating hierarchical protocol, suite, and transcript-role tags) and `MAX_SCALAR_HASH_PAYLOAD_BYTES` (`1_048_576`, bounding pre-hash payload and serialized inner-frame allocation strictly below the `2_097_152`-byte `MAX_FIELD_FRAME_BYTES` ceiling of [`canonical_codec::field_frame`] so outer three-slot domain-envelope `FieldFrame` serialization never overflows the canonical frame byte limit).
//!   - Domain-envelope mode discriminants: `DOMAIN_PAYLOAD_MODE_RAW_BYTES` (`0x00`) and `DOMAIN_PAYLOAD_MODE_STRUCTURED_FRAME` (`0x01`), partitioning the outer domain-envelope preimage space between uninterpreted raw byte slices and `FieldFrameCodec`-serialized structured frames so raw bytes identical to an encoded `FieldFrame` never collide under the same `ScalarHashDomainTag`.
//! - Closed target scalar-field modulus identifier `ScalarFieldModulusId` (`Bn254`, `Bls12381`; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) with `ScalarFieldModulusId::ALL`, total canonical spelling `ScalarFieldModulusId::name(self) -> &'static str` (`"bn254_scalar_field"`, `"bls12_381_scalar_field"`), boundary text admission `ScalarFieldModulusId::try_from_name(name: &str) -> ScalarFieldModulusIdTryFromNameReturn` (delegated by `TryFrom<&str> for ScalarFieldModulusId`), canonical big-endian prime-order projection `ScalarFieldModulusId::modulus_be_bytes(self) -> [u8; SCALAR_FIELD_BYTE_LENGTH]`, and bit-width projection `ScalarFieldModulusId::modulus_bit_length(self) -> u16` (`254`, `255`).
//! - Closed scalar-hash algorithm identifier `HashToScalarAlgorithmId` (`Keccak256` for `Keccak-256` modular reduction and `CShake256Wide` for `Chain_PQ` `Alternative D` `cSHAKE256-512` `512`-bit wide modular reduction; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) with `HashToScalarAlgorithmId::ALL`, total canonical spelling `HashToScalarAlgorithmId::name(self) -> &'static str` (`"keccak256_mod_order"`, `"cshake256_wide_mod_order"`), non-zero wire tag `HashToScalarAlgorithmId::wire_code(self) -> u8` (`0x01`, `0x02`), boundary text admission `HashToScalarAlgorithmId::try_from_name(name: &str) -> HashToScalarAlgorithmIdTryFromNameReturn` (delegated by `TryFrom<&str> for HashToScalarAlgorithmId`), and wire-tag admission `HashToScalarAlgorithmId::try_from_wire_code(wire_code: u8) -> HashToScalarAlgorithmIdTryFromWireCodeReturn` (delegated by `TryFrom<u8> for HashToScalarAlgorithmId`).
//! - Validated domain-separation tag value object `ScalarHashDomainTag` (private `tag`, constructed exclusively via `ScalarHashDomainTag::try_new(params: ScalarHashDomainTagConstructorParams) -> ScalarHashDomainTagTryNewReturn`, enforcing byte length in `1..=MAX_SCALAR_HASH_DOMAIN_TAG_BYTES` and visible printable ASCII bytes `0x21..=0x7E` — excluding control characters, NUL, ASCII space `0x20`, DEL `0x7F`, and non-ASCII bytes so domain-separation labels carry a single byte-exact, visually unambiguous representation across configuration boundaries, audit logs, and cross-language test vectors without whitespace or Unicode-normalization ambiguity — with lowest-index invalid-byte refusal, exposing `as_str(&self) -> &str`, `as_bytes(&self) -> &[u8]`, and `byte_len(&self) -> usize`).
//! - Validated canonical scalar value object `ScalarFieldElement` (private `modulus_id` and `canonical_be_bytes`, constructed exclusively via `ScalarFieldElement::try_new(params: ScalarFieldElementConstructorParams) -> ScalarFieldElementTryNewReturn`, enforcing strict unsigned big-endian reduction `canonical_be_bytes < modulus_id.modulus_be_bytes()`, exposing `modulus_id(&self) -> ScalarFieldModulusId`, `as_be_bytes(&self) -> &[u8; SCALAR_FIELD_BYTE_LENGTH]`, and `is_zero(&self) -> bool`).
//! - Standalone four-slot injective domain-framing encoder `encode_domain_tagged_payload(deps: &EncodeDomainTaggedPayloadDeps, params: EncodeDomainTaggedPayloadParams, payload: EncodeDomainTaggedPayload<'_>) -> EncodeDomainTaggedPayloadReturn` (`EncodeDomainTaggedPayloadFn`) over `EncodeDomainTaggedPayload<'a>` (`RawBytes(RawBytesDomainPayload<'a>)`, `StructuredFrame(StructuredFrameDomainPayload<'a>)`), serializing `[FieldValue::Uint8(mode_tag), FieldValue::Bytes(domain_tag), FieldValue::Bytes(inner_bytes)]` deterministically through `FieldFrameCodec`.
//! - Algebraic-capability trait `IHashToScalarCapability: Send + Sync` exposing fixed 3-arity methods:
//!   - `algorithm_id(&self, params: AlgorithmIdParams, payload: AlgorithmIdPayload) -> HashToScalarAlgorithmId` over fieldless `AlgorithmIdParams` and `AlgorithmIdPayload`.
//!   - `hash_bytes_to_scalar(&self, params: HashBytesToScalarParams, payload: HashBytesToScalarPayload<'_>) -> HashBytesToScalarReturn` over `HashBytesToScalarParams { modulus_id: ScalarFieldModulusId, domain_tag: ScalarHashDomainTag }` and `HashBytesToScalarPayload<'a> { bytes: &'a [u8] }`, returning `HashBytesToScalarReturn = Result<HashBytesToScalarSuccessReturn, ScalarHashError>` (`HashBytesToScalarSuccessReturn { scalar: ScalarFieldElement }`).
//!   - `hash_frame_to_scalar(&self, params: HashFrameToScalarParams, payload: HashFrameToScalarPayload<'_>) -> HashFrameToScalarReturn` over `HashFrameToScalarParams { modulus_id: ScalarFieldModulusId, domain_tag: ScalarHashDomainTag }` and `HashFrameToScalarPayload<'a> { schema: &'a FieldFrameSchema, frame: &'a FieldFrame }`, returning `HashFrameToScalarReturn = Result<HashFrameToScalarSuccessReturn, ScalarHashError>` (`HashFrameToScalarSuccessReturn { scalar: ScalarFieldElement }`).
//! - Uniquely owned thread-safe error `ScalarHashError` (`Send + Sync + 'static`, `Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `Error`, capturing structural indices, byte counts, wire tags, typed identifiers, and callee `CanonicalCodecError` with zero raw payload or scalar bytes): `UnknownModulusName`, `UnknownAlgorithmName`, `UnknownAlgorithmWireCode`, `DomainTagLengthOutOfBounds`, `DomainTagInvalidAsciiByte`, `ScalarBytesNotReduced`, `PayloadBytesExceedMax`, and `CanonicalCodec(CanonicalCodecError)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders across all constructor-params, four-slot, trait-method, and conformance structs (handing borrowed slices, borrowed frames/schemas, and generic capability instances as leading parameters ahead of `overrides`, and constructing real `ScalarHashDomainTag` and `ScalarFieldElement` instances via `try_new`), plus `mock_encode_domain_tagged_payload`.
//!   - `proptest` multi-sample boundary/interior generators `arb_scalar_hash_domain_tag` and `arb_scalar_field_element`.
//!   - Reusable four-slot capability conformance runner `run_hash_to_scalar_conformance` with persisted regression replay and known-answer vector parity (`ScalarHashConformanceReturn = Result<ScalarHashConformanceSuccessReturn, ScalarHashConformanceError>`), four-slot conformance types `ScalarHashConformanceDeps<H>`, `ScalarHashConformanceParams`, `ScalarHashConformancePayload`, `ScalarHashConformanceRegressionCase`, and `ScalarHashKnownAnswerVector`, closed check identifier `ScalarHashConformanceCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL`, `name`), and their `Overrides` and `build_*` builders.
//!
//! Branches (`ScalarFieldModulusId::name`):
//! - `BRANCH-MODULUS-ID-NAME`: Condition: any `ScalarFieldModulusId` variant is queried for its canonical identifier spelling.
//!   Decision: exhaustive match maps each closed `ScalarFieldModulusId` variant to its unique static lowercase ASCII spelling.
//!   Dependency: none.
//!   Outcome: returns `"bn254_scalar_field"` or `"bls12_381_scalar_field"`.
//!
//! Branches (`ScalarFieldModulusId::try_from_name`):
//! - `BRANCH-MODULUS-ID-ADMIT-KNOWN`: Condition: boundary `name` equals one of the closed spellings in `ScalarFieldModulusId::ALL`.
//!   Decision: total spelling comparison matches the unique `ScalarFieldModulusId` variant owning that spelling.
//!   Dependency: `ScalarFieldModulusId::name`.
//!   Outcome: returns `Ok(ScalarFieldModulusId)` for the matched spelling.
//! - `BRANCH-MODULUS-ID-ADMIT-UNKNOWN`: Condition: boundary `name` matches no spelling in `ScalarFieldModulusId::ALL`.
//!   Decision: spelling comparison exhausts all `ScalarFieldModulusId::ALL` variants without match.
//!   Dependency: `ScalarFieldModulusId::name`.
//!   Outcome: returns `Err(ScalarHashError::UnknownModulusName { unrecognized_name })`.
//!
//! Branches (`ScalarFieldModulusId::modulus_be_bytes`):
//! - `BRANCH-MODULUS-ID-BE-BYTES`: Condition: any `ScalarFieldModulusId` variant is queried for its canonical `32`-byte big-endian prime group order.
//!   Decision: exhaustive match maps `Bn254` to `BN254_SCALAR_MODULUS_BE` and `Bls12381` to `BLS12_381_SCALAR_MODULUS_BE`.
//!   Dependency: none.
//!   Outcome: returns the matching `[u8; SCALAR_FIELD_BYTE_LENGTH]` prime modulus constant.
//!
//! Branches (`ScalarFieldModulusId::modulus_bit_length`):
//! - `BRANCH-MODULUS-ID-BIT-LENGTH`: Condition: any `ScalarFieldModulusId` variant is queried for its exact prime-order bit length.
//!   Decision: exhaustive match maps `Bn254` to `254` and `Bls12381` to `255`.
//!   Dependency: none.
//!   Outcome: returns `254_u16` or `255_u16`.
//!
//! Branches (`HashToScalarAlgorithmId::name`):
//! - `BRANCH-ALGORITHM-ID-NAME`: Condition: any `HashToScalarAlgorithmId` variant is queried for its canonical identifier spelling.
//!   Decision: exhaustive match maps `Keccak256` to `"keccak256_mod_order"` and `CShake256Wide` to `"cshake256_wide_mod_order"`.
//!   Dependency: none.
//!   Outcome: returns `"keccak256_mod_order"` or `"cshake256_wide_mod_order"`.
//!
//! Branches (`HashToScalarAlgorithmId::wire_code`):
//! - `BRANCH-ALGORITHM-ID-WIRE-CODE`: Condition: any `HashToScalarAlgorithmId` variant is queried for its non-zero `uint8` wire tag.
//!   Decision: exhaustive match maps `Keccak256` to `0x01` and `CShake256Wide` to `0x02`.
//!   Dependency: none.
//!   Outcome: returns `0x01_u8` or `0x02_u8`.
//!
//! Branches (`HashToScalarAlgorithmId::try_from_name`):
//! - `BRANCH-ALGORITHM-ID-ADMIT-KNOWN-NAME`: Condition: boundary `name` equals one of the closed spellings in `HashToScalarAlgorithmId::ALL`.
//!   Decision: total spelling comparison matches the unique `HashToScalarAlgorithmId` variant owning that spelling.
//!   Dependency: `HashToScalarAlgorithmId::name`.
//!   Outcome: returns `Ok(HashToScalarAlgorithmId)` for the matched spelling.
//! - `BRANCH-ALGORITHM-ID-ADMIT-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in `HashToScalarAlgorithmId::ALL`.
//!   Decision: spelling comparison exhausts all `HashToScalarAlgorithmId::ALL` variants without match.
//!   Dependency: `HashToScalarAlgorithmId::name`.
//!   Outcome: returns `Err(ScalarHashError::UnknownAlgorithmName { unrecognized_name })`.
//!
//! Branches (`HashToScalarAlgorithmId::try_from_wire_code`):
//! - `BRANCH-ALGORITHM-ID-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the `wire_code()` of a variant in `HashToScalarAlgorithmId::ALL`.
//!   Decision: total wire-tag comparison matches the unique `HashToScalarAlgorithmId` variant owning `wire_code`.
//!   Dependency: `HashToScalarAlgorithmId::wire_code`.
//!   Outcome: returns `Ok(HashToScalarAlgorithmId)` for the matched wire tag.
//! - `BRANCH-ALGORITHM-ID-ADMIT-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no `wire_code()` in `HashToScalarAlgorithmId::ALL` (including unpopulated `0x00`).
//!   Decision: wire-tag comparison exhausts all `HashToScalarAlgorithmId::ALL` variants without match.
//!   Dependency: `HashToScalarAlgorithmId::wire_code`.
//!   Outcome: returns `Err(ScalarHashError::UnknownAlgorithmWireCode { wire_code })`.
//!
//! Branches (`ScalarHashDomainTag::try_new`):
//! - `BRANCH-DOMAIN-TAG-LENGTH-OUT-OF-BOUNDS`: Condition: `params.tag.is_empty()` or `params.tag.len() > MAX_SCALAR_HASH_DOMAIN_TAG_BYTES`.
//!   Decision: domain-tag byte-length guard rejects lengths outside `1..=MAX_SCALAR_HASH_DOMAIN_TAG_BYTES` ahead of per-index ASCII checks.
//!   Dependency: none.
//!   Outcome: returns `Err(ScalarHashError::DomainTagLengthOutOfBounds { min_bytes: 1, max_bytes: MAX_SCALAR_HASH_DOMAIN_TAG_BYTES, actual_bytes })`.
//! - `BRANCH-DOMAIN-TAG-LOWEST-INDEX-INVALID-ASCII`: Condition: `params.tag.len()` lies within `1..=MAX_SCALAR_HASH_DOMAIN_TAG_BYTES`, and at least one byte in `params.tag.as_bytes()` lies outside visible printable ASCII `0x21..=0x7E`.
//!   Decision: ascending byte scan across `0..params.tag.len()` halts at the lowest offending `index` whose `invalid_byte` lies outside `0x21..=0x7E`.
//!   Dependency: none.
//!   Outcome: returns `Err(ScalarHashError::DomainTagInvalidAsciiByte { index, invalid_byte })` naming that lowest `index`.
//! - `BRANCH-DOMAIN-TAG-VALID`: Condition: `params.tag.len()` lies within `1..=MAX_SCALAR_HASH_DOMAIN_TAG_BYTES` and every byte in `params.tag.as_bytes()` lies within `0x21..=0x7E`.
//!   Decision: byte-length and ascending per-index visible-ASCII guards succeed.
//!   Dependency: none.
//!   Outcome: returns `Ok(ScalarHashDomainTag)` preserving `tag`.
//!
//! Branches (`ScalarFieldElement::try_new`):
//! - `BRANCH-SCALAR-ELEMENT-NOT-REDUCED`: Condition: `params.canonical_be_bytes >= params.modulus_id.modulus_be_bytes()` in unsigned big-endian `32`-byte order.
//!   Decision: canonical modulus comparison rejects unreduced `32`-byte representations equal to or exceeding `params.modulus_id.modulus_be_bytes()`.
//!   Dependency: `ScalarFieldModulusId::modulus_be_bytes`.
//!   Outcome: returns `Err(ScalarHashError::ScalarBytesNotReduced { modulus_id })`.
//! - `BRANCH-SCALAR-ELEMENT-VALID`: Condition: `params.canonical_be_bytes < params.modulus_id.modulus_be_bytes()` in unsigned big-endian `32`-byte order.
//!   Decision: canonical modulus comparison admits the reduced `[0, r)` scalar representation for `params.modulus_id`.
//!   Dependency: `ScalarFieldModulusId::modulus_be_bytes`.
//!   Outcome: returns `Ok(ScalarFieldElement)` preserving `modulus_id` and `canonical_be_bytes`.
//!
//! Branches (`ScalarFieldElement::is_zero`):
//! - `BRANCH-SCALAR-ELEMENT-ZERO`: Condition: `self.canonical_be_bytes == [0_u8; SCALAR_FIELD_BYTE_LENGTH]`.
//!   Decision: fixed-width byte comparison identifies the additive identity element of the `self.modulus_id` scalar field.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-SCALAR-ELEMENT-NONZERO`: Condition: at least one byte of `self.canonical_be_bytes` is non-zero.
//!   Decision: fixed-width byte comparison identifies a non-zero element of the `self.modulus_id` scalar field.
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`encode_domain_tagged_payload`):
//! - `BRANCH-ENCODE-RAW-BYTES-EXCEED-MAX`: Condition: `payload` is `EncodeDomainTaggedPayload::RawBytes(raw)` with `raw.bytes.len() > MAX_SCALAR_HASH_PAYLOAD_BYTES`.
//!   Decision: raw payload byte-ceiling guard rejects oversized byte slice ahead of outer frame construction or serialization.
//!   Dependency: none.
//!   Outcome: returns `Err(ScalarHashError::PayloadBytesExceedMax { max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES, actual_bytes })`.
//! - `BRANCH-ENCODE-RAW-BYTES-SUCCESS`: Condition: `payload` is `EncodeDomainTaggedPayload::RawBytes(raw)` with `raw.bytes.len() <= MAX_SCALAR_HASH_PAYLOAD_BYTES`.
//!   Decision: constructs the outer three-slot `FieldFrame` `[FieldValue::Uint8(DOMAIN_PAYLOAD_MODE_RAW_BYTES), FieldValue::Bytes(params.domain_tag), FieldValue::Bytes(raw.bytes)]` and serializes it deterministically under the outer domain-envelope `FieldFrameSchema`.
//!   Dependency: `FieldFrameSchema::try_new`, `FieldFrame::try_new`, `FieldFrameCodec::new`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Ok(EncodeDomainTaggedPayloadSuccessReturn { framed_bytes })`.
//! - `BRANCH-ENCODE-STRUCTURED-FRAME-SCHEMA-REFUSAL`: Condition: `payload` is `EncodeDomainTaggedPayload::StructuredFrame(structured)`, and `structured.frame` violates `structured.schema` by field-count mismatch, lowest-index `FieldKind` or `ByteLengthBounds` refusal, or encoded byte-limit overflow.
//!   Decision: inner `FieldFrameCodec::encode_frame` refuses non-conforming `structured.frame` against `structured.schema` ahead of outer domain-envelope framing.
//!   Dependency: `FieldFrameCodec::new`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Err(ScalarHashError::CanonicalCodec(err))` carrying the `CanonicalCodecError` unchanged.
//! - `BRANCH-ENCODE-STRUCTURED-FRAME-EXCEEDS-MAX`: Condition: `payload` is `EncodeDomainTaggedPayload::StructuredFrame(structured)`, inner `FieldFrameCodec::encode_frame` succeeds under `structured.schema`, and the serialized inner frame byte length exceeds `MAX_SCALAR_HASH_PAYLOAD_BYTES`.
//!   Decision: inner serialized frame ceiling guard rejects serialized inner bytes exceeding `MAX_SCALAR_HASH_PAYLOAD_BYTES` ahead of outer domain-envelope framing.
//!   Dependency: `FieldFrameCodec::new`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Err(ScalarHashError::PayloadBytesExceedMax { max_bytes: MAX_SCALAR_HASH_PAYLOAD_BYTES, actual_bytes })`.
//! - `BRANCH-ENCODE-STRUCTURED-FRAME-SUCCESS`: Condition: `payload` is `EncodeDomainTaggedPayload::StructuredFrame(structured)`, inner `FieldFrameCodec::encode_frame` succeeds under `structured.schema`, and the serialized inner frame byte length is at most `MAX_SCALAR_HASH_PAYLOAD_BYTES`.
//!   Decision: wraps `[FieldValue::Uint8(DOMAIN_PAYLOAD_MODE_STRUCTURED_FRAME), FieldValue::Bytes(params.domain_tag), FieldValue::Bytes(inner_encoded_bytes)]` into the outer three-slot `FieldFrame` and serializes it deterministically under the outer domain-envelope `FieldFrameSchema`.
//!   Dependency: `FieldFrameSchema::try_new`, `FieldFrame::try_new`, `FieldFrameCodec::new`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Ok(EncodeDomainTaggedPayloadSuccessReturn { framed_bytes })`.
//!
//! Branches (`ScalarHashConformanceCheck::name`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONFORMANCE-CHECK-NAME`: Condition: any `ScalarHashConformanceCheck` variant is queried for its canonical identifier spelling.
//!   Decision: exhaustive match maps each closed `ScalarHashConformanceCheck` variant to its unique static lowercase ASCII spelling.
//!   Dependency: none.
//!   Outcome: returns `"algorithm_id_match"`, `"canonical_modulus_bounds"`, `"deterministic_repeatability"`, `"domain_tag_separation"`, `"payload_sensitivity"`, `"raw_bytes_vs_structured_frame_separation"`, `"modulus_parameter_sensitivity"`, `"oversized_payload_refusal"`, `"frame_schema_mismatch_refusal"`, or `"known_answer_vector_parity"`.
//!
//! Branches (`arb_scalar_hash_domain_tag`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-DOMAIN-TAG-STRATEGY`: Condition: caller requests a `proptest` domain-tag strategy.
//!   Decision: composes `proptest` strategies covering `1`-byte minimum length, `MAX_SCALAR_HASH_DOMAIN_TAG_BYTES` maximum length, and seeded interior lengths over visible printable ASCII bytes `0x21..=0x7E`.
//!   Dependency: `ScalarHashDomainTag::try_new`.
//!   Outcome: returns `BoxedStrategy<ScalarHashDomainTag>` emitting valid shrinking `ScalarHashDomainTag` samples.
//!
//! Branches (`arb_scalar_field_element`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-SCALAR-ELEMENT-STRATEGY`: Condition: caller supplies `modulus_id: ScalarFieldModulusId`.
//!   Decision: composes `proptest` strategies covering additive identity `0`, multiplicative identity `1`, upper field boundary `r - 1` for `modulus_id`, and seeded interior `32`-byte big-endian values strictly less than `modulus_id.modulus_be_bytes()`.
//!   Dependency: `ScalarFieldModulusId::modulus_be_bytes`, `ScalarFieldElement::try_new`.
//!   Outcome: returns `BoxedStrategy<ScalarFieldElement>` emitting valid shrinking `ScalarFieldElement` samples scoped to `modulus_id`.
//!
//! Branches (`run_hash_to_scalar_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONFORMANCE-VIOLATION`: Condition: tested `H: IHashToScalarCapability` fails `AlgorithmIdMatch`, `CanonicalModulusBounds`, `DeterministicRepeatability`, `DomainTagSeparation`, `PayloadSensitivity`, `RawBytesVsStructuredFrameSeparation`, `ModulusParameterSensitivity` (binding `scalar.modulus_id()` to `params.modulus_id` across `ScalarFieldModulusId::ALL` and exhibiting distinct `as_be_bytes()` across `Bn254` and `Bls12381` over the deterministic counter sweep), `OversizedPayloadRefusal`, `FrameSchemaMismatchRefusal`, or `KnownAnswerVectorParity` across persisted `payload.regression_cases`, boundary fixtures, `payload.known_answer_vectors`, or seeded `proptest` samples.
//!   Decision: conformance runner halts at the violated contract check and records `failed_check`, `modulus_id`, and diagnostic `detail` in `ScalarHashConformanceError`.
//!   Dependency: `IHashToScalarCapability::algorithm_id`, `IHashToScalarCapability::hash_bytes_to_scalar`, `IHashToScalarCapability::hash_frame_to_scalar`, `FieldFrameCodec::new`, `ICanonicalWordCodec::encode_frame`, `arb_scalar_hash_domain_tag`, `arb_field_frame_for_schema`.
//!   Outcome: returns `Err(ScalarHashConformanceError)`.
//! - `BRANCH-CONFORMANCE-SUCCESS`: Condition: tested `H: IHashToScalarCapability` satisfies all `ScalarHashConformanceCheck::ALL` contract checks across persisted `payload.regression_cases`, boundary fixtures, `payload.known_answer_vectors`, and seeded `proptest` samples.
//!   Decision: all conformance checks complete without discrepancy.
//!   Dependency: `IHashToScalarCapability::algorithm_id`, `IHashToScalarCapability::hash_bytes_to_scalar`, `IHashToScalarCapability::hash_frame_to_scalar`, `FieldFrameCodec::new`, `ICanonicalWordCodec::encode_frame`, `arb_scalar_hash_domain_tag`, `arb_field_frame_for_schema`.
//!   Outcome: returns `Ok(ScalarHashConformanceSuccessReturn { cases_verified })`.
//!
//! Branches (canonical closed-set ordering across `ScalarFieldModulusId`, `HashToScalarAlgorithmId`, and `#[cfg(any(test, feature = "test-support"))]` `ScalarHashConformanceCheck`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `ScalarFieldModulusId`, `HashToScalarAlgorithmId`, or `ScalarHashConformanceCheck` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration (and `wire_code` on `HashToScalarAlgorithmId`) order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod framing;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_checks;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_runner;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_conformance;
#[cfg(test)]
mod test_framing;
#[cfg(test)]
mod test_strategies;
#[cfg(test)]
mod test_values;
mod values;

pub use self::framing::encode_domain_tagged_payload;

pub use self::interface::{
    AlgorithmIdParams, AlgorithmIdPayload, BLS12_381_SCALAR_MODULUS_BE, BN254_SCALAR_MODULUS_BE,
    DOMAIN_PAYLOAD_MODE_RAW_BYTES, DOMAIN_PAYLOAD_MODE_STRUCTURED_FRAME, EncodeDomainTaggedPayload,
    EncodeDomainTaggedPayloadDeps, EncodeDomainTaggedPayloadFn, EncodeDomainTaggedPayloadParams,
    EncodeDomainTaggedPayloadReturn, EncodeDomainTaggedPayloadSuccessReturn,
    HashBytesToScalarParams, HashBytesToScalarPayload, HashBytesToScalarReturn,
    HashBytesToScalarSuccessReturn, HashFrameToScalarParams, HashFrameToScalarPayload,
    HashFrameToScalarReturn, HashFrameToScalarSuccessReturn, HashToScalarAlgorithmId,
    HashToScalarAlgorithmIdTryFromNameReturn, HashToScalarAlgorithmIdTryFromWireCodeReturn,
    IHashToScalarCapability, MAX_SCALAR_HASH_DOMAIN_TAG_BYTES, MAX_SCALAR_HASH_PAYLOAD_BYTES,
    RawBytesDomainPayload, SCALAR_FIELD_BYTE_LENGTH, ScalarFieldElement,
    ScalarFieldElementConstructorParams, ScalarFieldElementTryNewReturn, ScalarFieldModulusId,
    ScalarFieldModulusIdTryFromNameReturn, ScalarHashDomainTag,
    ScalarHashDomainTagConstructorParams, ScalarHashDomainTagTryNewReturn, ScalarHashError,
    StructuredFrameDomainPayload,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AlgorithmIdParamsOverrides, AlgorithmIdPayloadOverrides,
    EncodeDomainTaggedPayloadDepsOverrides, EncodeDomainTaggedPayloadParamsOverrides,
    EncodeDomainTaggedPayloadSuccessReturnOverrides, HashBytesToScalarParamsOverrides,
    HashBytesToScalarPayloadOverrides, HashBytesToScalarSuccessReturnOverrides,
    HashFrameToScalarParamsOverrides, HashFrameToScalarPayloadOverrides,
    HashFrameToScalarSuccessReturnOverrides, RawBytesDomainPayloadOverrides,
    ScalarFieldElementConstructorParamsOverrides, ScalarHashConformanceDepsOverrides,
    ScalarHashConformanceErrorOverrides, ScalarHashConformanceParamsOverrides,
    ScalarHashConformancePayloadOverrides, ScalarHashConformanceRegressionCaseOverrides,
    ScalarHashConformanceSuccessReturnOverrides, ScalarHashDomainTagConstructorParamsOverrides,
    ScalarHashKnownAnswerVectorOverrides, StructuredFrameDomainPayloadOverrides,
    build_algorithm_id_params, build_algorithm_id_payload, build_encode_domain_tagged_payload_deps,
    build_encode_domain_tagged_payload_params, build_encode_domain_tagged_payload_success_return,
    build_hash_bytes_to_scalar_params, build_hash_bytes_to_scalar_payload,
    build_hash_bytes_to_scalar_success_return, build_hash_frame_to_scalar_params,
    build_hash_frame_to_scalar_payload, build_hash_frame_to_scalar_success_return,
    build_raw_bytes_domain_payload, build_scalar_field_element,
    build_scalar_field_element_constructor_params, build_scalar_hash_conformance_deps,
    build_scalar_hash_conformance_error, build_scalar_hash_conformance_params,
    build_scalar_hash_conformance_payload, build_scalar_hash_conformance_regression_case,
    build_scalar_hash_conformance_success_return, build_scalar_hash_domain_tag,
    build_scalar_hash_domain_tag_constructor_params, build_scalar_hash_known_answer_vector,
    build_structured_frame_domain_payload, mock_encode_domain_tagged_payload,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::{
    ScalarHashConformanceCheck, ScalarHashConformanceDeps, ScalarHashConformanceError,
    ScalarHashConformanceParams, ScalarHashConformancePayload, ScalarHashConformanceRegressionCase,
    ScalarHashConformanceReturn, ScalarHashConformanceSuccessReturn, ScalarHashKnownAnswerVector,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance_runner::run_hash_to_scalar_conformance;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{arb_scalar_field_element, arb_scalar_hash_domain_tag};
