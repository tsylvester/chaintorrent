//! Negacyclic cyclotomic ring, incomplete negacyclic NTT/INTT, norm, and polynomial-packing algebraic capability over [`boundary_wrappers::secret_wrapper`] and [`canonical_codec::field_frame`].
//!
//! This leaf algebraic-capability folder sits at the root of `lattice-capability` strictly below post-quantum and
//! `Alternative D` concrete packages and `adapter-chain-pq` (excluded from shared-product, `*-port`, and
//! workflow-orchestrator packages), carrying zero `pairing-capability` dependency and never sending raw algebraic
//! values across a family boundary outside an owning product wrapper's canonical encoding.
//!
//! Algebraic and structural rationales:
//! - Dual cyclotomic splitting over `R_p = Z_p[X]/(X^d + 1)` (`d ∈ {256, 128}`): odd primes `p ≡ 5 (mod 8)` satisfy
//!   `p - 1 ≡ 4 (mod 8)`, so `Z_p^*` holds a primitive `4`th root of unity (`ζ_4^2 ≡ -1 mod p`) and no `8`th root;
//!   `X^d + 1` splits modulo `p` into two irreducible degree-`d/2` factors `(X^{d/2} - ζ_4)(X^{d/2} + ζ_4)` (`E77`
//!   Lemma 2.6), making every nonzero `σ_{-1}`-symmetric challenge invertible in `R_p^*` without small-norm bounds while
//!   precluding in-field `d`-th roots of unity. Lifting centered `R_p` residues in `[-(p - 1)/2, (p - 1)/2]` into a
//!   fixed `4`-prime `60`-bit NTT-native CRT basis `(Q_0, Q_1, Q_2, Q_3)` with `Q_k ≡ 1 (mod 512)` (`∏ Q_k > 2^{239}`)
//!   executes `7`-layer (`d = 256`, `128` degree-`2` quadratic slots) and `6`-layer (`d_{zkp} = 128`, `64` degree-`2`
//!   quadratic slots) incomplete negacyclic NTT convolutions and module inner products in `O(d log d)` operations and
//!   reconstructs exact integer convolutions via symmetric Garner mixed-radix CRT before reducing modulo `p`, and holds
//!   exact signed `R = Z[X]/(X^d + 1)` products (`signed_negacyclic_mul`) and `1..=MAX_MODULE_DIMENSION` (`m <= 256`)
//!   signed module inner products (`signed_negacyclic_inner_product`, `∑_{i=0}^{m-1} a_i * b_i`) without modular wrap
//!   across all admitted `SignedPolynomial` coefficients in `(-i64::MAX)..=i64::MAX` (`m * d * (i64::MAX)^2 < 2^{142} <
//!   (∏ Q_k - 1) / 2`) ahead of narrowing to `i64`, whereas NTT-native primes with `d | (p - 1)` (`68_719_464_449` and
//!   `137_438_949_889`) run the same incomplete negacyclic NTT directly in single-limb `Z_p`.
//! - `62`-bit prime ceiling (`MAX_PRIME_MODULUS = (1 << 62) - 1`): capping single-limb prime moduli at `62` bits keeps
//!   `a + b < 2^{63} < u64::MAX` for overflow-free checked `u64` addition ahead of constant-time conditional
//!   subtraction, keeps `a * b < 2^{124} < u128::MAX` for checked `u128` modular reduction and composite `q = p * q_2`
//!   Garner CRT lifting, and maps every centered residue in `[-(p - 1)/2, (p - 1)/2]` losslessly into `i64` excluding
//!   `i64::MIN`.
//! - Isometric `d = 256 ↔ d_{zkp} = 128` subring mapping and bijective balanced radix-`2^{18}` (`262_144`) limb split:
//!   mapping `f(X) = f_even(X^2) + X * f_odd(X^2)` from `Z[X]/(X^{256} + 1)` to `Z[Y]/(Y^{128} + 1)^2` (`Y = X^2`)
//!   preserves `‖·‖_∞` and `‖·‖_2^2` identically, and decomposing wide signed integer invariants (`w_⊥`, `Φ_1`, `Φ_2`)
//!   into `1..=3` half-open balanced digits in `[-131_072, 131_071]` (`[-2^{17}, 2^{17} - 1]`, a complete residue system
//!   modulo `2^{18}`) eliminates witness-limb malleability while lowering `q_{zkp}` from `89`–`91` bits to a single
//!   `62`-bit `u64` prime `≡ 5 (mod 8)`.
//!
//! Requirements:
//! - `CR-08@v2`
//! - `CR-09@v2`
//! - `E93@v2`
//!
//! Architectural surface and owned types:
//! - Bounds and verified parameter-table prime constants (`E77`, `E93`, `E94`):
//!   `RING_DEGREE_PRIMARY` (`256`), `RING_DEGREE_ZKP` (`128`), `NTT_INCOMPLETE_LAYERS_D256` (`7`),
//!   `NTT_QUADRATIC_SLOTS_D256` (`128`), `NTT_INCOMPLETE_LAYERS_D128` (`6`), `NTT_QUADRATIC_SLOTS_D128` (`64`),
//!   `MIN_PRIME_MODULUS` (`5`, smallest odd prime `≡ 5 mod 8`), `MAX_PRIME_MODULUS` (`4_611_686_018_427_387_903`,
//!   `(1_u64 << 62) - 1`), `MAX_MODULE_DIMENSION` (`256`, bounding module vector arity across `C12-MP` `μ = 79` and
//!   `E77` `m_1 + m_2` inner products and secret-vector packing within deterministic pre-parse memory limits),
//!   `RADIX_2_18_SHIFT` (`18`), `RADIX_2_18_BASE` (`262_144`), `RADIX_2_18_MIN_DIGIT` (`-131_072`),
//!   `RADIX_2_18_MAX_DIGIT` (`131_071`), `MAX_RADIX_2_18_LIMBS` (`3`, spanning `54`-bit signed invariants across
//!   `-9_007_233_614_610_432..=9_007_164_894_871_551`), `MIN_BIT_PACK_WIDTH` (`1`), `MAX_UNSIGNED_BIT_PACK_WIDTH` (`62`),
//!   `MAX_SIGNED_BIT_PACK_WIDTH` (`63`), `MAX_SECRET_PACKED_BOUND` (`2_305_843_009_213_693_951`, `(1_u64 << 61) - 1`),
//!   `E77_SET1_Q` (`68_719_476_157`), `E77_SET2_P` (`3_253`), `E77_SET2_Q2` (`660_061`), `C12_CAT3_STAT_P`
//!   (`1_073_741_789`), `C12_CAT3_CS_P` (`17_179_869_053`), `C12_CAT5_STAT_P` (`4_294_967_197`), `C12_CAT5_CS_P`
//!   (`34_359_737_917`), `CT_MLWE_CAT3_NTT_P` (`68_719_464_449`), and `CT_MLWE_CAT5_NTT_P` (`137_438_949_889`).
//! - Closed cyclotomic degree identifier `CyclotomicDegree` (`Primary256`, `Subring128`; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) with `CyclotomicDegree::ALL`,
//!   `CyclotomicDegree::name(self) -> &'static str` (`"d256"`, `"d128"`), `CyclotomicDegree::degree(self) -> usize`
//!   (`256`, `128`), `CyclotomicDegree::ntt_layers(self) -> usize` (`7`, `6`),
//!   `CyclotomicDegree::quadratic_slots(self) -> usize` (`128`, `64`),
//!   `CyclotomicDegree::try_from_degree(degree: usize) -> CyclotomicDegreeTryFromDegreeReturn`, and
//!   `CyclotomicDegree::try_from_name(name: &str) -> CyclotomicDegreeTryFromNameReturn` (delegated by
//!   `TryFrom<&str> for CyclotomicDegree`), closed prime-splitting classification `ModulusSplittingKind`
//!   (`FiveModEight`, `IncompleteNttNative`; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) with `ModulusSplittingKind::ALL` and
//!   `ModulusSplittingKind::name(self) -> &'static str` (`"five_mod_eight"`, `"incomplete_ntt_native"`), and closed
//!   signed-ring operation identifier `SignedRingOperation` (`Add`, `Sub`, `NegacyclicMul`, `NegacyclicInnerProduct`; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) with
//!   `SignedRingOperation::ALL` and `SignedRingOperation::name(self) -> &'static str` (`"signed_add"`, `"signed_sub"`,
//!   `"signed_negacyclic_mul"`, `"signed_negacyclic_inner_product"`).
//! - Validated prime ring descriptor `PrimeRingDescriptor` (private `degree`, `modulus`, `splitting_kind`,
//!   `modulus_bits`, canonical primitive `4`th or `d`-th root and bit-reversed butterfly twiddle table, and `u128`
//!   Barrett reduction constants, verified prime over `u64` via deterministic `{2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37}`
//!   Miller–Rabin and constructed exclusively via
//!   `PrimeRingDescriptor::try_new(params: PrimeRingDescriptorConstructorParams) -> PrimeRingDescriptorTryNewReturn`,
//!   exposing `degree(&self) -> CyclotomicDegree`, `modulus(&self) -> u64`,
//!   `splitting_kind(&self) -> ModulusSplittingKind`, `modulus_bits(&self) -> u32`, and
//!   `u64le_byte_length(&self) -> usize`) and validated composite CRT pair `CompositeCrtRingDescriptor` for
//!   `q = p * q_2` over distinct `FiveModEight` primes sharing `CyclotomicDegree` (constructed exclusively via
//!   `CompositeCrtRingDescriptor::try_new(params: CompositeCrtRingDescriptorConstructorParams) -> CompositeCrtRingDescriptorTryNewReturn`,
//!   exposing `degree(&self) -> CyclotomicDegree`, `primary_ring(&self) -> &PrimeRingDescriptor`,
//!   `auxiliary_ring(&self) -> &PrimeRingDescriptor`, `composite_modulus(&self) -> u128`, and
//!   `primary_inv_mod_auxiliary(&self) -> u64`).
//! - Zeroize-on-drop algebraic polynomial value objects:
//!   - `RingPolynomial` (`R_p = Z_p[X]/(X^d + 1)`, private `ring` and `Vec<u64>` canonical residues `< p` scrubbed via
//!     `zeroize::Zeroize` on `Drop`, constructed exclusively via
//!     `RingPolynomial::try_new(params: RingPolynomialConstructorParams) -> RingPolynomialTryNewReturn`, exposing
//!     `ring(&self) -> &PrimeRingDescriptor`, `degree(&self) -> CyclotomicDegree`, and `coefficients(&self) -> &[u64]`).
//!   - `SignedPolynomial` (`R = Z[X]/(X^d + 1)`, private `degree` and `Vec<i64>` coefficients bounded to
//!     `(-i64::MAX)..=i64::MAX` and scrubbed via `zeroize::Zeroize` on `Drop`, constructed exclusively via
//!     `SignedPolynomial::try_new(params: SignedPolynomialConstructorParams) -> SignedPolynomialTryNewReturn`, exposing
//!     `degree(&self) -> CyclotomicDegree` and `coefficients(&self) -> &[i64]`).
//!   - `QuadraticSlot` (`{ c0: u64, c1: u64 }` representing `c0 + c1 * X mod (X^2 - ζ_i)`) and `NttPolynomial` (private
//!     `ring` and direct or `4`-prime `Q_k ≡ 1 mod 512` CRT quadratic-slot evaluation buffer with tracked worst-case
//!     integer magnitude bound scrubbed on `Drop`, exposing `ring(&self) -> &PrimeRingDescriptor`,
//!     `degree(&self) -> CyclotomicDegree`, and `slot_count(&self) -> usize`).
//!   - `CrtRingPolynomial` (validated `(primary: RingPolynomial, auxiliary: RingPolynomial)` pair over a
//!     `CompositeCrtRingDescriptor`, constructed via
//!     `CrtRingPolynomial::try_new(params: CrtRingPolynomialConstructorParams) -> CrtRingPolynomialTryNewReturn`,
//!     exposing `crt_ring(&self) -> &CompositeCrtRingDescriptor`, `primary(&self) -> &RingPolynomial`, and
//!     `auxiliary(&self) -> &RingPolynomial`) and `Radix2Pow18Split` (`{ target_ring, signed_limbs, ring_limbs }`
//!     carrying balanced `[-131_072, 131_071]` signed limb polynomials and their `R_{q_{zkp}}` embeddings).
//!   - Behind `#[cfg(test)]`, private thread-local `Drop` observers for `RingPolynomial`, `SignedPolynomial`, and `NttPolynomial` are gated by thread-local `ARMED: std::cell::Cell<bool>` initialized to `false` with bounded per-thread snapshot stores (`MAX_SCRUBBED_OBSERVATION_SNAPSHOTS = 64`): `arm_scrubbed_observations() -> ScrubbedObservationGuard` clears the stores, sets `ARMED` to `true`, and returns an RAII `ScrubbedObservationGuard` whose `Drop` sets `ARMED` to `false` and empties and shrinks every thread-local snapshot store on scope exit or panic unwind, while each `observe_*` hook returns immediately without copying or retaining dropped buffers when `ARMED` is `false` so non-zeroization test workloads retain zero dropped-buffer snapshots.
//! - Cohesive algebraic-capability trait `ILatticeRingCapability: Send + Sync` (implemented by stateless
//!   `LatticeRingEngine`, constructed via
//!   `LatticeRingEngine::new(params: LatticeRingEngineConstructorParams) -> LatticeRingEngine`) exposing fixed 3-arity
//!   methods `(&self, params, payload) -> <Method>Return` (`Result<<Method>SuccessReturn, LatticeRingError>`) with
//!   checked integer arithmetic and zero numeric `as` casts:
//!   - `R_p` residue and automorphism algebra: `add_mod`, `sub_mod`, `neg_mod`, `scale_mod`, `conjugate_automorphism`
//!     (`σ_{-1}(X) = -X^{d-1}`), `embed_signed`, and `center_lift` (`mod^± p` into `[-(p - 1)/2, (p - 1)/2]`);
//!   - Exact `R = Z[X]/(X^d + 1)` integer ring algebra: `signed_add`, `signed_sub`, `signed_conjugate`,
//!     `signed_negacyclic_mul` (lifting signed operands into the `4` fixed `60`-bit `Q_k ≡ 1 (mod 512)` CRT limbs,
//!     multiplying quadratic slots, running the `4`-limb inverse transform, reconstructing exact signed integer
//!     coefficients via symmetric Garner mixed-radix CRT, and narrowing to `i64` in `(-i64::MAX)..=i64::MAX`), and
//!     `signed_negacyclic_inner_product` (`SignedNegacyclicInnerProductParams`, `SignedNegacyclicInnerProductPayload`,
//!     `SignedNegacyclicInnerProductSuccessReturn`, `SignedNegacyclicInnerProductReturn`; evaluating
//!     `∑_{i=0}^{m-1} lhs[i] * rhs[i]` across `1..=MAX_MODULE_DIMENSION` via one `4`-limb forward CRT-NTT per input
//!     polynomial, slot-wise quadratic multiply-accumulate, one `4`-limb inverse CRT-NTT, symmetric Garner
//!     mixed-radix reconstruction, and narrowing to `i64` in `(-i64::MAX)..=i64::MAX`);
//!   - Incomplete negacyclic NTT/INTT (`7`-layer `128`-slot on `Primary256`; `6`-layer `64`-slot on `Subring128`):
//!     `ntt_forward`, `ntt_inverse`, `ntt_add`, `ntt_pointwise_mul`, `ntt_inner_product`, and `multiply_polynomials`;
//!   - Composite CRT (`q = p * q_2`, `p, q_2 ≡ 5 mod 8`) and `d_{zkp} = 128` subring + radix-`2^{18}` `uint64` split:
//!     `crt_embed_signed`, `crt_multiply`, `crt_reconstruct_centered`, `split_d256_to_d128_subring`,
//!     `join_d128_subring_to_d256`, `decompose_radix_2_18`, and `recombine_radix_2_18`;
//!   - Exact integer infinity (`u64`) and squared Euclidean L2 (`u128`) norms: `polynomial_norms`, `vector_norms`, and
//!     `check_norm_bounds`;
//!   - Canonical public and secret polynomial packing: `pack_u64le_coeffs` and `unpack_u64le_coeffs` delegating `BS33`
//!     `8`-byte little-endian framing and lowest-index `< p` residue checks to `LittleEndianU64Coeffs` in
//!     [`canonical_codec::field_frame`]; exact-byte-aligned `pack_bit_packed_polynomial`,
//!     `unpack_bit_packed_polynomial`, `pack_signed_bit_packed_polynomial`, and `unpack_signed_bit_packed_polynomial`
//!     (exploiting `8 | d` across `d ∈ {128, 256}` so every bit width yields zero partial trailing bits); and
//!     constant-time zeroizing `pack_secret_polynomials` and `unpack_secret_polynomials` over `SecretWrapper`,
//!     `SecretFormDescriptor`, and `SecretMaterialKind` from [`boundary_wrappers::secret_wrapper`].
//! - Secret-free uniquely owned thread-safe error `LatticeRingError` (`Send + Sync + 'static`, `Clone`, `Debug`,
//!   `PartialEq`, `Eq`, `Display`, `std::error::Error`, capturing non-secret structural degrees, indices, moduli, and
//!   bounds while omitting rejected secret coefficient values and carrying callee errors intact under noun-named
//!   variants with zero shared prefix or suffix): `UnsupportedCyclotomicDegree`, `UnknownCyclotomicDegreeName`,
//!   `ModulusOutOfBounds`, `CompositeModulus`, `IncompatibleModulusSplitting`, `CrtDegreeMismatch`,
//!   `CrtSplittingNotFiveModEight`, `DuplicateCrtPrimes`, `CoefficientCountMismatch`, `ResidueExceedsModulus`,
//!   `SignedCoefficientMinOverflow`, `RingDescriptorMismatch`, `CrtDescriptorMismatch`, `DegreeMismatch`,
//!   `ScalarExceedsModulus`, `SignedArithmeticOverflow { operation: SignedRingOperation, index: usize }`,
//!   `NormSquaredOverflow`, `NormBoundExceeded`,
//!   `ModuleDimensionOutOfBounds`, `VectorLengthMismatch`, `SubringDegreeInvalid`, `RadixLimbCountOutOfBounds`,
//!   `RadixDecompositionOutOfRange`, `RadixLimbValueOutOfBounds`, `BitWidthOutOfBounds`, `PackedByteLengthMismatch`,
//!   `BitPackedValueOutOfRange`, `SecretBoundOutOfBounds`, `SecretMaterialKindMismatch`,
//!   `SecretCoefficientOutOfBounds`, `EndianBoundary(EndianBoundaryError)`, and `SecretWrapper(SecretWrapperError)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`Default`, hand-implemented without `T: Default` on generic structs) and
//!     `build_*` builders for every owned struct, value object, params, payload, and success-return type (including
//!     `SignedNegacyclicInnerProductParamsOverrides`, `SignedNegacyclicInnerProductPayloadOverrides`,
//!     `SignedNegacyclicInnerProductSuccessReturnOverrides`, `build_signed_negacyclic_inner_product_params`,
//!     `build_signed_negacyclic_inner_product_payload`, and `build_signed_negacyclic_inner_product_success_return`,
//!     handing borrowed references and generic capability handles ahead of `overrides` in field order), plus
//!     deterministic `tiny-keccak` `SHAKE256`-seeded multi-sample ring and signed polynomial builders
//!     (`build_seeded_ring_polynomial`, `build_seeded_signed_polynomial`).
//!   - Reusable four-slot algebraic conformance runner `run_lattice_ring_conformance` generic over
//!     `C: ILatticeRingCapability` (`LatticeRingConformanceReturn = Result<LatticeRingConformanceSuccessReturn, LatticeRingConformanceError>`)
//!     over `LatticeRingConformanceDeps<'_, C>`, `LatticeRingConformanceParams`, `LatticeRingConformancePayload`,
//!     persisted `LatticeRingConformanceRegressionCase`, and closed check identifier `LatticeRingConformanceCheck`
//!     (`ALL`, `name`), verifying ring axioms, `7`-layer and `6`-layer incomplete negacyclic NTT/INTT convolution
//!     isomorphism, inner-product equivalence, `σ_{-1}` involution, `mod^± p` center-lift round trips, composite CRT
//!     Garner reconstruction, isometric `D256 ↔ D128` subring split/join, bijective radix-`2^{18}` split/recombine,
//!     norm bounds, and `LittleEndianU64Coeffs`, bit-packed, and `SecretWrapper` packing and refusal laws across all
//!     `E77`/`E93`/`E94` `FiveModEight` and `IncompleteNttNative` parameter primes.
//! - External deterministic `criterion` microbenchmark `src/ntt_ring/bench.rs` (`[[bench]] name = "ntt_ring"`,
//!   `harness = false`, `required-features = ["test-support"]`, never declared via `mod bench;` in `mod.rs` and
//!   exercising only the public and `test-support` surface) measuring synchronous CPU and throughput across `Primary256`
//!   `7`-layer incomplete negacyclic NTT/INTT, `Primary256` `4`-limb CRT-NTT exact `signed_negacyclic_mul` and
//!   `C12-MP` `w`-column `signed_negacyclic_inner_product`, `C12-MP` `μ = 58` and `μ = 79` NTT inner products,
//!   `Subring128` `6`-layer NTT/INTT and `3`-limb radix-`2^{18}` `uint64` decomposition, composite CRT Garner
//!   reconstruction, norm checks, and `LittleEndianU64Coeffs`, bit-packed, and `SecretWrapper` polynomial packing (`E93`).
//!
//! Branches (`CyclotomicDegree::name`, `degree`, `ntt_layers`, and `quadratic_slots`):
//! - `BRANCH-DEGREE-METADATA`: Condition: any closed `CyclotomicDegree` variant (`Primary256` or `Subring128`) is queried for its canonical spelling, polynomial degree, incomplete NTT layer count, or quadratic slot count.
//!   Decision: exhaustive `match` maps `Primary256` to `("d256", 256, 7, 128)` and `Subring128` to `("d128", 128, 6, 64)`.
//!   Dependency: none.
//!   Outcome: returns the matched static spelling or dimension constant.
//!
//! Branches (`CyclotomicDegree::try_from_degree`):
//! - `BRANCH-DEGREE-ADMIT-KNOWN`: Condition: `degree` equals `RING_DEGREE_PRIMARY` (`256`) or `RING_DEGREE_ZKP` (`128`).
//!   Decision: exact comparison selects `CyclotomicDegree::Primary256` or `CyclotomicDegree::Subring128`.
//!   Dependency: none.
//!   Outcome: returns `Ok(CyclotomicDegree)` for `degree`.
//! - `BRANCH-DEGREE-REFUSE-UNSUPPORTED`: Condition: `degree` is neither `256` nor `128`.
//!   Decision: closed degree guard rejects unsupported cyclotomic dimension.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::UnsupportedCyclotomicDegree { actual_degree: degree })`.
//!
//! Branches (`CyclotomicDegree::try_from_name`):
//! - `BRANCH-DEGREE-NAME-KNOWN`: Condition: boundary `name` equals `"d256"` or `"d128"` in `CyclotomicDegree::ALL`.
//!   Decision: total spelling scan matches the unique `CyclotomicDegree` variant owning `name`.
//!   Dependency: `CyclotomicDegree::name`.
//!   Outcome: returns `Ok(CyclotomicDegree)` for `name`.
//! - `BRANCH-DEGREE-NAME-UNKNOWN`: Condition: boundary `name` matches no spelling in `CyclotomicDegree::ALL`.
//!   Decision: spelling scan exhausts `CyclotomicDegree::ALL` without match.
//!   Dependency: `CyclotomicDegree::name`.
//!   Outcome: returns `Err(LatticeRingError::UnknownCyclotomicDegreeName { unrecognized_name })`.
//!
//! Branches (`ModulusSplittingKind::name`):
//! - `BRANCH-SPLITTING-KIND-NAME`: Condition: any closed `ModulusSplittingKind` variant (`FiveModEight` or `IncompleteNttNative`) is queried for its canonical spelling.
//!   Decision: exhaustive `match` maps `FiveModEight` to `"five_mod_eight"` and `IncompleteNttNative` to `"incomplete_ntt_native"`.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`SignedRingOperation::name`):
//! - `BRANCH-SIGNED-OP-NAME@v2`: Condition: any closed `SignedRingOperation` variant (`Add`, `Sub`, `NegacyclicMul`, or `NegacyclicInnerProduct`) is queried for its canonical spelling.
//!   Decision: exhaustive `match` maps `Add` to `"signed_add"`, `Sub` to `"signed_sub"`, `NegacyclicMul` to `"signed_negacyclic_mul"`, and `NegacyclicInnerProduct` to `"signed_negacyclic_inner_product"`.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`PrimeRingDescriptor::try_new`):
//! - `BRANCH-PRIME-RING-MODULUS-OUT-OF-BOUNDS`: Condition: `params.modulus < MIN_PRIME_MODULUS` (`5`) or `params.modulus > MAX_PRIME_MODULUS` (`(1_u64 << 62) - 1`).
//!   Decision: range guard refuses under-minimum or `> 62`-bit moduli ahead of primality testing.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::ModulusOutOfBounds { min_modulus: MIN_PRIME_MODULUS, max_modulus: MAX_PRIME_MODULUS, actual_modulus: params.modulus })`.
//! - `BRANCH-PRIME-RING-COMPOSITE-MODULUS`: Condition: `params.modulus` lies within `[MIN_PRIME_MODULUS, MAX_PRIME_MODULUS]` and fails deterministic `u64` Miller–Rabin primality across `{2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37}`.
//!   Decision: deterministic `u64` primality check refuses even or composite odd moduli ahead of root precomputation.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::CompositeModulus { modulus: params.modulus })`.
//! - `BRANCH-PRIME-RING-INCOMPATIBLE-SPLITTING`: Condition: `params.modulus` is prime within `[MIN_PRIME_MODULUS, MAX_PRIME_MODULUS]`, `(params.modulus & 7) != 5`, and `params.modulus.checked_sub(1)` is not divisible by `params.degree.degree()`.
//!   Decision: cyclotomic splitting guard refuses primes that satisfy neither `p ≡ 5 (mod 8)` nor `d | (p - 1)`.
//!   Dependency: `CyclotomicDegree::degree`.
//!   Outcome: returns `Err(LatticeRingError::IncompatibleModulusSplitting { degree: params.degree, modulus: params.modulus })`.
//! - `BRANCH-PRIME-RING-VALID-FIVE-MOD-EIGHT`: Condition: `params.modulus` is prime within `[MIN_PRIME_MODULUS, MAX_PRIME_MODULUS]` and `(params.modulus & 7) == 5`.
//!   Decision: classifies ring as `ModulusSplittingKind::FiveModEight` and precomputes the smallest positive primitive `4`th root `zeta_4` (`zeta_4^2 ≡ p - 1 mod p`), `modulus_bits`, and `u128` Barrett reduction constants.
//!   Dependency: `CyclotomicDegree::degree`.
//!   Outcome: returns `Ok(PrimeRingDescriptor)` configured for `FiveModEight` CRT-lifted incomplete negacyclic NTT arithmetic.
//! - `BRANCH-PRIME-RING-VALID-INCOMPLETE-NTT-NATIVE`: Condition: `params.modulus` is prime within `[MIN_PRIME_MODULUS, MAX_PRIME_MODULUS]` and `params.degree.degree()` divides `params.modulus - 1`.
//!   Decision: classifies ring as `ModulusSplittingKind::IncompleteNttNative` and precomputes the smallest positive primitive `d`-th root `psi_d` (`psi_d^{d/2} ≡ p - 1 mod p`), bit-reversed forward/inverse butterfly twiddle tables, `(d / 2)^{-1} mod p`, `modulus_bits`, and `u128` Barrett reduction constants.
//!   Dependency: `CyclotomicDegree::degree`, `CyclotomicDegree::ntt_layers`, `CyclotomicDegree::quadratic_slots`.
//!   Outcome: returns `Ok(PrimeRingDescriptor)` configured for single-limb in-field incomplete negacyclic NTT arithmetic.
//!
//! Branches (`CompositeCrtRingDescriptor::try_new`):
//! - `BRANCH-CRT-RING-DEGREE-MISMATCH`: Condition: `params.primary_ring.degree() != params.auxiliary_ring.degree()`.
//!   Decision: degree equality guard refuses mixed-degree CRT pairs ahead of splitting and distinctness checks.
//!   Dependency: `PrimeRingDescriptor::degree`.
//!   Outcome: returns `Err(LatticeRingError::CrtDegreeMismatch { primary_degree, auxiliary_degree })`.
//! - `BRANCH-CRT-RING-NOT-FIVE-MOD-EIGHT`: Condition: both rings share `CyclotomicDegree`, and either `params.primary_ring` or `params.auxiliary_ring` does not carry `ModulusSplittingKind::FiveModEight` (checking `primary_ring` first).
//!   Decision: `E77` Lemma 2.6 CRT guard refuses non-`5 mod 8` factors.
//!   Dependency: `PrimeRingDescriptor::splitting_kind`.
//!   Outcome: returns `Err(LatticeRingError::CrtSplittingNotFiveModEight { modulus, actual_kind })`.
//! - `BRANCH-CRT-RING-DUPLICATE-PRIMES`: Condition: both rings share `CyclotomicDegree` and `ModulusSplittingKind::FiveModEight`, and `params.primary_ring.modulus() == params.auxiliary_ring.modulus()`.
//!   Decision: coprimality guard refuses identical prime factors (`gcd(p, q_2) != 1`).
//!   Dependency: `PrimeRingDescriptor::modulus`.
//!   Outcome: returns `Err(LatticeRingError::DuplicateCrtPrimes { modulus })`.
//! - `BRANCH-CRT-RING-VALID`: Condition: `params.primary_ring` and `params.auxiliary_ring` share `CyclotomicDegree`, both carry `ModulusSplittingKind::FiveModEight`, and `p != q_2`.
//!   Decision: computes `composite_modulus = u128::from(p) * u128::from(q_2)` via checked `u128` multiplication and `primary_inv_mod_auxiliary = p^{q_2 - 2} mod q_2`.
//!   Dependency: `PrimeRingDescriptor::degree`, `PrimeRingDescriptor::modulus`, `PrimeRingDescriptor::splitting_kind`.
//!   Outcome: returns `Ok(CompositeCrtRingDescriptor)`.
//!
//! Branches (`RingPolynomial::try_new`):
//! - `BRANCH-RING-POLY-COUNT-MISMATCH`: Condition: `params.coefficients.len() != params.ring.degree().degree()`.
//!   Decision: polynomial length guard refuses wrong coefficient count ahead of per-index residue validation.
//!   Dependency: `PrimeRingDescriptor::degree`, `CyclotomicDegree::degree`.
//!   Outcome: returns `Err(LatticeRingError::CoefficientCountMismatch { expected_count, actual_count })`.
//! - `BRANCH-RING-POLY-LOWEST-INDEX-EXCEEDS-MODULUS`: Condition: `params.coefficients.len() == params.ring.degree().degree()` and at least one entry satisfies `actual_residue >= params.ring.modulus()`.
//!   Decision: ascending scan across `0..params.coefficients.len()` halts at the lowest offending `index`.
//!   Dependency: `PrimeRingDescriptor::modulus`.
//!   Outcome: returns `Err(LatticeRingError::ResidueExceedsModulus { index, modulus, actual_residue })` naming that lowest `index`.
//! - `BRANCH-RING-POLY-VALID`: Condition: `params.coefficients.len() == params.ring.degree().degree()` and every entry is strictly `< params.ring.modulus()`.
//!   Decision: admits canonical residue vector into zeroize-on-drop `RingPolynomial` custody.
//!   Dependency: `PrimeRingDescriptor::degree`, `PrimeRingDescriptor::modulus`.
//!   Outcome: returns `Ok(RingPolynomial)`.
//!
//! Branches (`SignedPolynomial::try_new`):
//! - `BRANCH-SIGNED-POLY-COUNT-MISMATCH`: Condition: `params.coefficients.len() != params.degree.degree()`.
//!   Decision: polynomial length guard refuses wrong coefficient count ahead of per-index `i64::MIN` validation.
//!   Dependency: `CyclotomicDegree::degree`.
//!   Outcome: returns `Err(LatticeRingError::CoefficientCountMismatch { expected_count, actual_count })`.
//! - `BRANCH-SIGNED-POLY-LOWEST-INDEX-MIN-OVERFLOW`: Condition: `params.coefficients.len() == params.degree.degree()` and at least one entry equals `i64::MIN`.
//!   Decision: ascending scan halts at the lowest offending `index` so `-c` and `|c|` remain overflow-free on all admitted `SignedPolynomial` instances.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::SignedCoefficientMinOverflow { index })` naming that lowest `index`.
//! - `BRANCH-SIGNED-POLY-VALID`: Condition: `params.coefficients.len() == params.degree.degree()` and every entry lies within `(-i64::MAX)..=i64::MAX`.
//!   Decision: admits signed integer coefficient vector into zeroize-on-drop `SignedPolynomial` custody.
//!   Dependency: `CyclotomicDegree::degree`.
//!   Outcome: returns `Ok(SignedPolynomial)`.
//!
//! Branches (`CrtRingPolynomial::try_new`):
//! - `BRANCH-CRT-POLY-PRIMARY-MISMATCH`: Condition: `*params.primary.ring() != *params.crt_ring.primary_ring()`.
//!   Decision: descriptor equality guard refuses mismatched primary factor ring ahead of auxiliary check.
//!   Dependency: `RingPolynomial::ring`, `CompositeCrtRingDescriptor::primary_ring`.
//!   Outcome: returns `Err(LatticeRingError::RingDescriptorMismatch { expected_degree, expected_modulus, actual_degree, actual_modulus })`.
//! - `BRANCH-CRT-POLY-AUXILIARY-MISMATCH`: Condition: primary factor ring matches and `*params.auxiliary.ring() != *params.crt_ring.auxiliary_ring()`.
//!   Decision: descriptor equality guard refuses mismatched auxiliary factor ring.
//!   Dependency: `RingPolynomial::ring`, `CompositeCrtRingDescriptor::auxiliary_ring`.
//!   Outcome: returns `Err(LatticeRingError::RingDescriptorMismatch { expected_degree, expected_modulus, actual_degree, actual_modulus })`.
//! - `BRANCH-CRT-POLY-VALID`: Condition: `*params.primary.ring() == *params.crt_ring.primary_ring()` and `*params.auxiliary.ring() == *params.crt_ring.auxiliary_ring()`.
//!   Decision: admits aligned `(R_p, R_{q_2})` polynomial pair.
//!   Dependency: `RingPolynomial::ring`, `CompositeCrtRingDescriptor::primary_ring`, `CompositeCrtRingDescriptor::auxiliary_ring`.
//!   Outcome: returns `Ok(CrtRingPolynomial)`.
//!
//! Branches (`RingPolynomial::drop`, `SignedPolynomial::drop`, `NttPolynomial::drop`, and `LatticeRingError::fmt` for `std::fmt::Display`):
//! - `BRANCH-POLYNOMIAL-DROP-ZEROIZES-BUFFERS@v2`: Condition: `RingPolynomial`, `SignedPolynomial`, or `NttPolynomial` drops at scope exit or error unwind (inside or outside an armed `#[cfg(test)]` `ScrubbedObservationGuard` scope).
//!   Decision: overwrites every element of the private coefficient or quadratic-slot buffer in place with zero prior to releasing heap memory, while `#[cfg(test)]` `observe_*` hooks check thread-local `ARMED: std::cell::Cell<bool>` (`false` by default, set `true` by `arm_scrubbed_observations() -> ScrubbedObservationGuard`, and reset `false` with full thread-local store cleanup by `ScrubbedObservationGuard::drop` on scope exit or panic unwind) and return immediately without copying when `ARMED` is `false` or the bounded `64`-snapshot store is full.
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: leaves zero residual witness, credential, or trapdoor coefficients in released heap allocations, records bounded post-scrub snapshots during live `#[cfg(test)]` `ScrubbedObservationGuard` scopes, empties undrained snapshots and disarms `ARMED` when `ScrubbedObservationGuard` drops, and retains zero dropped-buffer snapshots when `ARMED` is `false`.
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `LatticeRingError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders non-secret structural dimensions, indices, moduli, and bounds or delegates intact to `EndianBoundaryError::fmt` or `SecretWrapperError::fmt`.
//!   Dependency: `EndianBoundaryError::fmt`, `SecretWrapperError::fmt`, `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`LatticeRingEngine::new`):
//! - `BRANCH-ENGINE-NEW`: Condition: caller supplies `LatticeRingEngineConstructorParams`.
//!   Decision: constructs stateless deterministic `ILatticeRingCapability` implementation backed by the fixed `4`-prime `60`-bit `Q_k ≡ 1 (mod 512)` CRT-NTT tables.
//!   Dependency: none.
//!   Outcome: returns `LatticeRingEngine`.
//!
//! Branches (`LatticeRingEngine::add_mod`):
//! - `BRANCH-ADD-MOD-RING-MISMATCH`: Condition: `*payload.lhs.ring() != params.ring` or `*payload.rhs.ring() != params.ring`.
//!   Decision: ring descriptor equality guard checks `lhs` then `rhs` and refuses mismatched rings.
//!   Dependency: `RingPolynomial::ring`.
//!   Outcome: returns `Err(LatticeRingError::RingDescriptorMismatch { expected_degree, expected_modulus, actual_degree, actual_modulus })`.
//! - `BRANCH-ADD-MOD-SUCCESS`: Condition: `*payload.lhs.ring() == params.ring` and `*payload.rhs.ring() == params.ring`.
//!   Decision: computes `(a + b) mod p` per index via checked `u64` addition and constant-time conditional subtraction.
//!   Dependency: `subtle::ConditionallySelectable`, `RingPolynomial::try_new`.
//!   Outcome: returns `Ok(RingAddModSuccessReturn { sum })`.
//!
//! Branches (`LatticeRingEngine::sub_mod`):
//! - `BRANCH-SUB-MOD-RING-MISMATCH`: Condition: `*payload.lhs.ring() != params.ring` or `*payload.rhs.ring() != params.ring`.
//!   Decision: ring descriptor equality guard checks `lhs` then `rhs` and refuses mismatched rings.
//!   Dependency: `RingPolynomial::ring`.
//!   Outcome: returns `Err(LatticeRingError::RingDescriptorMismatch { expected_degree, expected_modulus, actual_degree, actual_modulus })`.
//! - `BRANCH-SUB-MOD-SUCCESS`: Condition: `*payload.lhs.ring() == params.ring` and `*payload.rhs.ring() == params.ring`.
//!   Decision: computes `(a + p - b) mod p` per index via checked `u64` arithmetic and constant-time conditional selection.
//!   Dependency: `subtle::ConditionallySelectable`, `RingPolynomial::try_new`.
//!   Outcome: returns `Ok(RingSubModSuccessReturn { difference })`.
//!
//! Branches (`LatticeRingEngine::neg_mod`):
//! - `BRANCH-NEG-MOD-RING-MISMATCH`: Condition: `*payload.polynomial.ring() != params.ring`.
//!   Decision: ring descriptor equality guard refuses mismatched ring.
//!   Dependency: `RingPolynomial::ring`.
//!   Outcome: returns `Err(LatticeRingError::RingDescriptorMismatch { expected_degree, expected_modulus, actual_degree, actual_modulus })`.
//! - `BRANCH-NEG-MOD-SUCCESS`: Condition: `*payload.polynomial.ring() == params.ring`.
//!   Decision: maps `0` to `0` and nonzero `c` to `p - c` per index in constant time.
//!   Dependency: `subtle::ConditionallySelectable`, `RingPolynomial::try_new`.
//!   Outcome: returns `Ok(RingNegModSuccessReturn { negated })`.
//!
//! Branches (`LatticeRingEngine::scale_mod`):
//! - `BRANCH-SCALE-MOD-RING-MISMATCH`: Condition: `*payload.polynomial.ring() != params.ring`.
//!   Decision: ring descriptor equality guard refuses mismatched ring ahead of scalar range check.
//!   Dependency: `RingPolynomial::ring`.
//!   Outcome: returns `Err(LatticeRingError::RingDescriptorMismatch { expected_degree, expected_modulus, actual_degree, actual_modulus })`.
//! - `BRANCH-SCALE-MOD-SCALAR-EXCEEDS-MODULUS`: Condition: `*payload.polynomial.ring() == params.ring` and `params.scalar >= params.ring.modulus()`.
//!   Decision: canonical scalar guard refuses unreduced scalar `>= p`.
//!   Dependency: `PrimeRingDescriptor::modulus`.
//!   Outcome: returns `Err(LatticeRingError::ScalarExceedsModulus { modulus, actual_scalar: params.scalar })`.
//! - `BRANCH-SCALE-MOD-SUCCESS`: Condition: `*payload.polynomial.ring() == params.ring` and `params.scalar < params.ring.modulus()`.
//!   Decision: multiplies each residue by `params.scalar` via checked `u128` product and constant-time Barrett reduction modulo `p`.
//!   Dependency: `subtle::ConditionallySelectable`, `RingPolynomial::try_new`.
//!   Outcome: returns `Ok(RingScaleModSuccessReturn { scaled })`.
//!
//! Branches (`LatticeRingEngine::conjugate_automorphism`):
//! - `BRANCH-CONJUGATE-RING-MISMATCH`: Condition: `*payload.polynomial.ring() != params.ring`.
//!   Decision: ring descriptor equality guard refuses mismatched ring.
//!   Dependency: `RingPolynomial::ring`.
//!   Outcome: returns `Err(LatticeRingError::RingDescriptorMismatch { expected_degree, expected_modulus, actual_degree, actual_modulus })`.
//! - `BRANCH-CONJUGATE-SUCCESS`: Condition: `*payload.polynomial.ring() == params.ring`.
//!   Decision: evaluates `σ_{-1}(X) = -X^{d-1}` over `R_p` by preserving index `0` and placing constant-time `(p - c_{d - i}) mod p` at each index `i` in `1..d`.
//!   Dependency: `subtle::ConditionallySelectable`, `RingPolynomial::try_new`.
//!   Outcome: returns `Ok(RingConjugateAutomorphismSuccessReturn { conjugated })`.
//!
//! Branches (`LatticeRingEngine::embed_signed`):
//! - `BRANCH-EMBED-SIGNED-DEGREE-MISMATCH`: Condition: `payload.polynomial.degree() != params.ring.degree()`.
//!   Decision: degree equality guard refuses mismatched cyclotomic dimension.
//!   Dependency: `SignedPolynomial::degree`, `PrimeRingDescriptor::degree`.
//!   Outcome: returns `Err(LatticeRingError::DegreeMismatch { expected_degree, actual_degree })`.
//! - `BRANCH-EMBED-SIGNED-SUCCESS`: Condition: `payload.polynomial.degree() == params.ring.degree()`.
//!   Decision: reduces `c.unsigned_abs() % p` and conditionally negates modulo `p` in constant time when `c < 0`.
//!   Dependency: `subtle::ConditionallySelectable`, `RingPolynomial::try_new`.
//!   Outcome: returns `Ok(EmbedSignedSuccessReturn { polynomial })`.
//!
//! Branches (`LatticeRingEngine::center_lift`):
//! - `BRANCH-CENTER-LIFT-RING-MISMATCH`: Condition: `*payload.polynomial.ring() != params.ring`.
//!   Decision: ring descriptor equality guard refuses mismatched ring.
//!   Dependency: `RingPolynomial::ring`.
//!   Outcome: returns `Err(LatticeRingError::RingDescriptorMismatch { expected_degree, expected_modulus, actual_degree, actual_modulus })`.
//! - `BRANCH-CENTER-LIFT-SUCCESS`: Condition: `*payload.polynomial.ring() == params.ring`.
//!   Decision: lifts every canonical residue `c ∈ [0, p)` in constant time to `mod^± p` in `[-(p - 1)/2, (p - 1)/2]` via `i64::try_from` and conditional subtraction of `p`.
//!   Dependency: `subtle::ConditionallySelectable`, `SignedPolynomial::try_new`.
//!   Outcome: returns `Ok(CenterLiftSuccessReturn { centered })`.
//!
//! Branches (`LatticeRingEngine::signed_add`):
//! - `BRANCH-SIGNED-ADD-DEGREE-MISMATCH`: Condition: `payload.lhs.degree() != params.degree` or `payload.rhs.degree() != params.degree`.
//!   Decision: degree equality guard checks `lhs` then `rhs` and refuses mismatched degrees.
//!   Dependency: `SignedPolynomial::degree`.
//!   Outcome: returns `Err(LatticeRingError::DegreeMismatch { expected_degree, actual_degree })`.
//! - `BRANCH-SIGNED-ADD-OVERFLOW`: Condition: degrees match, and at the lowest offending `index` `lhs[index].checked_add(rhs[index])` is `None` or `Some(i64::MIN)`.
//!   Decision: ascending checked-addition scan halts at the lowest overflowing `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::SignedArithmeticOverflow { operation: SignedRingOperation::Add, index })`.
//! - `BRANCH-SIGNED-ADD-SUCCESS`: Condition: degrees match and every per-index sum lies within `(-i64::MAX)..=i64::MAX`.
//!   Decision: writes exact signed coefficient sums into `SignedPolynomial`.
//!   Dependency: `SignedPolynomial::try_new`.
//!   Outcome: returns `Ok(SignedAddSuccessReturn { sum })`.
//!
//! Branches (`LatticeRingEngine::signed_sub`):
//! - `BRANCH-SIGNED-SUB-DEGREE-MISMATCH`: Condition: `payload.lhs.degree() != params.degree` or `payload.rhs.degree() != params.degree`.
//!   Decision: degree equality guard checks `lhs` then `rhs` and refuses mismatched degrees.
//!   Dependency: `SignedPolynomial::degree`.
//!   Outcome: returns `Err(LatticeRingError::DegreeMismatch { expected_degree, actual_degree })`.
//! - `BRANCH-SIGNED-SUB-OVERFLOW`: Condition: degrees match, and at the lowest offending `index` `lhs[index].checked_sub(rhs[index])` is `None` or `Some(i64::MIN)`.
//!   Decision: ascending checked-subtraction scan halts at the lowest overflowing `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::SignedArithmeticOverflow { operation: SignedRingOperation::Sub, index })`.
//! - `BRANCH-SIGNED-SUB-SUCCESS`: Condition: degrees match and every per-index difference lies within `(-i64::MAX)..=i64::MAX`.
//!   Decision: writes exact signed coefficient differences into `SignedPolynomial`.
//!   Dependency: `SignedPolynomial::try_new`.
//!   Outcome: returns `Ok(SignedSubSuccessReturn { difference })`.
//!
//! Branches (`LatticeRingEngine::signed_conjugate`):
//! - `BRANCH-SIGNED-CONJUGATE-DEGREE-MISMATCH`: Condition: `payload.polynomial.degree() != params.degree`.
//!   Decision: degree equality guard refuses mismatched cyclotomic dimension.
//!   Dependency: `SignedPolynomial::degree`.
//!   Outcome: returns `Err(LatticeRingError::DegreeMismatch { expected_degree, actual_degree })`.
//! - `BRANCH-SIGNED-CONJUGATE-SUCCESS`: Condition: `payload.polynomial.degree() == params.degree`.
//!   Decision: evaluates `σ_{-1}(X) = -X^{d-1}` over `Z[X]/(X^d + 1)` by keeping index `0` and negating `c_{d - i}` at each index `i` in `1..d` via `checked_neg`.
//!   Dependency: `SignedPolynomial::try_new`.
//!   Outcome: returns `Ok(SignedConjugateSuccessReturn { conjugated })`.
//!
//! Branches (`LatticeRingEngine::signed_negacyclic_mul`):
//! - `BRANCH-SIGNED-MUL-DEGREE-MISMATCH`: Condition: `payload.lhs.degree() != params.degree` or `payload.rhs.degree() != params.degree`.
//!   Decision: degree equality guard checks `lhs` then `rhs` and refuses mismatched degrees.
//!   Dependency: `SignedPolynomial::degree`.
//!   Outcome: returns `Err(LatticeRingError::DegreeMismatch { expected_degree, actual_degree })`.
//! - `BRANCH-SIGNED-MUL-OVERFLOW@v2`: Condition: degrees match, and after lifting `payload.lhs` and `payload.rhs` into the `4` fixed `60`-bit `Q_k ≡ 1 (mod 512)` CRT limbs, multiplying `d / 2` quadratic slots, running the `4`-limb inverse transform, and reconstructing exact signed integer convolution coefficients via symmetric Garner mixed-radix CRT, the exact coefficient at the lowest offending output `index` in `0..d` lies outside `(-i64::MAX)..=i64::MAX`.
//!   Decision: ascending output-index range check on the Garner-reconstructed exact integer convolution coefficients halts at the lowest `index` outside `(-i64::MAX)..=i64::MAX`, scrubbing temporary CRT-NTT buffers via `zeroize::Zeroize` before returning.
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(LatticeRingError::SignedArithmeticOverflow { operation: SignedRingOperation::NegacyclicMul, index })`.
//! - `BRANCH-SIGNED-MUL-SUCCESS@v2`: Condition: degrees match and every exact negacyclic convolution coefficient of `payload.lhs * payload.rhs` in `Z[X]/(X^d + 1)` lies within `(-i64::MAX)..=i64::MAX`.
//!   Decision: lifts `payload.lhs` and `payload.rhs` into the `4` fixed `60`-bit `Q_k ≡ 1 (mod 512)` CRT limbs, executes the incomplete negacyclic forward NTT on each operand, multiplies all `d / 2` quadratic slots modulo `(X^2 - ζ_i)`, runs the `4`-limb inverse NTT, reconstructs exact signed integer coefficients via symmetric Garner mixed-radix CRT (`d * (i64::MAX)^2 < 2^{134} < (∏ Q_k - 1) / 2`), scrubs temporary CRT-NTT buffers via `zeroize::Zeroize`, and narrows each exact coefficient via `i64::try_from` into `SignedPolynomial`.
//!   Dependency: `SignedPolynomial::try_new`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(SignedNegacyclicMulSuccessReturn { product })`.
//!
//! Branches (`LatticeRingEngine::signed_negacyclic_inner_product`):
//! - `BRANCH-SIGNED-INNER-PRODUCT-DIMENSION-OUT-OF-BOUNDS`: Condition: `payload.lhs.is_empty()` or `payload.lhs.len() > MAX_MODULE_DIMENSION`.
//!   Decision: module dimension guard refuses empty or over-limit vectors ahead of length and degree checks.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::ModuleDimensionOutOfBounds { min_dimension: 1, max_dimension: MAX_MODULE_DIMENSION, actual_dimension: payload.lhs.len() })`.
//! - `BRANCH-SIGNED-INNER-PRODUCT-LENGTH-MISMATCH`: Condition: `payload.lhs.len()` lies within `1..=MAX_MODULE_DIMENSION` and `payload.lhs.len() != payload.rhs.len()`.
//!   Decision: vector arity guard refuses unequal `lhs` and `rhs` slice lengths.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::VectorLengthMismatch { lhs_len: payload.lhs.len(), rhs_len: payload.rhs.len() })`.
//! - `BRANCH-SIGNED-INNER-PRODUCT-DEGREE-MISMATCH`: Condition: `lhs` and `rhs` share length in `1..=MAX_MODULE_DIMENSION`, and at the lowest offending `index` `payload.lhs[index].degree() != params.degree` or `payload.rhs[index].degree() != params.degree`.
//!   Decision: ascending scan checks `lhs[index]` then `rhs[index]` against `params.degree` and halts at the lowest mismatch.
//!   Dependency: `SignedPolynomial::degree`.
//!   Outcome: returns `Err(LatticeRingError::DegreeMismatch { expected_degree, actual_degree })`.
//! - `BRANCH-SIGNED-INNER-PRODUCT-OVERFLOW`: Condition: `lhs` and `rhs` share length in `1..=MAX_MODULE_DIMENSION` with every element matching `params.degree`, and after transforming each input polynomial once across the `4` fixed `60`-bit `Q_k ≡ 1 (mod 512)` CRT limbs, multiply-accumulating all `m` `d / 2`-slot quadratic products, running one `4`-limb inverse transform, and reconstructing exact signed integer coefficients via symmetric Garner mixed-radix CRT, the exact coefficient at the lowest offending output `index` in `0..d` lies outside `(-i64::MAX)..=i64::MAX`.
//!   Decision: ascending output-index range check on the Garner-reconstructed exact integer inner-product coefficients halts at the lowest `index` outside `(-i64::MAX)..=i64::MAX`, scrubbing temporary CRT-NTT buffers via `zeroize::Zeroize` before returning.
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(LatticeRingError::SignedArithmeticOverflow { operation: SignedRingOperation::NegacyclicInnerProduct, index })`.
//! - `BRANCH-SIGNED-INNER-PRODUCT-SUCCESS`: Condition: `lhs` and `rhs` share length in `1..=MAX_MODULE_DIMENSION` with every element matching `params.degree`, and every exact integer coefficient of `∑_{i=0}^{m-1} payload.lhs[i] * payload.rhs[i]` in `Z[X]/(X^d + 1)` lies within `(-i64::MAX)..=i64::MAX`.
//!   Decision: lifts each `payload.lhs[i]` and `payload.rhs[i]` into the `4` fixed `60`-bit `Q_k ≡ 1 (mod 512)` CRT limbs and executes one incomplete negacyclic forward NTT per input polynomial, multiply-accumulates all `m` `d / 2`-slot quadratic products modulo `(X^2 - ζ_j)` across the `4` CRT limbs (`m * d * (i64::MAX)^2 < 2^{142} < (∏ Q_k - 1) / 2` with zero modular wrap), runs one `4`-limb inverse NTT, reconstructs exact signed integer coefficients via symmetric Garner mixed-radix CRT, scrubs temporary CRT-NTT buffers via `zeroize::Zeroize`, and narrows each exact coefficient via `i64::try_from` into `SignedPolynomial`.
//!   Dependency: `SignedPolynomial::try_new`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(SignedNegacyclicInnerProductSuccessReturn { inner_product })`.
//!
//! Branches (`LatticeRingEngine::ntt_forward`):
//! - `BRANCH-NTT-FORWARD-RING-MISMATCH`: Condition: `*payload.polynomial.ring() != params.ring`.
//!   Decision: ring descriptor equality guard refuses mismatched ring ahead of butterfly evaluation.
//!   Dependency: `RingPolynomial::ring`.
//!   Outcome: returns `Err(LatticeRingError::RingDescriptorMismatch { expected_degree, expected_modulus, actual_degree, actual_modulus })`.
//! - `BRANCH-NTT-FORWARD-NATIVE`: Condition: `*payload.polynomial.ring() == params.ring` and `params.ring.splitting_kind() == ModulusSplittingKind::IncompleteNttNative`.
//!   Decision: executes `7` (`Primary256`) or `6` (`Subring128`) Cooley–Tukey incomplete negacyclic butterfly layers directly in `Z_p` into `d / 2` degree-`2` `QuadraticSlot`s.
//!   Dependency: `PrimeRingDescriptor::splitting_kind`, `CyclotomicDegree::ntt_layers`.
//!   Outcome: returns `Ok(NttForwardSuccessReturn { ntt_polynomial })`.
//! - `BRANCH-NTT-FORWARD-CRT-FIVE-MOD-EIGHT`: Condition: `*payload.polynomial.ring() == params.ring` and `params.ring.splitting_kind() == ModulusSplittingKind::FiveModEight`.
//!   Decision: center-lifts `payload.polynomial` into `[-(p - 1)/2, (p - 1)/2]` and executes `7` (`Primary256`) or `6` (`Subring128`) Cooley–Tukey incomplete negacyclic butterfly layers across each of the `4` fixed `60`-bit `Q_k ≡ 1 (mod 512)` CRT limbs with tracked magnitude bound `(p - 1) / 2`.
//!   Dependency: `LatticeRingEngine::center_lift`, `PrimeRingDescriptor::splitting_kind`.
//!   Outcome: returns `Ok(NttForwardSuccessReturn { ntt_polynomial })`.
//!
//! Branches (`LatticeRingEngine::ntt_inverse`):
//! - `BRANCH-NTT-INVERSE-RING-MISMATCH`: Condition: `*payload.ntt_polynomial.ring() != params.ring`.
//!   Decision: ring descriptor equality guard refuses mismatched ring ahead of inverse butterfly evaluation.
//!   Dependency: `NttPolynomial::ring`.
//!   Outcome: returns `Err(LatticeRingError::RingDescriptorMismatch { expected_degree, expected_modulus, actual_degree, actual_modulus })`.
//! - `BRANCH-NTT-INVERSE-NATIVE`: Condition: `*payload.ntt_polynomial.ring() == params.ring` and `params.ring.splitting_kind() == ModulusSplittingKind::IncompleteNttNative`.
//!   Decision: executes `7` (`Primary256`) or `6` (`Subring128`) Gentleman–Sande incomplete negacyclic inverse butterfly layers and scales each residue by `(d / 2)^{-1} mod p` in `Z_p`.
//!   Dependency: `PrimeRingDescriptor::splitting_kind`, `RingPolynomial::try_new`.
//!   Outcome: returns `Ok(NttInverseSuccessReturn { polynomial })`.
//! - `BRANCH-NTT-INVERSE-CRT-FIVE-MOD-EIGHT`: Condition: `*payload.ntt_polynomial.ring() == params.ring` and `params.ring.splitting_kind() == ModulusSplittingKind::FiveModEight`.
//!   Decision: executes `7` (`Primary256`) or `6` (`Subring128`) Gentleman–Sande inverse butterfly layers across all `4` `Q_k` CRT limbs, reconstructs exact signed integer convolution coefficients via symmetric Garner mixed-radix CRT, and reduces each coefficient modulo `p` into `[0, p)`.
//!   Dependency: `PrimeRingDescriptor::splitting_kind`, `RingPolynomial::try_new`.
//!   Outcome: returns `Ok(NttInverseSuccessReturn { polynomial })`.
//!
//! Branches (`LatticeRingEngine::ntt_add`):
//! - `BRANCH-NTT-ADD-RING-MISMATCH`: Condition: `*payload.lhs.ring() != params.ring` or `*payload.rhs.ring() != params.ring`.
//!   Decision: ring descriptor equality guard checks `lhs` then `rhs` and refuses mismatched rings.
//!   Dependency: `NttPolynomial::ring`.
//!   Outcome: returns `Err(LatticeRingError::RingDescriptorMismatch { expected_degree, expected_modulus, actual_degree, actual_modulus })`.
//! - `BRANCH-NTT-ADD-SUCCESS`: Condition: `*payload.lhs.ring() == params.ring` and `*payload.rhs.ring() == params.ring`.
//!   Decision: sums `d / 2` `QuadraticSlot`s component-wise (re-centering `FiveModEight` CRT operands via `ntt_inverse` and `ntt_forward` first whenever tracked integer magnitude `lhs_bound + rhs_bound` would exceed `(∏ Q_k - 1) / 2`).
//!   Dependency: `LatticeRingEngine::ntt_inverse`, `LatticeRingEngine::ntt_forward`.
//!   Outcome: returns `Ok(NttAddSuccessReturn { sum })`.
//!
//! Branches (`LatticeRingEngine::ntt_pointwise_mul`):
//! - `BRANCH-NTT-MUL-RING-MISMATCH`: Condition: `*payload.lhs.ring() != params.ring` or `*payload.rhs.ring() != params.ring`.
//!   Decision: ring descriptor equality guard checks `lhs` then `rhs` and refuses mismatched rings.
//!   Dependency: `NttPolynomial::ring`.
//!   Outcome: returns `Err(LatticeRingError::RingDescriptorMismatch { expected_degree, expected_modulus, actual_degree, actual_modulus })`.
//! - `BRANCH-NTT-MUL-SUCCESS`: Condition: `*payload.lhs.ring() == params.ring` and `*payload.rhs.ring() == params.ring`.
//!   Decision: multiplies all `d / 2` degree-`2` `QuadraticSlot`s modulo `(X^2 - ζ_i)` (re-centering `FiveModEight` CRT operands via `ntt_inverse` and `ntt_forward` first whenever `d * lhs_bound * rhs_bound` would exceed `(∏ Q_k - 1) / 2`).
//!   Dependency: `LatticeRingEngine::ntt_inverse`, `LatticeRingEngine::ntt_forward`.
//!   Outcome: returns `Ok(NttPointwiseMulSuccessReturn { product })`.
//!
//! Branches (`LatticeRingEngine::ntt_inner_product`):
//! - `BRANCH-NTT-INNER-PRODUCT-DIMENSION-OUT-OF-BOUNDS`: Condition: `payload.lhs.is_empty()` or `payload.lhs.len() > MAX_MODULE_DIMENSION`.
//!   Decision: module dimension guard refuses empty or over-limit vectors ahead of length and ring checks.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::ModuleDimensionOutOfBounds { min_dimension: 1, max_dimension: MAX_MODULE_DIMENSION, actual_dimension: payload.lhs.len() })`.
//! - `BRANCH-NTT-INNER-PRODUCT-LENGTH-MISMATCH`: Condition: `payload.lhs.len()` lies within `1..=MAX_MODULE_DIMENSION` and `payload.lhs.len() != payload.rhs.len()`.
//!   Decision: vector arity guard refuses unequal `lhs` and `rhs` slice lengths.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::VectorLengthMismatch { lhs_len: payload.lhs.len(), rhs_len: payload.rhs.len() })`.
//! - `BRANCH-NTT-INNER-PRODUCT-RING-MISMATCH`: Condition: `lhs` and `rhs` share length in `1..=MAX_MODULE_DIMENSION`, and at the lowest offending `index` `*payload.lhs[index].ring() != params.ring` or `*payload.rhs[index].ring() != params.ring`.
//!   Decision: ascending scan checks `lhs[index]` then `rhs[index]` against `params.ring` and halts at the lowest mismatch.
//!   Dependency: `NttPolynomial::ring`.
//!   Outcome: returns `Err(LatticeRingError::RingDescriptorMismatch { expected_degree, expected_modulus, actual_degree, actual_modulus })`.
//! - `BRANCH-NTT-INNER-PRODUCT-SUCCESS`: Condition: `lhs` and `rhs` share length in `1..=MAX_MODULE_DIMENSION` and every element matches `params.ring`.
//!   Decision: accumulates all `m` quadratic-slot products in the NTT domain (re-centering any `FiveModEight` accumulator ahead of `(∏ Q_k - 1) / 2` exhaustion).
//!   Dependency: `LatticeRingEngine::ntt_pointwise_mul`, `LatticeRingEngine::ntt_add`.
//!   Outcome: returns `Ok(NttInnerProductSuccessReturn { inner_product })`.
//!
//! Branches (`LatticeRingEngine::multiply_polynomials`):
//! - `BRANCH-MULTIPLY-POLY-RING-MISMATCH`: Condition: `*payload.lhs.ring() != params.ring` or `*payload.rhs.ring() != params.ring`.
//!   Decision: ring descriptor equality guard checks `lhs` then `rhs` and refuses mismatched rings.
//!   Dependency: `RingPolynomial::ring`.
//!   Outcome: returns `Err(LatticeRingError::RingDescriptorMismatch { expected_degree, expected_modulus, actual_degree, actual_modulus })`.
//! - `BRANCH-MULTIPLY-POLY-SUCCESS`: Condition: `*payload.lhs.ring() == params.ring` and `*payload.rhs.ring() == params.ring`.
//!   Decision: transforms `lhs` and `rhs` via `ntt_forward`, multiplies slots via `ntt_pointwise_mul`, and inverts via `ntt_inverse`.
//!   Dependency: `LatticeRingEngine::ntt_forward`, `LatticeRingEngine::ntt_pointwise_mul`, `LatticeRingEngine::ntt_inverse`.
//!   Outcome: returns `Ok(RingMultiplySuccessReturn { product })`.
//!
//! Branches (`LatticeRingEngine::crt_embed_signed`):
//! - `BRANCH-CRT-EMBED-DEGREE-MISMATCH`: Condition: `payload.polynomial.degree() != params.crt_ring.degree()`.
//!   Decision: degree equality guard refuses mismatched cyclotomic dimension.
//!   Dependency: `SignedPolynomial::degree`, `CompositeCrtRingDescriptor::degree`.
//!   Outcome: returns `Err(LatticeRingError::DegreeMismatch { expected_degree, actual_degree })`.
//! - `BRANCH-CRT-EMBED-SUCCESS`: Condition: `payload.polynomial.degree() == params.crt_ring.degree()`.
//!   Decision: projects `payload.polynomial` onto `primary_ring` (`p`) and `auxiliary_ring` (`q_2`) via `embed_signed`.
//!   Dependency: `LatticeRingEngine::embed_signed`, `CrtRingPolynomial::try_new`.
//!   Outcome: returns `Ok(CrtEmbedSignedSuccessReturn { crt_polynomial })`.
//!
//! Branches (`LatticeRingEngine::crt_multiply`):
//! - `BRANCH-CRT-MUL-DESCRIPTOR-MISMATCH`: Condition: `*payload.lhs.crt_ring() != params.crt_ring` or `*payload.rhs.crt_ring() != params.crt_ring`.
//!   Decision: composite CRT descriptor guard checks `lhs` then `rhs` and refuses mismatched `(p, q_2)` pairs.
//!   Dependency: `CrtRingPolynomial::crt_ring`.
//!   Outcome: returns `Err(LatticeRingError::CrtDescriptorMismatch { expected_primary, expected_auxiliary, actual_primary, actual_auxiliary })`.
//! - `BRANCH-CRT-MUL-SUCCESS`: Condition: `*payload.lhs.crt_ring() == params.crt_ring` and `*payload.rhs.crt_ring() == params.crt_ring`.
//!   Decision: multiplies primary components modulo `p` and auxiliary components modulo `q_2` via `multiply_polynomials`.
//!   Dependency: `LatticeRingEngine::multiply_polynomials`, `CrtRingPolynomial::try_new`.
//!   Outcome: returns `Ok(CrtMultiplySuccessReturn { product })`.
//!
//! Branches (`LatticeRingEngine::crt_reconstruct_centered`):
//! - `BRANCH-CRT-RECONSTRUCT-DESCRIPTOR-MISMATCH`: Condition: `*payload.crt_polynomial.crt_ring() != params.crt_ring`.
//!   Decision: composite CRT descriptor guard refuses mismatched `(p, q_2)` descriptor.
//!   Dependency: `CrtRingPolynomial::crt_ring`.
//!   Outcome: returns `Err(LatticeRingError::CrtDescriptorMismatch { expected_primary, expected_auxiliary, actual_primary, actual_auxiliary })`.
//! - `BRANCH-CRT-RECONSTRUCT-SUCCESS`: Condition: `*payload.crt_polynomial.crt_ring() == params.crt_ring`.
//!   Decision: reconstructs canonical `u128` residues modulo `q = p * q_2` via Garner's mixed-radix formula using `primary_inv_mod_auxiliary` and center-lifts each entry into `[-(q - 1)/2, (q - 1)/2]` (`i128`).
//!   Dependency: `CompositeCrtRingDescriptor::composite_modulus`, `CompositeCrtRingDescriptor::primary_inv_mod_auxiliary`.
//!   Outcome: returns `Ok(CrtReconstructCenteredSuccessReturn { centered_coefficients })`.
//!
//! Branches (`LatticeRingEngine::split_d256_to_d128_subring` and `join_d128_subring_to_d256`):
//! - `BRANCH-SUBRING-SPLIT-INVALID-DEGREE`: Condition: `payload.polynomial.degree() != CyclotomicDegree::Primary256`.
//!   Decision: subring domain guard refuses already-split `Subring128` input.
//!   Dependency: `SignedPolynomial::degree`.
//!   Outcome: returns `Err(LatticeRingError::SubringDegreeInvalid { expected_degree: CyclotomicDegree::Primary256, actual_degree: CyclotomicDegree::Subring128 })`.
//! - `BRANCH-SUBRING-SPLIT-SUCCESS`: Condition: `payload.polynomial.degree() == CyclotomicDegree::Primary256`.
//!   Decision: separates `f(X) = even_half(X^2) + X * odd_half(X^2)` isometrically into two `CyclotomicDegree::Subring128` `SignedPolynomial` halves.
//!   Dependency: `SignedPolynomial::try_new`.
//!   Outcome: returns `Ok(SplitD256ToD128SuccessReturn { even_half, odd_half })`.
//! - `BRANCH-SUBRING-JOIN-INVALID-DEGREE`: Condition: `payload.even_half.degree() != CyclotomicDegree::Subring128` or `payload.odd_half.degree() != CyclotomicDegree::Subring128`.
//!   Decision: subring codomain guard checks `even_half` then `odd_half` and refuses `Primary256` halves.
//!   Dependency: `SignedPolynomial::degree`.
//!   Outcome: returns `Err(LatticeRingError::SubringDegreeInvalid { expected_degree: CyclotomicDegree::Subring128, actual_degree: CyclotomicDegree::Primary256 })`.
//! - `BRANCH-SUBRING-JOIN-SUCCESS`: Condition: both `payload.even_half` and `payload.odd_half` carry `CyclotomicDegree::Subring128`.
//!   Decision: interleaves `even_half[i]` at `2 * i` and `odd_half[i]` at `2 * i + 1` into `CyclotomicDegree::Primary256`.
//!   Dependency: `SignedPolynomial::try_new`.
//!   Outcome: returns `Ok(JoinD128ToD256SuccessReturn { combined })`.
//!
//! Branches (`LatticeRingEngine::decompose_radix_2_18` and `recombine_radix_2_18`):
//! - `BRANCH-RADIX-DECOMPOSE-LIMB-COUNT-OUT-OF-BOUNDS`: Condition: `params.limb_count == 0` or `params.limb_count > MAX_RADIX_2_18_LIMBS` (`3`).
//!   Decision: limb-arity guard refuses zero or `> 3` limbs ahead of degree and range checks.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::RadixLimbCountOutOfBounds { min_limbs: 1, max_limbs: MAX_RADIX_2_18_LIMBS, actual_limbs: params.limb_count })`.
//! - `BRANCH-RADIX-DECOMPOSE-DEGREE-MISMATCH`: Condition: `params.limb_count` lies within `1..=MAX_RADIX_2_18_LIMBS` and `payload.polynomial.degree() != params.target_ring.degree()`.
//!   Decision: degree equality guard refuses mismatched source polynomial and `target_ring` degrees.
//!   Dependency: `SignedPolynomial::degree`, `PrimeRingDescriptor::degree`.
//!   Outcome: returns `Err(LatticeRingError::DegreeMismatch { expected_degree, actual_degree })`.
//! - `BRANCH-RADIX-DECOMPOSE-OUT-OF-RANGE`: Condition: limb count and degree match, and at the lowest offending coefficient `index` extracting `params.limb_count` balanced digits in `RADIX_2_18_MIN_DIGIT..=RADIX_2_18_MAX_DIGIT` (`-131_072..=131_071`) leaves a nonzero residual carry.
//!   Decision: ascending coefficient scan halts at the lowest unrepresentable `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::RadixDecompositionOutOfRange { index, limb_count: params.limb_count })`.
//! - `BRANCH-RADIX-DECOMPOSE-SUCCESS`: Condition: limb count lies within `1..=MAX_RADIX_2_18_LIMBS`, degree matches `params.target_ring`, and every coefficient decomposes with zero residual carry.
//!   Decision: builds `params.limb_count` canonical balanced `SignedPolynomial` limbs and embeds each limb into `params.target_ring` (`u64`).
//!   Dependency: `SignedPolynomial::try_new`, `LatticeRingEngine::embed_signed`.
//!   Outcome: returns `Ok(DecomposeRadix2Pow18SuccessReturn { split })`.
//! - `BRANCH-RADIX-RECOMBINE-LIMB-COUNT-OUT-OF-BOUNDS`: Condition: `payload.signed_limbs.is_empty()` or `payload.signed_limbs.len() > MAX_RADIX_2_18_LIMBS` (`3`).
//!   Decision: limb-arity guard refuses empty or `> 3` limb slices ahead of degree and digit checks.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::RadixLimbCountOutOfBounds { min_limbs: 1, max_limbs: MAX_RADIX_2_18_LIMBS, actual_limbs: payload.signed_limbs.len() })`.
//! - `BRANCH-RADIX-RECOMBINE-DEGREE-MISMATCH`: Condition: limb count lies within `1..=MAX_RADIX_2_18_LIMBS`, and at the lowest offending limb `payload.signed_limbs[limb_index].degree() != params.degree`.
//!   Decision: ascending limb degree check refuses mismatched cyclotomic dimension.
//!   Dependency: `SignedPolynomial::degree`.
//!   Outcome: returns `Err(LatticeRingError::DegreeMismatch { expected_degree, actual_degree })`.
//! - `BRANCH-RADIX-RECOMBINE-LIMB-OUT-OF-BOUNDS`: Condition: limb count and degrees match, and at the lowest offending `(limb_index, coefficient_index)` the digit falls outside `RADIX_2_18_MIN_DIGIT..=RADIX_2_18_MAX_DIGIT` (`-131_072..=131_071`).
//!   Decision: ascending canonical-digit check refuses non-canonical malleable limb representations.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::RadixLimbValueOutOfBounds { limb_index, coefficient_index, min_value: RADIX_2_18_MIN_DIGIT, max_value: RADIX_2_18_MAX_DIGIT, actual_value })`.
//! - `BRANCH-RADIX-RECOMBINE-SUCCESS`: Condition: limb count lies within `1..=MAX_RADIX_2_18_LIMBS`, every limb matches `params.degree`, and every digit lies within `-131_072..=131_071`.
//!   Decision: evaluates `∑_{l=0}^{L-1} d_l * 262_144^l` via checked `i128` accumulation and `i64::try_from`.
//!   Dependency: `SignedPolynomial::try_new`.
//!   Outcome: returns `Ok(RecombineRadix2Pow18SuccessReturn { recombined })`.
//!
//! Branches (`LatticeRingEngine::polynomial_norms`, `vector_norms`, and `check_norm_bounds`):
//! - `BRANCH-POLY-NORMS-DEGREE-MISMATCH`: Condition: `payload.polynomial.degree() != params.degree`.
//!   Decision: degree equality guard refuses mismatched cyclotomic dimension.
//!   Dependency: `SignedPolynomial::degree`.
//!   Outcome: returns `Err(LatticeRingError::DegreeMismatch { expected_degree, actual_degree })`.
//! - `BRANCH-POLY-NORMS-SQUARED-OVERFLOW`: Condition: degree matches `params.degree`, and at the lowest offending `coefficient_index` checked `u128` squared-norm accumulation overflows `u128`.
//!   Decision: ascending checked `u128` `checked_mul` and `checked_add` scan halts at `coefficient_index`.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::NormSquaredOverflow { polynomial_index: 0, coefficient_index })`.
//! - `BRANCH-POLY-NORMS-SUCCESS`: Condition: degree matches `params.degree` and `∑_{i=0}^{d-1} |c_i|^2` fits in `u128`.
//!   Decision: computes exact integer `linf_norm: u64` and `l2_norm_squared: u128` with zero floating-point rounding.
//!   Dependency: none.
//!   Outcome: returns `Ok(PolynomialNormsSuccessReturn { linf_norm, l2_norm_squared })`.
//! - `BRANCH-VECTOR-NORMS-DIMENSION-OUT-OF-BOUNDS`: Condition: `payload.polynomials.is_empty()` or `payload.polynomials.len() > MAX_MODULE_DIMENSION`.
//!   Decision: module dimension guard refuses empty or over-limit polynomial slices ahead of per-polynomial checks.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::ModuleDimensionOutOfBounds { min_dimension: 1, max_dimension: MAX_MODULE_DIMENSION, actual_dimension: payload.polynomials.len() })`.
//! - `BRANCH-VECTOR-NORMS-DEGREE-MISMATCH`: Condition: vector length lies within `1..=MAX_MODULE_DIMENSION`, and at the lowest offending `polynomial_index` `payload.polynomials[polynomial_index].degree() != params.degree`.
//!   Decision: ascending degree scan halts at the lowest mismatched `polynomial_index`.
//!   Dependency: `SignedPolynomial::degree`.
//!   Outcome: returns `Err(LatticeRingError::DegreeMismatch { expected_degree, actual_degree })`.
//! - `BRANCH-VECTOR-NORMS-SQUARED-OVERFLOW`: Condition: vector length and degrees match, and at the lowest offending `(polynomial_index, coefficient_index)` checked `u128` squared-norm accumulation overflows `u128`.
//!   Decision: ascending checked `u128` scan halts at `(polynomial_index, coefficient_index)`.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::NormSquaredOverflow { polynomial_index, coefficient_index })`.
//! - `BRANCH-VECTOR-NORMS-SUCCESS`: Condition: vector length lies within `1..=MAX_MODULE_DIMENSION`, all degrees match `params.degree`, and `∑_{j,i} |c_{j,i}|^2` fits in `u128`.
//!   Decision: aggregates `max_j linf_norm_j` and checked `u128` `∑_j l2_norm_squared_j`.
//!   Dependency: `LatticeRingEngine::polynomial_norms`.
//!   Outcome: returns `Ok(VectorNormsSuccessReturn { linf_norm, l2_norm_squared })`.
//! - `BRANCH-NORM-CHECK-DELEGATION-FAILURE`: Condition: `vector_norms` over `payload` fails with `ModuleDimensionOutOfBounds`, `DegreeMismatch`, or `NormSquaredOverflow`.
//!   Decision: surfaces the `vector_norms` error unchanged ahead of threshold comparison.
//!   Dependency: `LatticeRingEngine::vector_norms`.
//!   Outcome: returns `Err(LatticeRingError)` carrying the exact `vector_norms` error intact.
//! - `BRANCH-NORM-CHECK-BOUND-EXCEEDED`: Condition: `vector_norms` succeeds, and `linf_norm > params.max_linf` or `l2_norm_squared > params.max_l2_squared`.
//!   Decision: exact integer threshold comparison rejects out-of-bound witness or noise vector.
//!   Dependency: `LatticeRingEngine::vector_norms`.
//!   Outcome: returns `Err(LatticeRingError::NormBoundExceeded { actual_linf: linf_norm, max_linf: params.max_linf, actual_l2_squared: l2_norm_squared, max_l2_squared: params.max_l2_squared })`.
//! - `BRANCH-NORM-CHECK-SUCCESS`: Condition: `vector_norms` succeeds with `linf_norm <= params.max_linf` and `l2_norm_squared <= params.max_l2_squared`.
//!   Decision: exact integer `‖·‖_∞` and `‖·‖_2^2` threshold comparisons succeed.
//!   Dependency: `LatticeRingEngine::vector_norms`.
//!   Outcome: returns `Ok(CheckNormBoundsSuccessReturn { linf_norm, l2_norm_squared })`.
//!
//! Branches (`LatticeRingEngine::pack_u64le_coeffs` and `unpack_u64le_coeffs`):
//! - `BRANCH-PACK-U64LE-RING-MISMATCH`: Condition: `*payload.polynomial.ring() != params.ring`.
//!   Decision: ring descriptor equality guard refuses mismatched ring ahead of `u64le` serialization.
//!   Dependency: `RingPolynomial::ring`.
//!   Outcome: returns `Err(LatticeRingError::RingDescriptorMismatch { expected_degree, expected_modulus, actual_degree, actual_modulus })`.
//! - `BRANCH-PACK-U64LE-SUCCESS`: Condition: `*payload.polynomial.ring() == params.ring`.
//!   Decision: serializes `d` canonical residues in ascending index order via `u64::to_le_bytes` (`2048` bytes for `Primary256`, `1024` bytes for `Subring128`) and validates through `LittleEndianU64Coeffs::try_new` (`BS33`).
//!   Dependency: `LittleEndianU64Coeffs::try_new`.
//!   Outcome: returns `Ok(PackU64LeCoeffsSuccessReturn { packed })`.
//! - `BRANCH-UNPACK-U64LE-ENDIAN-BOUNDARY-REFUSAL`: Condition: `LittleEndianU64Coeffs::try_new` over `(params.ring.modulus(), payload.bytes)` fails on empty/over-ceiling byte length, non-`MERKLE_U64LE_BYTES` alignment, or lowest-index residue `>= params.ring.modulus()`.
//!   Decision: delegates `BS33` little-endian boundary validation to `LittleEndianU64Coeffs::try_new` and surfaces its `EndianBoundaryError` unchanged.
//!   Dependency: `LittleEndianU64Coeffs::try_new`.
//!   Outcome: returns `Err(LatticeRingError::EndianBoundary(err))`.
//! - `BRANCH-UNPACK-U64LE-COUNT-MISMATCH`: Condition: `LittleEndianU64Coeffs::try_new` succeeds and `packed.coefficients().len() != params.ring.degree().degree()`.
//!   Decision: exact degree arity check refuses truncated or trailing `8`-byte coefficient words.
//!   Dependency: `LittleEndianU64Coeffs::try_new`, `LittleEndianU64Coeffs::coefficients`.
//!   Outcome: returns `Err(LatticeRingError::CoefficientCountMismatch { expected_count, actual_count })`.
//! - `BRANCH-UNPACK-U64LE-SUCCESS`: Condition: `LittleEndianU64Coeffs::try_new` succeeds with `packed.coefficients().len() == params.ring.degree().degree()`.
//!   Decision: constructs `RingPolynomial` over the validated canonical `u64` coefficient slice.
//!   Dependency: `LittleEndianU64Coeffs::try_new`, `RingPolynomial::try_new`.
//!   Outcome: returns `Ok(UnpackU64LeCoeffsSuccessReturn { polynomial })`.
//!
//! Branches (`LatticeRingEngine::pack_bit_packed_polynomial`, `unpack_bit_packed_polynomial`, `pack_signed_bit_packed_polynomial`, and `unpack_signed_bit_packed_polynomial`):
//! - `BRANCH-BIT-PACK-RING-MISMATCH`: Condition: `*payload.polynomial.ring() != params.ring`.
//!   Decision: ring descriptor equality guard refuses mismatched ring ahead of bit-width check.
//!   Dependency: `RingPolynomial::ring`.
//!   Outcome: returns `Err(LatticeRingError::RingDescriptorMismatch { expected_degree, expected_modulus, actual_degree, actual_modulus })`.
//! - `BRANCH-BIT-PACK-WIDTH-OUT-OF-BOUNDS`: Condition: ring matches `params.ring`, and `params.bit_width < params.ring.modulus_bits()` or `params.bit_width > MAX_UNSIGNED_BIT_PACK_WIDTH` (`62`).
//!   Decision: bit-width guard refuses truncating widths `< modulus_bits` or widths `> 62`.
//!   Dependency: `PrimeRingDescriptor::modulus_bits`.
//!   Outcome: returns `Err(LatticeRingError::BitWidthOutOfBounds { min_bits: params.ring.modulus_bits(), max_bits: MAX_UNSIGNED_BIT_PACK_WIDTH, actual_bits: params.bit_width })`.
//! - `BRANCH-BIT-PACK-SUCCESS`: Condition: ring matches `params.ring` and `params.bit_width` lies within `params.ring.modulus_bits()..=MAX_UNSIGNED_BIT_PACK_WIDTH`.
//!   Decision: packs `d` ascending little-endian bitfields into exact `(d / 8) * usize::try_from(params.bit_width)` bytes with zero partial trailing bits.
//!   Dependency: `PrimeRingDescriptor::modulus_bits`.
//!   Outcome: returns `Ok(PackBitPackedPolynomialSuccessReturn { bytes })`.
//! - `BRANCH-BIT-UNPACK-WIDTH-OUT-OF-BOUNDS`: Condition: `params.bit_width < params.ring.modulus_bits()` or `params.bit_width > MAX_UNSIGNED_BIT_PACK_WIDTH` (`62`).
//!   Decision: bit-width guard refuses out-of-range bit width ahead of byte-slice inspection.
//!   Dependency: `PrimeRingDescriptor::modulus_bits`.
//!   Outcome: returns `Err(LatticeRingError::BitWidthOutOfBounds { min_bits: params.ring.modulus_bits(), max_bits: MAX_UNSIGNED_BIT_PACK_WIDTH, actual_bits: params.bit_width })`.
//! - `BRANCH-BIT-UNPACK-BYTE-LENGTH-MISMATCH`: Condition: `params.bit_width` is valid and `payload.bytes.len() != (d / 8) * usize::try_from(params.bit_width)`.
//!   Decision: exact byte-length guard refuses truncated or trailing bit-packed bytes.
//!   Dependency: `CyclotomicDegree::degree`.
//!   Outcome: returns `Err(LatticeRingError::PackedByteLengthMismatch { expected_bytes, actual_bytes: payload.bytes.len() })`.
//! - `BRANCH-BIT-UNPACK-VALUE-OUT-OF-RANGE`: Condition: `bit_width` and byte length match, and at the lowest offending `index` unpacked `actual_value >= params.ring.modulus()`.
//!   Decision: ascending unpacked-residue check halts at the lowest non-canonical `index`.
//!   Dependency: `PrimeRingDescriptor::modulus`.
//!   Outcome: returns `Err(LatticeRingError::BitPackedValueOutOfRange { index, max_inclusive: params.ring.modulus() - 1, actual_value })`.
//! - `BRANCH-BIT-UNPACK-SUCCESS`: Condition: `bit_width` and byte length match and every unpacked residue is `< params.ring.modulus()`.
//!   Decision: constructs `RingPolynomial` over the unpacked canonical residues.
//!   Dependency: `RingPolynomial::try_new`.
//!   Outcome: returns `Ok(UnpackBitPackedPolynomialSuccessReturn { polynomial })`.
//! - `BRANCH-SIGNED-BIT-PACK-DEGREE-MISMATCH`: Condition: `payload.polynomial.degree() != params.degree`.
//!   Decision: degree equality guard refuses mismatched cyclotomic dimension.
//!   Dependency: `SignedPolynomial::degree`.
//!   Outcome: returns `Err(LatticeRingError::DegreeMismatch { expected_degree, actual_degree })`.
//! - `BRANCH-SIGNED-BIT-PACK-BOUND-OUT-OF-BOUNDS`: Condition: degree matches `params.degree`, and `params.coefficient_bound == 0` or `params.coefficient_bound > MAX_SECRET_PACKED_BOUND`.
//!   Decision: bound guard refuses zero or overflow-prone signed packing bound ahead of bit-width and coefficient inspection.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::SecretBoundOutOfBounds { min_bound: 1, max_bound: MAX_SECRET_PACKED_BOUND, actual_bound: params.coefficient_bound })`.
//! - `BRANCH-SIGNED-BIT-PACK-WIDTH-OUT-OF-BOUNDS`: Condition: degree matches `params.degree`, `params.coefficient_bound` lies within `1..=MAX_SECRET_PACKED_BOUND`, and `params.bit_width < required_bits` or `params.bit_width > MAX_SIGNED_BIT_PACK_WIDTH` (`63`), where `required_bits` is the bit width of `2 * params.coefficient_bound` (`u64::BITS - (2 * params.coefficient_bound).leading_zeros()`).
//!   Decision: bit-width guard refuses truncating widths `< required_bits` or widths `> 63` ahead of coefficient inspection.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::BitWidthOutOfBounds { min_bits: required_bits, max_bits: MAX_SIGNED_BIT_PACK_WIDTH, actual_bits: params.bit_width })`.
//! - `BRANCH-SIGNED-BIT-PACK-COEFF-OUT-OF-RANGE`: Condition: degree, bound, and `bit_width` are valid, and at the lowest offending `index` `c.unsigned_abs() > params.coefficient_bound`.
//!   Decision: ascending magnitude guard halts at the lowest out-of-range `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::BitPackedValueOutOfRange { index, max_inclusive: params.coefficient_bound, actual_value: c.unsigned_abs() })`.
//! - `BRANCH-SIGNED-BIT-PACK-SUCCESS`: Condition: degree, bound, and `bit_width` are valid and every `|c_i| <= params.coefficient_bound`.
//!   Decision: biases each coefficient to `u_i = c_i + bound ∈ [0, 2 * bound]` via checked `i128` arithmetic and packs `d` `params.bit_width`-bit fields into exact `(d / 8) * usize::try_from(params.bit_width)` bytes.
//!   Dependency: none.
//!   Outcome: returns `Ok(PackSignedBitPackedPolynomialSuccessReturn { bytes })`.
//! - `BRANCH-SIGNED-BIT-UNPACK-BOUND-OUT-OF-BOUNDS`: Condition: `params.coefficient_bound == 0` or `params.coefficient_bound > MAX_SECRET_PACKED_BOUND`.
//!   Decision: bound guard refuses zero or overflow-prone signed unpacking bound ahead of bit-width and byte-slice inspection.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::SecretBoundOutOfBounds { min_bound: 1, max_bound: MAX_SECRET_PACKED_BOUND, actual_bound: params.coefficient_bound })`.
//! - `BRANCH-SIGNED-BIT-UNPACK-WIDTH-OUT-OF-BOUNDS`: Condition: `params.coefficient_bound` lies within `1..=MAX_SECRET_PACKED_BOUND`, and `params.bit_width < required_bits` or `params.bit_width > MAX_SIGNED_BIT_PACK_WIDTH` (`63`), where `required_bits` is the bit width of `2 * params.coefficient_bound` (`u64::BITS - (2 * params.coefficient_bound).leading_zeros()`).
//!   Decision: bit-width guard refuses out-of-range bit width ahead of byte-slice inspection.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::BitWidthOutOfBounds { min_bits: required_bits, max_bits: MAX_SIGNED_BIT_PACK_WIDTH, actual_bits: params.bit_width })`.
//! - `BRANCH-SIGNED-BIT-UNPACK-BYTE-LENGTH-MISMATCH`: Condition: bound and `bit_width` are valid and `payload.bytes.len() != (d / 8) * usize::try_from(params.bit_width)`.
//!   Decision: exact byte-length guard refuses truncated or trailing bytes.
//!   Dependency: `CyclotomicDegree::degree`.
//!   Outcome: returns `Err(LatticeRingError::PackedByteLengthMismatch { expected_bytes, actual_bytes: payload.bytes.len() })`.
//! - `BRANCH-SIGNED-BIT-UNPACK-VALUE-OUT-OF-RANGE`: Condition: bound, `bit_width`, and byte length match, and at the lowest offending `index` unpacked `actual_value > 2 * params.coefficient_bound`.
//!   Decision: ascending biased-range check refuses non-canonical encodings `> 2 * bound` at the lowest offending `index`.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::BitPackedValueOutOfRange { index, max_inclusive: 2 * params.coefficient_bound, actual_value })`.
//! - `BRANCH-SIGNED-BIT-UNPACK-SUCCESS`: Condition: bound, `bit_width`, and byte length match and every unpacked entry lies within `0..=(2 * params.coefficient_bound)`.
//!   Decision: unbiases `u_i - bound` via checked `i128` and `i64::try_from` into `SignedPolynomial`.
//!   Dependency: `SignedPolynomial::try_new`.
//!   Outcome: returns `Ok(UnpackSignedBitPackedPolynomialSuccessReturn { polynomial })`.
//!
//! Branches (`LatticeRingEngine::pack_secret_polynomials` and `unpack_secret_polynomials`):
//! - `BRANCH-PACK-SECRET-DIMENSION-OUT-OF-BOUNDS`: Condition: `payload.polynomials.is_empty()` or `payload.polynomials.len() > MAX_MODULE_DIMENSION`.
//!   Decision: module dimension guard refuses empty or over-limit secret polynomial slices ahead of bound and degree checks.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::ModuleDimensionOutOfBounds { min_dimension: 1, max_dimension: MAX_MODULE_DIMENSION, actual_dimension: payload.polynomials.len() })`.
//! - `BRANCH-PACK-SECRET-BOUND-OUT-OF-BOUNDS`: Condition: dimension lies within `1..=MAX_MODULE_DIMENSION`, and `params.coefficient_bound == 0` or `params.coefficient_bound > MAX_SECRET_PACKED_BOUND`.
//!   Decision: bound guard refuses degenerate or overflow-prone secret packing bound.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::SecretBoundOutOfBounds { min_bound: 1, max_bound: MAX_SECRET_PACKED_BOUND, actual_bound: params.coefficient_bound })`.
//! - `BRANCH-PACK-SECRET-DEGREE-MISMATCH`: Condition: dimension and bound are valid, and at the lowest offending `polynomial_index` `payload.polynomials[polynomial_index].degree() != params.degree`.
//!   Decision: ascending degree guard refuses mismatched cyclotomic dimension before allocating secret bytes.
//!   Dependency: `SignedPolynomial::degree`.
//!   Outcome: returns `Err(LatticeRingError::DegreeMismatch { expected_degree, actual_degree })`.
//! - `BRANCH-PACK-SECRET-COEFF-OUT-OF-BOUNDS`: Condition: dimension, bound, and degrees match, and at least one secret coefficient satisfies `|c_{j,i}| > params.coefficient_bound`.
//!   Decision: constant-time full-vector scan records the lowest offending `(polynomial_index, coefficient_index)` via `subtle::ConditionallySelectable` without early secret-dependent branching, zeroizes temporary buffers, and omits the secret value from the returned error.
//!   Dependency: `subtle::ConditionallySelectable`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(LatticeRingError::SecretCoefficientOutOfBounds { polynomial_index, coefficient_index, max_abs_bound: params.coefficient_bound })`.
//! - `BRANCH-PACK-SECRET-SUCCESS`: Condition: dimension, bound, and degrees are valid and every `|c_{j,i}| <= params.coefficient_bound`.
//!   Decision: packs all biased coefficients in constant time into a single `Vec<u8>` of exact `declared_byte_length = polynomial_count * (d / 8) * required_bits` and moves that allocation directly into `SecretWrapper::try_new` under the `SecretFormDescriptor` variant matching `params.material_kind`.
//!   Dependency: `SecretWrapper::try_new`, `subtle::ConditionallySelectable`.
//!   Outcome: returns `Ok(PackSecretPolynomialsSuccessReturn { secret_wrapper })`.
//! - `BRANCH-UNPACK-SECRET-DIMENSION-OUT-OF-BOUNDS`: Condition: `params.polynomial_count == 0` or `params.polynomial_count > MAX_MODULE_DIMENSION`.
//!   Decision: module dimension guard refuses invalid `polynomial_count` before touching `payload.secret_wrapper`.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::ModuleDimensionOutOfBounds { min_dimension: 1, max_dimension: MAX_MODULE_DIMENSION, actual_dimension: params.polynomial_count })`.
//! - `BRANCH-UNPACK-SECRET-BOUND-OUT-OF-BOUNDS`: Condition: `params.polynomial_count` lies within `1..=MAX_MODULE_DIMENSION`, and `params.coefficient_bound == 0` or `params.coefficient_bound > MAX_SECRET_PACKED_BOUND`.
//!   Decision: bound guard refuses invalid `coefficient_bound` before touching `payload.secret_wrapper`.
//!   Dependency: none.
//!   Outcome: returns `Err(LatticeRingError::SecretBoundOutOfBounds { min_bound: 1, max_bound: MAX_SECRET_PACKED_BOUND, actual_bound: params.coefficient_bound })`.
//! - `BRANCH-UNPACK-SECRET-MATERIAL-KIND-MISMATCH`: Condition: dimension and bound are valid, and `payload.secret_wrapper.form_descriptor().material_kind() != params.expected_material_kind`.
//!   Decision: form-descriptor classification guard refuses cross-purpose secret wrapper misuse without exposing secret bytes.
//!   Dependency: `SecretWrapper::form_descriptor`, `SecretFormDescriptor::material_kind`.
//!   Outcome: returns `Err(LatticeRingError::SecretMaterialKindMismatch { expected_kind: params.expected_material_kind, actual_kind })`.
//! - `BRANCH-UNPACK-SECRET-BYTE-LENGTH-MISMATCH`: Condition: dimension, bound, and `SecretMaterialKind` match, and `payload.secret_wrapper.form_descriptor().declared_byte_length() != expected_bytes`.
//!   Decision: form-descriptor width guard refuses wrong byte length without copying secret bytes.
//!   Dependency: `SecretWrapper::form_descriptor`, `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(LatticeRingError::PackedByteLengthMismatch { expected_bytes, actual_bytes })`.
//! - `BRANCH-UNPACK-SECRET-COEFF-OUT-OF-BOUNDS`: Condition: dimension, bound, `SecretMaterialKind`, and declared byte length match, and at least one unpacked biased entry in `payload.secret_wrapper.expose_secret_bytes()` exceeds `2 * params.coefficient_bound`.
//!   Decision: constant-time full-buffer scan selects the lowest offending `(polynomial_index, coefficient_index)` via `subtle::ConditionallySelectable`, scrubs all unpacked working buffers via `zeroize::Zeroize`, and omits the secret value from the error.
//!   Dependency: `SecretWrapper::expose_secret_bytes`, `subtle::ConditionallySelectable`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(LatticeRingError::SecretCoefficientOutOfBounds { polynomial_index, coefficient_index, max_abs_bound: params.coefficient_bound })`.
//! - `BRANCH-UNPACK-SECRET-SUCCESS`: Condition: dimension, bound, `SecretMaterialKind`, and declared byte length match and every unpacked biased entry is `<= 2 * params.coefficient_bound`.
//!   Decision: borrows `payload.secret_wrapper.expose_secret_bytes()` in place with zero intermediate byte copy and unpacks all `params.polynomial_count` zeroize-on-drop `SignedPolynomial` elements in constant time.
//!   Dependency: `SecretWrapper::expose_secret_bytes`, `SignedPolynomial::try_new`.
//!   Outcome: returns `Ok(UnpackSecretPolynomialsSuccessReturn { polynomials })`.
//!
//! Branches (`run_lattice_ring_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONFORMANCE-VIOLATION`: Condition: tested `C: ILatticeRingCapability` violates any `LatticeRingConformanceCheck` law (`AdditiveAbelianGroupIdentities`, `DistributiveRingMultiplication`, `NttRoundTripAndConvolutionIsomorphism`, `NttInnerProductEquivalence`, `ConjugationAutomorphismInvolution`, `CenterLiftAndSignedEmbeddingRoundTrip`, `CrtGarnerReconstructionExactness`, `SubringIsometricSplitJoin`, `Radix2Pow18BijectiveSplitRecombine`, `NormBoundsAndOverflowDetection`, `U64LeCanonicalPackingAndRefusals`, `BitPackingRoundTripAndRefusals`, or `SecretWrapperPackingZeroizingRoundTrip`) across persisted regression cases, boundary extremes, or deterministic `SHAKE256`-seeded samples over the `E77`/`E93`/`E94` `FiveModEight` and `IncompleteNttNative` parameter rings.
//!   Decision: conformance runner halts at the violated law and records the offending check, ring parameters, and sample index in `LatticeRingConformanceError`.
//!   Dependency: `ILatticeRingCapability` methods, `build_seeded_ring_polynomial`, `build_seeded_signed_polynomial`.
//!   Outcome: returns `Err(LatticeRingConformanceError)`.
//! - `BRANCH-CONFORMANCE-SUCCESS`: Condition: tested `C: ILatticeRingCapability` satisfies all `13` `LatticeRingConformanceCheck` laws across persisted regression cases, boundary extremes, and deterministic `SHAKE256`-seeded samples over both `CyclotomicDegree::Primary256` and `CyclotomicDegree::Subring128`.
//!   Decision: all algebraic, norm, CRT, subring, radix-`2^{18}`, and public/secret packing conformance checks complete without discrepancy.
//!   Dependency: `ILatticeRingCapability` methods, `build_seeded_ring_polynomial`, `build_seeded_signed_polynomial`.
//!   Outcome: returns `Ok(LatticeRingConformanceSuccessReturn { cases_verified })`.
//!
//! Branches (canonical closed-set ordering across `CyclotomicDegree`, `ModulusSplittingKind`, `SignedRingOperation`, and `#[cfg(any(test, feature = "test-support"))]` `LatticeRingConformanceCheck`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `CyclotomicDegree`, `ModulusSplittingKind`, `SignedRingOperation`, or `LatticeRingConformanceCheck` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod capability_impl;
mod crt_subring_radix;
mod descriptors;
mod error_fmt;
mod interface;
mod interface_crt_radix;
mod interface_error;
mod interface_ops;
mod interface_packing;
mod interface_signed_ops;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_laws;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_packing_laws;
#[cfg(any(test, feature = "test-support"))]
mod mock_crt_radix;
#[cfg(any(test, feature = "test-support"))]
mod mock_ntt_crt;
#[cfg(any(test, feature = "test-support"))]
mod mock_ops;
#[cfg(any(test, feature = "test-support"))]
mod mock_packing;
#[cfg(any(test, feature = "test-support"))]
mod mock_signed_ops;
mod norms_packing;
mod ntt;
mod ntt_crt_tables;
mod number_theory;
mod ring_ops;
mod secret_packing;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_conformance;
#[cfg(test)]
mod test_crt_subring_radix;
#[cfg(test)]
mod test_norms_packing;
#[cfg(test)]
mod test_ntt;
#[cfg(test)]
mod test_polynomials_and_errors;
#[cfg(test)]
mod test_ring_ops;
#[cfg(test)]
mod test_secret_conformance;
#[cfg(test)]
mod test_signed_inner_product;

pub use self::interface::{
    C12_CAT3_CS_P, C12_CAT3_STAT_P, C12_CAT5_CS_P, C12_CAT5_STAT_P, CT_MLWE_CAT3_NTT_P,
    CT_MLWE_CAT5_NTT_P, CompositeCrtRingDescriptor, CompositeCrtRingDescriptorConstructorParams,
    CompositeCrtRingDescriptorTryNewReturn, CrtRingPolynomial, CrtRingPolynomialConstructorParams,
    CrtRingPolynomialTryNewReturn, CyclotomicDegree, CyclotomicDegreeTryFromDegreeReturn,
    CyclotomicDegreeTryFromNameReturn, E77_SET1_Q, E77_SET2_P, E77_SET2_Q2, LatticeRingError,
    MAX_MODULE_DIMENSION, MAX_PRIME_MODULUS, MAX_RADIX_2_18_LIMBS, MAX_SECRET_PACKED_BOUND,
    MAX_SIGNED_BIT_PACK_WIDTH, MAX_UNSIGNED_BIT_PACK_WIDTH, MIN_BIT_PACK_WIDTH, MIN_PRIME_MODULUS,
    ModulusSplittingKind, NTT_INCOMPLETE_LAYERS_D128, NTT_INCOMPLETE_LAYERS_D256,
    NTT_QUADRATIC_SLOTS_D128, NTT_QUADRATIC_SLOTS_D256, NttPolynomial, PrimeRingDescriptor,
    PrimeRingDescriptorConstructorParams, PrimeRingDescriptorTryNewReturn, QuadraticSlot,
    RADIX_2_18_BASE, RADIX_2_18_MAX_DIGIT, RADIX_2_18_MIN_DIGIT, RADIX_2_18_SHIFT,
    RING_DEGREE_PRIMARY, RING_DEGREE_ZKP, Radix2Pow18Split, RingPolynomial,
    RingPolynomialConstructorParams, RingPolynomialTryNewReturn, SignedPolynomial,
    SignedPolynomialConstructorParams, SignedPolynomialTryNewReturn, SignedRingOperation,
};
pub use self::interface_ops::{
    CenterLiftParams, CenterLiftPayload, CenterLiftReturn, CenterLiftSuccessReturn,
    CrtEmbedSignedParams, CrtEmbedSignedPayload, CrtEmbedSignedReturn, CrtEmbedSignedSuccessReturn,
    CrtMultiplyParams, CrtMultiplyPayload, CrtMultiplyReturn, CrtMultiplySuccessReturn,
    CrtReconstructCenteredParams, CrtReconstructCenteredPayload, CrtReconstructCenteredReturn,
    CrtReconstructCenteredSuccessReturn, DecomposeRadix2Pow18Params, DecomposeRadix2Pow18Payload,
    DecomposeRadix2Pow18Return, DecomposeRadix2Pow18SuccessReturn, EmbedSignedParams,
    EmbedSignedPayload, EmbedSignedReturn, EmbedSignedSuccessReturn, JoinD128ToD256Params,
    JoinD128ToD256Payload, JoinD128ToD256Return, JoinD128ToD256SuccessReturn, LatticeRingEngine,
    LatticeRingEngineConstructorParams, NttAddParams, NttAddPayload, NttAddReturn,
    NttAddSuccessReturn, NttForwardParams, NttForwardPayload, NttForwardReturn,
    NttForwardSuccessReturn, NttInnerProductParams, NttInnerProductPayload, NttInnerProductReturn,
    NttInnerProductSuccessReturn, NttInverseParams, NttInversePayload, NttInverseReturn,
    NttInverseSuccessReturn, NttPointwiseMulParams, NttPointwiseMulPayload, NttPointwiseMulReturn,
    NttPointwiseMulSuccessReturn, RecombineRadix2Pow18Params, RecombineRadix2Pow18Payload,
    RecombineRadix2Pow18Return, RecombineRadix2Pow18SuccessReturn, RingAddModParams,
    RingAddModPayload, RingAddModReturn, RingAddModSuccessReturn, RingConjugateAutomorphismParams,
    RingConjugateAutomorphismPayload, RingConjugateAutomorphismReturn,
    RingConjugateAutomorphismSuccessReturn, RingMultiplyParams, RingMultiplyPayload,
    RingMultiplyReturn, RingMultiplySuccessReturn, RingNegModParams, RingNegModPayload,
    RingNegModReturn, RingNegModSuccessReturn, RingScaleModParams, RingScaleModPayload,
    RingScaleModReturn, RingScaleModSuccessReturn, RingSubModParams, RingSubModPayload,
    RingSubModReturn, RingSubModSuccessReturn, SignedAddParams, SignedAddPayload, SignedAddReturn,
    SignedAddSuccessReturn, SignedConjugateParams, SignedConjugatePayload, SignedConjugateReturn,
    SignedConjugateSuccessReturn, SignedNegacyclicInnerProductParams,
    SignedNegacyclicInnerProductPayload, SignedNegacyclicInnerProductReturn,
    SignedNegacyclicInnerProductSuccessReturn, SignedNegacyclicMulParams,
    SignedNegacyclicMulPayload, SignedNegacyclicMulReturn, SignedNegacyclicMulSuccessReturn,
    SignedSubParams, SignedSubPayload, SignedSubReturn, SignedSubSuccessReturn,
    SplitD256ToD128Params, SplitD256ToD128Payload, SplitD256ToD128Return,
    SplitD256ToD128SuccessReturn,
};
pub use self::interface_packing::{
    CheckNormBoundsParams, CheckNormBoundsPayload, CheckNormBoundsReturn,
    CheckNormBoundsSuccessReturn, ILatticeRingCapability, PackBitPackedPolynomialParams,
    PackBitPackedPolynomialPayload, PackBitPackedPolynomialReturn,
    PackBitPackedPolynomialSuccessReturn, PackSecretPolynomialsParams,
    PackSecretPolynomialsPayload, PackSecretPolynomialsReturn, PackSecretPolynomialsSuccessReturn,
    PackSignedBitPackedPolynomialParams, PackSignedBitPackedPolynomialPayload,
    PackSignedBitPackedPolynomialReturn, PackSignedBitPackedPolynomialSuccessReturn,
    PackU64LeCoeffsParams, PackU64LeCoeffsPayload, PackU64LeCoeffsReturn,
    PackU64LeCoeffsSuccessReturn, PolynomialNormsParams, PolynomialNormsPayload,
    PolynomialNormsReturn, PolynomialNormsSuccessReturn, UnpackBitPackedPolynomialParams,
    UnpackBitPackedPolynomialPayload, UnpackBitPackedPolynomialReturn,
    UnpackBitPackedPolynomialSuccessReturn, UnpackSecretPolynomialsParams,
    UnpackSecretPolynomialsPayload, UnpackSecretPolynomialsReturn,
    UnpackSecretPolynomialsSuccessReturn, UnpackSignedBitPackedPolynomialParams,
    UnpackSignedBitPackedPolynomialPayload, UnpackSignedBitPackedPolynomialReturn,
    UnpackSignedBitPackedPolynomialSuccessReturn, UnpackU64LeCoeffsParams,
    UnpackU64LeCoeffsPayload, UnpackU64LeCoeffsReturn, UnpackU64LeCoeffsSuccessReturn,
    VectorNormsParams, VectorNormsPayload, VectorNormsReturn, VectorNormsSuccessReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CompositeCrtRingDescriptorConstructorParamsOverrides,
    CrtRingPolynomialConstructorParamsOverrides, DEFAULT_LATTICE_RING_TEST_SEED,
    NttPolynomialOverrides, PrimeRingDescriptorConstructorParamsOverrides, QuadraticSlotOverrides,
    Radix2Pow18SplitOverrides, RingPolynomialConstructorParamsOverrides,
    SeededRingPolynomialParams, SeededRingPolynomialParamsOverrides, SeededSignedPolynomialParams,
    SeededSignedPolynomialParamsOverrides, SignedPolynomialConstructorParamsOverrides,
    build_composite_crt_ring_descriptor, build_composite_crt_ring_descriptor_constructor_params,
    build_crt_ring_polynomial, build_crt_ring_polynomial_constructor_params, build_ntt_polynomial,
    build_prime_ring_descriptor, build_prime_ring_descriptor_constructor_params,
    build_quadratic_slot, build_radix_2_pow_18_split, build_ring_polynomial,
    build_ring_polynomial_constructor_params, build_seeded_ring_polynomial,
    build_seeded_ring_polynomial_params, build_seeded_signed_polynomial,
    build_seeded_signed_polynomial_params, build_signed_polynomial,
    build_signed_polynomial_constructor_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::{
    LatticeRingConformanceCheck, LatticeRingConformanceDeps, LatticeRingConformanceDepsOverrides,
    LatticeRingConformanceError, LatticeRingConformanceParams,
    LatticeRingConformanceParamsOverrides, LatticeRingConformancePayload,
    LatticeRingConformancePayloadOverrides, LatticeRingConformanceRegressionCase,
    LatticeRingConformanceRegressionCaseOverrides, LatticeRingConformanceReturn,
    LatticeRingConformanceSuccessReturn, LatticeRingConformanceSuccessReturnOverrides,
    build_lattice_ring_conformance_deps, build_lattice_ring_conformance_params,
    build_lattice_ring_conformance_payload, build_lattice_ring_conformance_regression_case,
    build_lattice_ring_conformance_success_return, run_lattice_ring_conformance,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_ntt_crt::{
    CrtEmbedSignedParamsOverrides, CrtEmbedSignedPayloadOverrides,
    CrtEmbedSignedSuccessReturnOverrides, CrtMultiplyParamsOverrides, CrtMultiplyPayloadOverrides,
    CrtMultiplySuccessReturnOverrides, CrtReconstructCenteredParamsOverrides,
    CrtReconstructCenteredPayloadOverrides, CrtReconstructCenteredSuccessReturnOverrides,
    DecomposeRadix2Pow18ParamsOverrides, DecomposeRadix2Pow18PayloadOverrides,
    DecomposeRadix2Pow18SuccessReturnOverrides, JoinD128ToD256ParamsOverrides,
    JoinD128ToD256PayloadOverrides, JoinD128ToD256SuccessReturnOverrides, NttAddParamsOverrides,
    NttAddPayloadOverrides, NttAddSuccessReturnOverrides, NttForwardParamsOverrides,
    NttForwardPayloadOverrides, NttForwardSuccessReturnOverrides, NttInnerProductParamsOverrides,
    NttInnerProductPayloadOverrides, NttInnerProductSuccessReturnOverrides,
    NttInverseParamsOverrides, NttInversePayloadOverrides, NttInverseSuccessReturnOverrides,
    NttPointwiseMulParamsOverrides, NttPointwiseMulPayloadOverrides,
    NttPointwiseMulSuccessReturnOverrides, RecombineRadix2Pow18ParamsOverrides,
    RecombineRadix2Pow18PayloadOverrides, RecombineRadix2Pow18SuccessReturnOverrides,
    RingMultiplyParamsOverrides, RingMultiplyPayloadOverrides, RingMultiplySuccessReturnOverrides,
    SplitD256ToD128ParamsOverrides, SplitD256ToD128PayloadOverrides,
    SplitD256ToD128SuccessReturnOverrides, build_crt_embed_signed_params,
    build_crt_embed_signed_payload, build_crt_embed_signed_success_return,
    build_crt_multiply_params, build_crt_multiply_payload, build_crt_multiply_success_return,
    build_crt_reconstruct_centered_params, build_crt_reconstruct_centered_payload,
    build_crt_reconstruct_centered_success_return, build_decompose_radix_2_pow_18_params,
    build_decompose_radix_2_pow_18_payload, build_decompose_radix_2_pow_18_success_return,
    build_join_d128_to_d256_params, build_join_d128_to_d256_payload,
    build_join_d128_to_d256_success_return, build_ntt_add_params, build_ntt_add_payload,
    build_ntt_add_success_return, build_ntt_forward_params, build_ntt_forward_payload,
    build_ntt_forward_success_return, build_ntt_inner_product_params,
    build_ntt_inner_product_payload, build_ntt_inner_product_success_return,
    build_ntt_inverse_params, build_ntt_inverse_payload, build_ntt_inverse_success_return,
    build_ntt_pointwise_mul_params, build_ntt_pointwise_mul_payload,
    build_ntt_pointwise_mul_success_return, build_recombine_radix_2_pow_18_params,
    build_recombine_radix_2_pow_18_payload, build_recombine_radix_2_pow_18_success_return,
    build_ring_multiply_params, build_ring_multiply_payload, build_ring_multiply_success_return,
    build_split_d256_to_d128_params, build_split_d256_to_d128_payload,
    build_split_d256_to_d128_success_return,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_ops::{
    CenterLiftParamsOverrides, CenterLiftPayloadOverrides, CenterLiftSuccessReturnOverrides,
    EmbedSignedParamsOverrides, EmbedSignedPayloadOverrides, EmbedSignedSuccessReturnOverrides,
    LatticeRingEngineConstructorParamsOverrides, RingAddModParamsOverrides,
    RingAddModPayloadOverrides, RingAddModSuccessReturnOverrides,
    RingConjugateAutomorphismParamsOverrides, RingConjugateAutomorphismPayloadOverrides,
    RingConjugateAutomorphismSuccessReturnOverrides, RingNegModParamsOverrides,
    RingNegModPayloadOverrides, RingNegModSuccessReturnOverrides, RingScaleModParamsOverrides,
    RingScaleModPayloadOverrides, RingScaleModSuccessReturnOverrides, RingSubModParamsOverrides,
    RingSubModPayloadOverrides, RingSubModSuccessReturnOverrides, SignedAddParamsOverrides,
    SignedAddPayloadOverrides, SignedAddSuccessReturnOverrides, SignedConjugateParamsOverrides,
    SignedConjugatePayloadOverrides, SignedConjugateSuccessReturnOverrides,
    SignedNegacyclicInnerProductParamsOverrides, SignedNegacyclicInnerProductPayloadOverrides,
    SignedNegacyclicInnerProductSuccessReturnOverrides, SignedNegacyclicMulParamsOverrides,
    SignedNegacyclicMulPayloadOverrides, SignedNegacyclicMulSuccessReturnOverrides,
    SignedSubParamsOverrides, SignedSubPayloadOverrides, SignedSubSuccessReturnOverrides,
    build_center_lift_params, build_center_lift_payload, build_center_lift_success_return,
    build_embed_signed_params, build_embed_signed_payload, build_embed_signed_success_return,
    build_lattice_ring_engine, build_lattice_ring_engine_constructor_params,
    build_ring_add_mod_params, build_ring_add_mod_payload, build_ring_add_mod_success_return,
    build_ring_conjugate_automorphism_params, build_ring_conjugate_automorphism_payload,
    build_ring_conjugate_automorphism_success_return, build_ring_neg_mod_params,
    build_ring_neg_mod_payload, build_ring_neg_mod_success_return, build_ring_scale_mod_params,
    build_ring_scale_mod_payload, build_ring_scale_mod_success_return, build_ring_sub_mod_params,
    build_ring_sub_mod_payload, build_ring_sub_mod_success_return, build_signed_add_params,
    build_signed_add_payload, build_signed_add_success_return, build_signed_conjugate_params,
    build_signed_conjugate_payload, build_signed_conjugate_success_return,
    build_signed_negacyclic_inner_product_params, build_signed_negacyclic_inner_product_payload,
    build_signed_negacyclic_inner_product_success_return, build_signed_negacyclic_mul_params,
    build_signed_negacyclic_mul_payload, build_signed_negacyclic_mul_success_return,
    build_signed_sub_params, build_signed_sub_payload, build_signed_sub_success_return,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_packing::{
    CheckNormBoundsParamsOverrides, CheckNormBoundsPayloadOverrides,
    CheckNormBoundsSuccessReturnOverrides, PackBitPackedPolynomialParamsOverrides,
    PackBitPackedPolynomialPayloadOverrides, PackBitPackedPolynomialSuccessReturnOverrides,
    PackSecretPolynomialsParamsOverrides, PackSecretPolynomialsPayloadOverrides,
    PackSecretPolynomialsSuccessReturnOverrides, PackSignedBitPackedPolynomialParamsOverrides,
    PackSignedBitPackedPolynomialPayloadOverrides,
    PackSignedBitPackedPolynomialSuccessReturnOverrides, PackU64LeCoeffsParamsOverrides,
    PackU64LeCoeffsPayloadOverrides, PackU64LeCoeffsSuccessReturnOverrides,
    PolynomialNormsParamsOverrides, PolynomialNormsPayloadOverrides,
    PolynomialNormsSuccessReturnOverrides, UnpackBitPackedPolynomialParamsOverrides,
    UnpackBitPackedPolynomialPayloadOverrides, UnpackBitPackedPolynomialSuccessReturnOverrides,
    UnpackSecretPolynomialsParamsOverrides, UnpackSecretPolynomialsPayloadOverrides,
    UnpackSecretPolynomialsSuccessReturnOverrides, UnpackSignedBitPackedPolynomialParamsOverrides,
    UnpackSignedBitPackedPolynomialPayloadOverrides,
    UnpackSignedBitPackedPolynomialSuccessReturnOverrides, UnpackU64LeCoeffsParamsOverrides,
    UnpackU64LeCoeffsPayloadOverrides, UnpackU64LeCoeffsSuccessReturnOverrides,
    VectorNormsParamsOverrides, VectorNormsPayloadOverrides, VectorNormsSuccessReturnOverrides,
    build_check_norm_bounds_params, build_check_norm_bounds_payload,
    build_check_norm_bounds_success_return, build_pack_bit_packed_polynomial_params,
    build_pack_bit_packed_polynomial_payload, build_pack_bit_packed_polynomial_success_return,
    build_pack_secret_polynomials_params, build_pack_secret_polynomials_payload,
    build_pack_secret_polynomials_success_return, build_pack_signed_bit_packed_polynomial_params,
    build_pack_signed_bit_packed_polynomial_payload,
    build_pack_signed_bit_packed_polynomial_success_return, build_pack_u64_le_coeffs_params,
    build_pack_u64_le_coeffs_payload, build_pack_u64_le_coeffs_success_return,
    build_polynomial_norms_params, build_polynomial_norms_payload,
    build_polynomial_norms_success_return, build_unpack_bit_packed_polynomial_params,
    build_unpack_bit_packed_polynomial_payload, build_unpack_bit_packed_polynomial_success_return,
    build_unpack_secret_polynomials_params, build_unpack_secret_polynomials_payload,
    build_unpack_secret_polynomials_success_return,
    build_unpack_signed_bit_packed_polynomial_params,
    build_unpack_signed_bit_packed_polynomial_payload,
    build_unpack_signed_bit_packed_polynomial_success_return, build_unpack_u64_le_coeffs_params,
    build_unpack_u64_le_coeffs_payload, build_unpack_u64_le_coeffs_success_return,
    build_vector_norms_params, build_vector_norms_payload, build_vector_norms_success_return,
};
