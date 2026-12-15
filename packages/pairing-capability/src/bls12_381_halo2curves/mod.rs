//! BLS12-381 `halo2curves` bilinear-pairing algebraic capability implementation over [`boundary_wrappers::secret_wrapper`], [`canonical_codec::evm_abi`], and [`crate::pairing_trait`].
//!
//! This folder sits in the upstream pure-Rust algebraic-capability package `pairing-capability`, depends solely on
//! [`boundary_wrappers::secret_wrapper`], [`canonical_codec::evm_abi`], and [`crate::pairing_trait`], and implements the
//! Type-3 prime-order bilinear-pairing capability trait `IPairingCapability` on `BLS12-381` (`u = -0xd201000000010000`) over
//! private `halo2curves` `bls12381` arithmetic. It operates strictly over owned value types below classical and
//! `Alternative D` concretes and chain adapters rather than as a bounded product-transform family: zero `halo2curves` vendor
//! types leak across its public surface, no `IPairingCapability` value crosses a family-port boundary outside an owning
//! product wrapper's canonical encoding, pure post-quantum packages carry zero dependency on `pairing-capability`, and
//! target-group `GT` evaluation is exposed exclusively through boolean pairing-product verification and exact
//! `(p^12 - 1) / r` pairing-product encoding into zeroize-on-drop `SecretWrapper` custody. Every signature names its
//! parameter and return types in `interface.rs`, every integer index or length calculation uses checked or constant-bounded
//! arithmetic with zero numeric `as` conversions across all folder files, and every declared branch is reachable.
//!
//! Requirements:
//! - `CR-10`
//! - `E93`
//!
//! Architectural surface — owned types, private `halo2curves` `bls12381` encapsulation, wire codecs, exact `GT` adaptation, and `bench.rs`:
//! - Owned constructor-parameter struct `Bls12_381Halo2CurvesPairingConstructorParams` (`Clone`, `Copy`, `Debug`,
//!   `PartialEq`, `Eq`), owned capability struct `Bls12_381Halo2CurvesPairing` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`,
//!   `Send + Sync + 'static`), and named fallible constructor return alias
//!   `Bls12_381Halo2CurvesPairingReturn = Result<Bls12_381Halo2CurvesPairing, PairingCapabilityError>`, constructed via
//!   `Bls12_381Halo2CurvesPairing::try_new(params: Bls12_381Halo2CurvesPairingConstructorParams) -> Bls12_381Halo2CurvesPairingReturn`.
//!   At construction, `try_new` validates the curve-consistent `PairingCapabilityDeclaration`
//!   (`PairingCurveIdentifier::Bls12_381`, `PairingVerifierFormIdentifier::BothSourceGroupsMsm`,
//!   `TargetGroupEncodingIdentifier::Bls12_381Cfrg`, `BLS12_381_SCALAR_MODULUS_BE`) via
//!   `PairingCapabilityDeclaration::try_new` from [`crate::pairing_trait`] and precomputes the nonzero scalar-field inverse
//!   `3^{-1} mod r` (`(2r + 1) / 3` in `halo2curves::bls12381::Fr`) adapting `halo2curves` `bls12381`'s
//!   Hayashida-Hayasaka-Teruya reduced final-exponentiation multiple (`3`) to the exact exponent `(p^12 - 1) / r`.
//!   Rationale: `PairingCapabilityDeclaration` is constructed exclusively via fallible
//!   `PairingCapabilityDeclaration::try_new` and `IPairingCapability::declaration` returns `PairingCapabilityDeclaration` by
//!   value, so `try_new` propagates declaration construction and field inversion via `?` without `unwrap`, `expect`, or
//!   `panic` while `Bls12_381Halo2CurvesPairingConstructorParams` fixes the `BLS12-381` constants with zero unreachable
//!   constructor error branches.
//! - Owned associated algebraic element types implementing `IPairingCapability` from [`crate::pairing_trait`] with private
//!   `halo2curves::bls12381` representations:
//!   - `Bls12_381Halo2CurvesScalar` (`Clone`, redacted `Debug`, constant-time `subtle::ConstantTimeEq`, `PartialEq`, `Eq`,
//!     `zeroize::Zeroize`, `Drop`, `Send + Sync + 'static`) privately wrapping `halo2curves::bls12381::Fr` (`r` =
//!     `0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001`). Rationale: `halo2curves::bls12381::Fr` stores
//!     and serializes `32`-byte little-endian limbs internally, so `Bls12_381Halo2CurvesScalar` reverses byte order at wire
//!     boundaries to uphold `IPairingCapability`'s canonical `32`-byte (`SCALAR_CANONICAL_BYTES`) big-endian representation,
//!     redacts limbs in `Debug`, compares canonical bytes via `subtle::ConstantTimeEq` to prevent timing side channels, and
//!     overwrites limb state with zero on `Zeroize` and `Drop`.
//!   - `Bls12_381Halo2CurvesG1Element` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`) privately wrapping an
//!     on-curve prime-order `r`-torsion point on `E(Fp): y^2 = x^3 + 4` (including the group identity `O`, rejecting
//!     non-trivial cofactor-`h_1` cosets where `h_1 = (u - 1)^2 / 3`).
//!   - `Bls12_381Halo2CurvesG2Element` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`) privately wrapping an
//!     on-twist prime-order `r`-torsion point on the sextic M-type twist `E'(Fp2): y^2 = x^3 + 4(u + 1)` over
//!     `Fp2 = Fp[u] / (u^2 + 1)` (including the group identity `O`, rejecting non-trivial cofactor-`h_2` cosets).
//! - Deterministic `BLS12-381` source-group wire layouts anchored to `EVM_ABI_WORD_BYTES` (`32`) from
//!   [`canonical_codec::evm_abi`] and the width constants of [`crate::pairing_trait`]:
//!   - `SourceGroupEncodingFormat::EvmPrecompile` (`EIP-2537`): `G1` = `BLS12_381_G1_EVM_BYTES` (`128` bytes =
//!     `4 * EVM_ABI_WORD_BYTES`, `[0_u8; 128]` for `O`, else `x_pad_64 || y_pad_64` where each `64`-byte
//!     `BLS12_381_EVM_PADDED_FIELD_BYTES` slot carries `16` mandatory zero padding bytes followed by a `48`-byte big-endian
//!     coordinate `< p`); `G2` = `BLS12_381_G2_EVM_BYTES` (`256` bytes = `8 * EVM_ABI_WORD_BYTES`, `[0_u8; 256]` for `O`,
//!     else `x_c0_pad_64 || x_c1_pad_64 || y_c0_pad_64 || y_c1_pad_64` real-component-first per `EIP-2537` with `16`
//!     mandatory zero padding bytes and a `48`-byte big-endian `< p` coordinate in each `64`-byte slot).
//!   - `SourceGroupEncodingFormat::Compressed` (IRTF CFRG / Zcash): `G1` = `BLS12_381_G1_COMPRESSED_BYTES` (`48` bytes) and
//!     `G2` = `BLS12_381_G2_COMPRESSED_BYTES` (`96` bytes = `x_c1_be_48 || x_c0_be_48` imaginary-component-first with the
//!     top `3` bits `0xe0` of `byte[48]` required zero), requiring `byte[0]` bit `7` (`0x80`) compression flag `1`, bit `6`
//!     (`0x40`) infinity flag (`[0xc0, 0, ..]` across the entire buffer), and bit `5` (`0x20`) lexicographic `y` sign flag
//!     (`y > (p - 1) / 2` in `Fp` for `G1`; `y_c1 > (p - 1) / 2 || (y_c1 == 0 && y_c0 > (p - 1) / 2)` in `Fp2` for `G2`,
//!     required `0` on `O`). Rationale: `halo2curves::bls12381` point decompression collapses malformed flags, out-of-field
//!     coordinates, off-curve coordinates, and cofactor-coset points into a single `CtOption`, and neither odd-order
//!     `E(Fp)` nor odd-order `E'(Fp2)` on `BLS12-381` admits a `2`-torsion point with `y == 0`; validating wire length,
//!     padding/flags, `< p` `Fq` range (passing `48`-byte big-endian slices directly to
//!     `halo2curves::bls12381::Fq::from_bytes`'s native `48`-byte big-endian `Fq` representation), curve/twist locus, and
//!     `r`-torsion subgroup membership in sequence classifies every failure into its exact `PairingCapabilityError` variant
//!     with zero unreachable branches.
//! - Exact target-group `GT` serialization under `TargetGroupEncodingIdentifier::Bls12_381Cfrg`: evaluates the CFRG
//!   signed-parameter (`u = -0xd201000000010000`) optimal ate pairing over `EIP-2537` / CFRG prime-subgroup generators on
//!   tower `Fp2 = Fp[u] / (u^2 + 1)`, `Fp6 = Fp2[v] / (v^3 - (u + 1))`, `Fp12 = Fp6[w] / (w^2 - v)`, adapts the
//!   `halo2curves::bls12381` reduced final-exponentiation output by the precomputed inverse `3^{-1} mod r` so the result
//!   equals the raw Miller-loop value raised to exact `(p^12 - 1) / r`, serializes the `12` base-field `Fp`
//!   (`halo2curves::bls12381::Fq`) coefficients in inductive CFRG octet order `c0.c0.c0 .. c1.c2.c1` as `12` unpadded
//!   `48`-byte (`BLS12_381_BASE_FIELD_BYTES`) canonical big-endian integers (`BLS12_381_TARGET_GROUP_BYTES` = `576` bytes),
//!   zeroizes transient buffers, and wraps the bytes into `SecretWrapper` from [`boundary_wrappers::secret_wrapper`].
//!   Rationale: `halo2curves::bls12381`'s Hayashida-Hayasaka-Teruya hard part `(u - 1)^2 (p + u)(p^2 + u^2 - 1) + 3`
//!   computes `3 * (p^12 - 1) / r`, which leaves `pairing_product_is_one` invariant since `gcd(3, r) = 1` while cubing
//!   non-identity `GT` values relative to the CFRG definition; scaling by `3^{-1} mod r` produces bit-for-bit `Bls12_381Cfrg`
//!   parity across `halo2curves` and `arkworks`. Verified in tests via `run_pairing_capability_conformance` (and compatible
//!   with `run_cross_library_pairing_parity`) from [`crate::pairing_trait`], direct `halo2curves` `bls12381` Miller-loop
//!   exponentiation to exact `(p^12 - 1) / r` via `num-bigint`, published IRTF CFRG `BLS12-381` base-point `GT` vectors, and
//!   `EIP-2537` precompile vectors (`CR-10`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object `Overrides` and `build_*` builders
//!   (`Bls12_381Halo2CurvesPairingConstructorParamsOverrides`, `build_bls12_381_halo2curves_pairing_constructor_params`,
//!   `build_bls12_381_halo2curves_pairing`, `Bls12_381Halo2CurvesScalarOverrides`, `build_bls12_381_halo2curves_scalar`,
//!   `Bls12_381Halo2CurvesG1ElementOverrides`, `build_bls12_381_halo2curves_g1_element`,
//!   `Bls12_381Halo2CurvesG2ElementOverrides`, `build_bls12_381_halo2curves_g2_element`).
//! - External `criterion` microbenchmark (`E93`): `src/bls12_381_halo2curves/bench.rs` is registered in `Cargo.toml` as an
//!   external `harness = false` `[[bench]]` target (`required-features = ["test-support"]`, never declared via `mod bench;`
//!   in `mod.rs` so benchmark dependencies stay out of the library target), benchmarking deterministic `BLS12-381`
//!   `halo2curves` scalar arithmetic, `G1`/`G2` MSM and wire codecs, subgroup checks, `pairing_product_is_one`, and
//!   exact-exponent `encode_pairing_product` through the public and `test-support` surface alone.
//!
//! Branches (`Bls12_381Halo2CurvesPairing::try_new`):
//! - `BRANCH-PAIRING-TRY-NEW-VALID`: Condition: caller supplies `Bls12_381Halo2CurvesPairingConstructorParams`.
//!   Decision: constructs the curve-consistent `BLS12-381` `PairingCapabilityDeclaration`
//!   (`PairingCurveIdentifier::Bls12_381`, `PairingVerifierFormIdentifier::BothSourceGroupsMsm`,
//!   `TargetGroupEncodingIdentifier::Bls12_381Cfrg`, and `BLS12_381_SCALAR_MODULUS_BE`) and precomputes the nonzero
//!   scalar-field inverse `3^{-1} mod r` (`(2r + 1) / 3` in `halo2curves::bls12381::Fr`) cancelling `halo2curves`
//!   `bls12381`'s Hayashida-Hayasaka-Teruya reduced final-exponentiation multiple (`3`).
//!   Dependency: `PairingCapabilityDeclaration::try_new` from [`crate::pairing_trait`] and
//!   `halo2curves::bls12381::Fr::invert`.
//!   Outcome: returns `Ok(Bls12_381Halo2CurvesPairing)` holding the validated declaration and exact-exponent adaptation
//!   scalar.
//!
//! Branches (`Bls12_381Halo2CurvesScalar`, `Bls12_381Halo2CurvesG1Element`, and `Bls12_381Halo2CurvesG2Element` trait contracts):
//! - `BRANCH-SCALAR-DEBUG-REDACTED`: Condition: `Bls12_381Halo2CurvesScalar` formatted through `std::fmt::Debug`.
//!   Decision: emits redacted diagnostic text (`Bls12_381Halo2CurvesScalar([REDACTED])`) without reading, encoding, or
//!   formatting private `halo2curves::bls12381::Fr` field limbs.
//!   Dependency: `std::fmt::Formatter::write_str`.
//!   Outcome: writes secret-free redacted output and returns `std::fmt::Result`.
//! - `BRANCH-SCALAR-CT-EQ-MATCH`: Condition: `self` and `other` represent the same residue modulo `r` in
//!   `Bls12_381Halo2CurvesScalar`.
//!   Decision: serializes both scalars into `32`-byte (`SCALAR_CANONICAL_BYTES`) canonical byte buffers, compares all `32`
//!   bytes in constant time without early data-dependent branching, scrubs both stack buffers in place, and converts the
//!   resulting `subtle::Choice` via `bool::from` in `PartialEq::eq`.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq` and `zeroize::Zeroize::zeroize`.
//!   Outcome: `ct_eq` returns `subtle::Choice` equal to `1_u8` and `PartialEq::eq` returns `true`.
//! - `BRANCH-SCALAR-CT-EQ-MISMATCH`: Condition: `self` and `other` represent distinct residues modulo `r` in
//!   `Bls12_381Halo2CurvesScalar`.
//!   Decision: serializes both scalars into `32`-byte (`SCALAR_CANONICAL_BYTES`) canonical byte buffers, compares all `32`
//!   bytes in constant time without early data-dependent branching, scrubs both stack buffers in place, and converts the
//!   resulting `subtle::Choice` via `bool::from` in `PartialEq::eq`.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq` and `zeroize::Zeroize::zeroize`.
//!   Outcome: `ct_eq` returns `subtle::Choice` equal to `0_u8` and `PartialEq::eq` returns `false`.
//! - `BRANCH-SCALAR-ZEROIZE-AND-DROP`: Condition: `zeroize::Zeroize::zeroize` invoked on `Bls12_381Halo2CurvesScalar`, or
//!   `Bls12_381Halo2CurvesScalar` dropped at scope exit or error unwind.
//!   Decision: overwrites the private `halo2curves::bls12381::Fr` element in place with the additive identity zero
//!   (`Fr::zero()`).
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: leaves zero residual nonzero scalar limb material in the dropped or zeroized value.
//! - `BRANCH-GROUP-ELEMENT-EQUIVALENCE-AND-DEBUG`: Condition: two `Bls12_381Halo2CurvesG1Element` values or two
//!   `Bls12_381Halo2CurvesG2Element` values compared via `PartialEq::eq` or formatted via `std::fmt::Debug`.
//!   Decision: compares curve elements by affine/projective mathematical point equivalence on `BLS12-381` `G1` or `G2` and
//!   formats vendor-free structural diagnostics without leaking `halo2curves` types.
//!   Dependency: `std::fmt::Formatter::debug_struct`.
//!   Outcome: returns `bool` group-element equality or `std::fmt::Result`.
//!
//! Branches (`IPairingCapability::declaration`):
//! - `BRANCH-DECLARATION`: Condition: caller invokes `declaration(&self, params, payload)` on `Bls12_381Halo2CurvesPairing`.
//!   Decision: reads the validated `PairingCapabilityDeclaration` stored on `self`.
//!   Dependency: none.
//!   Outcome: returns `PairingCapabilityDeclaration` reporting `PairingCurveIdentifier::Bls12_381`,
//!   `PairingVerifierFormIdentifier::BothSourceGroupsMsm`, `TargetGroupEncodingIdentifier::Bls12_381Cfrg`, and
//!   `BLS12_381_SCALAR_MODULUS_BE`.
//!
//! Branches (`IPairingCapability` scalar field `Fr` arithmetic and inversion):
//! - `BRANCH-SCALAR-CONSTANTS`: Condition: caller invokes `scalar_zero` or `scalar_one`.
//!   Decision: constructs the additive identity `0 mod r` (`Fr::zero()`) or multiplicative identity `1 mod r` (`Fr::one()`)
//!   in `halo2curves::bls12381::Fr`.
//!   Dependency: none.
//!   Outcome: returns `Bls12_381Halo2CurvesScalar` representing `0` or `1`.
//! - `BRANCH-SCALAR-IS-ZERO-TRUE`: Condition: `payload.scalar` equals `0 mod r` in `scalar_is_zero`.
//!   Decision: compares `payload.scalar` against `scalar_zero` in constant time without data-dependent branching.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `true`.
//! - `BRANCH-SCALAR-IS-ZERO-FALSE`: Condition: `payload.scalar` is nonzero modulo `r` in `scalar_is_zero`.
//!   Decision: compares `payload.scalar` against `scalar_zero` in constant time without data-dependent branching.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `false`.
//! - `BRANCH-SCALAR-RING-ARITHMETIC`: Condition: caller invokes `scalar_neg`, `scalar_add`, `scalar_sub`, or `scalar_mul`.
//!   Decision: evaluates exact prime-field negation (`-a mod r`), addition (`(a + b) mod r`), subtraction (`(a - b) mod r`),
//!   or multiplication (`(a * b) mod r`) in `halo2curves::bls12381::Fr`.
//!   Dependency: none.
//!   Outcome: returns the resulting `Bls12_381Halo2CurvesScalar`.
//! - `BRANCH-SCALAR-INVERT-ZERO`: Condition: `payload.scalar` equals `0 mod r` in `scalar_invert`.
//!   Decision: constant-time inversion / zero check refuses multiplicative inversion of the additive identity.
//!   Dependency: `Bls12_381Halo2CurvesPairing::scalar_is_zero` and `halo2curves::bls12381::Fr::invert`.
//!   Outcome: returns `Err(PairingCapabilityError::ZeroScalarDisallowed { curve: PairingCurveIdentifier::Bls12_381 })`.
//! - `BRANCH-SCALAR-INVERT-NONZERO`: Condition: `payload.scalar` is nonzero modulo `r` in `scalar_invert`.
//!   Decision: computes the unique multiplicative inverse `a^{-1} mod r` (`a * a^{-1} == 1 mod r`) in
//!   `halo2curves::bls12381::Fr`.
//!   Dependency: `halo2curves::bls12381::Fr::invert`.
//!   Outcome: returns `Ok(Bls12_381Halo2CurvesScalar)`.
//!
//! Branches (`IPairingCapability` scalar decoding, wide modular reduction, and encoding):
//! - `BRANCH-DECODE-SCALAR-INVALID-LENGTH`: Condition: `payload.bytes.len() != SCALAR_CANONICAL_BYTES` (`32`) in
//!   `decode_scalar`.
//!   Decision: outer byte-length check refuses non-`32`-byte scalar input ahead of field conversion.
//!   Dependency: `SCALAR_CANONICAL_BYTES` from [`crate::pairing_trait`].
//!   Outcome: returns
//!   `Err(PairingCapabilityError::InvalidScalarByteLength { expected_bytes: SCALAR_CANONICAL_BYTES, actual_bytes: payload.bytes.len() })`.
//! - `BRANCH-DECODE-SCALAR-NON-CANONICAL`: Condition: `payload.bytes.len() == SCALAR_CANONICAL_BYTES` (`32`) and big-endian
//!   integer `payload.bytes >= BLS12_381_SCALAR_MODULUS_BE` (`r`) in `decode_scalar`.
//!   Decision: reverses the `32`-byte big-endian input into a transient `32`-byte little-endian buffer, runs constant-time
//!   canonical modulus conversion via `halo2curves::bls12381::Fr::from_bytes`, scrubs the transient buffer, and refuses
//!   unreduced `>= r` scalar encodings without reducing modulo `r`.
//!   Dependency: `BLS12_381_SCALAR_MODULUS_BE` from [`crate::pairing_trait`], `halo2curves::bls12381::Fr::from_bytes`, and
//!   `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(PairingCapabilityError::NonCanonicalScalar { curve: PairingCurveIdentifier::Bls12_381 })`.
//! - `BRANCH-DECODE-SCALAR-ZERO-DISALLOWED`: Condition: `payload.bytes` is `32` canonical big-endian bytes `< r`,
//!   `params.zero_policy == ScalarZeroPolicy::Reject`, and the decoded residue equals `0`.
//!   Decision: zero-policy guard scrubs the transient decoded scalar and stack buffer and refuses the zero residue.
//!   Dependency: `Bls12_381Halo2CurvesPairing::scalar_is_zero` and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(PairingCapabilityError::ZeroScalarDisallowed { curve: PairingCurveIdentifier::Bls12_381 })`.
//! - `BRANCH-DECODE-SCALAR-VALID`: Condition: `payload.bytes` is `32` canonical big-endian bytes `< r` and satisfies
//!   `params.zero_policy` (`ScalarZeroPolicy::Allow`, or nonzero under `ScalarZeroPolicy::Reject`).
//!   Decision: reverses the canonical `32`-byte big-endian slice into a transient little-endian buffer, converts into
//!   `halo2curves::bls12381::Fr`, and scrubs the transient buffer.
//!   Dependency: `halo2curves::bls12381::Fr::from_bytes` and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(Bls12_381Halo2CurvesScalar)`.
//! - `BRANCH-DECODE-SECRET-SCALAR-REFUSED`: Condition: `payload.secret.expose_secret_bytes()` fails the `32`-byte length
//!   check, canonical `< r` range check, or `ScalarZeroPolicy::Reject` policy in `decode_secret_scalar`.
//!   Decision: borrows private secret bytes in place without copying, delegates validation to `decode_scalar`, and scrubs
//!   transient limb and byte buffers before returning.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`],
//!   `Bls12_381Halo2CurvesPairing::decode_scalar`, and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(PairingCapabilityError)` (`InvalidScalarByteLength`, `NonCanonicalScalar`, or
//!   `ZeroScalarDisallowed`) without leaking secret bytes.
//! - `BRANCH-DECODE-SECRET-SCALAR-VALID`: Condition: `payload.secret.expose_secret_bytes()` holds `32` canonical big-endian
//!   bytes `< r` satisfying `params.zero_policy` in `decode_secret_scalar`.
//!   Decision: borrows private secret bytes in place without copying, decodes into `halo2curves::bls12381::Fr`, and scrubs
//!   transient limb and byte buffers.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`],
//!   `Bls12_381Halo2CurvesPairing::decode_scalar`, and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(Bls12_381Halo2CurvesScalar)`.
//! - `BRANCH-REDUCE-WIDE-SCALAR-INVALID-LENGTH`: Condition: `payload.wide_bytes.len() != WIDE_SCALAR_REDUCTION_BYTES` (`64`)
//!   in `reduce_wide_scalar`.
//!   Decision: outer byte-length guard refuses non-`64`-byte wide-reduction input.
//!   Dependency: `WIDE_SCALAR_REDUCTION_BYTES` from [`crate::pairing_trait`].
//!   Outcome: returns
//!   `Err(PairingCapabilityError::InvalidScalarByteLength { expected_bytes: WIDE_SCALAR_REDUCTION_BYTES, actual_bytes: payload.wide_bytes.len() })`.
//! - `BRANCH-REDUCE-WIDE-SCALAR-ZERO-DISALLOWED`: Condition: `payload.wide_bytes.len() == WIDE_SCALAR_REDUCTION_BYTES` (`64`),
//!   `params.zero_policy == ScalarZeroPolicy::Reject`, and the `512`-bit big-endian integer reduced modulo `r` equals `0`.
//!   Decision: reverses the `64`-byte big-endian slice into a transient `64`-byte little-endian buffer, reduces the
//!   `512`-bit integer modulo `r` in constant time via `halo2curves::bls12381::Fr::from_uniform_bytes`, detects zero
//!   residue in constant time, and scrubs both transient buffers and the decoded scalar before refusing.
//!   Dependency: `halo2curves::bls12381::Fr::from_uniform_bytes`, `Bls12_381Halo2CurvesPairing::scalar_is_zero`, and
//!   `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(PairingCapabilityError::ZeroScalarDisallowed { curve: PairingCurveIdentifier::Bls12_381 })`.
//! - `BRANCH-REDUCE-WIDE-SCALAR-VALID`: Condition: `payload.wide_bytes.len() == WIDE_SCALAR_REDUCTION_BYTES` (`64`) and the
//!   `512`-bit big-endian integer reduced modulo `r` satisfies `params.zero_policy` (`ScalarZeroPolicy::Allow`, or nonzero
//!   under `ScalarZeroPolicy::Reject`).
//!   Decision: reverses the `64`-byte big-endian slice into a transient `64`-byte little-endian buffer, reduces modulo `r`
//!   into `halo2curves::bls12381::Fr` via `Fr::from_uniform_bytes`, and scrubs the transient byte buffer.
//!   Dependency: `halo2curves::bls12381::Fr::from_uniform_bytes` and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(Bls12_381Halo2CurvesScalar)`.
//! - `BRANCH-REDUCE-SECRET-WIDE-SCALAR-REFUSED`: Condition: `payload.secret.expose_secret_bytes()` has length other than
//!   `WIDE_SCALAR_REDUCTION_BYTES` (`64`) or reduces modulo `r` to `0` under `ScalarZeroPolicy::Reject` in
//!   `reduce_secret_wide_scalar`.
//!   Decision: borrows private secret bytes in place without copying, delegates validation to `reduce_wide_scalar`, and
//!   scrubs transient intermediates before returning.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`],
//!   `Bls12_381Halo2CurvesPairing::reduce_wide_scalar`, and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(PairingCapabilityError)` (`InvalidScalarByteLength` or `ZeroScalarDisallowed`) without leaking
//!   secret bytes.
//! - `BRANCH-REDUCE-SECRET-WIDE-SCALAR-VALID`: Condition: `payload.secret.expose_secret_bytes()` has length
//!   `WIDE_SCALAR_REDUCTION_BYTES` (`64`) and reduces modulo `r` to a residue satisfying `params.zero_policy` in
//!   `reduce_secret_wide_scalar`.
//!   Decision: borrows private secret bytes in place without copying, reduces modulo `r`, and scrubs transient intermediates.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`],
//!   `Bls12_381Halo2CurvesPairing::reduce_wide_scalar`, and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(Bls12_381Halo2CurvesScalar)`.
//! - `BRANCH-ENCODE-SCALAR`: Condition: caller invokes `encode_scalar(&self, params, payload)`.
//!   Decision: extracts `halo2curves::bls12381::Fr::to_bytes` (`32`-byte little-endian), reverses into the unique `32`-byte
//!   (`SCALAR_CANONICAL_BYTES`) canonical big-endian integer in `[0, r)`, and scrubs the transient little-endian buffer.
//!   Dependency: `halo2curves::bls12381::Fr::to_bytes` and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `EncodedScalar { bytes }`.
//! - `BRANCH-ENCODE-SECRET-SCALAR-CUSTODY-FAILURE`: Condition: `params.form_descriptor` violates `SecretWrapper::try_new`
//!   validation (`ZeroDeclaredByteLength`, `DeclaredByteLengthExceedsMaximum`, or `ByteLengthMismatch` when
//!   `declared_byte_length != SCALAR_CANONICAL_BYTES`) in `encode_secret_scalar`.
//!   Decision: serializes `payload.scalar` into a `32`-byte canonical big-endian buffer, scrubs stack intermediates, passes
//!   ownership to `SecretWrapper::try_new` (which zeroizes the rejected `Vec<u8>` in place), and wraps the returned
//!   `SecretWrapperError` unchanged in `PairingCapabilityError::SecretWrapper { source }`.
//!   Dependency: `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`] and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(PairingCapabilityError::SecretWrapper { source })`.
//! - `BRANCH-ENCODE-SECRET-SCALAR-VALID`: Condition: `params.form_descriptor` lies within `SecretWrapper` bounds with
//!   `declared_byte_length == SCALAR_CANONICAL_BYTES` (`32`) in `encode_secret_scalar`.
//!   Decision: serializes `payload.scalar` into a `32`-byte canonical big-endian `Vec<u8>`, scrubs stack intermediates, and
//!   moves the buffer directly into zeroize-on-drop `SecretWrapper` custody.
//!   Dependency: `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`] and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(SecretWrapper)`.
//!
//! Branches (`IPairingCapability` source-group `G1` and `G2` arithmetic and bounded MSM):
//! - `BRANCH-GROUP-CONSTANTS`: Condition: caller invokes `g1_identity`, `g1_generator`, `g2_identity`, or `g2_generator`.
//!   Decision: returns the group identity `O` or the standard `EIP-2537` / CFRG prime-order `r`-torsion generator on
//!   `E(Fp): y^2 = x^3 + 4` (`halo2curves::bls12381::G1Affine`) or `E'(Fp2): y^2 = x^3 + 4(u + 1)`
//!   (`halo2curves::bls12381::G2Affine`).
//!   Dependency: none.
//!   Outcome: returns `Bls12_381Halo2CurvesG1Element` or `Bls12_381Halo2CurvesG2Element`.
//! - `BRANCH-GROUP-IS-IDENTITY-TRUE`: Condition: `payload.element` is the point at infinity `O` in `g1_is_identity` or
//!   `g2_is_identity`.
//!   Decision: inspects the affine/projective identity state of the underlying `halo2curves::bls12381` point.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-GROUP-IS-IDENTITY-FALSE`: Condition: `payload.element` is a finite prime-subgroup point in `g1_is_identity` or
//!   `g2_is_identity`.
//!   Decision: inspects the affine/projective identity state of the underlying `halo2curves::bls12381` point.
//!   Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-GROUP-ARITHMETIC`: Condition: caller invokes `g1_neg`, `g1_add`, `g1_mul`, `g2_neg`, `g2_add`, or `g2_mul`.
//!   Decision: performs prime-subgroup-preserving point negation (`-P`), point addition (`P + Q`), or scalar multiplication
//!   (`[s]P`, scrubbing any transient scalar buffer) in `halo2curves::bls12381` `G1` or `G2`.
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Bls12_381Halo2CurvesG1Element` or `Bls12_381Halo2CurvesG2Element`.
//! - `BRANCH-MSM-EMPTY-TERMS`: Condition: `payload.terms.is_empty()` in `g1_msm` or `g2_msm`.
//!   Decision: bounded arity guard refuses `0`-term multi-scalar multiplication ahead of evaluation.
//!   Dependency: none.
//!   Outcome: returns `Err(PairingCapabilityError::EmptyMsmTerms { group })` (`PairingGroupIdentifier::G1` or
//!   `PairingGroupIdentifier::G2`).
//! - `BRANCH-MSM-EXCEEDS-MAXIMUM`: Condition: `payload.terms.len() > MAX_MSM_TERMS` (`64`) in `g1_msm` or `g2_msm`.
//!   Decision: bounded arity guard refuses oversized multi-scalar multiplication exceeding `MAX_MSM_TERMS`.
//!   Dependency: `MAX_MSM_TERMS` from [`crate::pairing_trait`].
//!   Outcome: returns
//!   `Err(PairingCapabilityError::MsmTermsExceedMaximum { group, actual_terms: payload.terms.len(), max_terms: MAX_MSM_TERMS })`.
//! - `BRANCH-MSM-VALID`: Condition: `1 <= payload.terms.len() <= MAX_MSM_TERMS` (`64`) in `g1_msm` or `g2_msm`.
//!   Decision: accumulates `\sum_i [s_i] P_i` over subgroup-validated `G1` or `G2` bases and `halo2curves::bls12381::Fr`
//!   scalars in `halo2curves::bls12381`, and scrubs transient scalar buffers.
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(Bls12_381Halo2CurvesG1Element)` or `Ok(Bls12_381Halo2CurvesG2Element)`.
//!
//! Branches (`IPairingCapability` `G1` and `G2` subgroup checks, wire decoding, and wire encoding):
//! - `BRANCH-POINT-INVALID-BYTE-LENGTH`: Condition: `payload.bytes.len()` differs from the curve's declared byte length for
//!   `(group, format)` (`128` for `G1` `EvmPrecompile`, `48` for `G1` `Compressed`, `256` for `G2` `EvmPrecompile`, `96` for
//!   `G2` `Compressed`) in `check_g1_subgroup`, `check_g2_subgroup`, `decode_g1`, or `decode_g2`.
//!   Decision: outer wire-length guard refuses wrong-length point slice ahead of coordinate parsing.
//!   Dependency: `PairingCurveIdentifier::g1_encoded_byte_length` and `PairingCurveIdentifier::g2_encoded_byte_length` from
//!   [`crate::pairing_trait`].
//!   Outcome: returns
//!   `Err(PairingCapabilityError::InvalidPointByteLength { curve: PairingCurveIdentifier::Bls12_381, group, format, expected_bytes, actual_bytes: payload.bytes.len() })`.
//! - `BRANCH-POINT-MALFORMED-FLAGS-OR-PADDING`: Condition: `payload.bytes` matches the declared byte length for
//!   `(group, format)`, and either: under `SourceGroupEncodingFormat::EvmPrecompile` (`EIP-2537`), any `64`-byte
//!   (`BLS12_381_EVM_PADDED_FIELD_BYTES`) field slot carries a non-zero byte in its top `16` padding bytes; or under
//!   `SourceGroupEncodingFormat::Compressed` (CFRG / Zcash), `byte[0]` bit `7` (`0x80` compressed flag) is `0`, `G2`
//!   `byte[48]` has any of its top `3` bits (`0xe0`) set, or `byte[0]` bit `6` (`0x40` infinity flag) is `1` while
//!   `byte[0] != 0xc0` or any trailing byte is non-zero.
//!   Decision: format-specific framing and canonical flag check refuses malformed wire flags or non-zero padding ahead of
//!   field decoding.
//!   Dependency: `BLS12_381_EVM_PADDED_FIELD_BYTES` and `BLS12_381_BASE_FIELD_BYTES` from [`crate::pairing_trait`].
//!   Outcome: returns
//!   `Err(PairingCapabilityError::MalformedPointEncodingFlags { curve: PairingCurveIdentifier::Bls12_381, group, format })`.
//! - `BRANCH-POINT-COORDINATE-OUT-OF-FIELD`: Condition: `payload.bytes` passes byte-length and framing/flag checks, and any
//!   `48`-byte (`BLS12_381_BASE_FIELD_BYTES`) big-endian base-field coordinate (`x` or `y` in `EvmPrecompile` `G1`; real-first
//!   `x_c0`, `x_c1`, `y_c0`, or `y_c1` in `EvmPrecompile` `G2`; masked `x` in `Compressed` `G1`; or imaginary-first masked
//!   `x_c1` or `x_c0` in `Compressed` `G2`) is `>= p`.
//!   Decision: copies each `48`-byte big-endian coordinate slice directly into a `48`-byte big-endian buffer and runs
//!   canonical `halo2curves::bls12381::Fq::from_bytes` range validation, refusing unreduced `>= p` coordinates without
//!   reducing modulo `p`.
//!   Dependency: `halo2curves::bls12381::Fq::from_bytes`.
//!   Outcome: returns `Err(PairingCapabilityError::CoordinateOutOfField { curve: PairingCurveIdentifier::Bls12_381, group })`.
//! - `BRANCH-POINT-NOT-ON-CURVE-OR-TWIST`: Condition: `payload.bytes` encodes finite `< p` coordinate(s) that fail the curve
//!   or twist equation (`y^2 != x^3 + 4` in `Fq` for finite `EvmPrecompile` `G1`, `y^2 != x^3 + 4(u + 1)` in `Fq2` for finite
//!   `EvmPrecompile` `G2`, or `x^3 + 4` / `x^3 + 4(u + 1)` has no square root `y` in `Fq` / `Fq2` for finite `Compressed`
//!   `G1` / `G2`).
//!   Decision: curve and sextic-twist locus check refuses off-curve and off-twist coordinates before subgroup testing.
//!   Dependency: `halo2curves::bls12381::Fq` and `halo2curves::bls12381::Fq2` field square-root and arithmetic operations.
//!   Outcome: returns `Err(PairingCapabilityError::PointNotOnCurve { curve: PairingCurveIdentifier::Bls12_381, group })`.
//! - `BRANCH-CHECK-SUBGROUP-OUTSIDE-PRIME-SUBGROUP`: Condition: in `check_g1_subgroup` or `check_g2_subgroup`, `payload.bytes`
//!   decodes to a valid finite on-curve (`G1`) or on-twist (`G2`) affine point lying in a non-trivial cofactor coset outside
//!   the prime-order `r`-torsion subgroup.
//!   Decision: evaluates prime-order `r`-torsion subgroup membership via `is_torsion_free` on projective
//!   `halo2curves::bls12381::G1` or `halo2curves::bls12381::G2` (after converting the affine point to projective) and
//!   classifies the valid curve point as outside the prime subgroup.
//!   Dependency: `halo2curves::bls12381::G1::is_torsion_free` or `halo2curves::bls12381::G2::is_torsion_free`.
//!   Outcome: returns `Ok(CheckSubgroupSuccessReturn { in_prime_subgroup: false })`.
//! - `BRANCH-CHECK-SUBGROUP-IN-PRIME-SUBGROUP`: Condition: in `check_g1_subgroup` or `check_g2_subgroup`, `payload.bytes`
//!   canonically encodes the point at infinity `O` or a finite on-curve (`G1`) / on-twist (`G2`) point inside the prime-order
//!   `r`-torsion subgroup.
//!   Decision: confirms prime-order `r`-torsion subgroup membership via `is_torsion_free` on projective
//!   `halo2curves::bls12381::G1` or `halo2curves::bls12381::G2` (after converting the affine point to projective).
//!   Dependency: `halo2curves::bls12381::G1::is_torsion_free` or `halo2curves::bls12381::G2::is_torsion_free`.
//!   Outcome: returns `Ok(CheckSubgroupSuccessReturn { in_prime_subgroup: true })`.
//! - `BRANCH-DECODE-POINT-OUTSIDE-PRIME-SUBGROUP`: Condition: in `decode_g1` or `decode_g2`, `payload.bytes` decodes to a
//!   valid finite on-curve (`G1`) or on-twist (`G2`) point outside the prime-order `r`-torsion subgroup.
//!   Decision: prime-subgroup admission guard evaluates `is_torsion_free` on projective `halo2curves::bls12381::G1` or
//!   `halo2curves::bls12381::G2` (after converting the affine point to projective) and refuses cofactor-coset points so no
//!   constructed `Bls12_381Halo2CurvesG1Element` or `Bls12_381Halo2CurvesG2Element` ever leaves the `r`-torsion subgroup.
//!   Dependency: `halo2curves::bls12381::G1::is_torsion_free` or `halo2curves::bls12381::G2::is_torsion_free`.
//!   Outcome: returns
//!   `Err(PairingCapabilityError::PointOutsidePrimeSubgroup { curve: PairingCurveIdentifier::Bls12_381, group })`.
//! - `BRANCH-DECODE-POINT-IDENTITY-DISALLOWED`: Condition: in `decode_g1` or `decode_g2`, `payload.bytes` canonically encodes
//!   the group identity `O` (`[0_u8; 128]` / `[0_u8; 256]` in `EvmPrecompile` or `[0xc0, 0, ..]` in `Compressed`) and
//!   `params.identity_policy == IdentityPointPolicy::Reject`.
//!   Decision: identity-point policy guard refuses the point at infinity `O`.
//!   Dependency: none.
//!   Outcome: returns
//!   `Err(PairingCapabilityError::IdentityPointDisallowed { curve: PairingCurveIdentifier::Bls12_381, group })`.
//! - `BRANCH-DECODE-POINT-VALID`: Condition: in `decode_g1` or `decode_g2`, `payload.bytes` canonically encodes an `r`-torsion
//!   prime-subgroup `G1` or `G2` point satisfying `params.identity_policy` (`IdentityPointPolicy::Allow`, or non-identity
//!   under `IdentityPointPolicy::Reject`, reconstructing `y` via the CFRG lexicographic sign bit for `Compressed` and
//!   real-first `(x_c0, x_c1, y_c0, y_c1)` for `EvmPrecompile` `G2`).
//!   Decision: wraps the validated `r`-torsion curve point into `Bls12_381Halo2CurvesG1Element` or
//!   `Bls12_381Halo2CurvesG2Element`.
//!   Dependency: none.
//!   Outcome: returns `Ok(Bls12_381Halo2CurvesG1Element)` or `Ok(Bls12_381Halo2CurvesG2Element)`.
//! - `BRANCH-ENCODE-POINT-EVM-PRECOMPILE`: Condition: `params.format == SourceGroupEncodingFormat::EvmPrecompile` in
//!   `encode_g1` or `encode_g2`.
//!   Decision: normalizes `payload.element` to affine coordinates, reads native `48`-byte canonical big-endian `Fq::to_bytes`
//!   coordinates, and serializes `[0_u8; 128]` (`G1`) or `[0_u8; 256]` (`G2`) for `O`, or `16`-byte-left-zero-padded
//!   `64`-byte (`2 * EVM_ABI_WORD_BYTES`) big-endian coordinate slots `x_pad_64 || y_pad_64` (`128` bytes =
//!   `4 * EVM_ABI_WORD_BYTES`) for finite `G1` and real-first `x_c0_pad_64 || x_c1_pad_64 || y_c0_pad_64 || y_c1_pad_64`
//!   (`256` bytes = `8 * EVM_ABI_WORD_BYTES`) for finite `G2` per `EIP-2537`.
//!   Dependency: `EVM_ABI_WORD_BYTES` from [`canonical_codec::evm_abi`] and `BLS12_381_G1_EVM_BYTES` /
//!   `BLS12_381_G2_EVM_BYTES` from [`crate::pairing_trait`].
//!   Outcome: returns `EncodedPoint { bytes }`.
//! - `BRANCH-ENCODE-POINT-COMPRESSED`: Condition: `params.format == SourceGroupEncodingFormat::Compressed` in `encode_g1` or
//!   `encode_g2`.
//!   Decision: normalizes `payload.element` to affine coordinates and serializes `[0xc0, 0, ..]` (`48` bytes for `G1`, `96`
//!   bytes for `G2`) for `O`, or `48`-byte big-endian `x` (`G1`) / `96`-byte imaginary-first `x_c1_be_48 || x_c0_be_48` (`G2`,
//!   with top `3` bits of `byte[48]` zero) with `byte[0] |= 0x80` and, when `y` exceeds `-y` lexicographically
//!   (`y > (p - 1) / 2` in `Fp`; `y_c1 > (p - 1) / 2 || (y_c1 == 0 && y_c0 > (p - 1) / 2)` in `Fp2`), `byte[0] |= 0x20`.
//!   Dependency: `BLS12_381_G1_COMPRESSED_BYTES` and `BLS12_381_G2_COMPRESSED_BYTES` from [`crate::pairing_trait`].
//!   Outcome: returns `EncodedPoint { bytes }`.
//!
//! Branches (`IPairingCapability` target-group `GT` pairing products):
//! - `BRANCH-PAIRING-PRODUCT-EMPTY-TERMS`: Condition: `payload.terms.is_empty()` in `pairing_product_is_one` or
//!   `encode_pairing_product`.
//!   Decision: bounded arity guard refuses `0`-pair pairing evaluation ahead of Miller-loop execution.
//!   Dependency: none.
//!   Outcome: returns `Err(PairingCapabilityError::EmptyPairingTerms)`.
//! - `BRANCH-PAIRING-PRODUCT-EXCEEDS-MAXIMUM`: Condition: `payload.terms.len() > MAX_PAIRING_PRODUCT_PAIRS` (`32`) in
//!   `pairing_product_is_one` or `encode_pairing_product`.
//!   Decision: bounded arity guard refuses pairing evaluation exceeding `MAX_PAIRING_PRODUCT_PAIRS`.
//!   Dependency: `MAX_PAIRING_PRODUCT_PAIRS` from [`crate::pairing_trait`].
//!   Outcome: returns
//!   `Err(PairingCapabilityError::PairingTermsExceedMaximum { actual_pairs: payload.terms.len(), max_pairs: MAX_PAIRING_PRODUCT_PAIRS })`.
//! - `BRANCH-PAIRING-PRODUCT-IS-ONE-TRUE`: Condition: `1 <= payload.terms.len() <= MAX_PAIRING_PRODUCT_PAIRS` (`32`) in
//!   `pairing_product_is_one`, and either every pair contains an identity element (`O` in `G1` or `G2`) or the multi-pair
//!   optimal ate pairing product `\prod_i e(P_i, Q_i)` equals `1` in `GT`.
//!   Decision: evaluates `halo2curves::bls12381::multi_miller_loop` and `final_exponentiation` over prepared non-identity
//!   pairs and confirms equality with the target-group identity (`Gt::identity()`, invariant under the unit factor `3` modulo
//!   prime `r`).
//!   Dependency: `halo2curves::bls12381::multi_miller_loop` and `halo2curves::bls12381::Gt`.
//!   Outcome: returns the `Ok` arm of `PairingProductCheckReturn` reporting `true`.
//! - `BRANCH-PAIRING-PRODUCT-IS-ONE-FALSE`: Condition: `1 <= payload.terms.len() <= MAX_PAIRING_PRODUCT_PAIRS` (`32`) in
//!   `pairing_product_is_one` and the multi-pair optimal ate pairing product `\prod_i e(P_i, Q_i)` differs from `1` in `GT`.
//!   Decision: evaluates `halo2curves::bls12381::multi_miller_loop` and `final_exponentiation` over prepared non-identity
//!   pairs and detects a non-identity target-group element.
//!   Dependency: `halo2curves::bls12381::multi_miller_loop` and `halo2curves::bls12381::Gt`.
//!   Outcome: returns the `Ok` arm of `PairingProductCheckReturn` reporting `false`.
//! - `BRANCH-ENCODE-PAIRING-PRODUCT-CUSTODY-FAILURE`: Condition: `1 <= payload.terms.len() <= MAX_PAIRING_PRODUCT_PAIRS` (`32`)
//!   in `encode_pairing_product` and `params.form_descriptor` violates `SecretWrapper::try_new` bounds
//!   (`ZeroDeclaredByteLength`, `DeclaredByteLengthExceedsMaximum`, or `ByteLengthMismatch` when
//!   `declared_byte_length != BLS12_381_TARGET_GROUP_BYTES`).
//!   Decision: computes the exact `(p^12 - 1) / r` `576`-byte target-group encoding, scrubs transient `Gt` / `Fq12` and stack
//!   buffers, passes the `576`-byte `Vec<u8>` to `SecretWrapper::try_new` (which zeroizes it in place on refusal), and wraps
//!   the returned `SecretWrapperError` unchanged in `PairingCapabilityError::SecretWrapper { source }`.
//!   Dependency: `halo2curves::bls12381::multi_miller_loop`, `SecretWrapper::try_new` from
//!   [`boundary_wrappers::secret_wrapper`], and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(PairingCapabilityError::SecretWrapper { source })`.
//! - `BRANCH-ENCODE-PAIRING-PRODUCT-VALID`: Condition: `1 <= payload.terms.len() <= MAX_PAIRING_PRODUCT_PAIRS` (`32`) in
//!   `encode_pairing_product` and `params.form_descriptor` lies within `SecretWrapper` bounds with
//!   `declared_byte_length == BLS12_381_TARGET_GROUP_BYTES` (`576`).
//!   Decision: evaluates `halo2curves::bls12381::multi_miller_loop` and `final_exponentiation` over prepared non-identity
//!   pairs (yielding the multiplicative identity `1` in `GT` when all pairs contain `O`), scales the reduced `GT` output by
//!   the precomputed inverse `3^{-1} mod r` (`(2r + 1) / 3`) so the element equals the CFRG signed-parameter
//!   (`u = -0xd201000000010000`) Miller-loop product raised to exact `(p^12 - 1) / r` on tower `Fp2 = Fp[u] / (u^2 + 1)`,
//!   `Fp6 = Fp2[v] / (v^3 - (u + 1))`, `Fp12 = Fp6[w] / (w^2 - v)` under `TargetGroupEncodingIdentifier::Bls12_381Cfrg`,
//!   serializes the `12` base-field `Fp` (`halo2curves::bls12381::Fq`) coefficients in inductive CFRG octet order
//!   `c0.c0.c0 .. c1.c2.c1` directly from each native `48`-byte big-endian `Fq::to_bytes` output into `12` unpadded `48`-byte
//!   (`BLS12_381_BASE_FIELD_BYTES`) canonical big-endian integers (`576` bytes = `BLS12_381_TARGET_GROUP_BYTES`), scrubs
//!   transient `Gt` / `Fq12` and byte intermediates, and moves the `576`-byte buffer into zeroize-on-drop `SecretWrapper`
//!   custody.
//!   Dependency: `halo2curves::bls12381::multi_miller_loop`, `halo2curves::bls12381::Fq::to_bytes`,
//!   `BLS12_381_BASE_FIELD_BYTES` and `BLS12_381_TARGET_GROUP_BYTES` from [`crate::pairing_trait`], `SecretWrapper::try_new`
//!   from [`boundary_wrappers::secret_wrapper`], and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(SecretWrapper)`.
//!
//! Branches (`build_bls12_381_halo2curves_*` builders, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-BUILDERS`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, caller invokes
//!   `build_bls12_381_halo2curves_pairing_constructor_params`, `build_bls12_381_halo2curves_pairing`,
//!   `build_bls12_381_halo2curves_scalar`, `build_bls12_381_halo2curves_g1_element`, or
//!   `build_bls12_381_halo2curves_g2_element` with overridable `Overrides`.
//!   Decision: constructs valid `Bls12_381Halo2CurvesPairingConstructorParams`, constructs a real
//!   `Bls12_381Halo2CurvesPairing` via `Bls12_381Halo2CurvesPairing::try_new` (using `expect` naming the invariant inside
//!   `mock.rs`), and delegates deterministic element defaults to `build_pairing_scalar`, `build_g1_element`, and
//!   `build_g2_element` over that capability.
//!   Dependency: `Bls12_381Halo2CurvesPairing::try_new` and `build_pairing_scalar`, `build_g1_element`, and
//!   `build_g2_element` from [`crate::pairing_trait`].
//!   Outcome: returns valid deterministic `Bls12_381Halo2CurvesPairingConstructorParams`, `Bls12_381Halo2CurvesPairing`,
//!   `Bls12_381Halo2CurvesScalar`, `Bls12_381Halo2CurvesG1Element`, or `Bls12_381Halo2CurvesG2Element`.

mod capability_impl;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod pairing_ops;
mod point_ops;
mod scalar_ops;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_groups_and_codecs;
#[cfg(test)]
mod test_pairing_and_conformance;
#[cfg(test)]
mod test_pairing_products;
#[cfg(test)]
mod test_point_codecs;
#[cfg(test)]
mod test_scalar_codecs;

pub use self::interface::{
    Bls12_381Halo2CurvesG1Element, Bls12_381Halo2CurvesG2Element, Bls12_381Halo2CurvesPairing,
    Bls12_381Halo2CurvesPairingConstructorParams, Bls12_381Halo2CurvesPairingReturn,
    Bls12_381Halo2CurvesScalar,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Bls12_381Halo2CurvesG1ElementOverrides, Bls12_381Halo2CurvesG2ElementOverrides,
    Bls12_381Halo2CurvesPairingConstructorParamsOverrides, Bls12_381Halo2CurvesScalarOverrides,
    build_bls12_381_halo2curves_g1_element, build_bls12_381_halo2curves_g2_element,
    build_bls12_381_halo2curves_pairing, build_bls12_381_halo2curves_pairing_constructor_params,
    build_bls12_381_halo2curves_scalar,
};

use crate::pairing_trait::{
    BLS12_381_SCALAR_MODULUS_BE, PairingCapabilityDeclaration,
    PairingCapabilityDeclarationConstructorParams, PairingCurveIdentifier,
    PairingVerifierFormIdentifier, TargetGroupEncodingIdentifier,
};

impl Bls12_381Halo2CurvesPairing {
    /// Constructs a validated `BLS12-381` `halo2curves` pairing capability with precomputed exact `(p^12 - 1) / r` adaptation scalar `3^{-1} mod r`.
    pub fn try_new(
        _params: Bls12_381Halo2CurvesPairingConstructorParams,
    ) -> Bls12_381Halo2CurvesPairingReturn {
        let declaration =
            PairingCapabilityDeclaration::try_new(PairingCapabilityDeclarationConstructorParams {
                curve: PairingCurveIdentifier::Bls12_381,
                verifier_form: PairingVerifierFormIdentifier::BothSourceGroupsMsm,
                target_group_encoding: TargetGroupEncodingIdentifier::Bls12_381Cfrg,
                scalar_modulus_be: BLS12_381_SCALAR_MODULUS_BE,
            })?;
        let three_inverse = scalar_ops::invert_scalar_three()?;
        Ok(Self {
            declaration,
            exact_gt_exponent_scalar: three_inverse.inner,
        })
    }
}
