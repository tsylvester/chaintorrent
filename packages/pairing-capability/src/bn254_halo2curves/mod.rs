//! BN254 `halo2curves` bilinear-pairing algebraic capability implementation over [`boundary_wrappers::secret_wrapper`], [`canonical_codec::evm_abi`], and [`crate::pairing_trait`].
//!
//! This folder sits in the upstream pure-Rust algebraic-capability package `pairing-capability`, depends solely on
//! [`boundary_wrappers::secret_wrapper`], [`canonical_codec::evm_abi`], and [`crate::pairing_trait`], and implements
//! `IPairingCapability` for `PairingCurveIdentifier::Bn254` (`alt_bn128`, Barreto-Naehrig parameter
//! `x = 4965661367192848881`) on `halo2curves::bn256` with `subtle` constant-time scalar comparisons and bitwise scalar
//! multiplication, `zeroize` scalar and transient-buffer scrubbing, and `num-bigint` plus `criterion` strictly in
//! `dev-dependencies`. It operates strictly over owned value types below classical and `Alternative D` pairing concretes
//! and private EVM precompile counterparts rather than as a bounded product-transform family: all `halo2curves` vendor
//! types remain private to this folder, no `IPairingCapability` value crosses a family-port boundary outside an owning
//! product wrapper's canonical encoding, and pure post-quantum packages carry zero dependency on `pairing-capability`.
//!
//! Requirements:
//! - `CR-10`
//! - `E93`
//!
//! Architectural surface and owned types:
//! - Typed fieldless constructor-params struct `Bn254Halo2CurvesPairingConstructorParams` (`Clone`, `Copy`, `Debug`,
//!   `PartialEq`, `Eq`), named constructor outcome `Bn254Halo2CurvesPairingReturn`
//!   (`Result<Bn254Halo2CurvesPairing, PairingCapabilityError>`), and capability adapter `Bn254Halo2CurvesPairing`
//!   (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`), constructed exclusively via
//!   `Bn254Halo2CurvesPairing::try_new(params: Bn254Halo2CurvesPairingConstructorParams) -> Bn254Halo2CurvesPairingReturn`
//!   holding the validated `PairingCapabilityDeclaration` (`PairingCurveIdentifier::Bn254`,
//!   `PairingVerifierFormIdentifier::G1ArithmeticOnly`, `TargetGroupEncodingIdentifier::Bn254Eip197`,
//!   `BN254_SCALAR_MODULUS_BE`) with zero post-final-exponentiation `halo2curves::bn256::Fr` adjustment scalar.
//!   Rationale: `halo2curves::bn256` (`bn256/engine.rs`) evaluates the `(p^6 - 1)(p^2 + 1)` easy part followed by the
//!   Scott/Beuchat hard-part polynomial `(p^4 - p^2 + 1) / r` (`1 mod r`), so `MillerLoopResult::final_exponentiation`
//!   already raises the `EIP-197` optimal ate Miller loop directly to exact `(p^12 - 1) / r` matching
//!   `TargetGroupEncodingIdentifier::Bn254Eip197` (`CR-10`); `Bn254Halo2CurvesPairing::try_new` returns
//!   `Bn254Halo2CurvesPairingReturn` because `PairingCapabilityDeclaration::try_new` returns a fallible outcome under
//!   workspace `unwrap`, `expect`, and `panic` denial while fixed curve-consistent `BN254` constants admit zero failure
//!   input.
//! - Owned opaque `IPairingCapability` associated types keeping `halo2curves::bn256` representations private:
//!   - `Bn254Halo2CurvesScalar` (`Clone`, redacted `Debug`, `PartialEq`, `Eq`, `subtle::ConstantTimeEq`,
//!     `zeroize::Zeroize`, `Drop`, `zeroize::ZeroizeOnDrop`, `Send + Sync + 'static`, omitting `Copy` so private
//!     `halo2curves::bn256::Fr` storage is overwritten in place with `Fr::ZERO` on drop without surviving implicit bitwise
//!     copies).
//!   - `Bn254Halo2CurvesG1Element` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`) wrapping an on-curve
//!     point of `E(Fp): y^2 = x^3 + 3` in the prime-order `r`-torsion subgroup (cofactor `1`, `EIP-196`/`EIP-197`
//!     generator `(1, 2)`, including identity `O`).
//!   - `Bn254Halo2CurvesG2Element` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`) wrapping an on-twist
//!     `r`-torsion prime-subgroup point of the `EIP-197` sextic D-type twist `E'(Fp2): y^2 = x^3 + 3 / (u + 9)` over
//!     `Fp2 = Fp[u]/(u^2 + 1)` (odd cofactor `2p - r > 1` rejected on decode, `EIP-197` `G2` generator, including identity
//!     `O`).
//! - Complete 3-arity `(&self, params, payload)` `IPairingCapability` implementation over the named parameter, payload,
//!   and return types of [`crate::pairing_trait`], bridging `halo2curves::bn256` little-endian `32`-byte field
//!   representations (`Fr`, `Fq`) to `IPairingCapability` canonical big-endian wire representations with zero numeric
//!   casts and zeroized transient byte buffers: `EVM_ABI_WORD_BYTES`-aligned (`32` bytes from
//!   [`canonical_codec::evm_abi`]) `EvmPrecompile` codecs (`64`-byte `EIP-196` `G1`; `128`-byte imaginary-before-real
//!   `EIP-197` `G2`), canonical `Compressed` codecs (`32`-byte `G1` and `64`-byte `G2` with `byte[0]` `0x80` infinity and
//!   `0x40` lexicographic `y` sign bits), constant-time `subtle`-selected bitwise scalar multiplication in `g1_mul`,
//!   `g2_mul`, `g1_msm`, and `g2_msm`, and exact `(p^12 - 1) / r` `384`-byte `TargetGroupEncodingIdentifier::Bn254Eip197`
//!   target-group serialization (`12` unpadded `32`-byte big-endian `Fp` coefficients in order `c0.c0.c0 .. c1.c2.c1` over
//!   `Fp2 = Fp[u]/(u^2 + 1)`, `Fp6 = Fp2[v]/(v^3 - (u + 9))`, `Fp12 = Fp6[w]/(w^2 - v)`) wrapped directly into
//!   `SecretWrapper` from [`boundary_wrappers::secret_wrapper`].
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: `Bn254Halo2CurvesPairingConstructorParamsOverrides`,
//!   `build_bn254_halo2curves_pairing_constructor_params`, `build_bn254_halo2curves_pairing`,
//!   `Bn254Halo2CurvesScalarOverrides`, `build_bn254_halo2curves_scalar`, `Bn254Halo2CurvesG1ElementOverrides`,
//!   `build_bn254_halo2curves_g1_element`, `Bn254Halo2CurvesG2ElementOverrides`, and `build_bn254_halo2curves_g2_element`
//!   (exercised in folder unit tests via `run_pairing_capability_conformance` from [`crate::pairing_trait`] against direct
//!   `num-bigint` `(p^12 - 1) / r` exponentiation of the `EIP-197` optimal ate Miller loop evaluated over
//!   `halo2curves::bn256` field arithmetic on the `EIP-197` generators), paired with external `harness = false`
//!   `criterion` microbenchmarks in `src/bn254_halo2curves/bench.rs` (never declared via `mod bench;` in `mod.rs`,
//!   exercising only the public and `test-support` surface) measuring `BN254` scalar arithmetic, `G1`/`G2` scalar
//!   multiplication and MSM, `G2` subgroup verification, and boolean/exact-encoded pairing products (`E93`).
//!
//! Branches (`Bn254Halo2CurvesPairing::try_new`):
//! - `BRANCH-CONSTRUCT-CAPABILITY`: Condition: caller supplies `Bn254Halo2CurvesPairingConstructorParams`.
//!   Decision: constructs the validated `BN254` `PairingCapabilityDeclaration` (`PairingCurveIdentifier::Bn254`,
//!   `PairingVerifierFormIdentifier::G1ArithmeticOnly`, `TargetGroupEncodingIdentifier::Bn254Eip197`,
//!   `BN254_SCALAR_MODULUS_BE`) via `PairingCapabilityDeclaration::try_new` with zero post-final-exponentiation
//!   `halo2curves::bn256::Fr` adjustment scalar because `halo2curves::bn256` `MillerLoopResult::final_exponentiation`
//!   (`bn256/engine.rs`) evaluates the Scott/Beuchat hard-part polynomial `(p^4 - p^2 + 1) / r` (`1 mod r`), already
//!   raising the `EIP-197` optimal ate Miller loop over `Fp2 = Fp[u]/(u^2 + 1)`, `Fp6 = Fp2[v]/(v^3 - (u + 9))`,
//!   `Fp12 = Fp6[w]/(w^2 - v)` directly to exact `(p^12 - 1) / r` for `TargetGroupEncodingIdentifier::Bn254Eip197`.
//!   Dependency: `PairingCapabilityDeclaration::try_new` from [`crate::pairing_trait`].
//!   Outcome: returns `Ok(Bn254Halo2CurvesPairing)` in `Bn254Halo2CurvesPairingReturn` holding the validated
//!   `PairingCapabilityDeclaration`.
//!
//! Branches (`Bn254Halo2CurvesScalar`, `Bn254Halo2CurvesG1Element`, and `Bn254Halo2CurvesG2Element` trait implementations):
//! - `BRANCH-SCALAR-DEBUG-REDACTED`: Condition: `Bn254Halo2CurvesScalar` formatted through `std::fmt::Debug`.
//!   Decision: writes `"Bn254Halo2CurvesScalar([REDACTED])"` without reading, encoding, or formatting any limb or byte of
//!   the private `halo2curves::bn256::Fr` field value.
//!   Dependency: `std::fmt::Formatter::write_str`.
//!   Outcome: writes the redacted diagnostic representation and returns `std::fmt::Result`.
//! - `BRANCH-SCALAR-CT-EQ-MATCH`: Condition: `self` and `other` represent the same residue in `Fr` modulo `r`.
//!   Decision: encodes both scalars to canonical `32`-byte big-endian arrays, compares all `32` bytes in constant time
//!   without data-dependent short-circuiting, scrubs both transient `32`-byte buffers, and `PartialEq::eq` converts the
//!   resulting `subtle::Choice` via `bool::from`.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq` and `zeroize::Zeroize::zeroize`.
//!   Outcome: `ct_eq` returns `subtle::Choice` equal to `1_u8` and `PartialEq::eq` returns `true`.
//! - `BRANCH-SCALAR-CT-EQ-MISMATCH`: Condition: `self` and `other` represent distinct residues in `Fr` modulo `r`.
//!   Decision: encodes both scalars to canonical `32`-byte big-endian arrays, compares all `32` bytes in constant time
//!   across the full width, scrubs both transient `32`-byte buffers, and `PartialEq::eq` converts the resulting
//!   `subtle::Choice` via `bool::from`.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq` and `zeroize::Zeroize::zeroize`.
//!   Outcome: `ct_eq` returns `subtle::Choice` equal to `0_u8` and `PartialEq::eq` returns `false`.
//! - `BRANCH-SCALAR-ZEROIZE-AND-DROP`: Condition: `zeroize::Zeroize::zeroize` called on `Bn254Halo2CurvesScalar` or
//!   `Bn254Halo2CurvesScalar` drops at scope exit.
//!   Decision: overwrites the private `halo2curves::bn256::Fr` storage in place with `halo2curves::bn256::Fr::ZERO`
//!   (all-zero field limbs).
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: leaves zero residual scalar limbs in memory.
//! - `BRANCH-SOURCE-GROUP-ELEMENT-EQUALITY-AND-DEBUG`: Condition: caller compares or formats `Bn254Halo2CurvesG1Element`
//!   or `Bn254Halo2CurvesG2Element` via `PartialEq::eq` or `std::fmt::Debug`.
//!   Decision: evaluates projective-invariant mathematical point equality on `E(Fp)` or `E'(Fp2)` and formats non-secret
//!   canonical point diagnostics while keeping `halo2curves` vendor types private.
//!   Dependency: `std::fmt::Formatter::debug_struct`.
//!   Outcome: `PartialEq::eq` returns `true` iff both represent the same source-group element (including `O == O`) and
//!   `Debug` returns `std::fmt::Result`.
//!
//! Branches (`IPairingCapability::declaration` on `Bn254Halo2CurvesPairing`):
//! - `BRANCH-CAPABILITY-DECLARATION`: Condition: caller invokes `declaration` with `DeclarationParams` and
//!   `DeclarationPayload`.
//!   Decision: returns the validated `BN254` `PairingCapabilityDeclaration` stored on `self` by value.
//!   Dependency: none.
//!   Outcome: returns `PairingCapabilityDeclaration` reporting `PairingCurveIdentifier::Bn254`,
//!   `PairingVerifierFormIdentifier::G1ArithmeticOnly`, `TargetGroupEncodingIdentifier::Bn254Eip197`, and
//!   `BN254_SCALAR_MODULUS_BE`.
//!
//! Branches (`IPairingCapability` scalar field `Fr` operations on `Bn254Halo2CurvesPairing`):
//! - `BRANCH-SCALAR-CONSTANTS`: Condition: caller invokes `scalar_zero` or `scalar_one` with `ScalarConstantParams` and
//!   `ScalarConstantPayload`.
//!   Decision: constructs `Bn254Halo2CurvesScalar` wrapping `0 mod r` (`halo2curves::bn256::Fr::ZERO`) or `1 mod r`
//!   (`halo2curves::bn256::Fr::ONE`).
//!   Dependency: none.
//!   Outcome: returns `Bn254Halo2CurvesScalar` representing the additive or multiplicative identity of `Fr`.
//! - `BRANCH-SCALAR-IS-ZERO-TRUE`: Condition: `payload.scalar` represents `0 mod r`.
//!   Decision: compares `payload.scalar` against `0 mod r` in constant time without limb short-circuiting.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `true`.
//! - `BRANCH-SCALAR-IS-ZERO-FALSE`: Condition: `payload.scalar` represents a nonzero residue in `[1, r - 1]`.
//!   Decision: compares `payload.scalar` against `0 mod r` in constant time across all `32` canonical bytes.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `false`.
//! - `BRANCH-SCALAR-RING-ARITHMETIC`: Condition: caller invokes `scalar_neg`, `scalar_add`, `scalar_sub`, or `scalar_mul`
//!   over canonical `Bn254Halo2CurvesScalar` operand(s).
//!   Decision: evaluates `-a mod r`, `(a + b) mod r`, `(a - b) mod r`, or `(a * b) mod r` in `halo2curves::bn256::Fr`.
//!   Dependency: none.
//!   Outcome: returns `Bn254Halo2CurvesScalar` holding the reduced `Fr` result.
//! - `BRANCH-SCALAR-INVERT-ZERO-REFUSED`: Condition: caller invokes `scalar_invert` where `payload.scalar` represents
//!   `0 mod r`.
//!   Decision: constant-time zero/inversion check refuses multiplicative inversion of zero in `Fr`.
//!   Dependency: `IPairingCapability::scalar_is_zero`.
//!   Outcome: returns `Err(PairingCapabilityError::ZeroScalarDisallowed { curve: PairingCurveIdentifier::Bn254 })` in
//!   `ScalarValueReturn<Bn254Halo2CurvesScalar>`.
//! - `BRANCH-SCALAR-INVERT-NONZERO`: Condition: caller invokes `scalar_invert` where `payload.scalar` represents a nonzero
//!   residue `a` in `[1, r - 1]`.
//!   Decision: computes the unique multiplicative inverse `a^{-1} mod r` (`a^{r - 2} mod r`) in `halo2curves::bn256::Fr`.
//!   Dependency: `IPairingCapability::scalar_is_zero`.
//!   Outcome: returns `Ok(Bn254Halo2CurvesScalar)` in `ScalarValueReturn<Bn254Halo2CurvesScalar>` holding `a^{-1} mod r`.
//! - `BRANCH-DECODE-SCALAR-INVALID-LENGTH`: Condition: `payload.bytes.len()` in `decode_scalar` or
//!   `payload.secret.expose_secret_bytes().len()` in `decode_secret_scalar` does not equal `SCALAR_CANONICAL_BYTES` (`32`).
//!   Decision: outer byte-length guard refuses non-`32`-byte scalar input ahead of modulus comparison.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`] (for
//!   `decode_secret_scalar`).
//!   Outcome: returns
//!   `Err(PairingCapabilityError::InvalidScalarByteLength { expected_bytes: SCALAR_CANONICAL_BYTES, actual_bytes })` in
//!   `ScalarValueReturn<Bn254Halo2CurvesScalar>`.
//! - `BRANCH-DECODE-SCALAR-NON-CANONICAL`: Condition: scalar byte slice in `decode_scalar` or `decode_secret_scalar` has
//!   exact length `SCALAR_CANONICAL_BYTES` (`32`) and its big-endian unsigned integer value is greater than or equal to
//!   `BN254_SCALAR_MODULUS_BE` (`r`).
//!   Decision: reverses the `32`-byte big-endian input into a transient little-endian buffer for
//!   `halo2curves::bn256::Fr::from_bytes` canonicality checking against `BN254_SCALAR_MODULUS_BE`, scrubs the transient
//!   buffer, and refuses unreduced values `>= r`.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`] (for
//!   `decode_secret_scalar`) and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(PairingCapabilityError::NonCanonicalScalar { curve: PairingCurveIdentifier::Bn254 })` in
//!   `ScalarValueReturn<Bn254Halo2CurvesScalar>`.
//! - `BRANCH-DECODE-SCALAR-ZERO-DISALLOWED`: Condition: scalar byte slice in `decode_scalar` or `decode_secret_scalar` has
//!   exact length `SCALAR_CANONICAL_BYTES` (`32`), equals `[0_u8; 32]`, and
//!   `params.zero_policy == ScalarZeroPolicy::Reject`.
//!   Decision: constant-time zero check under `ScalarZeroPolicy::Reject` scrubs transient bytes and refuses the zero
//!   scalar.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`] (for
//!   `decode_secret_scalar`), `subtle::ConstantTimeEq::ct_eq`, and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(PairingCapabilityError::ZeroScalarDisallowed { curve: PairingCurveIdentifier::Bn254 })` in
//!   `ScalarValueReturn<Bn254Halo2CurvesScalar>`.
//! - `BRANCH-DECODE-SCALAR-VALID`: Condition: scalar byte slice in `decode_scalar` or `decode_secret_scalar` has exact
//!   length `SCALAR_CANONICAL_BYTES` (`32`), is strictly less than `BN254_SCALAR_MODULUS_BE` (`r`), and either is nonzero
//!   or `params.zero_policy == ScalarZeroPolicy::Allow`.
//!   Decision: converts the canonical `32`-byte big-endian integer into `halo2curves::bn256::Fr` via a reversed transient
//!   `32`-byte little-endian buffer and scrubs the transient buffer before returning.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`] (for
//!   `decode_secret_scalar`) and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(Bn254Halo2CurvesScalar)` in `ScalarValueReturn<Bn254Halo2CurvesScalar>`.
//! - `BRANCH-REDUCE-WIDE-SCALAR-INVALID-LENGTH`: Condition: `payload.wide_bytes.len()` in `reduce_wide_scalar` or
//!   `payload.secret.expose_secret_bytes().len()` in `reduce_secret_wide_scalar` does not equal
//!   `WIDE_SCALAR_REDUCTION_BYTES` (`64`).
//!   Decision: outer byte-length guard refuses non-`64`-byte wide-reduction input ahead of modular reduction.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`] (for
//!   `reduce_secret_wide_scalar`).
//!   Outcome: returns
//!   `Err(PairingCapabilityError::InvalidScalarByteLength { expected_bytes: WIDE_SCALAR_REDUCTION_BYTES, actual_bytes })`
//!   in `ScalarValueReturn<Bn254Halo2CurvesScalar>`.
//! - `BRANCH-REDUCE-WIDE-SCALAR-ZERO-DISALLOWED`: Condition: wide input slice in `reduce_wide_scalar` or
//!   `reduce_secret_wide_scalar` has exact length `WIDE_SCALAR_REDUCTION_BYTES` (`64`), reduces modulo `r` to `0 mod r`,
//!   and `params.zero_policy == ScalarZeroPolicy::Reject`.
//!   Decision: reduces the `64`-byte big-endian integer modulo `r` into `halo2curves::bn256::Fr` (reversing into a
//!   transient `64`-byte little-endian buffer for `FromUniformBytes::<64>::from_uniform_bytes` and scrubbing transient
//!   bytes), detects zero in constant time under `ScalarZeroPolicy::Reject`, and zeroizes the transient reduced scalar
//!   before returning.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`] (for
//!   `reduce_secret_wide_scalar`), `IPairingCapability::scalar_is_zero`, and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(PairingCapabilityError::ZeroScalarDisallowed { curve: PairingCurveIdentifier::Bn254 })` in
//!   `ScalarValueReturn<Bn254Halo2CurvesScalar>`.
//! - `BRANCH-REDUCE-WIDE-SCALAR-VALID`: Condition: wide input slice in `reduce_wide_scalar` or `reduce_secret_wide_scalar`
//!   has exact length `WIDE_SCALAR_REDUCTION_BYTES` (`64`), and its residue modulo `r` is nonzero or
//!   `params.zero_policy == ScalarZeroPolicy::Allow`.
//!   Decision: reduces the `64`-byte big-endian integer modulo `r` into `halo2curves::bn256::Fr` via a reversed transient
//!   `64`-byte little-endian buffer and scrubs the transient buffer before returning.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`] (for
//!   `reduce_secret_wide_scalar`), `IPairingCapability::scalar_is_zero`, and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(Bn254Halo2CurvesScalar)` in `ScalarValueReturn<Bn254Halo2CurvesScalar>`.
//! - `BRANCH-ENCODE-SCALAR-PUBLIC`: Condition: caller invokes `encode_scalar` with `EncodeScalarParams` and
//!   `ScalarInspectPayload<'_, Bn254Halo2CurvesScalar>`.
//!   Decision: serializes `payload.scalar` from `halo2curves::bn256::Fr::to_bytes` little-endian bytes into its canonical
//!   `32`-byte big-endian representation in `[0, r - 1]` and scrubs the transient little-endian buffer.
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `EncodedScalar { bytes }` of exact length `SCALAR_CANONICAL_BYTES` (`32`).
//! - `BRANCH-ENCODE-SECRET-SCALAR-CUSTODY-REFUSED`: Condition: caller invokes `encode_secret_scalar` where
//!   `params.form_descriptor.declared_byte_length()` violates `SecretWrapper::try_new` for a `32`-byte scalar (`0`,
//!   `> MAX_SECRET_BYTE_LENGTH`, or `!= SCALAR_CANONICAL_BYTES`).
//!   Decision: serializes `payload.scalar` into a `32`-byte big-endian vector, scrubs transient stack bytes, submits the
//!   vector to `SecretWrapper::try_new` (which zeroizes the rejected vector in place), and propagates `SecretWrapperError`
//!   unchanged.
//!   Dependency: `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`] and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(PairingCapabilityError::SecretWrapper { source })` in `SecretMaterialReturn` carrying
//!   `SecretWrapperError` unchanged.
//! - `BRANCH-ENCODE-SECRET-SCALAR-VALID`: Condition: caller invokes `encode_secret_scalar` where
//!   `params.form_descriptor.declared_byte_length() == SCALAR_CANONICAL_BYTES` (`32`).
//!   Decision: serializes `payload.scalar` into a `32`-byte big-endian vector, scrubs transient stack bytes, and moves the
//!   vector into `SecretWrapper::try_new`.
//!   Dependency: `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`] and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(SecretWrapper)` in `SecretMaterialReturn` holding the zeroize-on-drop `32`-byte scalar under
//!   `params.form_descriptor`.
//!
//! Branches (`IPairingCapability` source-group `G1` and `G2` arithmetic and MSM on `Bn254Halo2CurvesPairing`):
//! - `BRANCH-SOURCE-GROUP-CONSTANTS`: Condition: caller invokes `g1_identity`, `g2_identity`, `g1_generator`, or
//!   `g2_generator` with `GroupConstantParams` and `GroupConstantPayload`.
//!   Decision: constructs the prime-subgroup identity `O` or the `EIP-196`/`EIP-197` prime-order generator (`(1, 2)` on
//!   `E(Fp): y^2 = x^3 + 3` for `G1`; the `EIP-197` `r`-torsion generator on `E'(Fp2): y^2 = x^3 + 3 / (u + 9)` for `G2`)
//!   on `halo2curves::bn256`.
//!   Dependency: none.
//!   Outcome: returns `Bn254Halo2CurvesG1Element` or `Bn254Halo2CurvesG2Element`.
//! - `BRANCH-SOURCE-GROUP-IS-IDENTITY-TRUE`: Condition: `payload.element` in `g1_is_identity` or `g2_is_identity` is the
//!   group identity `O`.
//!   Decision: evaluates projective identity membership on the wrapped `halo2curves::bn256` `G1` or `G2` point.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-SOURCE-GROUP-IS-IDENTITY-FALSE`: Condition: `payload.element` in `g1_is_identity` or `g2_is_identity` is a
//!   non-identity `r`-torsion point.
//!   Decision: evaluates projective identity membership on the wrapped `halo2curves::bn256` `G1` or `G2` point.
//!   Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-SOURCE-GROUP-NEG-AND-ADD`: Condition: caller invokes `g1_neg`, `g2_neg`, `g1_add`, or `g2_add` over
//!   prime-subgroup `G1` or `G2` operand(s).
//!   Decision: evaluates group negation `-P` or complete projective group addition `P + Q` (covering identity, point
//!   doubling `P + P`, and inverse cancellation `P + (-P) == O`) on `halo2curves::bn256` `E(Fp)` or `E'(Fp2)`.
//!   Dependency: none.
//!   Outcome: returns `Bn254Halo2CurvesG1Element` or `Bn254Halo2CurvesG2Element` inside the `r`-torsion prime subgroup.
//! - `BRANCH-SOURCE-GROUP-CONSTANT-TIME-MUL`: Condition: caller invokes `g1_mul` or `g2_mul` with `GroupScalarMulParams`
//!   and `GroupScalarMulPayload`.
//!   Decision: serializes `payload.scalar` to its canonical `32`-byte big-endian buffer, executes a fixed `256`-bit
//!   double-and-always-add loop selecting each projective point update in constant time via
//!   `subtle::ConditionallySelectable::conditional_select` with zero secret-bit branching, and zeroizes the transient
//!   `32`-byte scalar buffer before returning.
//!   Dependency: `subtle::ConditionallySelectable::conditional_select` and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Bn254Halo2CurvesG1Element` or `Bn254Halo2CurvesG2Element` equal to
//!   `[payload.scalar] payload.element`.
//! - `BRANCH-MSM-EMPTY-TERMS-REFUSED`: Condition: `payload.terms.is_empty()` in `g1_msm` or `g2_msm`.
//!   Decision: lower-bound arity guard refuses empty MSM term slice before group accumulation.
//!   Dependency: none.
//!   Outcome: returns `Err(PairingCapabilityError::EmptyMsmTerms { group })` in
//!   `GroupValueReturn<Bn254Halo2CurvesG1Element>` or `GroupValueReturn<Bn254Halo2CurvesG2Element>` for
//!   `PairingGroupIdentifier::G1` or `PairingGroupIdentifier::G2`.
//! - `BRANCH-MSM-TERMS-EXCEED-MAXIMUM`: Condition: `payload.terms.len() > MAX_MSM_TERMS` (`64`) in `g1_msm` or `g2_msm`.
//!   Decision: upper-bound arity guard refuses MSM slice exceeding `MAX_MSM_TERMS`.
//!   Dependency: none.
//!   Outcome: returns
//!   `Err(PairingCapabilityError::MsmTermsExceedMaximum { group, actual_terms: payload.terms.len(), max_terms: MAX_MSM_TERMS })`
//!   in `GroupValueReturn<Bn254Halo2CurvesG1Element>` or `GroupValueReturn<Bn254Halo2CurvesG2Element>` for
//!   `PairingGroupIdentifier::G1` or `PairingGroupIdentifier::G2`.
//! - `BRANCH-MSM-EVALUATION-VALID`: Condition: `1 <= payload.terms.len() <= MAX_MSM_TERMS` (`64`) in `g1_msm` or `g2_msm`.
//!   Decision: accumulates `\sum_i [terms[i].scalar] terms[i].base` across all supplied terms via constant-time scalar
//!   multiplication and complete projective group addition while preserving `r`-torsion prime-subgroup closure.
//!   Dependency: `IPairingCapability::g1_identity`, `g1_mul`, `g1_add` (for `G1`) or `g2_identity`, `g2_mul`, `g2_add`
//!   (for `G2`).
//!   Outcome: returns `Ok(Bn254Halo2CurvesG1Element)` or `Ok(Bn254Halo2CurvesG2Element)` in
//!   `GroupValueReturn<Bn254Halo2CurvesG1Element>` or `GroupValueReturn<Bn254Halo2CurvesG2Element>`.
//!
//! Branches (`IPairingCapability` source-group subgroup checks and point codecs on `Bn254Halo2CurvesPairing`):
//! - `BRANCH-POINT-INVALID-BYTE-LENGTH`: Condition: `payload.bytes.len()` in `check_g1_subgroup`, `check_g2_subgroup`,
//!   `decode_g1`, or `decode_g2` does not equal the declared `BN254` byte length for `(group, params.format)`
//!   (`BN254_G1_EVM_BYTES = 64`, `BN254_G1_COMPRESSED_BYTES = 32`, `BN254_G2_EVM_BYTES = 128`, or
//!   `BN254_G2_COMPRESSED_BYTES = 64`).
//!   Decision: outer wire-length guard anchored to `EVM_ABI_WORD_BYTES` (`32`) and `PairingCurveIdentifier::Bn254` geometry
//!   refuses wrong-length point slices ahead of flag or coordinate parsing.
//!   Dependency: `PairingCurveIdentifier::g1_encoded_byte_length` or `g2_encoded_byte_length` from [`crate::pairing_trait`]
//!   and `EVM_ABI_WORD_BYTES` from [`canonical_codec::evm_abi`].
//!   Outcome: returns
//!   `Err(PairingCapabilityError::InvalidPointByteLength { curve: PairingCurveIdentifier::Bn254, group, format: params.format, expected_bytes, actual_bytes: payload.bytes.len() })`.
//! - `BRANCH-POINT-MALFORMED-COMPRESSED-FLAGS`: Condition: `params.format == SourceGroupEncodingFormat::Compressed`,
//!   `payload.bytes` has exact declared compressed length (`32` for `G1` or `64` for `G2`), and the infinity bit
//!   `(payload.bytes[0] & 0x80) != 0` is accompanied by `(payload.bytes[0] & 0x7f) != 0` (including the `0x40` `y`-sign
//!   bit) or any nonzero byte in `payload.bytes[1..]` (`payload.bytes != [0x80, 0, ..]`).
//!   Decision: compressed infinity-framing guard requires `0x80` infinity encodings to carry zero `y`-sign bit and
//!   all-zero coordinate bits across the slice. `BN254` `EvmPrecompile` layouts carry zero flag or padding bits, and
//!   because `#E(Fp) = r` and `#E'(Fp2) = r(2p - r)` are both strictly odd on `BN254`, neither `E(Fp)` nor `E'(Fp2)` admits
//!   a `2`-torsion point with `y == 0`, so non-infinity compressed points carry no separate `y == 0` sign-flag branch.
//!   Dependency: none.
//!   Outcome: returns
//!   `Err(PairingCapabilityError::MalformedPointEncodingFlags { curve: PairingCurveIdentifier::Bn254, group, format: SourceGroupEncodingFormat::Compressed })`.
//! - `BRANCH-POINT-COORDINATE-OUT-OF-FIELD`: Condition: `payload.bytes` has valid byte length and non-infinity framing,
//!   and any `32`-byte big-endian base-field coordinate limb (`x` or `y` in `G1` `EvmPrecompile`; flag-masked `x` with
//!   `byte[0] & 0x3f` in `G1` `Compressed`; `x_c1`, `x_c0`, `y_c1`, or `y_c0` in imaginary-before-real `EIP-197` `G2`
//!   `EvmPrecompile`; or flag-masked `x_c1` with `byte[0] & 0x3f` or unmasked `x_c0` in `G2` `Compressed`) is greater than
//!   or equal to the `BN254` base-field modulus `p`.
//!   Decision: canonical `Fp` coordinate bound check via reversed little-endian `halo2curves::bn256::Fq::from_bytes`
//!   refuses unreduced field coordinates `>= p` ahead of curve or twist evaluation.
//!   Dependency: none.
//!   Outcome: returns `Err(PairingCapabilityError::CoordinateOutOfField { curve: PairingCurveIdentifier::Bn254, group })`.
//! - `BRANCH-POINT-NOT-ON-CURVE-OR-TWIST`: Condition: `payload.bytes` has valid byte length, valid flags, and canonical
//!   non-infinity base-field coordinate(s) `< p` (not `[0_u8; 64]` or `[0_u8; 128]` under `EvmPrecompile`), and either
//!   `y^2 != x^3 + 3` in `Fp` (`G1` `EvmPrecompile`), `x^3 + 3` has no square root in `Fp` (`G1` `Compressed`),
//!   `y^2 != x^3 + 3 / (u + 9)` in `Fp2 = Fp[u]/(u^2 + 1)` (`G2` `EvmPrecompile`), or `x^3 + 3 / (u + 9)` has no square
//!   root in `Fp2` (`G2` `Compressed`).
//!   Decision: short-Weierstrass curve/twist equation or `Fp`/`Fp2` square-root existence check on `halo2curves::bn256`
//!   rejects off-curve `G1` and off-twist `G2` inputs.
//!   Dependency: none.
//!   Outcome: returns `Err(PairingCapabilityError::PointNotOnCurve { curve: PairingCurveIdentifier::Bn254, group })`.
//! - `BRANCH-CHECK-SUBGROUP-G2-OUTSIDE-PRIME-SUBGROUP`: Condition: in `check_g2_subgroup`, `payload.bytes` decodes to a
//!   valid point `P` on `E'(Fp2): y^2 = x^3 + 3 / (u + 9)` belonging to a nontrivial coset of the odd `G2` cofactor
//!   `2p - r > 1` (`[r]P != O`).
//!   Decision: `r`-torsion prime-subgroup check on `E'(Fp2)` classifies the on-twist cofactor-coset point outside the prime
//!   subgroup (`BN254` `G1` has cofactor `1`, so every on-curve `G1` point lies in the prime subgroup and
//!   `check_g1_subgroup` declares no outside-subgroup branch).
//!   Dependency: none.
//!   Outcome: returns `Ok(CheckSubgroupSuccessReturn { in_prime_subgroup: false })` in `CheckSubgroupReturn`.
//! - `BRANCH-CHECK-SUBGROUP-IN-PRIME-SUBGROUP`: Condition: in `check_g1_subgroup` or `check_g2_subgroup`, `payload.bytes`
//!   encodes the canonical identity `O` or an on-curve `G1` point (cofactor `1`) or on-twist `G2` point satisfying
//!   `[r]P == O`.
//!   Decision: curve/twist and `r`-torsion prime-subgroup verification confirm prime-subgroup membership.
//!   Dependency: none.
//!   Outcome: returns `Ok(CheckSubgroupSuccessReturn { in_prime_subgroup: true })` in `CheckSubgroupReturn`.
//! - `BRANCH-DECODE-G2-OUTSIDE-PRIME-SUBGROUP-REFUSED`: Condition: in `decode_g2`, `payload.bytes` decodes to a valid
//!   non-identity point `P` on `E'(Fp2): y^2 = x^3 + 3 / (u + 9)` outside the `r`-torsion prime subgroup (`[r]P != O`).
//!   Decision: subgroup-enforcing `G2` decoder refuses cofactor-coset points (`EIP-197`).
//!   Dependency: none.
//!   Outcome: returns
//!   `Err(PairingCapabilityError::PointOutsidePrimeSubgroup { curve: PairingCurveIdentifier::Bn254, group: PairingGroupIdentifier::G2 })`
//!   in `GroupValueReturn<Bn254Halo2CurvesG2Element>`.
//! - `BRANCH-DECODE-POINT-IDENTITY-DISALLOWED`: Condition: in `decode_g1` or `decode_g2`, `payload.bytes` encodes the
//!   canonical group identity `O` (`[0_u8; 64]` or `[0_u8; 128]` for `EvmPrecompile`; `[0x80, 0, ..]` for `Compressed`) and
//!   `params.identity_policy == IdentityPointPolicy::Reject`.
//!   Decision: identity-policy guard refuses `O` under `IdentityPointPolicy::Reject`.
//!   Dependency: none.
//!   Outcome: returns `Err(PairingCapabilityError::IdentityPointDisallowed { curve: PairingCurveIdentifier::Bn254, group })`
//!   in `GroupValueReturn<Bn254Halo2CurvesG1Element>` or `GroupValueReturn<Bn254Halo2CurvesG2Element>`.
//! - `BRANCH-DECODE-POINT-VALID`: Condition: in `decode_g1` or `decode_g2`, `payload.bytes` encodes either a valid
//!   non-identity `r`-torsion prime-subgroup point (resolving `y` under `Compressed` to match bit `6` `0x40` lexicographic
//!   sign: `y > (p - 1) / 2` in `Fp` for `G1`; `y_c1 > (p - 1) / 2 || (y_c1 == 0 && y_c0 > (p - 1) / 2)` in `Fp2` for
//!   `G2`), or the canonical identity `O` under `params.identity_policy == IdentityPointPolicy::Allow`.
//!   Decision: constructs the validated prime-subgroup `Bn254Halo2CurvesG1Element` or `Bn254Halo2CurvesG2Element`.
//!   Dependency: none.
//!   Outcome: returns `Ok(Bn254Halo2CurvesG1Element)` or `Ok(Bn254Halo2CurvesG2Element)` in
//!   `GroupValueReturn<Bn254Halo2CurvesG1Element>` or `GroupValueReturn<Bn254Halo2CurvesG2Element>`.
//! - `BRANCH-ENCODE-POINT-EVM-PRECOMPILE`: Condition: caller invokes `encode_g1` or `encode_g2` with
//!   `params.format == SourceGroupEncodingFormat::EvmPrecompile`.
//!   Decision: converts `payload.element` to affine coordinates, serializing identity `O` into `[0_u8; 64]` (`G1`) or
//!   `[0_u8; 128]` (`G2`), non-identity `G1` into big-endian `x_be_32 || y_be_32` (`64` bytes, `2 * EVM_ABI_WORD_BYTES`,
//!   `EIP-196`), and non-identity `G2` into imaginary-before-real big-endian
//!   `x_c1_be_32 || x_c0_be_32 || y_c1_be_32 || y_c0_be_32` (`128` bytes, `4 * EVM_ABI_WORD_BYTES`, `EIP-197`).
//!   Dependency: `EVM_ABI_WORD_BYTES` from [`canonical_codec::evm_abi`].
//!   Outcome: returns `EncodedPoint { bytes }` of exact length `BN254_G1_EVM_BYTES` (`64`) or `BN254_G2_EVM_BYTES` (`128`).
//! - `BRANCH-ENCODE-POINT-COMPRESSED`: Condition: caller invokes `encode_g1` or `encode_g2` with
//!   `params.format == SourceGroupEncodingFormat::Compressed`.
//!   Decision: converts `payload.element` to affine coordinates, serializing identity `O` into `[0x80, 0, ..]` (`32` bytes
//!   for `G1`; `64` bytes for `G2`) and non-identity points into big-endian `x_be_32` (`G1`) or
//!   `x_c1_be_32 || x_c0_be_32` (`G2`) with `bytes[0] |= 0x40` iff `y` has positive lexicographic sign
//!   (`y > (p - 1) / 2` in `Fp` for `G1`; `y_c1 > (p - 1) / 2 || (y_c1 == 0 && y_c0 > (p - 1) / 2)` in `Fp2` for `G2`).
//!   Dependency: none.
//!   Outcome: returns `EncodedPoint { bytes }` of exact length `BN254_G1_COMPRESSED_BYTES` (`32`) or
//!   `BN254_G2_COMPRESSED_BYTES` (`64`).
//!
//! Branches (`IPairingCapability` target-group `GT` pairing products on `Bn254Halo2CurvesPairing`):
//! - `BRANCH-PAIRING-EMPTY-TERMS-REFUSED`: Condition: `payload.terms.is_empty()` in `pairing_product_is_one` or
//!   `encode_pairing_product`.
//!   Decision: lower-bound pairing arity guard refuses empty term slice before Miller-loop evaluation.
//!   Dependency: none.
//!   Outcome: returns `Err(PairingCapabilityError::EmptyPairingTerms)`.
//! - `BRANCH-PAIRING-TERMS-EXCEED-MAXIMUM`: Condition: `payload.terms.len() > MAX_PAIRING_PRODUCT_PAIRS` (`32`) in
//!   `pairing_product_is_one` or `encode_pairing_product`.
//!   Decision: upper-bound pairing arity guard refuses term slice exceeding `MAX_PAIRING_PRODUCT_PAIRS`.
//!   Dependency: none.
//!   Outcome: returns
//!   `Err(PairingCapabilityError::PairingTermsExceedMaximum { actual_pairs: payload.terms.len(), max_pairs: MAX_PAIRING_PRODUCT_PAIRS })`.
//! - `BRANCH-PAIRING-PRODUCT-IS-ONE-TRUE`: Condition: in `pairing_product_is_one`,
//!   `1 <= payload.terms.len() <= MAX_PAIRING_PRODUCT_PAIRS` (`32`) and `\prod_i e(terms[i].g1, terms[i].g2)` equals the
//!   target-group multiplicative identity `1_{GT}` (including cancelling inverse pairs and identity-bearing pairs).
//!   Decision: evaluates `halo2curves::bn256::multi_miller_loop` and `MillerLoopResult::final_exponentiation` over
//!   affine-converted non-identity pairs and compares the reduced target-group element against `Gt::identity()`
//!   (`Fq12::ONE`).
//!   Dependency: none.
//!   Outcome: returns `Ok(true)` in `PairingProductCheckReturn`.
//! - `BRANCH-PAIRING-PRODUCT-IS-ONE-FALSE`: Condition: in `pairing_product_is_one`,
//!   `1 <= payload.terms.len() <= MAX_PAIRING_PRODUCT_PAIRS` (`32`) and `\prod_i e(terms[i].g1, terms[i].g2)` does not
//!   equal `1_{GT}`.
//!   Decision: evaluates `halo2curves::bn256::multi_miller_loop` and `MillerLoopResult::final_exponentiation` over
//!   affine-converted non-identity pairs and observes the reduced target-group element differs from `Gt::identity()`
//!   (`Fq12::ONE`).
//!   Dependency: none.
//!   Outcome: returns `Ok(false)` in `PairingProductCheckReturn`.
//! - `BRANCH-ENCODE-PAIRING-PRODUCT-CUSTODY-REFUSED`: Condition: in `encode_pairing_product`,
//!   `1 <= payload.terms.len() <= MAX_PAIRING_PRODUCT_PAIRS` (`32`) and `params.form_descriptor.declared_byte_length()`
//!   violates `SecretWrapper::try_new` for a `BN254_TARGET_GROUP_BYTES` (`384`) target-group encoding (`0`,
//!   `> MAX_SECRET_BYTE_LENGTH`, or `!= BN254_TARGET_GROUP_BYTES`).
//!   Decision: computes and serializes the exact `(p^12 - 1) / r` `384`-byte target-group vector, zeroizes transient
//!   `Fq12`/`Gt` and stack buffers, submits the `384`-byte vector to `SecretWrapper::try_new` (which zeroizes the rejected
//!   vector in place), and propagates `SecretWrapperError` unchanged.
//!   Dependency: `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`] and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(PairingCapabilityError::SecretWrapper { source })` in `SecretMaterialReturn` carrying
//!   `SecretWrapperError` unchanged.
//! - `BRANCH-ENCODE-PAIRING-PRODUCT-EXACT-VALID`: Condition: in `encode_pairing_product`,
//!   `1 <= payload.terms.len() <= MAX_PAIRING_PRODUCT_PAIRS` (`32`) and
//!   `params.form_descriptor.declared_byte_length() == BN254_TARGET_GROUP_BYTES` (`384`).
//!   Decision: evaluates `halo2curves::bn256::multi_miller_loop` and `MillerLoopResult::final_exponentiation` over
//!   affine-converted non-identity pairs of `payload.terms` (yielding `Gt::identity()` / `Fq12::ONE` when every pair
//!   carries an identity operand), directly obtaining the `EIP-197` optimal ate Miller loop over `Fp2 = Fp[u]/(u^2 + 1)`,
//!   `Fp6 = Fp2[v]/(v^3 - (u + 9))`, `Fp12 = Fp6[w]/(w^2 - v)` raised to exact `(p^12 - 1) / r` via
//!   `halo2curves::bn256`'s `(p^6 - 1)(p^2 + 1)` easy part and Scott/Beuchat `(p^4 - p^2 + 1) / r` (`1 mod r`) hard-part
//!   polynomial with zero post-final-exponentiation scalar adjustment, serializes the `12` unpadded `32`-byte big-endian
//!   `Fp` coefficients (reversing `halo2curves::bn256::Fq::to_bytes` little-endian limb bytes into canonical big-endian
//!   order) in `TargetGroupEncodingIdentifier::Bn254Eip197` order
//!   `c0.c0.c0, c0.c0.c1, c0.c1.c0, c0.c1.c1, c0.c2.c0, c0.c2.c1, c1.c0.c0, c1.c0.c1, c1.c1.c0, c1.c1.c1, c1.c2.c0, c1.c2.c1`
//!   (`384` bytes), zeroizes transient `Fq12`/`Gt` and stack buffers, and moves the `384`-byte vector into
//!   `SecretWrapper::try_new`.
//!   Dependency: `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`] and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(SecretWrapper)` in `SecretMaterialReturn` holding the zeroize-on-drop `384`-byte exact
//!   `(p^12 - 1) / r` target-group encoding under `params.form_descriptor`.
//!
//! Branches (`build_bn254_halo2curves_*` builders, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-BUILD-BN254-HALO2CURVES-CAPABILITY-AND-ELEMENTS`: Condition: caller invokes
//!   `build_bn254_halo2curves_pairing_constructor_params`, `build_bn254_halo2curves_pairing`,
//!   `build_bn254_halo2curves_scalar`, `build_bn254_halo2curves_g1_element`, or `build_bn254_halo2curves_g2_element` with
//!   default or overridden `Overrides` (`Bn254Halo2CurvesPairingConstructorParamsOverrides`,
//!   `Bn254Halo2CurvesScalarOverrides`, `Bn254Halo2CurvesG1ElementOverrides`, `Bn254Halo2CurvesG2ElementOverrides`).
//!   Decision: builds `Bn254Halo2CurvesPairingConstructorParams`, constructs a real `Bn254Halo2CurvesPairing` through
//!   `Bn254Halo2CurvesPairing::try_new`, and derives deterministic prime-subgroup `Bn254Halo2CurvesScalar`,
//!   `Bn254Halo2CurvesG1Element`, and `Bn254Halo2CurvesG2Element` values from overridable nonzero `u64` scalar seeds via
//!   `decode_scalar`, `g1_generator`, `g1_mul`, `g2_generator`, and `g2_mul`.
//!   Dependency: `Bn254Halo2CurvesPairing::try_new` and `IPairingCapability` methods (`decode_scalar`, `g1_generator`,
//!   `g1_mul`, `g2_generator`, `g2_mul`).
//!   Outcome: returns a valid `Bn254Halo2CurvesPairingConstructorParams`, `Bn254Halo2CurvesPairing`,
//!   `Bn254Halo2CurvesScalar`, `Bn254Halo2CurvesG1Element`, or `Bn254Halo2CurvesG2Element`.

mod capability;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod point_codecs;
mod points_and_pairing;
mod scalars;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_conformance;
#[cfg(test)]
mod test_groups_and_codecs;
#[cfg(test)]
mod test_pairing_and_conformance;
#[cfg(test)]
mod test_point_codecs;
#[cfg(test)]
mod test_point_refusals;
#[cfg(test)]
mod test_scalars;

pub use self::interface::{
    Bn254Halo2CurvesG1Element, Bn254Halo2CurvesG2Element, Bn254Halo2CurvesPairing,
    Bn254Halo2CurvesPairingConstructorParams, Bn254Halo2CurvesPairingReturn,
    Bn254Halo2CurvesScalar,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Bn254Halo2CurvesG1ElementOverrides, Bn254Halo2CurvesG2ElementOverrides,
    Bn254Halo2CurvesPairingConstructorParamsOverrides, Bn254Halo2CurvesScalarOverrides,
    build_bn254_halo2curves_g1_element, build_bn254_halo2curves_g2_element,
    build_bn254_halo2curves_pairing, build_bn254_halo2curves_pairing_constructor_params,
    build_bn254_halo2curves_scalar,
};
