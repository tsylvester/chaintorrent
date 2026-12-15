//! BN254 `arkworks` bilinear-pairing algebraic capability implementation over [`boundary_wrappers::secret_wrapper`], [`canonical_codec::evm_abi`], and [`crate::pairing_trait`].
//!
//! This folder sits in the upstream pure-Rust algebraic-capability package `pairing-capability`, depends solely on
//! [`boundary_wrappers::secret_wrapper`], [`canonical_codec::evm_abi`], and [`crate::pairing_trait`], and implements
//! `IPairingCapability` for `PairingCurveIdentifier::Bn254` (`alt_bn128`, BN parameter `x = 4965661367192848881`) on
//! `ark-bn254`, `ark-ec`, and `ark-ff` with `subtle` constant-time scalar comparisons and scalar multiplication, `zeroize`
//! secret/scalar scrubbing, and `num-bigint` plus `criterion` strictly in `dev-dependencies`. It operates strictly over owned
//! value types below classical and `Alternative D` pairing concretes and private EVM precompile counterparts rather than as a
//! bounded product-transform family: all `arkworks` vendor types remain private to this folder, no `IPairingCapability` value
//! crosses a family-port boundary outside an owning product wrapper's canonical encoding, and pure post-quantum packages carry
//! zero dependency on `pairing-capability`.
//!
//! Requirements:
//! - `CR-10`
//! - `E93`
//!
//! Architectural surface and owned types:
//! - Typed fieldless constructor-params struct `Bn254ArkworksPairingCapabilityConstructorParams` (`Clone`, `Copy`, `Debug`,
//!   `PartialEq`, `Eq`), named constructor outcome `Bn254ArkworksPairingCapabilityReturn`
//!   (`Result<Bn254ArkworksPairingCapability, PairingCapabilityError>`), and capability adapter
//!   `Bn254ArkworksPairingCapability` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`), constructed
//!   exclusively via `Bn254ArkworksPairingCapability::try_new(params: Bn254ArkworksPairingCapabilityConstructorParams) -> Bn254ArkworksPairingCapabilityReturn`
//!   holding the validated `PairingCapabilityDeclaration` (`PairingCurveIdentifier::Bn254`,
//!   `PairingVerifierFormIdentifier::G1ArithmeticOnly`,
//!   `TargetGroupEncodingIdentifier::Bn254Eip197`, `BN254_SCALAR_MODULUS_BE`) and precomputed nonzero `Fr`
//!   exact-exponent adjustment scalar inverting `ark-bn254`'s final-exponentiation reduced-pairing multiple relative to
//!   `EIP-197`'s optimal ate Miller loop raised to exact `(p^12 - 1) / r`.
//! - Owned opaque `IPairingCapability` associated types keeping `ark_bn254` representations private:
//!   - `Bn254ArkworksScalar` (`Clone`, redacted `Debug`, `PartialEq`, `Eq`, `subtle::ConstantTimeEq`, `zeroize::Zeroize`,
//!     `Drop`, `zeroize::ZeroizeOnDrop`, `Send + Sync + 'static`, omitting `Copy` so private `ark_bn254::Fr` limb storage is
//!     zeroized in place on drop).
//!   - `Bn254ArkworksG1Element` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`) wrapping an on-curve point of
//!     `E(Fp): y^2 = x^3 + 3` in the prime-order `r`-torsion subgroup (cofactor `1`, `EIP-196`/`EIP-197` generator `(1, 2)`,
//!     including identity `O`).
//!   - `Bn254ArkworksG2Element` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`) wrapping an on-twist
//!     `r`-torsion prime-subgroup point of the `EIP-197` sextic D-type twist `E'(Fp2): y^2 = x^3 + 3 / (u + 9)` over
//!     `Fp2 = Fp[u]/(u^2 + 1)` (cofactor `2p - r > 1` rejected on decode, `EIP-197` `G2` generator, including identity `O`).
//! - Complete 3-arity `(&self, params, payload)` `IPairingCapability` implementation over the parameter, payload, and return
//!   types of [`crate::pairing_trait`]: `EVM_ABI_WORD_BYTES`-aligned (`32` bytes from [`canonical_codec::evm_abi`])
//!   `EvmPrecompile` codecs (`64`-byte `EIP-196` `G1`; `128`-byte imaginary-before-real `EIP-197` `G2`), canonical
//!   `Compressed` codecs (`32`-byte `G1` and `64`-byte `G2` with `byte[0]` `0x80` infinity and `0x40` lexicographic `y` sign
//!   bits), constant-time `subtle`-selected bitwise scalar multiplication in `g1_mul`, `g2_mul`, `g1_msm`, and `g2_msm`, and
//!   exact `(p^12 - 1) / r` `384`-byte `Bn254Eip197` target-group serialization (`12` unpadded `32`-byte
//!   big-endian `Fp` coefficients in order `c0.c0.c0 .. c1.c2.c1` over `Fp2 = Fp[u]/(u^2 + 1)`, `Fp6 = Fp2[v]/(v^3 - (u + 9))`,
//!   `Fp12 = Fp6[w]/(w^2 - v)`) wrapped directly into `SecretWrapper` from [`boundary_wrappers::secret_wrapper`].
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: `Bn254ArkworksPairingCapabilityConstructorParamsOverrides`,
//!   `build_bn254_arkworks_pairing_capability_constructor_params`, `build_bn254_arkworks_pairing_capability`,
//!   `Bn254ArkworksScalarOverrides`, `build_bn254_arkworks_scalar`, `Bn254ArkworksG1ElementOverrides`,
//!   `build_bn254_arkworks_g1_element`, `Bn254ArkworksG2ElementOverrides`, and `build_bn254_arkworks_g2_element` (exercised in
//!   `test.rs` via `run_pairing_capability_conformance` from [`crate::pairing_trait`] and direct `num-bigint`
//!   `(p^12 - 1) / r` exponentiation of `ark_bn254::Bn254::multi_miller_loop` over the `EIP-197` generators), paired with
//!   external `harness = false` `criterion` microbenchmarks in `src/bn254_arkworks/bench.rs` (never declared via `mod bench;`
//!   in `mod.rs`) measuring `BN254` scalar arithmetic, `G1`/`G2` scalar multiplication and MSM, `G2` subgroup verification,
//!   and boolean/exact-encoded pairing products (`E93`).
//!
//! Branches (`Bn254ArkworksPairingCapability::try_new`):
//! - `BRANCH-CONSTRUCT-CAPABILITY`: Condition: caller supplies `Bn254ArkworksPairingCapabilityConstructorParams`.
//!   Decision: constructs the validated `BN254` `PairingCapabilityDeclaration` (`PairingCurveIdentifier::Bn254`,
//!   `PairingVerifierFormIdentifier::G1ArithmeticOnly`,
//!   `TargetGroupEncodingIdentifier::Bn254Eip197`, `BN254_SCALAR_MODULUS_BE`) via
//!   `PairingCapabilityDeclaration::try_new` and precomputes in `ark_bn254::Fr` the nonzero multiplicative inverse of
//!   `ark-bn254`'s Fuentes-Castañeda final-exponentiation reduced-pairing multiple (`2x(6x^2 + 3x + 1) mod r` for BN
//!   parameter `x = 4965661367192848881`, oriented so raising the final-exponentiated target-group element to that scalar
//!   inverse equals the `EIP-197` optimal ate Miller loop raised to exact `(p^12 - 1) / r`).
//!   Dependency: `PairingCapabilityDeclaration::try_new` from [`crate::pairing_trait`].
//!   Outcome: returns `Ok(Bn254ArkworksPairingCapability)` holding the validated `PairingCapabilityDeclaration` and
//!   precomputed exact-exponent `Fr` adjustment scalar.
//!
//! Branches (`Bn254ArkworksScalar`, `Bn254ArkworksG1Element`, and `Bn254ArkworksG2Element` trait implementations):
//! - `BRANCH-SCALAR-DEBUG-REDACTED`: Condition: `Bn254ArkworksScalar` formatted through `std::fmt::Debug`.
//!   Decision: writes `"Bn254ArkworksScalar([REDACTED])"` without reading, encoding, or formatting any limb or byte of the
//!   private `ark_bn254::Fr` field value.
//!   Dependency: `std::fmt::Formatter::write_str`.
//!   Outcome: writes the redacted diagnostic representation and returns `std::fmt::Result`.
//! - `BRANCH-SCALAR-CT-EQ-MATCH`: Condition: `self` and `other` represent the same residue in `Fr` modulo `r`.
//!   Decision: encodes both scalars to canonical `32`-byte big-endian arrays, compares all `32` bytes in constant time
//!   without data-dependent short-circuiting, scrubs both transient `32`-byte buffers, and `PartialEq::eq` converts the
//!   resulting `subtle::Choice` via `bool::from`.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq` and `zeroize::Zeroize::zeroize`.
//!   Outcome: `ct_eq` returns `subtle::Choice` equal to `1_u8` and `PartialEq::eq` returns `true`.
//! - `BRANCH-SCALAR-CT-EQ-MISMATCH`: Condition: `self` and `other` represent distinct residues in `Fr` modulo `r`.
//!   Decision: encodes both scalars to canonical `32`-byte big-endian arrays, compares all `32` bytes in constant time across
//!   the full width, scrubs both transient `32`-byte buffers, and `PartialEq::eq` converts the resulting `subtle::Choice` via
//!   `bool::from`.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq` and `zeroize::Zeroize::zeroize`.
//!   Outcome: `ct_eq` returns `subtle::Choice` equal to `0_u8` and `PartialEq::eq` returns `false`.
//! - `BRANCH-SCALAR-ZEROIZE-AND-DROP`: Condition: `zeroize::Zeroize::zeroize` called on `Bn254ArkworksScalar` or
//!   `Bn254ArkworksScalar` drops at scope exit.
//!   Decision: overwrites every `u64` limb of the private `ark_bn254::Fr` storage in place with `0_u64`.
//!   Dependency: `zeroize::Zeroize::zeroize`.
//!   Outcome: leaves zero residual scalar limbs in memory.
//! - `BRANCH-SOURCE-GROUP-ELEMENT-EQUALITY-AND-DEBUG`: Condition: caller compares or formats `Bn254ArkworksG1Element` or
//!   `Bn254ArkworksG2Element` via `PartialEq::eq` or `std::fmt::Debug`.
//!   Decision: evaluates projective-invariant mathematical point equality on `E(Fp)` or `E'(Fp2)` and formats non-secret
//!   canonical point diagnostics while keeping `arkworks` vendor types private.
//!   Dependency: `std::fmt::Formatter::debug_struct`.
//!   Outcome: `PartialEq::eq` returns `true` iff both represent the same source-group element (including `O == O`) and `Debug`
//!   returns `std::fmt::Result`.
//!
//! Branches (`IPairingCapability::declaration` on `Bn254ArkworksPairingCapability`):
//! - `BRANCH-CAPABILITY-DECLARATION`: Condition: caller invokes `declaration` with `DeclarationParams` and
//!   `DeclarationPayload`.
//!   Decision: returns the validated `BN254` `PairingCapabilityDeclaration` stored on `self` by value.
//!   Dependency: none.
//!   Outcome: returns `PairingCapabilityDeclaration` reporting `PairingCurveIdentifier::Bn254`,
//!   `PairingVerifierFormIdentifier::G1ArithmeticOnly`,
//!   `TargetGroupEncodingIdentifier::Bn254Eip197`, and `BN254_SCALAR_MODULUS_BE`.
//!
//! Branches (`IPairingCapability` scalar field `Fr` operations on `Bn254ArkworksPairingCapability`):
//! - `BRANCH-SCALAR-CONSTANTS`: Condition: caller invokes `scalar_zero` or `scalar_one` with `ScalarConstantParams` and
//!   `ScalarConstantPayload`.
//!   Decision: constructs `Bn254ArkworksScalar` wrapping `0 mod r` (`ark_bn254::Fr::ZERO`) or `1 mod r` (`ark_bn254::Fr::ONE`).
//!   Dependency: none.
//!   Outcome: returns `Bn254ArkworksScalar` representing the additive or multiplicative identity of `Fr`.
//! - `BRANCH-SCALAR-IS-ZERO-TRUE`: Condition: `payload.scalar` represents `0 mod r`.
//!   Decision: compares `payload.scalar` against `0 mod r` in constant time without limb short-circuiting.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `true`.
//! - `BRANCH-SCALAR-IS-ZERO-FALSE`: Condition: `payload.scalar` represents a nonzero residue in `[1, r - 1]`.
//!   Decision: compares `payload.scalar` against `0 mod r` in constant time across all `32` canonical bytes.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `false`.
//! - `BRANCH-SCALAR-RING-ARITHMETIC`: Condition: caller invokes `scalar_neg`, `scalar_add`, `scalar_sub`, or `scalar_mul` over
//!   canonical `Bn254ArkworksScalar` operand(s).
//!   Decision: evaluates `-a mod r`, `(a + b) mod r`, `(a - b) mod r`, or `(a * b) mod r` in `ark_bn254::Fr`.
//!   Dependency: none.
//!   Outcome: returns `Bn254ArkworksScalar` holding the reduced `Fr` result.
//! - `BRANCH-SCALAR-INVERT-ZERO-REFUSED`: Condition: caller invokes `scalar_invert` where `payload.scalar` represents `0 mod r`.
//!   Decision: constant-time zero check refuses multiplicative inversion of zero in `Fr`.
//!   Dependency: `IPairingCapability::scalar_is_zero`.
//!   Outcome: returns `Err(PairingCapabilityError::ZeroScalarDisallowed { curve: PairingCurveIdentifier::Bn254 })`.
//! - `BRANCH-SCALAR-INVERT-NONZERO`: Condition: caller invokes `scalar_invert` where `payload.scalar` represents a nonzero
//!   residue `a` in `[1, r - 1]`.
//!   Decision: computes the unique multiplicative inverse `a^{-1} mod r` (`a^{r - 2} mod r`) in `ark_bn254::Fr`.
//!   Dependency: `IPairingCapability::scalar_is_zero`.
//!   Outcome: returns `Ok(Bn254ArkworksScalar)` holding `a^{-1} mod r`.
//! - `BRANCH-DECODE-SCALAR-INVALID-LENGTH`: Condition: `payload.bytes.len()` in `decode_scalar` or
//!   `payload.secret.expose_secret_bytes().len()` in `decode_secret_scalar` does not equal `SCALAR_CANONICAL_BYTES` (`32`).
//!   Decision: outer byte-length guard refuses non-`32`-byte scalar input ahead of modulus comparison.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`] (for `decode_secret_scalar`).
//!   Outcome: returns
//!   `Err(PairingCapabilityError::InvalidScalarByteLength { expected_bytes: SCALAR_CANONICAL_BYTES, actual_bytes })`.
//! - `BRANCH-DECODE-SCALAR-NON-CANONICAL`: Condition: scalar byte slice in `decode_scalar` or `decode_secret_scalar` has exact
//!   length `SCALAR_CANONICAL_BYTES` (`32`) and as a big-endian unsigned integer is greater than or equal to
//!   `BN254_SCALAR_MODULUS_BE` (`r`).
//!   Decision: constant-time `32`-byte big-endian modulus comparison against `BN254_SCALAR_MODULUS_BE` refuses unreduced
//!   values `>= r`.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`] (for `decode_secret_scalar`).
//!   Outcome: returns `Err(PairingCapabilityError::NonCanonicalScalar { curve: PairingCurveIdentifier::Bn254 })`.
//! - `BRANCH-DECODE-SCALAR-ZERO-DISALLOWED`: Condition: scalar byte slice in `decode_scalar` or `decode_secret_scalar` has
//!   exact length `SCALAR_CANONICAL_BYTES` (`32`), equals `[0_u8; 32]`, and `params.zero_policy == ScalarZeroPolicy::Reject`.
//!   Decision: constant-time zero check under `ScalarZeroPolicy::Reject` refuses the zero scalar.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`] (for `decode_secret_scalar`)
//!   and `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `Err(PairingCapabilityError::ZeroScalarDisallowed { curve: PairingCurveIdentifier::Bn254 })`.
//! - `BRANCH-DECODE-SCALAR-VALID`: Condition: scalar byte slice in `decode_scalar` or `decode_secret_scalar` has exact length
//!   `SCALAR_CANONICAL_BYTES` (`32`), is strictly less than `BN254_SCALAR_MODULUS_BE` (`r`), and either is nonzero or
//!   `params.zero_policy == ScalarZeroPolicy::Allow`.
//!   Decision: converts the canonical `32`-byte big-endian integer into `ark_bn254::Fr` and scrubs any transient limb buffer.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`] (for `decode_secret_scalar`)
//!   and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(Bn254ArkworksScalar)`.
//! - `BRANCH-REDUCE-WIDE-SCALAR-INVALID-LENGTH`: Condition: `payload.wide_bytes.len()` in `reduce_wide_scalar` or
//!   `payload.secret.expose_secret_bytes().len()` in `reduce_secret_wide_scalar` does not equal
//!   `WIDE_SCALAR_REDUCTION_BYTES` (`64`).
//!   Decision: outer byte-length guard refuses non-`64`-byte wide-reduction input ahead of modular reduction.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`] (for
//!   `reduce_secret_wide_scalar`).
//!   Outcome: returns
//!   `Err(PairingCapabilityError::InvalidScalarByteLength { expected_bytes: WIDE_SCALAR_REDUCTION_BYTES, actual_bytes })`.
//! - `BRANCH-REDUCE-WIDE-SCALAR-ZERO-DISALLOWED`: Condition: wide input slice in `reduce_wide_scalar` or
//!   `reduce_secret_wide_scalar` has exact length `WIDE_SCALAR_REDUCTION_BYTES` (`64`), reduces modulo `r` to `0 mod r`, and
//!   `params.zero_policy == ScalarZeroPolicy::Reject`.
//!   Decision: reduces the `64`-byte big-endian integer modulo `r`, detects zero in constant time under
//!   `ScalarZeroPolicy::Reject`, and zeroizes the transient reduced scalar before returning.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`] (for
//!   `reduce_secret_wide_scalar`), `IPairingCapability::scalar_is_zero`, and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(PairingCapabilityError::ZeroScalarDisallowed { curve: PairingCurveIdentifier::Bn254 })`.
//! - `BRANCH-REDUCE-WIDE-SCALAR-VALID`: Condition: wide input slice in `reduce_wide_scalar` or `reduce_secret_wide_scalar` has
//!   exact length `WIDE_SCALAR_REDUCTION_BYTES` (`64`), and its residue modulo `r` is nonzero or
//!   `params.zero_policy == ScalarZeroPolicy::Allow`.
//!   Decision: reduces the `64`-byte big-endian integer modulo `r` into `ark_bn254::Fr`.
//!   Dependency: `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`] (for
//!   `reduce_secret_wide_scalar`) and `IPairingCapability::scalar_is_zero`.
//!   Outcome: returns `Ok(Bn254ArkworksScalar)`.
//! - `BRANCH-ENCODE-SCALAR-PUBLIC`: Condition: caller invokes `encode_scalar` with `EncodeScalarParams` and
//!   `ScalarInspectPayload<'_, Bn254ArkworksScalar>`.
//!   Decision: serializes `payload.scalar` into its canonical `32`-byte big-endian representation in `[0, r - 1]`.
//!   Dependency: none.
//!   Outcome: returns `EncodedScalar { bytes }` of exact length `SCALAR_CANONICAL_BYTES` (`32`).
//! - `BRANCH-ENCODE-SECRET-SCALAR-CUSTODY-REFUSED`: Condition: caller invokes `encode_secret_scalar` where
//!   `params.form_descriptor.declared_byte_length()` violates `SecretWrapper::try_new` for a `32`-byte scalar (`0`,
//!   `> MAX_SECRET_BYTE_LENGTH`, or `!= SCALAR_CANONICAL_BYTES`).
//!   Decision: serializes `payload.scalar` into a `32`-byte buffer, scrubs transient stack bytes, submits the buffer to
//!   `SecretWrapper::try_new` (which zeroizes the rejected buffer in place), and maps the `SecretWrapperError`.
//!   Dependency: `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`] and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(PairingCapabilityError::SecretWrapper { source })` carrying `SecretWrapperError`
//!   unchanged.
//! - `BRANCH-ENCODE-SECRET-SCALAR-VALID`: Condition: caller invokes `encode_secret_scalar` where
//!   `params.form_descriptor.declared_byte_length() == SCALAR_CANONICAL_BYTES` (`32`).
//!   Decision: serializes `payload.scalar` into a `32`-byte big-endian vector, scrubs transient stack bytes, and moves the
//!   vector into `SecretWrapper::try_new`.
//!   Dependency: `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`] and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(SecretWrapper)` holding the zeroize-on-drop `32`-byte scalar under `params.form_descriptor`.
//!
//! Branches (`IPairingCapability` source-group `G1` and `G2` arithmetic and MSM on `Bn254ArkworksPairingCapability`):
//! - `BRANCH-SOURCE-GROUP-CONSTANTS`: Condition: caller invokes `g1_identity`, `g2_identity`, `g1_generator`, or
//!   `g2_generator` with `GroupConstantParams` and `GroupConstantPayload`.
//!   Decision: constructs the prime-subgroup identity `O` or the `EIP-196`/`EIP-197` prime-order generator (`(1, 2)` on
//!   `E(Fp): y^2 = x^3 + 3` for `G1`; the `EIP-197` `r`-torsion generator on `E'(Fp2): y^2 = x^3 + 3 / (u + 9)` for `G2`).
//!   Dependency: none.
//!   Outcome: returns `Bn254ArkworksG1Element` or `Bn254ArkworksG2Element`.
//! - `BRANCH-SOURCE-GROUP-IS-IDENTITY-TRUE`: Condition: `payload.element` in `g1_is_identity` or `g2_is_identity` is the
//!   group identity `O`.
//!   Decision: checks whether the wrapped `G1` or `G2` element represents the point at infinity `O`.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-SOURCE-GROUP-IS-IDENTITY-FALSE`: Condition: `payload.element` in `g1_is_identity` or `g2_is_identity` is a
//!   non-identity `r`-torsion point.
//!   Decision: checks whether the wrapped `G1` or `G2` element represents the point at infinity `O`.
//!   Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-SOURCE-GROUP-NEG-AND-ADD`: Condition: caller invokes `g1_neg`, `g2_neg`, `g1_add`, or `g2_add` over
//!   prime-subgroup `G1` or `G2` operand(s).
//!   Decision: evaluates group negation `-P` or complete projective group addition `P + Q` (covering identity, point
//!   doubling `P + P`, and inverse cancellation `P + (-P) == O`) on `E(Fp)` or `E'(Fp2)`.
//!   Dependency: none.
//!   Outcome: returns `Bn254ArkworksG1Element` or `Bn254ArkworksG2Element` inside the `r`-torsion prime subgroup.
//! - `BRANCH-SOURCE-GROUP-CONSTANT-TIME-MUL`: Condition: caller invokes `g1_mul` or `g2_mul` with `GroupScalarMulParams` and
//!   `GroupScalarMulPayload`.
//!   Decision: serializes `payload.scalar` to its canonical `32`-byte big-endian buffer, executes a fixed `256`-bit
//!   double-and-always-add loop selecting each projective coordinate limb update in constant time via `subtle::Choice` with
//!   zero secret-bit branching, and zeroizes the transient `32`-byte scalar buffer before returning.
//!   Dependency: `subtle::ConditionallySelectable::conditional_select` and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Bn254ArkworksG1Element` or `Bn254ArkworksG2Element` equal to `[payload.scalar] payload.element`.
//! - `BRANCH-MSM-EMPTY-TERMS-REFUSED`: Condition: `payload.terms.is_empty()` in `g1_msm` or `g2_msm`.
//!   Decision: lower-bound arity guard refuses empty MSM term slice before group accumulation.
//!   Dependency: none.
//!   Outcome: returns `Err(PairingCapabilityError::EmptyMsmTerms { group })` for `PairingGroupIdentifier::G1` or
//!   `PairingGroupIdentifier::G2`.
//! - `BRANCH-MSM-TERMS-EXCEED-MAXIMUM`: Condition: `payload.terms.len() > MAX_MSM_TERMS` (`64`) in `g1_msm` or `g2_msm`.
//!   Decision: upper-bound arity guard refuses MSM slice exceeding `MAX_MSM_TERMS`.
//!   Dependency: none.
//!   Outcome: returns
//!   `Err(PairingCapabilityError::MsmTermsExceedMaximum { group, actual_terms: payload.terms.len(), max_terms: MAX_MSM_TERMS })`
//!   for `PairingGroupIdentifier::G1` or `PairingGroupIdentifier::G2`.
//! - `BRANCH-MSM-EVALUATION-VALID`: Condition: `1 <= payload.terms.len() <= MAX_MSM_TERMS` (`64`) in `g1_msm` or `g2_msm`.
//!   Decision: accumulates `\sum_i [terms[i].scalar] terms[i].base` across all supplied terms via constant-time scalar
//!   multiplication and group addition while preserving `r`-torsion prime-subgroup closure.
//!   Dependency: `IPairingCapability::g1_identity`, `g1_mul`, `g1_add` (for `G1`) or `g2_identity`, `g2_mul`, `g2_add` (for
//!   `G2`).
//!   Outcome: returns `Ok(Bn254ArkworksG1Element)` or `Ok(Bn254ArkworksG2Element)`.
//!
//! Branches (`IPairingCapability` source-group subgroup checks and point codecs on `Bn254ArkworksPairingCapability`):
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
//!   `payload.bytes` has exact declared compressed length (`32` for `G1` or `64` for `G2`), and either the infinity bit
//!   `(payload.bytes[0] & 0x80) != 0` is accompanied by `(payload.bytes[0] & 0x40) != 0` or any nonzero coordinate bit across
//!   the slice (`payload.bytes != [0x80, 0, ..]`), or `(payload.bytes[0] & 0x80) == 0` with sign bit
//!   `(payload.bytes[0] & 0x40) != 0` on a curve/twist point whose recovered `y` equals `0`.
//!   Decision: compressed flag guard enforces `[0x80, 0, ..]` infinity framing and forbids a nonzero `y`-sign flag when `y`
//!   is absent or zero.
//!   Dependency: none.
//!   Outcome: returns
//!   `Err(PairingCapabilityError::MalformedPointEncodingFlags { curve: PairingCurveIdentifier::Bn254, group, format: SourceGroupEncodingFormat::Compressed })`.
//! - `BRANCH-POINT-COORDINATE-OUT-OF-FIELD`: Condition: `payload.bytes` has valid byte length and non-infinity framing, and
//!   any `32`-byte big-endian base-field coordinate limb (`x` or `y` in `G1` `EvmPrecompile`; flag-masked `x` in `G1`
//!   `Compressed`; `x_c1`, `x_c0`, `y_c1`, or `y_c0` in imaginary-before-real `EIP-197` `G2` `EvmPrecompile`; or flag-masked
//!   `x_c1` or unmasked `x_c0` in `G2` `Compressed`) is greater than or equal to the `BN254` base-field modulus `p`.
//!   Decision: canonical `Fp` coordinate bound check refuses unreduced field coordinates `>= p` ahead of curve evaluation.
//!   Dependency: none.
//!   Outcome: returns `Err(PairingCapabilityError::CoordinateOutOfField { curve: PairingCurveIdentifier::Bn254, group })`.
//! - `BRANCH-POINT-NOT-ON-CURVE-OR-TWIST`: Condition: `payload.bytes` has valid byte length, valid flags, and canonical
//!   non-infinity base-field coordinate(s) `< p`, and either `y^2 != x^3 + 3` in `Fp` (`G1` `EvmPrecompile`), `x^3 + 3` has
//!   no square root in `Fp` (`G1` `Compressed`), `y^2 != x^3 + 3 / (u + 9)` in `Fp2 = Fp[u]/(u^2 + 1)` (`G2`
//!   `EvmPrecompile`), or `x^3 + 3 / (u + 9)` has no square root in `Fp2` (`G2` `Compressed`).
//!   Decision: Weierstrass curve/twist equation or square-root existence check rejects off-curve `G1` and off-twist `G2`
//!   inputs.
//!   Dependency: none.
//!   Outcome: returns `Err(PairingCapabilityError::PointNotOnCurve { curve: PairingCurveIdentifier::Bn254, group })`.
//! - `BRANCH-CHECK-SUBGROUP-G2-OUTSIDE-PRIME-SUBGROUP`: Condition: in `check_g2_subgroup`, `payload.bytes` decodes to a valid
//!   point on `E'(Fp2): y^2 = x^3 + 3 / (u + 9)` belonging to a nontrivial coset of the `G2` cofactor `2p - r > 1`
//!   (`[r]P != O`).
//!   Decision: `r`-torsion prime-subgroup check classifies the on-twist cofactor-coset point as outside the prime subgroup.
//!   Dependency: none.
//!   Outcome: returns `Ok(CheckSubgroupSuccessReturn { in_prime_subgroup: false })`.
//! - `BRANCH-CHECK-SUBGROUP-IN-PRIME-SUBGROUP`: Condition: in `check_g1_subgroup` or `check_g2_subgroup`, `payload.bytes`
//!   encodes the canonical identity `O` or an on-curve `G1` point (cofactor `1`) or on-twist `G2` point satisfying
//!   `[r]P == O`.
//!   Decision: curve/twist and `r`-torsion prime-subgroup verification confirms prime-subgroup membership.
//!   Dependency: none.
//!   Outcome: returns `Ok(CheckSubgroupSuccessReturn { in_prime_subgroup: true })`.
//! - `BRANCH-DECODE-G2-OUTSIDE-PRIME-SUBGROUP-REFUSED`: Condition: in `decode_g2`, `payload.bytes` decodes to a valid
//!   non-identity point on `E'(Fp2): y^2 = x^3 + 3 / (u + 9)` outside the `r`-torsion prime subgroup (`[r]P != O`).
//!   Decision: subgroup-enforcing `G2` decoder refuses cofactor-coset points (`EIP-197`).
//!   Dependency: none.
//!   Outcome: returns
//!   `Err(PairingCapabilityError::PointOutsidePrimeSubgroup { curve: PairingCurveIdentifier::Bn254, group: PairingGroupIdentifier::G2 })`.
//! - `BRANCH-DECODE-POINT-IDENTITY-DISALLOWED`: Condition: in `decode_g1` or `decode_g2`, `payload.bytes` encodes the
//!   canonical group identity `O` (`[0_u8; 64]` or `[0_u8; 128]` for `EvmPrecompile`; `[0x80, 0, ..]` for `Compressed`) and
//!   `params.identity_policy == IdentityPointPolicy::Reject`.
//!   Decision: identity-policy guard refuses `O` under `IdentityPointPolicy::Reject`.
//!   Dependency: none.
//!   Outcome: returns `Err(PairingCapabilityError::IdentityPointDisallowed { curve: PairingCurveIdentifier::Bn254, group })`.
//! - `BRANCH-DECODE-POINT-VALID`: Condition: in `decode_g1` or `decode_g2`, `payload.bytes` encodes either a valid
//!   non-identity `r`-torsion prime-subgroup point (resolving `y` under `Compressed` to match bit `6` `0x40` lexicographic
//!   sign: `y > (p - 1) / 2` in `Fp` for `G1`; `y_c1 > (p - 1) / 2 || (y_c1 == 0 && y_c0 > (p - 1) / 2)` in `Fp2` for `G2`),
//!   or the canonical identity `O` under `params.identity_policy == IdentityPointPolicy::Allow`.
//!   Decision: constructs the validated prime-subgroup `Bn254ArkworksG1Element` or `Bn254ArkworksG2Element`.
//!   Dependency: none.
//!   Outcome: returns `Ok(Bn254ArkworksG1Element)` or `Ok(Bn254ArkworksG2Element)`.
//! - `BRANCH-ENCODE-POINT-EVM-PRECOMPILE`: Condition: caller invokes `encode_g1` or `encode_g2` with
//!   `params.format == SourceGroupEncodingFormat::EvmPrecompile`.
//!   Decision: converts `payload.element` to affine coordinates, serializing identity `O` as `[0_u8; 64]` (`G1`) or
//!   `[0_u8; 128]` (`G2`), non-identity `G1` as `x_be_32 || y_be_32` (`64` bytes, `2 * EVM_ABI_WORD_BYTES`, `EIP-196`), and
//!   non-identity `G2` as imaginary-before-real `x_c1_be_32 || x_c0_be_32 || y_c1_be_32 || y_c0_be_32` (`128` bytes,
//!   `4 * EVM_ABI_WORD_BYTES`, `EIP-197`).
//!   Dependency: `EVM_ABI_WORD_BYTES` from [`canonical_codec::evm_abi`].
//!   Outcome: returns `EncodedPoint { bytes }` of exact length `BN254_G1_EVM_BYTES` (`64`) or `BN254_G2_EVM_BYTES` (`128`).
//! - `BRANCH-ENCODE-POINT-COMPRESSED`: Condition: caller invokes `encode_g1` or `encode_g2` with
//!   `params.format == SourceGroupEncodingFormat::Compressed`.
//!   Decision: converts `payload.element` to affine coordinates, serializing identity `O` as `[0x80, 0, ..]` (`32` bytes for
//!   `G1`; `64` bytes for `G2`) and non-identity points as `x_be_32` (`G1`) or `x_c1_be_32 || x_c0_be_32` (`G2`) with
//!   `bytes[0] |= 0x40` iff `y` has positive lexicographic sign (`y > (p - 1) / 2` in `Fp` for `G1`;
//!   `y_c1 > (p - 1) / 2 || (y_c1 == 0 && y_c0 > (p - 1) / 2)` in `Fp2` for `G2`).
//!   Dependency: none.
//!   Outcome: returns `EncodedPoint { bytes }` of exact length `BN254_G1_COMPRESSED_BYTES` (`32`) or
//!   `BN254_G2_COMPRESSED_BYTES` (`64`).
//!
//! Branches (`IPairingCapability` target-group `GT` pairing products on `Bn254ArkworksPairingCapability`):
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
//!   Decision: evaluates `ark_bn254::Bn254::multi_miller_loop` and `ark_bn254::Bn254::final_exponentiation` over
//!   affine-converted non-identity pairs and compares the reduced `Fq12` element against `1` (`Fq12::ONE`).
//!   Dependency: none.
//!   Outcome: returns `Ok` carrying `true` in `PairingProductCheckReturn`.
//! - `BRANCH-PAIRING-PRODUCT-IS-ONE-FALSE`: Condition: in `pairing_product_is_one`,
//!   `1 <= payload.terms.len() <= MAX_PAIRING_PRODUCT_PAIRS` (`32`) and `\prod_i e(terms[i].g1, terms[i].g2)` does not equal
//!   `1_{GT}`.
//!   Decision: evaluates `ark_bn254::Bn254::multi_miller_loop` and `ark_bn254::Bn254::final_exponentiation` over
//!   affine-converted non-identity pairs and observes the reduced `Fq12` element differs from `1` (`Fq12::ONE`).
//!   Dependency: none.
//!   Outcome: returns `Ok` carrying `false` in `PairingProductCheckReturn`.
//! - `BRANCH-ENCODE-PAIRING-PRODUCT-CUSTODY-REFUSED`: Condition: in `encode_pairing_product`,
//!   `1 <= payload.terms.len() <= MAX_PAIRING_PRODUCT_PAIRS` (`32`) and `params.form_descriptor.declared_byte_length()`
//!   violates `SecretWrapper::try_new` for a `BN254_TARGET_GROUP_BYTES` (`384`) target-group encoding (`0`,
//!   `> MAX_SECRET_BYTE_LENGTH`, or `!= BN254_TARGET_GROUP_BYTES`).
//!   Decision: computes and serializes the exact `(p^12 - 1) / r` `384`-byte target-group buffer, zeroizes transient `Fq12`
//!   and stack buffers, submits the `384`-byte vector to `SecretWrapper::try_new` (which zeroizes the rejected vector in
//!   place), and maps the `SecretWrapperError`.
//!   Dependency: `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`] and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(PairingCapabilityError::SecretWrapper { source })` carrying `SecretWrapperError`
//!   unchanged.
//! - `BRANCH-ENCODE-PAIRING-PRODUCT-EXACT-VALID`: Condition: in `encode_pairing_product`,
//!   `1 <= payload.terms.len() <= MAX_PAIRING_PRODUCT_PAIRS` (`32`) and
//!   `params.form_descriptor.declared_byte_length() == BN254_TARGET_GROUP_BYTES` (`384`).
//!   Decision: evaluates `ark_bn254::Bn254::multi_miller_loop` and `ark_bn254::Bn254::final_exponentiation` over
//!   `payload.terms`, raises the reduced target-group output in `GT` to `self`'s precomputed exact-exponent `Fr` adjustment
//!   scalar so the resulting `Fq12` element equals the `EIP-197` optimal ate Miller loop over `Fp2 = Fp[u]/(u^2 + 1)`,
//!   `Fp6 = Fp2[v]/(v^3 - (u + 9))`, `Fp12 = Fp6[w]/(w^2 - v)` raised to exact `(p^12 - 1) / r`, serializes the `12` unpadded
//!   `32`-byte big-endian `Fp` coefficients in `TargetGroupEncodingIdentifier::Bn254Eip197` order
//!   `c0.c0.c0, c0.c0.c1, c0.c1.c0, c0.c1.c1, c0.c2.c0, c0.c2.c1, c1.c0.c0, c1.c0.c1, c1.c1.c0, c1.c1.c1, c1.c2.c0, c1.c2.c1`
//!   (`384` bytes), zeroizes transient `Fq12` and stack buffers, and moves the `384`-byte vector into
//!   `SecretWrapper::try_new`.
//!   Dependency: `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`] and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(SecretWrapper)` holding the zeroize-on-drop `384`-byte exact `(p^12 - 1) / r` target-group encoding
//!   under `params.form_descriptor`.
//!
//! Branches (`build_bn254_arkworks_*` builders, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-BUILD-BN254-ARKWORKS-CAPABILITY-AND-ELEMENTS`: Condition: caller invokes
//!   `build_bn254_arkworks_pairing_capability_constructor_params`, `build_bn254_arkworks_pairing_capability`,
//!   `build_bn254_arkworks_scalar`, `build_bn254_arkworks_g1_element`, or `build_bn254_arkworks_g2_element` with default or
//!   overridden `Overrides`.
//!   Decision: builds `Bn254ArkworksPairingCapabilityConstructorParams`, constructs a real `Bn254ArkworksPairingCapability`
//!   through `Bn254ArkworksPairingCapability::try_new`, and derives deterministic prime-subgroup `Bn254ArkworksScalar`,
//!   `Bn254ArkworksG1Element`, and `Bn254ArkworksG2Element` values from overridable nonzero `u64` scalar seeds via
//!   `decode_scalar`, `g1_generator`, `g1_mul`, `g2_generator`, and `g2_mul`.
//!   Dependency: `Bn254ArkworksPairingCapability::try_new` and `IPairingCapability` methods (`decode_scalar`, `g1_generator`,
//!   `g1_mul`, `g2_generator`, `g2_mul`).
//!   Outcome: returns a valid `Bn254ArkworksPairingCapabilityConstructorParams`, `Bn254ArkworksPairingCapability`,
//!   `Bn254ArkworksScalar`, `Bn254ArkworksG1Element`, or `Bn254ArkworksG2Element`.

mod capability_impl;
mod group_ops;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod pairing_ops;
mod point_codecs;
mod scalar_ops;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_groups_and_codecs;
#[cfg(test)]
mod test_pairing_products;
#[cfg(test)]
mod test_point_codecs;
#[cfg(test)]
mod test_scalars;

pub use self::interface::{
    Bn254ArkworksG1Element, Bn254ArkworksG2Element, Bn254ArkworksPairingCapability,
    Bn254ArkworksPairingCapabilityConstructorParams, Bn254ArkworksPairingCapabilityReturn,
    Bn254ArkworksScalar,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Bn254ArkworksG1ElementOverrides, Bn254ArkworksG2ElementOverrides,
    Bn254ArkworksPairingCapabilityConstructorParamsOverrides, Bn254ArkworksScalarOverrides,
    build_bn254_arkworks_g1_element, build_bn254_arkworks_g2_element,
    build_bn254_arkworks_pairing_capability,
    build_bn254_arkworks_pairing_capability_constructor_params, build_bn254_arkworks_scalar,
};
