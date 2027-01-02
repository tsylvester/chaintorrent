//! Pure-Rust `L0` `cSHAKE256-512`, `SHAKE256`, `KMAC256` (single-key and zeroizing dual-PRF),
//! `SHA-512`, constant-time digest equality, and `CT-KEY-COMMIT-V1` public-key commitment kernel
//! over [`ct_boundary_wrappers::secret_wrapper`] and [`ct_canonical_frame::field_frame`].
//!
//! This `L0` verification-kernel folder compiles cleanly on `wasm32-unknown-unknown
//! --no-default-features` with `#![forbid(unsafe_code)]`, `0 KB` lookup tables, zero floating-point
//! arithmetic, and zero `tiny-keccak` or `sha2` vendor types crossing its public boundary.
//! Rationale: encapsulating `Keccak-f[1600]` (`cSHAKE256`, `SHAKE256`, `KMAC256`), `SHA-512`,
//! `subtle::ConstantTimeEq`, and injective `b"CT-KEY-COMMIT-V1" || u16be(scheme_id) ||
//! u32be(|pk|) || pk` framing inside owned value objects and one four-slot dispatch entry point
//! (`evaluate_crypto_primitive`) gives sibling [`crate::merkle`], `ct-crypto-mldsa`,
//! `ct-lattice-verify`, `ct-core-types`, `ct-chain-boundary`, and `chaintorrent-products` a single
//! secret-free cryptographic primitive surface with zero intermediate heap allocations on fixed
//! `bytes64` digests and zeroize-on-drop custody on derived secrets.
//!
//! Requirements:
//! - `CR-05`
//! - `CR-11`
//! - `S42`
//!
//! Branches (`KeyCommitmentSchemeId`, `Digest64`, `KeyCommitment64`, and `SpongeOutputTarget`
//! closed-set projections, boundary admissions, and total `Ord` ordering):
//! - `BRANCH-CLOSED-SET-SPELLING-CODE-AND-ORDER`:
//!   Condition: `KeyCommitmentSchemeId::ALL` is inspected for `name`, `wire_code`,
//!   `is_post_quantum_or_hybrid`, `has_pq_rotation_authority`, or `public_key_byte_bounds`, or
//!   `KeyCommitmentSchemeId`, `Digest64`, `KeyCommitment64`, or `SpongeOutputTarget` values are
//!   ordered in `BTreeSet`.
//!   Decision: exhaustive `match` projects canonical snake-case spellings, nonzero `u16` wire
//!   codes (`0x0001..=0x0008`), PQ/rotation flags, and [`ByteLengthBounds`](ct_canonical_frame::field_frame::ByteLengthBounds),
//!   and derived `Ord` ranks variants in strictly ascending declaration order.
//!   Dependency: none.
//!   Outcome: returns exact static spellings, wire codes, capability flags, byte bounds, and
//!   deterministic ascending `BTreeSet` orders.
//! - `BRANCH-SCHEME-ADMIT-KNOWN-NAME-AND-WIRE-CODE`:
//!   Condition: boundary `name` or `u16` `wire_code` matches a variant in
//!   `KeyCommitmentSchemeId::ALL`.
//!   Decision: total scan across `KeyCommitmentSchemeId::ALL` admits the unique owning variant.
//!   Dependency: `KeyCommitmentSchemeId::name` and `KeyCommitmentSchemeId::wire_code`.
//!   Outcome: returns `Ok(KeyCommitmentSchemeId)`.
//! - `BRANCH-SCHEME-REFUSE-UNKNOWN-NAME-AND-WIRE-CODE`:
//!   Condition: boundary `name` or `u16` `wire_code` (including `0_u16`) matches no variant in
//!   `KeyCommitmentSchemeId::ALL`.
//!   Decision: fails closed on unrecognized scheme text or wire code.
//!   Dependency: `KeyCommitmentSchemeId::name` and `KeyCommitmentSchemeId::wire_code`.
//!   Outcome: returns `Err(CryptoPrimitivesError::UnknownKeyCommitmentSchemeName)` or
//!   `Err(CryptoPrimitivesError::UnknownKeyCommitmentSchemeWireCode)`.
//!
//! Branches (`Digest64` and `CompareConstantTime` constant-time equality):
//! - `BRANCH-DIGEST64-CONSTANT-TIME-EQUALITY`:
//!   Condition: `Digest64` is constructed via `from_bytes` or compared via `is_all_zero`,
//!   `ct_eq_bytes`, `ct_eq_slice`, `subtle::ConstantTimeEq`, or `PartialEq`, or
//!   `EvaluateCryptoPrimitivePayload::CompareConstantTime` compares two slices.
//!   Decision: compares fixed `64`-byte arrays and equal-length slices in constant time through
//!   `subtle::ConstantTimeEq::ct_eq`, returning `false` when slice lengths differ.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns exact constant-time `bool` or `subtle::Choice` verdicts.
//!
//! Branches (`SHA-512`, `SHAKE256`, `cSHAKE256`, and `KMAC256` digests, XOFs, and dual-PRF):
//! - `BRANCH-SHA512-AND-SHAKE256-DIGEST-SUCCESS`:
//!   Condition: `Digest64::sha512`, `Sha512State`, `Digest64::shake256`, `Shake256Xof`, or
//!   `evaluate_crypto_primitive` (`Sha512`, `Shake256Digest`) absorbs one-shot or multi-chunk
//!   bytes.
//!   Decision: hashes input chunks incrementally through private `sha2::Sha512` or
//!   `tiny_keccak::Shake::v256` without intermediate buffer concatenation.
//!   Dependency: `sha2::Sha512` and `tiny_keccak::Shake::v256`.
//!   Outcome: returns `Digest64` matching `FIPS 180-4` `SHA-512` and `FIPS 202` `SHAKE256-512`
//!   vectors.
//! - `BRANCH-CSHAKE256-DOMAIN-OR-LENGTH-REFUSED`:
//!   Condition: `Cshake256Xof::try_new` or `Digest64::cshake256` receives empty `(function_name,
//!   customization)` or `function_name` / `customization` exceeding `256` bytes, or `Shake256Xof`
//!   / `Cshake256Xof` squeeze requests an output width outside `1..=262_144` bytes.
//!   Decision: rejects unseparated or overlong `cSHAKE256` domain parameters and out-of-range XOF
//!   widths ahead of output buffer allocation.
//!   Dependency: `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(CryptoPrimitivesError::EmptyCshakeDomainSeparation)`,
//!   `CshakeFunctionNameTooLong`, `CustomizationTooLong`, or `XofOutputLengthOutOfRange`.
//! - `BRANCH-CSHAKE256-AND-SHAKE256-XOF-SUCCESS`:
//!   Condition: `Digest64::cshake256`, `Cshake256Xof`, `Shake256Xof`, or
//!   `evaluate_crypto_primitive` (`Cshake256Digest`, `Cshake256Stream`, `Shake256Stream`) receives
//!   valid domain tags and output widths (`1..=262_144` bytes) targeting `PublicBytes` or
//!   `SecretWrapped`.
//!   Decision: squeezes prefix-consistent `SHAKE256` or `cSHAKE256` bytes into `Vec<u8>` or moves
//!   them directly into [`SecretWrapper::try_new`](ct_boundary_wrappers::secret_wrapper::SecretWrapper::try_new).
//!   Dependency: `tiny_keccak::Shake::v256`, `tiny_keccak::CShake::v256`, and
//!   `SecretWrapper::try_new`.
//!   Outcome: returns `Digest64`, `Vec<u8>`, or `SecretWrapper` matching `FIPS 202` and `NIST SP
//!   800-185` vectors.
//! - `BRANCH-KMAC256-KEY-CUSTOMIZATION-OR-LENGTH-REFUSED`:
//!   Condition: `Kmac256State::try_new`, `Kmac256State::try_new_dual_prf`, `Digest64::kmac256`, or
//!   `Kmac256State::finalize_bytes` / `finalize_secret` receives empty `DomainSeparated`
//!   customization, customization `> 256` bytes, key length outside `16..=1_024` bytes, or output
//!   length outside `16..=262_144` bytes.
//!   Decision: enforces domain-customization, key-width, and checked bit-length output bounds ahead
//!   of `KMAC256` derivation.
//!   Dependency: `SecretWrapper::expose_secret_bytes` and
//!   `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(CryptoPrimitivesError::EmptyKmacCustomization)`,
//!   `CustomizationTooLong`, `KmacKeyLengthOutOfRange`, or `KmacOutputLengthOutOfRange`.
//! - `BRANCH-KMAC256-SINGLE-KEY-AND-DUAL-PRF-SUCCESS`:
//!   Condition: `Digest64::kmac256`, `Kmac256State::try_new`, `Kmac256State::try_new_dual_prf`, or
//!   `evaluate_crypto_primitive` (`Kmac256SingleKey`, `Kmac256DualPrf`) receives valid keys
//!   (`16..=1_024` B), valid customization (`DomainSeparated` or `UnlabeledCavp`), and valid
//!   output bounds (`16..=262_144` B).
//!   Decision: initializes `tiny_keccak::Kmac::v256` from the single key or zeroizing canonical
//!   `FieldFrame` two-key dual-PRF buffer (`0x0002 || 0x0A || u32be(|k1|) || k1 || 0x0A ||
//!   u32be(|k2|) || k2`), absorbs message `X`, and squeezes `L = output_bytes * 8` bits into
//!   `Digest64`, `Vec<u8>`, or `SecretWrapper`.
//!   Dependency: `tiny_keccak::Kmac::v256`, `zeroize::Zeroizing`, and `SecretWrapper::try_new`.
//!   Outcome: returns `Digest64`, `Vec<u8>`, or `SecretWrapper` matching `NIST SP 800-185` CAVP
//!   vectors with zero residual dual-PRF key copies.
//!
//! Branches (`CT-KEY-COMMIT-V1` preimage framing, commitment derivation, and verification):
//! - `BRANCH-KEY-COMMITMENT-PREIMAGE-AND-DERIVE-REFUSED`:
//!   Condition: `KeyCommitment64::try_new` receives `[0_u8; 64]`, `frame_commitment_preimage` or
//!   `KeyCommitment64::derive` receives out-of-bounds or invalid interior EC public-key lengths or
//!   overflowing preimage dimensions, or `KeyCommitment64::verify_public_key` receives a mismatched
//!   public key.
//!   Decision: refuses all-zero commitments, non-canonical key widths, overflowing dimensions, and
//!   constant-time commitment mismatches fail-closed.
//!   Dependency: `KeyCommitmentSchemeId::public_key_byte_bounds` and
//!   `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `Err(CryptoPrimitivesError::AllZeroKeyCommitment)`,
//!   `PublicKeyLengthOutOfBounds`, `InvalidEllipticCurvePublicKeyWidth`, `PreimageLengthOverflow`,
//!   or `KeyCommitmentMismatch`.
//! - `BRANCH-KEY-COMMITMENT-DERIVE-AND-VERIFY-SUCCESS`:
//!   Condition: `frame_commitment_preimage`, `KeyCommitment64::derive`, or
//!   `KeyCommitment64::verify_public_key` (`DeriveCommitment`, `VerifyCommitment`) receives a
//!   canonical public-key byte slice for any of the eight `KeyCommitmentSchemeId` variants.
//!   Decision: streams `b"CT-KEY-COMMIT-V1" || u16be(scheme_id) || u32be(|pk|) || pk` into
//!   `cSHAKE256(X, L = 512, N = b"", S = b"CT-KEY-COMMIT-V1")` and compares candidate keys in
//!   constant time via `subtle::ConstantTimeEq`.
//!   Dependency: `tiny_keccak::CShake::v256` and `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns injective framed preimage bytes, non-zero `KeyCommitment64`, or `Ok(())`.
//!
//! Branches (secret-free `Debug`, `Display`, and `std::error::Error::source`):
//! - `BRANCH-PRIMITIVES-ERROR-AND-DIAGNOSTICS-SECRET-FREE`:
//!   Condition: `Debug` is formatted on streaming states, key sources, payloads, or outputs, or
//!   `Display` / `Error::source` is evaluated on `CryptoPrimitivesError`.
//!   Decision: emits structural counts, closed scheme identifiers, and `SecretWrapper` descriptor
//!   summaries alone with zero raw key or payload bytes, and delegates `Error::source` strictly on
//!   `CryptoPrimitivesError::SecretWrapper`.
//!   Dependency: `SecretWrapper::fmt` and `KeyCommitmentSchemeId::name`.
//!   Outcome: writes secret-free diagnostic text and preserves `SecretWrapperError` source chains.

mod diagnostics;
mod interface;
mod interface_ops;
mod key_commit;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod sponge;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_key_commit;
#[cfg(test)]
mod test_sponge_and_kmac;

pub use self::interface::{
    BYTES64_DIGEST_BYTES, COMPOSITE_MLDSA65_P384_PUBLIC_KEY_BYTES,
    COMPOSITE_MLDSA87_P384_PUBLIC_KEY_BYTES, CSHAKE_EMPTY_FUNCTION_NAME, CryptoPrimitivesError,
    DeriveKeyCommitmentParams, DeriveKeyCommitmentPayload, Digest64,
    ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES, ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES,
    ED25519_PUBLIC_KEY_BYTES, KEY_COMMITMENT_DOMAIN_TAG, KEY_COMMITMENT_PREIMAGE_LENGTH_BYTES,
    KEY_COMMITMENT_PREIMAGE_SCHEME_BYTES, KeyCommitment64, KeyCommitment64ConstructorParams,
    KeyCommitment64Return, KeyCommitmentPreimageReturn, KeyCommitmentSchemeId,
    KeyCommitmentSchemeIdAdmissionReturn, MAX_CSHAKE_FUNCTION_NAME_BYTES, MAX_CUSTOMIZATION_BYTES,
    MAX_KMAC_KEY_BYTES, MAX_KMAC_OUTPUT_BYTES, MAX_XOF_OUTPUT_BYTES, MIN_KMAC_KEY_BYTES,
    MIN_KMAC_OUTPUT_BYTES, MIN_XOF_OUTPUT_BYTES, ML_DSA_65_PUBLIC_KEY_BYTES,
    ML_DSA_87_PUBLIC_KEY_BYTES, SECP256K1_COMPRESSED_PUBLIC_KEY_BYTES,
    SECP256K1_RAW_PUBLIC_KEY_BYTES, SECP256K1_UNCOMPRESSED_PUBLIC_KEY_BYTES, SchemePublicKeyBounds,
    SpongeOutputTarget, VerifyKeyCommitmentReturn,
};
pub use self::interface_ops::{
    ConstantTimeComparePayload, Cshake256DigestOpPayload, Cshake256DigestReturn, Cshake256Params,
    Cshake256Payload, Cshake256Xof, Cshake256XofOpPayload, Cshake256XofReturn,
    DeriveKeyCommitmentOpPayload, EvaluateCryptoPrimitiveDeps, EvaluateCryptoPrimitiveFn,
    EvaluateCryptoPrimitiveParams, EvaluateCryptoPrimitivePayload, EvaluateCryptoPrimitiveReturn,
    EvaluateCryptoPrimitiveSuccessReturn, Kmac256DigestReturn, Kmac256DualPrfKeyPayload,
    Kmac256DualPrfOpPayload, Kmac256InitParams, Kmac256KeyPayload, Kmac256KeySource,
    Kmac256Payload, Kmac256SingleKeyPayload, Kmac256State, Kmac256StateReturn, KmacBytesReturn,
    KmacCustomizationMode, KmacOutputParams, SecretKmacOutputParams, SecretKmacReturn,
    SecretXofOutputParams, SecretXofReturn, Sha512DigestPayload, Sha512State, Sha512StateParams,
    Shake256DigestPayload, Shake256StateParams, Shake256Xof, Shake256XofPayload,
    SpongeChunkPayload, VerifyKeyCommitmentOpPayload, XofBytesReturn, XofOutputParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ConstantTimeComparePayloadOverrides, Cshake256DigestOpPayloadOverrides,
    Cshake256ParamsOverrides, Cshake256PayloadOverrides, Cshake256XofOpPayloadOverrides,
    DeriveKeyCommitmentOpPayloadOverrides, DeriveKeyCommitmentParamsOverrides,
    DeriveKeyCommitmentPayloadOverrides, Digest64Overrides, EvaluateCryptoPrimitiveDepsOverrides,
    EvaluateCryptoPrimitiveParamsOverrides, KeyCommitment64ConstructorParamsOverrides,
    Kmac256DualPrfKeyPayloadOverrides, Kmac256DualPrfOpPayloadOverrides,
    Kmac256InitParamsOverrides, Kmac256KeyPayloadOverrides, Kmac256PayloadOverrides,
    Kmac256SingleKeyPayloadOverrides, KmacOutputParamsOverrides, SecretKmacOutputParamsOverrides,
    SecretXofOutputParamsOverrides, Sha512DigestPayloadOverrides, Sha512StateParamsOverrides,
    Shake256DigestPayloadOverrides, Shake256StateParamsOverrides, Shake256XofPayloadOverrides,
    SpongeChunkPayloadOverrides, VerifyKeyCommitmentOpPayloadOverrides, XofOutputParamsOverrides,
    build_constant_time_compare_payload, build_cshake256_digest_op_payload, build_cshake256_params,
    build_cshake256_payload, build_cshake256_xof, build_cshake256_xof_op_payload,
    build_derive_key_commitment_op_payload, build_derive_key_commitment_params,
    build_derive_key_commitment_payload, build_digest64, build_evaluate_crypto_primitive_deps,
    build_evaluate_crypto_primitive_params, build_key_commitment64,
    build_key_commitment64_constructor_params, build_kmac_output_params,
    build_kmac256_dual_prf_key_payload, build_kmac256_dual_prf_op_payload,
    build_kmac256_init_params, build_kmac256_key_payload, build_kmac256_payload,
    build_kmac256_single_key_payload, build_secret_kmac_output_params,
    build_secret_xof_output_params, build_sha512_digest_payload, build_sha512_state,
    build_sha512_state_params, build_shake256_digest_payload, build_shake256_state_params,
    build_shake256_xof, build_shake256_xof_payload, build_sponge_chunk_payload,
    build_verify_key_commitment_op_payload, build_xof_output_params,
    mock_evaluate_crypto_primitive,
};

use self::sponge::ct_eq_slice_bytes;

/// Evaluates one pure-Rust `L0` cryptographic digest, extendable-output (`XOF`), `KMAC256`
/// derivation, `CT-KEY-COMMIT-V1` commitment, or constant-time comparison operation.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, CR-11, S42, BRANCH-KMAC256-SINGLE-KEY-AND-DUAL-PRF-SUCCESS, BRANCH-KEY-COMMITMENT-DERIVE-AND-VERIFY-SUCCESS
/// // Contract: evaluate_crypto_primitive derives domain-separated KMAC256 outputs and derives and verifies CT-KEY-COMMIT-V1 commitments.
/// // Arrange: EvaluateCryptoPrimitiveDeps, EvaluateCryptoPrimitiveParams, a 32-byte KMAC key, and a 32-byte Ed25519 public key.
/// // Act: dispatch Kmac256SingleKey, DeriveCommitment, and VerifyCommitment through evaluate_crypto_primitive.
/// // Assert: Kmac256SingleKey emits a 32-byte stream, DeriveCommitment returns a non-zero Ed25519 KeyCommitment64, and VerifyCommitment returns VerifiedCommitment.
/// use ct_crypto_merkle::primitives::{
///     CryptoPrimitivesError, DeriveKeyCommitmentOpPayload, ED25519_PUBLIC_KEY_BYTES,
///     EvaluateCryptoPrimitiveDeps, EvaluateCryptoPrimitiveParams, EvaluateCryptoPrimitivePayload,
///     EvaluateCryptoPrimitiveSuccessReturn, KeyCommitmentSchemeId, Kmac256InitParams,
///     Kmac256KeySource, Kmac256SingleKeyPayload, KmacCustomizationMode, SpongeOutputTarget,
///     VerifyKeyCommitmentOpPayload, evaluate_crypto_primitive,
/// };
///
/// // Arrange
/// let deps = EvaluateCryptoPrimitiveDeps;
/// let params = EvaluateCryptoPrimitiveParams;
/// let kmac_key = [0x55_u8; 32];
/// let ed_pk = [0x77_u8; ED25519_PUBLIC_KEY_BYTES];
///
/// // Act
/// let kmac_out = evaluate_crypto_primitive(
///     &deps,
///     params,
///     EvaluateCryptoPrimitivePayload::Kmac256SingleKey(Kmac256SingleKeyPayload {
///         init_params: Kmac256InitParams {
///             customization_mode: KmacCustomizationMode::DomainSeparated(b"ct.doc.kmac.v1"),
///         },
///         key: Kmac256KeySource::RawKeySlice(&kmac_key),
///         input_bytes: b"context",
///         output_target: SpongeOutputTarget::PublicBytes {
///             output_byte_length: 32,
///         },
///     }),
/// )?;
/// let derived = evaluate_crypto_primitive(
///     &deps,
///     params,
///     EvaluateCryptoPrimitivePayload::DeriveCommitment(DeriveKeyCommitmentOpPayload {
///         scheme_id: KeyCommitmentSchemeId::Ed25519,
///         public_key_bytes: &ed_pk,
///     }),
/// )?;
///
/// // Assert
/// assert!(matches!(
///     kmac_out,
///     EvaluateCryptoPrimitiveSuccessReturn::ExpandedStream(ref b) if b.len() == 32
/// ));
/// if let EvaluateCryptoPrimitiveSuccessReturn::DerivedCommitment(commitment) = derived {
///     let verified = evaluate_crypto_primitive(
///         &deps,
///         params,
///         EvaluateCryptoPrimitivePayload::VerifyCommitment(VerifyKeyCommitmentOpPayload {
///             expected_commitment: commitment,
///             public_key_bytes: &ed_pk,
///         }),
///     )?;
///     assert!(matches!(
///         verified,
///         EvaluateCryptoPrimitiveSuccessReturn::VerifiedCommitment
///     ));
/// }
/// Ok::<(), CryptoPrimitivesError>(())
/// ```
pub fn evaluate_crypto_primitive(
    _deps: &EvaluateCryptoPrimitiveDeps,
    _params: EvaluateCryptoPrimitiveParams,
    payload: EvaluateCryptoPrimitivePayload<'_>,
) -> EvaluateCryptoPrimitiveReturn {
    match payload {
        EvaluateCryptoPrimitivePayload::Sha512(p) => Ok(
            EvaluateCryptoPrimitiveSuccessReturn::Digested64(Digest64::sha512(p)),
        ),
        EvaluateCryptoPrimitivePayload::Shake256Digest(p) => Ok(
            EvaluateCryptoPrimitiveSuccessReturn::Digested64(Digest64::shake256(p)),
        ),
        EvaluateCryptoPrimitivePayload::Shake256Stream(p) => {
            let mut xof = Shake256Xof::new(Shake256StateParams);
            xof.update(SpongeChunkPayload {
                chunk_bytes: p.input_bytes,
            });
            match p.output_target {
                SpongeOutputTarget::PublicBytes { output_byte_length } => xof
                    .squeeze_bytes(XofOutputParams { output_byte_length })
                    .map(EvaluateCryptoPrimitiveSuccessReturn::ExpandedStream),
                SpongeOutputTarget::SecretWrapped { output_secret_form } => xof
                    .squeeze_secret(SecretXofOutputParams { output_secret_form })
                    .map(EvaluateCryptoPrimitiveSuccessReturn::WrappedSecretOutput),
            }
        }
        EvaluateCryptoPrimitivePayload::Cshake256Digest(p) => Digest64::cshake256(
            p.domain_params,
            Cshake256Payload {
                input_bytes: p.input_bytes,
            },
        )
        .map(EvaluateCryptoPrimitiveSuccessReturn::Digested64),
        EvaluateCryptoPrimitivePayload::Cshake256Stream(p) => {
            let mut xof = Cshake256Xof::try_new(p.domain_params)?;
            xof.update(SpongeChunkPayload {
                chunk_bytes: p.input_bytes,
            });
            match p.output_target {
                SpongeOutputTarget::PublicBytes { output_byte_length } => xof
                    .squeeze_bytes(XofOutputParams { output_byte_length })
                    .map(EvaluateCryptoPrimitiveSuccessReturn::ExpandedStream),
                SpongeOutputTarget::SecretWrapped { output_secret_form } => xof
                    .squeeze_secret(SecretXofOutputParams { output_secret_form })
                    .map(EvaluateCryptoPrimitiveSuccessReturn::WrappedSecretOutput),
            }
        }
        EvaluateCryptoPrimitivePayload::Kmac256SingleKey(p) => {
            let mut kmac = Kmac256State::try_new(p.init_params, Kmac256KeyPayload { key: p.key })?;
            kmac.update(SpongeChunkPayload {
                chunk_bytes: p.input_bytes,
            });
            match p.output_target {
                SpongeOutputTarget::PublicBytes { output_byte_length } => kmac
                    .finalize_bytes(KmacOutputParams { output_byte_length })
                    .map(EvaluateCryptoPrimitiveSuccessReturn::ExpandedStream),
                SpongeOutputTarget::SecretWrapped { output_secret_form } => kmac
                    .finalize_secret(SecretKmacOutputParams { output_secret_form })
                    .map(EvaluateCryptoPrimitiveSuccessReturn::WrappedSecretOutput),
            }
        }
        EvaluateCryptoPrimitivePayload::Kmac256DualPrf(p) => {
            let mut kmac = Kmac256State::try_new_dual_prf(p.init_params, p.keys)?;
            kmac.update(SpongeChunkPayload {
                chunk_bytes: p.input_bytes,
            });
            match p.output_target {
                SpongeOutputTarget::PublicBytes { output_byte_length } => kmac
                    .finalize_bytes(KmacOutputParams { output_byte_length })
                    .map(EvaluateCryptoPrimitiveSuccessReturn::ExpandedStream),
                SpongeOutputTarget::SecretWrapped { output_secret_form } => kmac
                    .finalize_secret(SecretKmacOutputParams { output_secret_form })
                    .map(EvaluateCryptoPrimitiveSuccessReturn::WrappedSecretOutput),
            }
        }
        EvaluateCryptoPrimitivePayload::DeriveCommitment(p) => KeyCommitment64::derive(
            DeriveKeyCommitmentParams {
                scheme_id: p.scheme_id,
            },
            DeriveKeyCommitmentPayload {
                public_key_bytes: p.public_key_bytes,
            },
        )
        .map(EvaluateCryptoPrimitiveSuccessReturn::DerivedCommitment),
        EvaluateCryptoPrimitivePayload::VerifyCommitment(p) => p
            .expected_commitment
            .verify_public_key(DeriveKeyCommitmentPayload {
                public_key_bytes: p.public_key_bytes,
            })
            .map(|()| EvaluateCryptoPrimitiveSuccessReturn::VerifiedCommitment),
        EvaluateCryptoPrimitivePayload::CompareConstantTime(p) => {
            Ok(EvaluateCryptoPrimitiveSuccessReturn::ComparedConstantTime(
                ct_eq_slice_bytes(p.left_bytes, p.right_bytes),
            ))
        }
    }
}
