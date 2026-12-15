//! Public owned constructor parameters, capability struct, fallible constructor return alias, and associated `BLS12-381` algebraic element types for [`super`].

use crate::pairing_trait::{PairingCapabilityDeclaration, PairingCapabilityError};

/// Owned constructor parameters for [`Bls12_381Halo2CurvesPairing::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bls12_381Halo2CurvesPairingConstructorParams;

/// Owned `BLS12-381` `halo2curves` Type-3 bilinear-pairing algebraic capability implementing [`crate::pairing_trait::IPairingCapability`].
///
/// # Examples
///
/// ```
/// // Covers: CR-10, E93, BRANCH-PAIRING-TRY-NEW-VALID, BRANCH-DECLARATION
/// // Contract: Bls12_381Halo2CurvesPairing::try_new constructs a curve-consistent BLS12-381 capability reporting BothSourceGroupsMsm and Bls12_381Cfrg.
/// // Arrange: Bls12_381Halo2CurvesPairingConstructorParams value.
/// // Act: construct Bls12_381Halo2CurvesPairing via try_new and query declaration.
/// // Assert: declaration reports Bls12_381, BothSourceGroupsMsm, Bls12_381Cfrg, and BLS12_381_SCALAR_MODULUS_BE.
/// use pairing_capability::bls12_381_halo2curves::{
///     Bls12_381Halo2CurvesPairing, Bls12_381Halo2CurvesPairingConstructorParams,
/// };
/// use pairing_capability::pairing_trait::{
///     BLS12_381_SCALAR_MODULUS_BE, DeclarationParams, DeclarationPayload, IPairingCapability,
///     PairingCapabilityError, PairingCurveIdentifier, PairingVerifierFormIdentifier,
///     TargetGroupEncodingIdentifier,
/// };
///
/// // Arrange
/// let params = Bls12_381Halo2CurvesPairingConstructorParams;
///
/// // Act
/// let capability = Bls12_381Halo2CurvesPairing::try_new(params)?;
/// let declaration = capability.declaration(DeclarationParams, DeclarationPayload);
///
/// // Assert
/// assert_eq!(declaration.curve(), PairingCurveIdentifier::Bls12_381);
/// assert_eq!(
///     declaration.verifier_form(),
///     PairingVerifierFormIdentifier::BothSourceGroupsMsm
/// );
/// assert_eq!(
///     declaration.target_group_encoding(),
///     TargetGroupEncodingIdentifier::Bls12_381Cfrg
/// );
/// assert_eq!(declaration.scalar_modulus_be(), BLS12_381_SCALAR_MODULUS_BE);
/// # Ok::<(), PairingCapabilityError>(())
/// ```
///
/// ```
/// // Covers: CR-10, BRANCH-PAIRING-PRODUCT-IS-ONE-TRUE, BRANCH-ENCODE-PAIRING-PRODUCT-VALID
/// // Contract: pairing_product_is_one verifies cancelling bilinear pairs and encode_pairing_product emits deterministic 576-byte Bls12_381Cfrg SecretWrapper encodings.
/// // Arrange: Bls12_381Halo2CurvesPairing, scalars 3 and 5, and prime-order G1/G2 generators.
/// // Act: verify e([3]G1, [5]G2) * e([-15]G1, G2) == 1 and encode e([3]G1, [5]G2) and e(G1, [15]G2).
/// // Assert: pairing_product_is_one returns true and both encoded SecretWrapper values hold identical 576-byte target-group encodings.
/// use pairing_capability::bls12_381_halo2curves::{
///     Bls12_381Halo2CurvesPairing, Bls12_381Halo2CurvesPairingConstructorParams,
/// };
/// use pairing_capability::pairing_trait::{
///     BLS12_381_TARGET_GROUP_BYTES, DecodeScalarParams, DecodeScalarPayload,
///     EncodePairingProductParams, GroupConstantParams, GroupConstantPayload,
///     GroupScalarMulParams, GroupScalarMulPayload, IPairingCapability, PairingCapabilityError,
///     PairingCurveIdentifier, PairingProductParams, PairingProductPayload, PairingTerm,
///     ScalarBinaryParams, ScalarBinaryPayload, ScalarUnaryParams, ScalarUnaryPayload,
///     ScalarZeroPolicy,
/// };
///
/// // Arrange
/// let capability = Bls12_381Halo2CurvesPairing::try_new(
///     Bls12_381Halo2CurvesPairingConstructorParams,
/// )?;
/// let mut three_be = [0_u8; 32];
/// three_be[31] = 3;
/// let mut five_be = [0_u8; 32];
/// five_be[31] = 5;
/// let three = capability.decode_scalar(
///     DecodeScalarParams { zero_policy: ScalarZeroPolicy::Reject },
///     DecodeScalarPayload { bytes: &three_be },
/// )?;
/// let five = capability.decode_scalar(
///     DecodeScalarParams { zero_policy: ScalarZeroPolicy::Reject },
///     DecodeScalarPayload { bytes: &five_be },
/// )?;
/// let fifteen = capability.scalar_mul(
///     ScalarBinaryParams,
///     ScalarBinaryPayload { lhs: &three, rhs: &five },
/// );
/// let neg_fifteen = capability.scalar_neg(
///     ScalarUnaryParams,
///     ScalarUnaryPayload { scalar: &fifteen },
/// );
/// let g1 = capability.g1_generator(GroupConstantParams, GroupConstantPayload);
/// let g2 = capability.g2_generator(GroupConstantParams, GroupConstantPayload);
/// let g1_three = capability.g1_mul(
///     GroupScalarMulParams,
///     GroupScalarMulPayload { element: &g1, scalar: &three },
/// );
/// let g2_five = capability.g2_mul(
///     GroupScalarMulParams,
///     GroupScalarMulPayload { element: &g2, scalar: &five },
/// );
/// let g1_neg_fifteen = capability.g1_mul(
///     GroupScalarMulParams,
///     GroupScalarMulPayload { element: &g1, scalar: &neg_fifteen },
/// );
/// let g2_fifteen = capability.g2_mul(
///     GroupScalarMulParams,
///     GroupScalarMulPayload { element: &g2, scalar: &fifteen },
/// );
/// let gt_form = PairingCurveIdentifier::Bls12_381.ephemeral_target_group_secret_form();
///
/// // Act
/// let is_one = capability.pairing_product_is_one(
///     PairingProductParams,
///     PairingProductPayload {
///         terms: &[
///             PairingTerm { g1: g1_three.clone(), g2: g2_five.clone() },
///             PairingTerm { g1: g1_neg_fifteen, g2: g2.clone() },
///         ],
///     },
/// )?;
/// let gt_lhs = capability.encode_pairing_product(
///     EncodePairingProductParams { form_descriptor: gt_form },
///     PairingProductPayload { terms: &[PairingTerm { g1: g1_three, g2: g2_five }] },
/// )?;
/// let gt_rhs = capability.encode_pairing_product(
///     EncodePairingProductParams { form_descriptor: gt_form },
///     PairingProductPayload { terms: &[PairingTerm { g1, g2: g2_fifteen }] },
/// )?;
///
/// // Assert
/// assert!(is_one);
/// assert_eq!(gt_lhs.expose_secret_bytes().len(), BLS12_381_TARGET_GROUP_BYTES);
/// assert_eq!(gt_lhs.expose_secret_bytes(), gt_rhs.expose_secret_bytes());
/// # Ok::<(), PairingCapabilityError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bls12_381Halo2CurvesPairing {
    /// Validated curve-consistent `BLS12-381` capability declaration.
    pub(super) declaration: PairingCapabilityDeclaration,
    /// Precomputed scalar-field multiplicative inverse `3^{-1} mod r` adapting reduced final exponentiation to exact `(p^12 - 1) / r`.
    pub(super) exact_gt_exponent_scalar: halo2curves::bls12381::Fr,
}

/// Named two-arm fallible constructor outcome of [`Bls12_381Halo2CurvesPairing::try_new`].
pub type Bls12_381Halo2CurvesPairingReturn =
    Result<Bls12_381Halo2CurvesPairing, PairingCapabilityError>;

/// Owned `BLS12-381` prime-field scalar element in `Fr` with limb-redacting `Debug`, constant-time equality, and zeroize-on-drop cleanup.
///
/// # Examples
///
/// ```
/// // Covers: CR-10, BRANCH-SCALAR-DEBUG-REDACTED, BRANCH-DECODE-SCALAR-VALID, BRANCH-ENCODE-SCALAR
/// // Contract: Bls12_381Halo2CurvesScalar round-trips 32-byte canonical big-endian encodings and redacts private limbs in Debug output.
/// // Arrange: Bls12_381Halo2CurvesPairing and canonical 32-byte big-endian scalar carrying canary bytes 0xdeadbeef.
/// // Act: decode the scalar, format it with Debug, and re-encode it via encode_scalar.
/// // Assert: Debug equals "Bls12_381Halo2CurvesScalar([REDACTED])" and encode_scalar reproduces the exact 32-byte input.
/// use pairing_capability::bls12_381_halo2curves::{
///     Bls12_381Halo2CurvesPairing, Bls12_381Halo2CurvesPairingConstructorParams,
/// };
/// use pairing_capability::pairing_trait::{
///     DecodeScalarParams, DecodeScalarPayload, EncodeScalarParams, IPairingCapability,
///     PairingCapabilityError, SCALAR_CANONICAL_BYTES, ScalarInspectPayload, ScalarZeroPolicy,
/// };
///
/// // Arrange
/// let capability = Bls12_381Halo2CurvesPairing::try_new(
///     Bls12_381Halo2CurvesPairingConstructorParams,
/// )?;
/// let mut canonical_be = [0_u8; SCALAR_CANONICAL_BYTES];
/// canonical_be[28..32].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
///
/// // Act
/// let scalar = capability.decode_scalar(
///     DecodeScalarParams { zero_policy: ScalarZeroPolicy::Reject },
///     DecodeScalarPayload { bytes: &canonical_be },
/// )?;
/// let debug_text = format!("{scalar:?}");
/// let encoded = capability.encode_scalar(
///     EncodeScalarParams,
///     ScalarInspectPayload { scalar: &scalar },
/// );
///
/// // Assert
/// assert_eq!(debug_text, "Bls12_381Halo2CurvesScalar([REDACTED])");
/// assert_eq!(encoded.bytes, canonical_be);
/// # Ok::<(), PairingCapabilityError>(())
/// ```
#[derive(Clone)]
pub struct Bls12_381Halo2CurvesScalar {
    /// Private `halo2curves` `BLS12-381` scalar-field representation.
    pub(super) inner: halo2curves::bls12381::Fr,
}

/// Owned `BLS12-381` prime-order `r`-torsion base-field curve element in `G1` (`E(Fp): y^2 = x^3 + 4`, including identity `O`).
///
/// # Examples
///
/// ```
/// // Covers: CR-10, BRANCH-ENCODE-POINT-EVM-PRECOMPILE, BRANCH-ENCODE-POINT-COMPRESSED, BRANCH-DECODE-POINT-VALID
/// // Contract: Bls12_381Halo2CurvesG1Element round-trips 128-byte EIP-2537 word-aligned EvmPrecompile and 48-byte CFRG Compressed encodings.
/// // Arrange: Bls12_381Halo2CurvesPairing and canonical prime-order G1 generator.
/// // Act: encode G1 generator in EvmPrecompile and Compressed formats and decode both back under IdentityPointPolicy::Reject.
/// // Assert: EvmPrecompile is 4 * EVM_ABI_WORD_BYTES (128B) with 16 zero padding bytes per slot, Compressed is 48B, and both decode to g1_generator.
/// use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;
/// use pairing_capability::bls12_381_halo2curves::{
///     Bls12_381Halo2CurvesPairing, Bls12_381Halo2CurvesPairingConstructorParams,
/// };
/// use pairing_capability::pairing_trait::{
///     BLS12_381_G1_COMPRESSED_BYTES, BLS12_381_G1_EVM_BYTES, DecodePointParams,
///     EncodePointParams, EncodedPointPayload, GroupConstantParams, GroupConstantPayload,
///     GroupInspectPayload, IPairingCapability, IdentityPointPolicy, PairingCapabilityError,
///     SourceGroupEncodingFormat,
/// };
///
/// // Arrange
/// let capability = Bls12_381Halo2CurvesPairing::try_new(
///     Bls12_381Halo2CurvesPairingConstructorParams,
/// )?;
/// let generator = capability.g1_generator(GroupConstantParams, GroupConstantPayload);
///
/// // Act
/// let evm_encoded = capability.encode_g1(
///     EncodePointParams { format: SourceGroupEncodingFormat::EvmPrecompile },
///     GroupInspectPayload { element: &generator },
/// );
/// let comp_encoded = capability.encode_g1(
///     EncodePointParams { format: SourceGroupEncodingFormat::Compressed },
///     GroupInspectPayload { element: &generator },
/// );
/// let evm_decoded = capability.decode_g1(
///     DecodePointParams {
///         format: SourceGroupEncodingFormat::EvmPrecompile,
///         identity_policy: IdentityPointPolicy::Reject,
///     },
///     EncodedPointPayload { bytes: &evm_encoded.bytes },
/// )?;
/// let comp_decoded = capability.decode_g1(
///     DecodePointParams {
///         format: SourceGroupEncodingFormat::Compressed,
///         identity_policy: IdentityPointPolicy::Reject,
///     },
///     EncodedPointPayload { bytes: &comp_encoded.bytes },
/// )?;
///
/// // Assert
/// assert_eq!(evm_encoded.bytes.len(), BLS12_381_G1_EVM_BYTES);
/// assert_eq!(evm_encoded.bytes.len(), 4 * EVM_ABI_WORD_BYTES);
/// assert_eq!(&evm_encoded.bytes[..16], &[0_u8; 16]);
/// assert_eq!(&evm_encoded.bytes[64..80], &[0_u8; 16]);
/// assert_eq!(comp_encoded.bytes.len(), BLS12_381_G1_COMPRESSED_BYTES);
/// assert_eq!(evm_decoded, generator);
/// assert_eq!(comp_decoded, generator);
/// # Ok::<(), PairingCapabilityError>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Bls12_381Halo2CurvesG1Element {
    /// Private `halo2curves` `BLS12-381` homogeneous projective `G1` point guaranteed in the `r`-torsion subgroup.
    pub(super) inner: halo2curves::bls12381::G1,
}

/// Owned `BLS12-381` prime-order `r`-torsion sextic-twist element in `G2` (`E'(Fp2): y^2 = x^3 + 4(u + 1)`, including identity `O`).
///
/// # Examples
///
/// ```
/// // Covers: CR-10, BRANCH-GROUP-CONSTANTS, BRANCH-GROUP-ARITHMETIC, BRANCH-GROUP-IS-IDENTITY-TRUE
/// // Contract: Bls12_381Halo2CurvesG2Element prime-subgroup generator and its negation sum to the G2 identity O.
/// // Arrange: Bls12_381Halo2CurvesPairing, g2_generator, and g2_identity.
/// // Act: negate g2_generator via g2_neg, add to g2_generator via g2_add, and inspect via g2_is_identity.
/// // Assert: sum equals g2_identity and g2_is_identity returns true.
/// use pairing_capability::bls12_381_halo2curves::{
///     Bls12_381Halo2CurvesPairing, Bls12_381Halo2CurvesPairingConstructorParams,
/// };
/// use pairing_capability::pairing_trait::{
///     GroupBinaryParams, GroupBinaryPayload, GroupConstantParams, GroupConstantPayload,
///     GroupInspectParams, GroupInspectPayload, GroupUnaryParams, GroupUnaryPayload,
///     IPairingCapability, PairingCapabilityError,
/// };
///
/// // Arrange
/// let capability = Bls12_381Halo2CurvesPairing::try_new(
///     Bls12_381Halo2CurvesPairingConstructorParams,
/// )?;
/// let generator = capability.g2_generator(GroupConstantParams, GroupConstantPayload);
/// let identity = capability.g2_identity(GroupConstantParams, GroupConstantPayload);
///
/// // Act
/// let negated = capability.g2_neg(GroupUnaryParams, GroupUnaryPayload { element: &generator });
/// let sum = capability.g2_add(
///     GroupBinaryParams,
///     GroupBinaryPayload { lhs: &generator, rhs: &negated },
/// );
/// let is_id = capability.g2_is_identity(
///     GroupInspectParams,
///     GroupInspectPayload { element: &sum },
/// );
///
/// // Assert
/// assert_eq!(sum, identity);
/// assert!(is_id);
/// # Ok::<(), PairingCapabilityError>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Bls12_381Halo2CurvesG2Element {
    /// Private `halo2curves` `BLS12-381` homogeneous projective `G2` point guaranteed in the `r`-torsion subgroup.
    pub(super) inner: halo2curves::bls12381::G2,
}
