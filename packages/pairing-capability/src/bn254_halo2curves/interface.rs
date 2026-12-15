//! Public constructor types, capability adapter, and opaque `BN254` `halo2curves` scalar and source-group element wrappers for [`super`].

use halo2curves::bn256::{Fr, G1, G2};

use crate::pairing_trait::{PairingCapabilityDeclaration, PairingCapabilityError};

/// Typed fieldless constructor parameters for [`Bn254Halo2CurvesPairing::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bn254Halo2CurvesPairingConstructorParams;

/// Named two-arm outcome returned by [`Bn254Halo2CurvesPairing::try_new`].
pub type Bn254Halo2CurvesPairingReturn = Result<Bn254Halo2CurvesPairing, PairingCapabilityError>;

/// `BN254` (`alt_bn128`, `EIP-196` / `EIP-197`) [`crate::pairing_trait::IPairingCapability`] adapter backed by `halo2curves::bn256`.
///
/// # Examples
///
/// ```
/// // Covers: CR-10, E93, BRANCH-CONSTRUCT-CAPABILITY, BRANCH-CAPABILITY-DECLARATION, BRANCH-SOURCE-GROUP-CONSTANTS, BRANCH-PAIRING-PRODUCT-IS-ONE-TRUE, BRANCH-ENCODE-PAIRING-PRODUCT-EXACT-VALID
/// // Contract: Bn254Halo2CurvesPairing::try_new constructs the validated BN254 EIP-197 capability, cancels inverse generator pairs to 1_GT, and encodes e(G1, G2) into a 384-byte EphemeralPairingSecret SecretWrapper.
/// // Arrange: Bn254Halo2CurvesPairingConstructorParams, EIP-196/EIP-197 generators, and negated G1 generator.
/// // Act: construct Bn254Halo2CurvesPairing, query declaration, check cancelling 2-pair product, and encode single-pair generator pairing product.
/// // Assert: declaration reports Bn254/G1ArithmeticOnly/Bn254Eip197, cancelling product is true, and encoded GT wrapper has length 384.
/// use pairing_capability::bn254_halo2curves::{
///     Bn254Halo2CurvesPairing, Bn254Halo2CurvesPairingConstructorParams,
/// };
/// use pairing_capability::pairing_trait::{
///     BN254_SCALAR_MODULUS_BE, BN254_TARGET_GROUP_BYTES, DeclarationParams, DeclarationPayload,
///     EncodePairingProductParams, GroupConstantParams, GroupConstantPayload, GroupUnaryParams,
///     GroupUnaryPayload, IPairingCapability, PairingCapabilityError, PairingCurveIdentifier,
///     PairingProductParams, PairingProductPayload, PairingTerm, PairingVerifierFormIdentifier,
///     TargetGroupEncodingIdentifier,
/// };
///
/// // Arrange
/// let capability = Bn254Halo2CurvesPairing::try_new(Bn254Halo2CurvesPairingConstructorParams)?;
/// let g1 = capability.g1_generator(GroupConstantParams, GroupConstantPayload);
/// let neg_g1 = capability.g1_neg(GroupUnaryParams, GroupUnaryPayload { element: &g1 });
/// let g2 = capability.g2_generator(GroupConstantParams, GroupConstantPayload);
/// let cancelling = [
///     PairingTerm { g1: g1.clone(), g2: g2.clone() },
///     PairingTerm { g1: neg_g1, g2: g2.clone() },
/// ];
/// let generator_pair = [PairingTerm { g1, g2 }];
///
/// // Act
/// let declaration = capability.declaration(DeclarationParams, DeclarationPayload);
/// let is_one = capability.pairing_product_is_one(
///     PairingProductParams,
///     PairingProductPayload { terms: &cancelling },
/// )?;
/// let gt_secret = capability.encode_pairing_product(
///     EncodePairingProductParams {
///         form_descriptor: PairingCurveIdentifier::Bn254.ephemeral_target_group_secret_form(),
///     },
///     PairingProductPayload { terms: &generator_pair },
/// )?;
///
/// // Assert
/// assert_eq!(declaration.curve(), PairingCurveIdentifier::Bn254);
/// assert_eq!(declaration.verifier_form(), PairingVerifierFormIdentifier::G1ArithmeticOnly);
/// assert_eq!(declaration.target_group_encoding(), TargetGroupEncodingIdentifier::Bn254Eip197);
/// assert_eq!(declaration.scalar_modulus_be(), BN254_SCALAR_MODULUS_BE);
/// assert!(is_one);
/// assert_eq!(gt_secret.expose_secret_bytes().len(), BN254_TARGET_GROUP_BYTES);
/// Ok::<(), PairingCapabilityError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bn254Halo2CurvesPairing {
    pub(super) declaration: PairingCapabilityDeclaration,
}

/// Owned opaque `BN254` prime-field `Fr` scalar with redacted `Debug`, constant-time equality, and zeroize-on-drop limb scrubbing.
///
/// # Examples
///
/// ```
/// // Covers: CR-10, BRANCH-SCALAR-DEBUG-REDACTED, BRANCH-SCALAR-CT-EQ-MATCH, BRANCH-SCALAR-CT-EQ-MISMATCH, BRANCH-DECODE-SCALAR-VALID
/// // Contract: Bn254Halo2CurvesScalar formats as redacted Debug text and compares residues in constant time via ConstantTimeEq and PartialEq.
/// // Arrange: two decoded scalars holding 0xdeadbeef and one scalar holding 1 mod r.
/// // Act: format Debug text and evaluate ct_eq and PartialEq across matching and distinct scalars.
/// // Assert: Debug equals "Bn254Halo2CurvesScalar([REDACTED])", matching scalars yield 1_u8/true, and distinct scalars yield 0_u8/false.
/// use pairing_capability::bn254_halo2curves::{
///     Bn254Halo2CurvesPairing, Bn254Halo2CurvesPairingConstructorParams,
/// };
/// use pairing_capability::pairing_trait::{
///     DecodeScalarParams, DecodeScalarPayload, IPairingCapability, PairingCapabilityError,
///     SCALAR_CANONICAL_BYTES, ScalarConstantParams, ScalarConstantPayload, ScalarZeroPolicy,
/// };
/// use subtle::ConstantTimeEq;
///
/// // Arrange
/// let capability = Bn254Halo2CurvesPairing::try_new(Bn254Halo2CurvesPairingConstructorParams)?;
/// let mut raw = [0_u8; SCALAR_CANONICAL_BYTES];
/// raw[28..32].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
/// let first = capability.decode_scalar(
///     DecodeScalarParams { zero_policy: ScalarZeroPolicy::Reject },
///     DecodeScalarPayload { bytes: &raw },
/// )?;
/// let second = capability.decode_scalar(
///     DecodeScalarParams { zero_policy: ScalarZeroPolicy::Reject },
///     DecodeScalarPayload { bytes: &raw },
/// )?;
/// let one = capability.scalar_one(ScalarConstantParams, ScalarConstantPayload);
///
/// // Act
/// let debug_text = format!("{first:?}");
/// let match_choice = first.ct_eq(&second).unwrap_u8();
/// let mismatch_choice = first.ct_eq(&one).unwrap_u8();
///
/// // Assert
/// assert_eq!(debug_text, "Bn254Halo2CurvesScalar([REDACTED])");
/// assert_eq!(match_choice, 1_u8);
/// assert_eq!(first, second);
/// assert_eq!(mismatch_choice, 0_u8);
/// assert_ne!(first, one);
/// Ok::<(), PairingCapabilityError>(())
/// ```
#[derive(Clone)]
pub struct Bn254Halo2CurvesScalar {
    pub(super) value: Fr,
}

/// Owned opaque `BN254` `G1` element on `E(Fp): y^2 = x^3 + 3` in the prime-order `r`-torsion subgroup (including identity `O`).
///
/// # Examples
///
/// ```
/// // Covers: CR-10, BRANCH-SOURCE-GROUP-ELEMENT-EQUALITY-AND-DEBUG, BRANCH-ENCODE-POINT-EVM-PRECOMPILE, BRANCH-ENCODE-POINT-COMPRESSED
/// // Contract: Bn254Halo2CurvesG1Element compares equal across projective representations, keeps vendor types private in Debug, and encodes to 64-byte EvmPrecompile and 32-byte Compressed layouts.
/// // Arrange: BN254 G1 generator doubled via g1_add and multiplied by 2 via g1_mul.
/// // Act: compare doubled and scalar-multiplied points, format Debug, and serialize in both formats.
/// // Assert: both points compare equal, Debug omits vendor path "halo2curves", EvmPrecompile is 64 bytes, and Compressed is 32 bytes.
/// use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;
/// use pairing_capability::bn254_halo2curves::{
///     Bn254Halo2CurvesPairing, Bn254Halo2CurvesPairingConstructorParams,
/// };
/// use pairing_capability::pairing_trait::{
///     BN254_G1_COMPRESSED_BYTES, BN254_G1_EVM_BYTES, EncodePointParams, GroupBinaryParams,
///     GroupBinaryPayload, GroupConstantParams, GroupConstantPayload, GroupInspectPayload,
///     GroupScalarMulParams, GroupScalarMulPayload, IPairingCapability, PairingCapabilityError,
///     ScalarBinaryParams, ScalarBinaryPayload, ScalarConstantParams, ScalarConstantPayload,
///     SourceGroupEncodingFormat,
/// };
///
/// // Arrange
/// let capability = Bn254Halo2CurvesPairing::try_new(Bn254Halo2CurvesPairingConstructorParams)?;
/// let g1 = capability.g1_generator(GroupConstantParams, GroupConstantPayload);
/// let one = capability.scalar_one(ScalarConstantParams, ScalarConstantPayload);
/// let two = capability.scalar_add(ScalarBinaryParams, ScalarBinaryPayload { lhs: &one, rhs: &one });
///
/// // Act
/// let doubled = capability.g1_add(GroupBinaryParams, GroupBinaryPayload { lhs: &g1, rhs: &g1 });
/// let scaled = capability.g1_mul(
///     GroupScalarMulParams,
///     GroupScalarMulPayload { element: &g1, scalar: &two },
/// );
/// let debug_text = format!("{doubled:?}");
/// let evm_bytes = capability.encode_g1(
///     EncodePointParams { format: SourceGroupEncodingFormat::EvmPrecompile },
///     GroupInspectPayload { element: &doubled },
/// );
/// let compressed_bytes = capability.encode_g1(
///     EncodePointParams { format: SourceGroupEncodingFormat::Compressed },
///     GroupInspectPayload { element: &doubled },
/// );
///
/// // Assert
/// assert_eq!(doubled, scaled);
/// assert!(!debug_text.to_ascii_lowercase().contains("halo2curves::"));
/// assert_eq!(evm_bytes.bytes.len(), BN254_G1_EVM_BYTES);
/// assert_eq!(evm_bytes.bytes.len(), 2 * EVM_ABI_WORD_BYTES);
/// assert_eq!(compressed_bytes.bytes.len(), BN254_G1_COMPRESSED_BYTES);
/// Ok::<(), PairingCapabilityError>(())
/// ```
#[derive(Clone)]
pub struct Bn254Halo2CurvesG1Element {
    pub(super) point: G1,
}

/// Owned opaque `BN254` `G2` element on the `EIP-197` sextic D-type twist `E'(Fp2): y^2 = x^3 + 3 / (u + 9)` in the prime-order `r`-torsion subgroup (including identity `O`).
#[derive(Clone)]
pub struct Bn254Halo2CurvesG2Element {
    pub(super) point: G2,
}
