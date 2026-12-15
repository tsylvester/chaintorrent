//! Owned constructor parameters, capability adapter, and opaque prime-order `Fr`, `G1`, and `G2` value types for [`super`].

use crate::pairing_trait::{PairingCapabilityDeclaration, PairingCapabilityError};

/// Typed fieldless constructor parameters for [`Bn254ArkworksPairingCapability::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bn254ArkworksPairingCapabilityConstructorParams;

/// Named two-arm constructor outcome of [`Bn254ArkworksPairingCapability::try_new`].
pub type Bn254ArkworksPairingCapabilityReturn =
    Result<Bn254ArkworksPairingCapability, PairingCapabilityError>;

/// Pure-Rust `BN254` (`alt_bn128`, `EIP-196` / `EIP-197`) bilinear-pairing algebraic capability backed by `ark-bn254`.
///
/// # Examples
///
/// ```
/// // Covers: CR-10, E93, BRANCH-CONSTRUCT-CAPABILITY, BRANCH-CAPABILITY-DECLARATION, BRANCH-PAIRING-PRODUCT-IS-ONE-TRUE, BRANCH-ENCODE-PAIRING-PRODUCT-EXACT-VALID
/// // Contract: Bn254ArkworksPairingCapability::try_new constructs a BN254 capability reporting EIP-197 declaration parameters, cancelling inverse pairing pairs to 1_GT, and encoding exact 384-byte target-group elements into SecretWrapper custody.
/// // Arrange: constructor params, declaration params/payload, group constant/unary params, and pairing product params/form descriptor.
/// // Act: construct Bn254ArkworksPairingCapability, inspect declaration, evaluate pairing_product_is_one on cancelling pairs, and encode_pairing_product on the generator pair.
/// // Assert: declaration reports Bn254/G1ArithmeticOnly/Bn254Eip197/BN254_SCALAR_MODULUS_BE, cancelling product returns true, and encoded target-group wrapper holds 384 bytes under EphemeralPairingSecret.
/// use pairing_capability::bn254_arkworks::{
///     Bn254ArkworksPairingCapability, Bn254ArkworksPairingCapabilityConstructorParams,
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
/// let ctor_params = Bn254ArkworksPairingCapabilityConstructorParams;
/// let gt_form = PairingCurveIdentifier::Bn254.ephemeral_target_group_secret_form();
///
/// // Act
/// let capability = Bn254ArkworksPairingCapability::try_new(ctor_params)?;
/// let declaration = capability.declaration(DeclarationParams, DeclarationPayload);
/// let g1_gen = capability.g1_generator(GroupConstantParams, GroupConstantPayload);
/// let neg_g1 = capability.g1_neg(GroupUnaryParams, GroupUnaryPayload { element: &g1_gen });
/// let g2_gen = capability.g2_generator(GroupConstantParams, GroupConstantPayload);
/// let cancelling_pairs = [
///     PairingTerm { g1: g1_gen.clone(), g2: g2_gen.clone() },
///     PairingTerm { g1: neg_g1, g2: g2_gen.clone() },
/// ];
/// let generator_pair = [PairingTerm { g1: g1_gen, g2: g2_gen }];
/// let is_one = capability.pairing_product_is_one(
///     PairingProductParams,
///     PairingProductPayload { terms: &cancelling_pairs },
/// )?;
/// let encoded_gt = capability.encode_pairing_product(
///     EncodePairingProductParams { form_descriptor: gt_form },
///     PairingProductPayload { terms: &generator_pair },
/// )?;
///
/// // Assert
/// assert_eq!(declaration.curve(), PairingCurveIdentifier::Bn254);
/// assert_eq!(declaration.verifier_form(), PairingVerifierFormIdentifier::G1ArithmeticOnly);
/// assert_eq!(declaration.target_group_encoding(), TargetGroupEncodingIdentifier::Bn254Eip197);
/// assert_eq!(declaration.scalar_modulus_be(), BN254_SCALAR_MODULUS_BE);
/// assert!(is_one);
/// assert_eq!(encoded_gt.form_descriptor(), gt_form);
/// assert_eq!(encoded_gt.expose_secret_bytes().len(), BN254_TARGET_GROUP_BYTES);
/// Ok::<(), PairingCapabilityError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bn254ArkworksPairingCapability {
    pub(super) declaration: PairingCapabilityDeclaration,
    pub(super) exact_exponent_adjustment: ark_bn254::Fr,
}

/// Owned opaque `BN254` prime-field scalar in `Fr` with limb-redacting `Debug`, constant-time equality, and zeroize-on-drop limb scrubbing.
///
/// # Examples
///
/// ```
/// // Covers: CR-10, BRANCH-DECODE-SCALAR-VALID, BRANCH-SCALAR-DEBUG-REDACTED, BRANCH-SCALAR-CT-EQ-MATCH, BRANCH-ENCODE-SCALAR-PUBLIC
/// // Contract: Bn254ArkworksScalar decodes canonical 32-byte big-endian residues, formats redacted Debug text without leaking bytes, compares in constant time, and round-trips to canonical 32-byte output.
/// // Arrange: Bn254ArkworksPairingCapability and a canonical 32-byte nonzero scalar buffer ending in 0x2a.
/// // Act: decode the scalar twice, format Debug, evaluate ConstantTimeEq::ct_eq, and encode back to 32 bytes.
/// // Assert: Debug equals "Bn254ArkworksScalar([REDACTED])", ct_eq equals 1_u8, PartialEq holds, and encoded bytes equal the input buffer.
/// use pairing_capability::bn254_arkworks::{
///     Bn254ArkworksPairingCapability, Bn254ArkworksPairingCapabilityConstructorParams,
/// };
/// use pairing_capability::pairing_trait::{
///     DecodeScalarParams, DecodeScalarPayload, EncodeScalarParams, IPairingCapability,
///     PairingCapabilityError, SCALAR_CANONICAL_BYTES, ScalarInspectPayload, ScalarZeroPolicy,
/// };
/// use subtle::ConstantTimeEq;
///
/// // Arrange
/// let capability = Bn254ArkworksPairingCapability::try_new(
///     Bn254ArkworksPairingCapabilityConstructorParams,
/// )?;
/// let mut raw = [0_u8; SCALAR_CANONICAL_BYTES];
/// raw[31] = 0x2a;
/// let decode_params = DecodeScalarParams { zero_policy: ScalarZeroPolicy::Reject };
///
/// // Act
/// let first = capability.decode_scalar(decode_params, DecodeScalarPayload { bytes: &raw })?;
/// let second = capability.decode_scalar(decode_params, DecodeScalarPayload { bytes: &raw })?;
/// let debug_text = format!("{first:?}");
/// let ct_choice = first.ct_eq(&second);
/// let encoded = capability.encode_scalar(
///     EncodeScalarParams,
///     ScalarInspectPayload { scalar: &first },
/// );
///
/// // Assert
/// assert_eq!(debug_text, "Bn254ArkworksScalar([REDACTED])");
/// assert_eq!(ct_choice.unwrap_u8(), 1_u8);
/// assert_eq!(first, second);
/// assert_eq!(encoded.bytes, raw);
/// Ok::<(), PairingCapabilityError>(())
/// ```
#[derive(Clone)]
pub struct Bn254ArkworksScalar {
    pub(super) inner: ark_bn254::Fr,
}

/// Owned opaque `BN254` `G1` point on `E(Fp): y^2 = x^3 + 3` in the prime-order `r`-torsion subgroup (including identity `O`).
///
/// # Examples
///
/// ```
/// // Covers: CR-10, BRANCH-SOURCE-GROUP-CONSTANTS, BRANCH-ENCODE-POINT-EVM-PRECOMPILE, BRANCH-DECODE-POINT-VALID
/// // Contract: Bn254ArkworksG1Element encodes the EIP-196 generator (1, 2) to 64 big-endian bytes and round-trips through decode_g1.
/// // Arrange: Bn254ArkworksPairingCapability, EvmPrecompile encode params, and Reject-identity decode params.
/// // Act: obtain g1_generator, encode it in EvmPrecompile format, and decode it back via decode_g1.
/// // Assert: encoded length is 64 bytes with x = 1 and y = 2 in 32-byte big-endian words, and decoded point equals g1_generator.
/// use pairing_capability::bn254_arkworks::{
///     Bn254ArkworksPairingCapability, Bn254ArkworksPairingCapabilityConstructorParams,
/// };
/// use pairing_capability::pairing_trait::{
///     BN254_G1_EVM_BYTES, DecodePointParams, EncodePointParams, EncodedPointPayload,
///     GroupConstantParams, GroupConstantPayload, GroupInspectPayload, IPairingCapability,
///     IdentityPointPolicy, PairingCapabilityError, SourceGroupEncodingFormat,
/// };
///
/// // Arrange
/// let capability = Bn254ArkworksPairingCapability::try_new(
///     Bn254ArkworksPairingCapabilityConstructorParams,
/// )?;
/// let encode_params = EncodePointParams { format: SourceGroupEncodingFormat::EvmPrecompile };
/// let decode_params = DecodePointParams {
///     format: SourceGroupEncodingFormat::EvmPrecompile,
///     identity_policy: IdentityPointPolicy::Reject,
/// };
///
/// // Act
/// let g1_gen = capability.g1_generator(GroupConstantParams, GroupConstantPayload);
/// let encoded = capability.encode_g1(encode_params, GroupInspectPayload { element: &g1_gen });
/// let decoded = capability.decode_g1(
///     decode_params,
///     EncodedPointPayload { bytes: &encoded.bytes },
/// )?;
///
/// // Assert
/// assert_eq!(encoded.bytes.len(), BN254_G1_EVM_BYTES);
/// assert_eq!(encoded.bytes[31], 1_u8);
/// assert_eq!(encoded.bytes[63], 2_u8);
/// assert_eq!(decoded, g1_gen);
/// Ok::<(), PairingCapabilityError>(())
/// ```
#[derive(Clone)]
pub struct Bn254ArkworksG1Element {
    pub(super) inner: ark_bn254::G1Projective,
}

/// Owned opaque `BN254` `G2` point on the `EIP-197` sextic D-twist `E'(Fp2): y^2 = x^3 + 3 / (u + 9)` in the prime-order `r`-torsion subgroup (including identity `O`).
///
/// # Examples
///
/// ```
/// // Covers: CR-10, BRANCH-SOURCE-GROUP-CONSTANTS, BRANCH-ENCODE-POINT-COMPRESSED, BRANCH-DECODE-POINT-VALID
/// // Contract: Bn254ArkworksG2Element encodes the EIP-197 G2 generator to 64 compressed bytes and round-trips through subgroup-enforcing decode_g2.
/// // Arrange: Bn254ArkworksPairingCapability, Compressed encode params, and Reject-identity decode params.
/// // Act: obtain g2_generator, encode it in Compressed format, and decode it back via decode_g2.
/// // Assert: encoded length is 64 bytes and decoded point equals g2_generator.
/// use pairing_capability::bn254_arkworks::{
///     Bn254ArkworksPairingCapability, Bn254ArkworksPairingCapabilityConstructorParams,
/// };
/// use pairing_capability::pairing_trait::{
///     BN254_G2_COMPRESSED_BYTES, DecodePointParams, EncodePointParams, EncodedPointPayload,
///     GroupConstantParams, GroupConstantPayload, GroupInspectPayload, IPairingCapability,
///     IdentityPointPolicy, PairingCapabilityError, SourceGroupEncodingFormat,
/// };
///
/// // Arrange
/// let capability = Bn254ArkworksPairingCapability::try_new(
///     Bn254ArkworksPairingCapabilityConstructorParams,
/// )?;
/// let encode_params = EncodePointParams { format: SourceGroupEncodingFormat::Compressed };
/// let decode_params = DecodePointParams {
///     format: SourceGroupEncodingFormat::Compressed,
///     identity_policy: IdentityPointPolicy::Reject,
/// };
///
/// // Act
/// let g2_gen = capability.g2_generator(GroupConstantParams, GroupConstantPayload);
/// let encoded = capability.encode_g2(encode_params, GroupInspectPayload { element: &g2_gen });
/// let decoded = capability.decode_g2(
///     decode_params,
///     EncodedPointPayload { bytes: &encoded.bytes },
/// )?;
///
/// // Assert
/// assert_eq!(encoded.bytes.len(), BN254_G2_COMPRESSED_BYTES);
/// assert_eq!(decoded, g2_gen);
/// Ok::<(), PairingCapabilityError>(())
/// ```
#[derive(Clone)]
pub struct Bn254ArkworksG2Element {
    pub(super) inner: ark_bn254::G2Projective,
}
