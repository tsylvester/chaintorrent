//! Owned public constructor-parameter, capability, return-alias, and algebraic element types for [`super`].

use crate::pairing_trait::{PairingCapabilityDeclaration, PairingCapabilityError};

/// Typed constructor parameters for [`Bls12_381ArkworksCapability::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bls12_381ArkworksConstructorParams;

/// Owned `BLS12-381` (`u = -0xd201000000010000`) bilinear-pairing capability backed by private `ark-bls12-381` arithmetic.
///
/// # Examples
///
/// ```
/// // Covers: CR-10, E93, BRANCH-CAPABILITY-TRY-NEW-VALID, BRANCH-DECLARATION
/// // Contract: Bls12_381ArkworksCapability::try_new constructs a capability whose declaration reports BLS12-381 curve, BothSourceGroupsMsm verifier form, Bls12_381Cfrg target-group encoding, and BLS12_381_SCALAR_MODULUS_BE.
/// // Arrange: Bls12_381ArkworksConstructorParams, DeclarationParams, and DeclarationPayload.
/// // Act: construct Bls12_381ArkworksCapability via try_new and inspect declaration().
/// // Assert: declaration accessors equal PairingCurveIdentifier::Bls12_381, PairingVerifierFormIdentifier::BothSourceGroupsMsm, TargetGroupEncodingIdentifier::Bls12_381Cfrg, and BLS12_381_SCALAR_MODULUS_BE.
/// use pairing_capability::bls12_381_arkworks::{
///     Bls12_381ArkworksCapability, Bls12_381ArkworksConstructorParams,
/// };
/// use pairing_capability::pairing_trait::{
///     BLS12_381_SCALAR_MODULUS_BE, DeclarationParams, DeclarationPayload, IPairingCapability,
///     PairingCapabilityError, PairingCurveIdentifier, PairingVerifierFormIdentifier,
///     TargetGroupEncodingIdentifier,
/// };
///
/// // Arrange
/// let constructor_params = Bls12_381ArkworksConstructorParams;
/// let decl_params = DeclarationParams;
/// let decl_payload = DeclarationPayload;
///
/// // Act
/// let capability = Bls12_381ArkworksCapability::try_new(constructor_params)?;
/// let declaration = capability.declaration(decl_params, decl_payload);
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
/// Ok::<(), PairingCapabilityError>(())
/// ```
///
/// ```
/// // Covers: CR-10, BRANCH-PAIRING-PRODUCT-IS-ONE-TRUE, BRANCH-ENCODE-PAIRING-PRODUCT-VALID
/// // Contract: pairing_product_is_one confirms bilinear cancellation e([3]G1, [5]G2) * e(-[15]G1, G2) == 1 and encode_pairing_product emits exact 576-byte SecretWrapper target-group material.
/// // Arrange: Bls12_381ArkworksCapability, decoded scalars 3 and 5, [3]G1, [5]G2, -[15]G1, cancelling pair list, and single pair ([3]G1, [5]G2) with BLS12-381 ephemeral GT SecretFormDescriptor.
/// // Act: evaluate pairing_product_is_one on the cancelling pairs and encode_pairing_product on the single pair.
/// // Assert: pairing_product_is_one returns true and encode_pairing_product returns a SecretWrapper with 576 secret bytes matching BLS12_381_TARGET_GROUP_BYTES.
/// use pairing_capability::bls12_381_arkworks::{
///     Bls12_381ArkworksCapability, Bls12_381ArkworksConstructorParams,
/// };
/// use pairing_capability::pairing_trait::{
///     BLS12_381_TARGET_GROUP_BYTES, DecodeScalarParams, DecodeScalarPayload,
///     EncodePairingProductParams, GroupConstantParams, GroupConstantPayload,
///     GroupScalarMulParams, GroupScalarMulPayload, IPairingCapability,
///     PairingCapabilityError, PairingCurveIdentifier, PairingProductParams,
///     PairingProductPayload, PairingTerm, ScalarBinaryParams, ScalarBinaryPayload,
///     ScalarUnaryParams, ScalarUnaryPayload, ScalarZeroPolicy,
/// };
///
/// // Arrange
/// let capability = Bls12_381ArkworksCapability::try_new(Bls12_381ArkworksConstructorParams)?;
/// let mut three_bytes = [0_u8; 32];
/// three_bytes[31] = 3;
/// let mut five_bytes = [0_u8; 32];
/// five_bytes[31] = 5;
/// let three = capability.decode_scalar(
///     DecodeScalarParams { zero_policy: ScalarZeroPolicy::Reject },
///     DecodeScalarPayload { bytes: &three_bytes },
/// )?;
/// let five = capability.decode_scalar(
///     DecodeScalarParams { zero_policy: ScalarZeroPolicy::Reject },
///     DecodeScalarPayload { bytes: &five_bytes },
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
/// let cancelling_terms = [
///     PairingTerm { g1: g1_three.clone(), g2: g2_five.clone() },
///     PairingTerm { g1: g1_neg_fifteen, g2 },
/// ];
/// let single_term = [PairingTerm { g1: g1_three, g2: g2_five }];
/// let encode_params = EncodePairingProductParams {
///     form_descriptor: PairingCurveIdentifier::Bls12_381.ephemeral_target_group_secret_form(),
/// };
///
/// // Act
/// let is_one = capability.pairing_product_is_one(
///     PairingProductParams,
///     PairingProductPayload { terms: &cancelling_terms },
/// )?;
/// let encoded_gt = capability.encode_pairing_product(
///     encode_params,
///     PairingProductPayload { terms: &single_term },
/// )?;
///
/// // Assert
/// assert!(is_one);
/// assert_eq!(encoded_gt.expose_secret_bytes().len(), BLS12_381_TARGET_GROUP_BYTES);
/// Ok::<(), PairingCapabilityError>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Bls12_381ArkworksCapability {
    pub(super) declaration: PairingCapabilityDeclaration,
    pub(super) exact_exponent_inverse: ark_bls12_381::Fr,
}

/// Named two-arm outcome of [`Bls12_381ArkworksCapability::try_new`].
pub type Bls12_381ArkworksCapabilityReturn =
    Result<Bls12_381ArkworksCapability, PairingCapabilityError>;

/// Owned prime-field scalar element in `BLS12-381` `Fr` (`r = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001`) with limb-redacting `Debug`, constant-time equality, and zeroize-on-drop cleanup.
///
/// # Examples
///
/// ```
/// // Covers: CR-10, BRANCH-SCALAR-DEBUG-REDACTED, BRANCH-SCALAR-CT-EQ-MATCH, BRANCH-SCALAR-CT-EQ-MISMATCH, BRANCH-SCALAR-ZEROIZE-AND-DROP
/// // Contract: Bls12_381ArkworksScalar redacts field limbs in Debug, compares residues in constant time via ConstantTimeEq, and scrubs nonzero state to 0 on Zeroize::zeroize.
/// // Arrange: Bls12_381ArkworksCapability, two equal nonzero scalars (seed 9), one distinct nonzero scalar (seed 13), and scalar_zero.
/// // Act: format the scalar with Debug, evaluate ct_eq on equal and distinct pairs, and zeroize a mutable nonzero scalar.
/// // Assert: Debug text equals "Bls12_381ArkworksScalar([REDACTED])", ct_eq returns 1_u8 for equal scalars and 0_u8 for distinct scalars, and the zeroized scalar equals scalar_zero.
/// use pairing_capability::bls12_381_arkworks::{
///     Bls12_381ArkworksCapability, Bls12_381ArkworksConstructorParams,
/// };
/// use pairing_capability::pairing_trait::{
///     DecodeScalarParams, DecodeScalarPayload, IPairingCapability, PairingCapabilityError,
///     ScalarConstantParams, ScalarConstantPayload, ScalarZeroPolicy,
/// };
/// use subtle::ConstantTimeEq;
/// use zeroize::Zeroize;
///
/// // Arrange
/// let capability = Bls12_381ArkworksCapability::try_new(Bls12_381ArkworksConstructorParams)?;
/// let mut nine_bytes = [0_u8; 32];
/// nine_bytes[31] = 9;
/// let mut thirteen_bytes = [0_u8; 32];
/// thirteen_bytes[31] = 13;
/// let mut first = capability.decode_scalar(
///     DecodeScalarParams { zero_policy: ScalarZeroPolicy::Reject },
///     DecodeScalarPayload { bytes: &nine_bytes },
/// )?;
/// let second = capability.decode_scalar(
///     DecodeScalarParams { zero_policy: ScalarZeroPolicy::Reject },
///     DecodeScalarPayload { bytes: &nine_bytes },
/// )?;
/// let other = capability.decode_scalar(
///     DecodeScalarParams { zero_policy: ScalarZeroPolicy::Reject },
///     DecodeScalarPayload { bytes: &thirteen_bytes },
/// )?;
/// let zero = capability.scalar_zero(ScalarConstantParams, ScalarConstantPayload);
///
/// // Act
/// let debug_text = format!("{first:?}");
/// let equal_choice = first.ct_eq(&second).unwrap_u8();
/// let unequal_choice = first.ct_eq(&other).unwrap_u8();
/// first.zeroize();
///
/// // Assert
/// assert_eq!(debug_text, "Bls12_381ArkworksScalar([REDACTED])");
/// assert_eq!(equal_choice, 1_u8);
/// assert_eq!(unequal_choice, 0_u8);
/// assert_eq!(first, zero);
/// Ok::<(), PairingCapabilityError>(())
/// ```
#[derive(Clone)]
pub struct Bls12_381ArkworksScalar {
    pub(super) inner: ark_bls12_381::Fr,
}

/// Owned prime-order `r`-torsion base-field curve element in `BLS12-381` `G1` (`E(Fp): y^2 = x^3 + 4`, including identity `O`).
///
/// # Examples
///
/// ```
/// // Covers: CR-10, BRANCH-ENCODE-POINT-COMPRESSED, BRANCH-DECODE-POINT-VALID
/// // Contract: encode_g1 and decode_g1 round-trip the canonical BLS12-381 G1 generator in 48-byte CFRG compressed format.
/// // Arrange: Bls12_381ArkworksCapability, g1_generator, EncodePointParams for Compressed, and DecodePointParams with IdentityPointPolicy::Reject.
/// // Act: encode g1_generator via encode_g1 and decode the 48-byte slice back via decode_g1.
/// // Assert: encoded byte length equals BLS12_381_G1_COMPRESSED_BYTES (48), compression flag 0x80 is set on byte[0], and decoded point equals g1_generator.
/// use pairing_capability::bls12_381_arkworks::{
///     Bls12_381ArkworksCapability, Bls12_381ArkworksConstructorParams,
/// };
/// use pairing_capability::pairing_trait::{
///     BLS12_381_G1_COMPRESSED_BYTES, DecodePointParams, EncodePointParams, EncodedPointPayload,
///     GroupConstantParams, GroupConstantPayload, GroupInspectPayload, IPairingCapability,
///     IdentityPointPolicy, PairingCapabilityError, SourceGroupEncodingFormat,
/// };
///
/// // Arrange
/// let capability = Bls12_381ArkworksCapability::try_new(Bls12_381ArkworksConstructorParams)?;
/// let generator = capability.g1_generator(GroupConstantParams, GroupConstantPayload);
/// let encode_params = EncodePointParams {
///     format: SourceGroupEncodingFormat::Compressed,
/// };
/// let decode_params = DecodePointParams {
///     format: SourceGroupEncodingFormat::Compressed,
///     identity_policy: IdentityPointPolicy::Reject,
/// };
///
/// // Act
/// let encoded = capability.encode_g1(
///     encode_params,
///     GroupInspectPayload { element: &generator },
/// );
/// let decoded = capability.decode_g1(
///     decode_params,
///     EncodedPointPayload { bytes: &encoded.bytes },
/// )?;
///
/// // Assert
/// assert_eq!(encoded.bytes.len(), BLS12_381_G1_COMPRESSED_BYTES);
/// assert_ne!(encoded.bytes[0] & 0x80, 0);
/// assert_eq!(decoded, generator);
/// Ok::<(), PairingCapabilityError>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Bls12_381ArkworksG1Element {
    pub(super) inner: ark_bls12_381::G1Projective,
}

/// Owned prime-order `r`-torsion sextic-twist element in `BLS12-381` `G2` (`E'(Fp2): y^2 = x^3 + 4(u + 1)`, including identity `O`).
///
/// # Examples
///
/// ```
/// // Covers: CR-10, BRANCH-ENCODE-POINT-EVM-PRECOMPILE, BRANCH-CHECK-SUBGROUP-IN-PRIME-SUBGROUP
/// // Contract: encode_g2 emits 256-byte word-aligned EIP-2537 EVM precompile bytes and check_g2_subgroup confirms prime-subgroup membership.
/// // Arrange: Bls12_381ArkworksCapability, g2_generator, EncodePointParams for EvmPrecompile, and CheckSubgroupParams for EvmPrecompile.
/// // Act: encode g2_generator via encode_g2 and verify prime-subgroup membership via check_g2_subgroup.
/// // Assert: encoded byte length equals BLS12_381_G2_EVM_BYTES (8 * EVM_ABI_WORD_BYTES) and check_g2_subgroup reports in_prime_subgroup == true.
/// use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;
/// use pairing_capability::bls12_381_arkworks::{
///     Bls12_381ArkworksCapability, Bls12_381ArkworksConstructorParams,
/// };
/// use pairing_capability::pairing_trait::{
///     BLS12_381_G2_EVM_BYTES, CheckSubgroupParams, CheckSubgroupSuccessReturn,
///     EncodePointParams, EncodedPointPayload, GroupConstantParams, GroupConstantPayload,
///     GroupInspectPayload, IPairingCapability, PairingCapabilityError,
///     SourceGroupEncodingFormat,
/// };
///
/// // Arrange
/// let capability = Bls12_381ArkworksCapability::try_new(Bls12_381ArkworksConstructorParams)?;
/// let generator = capability.g2_generator(GroupConstantParams, GroupConstantPayload);
/// let encode_params = EncodePointParams {
///     format: SourceGroupEncodingFormat::EvmPrecompile,
/// };
/// let subgroup_params = CheckSubgroupParams {
///     format: SourceGroupEncodingFormat::EvmPrecompile,
/// };
///
/// // Act
/// let encoded = capability.encode_g2(
///     encode_params,
///     GroupInspectPayload { element: &generator },
/// );
/// let subgroup = capability.check_g2_subgroup(
///     subgroup_params,
///     EncodedPointPayload { bytes: &encoded.bytes },
/// )?;
///
/// // Assert
/// assert_eq!(encoded.bytes.len(), BLS12_381_G2_EVM_BYTES);
/// assert_eq!(encoded.bytes.len(), 8 * EVM_ABI_WORD_BYTES);
/// assert_eq!(subgroup, CheckSubgroupSuccessReturn { in_prime_subgroup: true });
/// Ok::<(), PairingCapabilityError>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Bls12_381ArkworksG2Element {
    pub(super) inner: ark_bls12_381::G2Projective,
}
