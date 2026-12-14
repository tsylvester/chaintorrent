//! Named parameter, payload, term, value, and return types and generic [`IPairingCapability`] trait for [`super`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};

use super::interface::{
    IdentityPointPolicy, PairingCapabilityDeclaration, PairingCapabilityError,
    SCALAR_CANONICAL_BYTES, ScalarZeroPolicy, SourceGroupEncodingFormat,
};

/// Control parameters for [`IPairingCapability::declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeclarationParams;

/// Runtime payload for [`IPairingCapability::declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeclarationPayload;

/// Control parameters for [`IPairingCapability::scalar_zero`] and [`IPairingCapability::scalar_one`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ScalarConstantParams;

/// Runtime payload for [`IPairingCapability::scalar_zero`] and [`IPairingCapability::scalar_one`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ScalarConstantPayload;

/// Control parameters for [`IPairingCapability::scalar_is_zero`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ScalarInspectParams;

/// Borrowed scalar payload for scalar inspection and encoding operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ScalarInspectPayload<'a, S> {
    /// Borrowed scalar field element in `Fr`.
    pub scalar: &'a S,
}

/// Control parameters for [`IPairingCapability::scalar_neg`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ScalarUnaryParams;

/// Borrowed scalar operand payload for unary scalar arithmetic and inversion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ScalarUnaryPayload<'a, S> {
    /// Borrowed scalar operand in `Fr`.
    pub scalar: &'a S,
}

/// Control parameters for [`IPairingCapability::scalar_add`], [`IPairingCapability::scalar_sub`], and [`IPairingCapability::scalar_mul`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ScalarBinaryParams;

/// Borrowed scalar operand pair for binary `Fr` ring operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ScalarBinaryPayload<'a, S> {
    /// Left-hand scalar operand in `Fr`.
    pub lhs: &'a S,
    /// Right-hand scalar operand in `Fr`.
    pub rhs: &'a S,
}

/// Control parameters for [`IPairingCapability::scalar_invert`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ScalarInvertParams;

/// Named two-arm outcome returning a prime-field scalar element or [`PairingCapabilityError`].
pub type ScalarValueReturn<S> = Result<S, PairingCapabilityError>;

/// Control parameters for [`IPairingCapability::decode_scalar`] and [`IPairingCapability::decode_secret_scalar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeScalarParams {
    /// Zero-scalar admission policy (`Allow` or `Reject`).
    pub zero_policy: ScalarZeroPolicy,
}

/// Borrowed canonical `32`-byte big-endian scalar input payload for [`IPairingCapability::decode_scalar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeScalarPayload<'a> {
    /// Untrusted big-endian scalar byte slice (`SCALAR_CANONICAL_BYTES`).
    pub bytes: &'a [u8],
}

/// Borrowed [`SecretWrapper`] scalar input payload for [`IPairingCapability::decode_secret_scalar`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct DecodeSecretScalarPayload<'a> {
    /// Borrowed secret wrapper exposing `32` canonical big-endian scalar bytes in place.
    pub secret: &'a SecretWrapper,
}

/// Control parameters for [`IPairingCapability::reduce_wide_scalar`] and [`IPairingCapability::reduce_secret_wide_scalar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReduceWideScalarParams {
    /// Post-reduction zero-scalar admission policy (`Allow` or `Reject`).
    pub zero_policy: ScalarZeroPolicy,
}

/// Borrowed `64`-byte big-endian wide-reduction input payload for [`IPairingCapability::reduce_wide_scalar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReduceWideScalarPayload<'a> {
    /// Big-endian `64`-byte (`WIDE_SCALAR_REDUCTION_BYTES`) integer reduced modulo `r`.
    pub wide_bytes: &'a [u8],
}

/// Borrowed [`SecretWrapper`] `64`-byte wide-reduction input payload for [`IPairingCapability::reduce_secret_wide_scalar`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ReduceSecretWideScalarPayload<'a> {
    /// Borrowed secret wrapper exposing `64` big-endian wide-scalar bytes in place.
    pub secret: &'a SecretWrapper,
}

/// Control parameters for [`IPairingCapability::encode_scalar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EncodeScalarParams;

/// Canonical `32`-byte big-endian scalar encoding in `[0, r - 1]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EncodedScalar {
    /// Canonical `32`-byte big-endian scalar representation.
    pub bytes: [u8; SCALAR_CANONICAL_BYTES],
}

/// Control parameters for [`IPairingCapability::encode_secret_scalar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EncodeSecretScalarParams {
    /// Closed secret form descriptor governing the emitted [`SecretWrapper`].
    pub form_descriptor: SecretFormDescriptor,
}

/// Named two-arm outcome returning a zeroize-on-drop [`SecretWrapper`] or [`PairingCapabilityError`].
pub type SecretMaterialReturn = Result<SecretWrapper, PairingCapabilityError>;

/// Control parameters for `g1_identity`, `g2_identity`, `g1_generator`, and `g2_generator`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GroupConstantParams;

/// Runtime payload for `g1_identity`, `g2_identity`, `g1_generator`, and `g2_generator`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GroupConstantPayload;

/// Control parameters for `g1_is_identity` and `g2_is_identity`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GroupInspectParams;

/// Borrowed source-group element payload for group inspection and point serialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GroupInspectPayload<'a, G> {
    /// Borrowed prime-subgroup source-group element (`G1` or `G2`).
    pub element: &'a G,
}

/// Control parameters for `g1_neg` and `g2_neg`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GroupUnaryParams;

/// Borrowed source-group operand payload for unary negation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GroupUnaryPayload<'a, G> {
    /// Borrowed prime-subgroup source-group operand (`G1` or `G2`).
    pub element: &'a G,
}

/// Control parameters for `g1_add` and `g2_add`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GroupBinaryParams;

/// Borrowed source-group operand pair for binary group addition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GroupBinaryPayload<'a, G> {
    /// Left-hand prime-subgroup operand.
    pub lhs: &'a G,
    /// Right-hand prime-subgroup operand.
    pub rhs: &'a G,
}

/// Control parameters for `g1_mul` and `g2_mul`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GroupScalarMulParams;

/// Borrowed `(element, scalar)` operands for constant-time source-group scalar multiplication.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GroupScalarMulPayload<'a, G, S> {
    /// Borrowed prime-subgroup base element.
    pub element: &'a G,
    /// Borrowed scalar multiplier in `Fr`.
    pub scalar: &'a S,
}

/// Control parameters for `g1_msm` and `g2_msm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GroupMsmParams;

/// Owned `(base, scalar)` multi-scalar multiplication term `[scalar] base`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MsmTerm<G, S> {
    /// Prime-subgroup base element (`G1` or `G2`).
    pub base: G,
    /// Prime-field scalar multiplier in `Fr`.
    pub scalar: S,
}

/// Borrowed bounded slice (`1..=MAX_MSM_TERMS`) of [`MsmTerm`] entries for `g1_msm` and `g2_msm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupMsmPayload<'a, G, S> {
    /// Bounded slice of `(base, scalar)` terms to accumulate.
    pub terms: &'a [MsmTerm<G, S>],
}

/// Named two-arm outcome returning a prime-subgroup source-group element or [`PairingCapabilityError`].
pub type GroupValueReturn<G> = Result<G, PairingCapabilityError>;

/// Control parameters for `check_g1_subgroup` and `check_g2_subgroup`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CheckSubgroupParams {
    /// Expected wire encoding format of the untrusted point slice.
    pub format: SourceGroupEncodingFormat,
}

/// Borrowed untrusted encoded point slice for subgroup verification and point decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EncodedPointPayload<'a> {
    /// Untrusted wire byte slice encoding a `G1` or `G2` point.
    pub bytes: &'a [u8],
}

/// Subgroup-membership classification for a valid on-curve (`G1`) or on-twist (`G2`) point.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CheckSubgroupSuccessReturn {
    /// `true` iff the valid curve or twist point lies in the prime-order `r`-torsion subgroup (`[r]P == O`).
    pub in_prime_subgroup: bool,
}

/// Named two-arm outcome of `check_g1_subgroup` and `check_g2_subgroup`.
pub type CheckSubgroupReturn = Result<CheckSubgroupSuccessReturn, PairingCapabilityError>;

/// Control parameters for `decode_g1` and `decode_g2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodePointParams {
    /// Expected wire encoding format (`EvmPrecompile` or `Compressed`).
    pub format: SourceGroupEncodingFormat,
    /// Identity-point admission policy (`Allow` or `Reject`).
    pub identity_policy: IdentityPointPolicy,
}

/// Control parameters for `encode_g1` and `encode_g2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EncodePointParams {
    /// Target deterministic wire encoding format (`EvmPrecompile` or `Compressed`).
    pub format: SourceGroupEncodingFormat,
}

/// Deterministic serialized `G1` or `G2` wire representation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EncodedPoint {
    /// Canonical wire bytes for the selected curve, group, and [`SourceGroupEncodingFormat`].
    pub bytes: Vec<u8>,
}

/// Control parameters for [`IPairingCapability::pairing_product_is_one`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PairingProductParams;

/// Owned `(g1, g2)` bilinear pairing pair `e(g1, g2)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingTerm<G1, G2> {
    /// First-group (`G1`) prime-subgroup operand.
    pub g1: G1,
    /// Second-group (`G2`) prime-subgroup operand.
    pub g2: G2,
}

/// Borrowed bounded slice (`1..=MAX_PAIRING_PRODUCT_PAIRS`) of [`PairingTerm`] pairs for pairing-product evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairingProductPayload<'a, G1, G2> {
    /// Bounded slice of `(G1, G2)` pairs whose pairing product `\prod_i e(g1_i, g2_i)` is evaluated.
    pub terms: &'a [PairingTerm<G1, G2>],
}

/// Named two-arm boolean outcome of [`IPairingCapability::pairing_product_is_one`].
pub type PairingProductCheckReturn = Result<bool, PairingCapabilityError>;

/// Control parameters for [`IPairingCapability::encode_pairing_product`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EncodePairingProductParams {
    /// Closed secret form descriptor governing the emitted target-group [`SecretWrapper`].
    pub form_descriptor: SecretFormDescriptor,
}

/// Generic Type-3 prime-order bilinear-pairing algebraic capability `e: G1 x G2 -> GT`.
pub trait IPairingCapability: Send + Sync + 'static {
    /// Prime-field scalar `Fr` element with limb-redacting `Debug`, constant-time equality, and zeroization.
    type Scalar: Clone
        + std::fmt::Debug
        + PartialEq
        + Eq
        + subtle::ConstantTimeEq
        + zeroize::Zeroize
        + Send
        + Sync
        + 'static;

    /// Base-field prime-order `r`-torsion subgroup element in `G1` (including identity `O`).
    type G1Element: Clone + std::fmt::Debug + PartialEq + Eq + Send + Sync + 'static;

    /// Sextic-twist prime-order `r`-torsion subgroup element in `G2` (including identity `O`).
    type G2Element: Clone + std::fmt::Debug + PartialEq + Eq + Send + Sync + 'static;

    /// Returns the validated [`PairingCapabilityDeclaration`] describing this curve backend.
    fn declaration(
        &self,
        params: DeclarationParams,
        payload: DeclarationPayload,
    ) -> PairingCapabilityDeclaration;

    /// Returns the additive identity `0 mod r` in `Fr`.
    fn scalar_zero(
        &self,
        params: ScalarConstantParams,
        payload: ScalarConstantPayload,
    ) -> Self::Scalar;

    /// Returns the multiplicative identity `1 mod r` in `Fr`.
    fn scalar_one(
        &self,
        params: ScalarConstantParams,
        payload: ScalarConstantPayload,
    ) -> Self::Scalar;

    /// Evaluates `payload.scalar == 0 mod r` in constant time.
    fn scalar_is_zero(
        &self,
        params: ScalarInspectParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> bool;

    /// Computes `-payload.scalar mod r` in `Fr`.
    fn scalar_neg(
        &self,
        params: ScalarUnaryParams,
        payload: ScalarUnaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar;

    /// Computes `(payload.lhs + payload.rhs) mod r` in `Fr`.
    fn scalar_add(
        &self,
        params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar;

    /// Computes `(payload.lhs - payload.rhs) mod r` in `Fr`.
    fn scalar_sub(
        &self,
        params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar;

    /// Computes `(payload.lhs * payload.rhs) mod r` in `Fr`.
    fn scalar_mul(
        &self,
        params: ScalarBinaryParams,
        payload: ScalarBinaryPayload<'_, Self::Scalar>,
    ) -> Self::Scalar;

    /// Computes `payload.scalar^{-1} mod r`, refusing `0 mod r` with [`PairingCapabilityError::ZeroScalarDisallowed`].
    fn scalar_invert(
        &self,
        params: ScalarInvertParams,
        payload: ScalarUnaryPayload<'_, Self::Scalar>,
    ) -> ScalarValueReturn<Self::Scalar>;

    /// Decodes a canonical `32`-byte big-endian scalar `< r` subject to `params.zero_policy`.
    fn decode_scalar(
        &self,
        params: DecodeScalarParams,
        payload: DecodeScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar>;

    /// Decodes a canonical `32`-byte big-endian scalar `< r` from `payload.secret` in place subject to `params.zero_policy`.
    fn decode_secret_scalar(
        &self,
        params: DecodeScalarParams,
        payload: DecodeSecretScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar>;

    /// Reduces a `64`-byte big-endian integer modulo `r` subject to `params.zero_policy`.
    fn reduce_wide_scalar(
        &self,
        params: ReduceWideScalarParams,
        payload: ReduceWideScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar>;

    /// Reduces a `64`-byte big-endian integer borrowed from `payload.secret` modulo `r` subject to `params.zero_policy`.
    fn reduce_secret_wide_scalar(
        &self,
        params: ReduceWideScalarParams,
        payload: ReduceSecretWideScalarPayload<'_>,
    ) -> ScalarValueReturn<Self::Scalar>;

    /// Serializes `payload.scalar` into its canonical `32`-byte big-endian representation in `[0, r - 1]`.
    fn encode_scalar(
        &self,
        params: EncodeScalarParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> EncodedScalar;

    /// Serializes `payload.scalar` into canonical `32`-byte big-endian zeroize-on-drop [`SecretWrapper`] custody.
    fn encode_secret_scalar(
        &self,
        params: EncodeSecretScalarParams,
        payload: ScalarInspectPayload<'_, Self::Scalar>,
    ) -> SecretMaterialReturn;

    /// Returns the group identity `O` of `G1`.
    fn g1_identity(
        &self,
        params: GroupConstantParams,
        payload: GroupConstantPayload,
    ) -> Self::G1Element;

    /// Returns the group identity `O` of `G2`.
    fn g2_identity(
        &self,
        params: GroupConstantParams,
        payload: GroupConstantPayload,
    ) -> Self::G2Element;

    /// Returns the canonical prime-order generator of `G1`.
    fn g1_generator(
        &self,
        params: GroupConstantParams,
        payload: GroupConstantPayload,
    ) -> Self::G1Element;

    /// Returns the canonical prime-order generator of `G2`.
    fn g2_generator(
        &self,
        params: GroupConstantParams,
        payload: GroupConstantPayload,
    ) -> Self::G2Element;

    /// Returns `true` iff `payload.element` is the `G1` identity `O`.
    fn g1_is_identity(
        &self,
        params: GroupInspectParams,
        payload: GroupInspectPayload<'_, Self::G1Element>,
    ) -> bool;

    /// Returns `true` iff `payload.element` is the `G2` identity `O`.
    fn g2_is_identity(
        &self,
        params: GroupInspectParams,
        payload: GroupInspectPayload<'_, Self::G2Element>,
    ) -> bool;

    /// Computes `-payload.element` in `G1`.
    fn g1_neg(
        &self,
        params: GroupUnaryParams,
        payload: GroupUnaryPayload<'_, Self::G1Element>,
    ) -> Self::G1Element;

    /// Computes `-payload.element` in `G2`.
    fn g2_neg(
        &self,
        params: GroupUnaryParams,
        payload: GroupUnaryPayload<'_, Self::G2Element>,
    ) -> Self::G2Element;

    /// Computes `payload.lhs + payload.rhs` in `G1`.
    fn g1_add(
        &self,
        params: GroupBinaryParams,
        payload: GroupBinaryPayload<'_, Self::G1Element>,
    ) -> Self::G1Element;

    /// Computes `payload.lhs + payload.rhs` in `G2`.
    fn g2_add(
        &self,
        params: GroupBinaryParams,
        payload: GroupBinaryPayload<'_, Self::G2Element>,
    ) -> Self::G2Element;

    /// Computes `[payload.scalar] payload.element` in `G1`.
    fn g1_mul(
        &self,
        params: GroupScalarMulParams,
        payload: GroupScalarMulPayload<'_, Self::G1Element, Self::Scalar>,
    ) -> Self::G1Element;

    /// Computes `[payload.scalar] payload.element` in `G2`.
    fn g2_mul(
        &self,
        params: GroupScalarMulParams,
        payload: GroupScalarMulPayload<'_, Self::G2Element, Self::Scalar>,
    ) -> Self::G2Element;

    /// Evaluates `\sum_i [terms[i].scalar] terms[i].base` in `G1` over `1..=MAX_MSM_TERMS` terms.
    fn g1_msm(
        &self,
        params: GroupMsmParams,
        payload: GroupMsmPayload<'_, Self::G1Element, Self::Scalar>,
    ) -> GroupValueReturn<Self::G1Element>;

    /// Evaluates `\sum_i [terms[i].scalar] terms[i].base` in `G2` over `1..=MAX_MSM_TERMS` terms.
    fn g2_msm(
        &self,
        params: GroupMsmParams,
        payload: GroupMsmPayload<'_, Self::G2Element, Self::Scalar>,
    ) -> GroupValueReturn<Self::G2Element>;

    /// Verifies curve framing, locus, and prime-order `r`-torsion subgroup membership of an untrusted `G1` encoding.
    fn check_g1_subgroup(
        &self,
        params: CheckSubgroupParams,
        payload: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn;

    /// Verifies twist framing, locus, and prime-order `r`-torsion subgroup membership of an untrusted `G2` encoding.
    fn check_g2_subgroup(
        &self,
        params: CheckSubgroupParams,
        payload: EncodedPointPayload<'_>,
    ) -> CheckSubgroupReturn;

    /// Decodes and subgroup-verifies a `G1` point under `params.format` and `params.identity_policy`.
    fn decode_g1(
        &self,
        params: DecodePointParams,
        payload: EncodedPointPayload<'_>,
    ) -> GroupValueReturn<Self::G1Element>;

    /// Decodes and subgroup-verifies a `G2` point under `params.format` and `params.identity_policy`.
    fn decode_g2(
        &self,
        params: DecodePointParams,
        payload: EncodedPointPayload<'_>,
    ) -> GroupValueReturn<Self::G2Element>;

    /// Deterministically serializes `payload.element` in `G1` under `params.format`.
    fn encode_g1(
        &self,
        params: EncodePointParams,
        payload: GroupInspectPayload<'_, Self::G1Element>,
    ) -> EncodedPoint;

    /// Deterministically serializes `payload.element` in `G2` under `params.format`.
    fn encode_g2(
        &self,
        params: EncodePointParams,
        payload: GroupInspectPayload<'_, Self::G2Element>,
    ) -> EncodedPoint;

    /// Evaluates whether `\prod_i e(terms[i].g1, terms[i].g2) == 1_{GT}` over `1..=MAX_PAIRING_PRODUCT_PAIRS` pairs.
    fn pairing_product_is_one(
        &self,
        params: PairingProductParams,
        payload: PairingProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> PairingProductCheckReturn;

    /// Evaluates `\prod_i e(terms[i].g1, terms[i].g2)` raised to exact `(p^12 - 1) / r` into zeroize-on-drop [`SecretWrapper`] custody.
    fn encode_pairing_product(
        &self,
        params: EncodePairingProductParams,
        payload: PairingProductPayload<'_, Self::G1Element, Self::G2Element>,
    ) -> SecretMaterialReturn;
}
