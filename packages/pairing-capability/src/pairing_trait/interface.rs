//! Constants, closed typed identifiers, capability declaration, collaborator admission types, and typed error surface for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;

/// Canonical big-endian byte length of a prime-order scalar field element in `Fr` (`32`).
pub const SCALAR_CANONICAL_BYTES: usize = EVM_ABI_WORD_BYTES;

/// Big-endian input byte width for wide modular scalar reduction modulo `r` (`64`).
pub const WIDE_SCALAR_REDUCTION_BYTES: usize = EVM_ABI_WORD_BYTES.saturating_mul(2);

/// Maximum number of `(base, scalar)` terms admitted by a single `g1_msm` or `g2_msm` call (`64`).
pub const MAX_MSM_TERMS: usize = 64;

/// Maximum number of `(G1, G2)` pairs admitted by a single pairing-product call (`32`).
pub const MAX_PAIRING_PRODUCT_PAIRS: usize = 32;

/// Canonical big-endian byte width of a `BN254` base-field `Fp` coordinate (`32`).
pub const BN254_BASE_FIELD_BYTES: usize = EVM_ABI_WORD_BYTES;

/// Compressed wire byte length of a `BN254` `G1` point (`32`).
pub const BN254_G1_COMPRESSED_BYTES: usize = BN254_BASE_FIELD_BYTES;

/// Compressed wire byte length of a `BN254` `G2` point (`64`).
pub const BN254_G2_COMPRESSED_BYTES: usize = BN254_BASE_FIELD_BYTES.saturating_mul(2);

/// `EIP-196` / `EIP-197` uncompressed EVM precompile byte length of a `BN254` `G1` point (`64`).
pub const BN254_G1_EVM_BYTES: usize = EVM_ABI_WORD_BYTES.saturating_mul(2);

/// `EIP-197` uncompressed EVM precompile byte length of a `BN254` `G2` point (`128`).
pub const BN254_G2_EVM_BYTES: usize = EVM_ABI_WORD_BYTES.saturating_mul(4);

/// Exact `(p^12 - 1) / r` unpadded `12`-coefficient `Fp12` byte length of a `BN254` `GT` element (`384`).
pub const BN254_TARGET_GROUP_BYTES: usize = BN254_BASE_FIELD_BYTES.saturating_mul(12);

/// Big-endian `32`-byte prime subgroup order `r` of `BN254` (`0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001`).
pub const BN254_SCALAR_MODULUS_BE: [u8; SCALAR_CANONICAL_BYTES] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

/// Canonical unpadded big-endian byte width of a `BLS12-381` base-field `Fp` coordinate (`48`).
pub const BLS12_381_BASE_FIELD_BYTES: usize = 48;

/// `EIP-2537` left-zero-padded EVM precompile byte width of a single `BLS12-381` `Fp` coordinate slot (`64`).
pub const BLS12_381_EVM_PADDED_FIELD_BYTES: usize = EVM_ABI_WORD_BYTES.saturating_mul(2);

/// CFRG / Zcash compressed wire byte length of a `BLS12-381` `G1` point (`48`).
pub const BLS12_381_G1_COMPRESSED_BYTES: usize = BLS12_381_BASE_FIELD_BYTES;

/// CFRG / Zcash compressed wire byte length of a `BLS12-381` `G2` point (`96`).
pub const BLS12_381_G2_COMPRESSED_BYTES: usize = BLS12_381_BASE_FIELD_BYTES.saturating_mul(2);

/// `EIP-2537` uncompressed EVM precompile byte length of a `BLS12-381` `G1` point (`128`).
pub const BLS12_381_G1_EVM_BYTES: usize = EVM_ABI_WORD_BYTES.saturating_mul(4);

/// `EIP-2537` uncompressed EVM precompile byte length of a `BLS12-381` `G2` point (`256`).
pub const BLS12_381_G2_EVM_BYTES: usize = EVM_ABI_WORD_BYTES.saturating_mul(8);

/// Exact `(p^12 - 1) / r` unpadded `12`-coefficient `Fp12` byte length of a `BLS12-381` `GT` element (`576`).
pub const BLS12_381_TARGET_GROUP_BYTES: usize = BLS12_381_BASE_FIELD_BYTES.saturating_mul(12);

/// Big-endian `32`-byte prime subgroup order `r` of `BLS12-381` (`0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001`).
pub const BLS12_381_SCALAR_MODULUS_BE: [u8; SCALAR_CANONICAL_BYTES] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

/// Closed identifier domain classifying unrecognized boundary identifier text without retaining untrusted text.
///
/// # Examples
///
/// ```
/// // Covers: CR-10, BRANCH-IDENTIFIER-DOMAIN-SPELLING-AND-TAG
/// // Contract: PairingIdentifierDomain::name and tag map closed domains to canonical snake-case spellings and distinct 1..=7 tags.
/// // Arrange: PairingIdentifierDomain::Curve and PairingIdentifierDomain::IdentityPointPolicy.
/// // Act: query name() and tag() on both domain variants.
/// // Assert: Curve maps to ("curve", 1_u8) and IdentityPointPolicy maps to ("identity_point_policy", 7_u8).
/// use pairing_capability::pairing_trait::PairingIdentifierDomain;
///
/// // Arrange
/// let curve_domain = PairingIdentifierDomain::Curve;
/// let policy_domain = PairingIdentifierDomain::IdentityPointPolicy;
///
/// // Act
/// let curve_name = curve_domain.name();
/// let curve_tag = curve_domain.tag();
/// let policy_name = policy_domain.name();
/// let policy_tag = policy_domain.tag();
///
/// // Assert
/// assert_eq!(curve_name, "curve");
/// assert_eq!(curve_tag, 1_u8);
/// assert_eq!(policy_name, "identity_point_policy");
/// assert_eq!(policy_tag, 7_u8);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingIdentifierDomain {
    /// Curve identifier domain (`"curve"`, tag `1_u8`).
    Curve,
    /// Verifier-form capability identifier domain (`"verifier_form"`, tag `2_u8`).
    VerifierForm,
    /// Target-group `GT` byte-encoding identifier domain (`"target_group_encoding"`, tag `3_u8`).
    TargetGroupEncoding,
    /// Source-group wire-format identifier domain (`"source_group_encoding_format"`, tag `4_u8`).
    SourceGroupEncodingFormat,
    /// Source-group (`G1` or `G2`) identifier domain (`"group"`, tag `5_u8`).
    Group,
    /// Scalar zero-admission policy domain (`"scalar_zero_policy"`, tag `6_u8`).
    ScalarZeroPolicy,
    /// Group identity-point admission policy domain (`"identity_point_policy"`, tag `7_u8`).
    IdentityPointPolicy,
}

/// Closed identifier naming a pairing-friendly curve supported by `pairing-capability`.
///
/// # Examples
///
/// ```
/// // Covers: CR-10, BRANCH-CURVE-FROM-NAME-ADMITTED, BRANCH-CURVE-GEOMETRY-AND-SECRET-DESCRIPTORS
/// // Contract: PairingCurveIdentifier::from_name admits "bn254" and "bls12_381" and resolves deterministic geometry and SecretFormDescriptor widths.
/// // Arrange: boundary strings "bn254" and "bls12_381".
/// // Act: admit both curves via from_name and inspect EVM/compressed widths and ephemeral GT secret descriptors.
/// // Assert: Bn254 resolves to (64, 32, 128, 64, 384) and Bls12_381 resolves to (128, 48, 256, 96, 576).
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use pairing_capability::pairing_trait::{
///     PairingCapabilityError, PairingCurveIdentifier, SourceGroupEncodingFormat,
/// };
///
/// // Arrange
/// let raw_bn254 = "bn254";
/// let raw_bls = "bls12_381";
///
/// // Act
/// let bn254 = PairingCurveIdentifier::from_name(raw_bn254)?;
/// let bls = PairingCurveIdentifier::from_name(raw_bls)?;
///
/// // Assert
/// assert_eq!(bn254, PairingCurveIdentifier::Bn254);
/// assert_eq!(bn254.g1_encoded_byte_length(SourceGroupEncodingFormat::EvmPrecompile), 64);
/// assert_eq!(bn254.g1_encoded_byte_length(SourceGroupEncodingFormat::Compressed), 32);
/// assert_eq!(bn254.g2_encoded_byte_length(SourceGroupEncodingFormat::EvmPrecompile), 128);
/// assert_eq!(bn254.g2_encoded_byte_length(SourceGroupEncodingFormat::Compressed), 64);
/// assert_eq!(
///     bn254.ephemeral_target_group_secret_form(),
///     SecretFormDescriptor::EphemeralPairingSecret { declared_byte_length: 384 }
/// );
/// assert_eq!(bls, PairingCurveIdentifier::Bls12_381);
/// assert_eq!(bls.g1_encoded_byte_length(SourceGroupEncodingFormat::EvmPrecompile), 128);
/// assert_eq!(bls.g1_encoded_byte_length(SourceGroupEncodingFormat::Compressed), 48);
/// assert_eq!(bls.g2_encoded_byte_length(SourceGroupEncodingFormat::EvmPrecompile), 256);
/// assert_eq!(bls.g2_encoded_byte_length(SourceGroupEncodingFormat::Compressed), 96);
/// assert_eq!(
///     bls.ephemeral_target_group_secret_form(),
///     SecretFormDescriptor::EphemeralPairingSecret { declared_byte_length: 576 }
/// );
/// Ok::<(), PairingCapabilityError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingCurveIdentifier {
    /// `BN254` (`alt_bn128`, `EIP-196` / `EIP-197`, `"bn254"`, tag `1_u8`).
    Bn254,
    /// `BLS12-381` (`EIP-2537` / IRTF CFRG, `"bls12_381"`, tag `2_u8`).
    Bls12_381,
}

/// Named two-arm outcome of [`PairingCurveIdentifier::from_name`].
pub type PairingCurveFromNameReturn = Result<PairingCurveIdentifier, PairingCapabilityError>;

/// Closed identifier declaring whether a curve's on-chain verifier precompiles expose `G2` arithmetic or `G1` only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingVerifierFormIdentifier {
    /// `G1` arithmetic and pairing-product check without verifier `G2` arithmetic (`"g1_arithmetic_and_pairing_product"`, tag `1_u8`).
    G1ArithmeticOnly,
    /// Both `G1` and `G2` multi-scalar multiplication with pairing-product check (`"g1_and_g2_msm_with_pairing_product"`, tag `2_u8`).
    BothSourceGroupsMsm,
}

/// Named two-arm outcome of [`PairingVerifierFormIdentifier::from_name`].
pub type PairingVerifierFormFromNameReturn =
    Result<PairingVerifierFormIdentifier, PairingCapabilityError>;

/// Closed identifier specifying the canonical exact `(p^12 - 1) / r` target-group `GT` tower and byte serialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetGroupEncodingIdentifier {
    /// `BN254` `EIP-197` optimal ate pairing raised to exact `(p^12 - 1) / r` as `12` unpadded `32`-byte big-endian `Fp` coefficients (`384` bytes, `"bn254_eip197_optimal_ate_exact"`, tag `1_u8`).
    Bn254Eip197,
    /// `BLS12-381` CFRG optimal ate pairing raised to exact `(p^12 - 1) / r` as `12` unpadded `48`-byte big-endian `Fp` coefficients (`576` bytes, `"bls12_381_cfrg_optimal_ate_exact"`, tag `2_u8`).
    Bls12_381Cfrg,
}

/// Named two-arm outcome of [`TargetGroupEncodingIdentifier::from_name`].
pub type TargetGroupEncodingFromNameReturn =
    Result<TargetGroupEncodingIdentifier, PairingCapabilityError>;

/// Closed wire-format identifier for `G1` and `G2` source-group point codecs and subgroup checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourceGroupEncodingFormat {
    /// Word-aligned uncompressed EVM precompile wire layout (`EIP-196`/`EIP-197` or `EIP-2537`, `"evm_precompile"`, tag `1_u8`).
    EvmPrecompile,
    /// Flag-tagged compressed big-endian `x`-coordinate wire layout (`"compressed"`, tag `2_u8`).
    Compressed,
}

/// Named two-arm outcome of [`SourceGroupEncodingFormat::from_name`].
pub type SourceGroupEncodingFormatFromNameReturn =
    Result<SourceGroupEncodingFormat, PairingCapabilityError>;

/// Closed identifier distinguishing the first (`G1`) and second (`G2`) Type-3 pairing source groups.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingGroupIdentifier {
    /// Base-field prime-order subgroup `G1` (`"g1"`, tag `1_u8`).
    G1,
    /// Sextic-twist prime-order subgroup `G2` (`"g2"`, tag `2_u8`).
    G2,
}

/// Named two-arm outcome of [`PairingGroupIdentifier::from_name`].
pub type PairingGroupFromNameReturn = Result<PairingGroupIdentifier, PairingCapabilityError>;

/// Closed zero-admission policy for scalar decoding and wide modular scalar reduction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScalarZeroPolicy {
    /// Admits `0 mod r` alongside nonzero residues (`"allow_zero"`, tag `1_u8`).
    Allow,
    /// Refuses `0 mod r` with [`PairingCapabilityError::ZeroScalarDisallowed`] (`"require_non_zero"`, tag `2_u8`).
    Reject,
}

/// Named two-arm outcome of [`ScalarZeroPolicy::from_name`].
pub type ScalarZeroPolicyFromNameReturn = Result<ScalarZeroPolicy, PairingCapabilityError>;

/// Closed identity-point admission policy for `decode_g1` and `decode_g2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityPointPolicy {
    /// Admits the group identity `O` alongside finite prime-subgroup points (`"allow_identity"`, tag `1_u8`).
    Allow,
    /// Refuses the group identity `O` with [`PairingCapabilityError::IdentityPointDisallowed`] (`"reject_identity"`, tag `2_u8`).
    Reject,
}

/// Named two-arm outcome of [`IdentityPointPolicy::from_name`].
pub type IdentityPointPolicyFromNameReturn = Result<IdentityPointPolicy, PairingCapabilityError>;

/// Typed constructor input for [`PairingCapabilityDeclaration::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PairingCapabilityDeclarationConstructorParams {
    /// Declared pairing-friendly curve identifier.
    pub curve: PairingCurveIdentifier,
    /// Declared verifier-form source-group arithmetic capability identifier.
    pub verifier_form: PairingVerifierFormIdentifier,
    /// Declared canonical exact `(p^12 - 1) / r` target-group `GT` byte-encoding identifier.
    pub target_group_encoding: TargetGroupEncodingIdentifier,
    /// Declared `32`-byte big-endian prime subgroup order `r`.
    pub scalar_modulus_be: [u8; SCALAR_CANONICAL_BYTES],
}

/// Validated capability descriptor pairing a curve with its curve-consistent verifier form, `GT` encoding, and prime modulus.
///
/// # Examples
///
/// ```
/// // Covers: CR-10, BRANCH-DECLARATION-VALID, BRANCH-DECLARATION-INSPECT-PROPERTIES, BRANCH-ADMIT-COLLABORATOR-ACCEPTED
/// // Contract: PairingCapabilityDeclaration::try_new validates curve-consistent identifiers and admit_pairing_collaborator admits matching suite parameters.
/// // Arrange: BN254 declaration constructor parameters and matching AdmitPairingCollaboratorParams.
/// // Act: construct PairingCapabilityDeclaration via try_new and pass it to admit_pairing_collaborator.
/// // Assert: declaration accessors return BN254 properties and admit_pairing_collaborator returns Ok carrying the declaration.
/// use pairing_capability::pairing_trait::{
///     AdmitPairingCollaboratorDeps, AdmitPairingCollaboratorParams,
///     AdmitPairingCollaboratorPayload, BN254_SCALAR_MODULUS_BE,
///     PairingCapabilityDeclaration, PairingCapabilityDeclarationConstructorParams,
///     PairingCapabilityError, PairingCurveIdentifier, PairingVerifierFormIdentifier,
///     TargetGroupEncodingIdentifier, admit_pairing_collaborator,
/// };
///
/// // Arrange
/// let declaration = PairingCapabilityDeclaration::try_new(
///     PairingCapabilityDeclarationConstructorParams {
///         curve: PairingCurveIdentifier::Bn254,
///         verifier_form: PairingVerifierFormIdentifier::G1ArithmeticOnly,
///         target_group_encoding: TargetGroupEncodingIdentifier::Bn254Eip197,
///         scalar_modulus_be: BN254_SCALAR_MODULUS_BE,
///     },
/// )?;
/// let expected = AdmitPairingCollaboratorParams {
///     expected_curve: PairingCurveIdentifier::Bn254,
///     expected_verifier_form: PairingVerifierFormIdentifier::G1ArithmeticOnly,
///     expected_target_group_encoding: TargetGroupEncodingIdentifier::Bn254Eip197,
///     expected_scalar_modulus_be: BN254_SCALAR_MODULUS_BE,
/// };
///
/// // Act
/// let admitted = admit_pairing_collaborator(
///     &AdmitPairingCollaboratorDeps,
///     expected,
///     AdmitPairingCollaboratorPayload { declaration },
/// )?;
///
/// // Assert
/// assert_eq!(declaration.curve(), PairingCurveIdentifier::Bn254);
/// assert_eq!(declaration.verifier_form(), PairingVerifierFormIdentifier::G1ArithmeticOnly);
/// assert_eq!(declaration.target_group_encoding(), TargetGroupEncodingIdentifier::Bn254Eip197);
/// assert_eq!(declaration.scalar_modulus_be(), BN254_SCALAR_MODULUS_BE);
/// assert_eq!(admitted.declaration, declaration);
/// Ok::<(), PairingCapabilityError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PairingCapabilityDeclaration {
    pub(super) curve: PairingCurveIdentifier,
    pub(super) verifier_form: PairingVerifierFormIdentifier,
    pub(super) target_group_encoding: TargetGroupEncodingIdentifier,
    pub(super) scalar_modulus_be: [u8; SCALAR_CANONICAL_BYTES],
}

/// Named two-arm outcome of [`PairingCapabilityDeclaration::try_new`].
pub type PairingCapabilityDeclarationReturn =
    Result<PairingCapabilityDeclaration, PairingCapabilityError>;

/// Collaborator dependencies slot for `admit_pairing_collaborator` (stateless algebraic admission).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdmitPairingCollaboratorDeps;

/// Expected suite parameters against which `admit_pairing_collaborator` verifies a candidate [`PairingCapabilityDeclaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdmitPairingCollaboratorParams {
    /// Expected pairing curve identifier required by the consuming suite.
    pub expected_curve: PairingCurveIdentifier,
    /// Expected verifier-form capability identifier required by the consuming suite.
    pub expected_verifier_form: PairingVerifierFormIdentifier,
    /// Expected canonical target-group `GT` encoding identifier required by the consuming suite.
    pub expected_target_group_encoding: TargetGroupEncodingIdentifier,
    /// Expected `32`-byte big-endian prime subgroup order `r` required by the consuming suite.
    pub expected_scalar_modulus_be: [u8; SCALAR_CANONICAL_BYTES],
}

/// Candidate capability-declaration payload inspected by `admit_pairing_collaborator`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdmitPairingCollaboratorPayload {
    /// Candidate capability declaration returned by an `IPairingCapability` collaborator.
    pub declaration: PairingCapabilityDeclaration,
}

/// Admitted declaration outcome returned by `admit_pairing_collaborator`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdmitPairingCollaboratorSuccessReturn {
    /// Confirmed curve-consistent capability declaration matching all expected suite parameters.
    pub declaration: PairingCapabilityDeclaration,
}

/// Named two-arm outcome of `admit_pairing_collaborator`.
pub type AdmitPairingCollaboratorReturn =
    Result<AdmitPairingCollaboratorSuccessReturn, PairingCapabilityError>;

/// Four-slot standalone function type for `admit_pairing_collaborator`.
pub type AdmitPairingCollaboratorFn = fn(
    &AdmitPairingCollaboratorDeps,
    AdmitPairingCollaboratorParams,
    AdmitPairingCollaboratorPayload,
) -> AdmitPairingCollaboratorReturn;

/// Secret-free typed error returned by identifier admission, declaration construction, collaborator admission, and `IPairingCapability` operations.
///
/// # Examples
///
/// ```
/// // Covers: CR-10, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-CUSTODY-DELEGATION
/// // Contract: PairingCapabilityError::SecretWrapper renders secret-free Display text and exposes the inner SecretWrapperError via Error::source.
/// // Arrange: PairingCapabilityError::SecretWrapper wrapping SecretWrapperError::ZeroDeclaredByteLength.
/// // Act: render Display text and downcast std::error::Error::source.
/// // Assert: Display includes the secret-free wrapper message and source() downcasts to ZeroDeclaredByteLength.
/// use std::error::Error;
/// use boundary_wrappers::secret_wrapper::SecretWrapperError;
/// use pairing_capability::pairing_trait::PairingCapabilityError;
///
/// // Arrange
/// let inner = SecretWrapperError::ZeroDeclaredByteLength;
/// let error = PairingCapabilityError::SecretWrapper { source: inner };
///
/// // Act
/// let rendered = error.to_string();
/// let recovered = error
///     .source()
///     .and_then(|src| src.downcast_ref::<SecretWrapperError>())
///     .copied();
///
/// // Assert
/// assert_eq!(
///     rendered,
///     "secret wrapper custody error: secret form descriptor declared byte length must be at least 1"
/// );
/// assert_eq!(recovered, Some(SecretWrapperError::ZeroDeclaredByteLength));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PairingCapabilityError {
    /// Boundary text matched no canonical spelling in the target [`PairingIdentifierDomain`].
    UnrecognizedIdentifier {
        /// Closed identifier domain that refused the boundary text.
        domain: PairingIdentifierDomain,
    },
    /// [`PairingCapabilityDeclarationConstructorParams::verifier_form`] is incompatible with `curve`.
    VerifierFormIncompatibleWithCurve {
        /// Declared curve identifier.
        curve: PairingCurveIdentifier,
        /// Incompatible verifier-form identifier.
        verifier_form: PairingVerifierFormIdentifier,
    },
    /// [`PairingCapabilityDeclarationConstructorParams::target_group_encoding`] belongs to a curve other than `curve`.
    TargetEncodingIncompatibleWithCurve {
        /// Declared curve identifier.
        curve: PairingCurveIdentifier,
        /// Incompatible target-group encoding identifier.
        target_group_encoding: TargetGroupEncodingIdentifier,
    },
    /// [`PairingCapabilityDeclarationConstructorParams::scalar_modulus_be`] disagrees with `curve.scalar_modulus_be()`.
    ScalarModulusIncompatibleWithCurve {
        /// Declared curve identifier whose prime subgroup order was violated.
        curve: PairingCurveIdentifier,
    },
    /// Candidate collaborator curve differed from [`AdmitPairingCollaboratorParams::expected_curve`].
    CollaboratorCurveMismatch {
        /// Expected curve identifier declared by the consuming suite.
        expected: PairingCurveIdentifier,
        /// Actual curve identifier reported by the candidate collaborator.
        actual: PairingCurveIdentifier,
    },
    /// Candidate collaborator verifier form differed from [`AdmitPairingCollaboratorParams::expected_verifier_form`].
    CollaboratorVerifierFormMismatch {
        /// Expected verifier-form identifier declared by the consuming suite.
        expected: PairingVerifierFormIdentifier,
        /// Actual verifier-form identifier reported by the candidate collaborator.
        actual: PairingVerifierFormIdentifier,
    },
    /// Candidate collaborator target-group encoding differed from [`AdmitPairingCollaboratorParams::expected_target_group_encoding`].
    CollaboratorTargetEncodingMismatch {
        /// Expected target-group encoding identifier declared by the consuming suite.
        expected: TargetGroupEncodingIdentifier,
        /// Actual target-group encoding identifier reported by the candidate collaborator.
        actual: TargetGroupEncodingIdentifier,
    },
    /// Candidate collaborator `32`-byte scalar modulus differed from [`AdmitPairingCollaboratorParams::expected_scalar_modulus_be`].
    CollaboratorScalarModulusMismatch {
        /// Curve identifier of the candidate collaborator whose scalar modulus mismatched.
        curve: PairingCurveIdentifier,
    },
    /// Scalar decode or wide-reduction byte slice did not match the required canonical width (`32` or `64`).
    InvalidScalarByteLength {
        /// Required byte length ([`SCALAR_CANONICAL_BYTES`] or [`WIDE_SCALAR_REDUCTION_BYTES`]).
        expected_bytes: usize,
        /// Actual byte length supplied by the caller.
        actual_bytes: usize,
    },
    /// `32`-byte big-endian scalar input was unreduced (`>= r`) for `curve`.
    NonCanonicalScalar {
        /// Curve identifier whose scalar modulus `r` was met or exceeded.
        curve: PairingCurveIdentifier,
    },
    /// Zero scalar (`0 mod r`) was encountered where a nonzero scalar was required (`scalar_invert` or [`ScalarZeroPolicy::Reject`]).
    ZeroScalarDisallowed {
        /// Curve identifier on which the disallowed zero scalar occurred.
        curve: PairingCurveIdentifier,
    },
    /// Encoded source-group point byte slice did not match the declared width for `(curve, group, format)`.
    InvalidPointByteLength {
        /// Curve identifier governing point wire geometry.
        curve: PairingCurveIdentifier,
        /// Source group (`G1` or `G2`) being checked or decoded.
        group: PairingGroupIdentifier,
        /// Wire encoding format (`EvmPrecompile` or `Compressed`).
        format: SourceGroupEncodingFormat,
        /// Declared byte width for `(curve, group, format)`.
        expected_bytes: usize,
        /// Actual byte length supplied by the caller.
        actual_bytes: usize,
    },
    /// Encoded source-group point violated canonical compression flags or mandatory EVM zero padding.
    MalformedPointEncodingFlags {
        /// Curve identifier governing point wire flags and padding.
        curve: PairingCurveIdentifier,
        /// Source group (`G1` or `G2`) whose framing was malformed.
        group: PairingGroupIdentifier,
        /// Wire encoding format (`EvmPrecompile` or `Compressed`).
        format: SourceGroupEncodingFormat,
    },
    /// Base-field `Fp` coordinate in an encoded point met or exceeded the curve's base-field prime `p`.
    CoordinateOutOfField {
        /// Curve identifier whose base-field modulus `p` was met or exceeded.
        curve: PairingCurveIdentifier,
        /// Source group (`G1` or `G2`) carrying the unreduced coordinate.
        group: PairingGroupIdentifier,
    },
    /// Canonical `< p` coordinate(s) failed the short-Weierstrass curve (`G1`) or sextic twist (`G2`) equation.
    PointNotOnCurve {
        /// Curve identifier whose curve or twist locus was violated.
        curve: PairingCurveIdentifier,
        /// Source group (`G1` or `G2`) failing the locus check.
        group: PairingGroupIdentifier,
    },
    /// On-curve or on-twist point belonged to a nontrivial cofactor coset outside the prime-order `r`-torsion subgroup.
    PointOutsidePrimeSubgroup {
        /// Curve identifier whose prime-order subgroup check rejected the point.
        curve: PairingCurveIdentifier,
        /// Source group (`G1` or `G2`) whose `r`-torsion subgroup excluded the point.
        group: PairingGroupIdentifier,
    },
    /// Group identity `O` was decoded under [`IdentityPointPolicy::Reject`].
    IdentityPointDisallowed {
        /// Curve identifier on which the disallowed identity point was decoded.
        curve: PairingCurveIdentifier,
        /// Source group (`G1` or `G2`) in which `O` was rejected.
        group: PairingGroupIdentifier,
    },
    /// Multi-scalar multiplication received an empty `terms` slice (`0 < 1`).
    EmptyMsmTerms {
        /// Source group (`G1` or `G2`) whose MSM call received zero terms.
        group: PairingGroupIdentifier,
    },
    /// Multi-scalar multiplication received more than [`MAX_MSM_TERMS`] terms.
    MsmTermsExceedMaximum {
        /// Source group (`G1` or `G2`) whose MSM arity bound was exceeded.
        group: PairingGroupIdentifier,
        /// Actual number of MSM terms supplied.
        actual_terms: usize,
        /// Maximum permitted MSM terms ([`MAX_MSM_TERMS`]).
        max_terms: usize,
    },
    /// Pairing-product evaluation received an empty `terms` slice (`0 < 1`).
    EmptyPairingTerms,
    /// Pairing-product evaluation received more than [`MAX_PAIRING_PRODUCT_PAIRS`] pairs.
    PairingTermsExceedMaximum {
        /// Actual number of pairing pairs supplied.
        actual_pairs: usize,
        /// Maximum permitted pairing pairs ([`MAX_PAIRING_PRODUCT_PAIRS`]).
        max_pairs: usize,
    },
    /// [`boundary_wrappers::secret_wrapper::SecretWrapper::try_new`] refused secret scalar or target-group custody.
    SecretWrapper {
        /// Underlying [`SecretWrapperError`] carried unchanged.
        source: SecretWrapperError,
    },
}
