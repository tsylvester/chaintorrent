//! Public bounds, framing tags, closed security-category / preset / capsule-noise / reissue-purpose / component
//! identifiers, and validated `C12-MP` descriptors, public parameter/capsule bundles, and zeroize-on-drop secret
//! credential, witness, and encapsulated-key value objects for [`super`].

use protocol_products::credential_forms::CredentialForm;

use crate::discrete_gaussian::GaussianWidth;
use crate::mp12_trapdoor::{
    Mp12ErasedRzHintBundle, Mp12GadgetDescriptor, Mp12HintColumnKind, Mp12PlantedBezoutHintBundle,
    Mp12PublicParityMatrix, Mp12TrapdoorDistribution, SpectralRatioBound,
};
use crate::ntt_ring::RingPolynomial;

pub use super::interface_containers::{
    C12MpCapsule, C12MpCapsuleConstructorParams, C12MpCapsuleTryNewReturn, C12MpCredential,
    C12MpCredentialConstructorParams, C12MpCredentialTryNewReturn, C12MpEncapsulatedKey,
    C12MpEncapsulatedKeyConstructorParams, C12MpEncapsulatedKeyTryNewReturn,
    C12MpEvaluatedInvariants, C12MpIssuanceSecret, C12MpIssuanceSecretConstructorParams,
    C12MpIssuanceSecretTryNewReturn, C12MpMintWitness, C12MpMintWitnessConstructorParams,
    C12MpMintWitnessFromCredentialParams, C12MpMintWitnessTryNewReturn,
    C12MpReconstructedCredential, C12MpReconstructedCredentialConstructorParams,
    C12MpReconstructedCredentialTryNewReturn, C12MpSingleUseKeyReturn, C12MpTransferWitness,
    C12MpTransferWitnessConstructorParams, C12MpTransferWitnessTryNewReturn, PackedC12MpCapsule,
};
pub(super) use super::interface_containers::{
    ComplexQ30, FoDeterministicCapsuleOutput, FoExpandedNoise, InternalBytesReturn,
    InternalCosetCentersReturn, InternalCredentialReturn, InternalEncapsulatedKeyReturn,
    InternalFoCapsuleReturn, InternalFoNoiseReturn, InternalHintHeaderReturn,
    InternalInvariantsReturn, InternalMatrixAHeaderReturn, InternalPublicHintReturn,
    InternalReissueBundle, InternalReissueBundleReturn, InternalRingPolyReturn,
    InternalRingPolysReturn, InternalSecretWrapperReturn, InternalSetupBundle,
    InternalSetupBundleReturn, InternalSignedPolyReturn, InternalSingleUseWrapperReturn,
    InternalUnitReturn, ParsedHintZPubHeader, ParsedMatrixAHeader,
};
pub use super::interface_error::{
    C12MpKemError, C12MpReissueRecoveryError, C12MpReissueRecoveryErrorConstructorParams,
    C12MpSingleUseCoinError, C12MpSingleUseCoinErrorConstructorParams, RecoveredReissueInputs,
};

/// Inclusive minimum `C12-MP` module rank `ν` (`3`, excluding rank-1/rank-2 NTRU kernel collapse `X30`).
pub const MIN_C12_MP_RANK: usize = 3;

/// Inclusive maximum `C12-MP` module rank `ν` (`63`).
pub const MAX_C12_MP_RANK: usize = 63;

/// Fixed `32`-byte (`256`-bit) `1`-bit/coeff Fujisaki–Okamoto ephemeral seed length across `d = 256` (`E93`).
pub const C12_MP_FO_SEED_BYTES_1BIT: usize = 32;

/// Fixed `64`-byte (`512`-bit) `2`-bit/coeff Fujisaki–Okamoto ephemeral seed length across `d = 256` (`E94`).
pub const C12_MP_FO_SEED_BYTES_2BIT: usize = 64;

/// Fixed `64`-byte (`512`-bit) `SHAKE256` transcript binding digest width over canonical public parameters.
pub const C12_MP_PP_BINDING_DIGEST_BYTES: usize = 64;

/// Inclusive maximum byte length of `transcript_context` or `capsule_context` (`65_536`).
pub const MAX_CAPSULE_CONTEXT_BYTE_LENGTH: usize = 65_536;

/// Minimum secret packing bound (`2_048`, `required_bits >= 12`) ensuring `d = 256`, `ν >= 3` `e_rest` fits `>= 4_096` B.
pub const MIN_CREDENTIAL_SECRET_PACK_BOUND: u64 = 2_048;

/// Minimum secret packing bound (`128`, `required_bits >= 8`) ensuring `d = 256` `coset_perturbation_r` fits `>= 256` B.
pub const MIN_COSET_PERTURBATION_PACK_BOUND: u64 = 128;

/// Inclusive minimum per-coefficient bit width for compressed capsule `c_{0, base}` and `c_{0, hint}` (`12`).
pub const MIN_CAPSULE_CA_BIT_WIDTH: u32 = 12;

/// Inclusive minimum per-coefficient bit width for compressed capsule `c_u` (`4`, `32 * 4 = 128` B).
pub const MIN_CAPSULE_CU_BIT_WIDTH: u32 = 4;

/// Binary fixed-point shift `30` (`denominator = 1 << 30`) for `Q30` Planted-Bézout cyclotomic slot projection.
pub const BEZOUT_REISSUE_Q30_SHIFT: u32 = 30;

/// Fixed `8`-byte framing magic identifying canonical packed `C12-MP` public parity matrix `A` (`*b"CTC12MA1"`).
pub const PACKED_MATRIX_A_MAGIC: [u8; 8] = *b"CTC12MA1";

/// Fixed `8`-byte framing magic identifying canonical packed `C12-MP` public 2-column hint `z_pub` (`*b"CTC12HZ1"`).
pub const PACKED_HINT_ZPUB_MAGIC: [u8; 8] = *b"CTC12HZ1";

/// Domain-separation tag absorbed at the start of `SHAKE256` `G_FO` derandomized capsule expansion.
pub const C12_MP_G_FO_DOMAIN: &[u8] = b"CT-C12-MP-G-FO-V1";

/// `NIST SP 800-185` `KMAC256` customization string `S` for `512`-bit (`64`-byte) encapsulated key derivation.
pub const C12_MP_KMAC_CUSTOMIZATION: &[u8] = b"ct.kem.encaps.v1";

/// Closed NIST post-quantum security category identifier (`Cat3`, `Cat5`) for `C12-MP` suites.
///
/// # Examples
///
/// ```
/// // Covers: CD-08, CR-08, E93, E94, BRANCH-CLOSED-IDENTIFIER-METADATA, BRANCH-CLOSED-IDENTIFIER-NAME-KNOWN, BRANCH-CLOSED-SET-ORDER
/// // Contract: C12MpSecurityCategory exposes canonical spellings, strictly ascending tags 1..=2, lattice CredentialForm admission, and boundary name parsing.
/// // Arrange: C12MpSecurityCategory::ALL alongside C12MpCat3Asset, C12MpCat5Asset, AlternativeDDualEntitlement, and BonehBoyenBls12_381Asset.
/// // Act: inspect name, tag, admits_credential_form, and try_from_name("cat5").
/// // Assert: Cat3 admits only C12MpCat3Asset, Cat5 admits C12MpCat5Asset and AlternativeDDualEntitlement, pairing forms return false, and ALL ascends.
/// use lattice_capability::c12_mp_kem::C12MpSecurityCategory;
/// use protocol_products::credential_forms::CredentialForm;
///
/// // Arrange
/// let all = C12MpSecurityCategory::ALL;
///
/// // Act
/// let cat5_parsed = C12MpSecurityCategory::try_from_name("cat5");
///
/// // Assert
/// assert_eq!((all[0].name(), all[0].tag()), ("cat3", 1_u8));
/// assert_eq!((all[1].name(), all[1].tag()), ("cat5", 2_u8));
/// assert!(all[0] < all[1]);
/// assert!(C12MpSecurityCategory::Cat3.admits_credential_form(CredentialForm::C12MpCat3Asset));
/// assert!(!C12MpSecurityCategory::Cat3.admits_credential_form(CredentialForm::C12MpCat5Asset));
/// assert!(C12MpSecurityCategory::Cat5.admits_credential_form(CredentialForm::C12MpCat5Asset));
/// assert!(C12MpSecurityCategory::Cat5.admits_credential_form(CredentialForm::AlternativeDDualEntitlement));
/// assert!(!C12MpSecurityCategory::Cat5.admits_credential_form(CredentialForm::BonehBoyenBls12_381Asset));
/// assert_eq!(cat5_parsed, Ok(C12MpSecurityCategory::Cat5));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum C12MpSecurityCategory {
    /// NIST post-quantum Category 3 (`"cat3"`, tag `1`).
    Cat3,
    /// NIST post-quantum Category 5 (`"cat5"`, tag `2`).
    Cat5,
}

impl C12MpSecurityCategory {
    /// Complete ordered array of all `2` closed [`C12MpSecurityCategory`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 2] = [Self::Cat3, Self::Cat5];
}

/// Two-arm return type for [`C12MpSecurityCategory::try_from_name`] and `TryFrom<&str> for C12MpSecurityCategory`.
pub type C12MpSecurityCategoryTryFromNameReturn = Result<C12MpSecurityCategory, C12MpKemError>;

/// Closed identifier enumerating the `6` Core-SVP BKZ verified `E93` (`FiveModEight`) and `E94` (`IncompleteNttNative`)
/// `C12-MP` parameter presets.
///
/// # Examples
///
/// ```
/// // Covers: CR-08, E93, E94, BRANCH-CLOSED-IDENTIFIER-METADATA, BRANCH-PARAM-DESCRIPTOR-AND-PRESETS-VALID
/// // Contract: every C12MpPresetProfile variant projects its security category, hint kind, default credential form, and constructs a Core-SVP BKZ verified Primary256 C12MpParameterDescriptor.
/// // Arrange: C12MpPresetProfile::ALL across all 6 verified presets.
/// // Act: construct to_parameter_descriptor() on every preset profile.
/// // Assert: all 6 presets construct valid Primary256 C12MpParameterDescriptors with verified module ranks >= 7 matching their category, hint kind, and default credential form.
/// use lattice_capability::c12_mp_kem::{C12MpKemError, C12MpPresetProfile};
/// use lattice_capability::ntt_ring::CyclotomicDegree;
///
/// // Arrange
/// let presets = C12MpPresetProfile::ALL;
///
/// // Act
/// let descriptors = [
///     presets[0].to_parameter_descriptor()?,
///     presets[1].to_parameter_descriptor()?,
///     presets[2].to_parameter_descriptor()?,
///     presets[3].to_parameter_descriptor()?,
///     presets[4].to_parameter_descriptor()?,
///     presets[5].to_parameter_descriptor()?,
/// ];
///
/// // Assert
/// let expected_ranks = [7_usize, 8, 10, 11, 9, 12];
/// for ((preset, descriptor), expected_rank) in presets
///     .into_iter()
///     .zip(descriptors)
///     .zip(expected_ranks)
/// {
///     assert_eq!(descriptor.gadget_descriptor().degree(), CyclotomicDegree::Primary256);
///     assert_eq!(descriptor.gadget_descriptor().module_rank(), expected_rank);
///     assert_eq!(descriptor.security_category(), preset.security_category());
///     assert_eq!(descriptor.hint_kind(), preset.hint_kind());
///     assert_eq!(descriptor.credential_form(), preset.default_credential_form());
/// }
/// # Ok::<(), C12MpKemError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum C12MpPresetProfile {
    /// `E93` Category 3 statistical sub-Gaussian `FO` profile (`C12_CAT3_STAT_P`, `"cat3_subgaussian_fo"`, tag `1`).
    Cat3SubgaussianFo,
    /// `E93` Category 3 deterministic Cauchy–Schwarz zero-error profile (`C12_CAT3_CS_P`, `"cat3_cauchy_schwarz_zero_error"`, tag `2`).
    Cat3CauchySchwarzZeroError,
    /// `E93` Category 5 statistical sub-Gaussian `FO` profile (`C12_CAT5_STAT_P`, `"cat5_subgaussian_fo"`, tag `3`).
    Cat5SubgaussianFo,
    /// `E93` Category 5 deterministic Cauchy–Schwarz zero-error profile (`C12_CAT5_CS_P`, `"cat5_cauchy_schwarz_zero_error"`, tag `4`).
    Cat5CauchySchwarzZeroError,
    /// `E94` Category 3 NTT-native Planted-Bézout zero-error profile (`CT_MLWE_CAT3_NTT_P`, `"cat3_ntt_planted_bezout_zero_error"`, tag `5`).
    Cat3NttPlantedBezoutZeroError,
    /// `E94` Category 5 NTT-native Planted-Bézout zero-error profile (`CT_MLWE_CAT5_NTT_P`, `"cat5_ntt_planted_bezout_zero_error"`, tag `6`).
    Cat5NttPlantedBezoutZeroError,
}

impl C12MpPresetProfile {
    /// Complete ordered array of all `6` closed [`C12MpPresetProfile`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 6] = [
        Self::Cat3SubgaussianFo,
        Self::Cat3CauchySchwarzZeroError,
        Self::Cat5SubgaussianFo,
        Self::Cat5CauchySchwarzZeroError,
        Self::Cat3NttPlantedBezoutZeroError,
        Self::Cat5NttPlantedBezoutZeroError,
    ];
}

/// Two-arm return type for [`C12MpPresetProfile::try_from_name`] and `TryFrom<&str> for C12MpPresetProfile`.
pub type C12MpPresetProfileTryFromNameReturn = Result<C12MpPresetProfile, C12MpKemError>;

/// Closed identifier classifying `G_FO` capsule secret/noise distributions and message bit density.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum C12MpCapsuleNoiseKind {
    /// Uniform `s ∈ R_p^ν` with discrete Gaussian `(x_0, x_1, x')` and `1`-bit/coeff (`32` B) `FO` seed (`"uniform_secret_gaussian_noise"`, tag `1`).
    UniformSecretGaussianNoise,
    /// Centered binomial `CBD_2` `(s, x_0, x_1, x')` and `2`-bit/coeff (`64` B) `FO` seed (`"cbd2_secret_and_noise"`, tag `2`).
    Cbd2SecretAndNoise,
}

impl C12MpCapsuleNoiseKind {
    /// Complete ordered array of all `2` closed [`C12MpCapsuleNoiseKind`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 2] = [Self::UniformSecretGaussianNoise, Self::Cbd2SecretAndNoise];
}

/// Two-arm return type for [`C12MpCapsuleNoiseKind::try_from_name`] and `TryFrom<&str> for C12MpCapsuleNoiseKind`.
pub type C12MpCapsuleNoiseKindTryFromNameReturn = Result<C12MpCapsuleNoiseKind, C12MpKemError>;

/// Bounded `G_FO` capsule secret and noise distribution descriptor pairing [`C12MpCapsuleNoiseKind`] with `(x0_width, x1_width)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum C12MpCapsuleNoiseDistribution {
    /// Uniform `s ∈ R_p^ν` with Gaussian `x_0, x'` at `x0_width` and `x_1` at `x1_width` (`32` B `FO` seed, `1` bit/coeff).
    UniformSecretGaussianNoise {
        /// Validated Gaussian standard deviation for `x_0 ∈ R^{μ_0}` and `x' ∈ R`.
        x0_width: GaussianWidth,
        /// Validated Gaussian standard deviation for `x_1 ∈ R^2`.
        x1_width: GaussianWidth,
    },
    /// Centered binomial `CBD_2` across `s, x_0, x_1, x'` (`64` B `FO` seed, `2` bits/coeff).
    Cbd2SecretAndNoise,
}

/// Closed identifier distinguishing standard transfer/resale reissuance from `CD-08` holder-assisted grant reissuance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum C12MpReissuePurpose {
    /// Standard transfer or resale reissuance (`"transfer_or_resale"`, tag `1`, `SingleUseCommitMode::OutputEmission`).
    TransferOrResale,
    /// Asset-only holder-assisted zero-price grant reissuance (`"holder_assisted_grant"`, tag `2`, `SingleUseCommitMode::HolderAssistedGrantEmission`, `CD-08`).
    HolderAssistedGrant,
}

impl C12MpReissuePurpose {
    /// Complete ordered array of all `2` closed [`C12MpReissuePurpose`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 2] = [Self::TransferOrResale, Self::HolderAssistedGrant];
}

/// Two-arm return type for [`C12MpReissuePurpose::try_from_name`] and `TryFrom<&str> for C12MpReissuePurpose`.
pub type C12MpReissuePurposeTryFromNameReturn = Result<C12MpReissuePurpose, C12MpKemError>;

/// Closed identifier naming every public and secret `C12-MP` boundary component for typed refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum C12MpComponentKind {
    /// Public parity matrix `A = [A_0 | A_1]` (`"matrix_a"`, tag `1`).
    MatrixA,
    /// Public target syndrome `u ∈ R_p^ν` (`"target_syndrome_u"`, tag `2`).
    TargetSyndromeU,
    /// Public 2-column kernel hint `z_pub` or `d_pub` (`"public_hint_z_pub"`, tag `3`).
    PublicHintZPub,
    /// Custody-protected issuance trapdoor `T_0` (`"issuance_trapdoor_t0"`, tag `4`).
    IssuanceTrapdoorT0,
    /// Compact `I_ν`-omitted secret credential `e_rest = (a_tail, b_1, b_2)` (`"credential_e_rest"`, tag `5`).
    CredentialERest,
    /// Secret 1D coset perturbation `r ∈ R` (`"coset_perturbation_r"`, tag `6`).
    CosetPerturbationR,
    /// Compressed capsule base subvector `c_{0, base} ∈ R_p^{μ_0}` (`"capsule_c0_base"`, tag `7`).
    CapsuleC0Base,
    /// Compressed capsule hint subvector `c_{0, hint} ∈ R_p^2` (`"capsule_c0_hint"`, tag `8`).
    CapsuleC0Hint,
    /// Packed capsule vector component `c_a` (`"capsule_c_a"`, tag `9`).
    CapsuleCA,
    /// Packed capsule syndrome component `c_u` (`"capsule_c_u"`, tag `10`).
    CapsuleCU,
    /// Derived `64`-byte `KMAC256` encapsulated key `K` (`"encapsulated_key"`, tag `11`).
    EncapsulatedKey,
}

impl C12MpComponentKind {
    /// Complete ordered array of all `11` closed [`C12MpComponentKind`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 11] = [
        Self::MatrixA,
        Self::TargetSyndromeU,
        Self::PublicHintZPub,
        Self::IssuanceTrapdoorT0,
        Self::CredentialERest,
        Self::CosetPerturbationR,
        Self::CapsuleC0Base,
        Self::CapsuleC0Hint,
        Self::CapsuleCA,
        Self::CapsuleCU,
        Self::EncapsulatedKey,
    ];
}

/// Two-arm return type for [`C12MpComponentKind::try_from_name`] and `TryFrom<&str> for C12MpComponentKind`.
pub type C12MpComponentKindTryFromNameReturn = Result<C12MpComponentKind, C12MpKemError>;

/// Typed constructor parameters for [`C12MpCapsuleCompression::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct C12MpCapsuleCompressionConstructorParams {
    /// Prime modulus bit width (`ring.modulus_bits()`).
    pub modulus_bits: u32,
    /// Base HNF parity-matrix column count `μ_0 = 2 * ν + ν * τ`.
    pub base_columns: usize,
    /// Per-coefficient bit width for compressed `c_{0, base} ∈ R_p^{μ_0}` (`12..=modulus_bits`).
    pub c0_base_bits: u32,
    /// Per-coefficient bit width for compressed `c_{0, hint} ∈ R_p^2` (`12..=modulus_bits`).
    pub c0_hint_bits: u32,
    /// Per-coefficient bit width for compressed `c_u ∈ R_p` (`4..=modulus_bits`).
    pub cu_bits: u32,
}

/// Two-arm return type for [`C12MpCapsuleCompression::try_new`].
pub type C12MpCapsuleCompressionTryNewReturn = Result<C12MpCapsuleCompression, C12MpKemError>;

/// Validated `O(1)` capsule bit-width rounding and packed byte-length descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct C12MpCapsuleCompression {
    /// Per-coefficient bit width for `c_{0, base} ∈ R_p^{μ_0}`.
    pub(super) c0_base_bits: u32,
    /// Per-coefficient bit width for `c_{0, hint} ∈ R_p^2`.
    pub(super) c0_hint_bits: u32,
    /// Per-coefficient bit width for `c_u ∈ R_p`.
    pub(super) cu_bits: u32,
    /// Precomputed exact packed `c_a` byte length (`4_096..=131_072`).
    pub(super) packed_c_a_byte_length: usize,
    /// Precomputed exact packed `c_u` byte length (`128..=4_096`).
    pub(super) packed_c_u_byte_length: usize,
}

/// Typed constructor parameters for [`C12MpInvariantBounds::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct C12MpInvariantBoundsConstructorParams {
    /// Prime modulus `p` establishing the `mod^± p` injectivity ceiling `(p - 1) / 2`.
    pub modulus: u64,
    /// Inclusive maximum infinity norm `‖a_head‖_∞` (`1..=(p - 1) / 2`).
    pub max_a_head_linf: u64,
    /// Inclusive maximum full-credential infinity norm `‖e‖_∞` (`max_a_head_linf..=MAX_SECRET_PACKED_BOUND`).
    pub max_credential_linf: u64,
    /// Nonzero inclusive maximum full-credential squared Euclidean norm `‖e‖_2^2`.
    pub max_credential_l2_squared: u128,
    /// Nonzero inclusive maximum squared Euclidean norm `‖b_1‖_2^2` under `ErasedRzLinearHint`.
    pub max_b1_l2_squared: u128,
    /// Nonzero inclusive maximum squared Euclidean norm `‖Φ_1(e)‖_2^2` under `ErasedRzLinearHint`.
    pub max_phi1_l2_squared: u128,
    /// Nonzero inclusive maximum squared Euclidean norm `‖Φ_2(e)‖_2^2` under `ErasedRzLinearHint`.
    pub max_phi2_l2_squared: u128,
    /// Nonzero inclusive maximum squared Euclidean norm `‖w_⊥(e)‖_2^2` under `PlantedBezoutHint`.
    pub max_w_perp_l2_squared: u128,
    /// Inclusive maximum 1D coset perturbation infinity norm `‖r‖_∞` (`1..=MAX_SECRET_PACKED_BOUND`).
    pub max_coset_r_linf: u64,
}

/// Two-arm return type for [`C12MpInvariantBounds::try_new`].
pub type C12MpInvariantBoundsTryNewReturn = Result<C12MpInvariantBounds, C12MpKemError>;

/// Validated `mod^± p` `a_head` injectivity ceiling and exact `∞`-hop integer invariant norm bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct C12MpInvariantBounds {
    /// Inclusive maximum infinity norm `‖a_head‖_∞ <= (p - 1) / 2`.
    pub(super) max_a_head_linf: u64,
    /// Inclusive maximum full-credential infinity norm `‖e‖_∞`.
    pub(super) max_credential_linf: u64,
    /// Inclusive maximum full-credential squared Euclidean norm `‖e‖_2^2`.
    pub(super) max_credential_l2_squared: u128,
    /// Inclusive maximum squared Euclidean norm `‖b_1‖_2^2`.
    pub(super) max_b1_l2_squared: u128,
    /// Inclusive maximum squared Euclidean norm `‖Φ_1(e)‖_2^2`.
    pub(super) max_phi1_l2_squared: u128,
    /// Inclusive maximum squared Euclidean norm `‖Φ_2(e)‖_2^2`.
    pub(super) max_phi2_l2_squared: u128,
    /// Inclusive maximum squared Euclidean norm `‖w_⊥(e)‖_2^2`.
    pub(super) max_w_perp_l2_squared: u128,
    /// Inclusive maximum 1D coset perturbation infinity norm `‖r‖_∞`.
    pub(super) max_coset_r_linf: u64,
}

/// Typed constructor parameters for [`C12MpParameterDescriptor::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct C12MpParameterDescriptorConstructorParams {
    /// NIST post-quantum security category (`Cat3` or `Cat5`).
    pub security_category: C12MpSecurityCategory,
    /// Lattice-bearing [`CredentialForm`] aligned with `security_category`.
    pub credential_form: CredentialForm,
    /// Validated `Primary256` `[MP12]` gadget and ring dimension descriptor (`module_rank ∈ 3..=63`).
    pub gadget_descriptor: Mp12GadgetDescriptor,
    /// Bounded sub-Gaussian distribution for secret issuance trapdoor `R_0`.
    pub trapdoor_distribution: Mp12TrapdoorDistribution,
    /// Homogeneous 2-column hint construction (`ErasedRzLinearHint` or `PlantedBezoutHint`).
    pub hint_kind: Mp12HintColumnKind,
    /// Bounded sub-Gaussian distribution for transient `R_Z` (erased at setup under `ErasedRzLinearHint`).
    pub rz_distribution: Mp12TrapdoorDistribution,
    /// Nonzero fixed-weight ternary Hamming weight for `d̃` (`1..=256`, used under `PlantedBezoutHint`).
    pub bezout_d_tilde_weight: usize,
    /// Nonzero fixed-weight ternary Hamming weight for `(f, g)` (`1..=256`, used under `PlantedBezoutHint`).
    pub bezout_fg_weight: usize,
    /// Optional rational ceiling on `max_k g_d(ζ_k) / min_k g_d(ζ_k)` under `PlantedBezoutHint`.
    pub bezout_spectral_ratio_bound: Option<SpectralRatioBound>,
    /// Deterministic spectral positivity trial budget (`1..=256`, used under `PlantedBezoutHint`).
    pub bezout_max_trials: u32,
    /// Gadget Gaussian width `σ_G` (`σ_G^2 >= b^2 + 1`).
    pub gadget_width: GaussianWidth,
    /// Spherical issuance target preimage Gaussian width `s_0` (`s_0^2 > σ_G^2 + 16`).
    pub issuance_target_width: GaussianWidth,
    /// Sale blindness Gaussian width `σ_sale` for `(b_1, b_2)` under `ErasedRzLinearHint`.
    pub sale_width: GaussianWidth,
    /// 1D coset `reissue` Gaussian width (`2 * reissue_width == sale_width` under `ErasedRzLinearHint`).
    pub reissue_width: GaussianWidth,
    /// `G_FO` capsule secret and noise distribution (`1`-bit or `2`-bit `FO` seed).
    pub capsule_noise: C12MpCapsuleNoiseDistribution,
    /// Validated capsule rounding bit widths and packed byte lengths.
    pub capsule_compression: C12MpCapsuleCompression,
    /// Validated `a_head` injectivity and `∞`-hop exact integer invariant bounds.
    pub invariant_bounds: C12MpInvariantBounds,
}

/// Two-arm return type for [`C12MpParameterDescriptor::try_new`] and [`C12MpPresetProfile::to_parameter_descriptor`].
pub type C12MpParameterDescriptorTryNewReturn = Result<C12MpParameterDescriptor, C12MpKemError>;

/// Validated `C12-MP` credential-KEM parameter descriptor with precomputed secret packing bounds and exact component byte lengths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct C12MpParameterDescriptor {
    /// NIST post-quantum security category (`Cat3` or `Cat5`).
    pub(super) security_category: C12MpSecurityCategory,
    /// Admitted lattice-bearing [`CredentialForm`].
    pub(super) credential_form: CredentialForm,
    /// Validated `Primary256` `[MP12]` gadget and ring dimension descriptor (`ν ∈ 3..=63`).
    pub(super) gadget_descriptor: Mp12GadgetDescriptor,
    /// Bounded sub-Gaussian distribution for secret issuance trapdoor `R_0`.
    pub(super) trapdoor_distribution: Mp12TrapdoorDistribution,
    /// Homogeneous 2-column hint construction.
    pub(super) hint_kind: Mp12HintColumnKind,
    /// Bounded sub-Gaussian distribution for transient `R_Z`.
    pub(super) rz_distribution: Mp12TrapdoorDistribution,
    /// Fixed-weight ternary Hamming weight for `d̃`.
    pub(super) bezout_d_tilde_weight: usize,
    /// Fixed-weight ternary Hamming weight for `(f, g)`.
    pub(super) bezout_fg_weight: usize,
    /// Optional rational ceiling on `max_k g_d(ζ_k) / min_k g_d(ζ_k)`.
    pub(super) bezout_spectral_ratio_bound: Option<SpectralRatioBound>,
    /// Deterministic spectral positivity trial budget.
    pub(super) bezout_max_trials: u32,
    /// Gadget Gaussian width `σ_G`.
    pub(super) gadget_width: GaussianWidth,
    /// Spherical issuance target preimage Gaussian width `s_0`.
    pub(super) issuance_target_width: GaussianWidth,
    /// Sale blindness Gaussian width `σ_sale`.
    pub(super) sale_width: GaussianWidth,
    /// 1D coset `reissue` Gaussian width.
    pub(super) reissue_width: GaussianWidth,
    /// `G_FO` capsule secret and noise distribution.
    pub(super) capsule_noise: C12MpCapsuleNoiseDistribution,
    /// Validated capsule rounding bit widths and packed byte lengths.
    pub(super) capsule_compression: C12MpCapsuleCompression,
    /// Validated `a_head` injectivity and `∞`-hop exact integer invariant bounds.
    pub(super) invariant_bounds: C12MpInvariantBounds,
    /// Precomputed `SecretWrapper` packing magnitude bound for `e_rest` (`>= MIN_CREDENTIAL_SECRET_PACK_BOUND`).
    pub(super) credential_secret_pack_bound: u64,
    /// Precomputed `SecretWrapper` packing magnitude bound for `coset_perturbation_r` (`>= MIN_COSET_PERTURBATION_PACK_BOUND`).
    pub(super) coset_perturbation_pack_bound: u64,
    /// Precomputed exact packed byte length of `matrix_a_bytes`.
    pub(super) packed_matrix_a_byte_length: usize,
    /// Precomputed exact packed byte length of `target_syndrome_u_bytes`.
    pub(super) packed_syndrome_u_byte_length: usize,
    /// Precomputed exact packed byte length of `e_rest`.
    pub(super) packed_credential_e_rest_byte_length: usize,
    /// Precomputed exact packed byte length of `coset_perturbation_r`.
    pub(super) packed_coset_r_byte_length: usize,
    /// Precomputed exact packed byte length of `trapdoor` (`T_0`).
    pub(super) packed_trapdoor_t0_byte_length: usize,
}

/// Public 2-column kernel-hint union retaining zero `R_Z` or `z_{rand}` setup trapdoor intermediates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum C12MpPublicHint {
    /// `R_Z`-erased linear 2-column hint bundle `(A_1, z_top, m_2)` (`E93`).
    ErasedRz(Mp12ErasedRzHintBundle),
    /// `z_{rand}`-erased Planted-Bézout `(1 + f g, f)` 2-column hint bundle `(A_1, d̃, 1 + f g, f, g_d)` (`E94`).
    PlantedBezout(Mp12PlantedBezoutHintBundle),
}

/// Canonical boundary-packed byte slices for a `C12-MP` public parameter set.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PackedC12MpPublicParameters {
    /// Canonical `PACKED_MATRIX_A_MAGIC`-framed public parity matrix bytes (`2_048..=786_432` B).
    pub matrix_a_bytes: Vec<u8>,
    /// Canonical `u64le`-packed target syndrome `u` bytes (`1_024..=24_576` B).
    pub target_syndrome_u_bytes: Vec<u8>,
    /// Canonical `PACKED_HINT_ZPUB_MAGIC`-framed public 2-column hint bytes (`1_024..=131_072` B).
    pub public_hint_z_pub_bytes: Vec<u8>,
}

/// Typed constructor parameters for [`C12MpPublicParameters::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct C12MpPublicParametersConstructorParams {
    /// Validated `C12-MP` parameter descriptor.
    pub descriptor: C12MpParameterDescriptor,
    /// Validated HNF public parity matrix `A_0 = [I_ν | A'_bar | A_{gad}]`.
    pub parity_matrix: Mp12PublicParityMatrix,
    /// Public `R_Z`-free / `z_{rand}`-free 2-column hint bundle.
    pub public_hint: C12MpPublicHint,
    /// Non-zero `ν`-element target syndrome `u ∈ R_p^ν`.
    pub target_syndrome_u: Vec<RingPolynomial>,
    /// Non-zero canonical boundary-packed public component byte slices.
    pub packed_components: PackedC12MpPublicParameters,
}

/// Two-arm return type for [`C12MpPublicParameters::try_new`].
pub type C12MpPublicParametersTryNewReturn = Result<C12MpPublicParameters, C12MpKemError>;

/// Validated `C12-MP` public parameter bundle `(A_0, A_1, z_pub, u)` with precomputed `64`-byte `SHAKE256` `pp_binding_digest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct C12MpPublicParameters {
    /// Validated `C12-MP` parameter descriptor.
    pub(super) descriptor: C12MpParameterDescriptor,
    /// Validated HNF public parity matrix `A_0`.
    pub(super) parity_matrix: Mp12PublicParityMatrix,
    /// Public 2-column hint bundle.
    pub(super) public_hint: C12MpPublicHint,
    /// Target syndrome `u ∈ R_p^ν`.
    pub(super) target_syndrome_u: Vec<RingPolynomial>,
    /// Canonical packed byte slices `(matrix_a_bytes, target_syndrome_u_bytes, public_hint_z_pub_bytes)`.
    pub(super) packed_components: PackedC12MpPublicParameters,
    /// Canonical `64`-byte `SHAKE256` transcript binding digest over `(descriptor, packed_components)`.
    pub(super) pp_binding_digest: [u8; C12_MP_PP_BINDING_DIGEST_BYTES],
}
