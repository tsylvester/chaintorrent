//! Parameter, payload, return types, generic [`Mp12TrapdoorEngine`], and cohesive [`IMp12TrapdoorCapability`]
//! trait declaration for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseWrapper};

use crate::discrete_gaussian::GaussianWidth;
#[cfg(doc)]
use crate::discrete_gaussian::IDiscreteGaussianCapability;
#[cfg(doc)]
use crate::ntt_ring::ILatticeRingCapability;
use crate::ntt_ring::{RingPolynomial, SignedPolynomial};

use super::interface::{
    Mp12ErasedRzHintBundle, Mp12GadgetDescriptor, Mp12HintBundleRef, Mp12OnlineSampleError,
    Mp12Perturbation, Mp12PlantedBezoutHintBundle, Mp12PublicParityMatrix, Mp12SingleUseCoinError,
    Mp12TrapdoorDistribution, Mp12TrapdoorError, Mp12TrapdoorSecret, SpectralRatioBound,
    TRAPDOOR_SEED_A_BAR_BYTE_LENGTH,
};
pub use super::interface_packing::{
    InspectSingleUseTrapdoorSecretParams, InspectSingleUseTrapdoorSecretPayload,
    InspectSingleUseTrapdoorSecretReturn, InspectSingleUseTrapdoorSecretSuccessReturn,
    PackSingleUseTrapdoorSecretParams, PackSingleUseTrapdoorSecretPayload,
    PackSingleUseTrapdoorSecretReturn, PackSingleUseTrapdoorSecretSuccessReturn,
    PackTrapdoorSecretParams, PackTrapdoorSecretPayload, PackTrapdoorSecretReturn,
    PackTrapdoorSecretSuccessReturn, SampleDExtendedParams, SampleDExtendedPayload,
    SampleDExtendedReturn, SampleDExtendedSuccessReturn, SampleDParams, SampleDPayload,
    SampleDReturn, SampleDSuccessReturn, UnpackTrapdoorSecretParams, UnpackTrapdoorSecretPayload,
    UnpackTrapdoorSecretReturn, UnpackTrapdoorSecretSuccessReturn,
};

/// Typed constructor parameters for [`Mp12TrapdoorEngine::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mp12TrapdoorEngineConstructorParams<R, G> {
    /// Injected negacyclic cyclotomic ring and incomplete NTT capability collaborator.
    pub ring_capability: R,
    /// Injected deterministic `SHAKE256`-seeded discrete Gaussian and coset sampler capability collaborator.
    pub gaussian_capability: G,
}

/// Deterministic `[MP12]` gadget-trapdoor, 2-column kernel-hint, `SampleG`, and Schur-complement `SampleD`
/// implementation generic over `R: ILatticeRingCapability` and `G: IDiscreteGaussianCapability`.
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, CR-08@v2, E93, E94, BRANCH-ENGINE-NEW, BRANCH-GENTRAP-SUCCESS, BRANCH-VERIFY-TRAPDOOR-VALID, BRANCH-SAMPLE-G-SUCCESS
/// // Contract: Mp12TrapdoorEngine generates HNF G-trapdoors satisfying A_0 * [R_0; I_w] == G (mod p) and samples pure-integer SampleG preimages.
/// // Arrange: Subring128 ring over E77_SET2_P (3253), rank 2, base 64, 32-byte HolderSeed, and a zero syndrome in R_p^2.
/// // Act: run gen_trap, verify_trapdoor_relation, and sample_g at gadget width 65.
/// // Assert: verify_trapdoor_relation confirms all 4 gadget columns and sample_g returns 4 SignedPolynomials within the sub-Gaussian tail bound 85_800.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use lattice_capability::discrete_gaussian::{
///     DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams, GaussianWidth,
///     GaussianWidthConstructorParams,
/// };
/// use lattice_capability::mp12_trapdoor::{
///     GenTrapParams, GenTrapPayload, IMp12TrapdoorCapability, Mp12GadgetDescriptor,
///     Mp12GadgetDescriptorConstructorParams, Mp12TrapdoorDistribution, Mp12TrapdoorEngine,
///     Mp12TrapdoorEngineConstructorParams, Mp12TrapdoorError, SampleGParams, SampleGPayload,
///     VerifyTrapdoorRelationParams, VerifyTrapdoorRelationPayload,
/// };
/// use lattice_capability::ntt_ring::{
///     CyclotomicDegree, E77_SET2_P, LatticeRingEngine, LatticeRingEngineConstructorParams,
///     PrimeRingDescriptor, PrimeRingDescriptorConstructorParams, RingPolynomial,
///     RingPolynomialConstructorParams,
/// };
///
/// // Arrange
/// let ring = PrimeRingDescriptor::try_new(PrimeRingDescriptorConstructorParams {
///     degree: CyclotomicDegree::Subring128,
///     modulus: E77_SET2_P,
/// }).expect("E77_SET2_P valid");
/// let descriptor = Mp12GadgetDescriptor::try_new(Mp12GadgetDescriptorConstructorParams {
///     ring: ring.clone(),
///     module_rank: 2,
///     gadget_base: 64,
/// })?;
/// let seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::HolderSeed { declared_byte_length: 32 },
///     secret_bytes: vec![0x33_u8; 32],
/// }).expect("32-byte seed valid");
/// let zero_poly = RingPolynomial::try_new(RingPolynomialConstructorParams {
///     ring,
///     coefficients: vec![0_u64; 128],
/// }).expect("zero poly valid");
/// let syndrome = vec![zero_poly.clone(), zero_poly];
/// let gadget_width = GaussianWidth::try_new(GaussianWidthConstructorParams {
///     numerator: 65,
///     denominator: 1,
/// }).expect("width 65 valid");
/// let engine = Mp12TrapdoorEngine::new(Mp12TrapdoorEngineConstructorParams {
///     ring_capability: LatticeRingEngine::new(LatticeRingEngineConstructorParams),
///     gaussian_capability: DiscreteGaussianEngine::new(DiscreteGaussianEngineConstructorParams),
/// });
///
/// // Act
/// let generated = engine.gen_trap(
///     GenTrapParams {
///         descriptor: descriptor.clone(),
///         distribution: Mp12TrapdoorDistribution::CenteredBinomialEta2,
///     },
///     GenTrapPayload {
///         seed: &seed,
///         domain_tag: b"mp12.doc.gentrap",
///         transcript_context: b"doc-ctx",
///     },
/// )?;
/// let verified = engine.verify_trapdoor_relation(
///     VerifyTrapdoorRelationParams,
///     VerifyTrapdoorRelationPayload {
///         parity_matrix: &generated.parity_matrix,
///         trapdoor: &generated.trapdoor,
///         transcript_context: b"doc-ctx",
///     },
/// )?;
/// let g_preimage = engine.sample_g(
///     SampleGParams {
///         descriptor,
///         gadget_width,
///     },
///     SampleGPayload {
///         syndrome: &syndrome,
///         seed: &seed,
///         domain_tag: b"mp12.doc.sample_g",
///         transcript_context: b"doc-ctx",
///     },
/// )?;
///
/// // Assert
/// assert_eq!(verified.verified_columns, 4);
/// assert_eq!(g_preimage.gadget_preimage.len(), 4);
/// assert!(
///     g_preimage
///         .gadget_preimage
///         .iter()
///         .all(|p| p.coefficients().iter().all(|c| c.unsigned_abs() <= 85_800))
/// );
/// # Ok::<(), Mp12TrapdoorError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mp12TrapdoorEngine<R, G> {
    /// Private ring capability collaborator.
    pub(super) ring_capability: R,
    /// Private discrete Gaussian sampler capability collaborator.
    pub(super) gaussian_capability: G,
}

/// Parameters slot for [`IMp12TrapdoorCapability::expand_a_bar_prime`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpandABarPrimeParams {
    /// Validated `[MP12]` gadget and ring dimension descriptor.
    pub descriptor: Mp12GadgetDescriptor,
}

/// Borrowed payload slot for [`IMp12TrapdoorCapability::expand_a_bar_prime`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpandABarPrimePayload<'a> {
    /// Public `32`-byte deterministic `A'_bar` expansion seed.
    pub seed_a_bar: &'a [u8; TRAPDOOR_SEED_A_BAR_BYTE_LENGTH],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IMp12TrapdoorCapability::expand_a_bar_prime`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpandABarPrimeSuccessReturn {
    /// Deterministic `ν × ν` semi-random submatrix `A'_bar ∈ R_p^{ν × ν}`.
    pub a_bar_prime_rows: Vec<Vec<RingPolynomial>>,
}

/// Two-arm return type for [`IMp12TrapdoorCapability::expand_a_bar_prime`].
pub type ExpandABarPrimeReturn = Result<ExpandABarPrimeSuccessReturn, Mp12TrapdoorError>;

/// Parameters slot for [`IMp12TrapdoorCapability::gen_trap`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenTrapParams {
    /// Validated `[MP12]` gadget and ring dimension descriptor.
    pub descriptor: Mp12GadgetDescriptor,
    /// Bounded sub-Gaussian distribution for secret `R_0 ∈ R^{(2ν) × w}`.
    pub distribution: Mp12TrapdoorDistribution,
}

/// Borrowed payload slot for [`IMp12TrapdoorCapability::gen_trap`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct GenTrapPayload<'a> {
    /// Borrowed `SecretWrapper` master trapdoor generation seed (`32..=1024` bytes).
    pub seed: &'a SecretWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IMp12TrapdoorCapability::gen_trap`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct GenTrapSuccessReturn {
    /// Hermite-normal-form public parity matrix `A_0 = [I_ν | A'_bar | G - A_bar * R_0]`.
    pub parity_matrix: Mp12PublicParityMatrix,
    /// Zeroize-on-drop secret trapdoor `T_0` (`R_0 ∈ R^{(2ν) × w}`).
    pub trapdoor: Mp12TrapdoorSecret,
}

/// Two-arm return type for [`IMp12TrapdoorCapability::gen_trap`].
pub type GenTrapReturn = Result<GenTrapSuccessReturn, Mp12TrapdoorError>;

/// Parameters slot for [`IMp12TrapdoorCapability::generate_erased_rz_hint_columns`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GenerateErasedRzHintColumnsParams {
    /// Bounded sub-Gaussian distribution for transient `R_Z ∈ R^{μ_0 × 2}`.
    pub rz_distribution: Mp12TrapdoorDistribution,
}

/// Borrowed payload slot for [`IMp12TrapdoorCapability::generate_erased_rz_hint_columns`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct GenerateErasedRzHintColumnsPayload<'a> {
    /// Validated HNF public parity matrix `A_0 ∈ R_p^{ν × μ_0}`.
    pub parity_matrix: &'a Mp12PublicParityMatrix,
    /// Public second hint-coordinate polynomial `m_2 ∈ R` (`z = (z_top, 2, m_2)`).
    pub m2: &'a SignedPolynomial,
    /// Borrowed `SecretWrapper` seed for transient `R_Z` sampling (`32..=1024` bytes).
    pub rz_seed: &'a SecretWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IMp12TrapdoorCapability::generate_erased_rz_hint_columns`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenerateErasedRzHintColumnsSuccessReturn {
    /// Public `R_Z`-erased 2-column hint bundle `(A_1, z_top, m_2)`.
    pub hint_bundle: Mp12ErasedRzHintBundle,
}

/// Two-arm return type for [`IMp12TrapdoorCapability::generate_erased_rz_hint_columns`].
pub type GenerateErasedRzHintColumnsReturn =
    Result<GenerateErasedRzHintColumnsSuccessReturn, Mp12TrapdoorError>;

/// Parameters slot for [`IMp12TrapdoorCapability::plant_bezout_hint_columns`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PlantBezoutHintColumnsParams {
    /// Nonzero fixed-weight ternary Hamming weight for each polynomial in `d̃ ∈ R^{μ_0}` (`1..=degree`).
    pub d_tilde_ternary_weight: usize,
    /// Nonzero fixed-weight ternary Hamming weight for Bézout pair `(f, g)` (`1..=degree`).
    pub fg_ternary_weight: usize,
    /// Optional rational ceiling on `max_k g_d(ζ_k) / min_k g_d(ζ_k)` in `Q30` fixed-point.
    pub spectral_ratio_bound: Option<SpectralRatioBound>,
    /// Deterministic trial budget in `1..=MAX_BEZOUT_SPECTRAL_TRIALS` (`256`).
    pub max_trials: u32,
}

/// Borrowed payload slot for [`IMp12TrapdoorCapability::plant_bezout_hint_columns`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct PlantBezoutHintColumnsPayload<'a> {
    /// Validated HNF public parity matrix `A_0 ∈ R_p^{ν × μ_0}`.
    pub parity_matrix: &'a Mp12PublicParityMatrix,
    /// Borrowed `SecretWrapper` seed for `(d̃, f, g)` and transient `z_{rand}` (`32..=1024` bytes).
    pub seed: &'a SecretWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IMp12TrapdoorCapability::plant_bezout_hint_columns`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlantBezoutHintColumnsSuccessReturn {
    /// Public `z_{rand}`-erased Planted-Bézout 2-column hint bundle `(A_1, d̃, 1 + f g, f, g_d)`.
    pub hint_bundle: Mp12PlantedBezoutHintBundle,
    /// `1`-based deterministic trial count consumed before accepting `g_d`.
    pub trials_used: u32,
}

/// Two-arm return type for [`IMp12TrapdoorCapability::plant_bezout_hint_columns`].
pub type PlantBezoutHintColumnsReturn =
    Result<PlantBezoutHintColumnsSuccessReturn, Mp12TrapdoorError>;

/// Fieldless control parameters slot for [`IMp12TrapdoorCapability::verify_trapdoor_relation`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyTrapdoorRelationParams;

/// Borrowed payload slot for [`IMp12TrapdoorCapability::verify_trapdoor_relation`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct VerifyTrapdoorRelationPayload<'a> {
    /// Public HNF parity matrix `A_0 = [I_ν | A'_bar | A_{gad}]`.
    pub parity_matrix: &'a Mp12PublicParityMatrix,
    /// Secret trapdoor `T_0` (`R_0 ∈ R^{(2ν) × w}`).
    pub trapdoor: &'a Mp12TrapdoorSecret,
    /// Public transcript context under which `A'_bar` was expanded (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IMp12TrapdoorCapability::verify_trapdoor_relation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifyTrapdoorRelationSuccessReturn {
    /// Number of verified gadget columns `w = ν * τ` satisfying `A_0 * [R_0; I_w] ≡ G (mod p)`.
    pub verified_columns: usize,
}

/// Two-arm return type for [`IMp12TrapdoorCapability::verify_trapdoor_relation`].
pub type VerifyTrapdoorRelationReturn =
    Result<VerifyTrapdoorRelationSuccessReturn, Mp12TrapdoorError>;

/// Fieldless control parameters slot for [`IMp12TrapdoorCapability::verify_hint_kernel_relation`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyHintKernelRelationParams;

/// Borrowed payload slot for [`IMp12TrapdoorCapability::verify_hint_kernel_relation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyHintKernelRelationPayload<'a> {
    /// Public HNF parity matrix `A_0 ∈ R_p^{ν × μ_0}`.
    pub parity_matrix: &'a Mp12PublicParityMatrix,
    /// Borrowed 2-column hint bundle (`ErasedRz` or `PlantedBezout`).
    pub hint_bundle: Mp12HintBundleRef<'a>,
}

/// Success return value of [`IMp12TrapdoorCapability::verify_hint_kernel_relation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifyHintKernelRelationSuccessReturn {
    /// Number of verified homogeneous kernel rows `ν` satisfying `A * z_hint ≡ 0 (mod p)`.
    pub verified_rows: usize,
}

/// Two-arm return type for [`IMp12TrapdoorCapability::verify_hint_kernel_relation`].
pub type VerifyHintKernelRelationReturn =
    Result<VerifyHintKernelRelationSuccessReturn, Mp12TrapdoorError>;

/// Parameters slot for [`IMp12TrapdoorCapability::sample_g`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleGParams {
    /// Validated `[MP12]` gadget and ring dimension descriptor.
    pub descriptor: Mp12GadgetDescriptor,
    /// Gadget Gaussian width `σ_G` satisfying `σ_G^2 >= b^2 + 1`.
    pub gadget_width: GaussianWidth,
}

/// Borrowed payload slot for [`IMp12TrapdoorCapability::sample_g`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct SampleGPayload<'a> {
    /// Target `ν`-element syndrome `u ∈ R_p^ν`.
    pub syndrome: &'a [RingPolynomial],
    /// Borrowed `SecretWrapper` sampler seed (`32..=1024` bytes).
    pub seed: &'a SecretWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IMp12TrapdoorCapability::sample_g`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleGSuccessReturn {
    /// Sampled short gadget preimage `z ∈ R^w` (`w = ν * τ`) satisfying `G * z ≡ syndrome (mod p)`.
    pub gadget_preimage: Vec<SignedPolynomial>,
}

/// Two-arm return type for [`IMp12TrapdoorCapability::sample_g`].
pub type SampleGReturn = Result<SampleGSuccessReturn, Mp12TrapdoorError>;

/// Parameters slot for [`IMp12TrapdoorCapability::sample_perturbation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SamplePerturbationParams {
    /// Gadget Gaussian width `σ_G` satisfying `σ_G^2 >= b^2 + 1`.
    pub gadget_width: GaussianWidth,
    /// Spherical target preimage Gaussian width `s` satisfying `Σ'_{1|2}(ζ_k) > 0` across all cyclotomic slots.
    pub target_width: GaussianWidth,
}

/// Move-only payload slot for [`IMp12TrapdoorCapability::sample_perturbation`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Debug)]
pub struct SamplePerturbationPayload<'a> {
    /// Public HNF parity matrix `A_0 = [I_ν | A'_bar | A_{gad}]`.
    pub parity_matrix: &'a Mp12PublicParityMatrix,
    /// Secret trapdoor `T_0` (`R_0 ∈ R^{(2ν) × w}`).
    pub trapdoor: &'a Mp12TrapdoorSecret,
    /// Move-only secret-backed single-use sampling coin (`32..=1024` bytes), committed only on emission.
    pub perturbation_coin: SingleUseWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IMp12TrapdoorCapability::sample_perturbation`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Debug)]
pub struct SamplePerturbationSuccessReturn {
    /// Move-only zeroize-on-drop offline perturbation `(p_1, p_2, w_bar, w_gadget)`.
    pub perturbation: Mp12Perturbation,
    /// Secret-free consumption receipt for `perturbation_coin` under `SingleUseCommitMode::OutputEmission`.
    pub commit_receipt: SingleUseCommitReceipt,
}

/// Two-arm return type for [`IMp12TrapdoorCapability::sample_perturbation`].
pub type SamplePerturbationReturn = Result<SamplePerturbationSuccessReturn, Mp12SingleUseCoinError>;

/// Fieldless control parameters slot for [`IMp12TrapdoorCapability::complete_sample_d`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CompleteSampleDParams;

/// Move-only payload slot for [`IMp12TrapdoorCapability::complete_sample_d`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Debug)]
pub struct CompleteSampleDPayload<'a> {
    /// Secret trapdoor `T_0` (`R_0 ∈ R^{(2ν) × w}`).
    pub trapdoor: &'a Mp12TrapdoorSecret,
    /// Move-only offline perturbation `(p_1, p_2, w_bar, w_gadget)`, consumed and zeroized only on emission.
    pub perturbation: Mp12Perturbation,
    /// Target `ν`-element syndrome `u ∈ R_p^ν`.
    pub syndrome: &'a [RingPolynomial],
    /// Move-only secret-backed single-use online `SampleG` coin (`32..=1024` bytes), committed only on emission.
    pub online_coin: SingleUseWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IMp12TrapdoorCapability::complete_sample_d`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompleteSampleDSuccessReturn {
    /// Sampled spherical short preimage `a = [p_1 + R_0 * z; p_2 + z] ∈ R^{μ_0}` (`A_0 * a ≡ syndrome mod p`).
    pub preimage: Vec<SignedPolynomial>,
    /// Secret-free consumption receipt for `online_coin` under `SingleUseCommitMode::OutputEmission`.
    pub commit_receipt: SingleUseCommitReceipt,
}

/// Two-arm return type for [`IMp12TrapdoorCapability::complete_sample_d`].
pub type CompleteSampleDReturn = Result<CompleteSampleDSuccessReturn, Mp12OnlineSampleError>;

/// Cohesive thread-safe algebraic-capability trait for `[MP12]` HNF gadget-trapdoor generation, `R_Z`-erased and
/// Planted-Bézout `(1 + f g, f)` 2-column hint generation, pure-integer `SampleG`, single-use Schur-complement
/// `SampleD` / `sample_d_extended`, and `SecretWrapper` / `SingleUseWrapper` `T_0` packing.
pub trait IMp12TrapdoorCapability: Send + Sync {
    /// Deterministically expands `A'_bar ∈ R_p^{ν × ν}` from `(seed_a_bar, transcript_context)` via `SHAKE256`.
    fn expand_a_bar_prime(
        &self,
        params: ExpandABarPrimeParams,
        payload: ExpandABarPrimePayload<'_>,
    ) -> ExpandABarPrimeReturn;

    /// Generates an HNF `[MP12]` public parity matrix `A_0 = [I_ν | A'_bar | G - A_bar * R_0]` and zeroizing `T_0`.
    fn gen_trap(&self, params: GenTrapParams, payload: GenTrapPayload<'_>) -> GenTrapReturn;

    /// Generates `R_Z`-erased 2-column linear kernel hints `(A_1, z_top, m_2)` and immediately scrubs `R_Z`.
    fn generate_erased_rz_hint_columns(
        &self,
        params: GenerateErasedRzHintColumnsParams,
        payload: GenerateErasedRzHintColumnsPayload<'_>,
    ) -> GenerateErasedRzHintColumnsReturn;

    /// Plants `(1 + f g, f)` Bézout 2-column kernel hints with `Q30`-verified spectral positivity and scrubs `z_{rand}` and `g`.
    fn plant_bezout_hint_columns(
        &self,
        params: PlantBezoutHintColumnsParams,
        payload: PlantBezoutHintColumnsPayload<'_>,
    ) -> PlantBezoutHintColumnsReturn;

    /// Verifies deterministic `A'_bar` expansion and `A_0 * [R_0; I_w] ≡ G (mod p)` across all `w` gadget columns.
    fn verify_trapdoor_relation(
        &self,
        params: VerifyTrapdoorRelationParams,
        payload: VerifyTrapdoorRelationPayload<'_>,
    ) -> VerifyTrapdoorRelationReturn;

    /// Verifies homogeneous kernel membership `A * z_hint ≡ 0 (mod p)` across all `ν` rows for either 2-column hint kind.
    fn verify_hint_kernel_relation(
        &self,
        params: VerifyHintKernelRelationParams,
        payload: VerifyHintKernelRelationPayload<'_>,
    ) -> VerifyHintKernelRelationReturn;

    /// Samples a short gadget preimage `z ∈ R^w` (`G * z ≡ syndrome mod p`) via pure-integer backward nearest-plane.
    fn sample_g(&self, params: SampleGParams, payload: SampleGPayload<'_>) -> SampleGReturn;

    /// Offline `[MP12]` Algorithm 3 perturbation sampler committing `perturbation_coin` only after all Cholesky checks pass.
    fn sample_perturbation(
        &self,
        params: SamplePerturbationParams,
        payload: SamplePerturbationPayload<'_>,
    ) -> SamplePerturbationReturn;

    /// Online `[MP12]` Algorithm 3 preimage completion consuming `perturbation` and committing `online_coin` only on emission.
    fn complete_sample_d(
        &self,
        params: CompleteSampleDParams,
        payload: CompleteSampleDPayload<'_>,
    ) -> CompleteSampleDReturn;

    /// Single-call spherical `[MP12]` `SampleD` preimage sampler over `A_0` committing `sampling_coin` only on emission.
    fn sample_d(&self, params: SampleDParams, payload: SampleDPayload<'_>) -> SampleDReturn;

    /// Single-call spherical `[MP12]` `SampleD` preimage sampler over `A = [A_0 | A_1]` (`R_ext = [R_0; 0_{2 × w}]`).
    fn sample_d_extended(
        &self,
        params: SampleDExtendedParams,
        payload: SampleDExtendedPayload<'_>,
    ) -> SampleDExtendedReturn;

    /// Constant-time packs `T_0` (`R_0` rows and public metadata header) into an `IssuanceSecret` [`SecretWrapper`].
    fn pack_trapdoor_secret(
        &self,
        params: PackTrapdoorSecretParams,
        payload: PackTrapdoorSecretPayload<'_>,
    ) -> PackTrapdoorSecretReturn;

    /// Validates header framing and constant-time unpacks `T_0` from an `IssuanceSecret` [`SecretWrapper`].
    fn unpack_trapdoor_secret(
        &self,
        params: UnpackTrapdoorSecretParams,
        payload: UnpackTrapdoorSecretPayload<'_>,
    ) -> UnpackTrapdoorSecretReturn;

    /// Packs `T_0` into a move-only scoped `IssuanceSecret` [`SingleUseWrapper`].
    fn pack_single_use_trapdoor_secret(
        &self,
        params: PackSingleUseTrapdoorSecretParams,
        payload: PackSingleUseTrapdoorSecretPayload<'_>,
    ) -> PackSingleUseTrapdoorSecretReturn;

    /// Non-consumingly inspects and unpacks `T_0` from a borrowed `IssuanceSecret` [`SingleUseWrapper`].
    fn inspect_single_use_trapdoor_secret(
        &self,
        params: InspectSingleUseTrapdoorSecretParams,
        payload: InspectSingleUseTrapdoorSecretPayload<'_>,
    ) -> InspectSingleUseTrapdoorSecretReturn;
}
