//! Public bounds, arity/magic/domain constants, closed preset/hint/claim/wire-section identifiers, and validated
//! [`Lnp22VeExactNormBounds`] and [`Lnp22VeParameterSet`] value types for [`super`].

use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::delivery_statements::VerifierForm;

use crate::abdlop_commitment::{AbdlopBindingRegime, AbdlopParameterSet};
use crate::ntt_ring::PrimeRingDescriptor;

pub use super::interface_error::Lnp22VeProverError;

/// Inclusive minimum `C12-MP` module rank `ν` (`3`, matching [`crate::c12_mp_kem::MIN_C12_MP_RANK`] to exclude rank-1/rank-2 NTRU collapse `X30`).
pub const MIN_LNP22_VE_MODULE_RANK: usize = 3;

/// Inclusive maximum `C12-MP` module rank `ν` (`63`).
pub const MAX_LNP22_VE_MODULE_RANK: usize = 63;

/// Inclusive minimum `I_ν`-omitted `C12-MP` credential tail polynomial count `e_rest_len` (`3`).
pub const MIN_LNP22_VE_E_REST_LEN: usize = 3;

/// Inclusive maximum `I_ν`-omitted `C12-MP` credential tail polynomial count `e_rest_len` (`96`).
pub const MAX_LNP22_VE_E_REST_LEN: usize = 96;

/// Inclusive upper bound on deterministic `LNP22` rejection-sampling trials (`256`).
pub const MAX_LNP22_VE_REJECTION_TRIALS: usize = 256;

/// Exact binary-slack `L2` norm claim count under [`Lnp22VeHintInvariantKind::ErasedRzLinear`] (`7`).
pub const ERASED_RZ_EXACT_NORM_CLAIM_COUNT: usize = 7;

/// Exact binary-slack `L2` norm claim count under [`Lnp22VeHintInvariantKind::PlantedBezoutOrthogonal`] (`5`).
pub const PLANTED_BEZOUT_EXACT_NORM_CLAIM_COUNT: usize = 5;

/// Constant-coefficient evaluation count enforcing `b^{(e)}[1..=255] == 0` (`255`).
pub const BIMODAL_SIGN_NON_CONSTANT_EVALUATION_COUNT: usize = 255;

/// Fixed `8`-byte wire framing magic identifying canonical fixed-width `LNP22` proof transcripts (`*b"CTLNP221"`).
pub const PROOF_TRANSCRIPT_HEADER_MAGIC: [u8; 8] = *b"CTLNP221";

/// Domain-separation tag deriving `32`-byte `abdlop_matrix_seed` and expanding `AbdlopPublicMatrix`.
pub const LNP22_VE_ABDLOP_MATRIX_DOMAIN_TAG: &[u8] = b"CT-LNP22-VE-ABDLOP-MATRIX-V1";

/// Domain-separation tag driving `sample_abdlop_randomness_and_masks` and trial BDLOP auxiliary masks.
pub const LNP22_VE_PROVING_MASKS_DOMAIN_TAG: &[u8] = b"CT-LNP22-VE-PROVING-MASKS-V1";

/// Domain-separation tag driving `BimodalRej0` and `StandardRej1` constant-time rejection thresholds.
pub const LNP22_VE_REJECTION_DOMAIN_TAG: &[u8] = b"CT-LNP22-VE-REJECTION-V1";

/// Domain-separation tag framing canonical `1`-step unchained `transcript_statement_bytes`.
pub const LNP22_VE_STATEMENT_FRAME_TAG: &[u8] = b"CT-LNP22-VE-STATEMENT-V1";

/// Protocol context tag binding `0x0A` `ctMlweDeliverVerify` `4`-stage `E84` `cSHAKE256-512` QROM transcripts.
pub const LNP22_VE_QROM_CONTEXT_TAG: &[u8] = b"CT-LNP22-VE-DELIVER-0X0A-V1";

/// Closed identifier enumerating the `8` verified `E93` Category 3 and Category 5 `LNP22` verifiable-encryption
/// parameter presets across `CompressingRegimeB` and `StatisticallyBindingRegimeA`.
///
/// # Examples
///
/// ```
/// // Covers: CR-09, BRANCH-CLOSED-IDENTIFIER-METADATA, BRANCH-CLOSED-IDENTIFIER-NAME-KNOWN, BRANCH-CLOSED-SET-ORDER
/// // Contract: Lnp22VeParameterPreset maps all 8 closed presets to ascending tags 1..=8, paired profiles, VerifierForm admissions, and boundary name parsing.
/// // Arrange: Lnp22VeParameterPreset::ALL alongside VerifierForm::Lnp22VeCat3RegimeB and VerifierForm::AlternativeDConjunctiveRegimeA.
/// // Act: inspect (name, tag, primary_verifier_form, admits_verifier_form) and call try_from_name("subgaussian_cat5_regime_a").
/// // Assert: tags ascend 1..=8, Cat3 refuses Alternative D while Cat5 Regime A admits AlternativeDConjunctiveRegimeA, and parsing round-trips.
/// use lattice_capability::lnp22_ve_prover::Lnp22VeParameterPreset;
/// use protocol_products::delivery_statements::VerifierForm;
///
/// // Arrange
/// let all = Lnp22VeParameterPreset::ALL;
///
/// // Act
/// let parsed = Lnp22VeParameterPreset::try_from_name("subgaussian_cat5_regime_a");
///
/// // Assert
/// assert_eq!((all[0].name(), all[0].tag()), ("subgaussian_cat3_regime_b", 1_u8));
/// assert_eq!((all[7].name(), all[7].tag()), ("cauchy_schwarz_cat5_regime_a", 8_u8));
/// assert!(all.windows(2).all(|w| w[0] < w[1] && w[0].tag() < w[1].tag()));
/// assert!(all[0].admits_verifier_form(VerifierForm::Lnp22VeCat3RegimeB));
/// assert!(!all[0].admits_verifier_form(VerifierForm::AlternativeDConjunctiveRegimeA));
/// assert!(all[5].admits_verifier_form(VerifierForm::AlternativeDConjunctiveRegimeA));
/// assert_eq!(parsed, Ok(Lnp22VeParameterPreset::SubgaussianCat5RegimeA));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lnp22VeParameterPreset {
    /// Category 3 sub-Gaussian `G_FO` `CompressingRegimeB` preset (`"subgaussian_cat3_regime_b"`, tag `1`).
    SubgaussianCat3RegimeB,
    /// Category 3 sub-Gaussian `G_FO` `StatisticallyBindingRegimeA` preset (`"subgaussian_cat3_regime_a"`, tag `2`).
    SubgaussianCat3RegimeA,
    /// Category 3 Cauchy–Schwarz zero-error `CompressingRegimeB` preset (`"cauchy_schwarz_cat3_regime_b"`, tag `3`).
    CauchySchwarzCat3RegimeB,
    /// Category 3 Cauchy–Schwarz zero-error `StatisticallyBindingRegimeA` preset (`"cauchy_schwarz_cat3_regime_a"`, tag `4`).
    CauchySchwarzCat3RegimeA,
    /// Category 5 sub-Gaussian `G_FO` `CompressingRegimeB` preset (`"subgaussian_cat5_regime_b"`, tag `5`).
    SubgaussianCat5RegimeB,
    /// Category 5 sub-Gaussian `G_FO` `StatisticallyBindingRegimeA` preset (`"subgaussian_cat5_regime_a"`, tag `6`).
    SubgaussianCat5RegimeA,
    /// Category 5 Cauchy–Schwarz zero-error `CompressingRegimeB` preset (`"cauchy_schwarz_cat5_regime_b"`, tag `7`).
    CauchySchwarzCat5RegimeB,
    /// Category 5 Cauchy–Schwarz zero-error `StatisticallyBindingRegimeA` preset (`"cauchy_schwarz_cat5_regime_a"`, tag `8`).
    CauchySchwarzCat5RegimeA,
}

impl Lnp22VeParameterPreset {
    /// Complete ordered array of all `8` closed [`Lnp22VeParameterPreset`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 8] = [
        Self::SubgaussianCat3RegimeB,
        Self::SubgaussianCat3RegimeA,
        Self::CauchySchwarzCat3RegimeB,
        Self::CauchySchwarzCat3RegimeA,
        Self::SubgaussianCat5RegimeB,
        Self::SubgaussianCat5RegimeA,
        Self::CauchySchwarzCat5RegimeB,
        Self::CauchySchwarzCat5RegimeA,
    ];
}

/// Two-arm return type for [`Lnp22VeParameterPreset::try_from_name`] and `TryFrom<&str> for Lnp22VeParameterPreset`.
pub type Lnp22VeParameterPresetTryFromNameReturn =
    Result<Lnp22VeParameterPreset, Lnp22VeProverError>;

/// Closed identifier selecting the `C12-MP` `∞`-hop kernel-hint invariant relation proven inside `LNP22` (`X29`).
///
/// # Examples
///
/// ```
/// // Covers: X29, BRANCH-CLOSED-IDENTIFIER-METADATA, BRANCH-CLOSED-IDENTIFIER-NAME-KNOWN
/// // Contract: Lnp22VeHintInvariantKind maps ErasedRzLinear to 7 exact-norm claims and PlantedBezoutOrthogonal to 5 exact-norm claims.
/// // Arrange: Lnp22VeHintInvariantKind::ErasedRzLinear and Lnp22VeHintInvariantKind::PlantedBezoutOrthogonal.
/// // Act: query name, tag, exact_norm_claim_count, claim_kinds, and try_from_name("planted_bezout_orthogonal").
/// // Assert: claim counts equal 7 and 5 matching claim_kinds().len(), and admission returns Ok(PlantedBezoutOrthogonal).
/// use lattice_capability::lnp22_ve_prover::Lnp22VeHintInvariantKind;
///
/// // Arrange
/// let erased = Lnp22VeHintInvariantKind::ErasedRzLinear;
/// let bezout = Lnp22VeHintInvariantKind::PlantedBezoutOrthogonal;
///
/// // Act
/// let parsed = Lnp22VeHintInvariantKind::try_from_name("planted_bezout_orthogonal");
///
/// // Assert
/// assert_eq!((erased.name(), erased.tag(), erased.exact_norm_claim_count()), ("erased_rz_linear", 1_u8, 7));
/// assert_eq!((bezout.name(), bezout.tag(), bezout.exact_norm_claim_count()), ("planted_bezout_orthogonal", 2_u8, 5));
/// assert_eq!(erased.claim_kinds().len(), 7);
/// assert_eq!(bezout.claim_kinds().len(), 5);
/// assert_eq!(parsed, Ok(Lnp22VeHintInvariantKind::PlantedBezoutOrthogonal));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lnp22VeHintInvariantKind {
    /// `R_Z`-erased linear `2`-column hint proving `(b_1, Φ_1, Φ_2)` alongside `a_head`, `e`, KEM coins, and stream noise (`"erased_rz_linear"`, tag `1`, `7` claims).
    ErasedRzLinear,
    /// Planted-Bézout orthogonal hint proving `w_⊥(e)` alongside `a_head`, `e`, KEM coins, and stream noise (`"planted_bezout_orthogonal"`, tag `2`, `5` claims).
    PlantedBezoutOrthogonal,
}

impl Lnp22VeHintInvariantKind {
    /// Complete ordered array of all `2` closed [`Lnp22VeHintInvariantKind`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 2] = [Self::ErasedRzLinear, Self::PlantedBezoutOrthogonal];
}

/// Two-arm return type for [`Lnp22VeHintInvariantKind::try_from_name`] and `TryFrom<&str> for Lnp22VeHintInvariantKind`.
pub type Lnp22VeHintInvariantKindTryFromNameReturn =
    Result<Lnp22VeHintInvariantKind, Lnp22VeProverError>;

/// Closed identifier naming each exact (`c_bar = 1, α_slack = 1`) integer-lifted `L2` norm claim in `LNP22` (`X29`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lnp22VeExactNormClaimKind {
    /// Head syndrome reconstruction vector `a_head ∈ R^ν` (`"head_syndrome_a_head"`, tag `1`).
    HeadSyndromeAHead,
    /// Full credential vector `e = (a_head, e_{rest}) ∈ R^μ` (`"full_credential_vector"`, tag `2`).
    FullCredentialVector,
    /// First hint scalar polynomial `b_1 ∈ R` under `ErasedRzLinear` (`"scalar_hint_b1"`, tag `3`).
    ScalarHintB1,
    /// Exact integer linear invariant `Φ_1(e) = 2 * a - z_top * b_1` under `ErasedRzLinear` (`"linear_invariant_phi1"`, tag `4`).
    LinearInvariantPhi1,
    /// Exact integer linear invariant `Φ_2(e) = m_2 * b_1 - 2 * b_2` under `ErasedRzLinear` (`"linear_invariant_phi2"`, tag `5`).
    LinearInvariantPhi2,
    /// Exact integer orthogonal invariant `w_⊥(e) = g_d * e - d_pub * ⟨d_pub, e⟩_R` under `PlantedBezoutOrthogonal` (`"orthogonal_invariant_w_perp"`, tag `6`).
    OrthogonalInvariantWPerp,
    /// `Module-LWE` KEM coin vector `(r_{kem, 0}, e_{kem, 0}, e_{kem, 1})` (`"envelope_kem_coins"`, tag `7`).
    EnvelopeKemCoins,
    /// `E81` stream masking noise vector `e_{str} ∈ R^{e_rest_len}` (`"stream_mask_noise"`, tag `8`).
    StreamMaskNoise,
}

impl Lnp22VeExactNormClaimKind {
    /// Complete ordered array of all `8` closed [`Lnp22VeExactNormClaimKind`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 8] = [
        Self::HeadSyndromeAHead,
        Self::FullCredentialVector,
        Self::ScalarHintB1,
        Self::LinearInvariantPhi1,
        Self::LinearInvariantPhi2,
        Self::OrthogonalInvariantWPerp,
        Self::EnvelopeKemCoins,
        Self::StreamMaskNoise,
    ];
}

/// Two-arm return type for [`Lnp22VeExactNormClaimKind::try_from_name`] and `TryFrom<&str> for Lnp22VeExactNormClaimKind`.
pub type Lnp22VeExactNormClaimKindTryFromNameReturn =
    Result<Lnp22VeExactNormClaimKind, Lnp22VeProverError>;

/// Closed identifier naming each fixed-width section of an `LNP22` proof transcript wire payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lnp22VeWireSection {
    /// Header + `BS33` `encode_commitment_frame` section for `(t_{A, 1}, t_B)` (`"commitment_frame"`, tag `1`).
    CommitmentFrame,
    /// Signed-bit-packed `Bin_1` projected response `z^{(e)}` (`"projected_range_response"`, tag `2`).
    ProjectedRangeResponse,
    /// `u64le`-packed composite CRT `2`-for-`1` trace-garbage evaluations `h_0..h_{λ/2-1}` (`"trace_garbage_evaluations"`, tag `3`).
    TraceGarbageEvaluations,
    /// `u64le`-packed composite CRT linear quadratic mask difference `d_1` (`"quadratic_mask_difference"`, tag `4`).
    QuadraticMaskDifference,
    /// `u64le`-packed composite CRT `w_1` high-bits masked round in `CompressingRegimeB` (`"high_bits_masked_round"`, tag `5`).
    HighBitsMaskedRound,
    /// Signed-bit-packed Ajtai opening vector `z_1` (`"opening_vector_z1"`, tag `6`).
    OpeningVectorZ1,
    /// Signed-bit-packed randomness opening vector `z_2` or `z_{2, 1}` (`"opening_vector_z2"`, tag `7`).
    OpeningVectorZ2,
    /// Signed-bit-packed half-open `(-m/2, m/2]` `MakeGHint_q` compression hints (`"compression_hints"`, tag `8`).
    CompressionHints,
    /// Signed-bit-packed `σ_{-1}`-symmetric challenge `c` (`"symmetric_challenge"`, tag `9`).
    SymmetricChallenge,
}

impl Lnp22VeWireSection {
    /// Complete ordered array of all `9` closed [`Lnp22VeWireSection`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 9] = [
        Self::CommitmentFrame,
        Self::ProjectedRangeResponse,
        Self::TraceGarbageEvaluations,
        Self::QuadraticMaskDifference,
        Self::HighBitsMaskedRound,
        Self::OpeningVectorZ1,
        Self::OpeningVectorZ2,
        Self::CompressionHints,
        Self::SymmetricChallenge,
    ];
}

/// Two-arm return type for [`Lnp22VeWireSection::try_from_name`] and `TryFrom<&str> for Lnp22VeWireSection`.
pub type Lnp22VeWireSectionTryFromNameReturn = Result<Lnp22VeWireSection, Lnp22VeProverError>;

/// Typed constructor parameters for [`Lnp22VeExactNormBounds::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Lnp22VeExactNormBoundsConstructorParams {
    /// Payload prime modulus `p` establishing `(p - 1) / 2` `a_head` and `(p - 5) / 16` `8 * e_{rest}` wrap-free ceilings.
    pub modulus: u64,
    /// Positive inclusive infinity bound `‖a_head‖_∞ <= (p - 1) / 2`.
    pub max_a_head_linf: u64,
    /// Positive inclusive infinity bound `‖e‖_∞ ∈ [max_a_head_linf, (p - 5) / 16]`.
    pub max_credential_linf: u64,
    /// Positive inclusive 1D coset perturbation infinity bound `‖r‖_∞ <= MAX_SECRET_PACKED_BOUND`.
    pub max_coset_r_linf: u64,
    /// Positive exact squared Euclidean bound `‖a_head‖_2^2 <= ((p - 1) / 2)^2`.
    pub max_a_head_l2_squared: u128,
    /// Positive exact squared Euclidean bound `‖e‖_2^2 ∈ [max_a_head_l2_squared, ((p - 5) / 16)^2]`.
    pub max_credential_l2_squared: u128,
    /// Positive exact squared Euclidean bound `‖b_1‖_2^2` under `ErasedRzLinear`.
    pub max_b1_l2_squared: u128,
    /// Positive exact squared Euclidean bound `‖Φ_1(e)‖_2^2` under `ErasedRzLinear`.
    pub max_phi1_l2_squared: u128,
    /// Positive exact squared Euclidean bound `‖Φ_2(e)‖_2^2` under `ErasedRzLinear`.
    pub max_phi2_l2_squared: u128,
    /// Positive exact squared Euclidean bound `‖w_⊥(e)‖_2^2` under `PlantedBezoutOrthogonal`.
    pub max_w_perp_l2_squared: u128,
    /// Positive exact squared Euclidean bound `‖(r_{kem, 0}, e_{kem, 0}, e_{kem, 1})‖_2^2`.
    pub max_kem_coins_l2_squared: u128,
    /// Positive exact squared Euclidean bound `‖e_{str}‖_2^2`.
    pub max_stream_noise_l2_squared: u128,
}

/// Two-arm return type for [`Lnp22VeExactNormBounds::try_new`].
pub type Lnp22VeExactNormBoundsTryNewReturn = Result<Lnp22VeExactNormBounds, Lnp22VeProverError>;

/// Validated exact (`c_bar = 1, α_slack = 1`) `L_∞` and squared `L_2` norm-bound bundle for `1`-step unchained
/// `LNP22` verifiable encryption (`X29`).
///
/// # Examples
///
/// ```
/// // Covers: X29, BRANCH-NORM-BOUNDS-VALID, BRANCH-NORM-BOUNDS-INVALID
/// // Contract: Lnp22VeExactNormBounds::try_new admits wrap-free exact thresholds and refuses bounds exceeding (p - 5) / 16.
/// // Arrange: C12_CAT3_STAT_P (1_073_741_789) with valid wrap-free bounds and an invalid max_credential_linf above (p - 5) / 16.
/// // Act: call Lnp22VeExactNormBounds::try_new on both parameter structs.
/// // Assert: valid thresholds construct Ok(bounds) while oversized max_credential_linf fails with ExactNormThresholdInvalid.
/// use lattice_capability::lnp22_ve_prover::{
///     Lnp22VeExactNormBounds, Lnp22VeExactNormBoundsConstructorParams, Lnp22VeProverError,
/// };
/// use lattice_capability::ntt_ring::C12_CAT3_STAT_P;
///
/// // Arrange
/// let valid = Lnp22VeExactNormBoundsConstructorParams {
///     modulus: C12_CAT3_STAT_P,
///     max_a_head_linf: 8_388_607,
///     max_credential_linf: 8_388_607,
///     max_coset_r_linf: 512,
///     max_a_head_l2_squared: 66_000_000_000_000,
///     max_credential_l2_squared: 472_000_000_000_000,
///     max_b1_l2_squared: 16_777_216,
///     max_phi1_l2_squared: 7_552_000_000_000_000,
///     max_phi2_l2_squared: 1_073_741_824,
///     max_w_perp_l2_squared: 1_u128 << 84,
///     max_kem_coins_l2_squared: 9_216,
///     max_stream_noise_l2_squared: 45_056,
/// };
/// let mut invalid = valid;
/// invalid.max_credential_linf = C12_CAT3_STAT_P;
///
/// // Act
/// let ok_bounds = Lnp22VeExactNormBounds::try_new(valid)?;
/// let refused = Lnp22VeExactNormBounds::try_new(invalid);
///
/// // Assert
/// assert_eq!(ok_bounds.max_credential_linf(), 8_388_607);
/// assert_eq!(refused, Err(Lnp22VeProverError::ExactNormThresholdInvalid));
/// # Ok::<(), Lnp22VeProverError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lnp22VeExactNormBounds {
    pub(super) max_a_head_linf: u64,
    pub(super) max_credential_linf: u64,
    pub(super) max_coset_r_linf: u64,
    pub(super) max_a_head_l2_squared: u128,
    pub(super) max_credential_l2_squared: u128,
    pub(super) max_b1_l2_squared: u128,
    pub(super) max_phi1_l2_squared: u128,
    pub(super) max_phi2_l2_squared: u128,
    pub(super) max_w_perp_l2_squared: u128,
    pub(super) max_kem_coins_l2_squared: u128,
    pub(super) max_stream_noise_l2_squared: u128,
}

/// Typed constructor parameters for [`Lnp22VeParameterSet::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lnp22VeParameterSetConstructorParams {
    /// Post-quantum security capability choice (`ModuleLweCat3` or `ModuleLweCat5`).
    pub capability_choice: AlgebraicCapabilityChoice,
    /// Primary pure-PQ `Lnp22VeCat{3,5}Regime{B,A}` [`VerifierForm`].
    pub primary_verifier_form: VerifierForm,
    /// Active `C12-MP` `∞`-hop kernel-hint invariant relation (`ErasedRzLinear` or `PlantedBezoutOrthogonal`).
    pub hint_invariant_kind: Lnp22VeHintInvariantKind,
    /// Validated `Primary256` `FiveModEight` payload prime ring `R_p`.
    pub payload_ring: PrimeRingDescriptor,
    /// Validated `Primary256` `CompositeCrt(p, q_2)` `ABDLOP` parameter set.
    pub abdlop: AbdlopParameterSet,
    /// `C12-MP` module rank `ν` (`3..=63`).
    pub module_rank: usize,
    /// `I_ν`-omitted `C12-MP` credential tail polynomial count `μ - ν` (`3..=96`).
    pub e_rest_len: usize,
    /// Recipient `Module-LWE` rank `ν_{env}` (`3..=8`).
    pub nu_env: usize,
    /// Exact (`c_bar = 1, α_slack = 1`) integer norm bounds across active claims.
    pub norm_bounds: Lnp22VeExactNormBounds,
    /// Deterministic rejection-sampling trial budget (`1..=256`).
    pub max_rejection_trials: usize,
}

/// Two-arm return type for [`Lnp22VeParameterSet::try_new`] and [`Lnp22VeParameterSet::from_preset`].
pub type Lnp22VeParameterSetTryNewReturn = Result<Lnp22VeParameterSet, Lnp22VeProverError>;

/// Validated `LNP22` verifiable-encryption parameter set over `p | q` composite CRT with precomputed signed
/// bit-packing widths and secret-independent `encoded_proof_byte_length`.
///
/// # Examples
///
/// ```
/// // Covers: CR-09, X29, BRANCH-PARAMETER-SET-VALID-AND-PRESETS
/// // Contract: Lnp22VeParameterSet::from_preset constructs verified Regime B and Regime A parameter sets within shared-product wire bounds.
/// // Arrange: Lnp22VeParameterPreset::SubgaussianCat3RegimeB and Lnp22VeParameterPreset::SubgaussianCat5RegimeA.
/// // Act: instantiate both parameter sets via Lnp22VeParameterSet::from_preset.
/// // Assert: Regime B proof width lies in 16_384..=524_288 and Regime A proof width lies in 32_768..=1_048_576.
/// use lattice_capability::abdlop_commitment::AbdlopBindingRegime;
/// use lattice_capability::lnp22_ve_prover::{
///     Lnp22VeParameterPreset, Lnp22VeParameterSet, Lnp22VeProverError,
/// };
/// use protocol_products::delivery_statements::{
///     MAX_LNP22_REGIME_A_PROOF_BYTES, MAX_LNP22_REGIME_B_PROOF_BYTES,
///     MIN_LNP22_REGIME_A_PROOF_BYTES, MIN_LNP22_REGIME_B_PROOF_BYTES,
/// };
///
/// // Arrange
/// let preset_b = Lnp22VeParameterPreset::SubgaussianCat3RegimeB;
/// let preset_a = Lnp22VeParameterPreset::SubgaussianCat5RegimeA;
///
/// // Act
/// let params_b = Lnp22VeParameterSet::from_preset(preset_b)?;
/// let params_a = Lnp22VeParameterSet::from_preset(preset_a)?;
///
/// // Assert
/// assert_eq!(params_b.binding_regime(), AbdlopBindingRegime::CompressingRegimeB);
/// assert!((MIN_LNP22_REGIME_B_PROOF_BYTES..=MAX_LNP22_REGIME_B_PROOF_BYTES)
///     .contains(&params_b.encoded_proof_byte_length()));
/// assert_eq!(params_a.binding_regime(), AbdlopBindingRegime::StatisticallyBindingRegimeA);
/// assert!((MIN_LNP22_REGIME_A_PROOF_BYTES..=MAX_LNP22_REGIME_A_PROOF_BYTES)
///     .contains(&params_a.encoded_proof_byte_length()));
/// # Ok::<(), Lnp22VeProverError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lnp22VeParameterSet {
    pub(super) capability_choice: AlgebraicCapabilityChoice,
    pub(super) primary_verifier_form: VerifierForm,
    pub(super) binding_regime: AbdlopBindingRegime,
    pub(super) hint_invariant_kind: Lnp22VeHintInvariantKind,
    pub(super) payload_ring: PrimeRingDescriptor,
    pub(super) abdlop: AbdlopParameterSet,
    pub(super) module_rank: usize,
    pub(super) e_rest_len: usize,
    pub(super) nu_env: usize,
    pub(super) kem_message_scale: u64,
    pub(super) max_kem_noise: u64,
    pub(super) norm_bounds: Lnp22VeExactNormBounds,
    pub(super) max_rejection_trials: usize,
    pub(super) z1_coeff_bound: u64,
    pub(super) z2_coeff_bound: u64,
    pub(super) projection_coeff_bound: u64,
    pub(super) hint_coeff_bound: u64,
    pub(super) z1_signed_pack_bits: u32,
    pub(super) z2_signed_pack_bits: u32,
    pub(super) projection_signed_pack_bits: u32,
    pub(super) hint_signed_pack_bits: u32,
    pub(super) challenge_signed_pack_bits: u32,
    pub(super) encoded_proof_byte_length: usize,
}
