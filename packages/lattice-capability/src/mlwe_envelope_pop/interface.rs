//! Public bounds, scaling and domain-customization constants, closed `Module-LWE` security-category/preset/component
//! identifiers, and validated parameter, matrix, public-key, and `T1` PoP registration-context types for [`super`].

use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, MLWE_MATRIX_SEED_B_BYTES,
};

use crate::abdlop_commitment::AbdlopParameterSet;
use crate::ntt_ring::{NttPolynomial, PrimeRingDescriptor, RingPolynomial};

pub use super::interface_containers::{
    MlweEnvelopeCiphertext, MlweEnvelopeCiphertextConstructorParams,
    MlweEnvelopeCiphertextTryNewReturn, MlweEnvelopePopEngine,
    MlweEnvelopePopEngineConstructorParams, MlweRecipientSecretKey,
    MlweRecipientSecretKeyConstructorParams, MlweRecipientSecretKeyTryNewReturn,
    MlweSampledWrapCoins, MlweSampledWrapCoinsConstructorParams, MlweSampledWrapCoinsTryNewReturn,
    MlweSingleUseMaskError, MlweSingleUseMaskErrorConstructorParams, MlweT1PopProof,
    MlweT1PopProofConstructorParams, MlweT1PopProofTryNewReturn, MlweUnmaskedCredential,
    MlweUnmaskedCredentialConstructorParams, MlweUnmaskedCredentialTryNewReturn,
};
pub use super::interface_error::MlweEnvelopePopError;

/// Minimum admitted `Module-LWE` recipient rank `ν_{env}` (`3`, ensuring `3 * 96 = 288 >= MIN_MLWE_SECRET_KEY_BYTES`).
pub const MIN_MLWE_NU_ENV: usize = 3;

/// Inclusive maximum admitted `Module-LWE` recipient rank `ν_{env}` (`8`).
pub const MAX_MLWE_NU_ENV: usize = 8;

/// Default `NIST` Category 3 `Module-LWE` recipient rank `ν_{env}` (`4`).
pub const MLWE_CAT3_NU_ENV: usize = 4;

/// Default `NIST` Category 5 `Module-LWE` recipient rank `ν_{env}` (`6`).
pub const MLWE_CAT5_NU_ENV: usize = 6;

/// Balanced ternary radix base `3` encoding `m_{eph} = ∑_{j=0}^{ν_{env}-1} 3^j · s_{eph, j}` (`CR-04`).
pub const TERNARY_RADIX_BASE: u64 = 3;

/// `E81` §4.1 linear stream-payload scaling factor `8` (`ct_{pay} = A_{str} · s_{eph} + e_{str} + 8 · e_{rest} mod p`).
pub const STREAM_PAYLOAD_SCALE: u64 = 8;

/// Half-scale integer rounding offset `4` for `1`-step `(w_{pay} + 4).div_euclid(8)` unmasking (`‖e_{str}‖_∞ <= 2 < 4`).
pub const STREAM_ROUNDING_OFFSET: u64 = 4;

/// Exact byte length of `64`-byte (`512`-bit) suite, signer-commitment, public-key, and parameter-set digests (`64`).
pub const POP_BINDING_DIGEST_BYTES: usize = 64;

/// Exact byte length of an EVM `20`-byte recipient principal identifier (`20`).
pub const EVM_PRINCIPAL_BYTES: usize = 20;

/// Exact byte length of a `64`-byte post-quantum protocol recipient principal identifier (`64`).
pub const PQ_PRINCIPAL_BYTES: usize = 64;

/// Inclusive upper bound on deterministic `0x09` `T1` PoP rejection-sampling trials (`256`).
pub const MAX_POP_REJECTION_TRIALS: usize = 256;

/// Exact constant-coefficient evaluation count contributed by `evaluate_exact_norm_residuals` (`2`).
pub const POP_EXACT_NORM_EVALUATION_COUNT: usize = 2;

/// Exact constant-coefficient evaluation count enforcing `b^{(e)}[1..=255] == 0` (`255`).
pub const POP_BIMODAL_SIGN_EVALUATION_COUNT: usize = 255;

/// Verified `C12-MP` Category 3 statistical (`G_FO`) `I_ν`-omitted credential tail length `μ - ν` (`44`).
pub const C12_CAT3_STAT_E_REST_LEN: usize = 44;

/// Verified `C12-MP` Category 3 Cauchy–Schwarz zero-error `I_ν`-omitted credential tail length `μ - ν` (`50`).
pub const C12_CAT3_CS_E_REST_LEN: usize = 50;

/// Verified `C12-MP` Category 5 statistical (`G_FO`) `I_ν`-omitted credential tail length `μ - ν` (`52`).
pub const C12_CAT5_STAT_E_REST_LEN: usize = 52;

/// Verified `C12-MP` Category 5 Cauchy–Schwarz zero-error `I_ν`-omitted credential tail length `μ - ν` (`68`).
pub const C12_CAT5_CS_E_REST_LEN: usize = 68;

/// Default `C12-MP` credential tail coefficient magnitude ceiling `2^{23} - 1` (`8_388_607`, `<= (p - 5) / 16` across all `E93` primes).
pub const DEFAULT_C12_PAYLOAD_ABS_BOUND: u64 = 8_388_607;

/// Domain-separation tag expanding recipient public matrix `B_0 ∈ R_p^{ν_{env} × ν_{env}}` via `SHAKE256`.
pub const MLWE_B0_DOMAIN_TAG: &[u8] = b"CT-MLWE-ENVELOPE-B0-V1";

/// Domain-separation tag expanding `E81` stream matrix `A_{str} ∈ R_p^{e\_rest\_len × ν_{env}}` via `SHAKE256`.
pub const MLWE_A_STR_DOMAIN_TAG: &[u8] = b"CT-MLWE-ENVELOPE-A-STR-V1";

/// Domain-separation tag deriving `(matrix_seed_b, s_B, e_B)` in deterministic recipient key generation.
pub const MLWE_KEYGEN_DOMAIN_TAG: &[u8] = b"CT-MLWE-ENVELOPE-KEYGEN-V1";

/// Domain-separation tag deriving `(s_{eph}, r_{kem, 0}, e_{kem, 0}, e_{kem, 1}, e_{str})` wrap coins.
pub const MLWE_WRAP_COINS_DOMAIN_TAG: &[u8] = b"CT-MLWE-ENVELOPE-COINS-V1";

/// Protocol context tag binding `0x09` `ctMlwePopVerify` `T1` short-key PoP `E84` `cSHAKE256-512` QROM transcripts.
pub const MLWE_T1_POP_CONTEXT_TAG: &[u8] = b"CT-MLWE-T1-POP-0X09-V1";

/// Closed `NIST` post-quantum `Module-LWE` security category (`Cat3` or `Cat5`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04@v2, LC-08, BRANCH-SECURITY-CATEGORY-METADATA, BRANCH-SECURITY-CATEGORY-NAME-KNOWN, BRANCH-SECURITY-CATEGORY-FROM-ALGEBRA-ADMITTED, BRANCH-CLOSED-SET-ORDER
/// // Contract: MlweSecurityCategory exposes canonical spellings, ascending tags, default ranks, boundary text admission, and envelope-algebra mapping.
/// // Arrange: MlweSecurityCategory::ALL and EnvelopeAlgebraIdentifier::DualModuleLweBls12_381.
/// // Act: inspect (name, tag, default_nu_env), call try_from_name("mlwe_cat3"), and call try_from_envelope_algebra.
/// // Assert: Cat3 is ("mlwe_cat3", 1, 4), Cat5 is ("mlwe_cat5", 2, 6), ALL ascends, and DualModuleLweBls12_381 maps to Cat5.
/// use lattice_capability::mlwe_envelope_pop::MlweSecurityCategory;
/// use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
///
/// // Arrange
/// let all = MlweSecurityCategory::ALL;
///
/// // Act
/// let cat3_meta = (all[0].name(), all[0].tag(), all[0].default_nu_env());
/// let cat5_meta = (all[1].name(), all[1].tag(), all[1].default_nu_env());
/// let by_name = MlweSecurityCategory::try_from_name("mlwe_cat3");
/// let from_dual = MlweSecurityCategory::try_from_envelope_algebra(
///     EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
/// );
///
/// // Assert
/// assert_eq!(cat3_meta, ("mlwe_cat3", 1_u8, 4));
/// assert_eq!(cat5_meta, ("mlwe_cat5", 2_u8, 6));
/// assert!(all[0] < all[1]);
/// assert_eq!(by_name, Ok(MlweSecurityCategory::Cat3));
/// assert_eq!(from_dual, Ok(MlweSecurityCategory::Cat5));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlweSecurityCategory {
    /// `NIST` Category 3 `Module-LWE` (`"mlwe_cat3"`, tag `1`, default `ν_{env} = 4`).
    Cat3,
    /// `NIST` Category 5 `Module-LWE` (`"mlwe_cat5"`, tag `2`, default `ν_{env} = 6`).
    Cat5,
}

impl MlweSecurityCategory {
    /// Complete ordered array of all `2` closed [`MlweSecurityCategory`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 2] = [Self::Cat3, Self::Cat5];
}

/// Two-arm return type for [`MlweSecurityCategory::try_from_name`] and `TryFrom<&str> for MlweSecurityCategory`.
pub type MlweSecurityCategoryTryFromNameReturn = Result<MlweSecurityCategory, MlweEnvelopePopError>;

/// Two-arm return type for [`MlweSecurityCategory::try_from_envelope_algebra`].
pub type MlweSecurityCategoryFromAlgebraReturn = Result<MlweSecurityCategory, MlweEnvelopePopError>;

/// Closed verified `E93`/`E94` `Module-LWE` envelope and `T1` short-key PoP parameter preset identifier.
///
/// # Examples
///
/// ```
/// // Covers: CR-04@v2, LC-08, BRANCH-PRESET-METADATA, BRANCH-PRESET-NAME-KNOWN, BRANCH-CLOSED-SET-ORDER
/// // Contract: MlweParameterPreset maps all 4 verified presets to canonical spellings, ascending tags, and security categories.
/// // Arrange: MlweParameterPreset::ALL across all 4 presets.
/// // Act: inspect (name, tag, security_category) on first and last presets and admit "cat5_subgaussian_fo".
/// // Assert: tags ascend 1..=4, ALL is strictly ascending, and admission returns Cat5SubgaussianFo.
/// use lattice_capability::mlwe_envelope_pop::{MlweParameterPreset, MlweSecurityCategory};
///
/// // Arrange
/// let all = MlweParameterPreset::ALL;
///
/// // Act
/// let first = (all[0].name(), all[0].tag(), all[0].security_category());
/// let last = (all[3].name(), all[3].tag(), all[3].security_category());
/// let admitted = MlweParameterPreset::try_from_name("cat5_subgaussian_fo");
///
/// // Assert
/// assert_eq!(first, ("cat3_subgaussian_fo", 1_u8, MlweSecurityCategory::Cat3));
/// assert_eq!(last, ("cat5_cauchy_schwarz_zero_error", 4_u8, MlweSecurityCategory::Cat5));
/// assert!(all.windows(2).all(|w| w[0] < w[1] && w[0].tag() < w[1].tag()));
/// assert_eq!(admitted, Ok(MlweParameterPreset::Cat5SubgaussianFo));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlweParameterPreset {
    /// Category 3 sub-Gaussian `G_FO` statistical preset (`"cat3_subgaussian_fo"`, tag `1`, `p = 1_073_741_789`, `e_rest_len = 44`).
    Cat3SubgaussianFo,
    /// Category 3 Cauchy–Schwarz zero-error computational-soundness preset (`"cat3_cauchy_schwarz_zero_error"`, tag `2`, `p = 17_179_869_053`, `e_rest_len = 50`).
    Cat3CauchySchwarzZeroError,
    /// Category 5 sub-Gaussian `G_FO` statistical preset (`"cat5_subgaussian_fo"`, tag `3`, `p = 4_294_967_197`, `e_rest_len = 52`).
    Cat5SubgaussianFo,
    /// Category 5 Cauchy–Schwarz zero-error computational-soundness preset (`"cat5_cauchy_schwarz_zero_error"`, tag `4`, `p = 34_359_737_917`, `e_rest_len = 68`).
    Cat5CauchySchwarzZeroError,
}

impl MlweParameterPreset {
    /// Complete ordered array of all `4` closed [`MlweParameterPreset`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 4] = [
        Self::Cat3SubgaussianFo,
        Self::Cat3CauchySchwarzZeroError,
        Self::Cat5SubgaussianFo,
        Self::Cat5CauchySchwarzZeroError,
    ];
}

/// Two-arm return type for [`MlweParameterPreset::try_from_name`] and `TryFrom<&str> for MlweParameterPreset`.
pub type MlweParameterPresetTryFromNameReturn = Result<MlweParameterPreset, MlweEnvelopePopError>;

/// Closed identifier enumerating the `6` bit-packed boundary components validated by [`MlweEnvelopeParameterSet`].
///
/// # Examples
///
/// ```
/// // Covers: CR-04@v2, BRANCH-PACKED-COMPONENT-METADATA, BRANCH-PACKED-COMPONENT-NAME-KNOWN, BRANCH-CLOSED-SET-ORDER
/// // Contract: MlwePackedComponent maps all 6 packed components to canonical spellings and ascending 1..=6 tags.
/// // Arrange: MlwePackedComponent::ALL across all 6 components.
/// // Act: inspect (name, tag) on PublicVectorTb and WrapCoins and admit "payload_stream_ct_pay".
/// // Assert: tags ascend 1..=6, ALL is strictly ascending, and admission returns PayloadStreamCtPay.
/// use lattice_capability::mlwe_envelope_pop::MlwePackedComponent;
///
/// // Arrange
/// let all = MlwePackedComponent::ALL;
///
/// // Act
/// let first = (all[0].name(), all[0].tag());
/// let last = (all[5].name(), all[5].tag());
/// let admitted = MlwePackedComponent::try_from_name("payload_stream_ct_pay");
///
/// // Assert
/// assert_eq!(first, ("public_vector_t_b", 1_u8));
/// assert_eq!(last, ("wrap_coins", 6_u8));
/// assert!(all.windows(2).all(|w| w[0] < w[1] && w[0].tag() < w[1].tag()));
/// assert_eq!(admitted, Ok(MlwePackedComponent::PayloadStreamCtPay));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlwePackedComponent {
    /// Recipient `Module-LWE` public vector `t_B` (`"public_vector_t_b"`, tag `1`, `1_024..=16_384` B).
    PublicVectorTb,
    /// Recipient short `CBD_2` secret key `s_B` (`"secret_key_s_b"`, tag `2`, `256..=24_576` B).
    SecretKeySb,
    /// Ephemeral-seed KEM header `ct_{kem} = (u_{kem}, v_{kem})` (`"kem_ciphertext_ct_kem"`, tag `3`, `1_024..=32_768` B).
    KemCiphertextCtKem,
    /// `E81` `I_ν`-omitted payload stream `ct_{pay}` (`"payload_stream_ct_pay"`, tag `4`, `4_096..=131_072` B).
    PayloadStreamCtPay,
    /// `C12-MP` `I_ν`-omitted credential tail `e_{rest}` (`"credential_e_rest"`, tag `5`, `4_096..=131_072` B).
    CredentialERest,
    /// Sampled `Module-LWE` wrap coins `(s_{eph}, r_{kem, 0}, e_{kem, 0}, e_{kem, 1}, e_{str})` (`"wrap_coins"`, tag `6`, `256..=65_536` B).
    WrapCoins,
}

impl MlwePackedComponent {
    /// Complete ordered array of all `6` closed [`MlwePackedComponent`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 6] = [
        Self::PublicVectorTb,
        Self::SecretKeySb,
        Self::KemCiphertextCtKem,
        Self::PayloadStreamCtPay,
        Self::CredentialERest,
        Self::WrapCoins,
    ];
}

/// Two-arm return type for [`MlwePackedComponent::try_from_name`] and `TryFrom<&str> for MlwePackedComponent`.
pub type MlwePackedComponentTryFromNameReturn = Result<MlwePackedComponent, MlweEnvelopePopError>;

/// Typed constructor parameters for [`MlweEnvelopeParameterSet::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlweEnvelopeParameterSetConstructorParams {
    /// Target `NIST` post-quantum `Module-LWE` security category (`Cat3` or `Cat5`).
    pub security_category: MlweSecurityCategory,
    /// Primary `Primary256` `FiveModEight` prime ring `R_p` for keys, KEM headers, and `E81` payload streams.
    pub payload_ring: PrimeRingDescriptor,
    /// Recipient `Module-LWE` rank `ν_{env}` (`MIN_MLWE_NU_ENV..=MAX_MLWE_NU_ENV`).
    pub nu_env: usize,
    /// `I_ν`-omitted `C12-MP` credential tail polynomial count `μ - ν` (`1..=MAX_MODULE_DIMENSION`).
    pub e_rest_len: usize,
    /// Inclusive credential tail amplitude ceiling `<= (p - 5) / 16`.
    pub payload_abs_bound: u64,
    /// Composite CRT `ABDLOP` parameter set over `q_{pop} = p * q_{2, pop}` for `0x09` `T1` short-key PoP.
    pub pop_abdlop: AbdlopParameterSet,
    /// Exact squared Euclidean `L2` bound `B_{pop}^2` on `(s_B, e_B)` (`>= 8 * nu_env * 256`, `2 * B_{pop} < p`).
    pub pop_bound_squared: u128,
    /// Deterministic `T1` PoP rejection-sampling trial budget (`1..=MAX_POP_REJECTION_TRIALS`).
    pub max_pop_rejection_trials: usize,
}

/// Two-arm return type for [`MlweEnvelopeParameterSet::try_new`] and [`MlweEnvelopeParameterSet::from_preset`].
pub type MlweEnvelopeParameterSetTryNewReturn =
    Result<MlweEnvelopeParameterSet, MlweEnvelopePopError>;

/// Validated `Module-LWE` recipient-key, `E81` `I_ν`-omitted stream-envelope, and `0x09` `T1` short-key PoP parameter set.
///
/// # Examples
///
/// ```
/// // Covers: CR-04@v2, LC-08, BRANCH-PARAM-VALID-AND-PRESET
/// // Contract: MlweEnvelopeParameterSet::from_preset builds verified Category 3 and Category 5 parameter sets with exact byte widths.
/// // Arrange: MlweParameterPreset::Cat3SubgaussianFo and MlweParameterPreset::Cat5SubgaussianFo.
/// // Act: instantiate both parameter sets via MlweEnvelopeParameterSet::from_preset.
/// // Assert: Cat3 has nu_env 4, t_b_packed_bytes 3840, secret_key_packed_bytes 384; Cat5 has nu_env 6, t_b_packed_bytes 6144, secret_key_packed_bytes 576.
/// use lattice_capability::mlwe_envelope_pop::{
///     MlweEnvelopeParameterSet, MlweEnvelopePopError, MlweParameterPreset, MlweSecurityCategory,
/// };
///
/// // Arrange
/// let cat3_preset = MlweParameterPreset::Cat3SubgaussianFo;
/// let cat5_preset = MlweParameterPreset::Cat5SubgaussianFo;
///
/// // Act
/// let cat3 = MlweEnvelopeParameterSet::from_preset(cat3_preset)?;
/// let cat5 = MlweEnvelopeParameterSet::from_preset(cat5_preset)?;
///
/// // Assert
/// assert_eq!(cat3.security_category(), MlweSecurityCategory::Cat3);
/// assert_eq!((cat3.nu_env(), cat3.t_b_packed_bytes(), cat3.secret_key_packed_bytes()), (4, 3_840, 384));
/// assert_eq!(cat5.security_category(), MlweSecurityCategory::Cat5);
/// assert_eq!((cat5.nu_env(), cat5.t_b_packed_bytes(), cat5.secret_key_packed_bytes()), (6, 6_144, 576));
/// # Ok::<(), MlweEnvelopePopError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlweEnvelopeParameterSet {
    /// Validated `Module-LWE` security category.
    pub(super) security_category: MlweSecurityCategory,
    /// Validated `Primary256` `FiveModEight` payload prime ring `R_p`.
    pub(super) payload_ring: PrimeRingDescriptor,
    /// Validated recipient `Module-LWE` rank `ν_{env}` (`3..=8`).
    pub(super) nu_env: usize,
    /// Validated `I_ν`-omitted credential tail dimension `μ - ν` (`1..=256`).
    pub(super) e_rest_len: usize,
    /// Validated inclusive payload coefficient bound `<= (p - 5) / 16`.
    pub(super) payload_abs_bound: u64,
    /// Exact balanced base-`3` scaling factor `Δ_{kem} = ⌊p / 3^{ν_{env}}⌋`.
    pub(super) kem_message_scale: u64,
    /// Exact worst-case KEM noise bound `8 * ν_{env} * 256 + 2` (`< Δ_{kem} / 2`).
    pub(super) max_kem_noise: u64,
    /// Validated `Primary256` `CompositeCrt(p, q_{2, pop})` `ABDLOP` parameter set for `T1` PoP.
    pub(super) pop_abdlop: AbdlopParameterSet,
    /// Validated squared `L2` norm bound `B_{pop}^2` on `(s_B, e_B)`.
    pub(super) pop_bound_squared: u128,
    /// Validated deterministic `T1` PoP rejection-sampling trial budget (`1..=256`).
    pub(super) max_pop_rejection_trials: usize,
    /// Exact bit-packed byte width of public vector `t_B` (`1_024..=16_384`).
    pub(super) t_b_packed_bytes: usize,
    /// Exact signed bit-packed byte width of short secret key `s_B` (`256..=24_576`).
    pub(super) secret_key_packed_bytes: usize,
    /// Exact bit-packed byte width of `ct_{kem} = (u_{kem}, v_{kem})` (`1_024..=32_768`).
    pub(super) ct_kem_packed_bytes: usize,
    /// Exact bit-packed byte width of `ct_{pay}` (`4_096..=131_072`).
    pub(super) ct_pay_packed_bytes: usize,
    /// Exact signed bit-packed byte width of `e_{rest}` (`4_096..=131_072`).
    pub(super) e_rest_packed_bytes: usize,
    /// Exact signed bit-packed byte width of wrap coins (`256..=65_536`).
    pub(super) wrap_coins_packed_bytes: usize,
}

/// Deterministically expanded recipient `Module-LWE` public matrix `B_0 ∈ R_p^{ν_{env} × ν_{env}}` with precomputed NTT forms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlweRecipientPublicMatrix {
    /// Governing validated `Module-LWE` parameter set.
    pub(super) parameters: MlweEnvelopeParameterSet,
    /// Non-zero `32`-byte public expansion seed `matrix_seed_b`.
    pub(super) matrix_seed_b: [u8; MLWE_MATRIX_SEED_B_BYTES],
    /// Coefficient-domain rows `B_0[row][col]`.
    pub(super) rows: Vec<Vec<RingPolynomial>>,
    /// Precomputed forward-NTT rows of `B_0` (for `B_0 · r_{kem, 0}`).
    pub(super) ntt_rows: Vec<Vec<NttPolynomial>>,
    /// Precomputed forward-NTT columns of `B_0` / rows of `B_0^T` (for `B_0^T · s_B`).
    pub(super) transpose_ntt_rows: Vec<Vec<NttPolynomial>>,
}

/// Deterministically expanded `E81` `I_ν`-omitted stream matrix `A_{str} ∈ R_p^{e\_rest\_len × ν_{env}}` with precomputed NTT rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlweStreamMatrix {
    /// Governing validated `Module-LWE` parameter set.
    pub(super) parameters: MlweEnvelopeParameterSet,
    /// Non-zero `64`-byte deployment `C12-MP` parameter-set digest.
    pub(super) parameter_set_digest: [u8; POP_BINDING_DIGEST_BYTES],
    /// Non-zero `32`-byte recipient public matrix seed `matrix_seed_b`.
    pub(super) matrix_seed_b: [u8; MLWE_MATRIX_SEED_B_BYTES],
    /// Coefficient-domain rows `A_{str}[row][col]`.
    pub(super) rows: Vec<Vec<RingPolynomial>>,
    /// Precomputed forward-NTT rows of `A_{str}` (for `A_{str} · s_{eph}`).
    pub(super) ntt_rows: Vec<Vec<NttPolynomial>>,
}

/// Typed constructor parameters for [`MlweRecipientPublicKey::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlweRecipientPublicKeyConstructorParams {
    /// Governing validated `Module-LWE` parameter set.
    pub parameters: MlweEnvelopeParameterSet,
    /// Non-zero `32`-byte public matrix seed `matrix_seed_b`.
    pub matrix_seed_b: [u8; MLWE_MATRIX_SEED_B_BYTES],
    /// Canonical `R_p` public vector polynomials `t_B = B_0^T · s_B + e_B mod p`.
    pub t_b_polynomials: Vec<RingPolynomial>,
    /// Bit-packed `t_B` wire bytes (`1_024..=16_384` B).
    pub public_vector_t_b: Vec<u8>,
}

/// Two-arm return type for [`MlweRecipientPublicKey::try_new`].
pub type MlweRecipientPublicKeyTryNewReturn = Result<MlweRecipientPublicKey, MlweEnvelopePopError>;

/// Validated compact `(matrix_seed_b, t_B)` `Module-LWE` recipient public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlweRecipientPublicKey {
    /// Governing validated `Module-LWE` parameter set.
    pub(super) parameters: MlweEnvelopeParameterSet,
    /// Non-zero `32`-byte public matrix seed `matrix_seed_b`.
    pub(super) matrix_seed_b: [u8; MLWE_MATRIX_SEED_B_BYTES],
    /// Canonical `R_p` public vector polynomials `t_B`.
    pub(super) t_b_polynomials: Vec<RingPolynomial>,
    /// Canonical bit-packed `t_B` bytes.
    pub(super) public_vector_t_b: Vec<u8>,
}

/// Typed constructor parameters for [`MlwePopRegistrationContext::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlwePopRegistrationContextConstructorParams {
    /// `Module-LWE`-backed recipient delivery algebra (`ModuleLweCat3`, `ModuleLweCat5`, or `DualModuleLweBls12_381`).
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Non-zero `64`-byte compatibility suite identifier digest.
    pub suite_id_bytes: [u8; POP_BINDING_DIGEST_BYTES],
    /// Nonzero wire discriminant identifying the recipient principal form.
    pub principal_wire_code: u8,
    /// Non-zero `20`-byte (`EVM_PRINCIPAL_BYTES`) or `64`-byte (`PQ_PRINCIPAL_BYTES`) recipient principal bytes.
    pub principal_bytes: Vec<u8>,
    /// Nonzero wire discriminant identifying the authorizing signer key-commitment form.
    pub signer_commitment_wire_code: u8,
    /// Nonzero signature-scheme code point authorizing recipient registration.
    pub signer_scheme_id: u16,
    /// Non-zero `64`-byte authorizing signer key commitment.
    pub signer_key_commitment_bytes: [u8; POP_BINDING_DIGEST_BYTES],
    /// Non-zero `64`-byte digest of the registered recipient public key product.
    pub public_key_digest: [u8; POP_BINDING_DIGEST_BYTES],
}

/// Two-arm return type for [`MlwePopRegistrationContext::try_new`].
pub type MlwePopRegistrationContextTryNewReturn =
    Result<MlwePopRegistrationContext, MlweEnvelopePopError>;

/// Validated `0x09` `ctMlwePopVerify` `T1` short-key proof-of-possession registration statement context (`LC-08`).
///
/// # Examples
///
/// ```
/// // Covers: LC-08, BRANCH-REGISTRATION-CONTEXT-VALID, BRANCH-REGISTRATION-CONTEXT-INVALID
/// // Contract: MlwePopRegistrationContext::try_new admits non-zero Module-LWE registration contexts and refuses non-MLWE algebras.
/// // Arrange: valid ModuleLweCat3 20-byte EVM principal context and refused ElGamalBls12_381 context.
/// // Act: call MlwePopRegistrationContext::try_new on both parameter structs.
/// // Assert: ModuleLweCat3 returns Ok with Cat3 security_category while ElGamalBls12_381 fails with UnsupportedEnvelopeAlgebra.
/// use lattice_capability::mlwe_envelope_pop::{
///     EVM_PRINCIPAL_BYTES, MlweEnvelopePopError, MlwePopRegistrationContext,
///     MlwePopRegistrationContextConstructorParams, MlweSecurityCategory,
///     POP_BINDING_DIGEST_BYTES,
/// };
/// use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
///
/// // Arrange
/// let valid_params = MlwePopRegistrationContextConstructorParams {
///     envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat3,
///     suite_id_bytes: [0x11_u8; POP_BINDING_DIGEST_BYTES],
///     principal_wire_code: 1,
///     principal_bytes: vec![0x22_u8; EVM_PRINCIPAL_BYTES],
///     signer_commitment_wire_code: 1,
///     signer_scheme_id: 1,
///     signer_key_commitment_bytes: [0x33_u8; POP_BINDING_DIGEST_BYTES],
///     public_key_digest: [0x44_u8; POP_BINDING_DIGEST_BYTES],
/// };
/// let mut invalid_params = valid_params.clone();
/// invalid_params.envelope_algebra = EnvelopeAlgebraIdentifier::ElGamalBls12_381;
///
/// // Act
/// let ctx = MlwePopRegistrationContext::try_new(valid_params)?;
/// let refused = MlwePopRegistrationContext::try_new(invalid_params);
///
/// // Assert
/// assert_eq!(ctx.security_category(), MlweSecurityCategory::Cat3);
/// assert_eq!(
///     refused,
///     Err(MlweEnvelopePopError::UnsupportedEnvelopeAlgebra {
///         algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
///     })
/// );
/// # Ok::<(), MlweEnvelopePopError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlwePopRegistrationContext {
    /// Validated `Module-LWE`-backed recipient delivery algebra.
    pub(super) envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Derived [`MlweSecurityCategory`] for `envelope_algebra`.
    pub(super) security_category: MlweSecurityCategory,
    /// Non-zero `64`-byte suite identifier digest.
    pub(super) suite_id_bytes: [u8; POP_BINDING_DIGEST_BYTES],
    /// Nonzero principal form wire code.
    pub(super) principal_wire_code: u8,
    /// Non-zero `20`- or `64`-byte recipient principal identifier bytes.
    pub(super) principal_bytes: Vec<u8>,
    /// Nonzero signer key-commitment form wire code.
    pub(super) signer_commitment_wire_code: u8,
    /// Nonzero authorizing signature-scheme code point.
    pub(super) signer_scheme_id: u16,
    /// Non-zero `64`-byte authorizing signer key commitment.
    pub(super) signer_key_commitment_bytes: [u8; POP_BINDING_DIGEST_BYTES],
    /// Non-zero `64`-byte digest of the registered recipient public key product.
    pub(super) public_key_digest: [u8; POP_BINDING_DIGEST_BYTES],
}
