//! Secret-free uniquely owned thread-safe [`MlweEnvelopePopError`] enum for [`super`].

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseWrapperError};
use protocol_products::credential_forms::{CredentialForm, CredentialFormsError};
use protocol_products::envelope_and_pop_forms::{EnvelopeAlgebraIdentifier, EnvelopeFormsError};

use crate::abdlop_commitment::AbdlopCommitmentError;
use crate::discrete_gaussian::DiscreteGaussianError;
use crate::ntt_ring::{CyclotomicDegree, LatticeRingError, ModulusSplittingKind};

#[cfg(doc)]
use super::interface::MlweParameterPreset;
use super::interface::{MlwePackedComponent, MlweSecurityCategory};

/// Secret-free uniquely owned thread-safe error surface for [`super`] closed identifiers, `Module-LWE` envelope and
/// `T1` short-key PoP parameter sets, recipient keys, registration contexts, `0x09` `ctMlwePopVerify` `T1` proofs,
/// `E81` `I_ν`-omitted stream masking/unmasking, and pre-effect single-use wrap-seed/coin custody.
///
/// # Examples
///
/// ```
/// // Covers: CR-04@v2, LC-08, BRANCH-ERROR-DISPLAY-AND-SOURCE
/// // Contract: MlweEnvelopePopError::fmt renders secret-free diagnostics and Error::source returns None on direct variants.
/// // Arrange: MlweEnvelopePopError::KemDecryptionNoiseOutOfBounds at coefficient_index 7 with max_kem_noise 8194.
/// // Act: format via std::fmt::Display and inspect std::error::Error::source.
/// // Assert: formatted message includes coefficient index 7 and bound 8194 without secret residuals, and source() is None.
/// use std::error::Error;
/// use lattice_capability::mlwe_envelope_pop::MlweEnvelopePopError;
///
/// // Arrange
/// let err = MlweEnvelopePopError::KemDecryptionNoiseOutOfBounds {
///     coefficient_index: 7,
///     max_kem_noise: 8_194,
/// };
///
/// // Act
/// let rendered = err.to_string();
/// let source_is_none = err.source().is_none();
///
/// // Assert
/// assert!(rendered.contains('7') && rendered.contains("8194"));
/// assert!(source_is_none);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MlweEnvelopePopError {
    /// Boundary text matched no closed canonical spelling in [`MlweSecurityCategory::ALL`].
    UnknownSecurityCategoryName {
        /// Unrecognized boundary spelling supplied to [`MlweSecurityCategory::try_from_name`].
        unrecognized_name: String,
    },
    /// Boundary text matched no closed canonical spelling in [`MlweParameterPreset::ALL`].
    UnknownParameterPresetName {
        /// Unrecognized boundary spelling supplied to [`MlweParameterPreset::try_from_name`].
        unrecognized_name: String,
    },
    /// Boundary text matched no closed canonical spelling in [`MlwePackedComponent::ALL`].
    UnknownPackedComponentName {
        /// Unrecognized boundary spelling supplied to [`MlwePackedComponent::try_from_name`].
        unrecognized_name: String,
    },
    /// Supplied [`EnvelopeAlgebraIdentifier`] is not a `Module-LWE`-backed recipient delivery algebra.
    UnsupportedEnvelopeAlgebra {
        /// Rejected classical pairing or `Q17g` pairwise `ML-KEM-1024` algebra identifier.
        algebra: EnvelopeAlgebraIdentifier,
    },
    /// Envelope algebra security category disagreed with the governing parameter set's [`MlweSecurityCategory`].
    CategoryMismatch {
        /// Security category required by the governing parameter set.
        expected_category: MlweSecurityCategory,
        /// Security category derived from the supplied envelope algebra or registration context.
        actual_category: MlweSecurityCategory,
    },
    /// `(envelope_algebra, credential_form)` failed [`EnvelopeAlgebraIdentifier::admits_credential_form`].
    IncompatibleCredentialForm {
        /// Requested recipient envelope algebra.
        envelope_algebra: EnvelopeAlgebraIdentifier,
        /// Incompatible credential suite form.
        credential_form: CredentialForm,
    },
    /// Payload ring cyclotomic degree was not [`CyclotomicDegree::Primary256`] (`d = 256`).
    PrimaryDegreeRequired {
        /// Observed non-primary cyclotomic degree.
        actual_degree: CyclotomicDegree,
    },
    /// Payload ring prime modulus did not carry [`ModulusSplittingKind::FiveModEight`] (`p ≡ 5 mod 8`).
    ModulusSplittingNotFiveModEight {
        /// Rejected prime modulus.
        modulus: u64,
        /// Observed splitting classification of `modulus`.
        actual_kind: ModulusSplittingKind,
    },
    /// Recipient `Module-LWE` rank `nu_env` fell outside `MIN_MLWE_NU_ENV..=MAX_MLWE_NU_ENV` (`3..=8`).
    RecipientRankOutOfBounds {
        /// Inclusive minimum recipient rank (`MIN_MLWE_NU_ENV`).
        min_nu_env: usize,
        /// Inclusive maximum recipient rank (`MAX_MLWE_NU_ENV`).
        max_nu_env: usize,
        /// Rejected recipient rank supplied.
        actual_nu_env: usize,
    },
    /// `I_ν`-omitted credential tail dimension `e_rest_len` fell outside `1..=MAX_MODULE_DIMENSION` (`1..=256`).
    PayloadDimensionOutOfBounds {
        /// Inclusive minimum tail polynomial count (`1`).
        min_len: usize,
        /// Inclusive maximum tail polynomial count (`MAX_MODULE_DIMENSION`).
        max_len: usize,
        /// Rejected tail polynomial count supplied.
        actual_len: usize,
    },
    /// Prime modulus `p` violated the zero-error balanced base-`3` KEM condition `2 * (8 * nu_env * 256 + 2) < ⌊p / 3^{nu_env}⌋`.
    KemModulusTooSmallForZeroError {
        /// Rejected prime modulus `p`.
        modulus: u64,
        /// Recipient `Module-LWE` rank `nu_env`.
        nu_env: usize,
        /// Computed scaling factor `Δ_{kem} = ⌊p / 3^{nu_env}⌋`.
        kem_message_scale: u64,
        /// Required strict lower bound `2 * (8 * nu_env * 256 + 2)` on `Δ_{kem}`.
        required_strict_lower_bound: u64,
    },
    /// Credential payload amplitude bound `payload_abs_bound` was `0` or exceeded the wrap-free `8 * e_{rest} + e_{str}` ceiling `(p - 5) / 16`.
    PayloadBoundExceedsWrapFreeLimit {
        /// Prime modulus `p`.
        modulus: u64,
        /// Inclusive maximum wrap-free payload bound `(p - 5) / 16`.
        max_payload_abs_bound: u64,
        /// Rejected `payload_abs_bound` supplied.
        actual_payload_abs_bound: u64,
    },
    /// Packed byte width of an `R_p` or secret component fell outside its shared-product boundary limits.
    PackedWidthOutsideProductBounds {
        /// Closed identifier naming the offending packed component.
        component: MlwePackedComponent,
        /// Inclusive minimum byte length admitted by the shared product form.
        min_bytes: usize,
        /// Inclusive maximum byte length admitted by the shared product form.
        max_bytes: usize,
        /// Computed packed byte length for the candidate parameter set.
        actual_bytes: usize,
    },
    /// `T1` PoP `AbdlopParameterSet` violated `Primary256` `CompositeCrt(p, q_{2,pop})`, witness/BDLOP arity, or `RO2` evaluation ceiling.
    PopAbdlopConfigurationInvalid,
    /// `T1` PoP squared `L2` bound `pop_bound_squared` violated `CBD_2` completeness, wrap-free `E77` Theorem 5.3 lifting, or `2 * B_{pop} < p`.
    PopNormBoundInvalid {
        /// Candidate `pop_bound_squared` supplied.
        pop_bound_squared: u128,
        /// Minimum `CBD_2` completeness squared bound `8 * nu_env * 256`.
        min_cbd2_bound_squared: u128,
        /// Composite `ABDLOP` PoP modulus `q_{pop}`.
        pop_modulus: u128,
    },
    /// `T1` PoP deterministic rejection-sampling trial budget fell outside `1..=MAX_POP_REJECTION_TRIALS` (`1..=256`).
    PopRejectionBudgetOutOfBounds {
        /// Inclusive minimum trial budget (`1`).
        min_trials: usize,
        /// Inclusive maximum trial budget (`MAX_POP_REJECTION_TRIALS`).
        max_trials: usize,
        /// Rejected trial budget supplied.
        actual_trials: usize,
    },
    /// Public `32`-byte `Module-LWE` matrix seed `matrix_seed_b` was all-zero.
    ZeroMatrixSeed,
    /// Public `64`-byte deployment `parameter_set_digest` was all-zero.
    ZeroParameterSetDigest,
    /// `MlwePopRegistrationContext` carried a zero digest, zero wire/scheme code, or invalid `20`/`64`-byte principal slice.
    InvalidRegistrationContext,
    /// `SecretWrapper` or `SingleUseWrapper` seed declared byte length fell outside `32..=1024`.
    SeedByteLengthOutOfBounds {
        /// Inclusive minimum seed byte length (`32`).
        min_byte_length: usize,
        /// Inclusive maximum seed byte length (`1024`).
        max_byte_length: usize,
        /// Rejected declared byte length observed on the seed form descriptor.
        actual_byte_length: usize,
    },
    /// `SingleUseWrapper` wrap seed carried a non-secret [`SingleUsePayloadKind`] (`Public`).
    SingleUseSeedNotSecret {
        /// Non-secret payload kind observed on the rejected single-use seed.
        actual_payload_kind: SingleUsePayloadKind,
    },
    /// Public `transcript_context` byte length exceeded `MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH` (`65_536`).
    TranscriptContextExceedsMaximum {
        /// Inclusive maximum allowed transcript-context byte length (`65_536`).
        max_byte_length: usize,
        /// Rejected transcript-context byte length supplied.
        actual_byte_length: usize,
    },
    /// Polynomial ring, cyclotomic degree, matrix seed, or value-object parameter set disagreed with `params.parameters`.
    ParameterSetMismatch,
    /// Polynomial vector length disagreed with `nu_env` or `e_rest_len`.
    VectorLengthMismatch {
        /// Expected polynomial count.
        expected_length: usize,
        /// Actual polynomial count supplied.
        actual_length: usize,
    },
    /// Packed public or secret byte slice length disagreed with the parameter set's exact component byte width.
    PackedByteLengthMismatch {
        /// Closed packed component whose byte length mismatched.
        component: MlwePackedComponent,
        /// Expected packed byte width for `params.parameters`.
        expected_bytes: usize,
        /// Actual byte length supplied.
        actual_bytes: usize,
    },
    /// `SecretWrapper` material kind disagreed with the required [`SecretMaterialKind`].
    SecretMaterialKindMismatch {
        /// Required secret material classification.
        expected_kind: SecretMaterialKind,
        /// Actual secret material classification carried on the wrapper.
        actual_kind: SecretMaterialKind,
    },
    /// Unpacked or supplied secret polynomial coefficient exceeded its magnitude bound (secret value omitted).
    SecretCoefficientOutOfBounds {
        /// Lowest zero-based offending polynomial index.
        polynomial_index: usize,
        /// Lowest zero-based offending coefficient index within `polynomial_index`.
        coefficient_index: usize,
        /// Inclusive permitted coefficient amplitude bound.
        max_abs_bound: u64,
    },
    /// Recipient public key vector `t_B` unpacked to an algebraically all-zero vector.
    DegenerateZeroPublicKey,
    /// Recipient secret key vector `s_B` was algebraically all-zero.
    DegenerateZeroSecretKey,
    /// Sampled or unpacked wrap-coins tuple `(s_eph, r_{kem, 0}, e_{kem, 0}, e_{kem, 1}, e_{str})` was all-zero.
    DegenerateZeroWrapCoins,
    /// Credential tail payload `e_{rest}` was algebraically all-zero.
    DegenerateZeroCredentialPayload,
    /// Envelope ciphertext component `ct_{kem}` or `ct_{pay}` was algebraically all-zero.
    DegenerateZeroCiphertext,
    /// Reconstructed `e_B = center_lift(t_B - B_0^T · s_B mod p)` violated `‖e_B‖_∞ <= 2` or `‖(s_B, e_B)‖_2^2 <= pop_bound_squared`.
    SecretKeyPublicKeyMismatch,
    /// All deterministic `T1` PoP rejection-sampling trials aborted within `0..max_trials`.
    PopRejectionBudgetExhausted {
        /// Deterministic trial budget exhausted.
        max_trials: usize,
    },
    /// `t1_pop_proof_bytes` fell outside `1_024..=262_144`, carried truncated/trailing bytes, or failed structural framing.
    InvalidPopProofEncoding,
    /// Replayed `4`-stage `E84` `cSHAKE256-512` QROM symmetric challenge differed from the proof's recorded challenge `c`.
    PopChallengeMismatch,
    /// `RO3`-batched full-ring `R_{q_{pop}}` quadratic norm/trace/bimodal verification equation failed.
    PopQuadraticNormRelationMismatch,
    /// Primary-factor `R_p` linear key relation `B_0^T · z_{1, s} + z_{1, e} == u_{mask} + c · t_B mod p` failed.
    PopLinearKeyRelationMismatch,
    /// KEM decryption residual `|w_{kem}[i] - Δ_{kem} · m_hat[i]|` exceeded `max_kem_noise` or ternary digit range (secret omitted).
    KemDecryptionNoiseOutOfBounds {
        /// Lowest zero-based offending coefficient index in `0..256`.
        coefficient_index: usize,
        /// Inclusive maximum permitted KEM noise magnitude `8 * nu_env * 256 + 2`.
        max_kem_noise: u64,
    },
    /// Stream unmasking residual `|w_{pay} - 8 · e_hat|` exceeded `CBD2_ABS_BOUND` (`2`) (secret residual omitted).
    StreamNoiseOutOfBounds {
        /// Lowest zero-based offending tail polynomial index in `0..e_rest_len`.
        polynomial_index: usize,
        /// Lowest zero-based offending coefficient index in `0..256`.
        coefficient_index: usize,
        /// Inclusive maximum permitted stream noise magnitude (`2`).
        max_stream_noise: u64,
    },
    /// Masking input or recovered `e_{rest}` coefficient exceeded `payload_abs_bound` (secret coefficient omitted).
    PayloadCoefficientOutOfBounds {
        /// Lowest zero-based offending tail polynomial index in `0..e_rest_len`.
        polynomial_index: usize,
        /// Lowest zero-based offending coefficient index in `0..256`.
        coefficient_index: usize,
        /// Inclusive maximum permitted payload coefficient magnitude.
        max_payload_abs_bound: u64,
    },
    /// Underlying [`SecretWrapperError`] surfaced intact from [`boundary_wrappers::secret_wrapper`].
    SecretWrapper(SecretWrapperError),
    /// Underlying [`SingleUseWrapperError`] surfaced intact from [`boundary_wrappers::single_use_wrapper`].
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`CredentialFormsError`] surfaced intact from [`protocol_products::credential_forms`].
    CredentialForms(CredentialFormsError),
    /// Underlying [`EnvelopeFormsError`] surfaced intact from [`protocol_products::envelope_and_pop_forms`].
    EnvelopeForms(EnvelopeFormsError),
    /// Underlying [`LatticeRingError`] surfaced intact from [`crate::ntt_ring`].
    LatticeRing(LatticeRingError),
    /// Underlying [`DiscreteGaussianError`] surfaced intact from [`crate::discrete_gaussian`].
    DiscreteGaussian(DiscreteGaussianError),
    /// Underlying [`AbdlopCommitmentError`] surfaced intact from [`crate::abdlop_commitment`].
    AbdlopCommitment(AbdlopCommitmentError),
}
