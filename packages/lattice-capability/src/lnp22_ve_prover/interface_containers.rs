//! Validated public-hint, public-parameter, prepared-statement, zeroize-on-drop secret delivery witness, proof
//! transcript, pre-effect single-use recovery carrier/error, and stateless [`Lnp22VeProverEngine`] types for [`super`].

use std::sync::{Arc, OnceLock};

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::credential_forms::{
    CredentialForm, IdentityScope, ReissueWitnessProduct, WitnessOrigin,
};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, DeliveryStatementVersion, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::{MLWE_MATRIX_SEED_B_BYTES, WrapCoinsProduct};

use crate::abdlop_commitment::{
    ABDLOP_MATRIX_SEED_BYTES, AbdlopCommitment, AbdlopCommitmentEngine, AbdlopOpeningResponse,
    AbdlopPublicMatrix, AbdlopRingElement, AbdlopSymmetricChallenge, CSHAKE256_512_DIGEST_BYTES,
    E84_QROM_STAGE_COUNT, QromChainingDigest,
};
use crate::discrete_gaussian::DiscreteGaussianEngine;
use crate::mlwe_envelope_pop::MlweEnvelopePopEngine;
use crate::ntt_ring::{LatticeRingEngine, NttPolynomial, RingPolynomial, SignedPolynomial};

use super::interface::{Lnp22VeParameterSet, Lnp22VeProverError};

/// Scoped lazily populated forward-NTT cache for `(B_0, t_B, A_{str})` on one [`Lnp22VePreparedStatement`].
#[derive(Debug)]
pub(super) struct CachedStatementRpNtt {
    pub(super) b0_rows: Vec<Vec<NttPolynomial>>,
    pub(super) tb_rows: Vec<Vec<NttPolynomial>>,
    pub(super) astr_rows: Vec<Vec<NttPolynomial>>,
}

/// Public `2`-column `C12-MP` kernel-hint relation over [`crate::ntt_ring`] polynomials alone, retaining zero
/// `R_Z` or `z_{rand}` setup trapdoor intermediates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lnp22VePublicHintRelation {
    /// `R_Z`-erased linear `2`-column kernel relation `(z_top, m2_hint)` (`Φ_1(e) = 2 * a - z_top * b_1`, `Φ_2(e) = m_2 * b_1 - 2 * b_2`).
    ErasedRzLinear {
        /// Public exact integer kernel prefix `z_top ∈ R^{μ_0}` (`μ_0 = module_rank + e_rest_len - 2`).
        z_top: Vec<SignedPolynomial>,
        /// Public second hint coordinate polynomial `m_2 ∈ R`.
        m2_hint: SignedPolynomial,
    },
    /// Planted-Bézout orthogonal `2`-column kernel relation `(d_pub, self_adjoint_gd)` (`w_⊥(e) = g_d * e - d_pub * ⟨d_pub, e⟩_R`).
    PlantedBezoutOrthogonal {
        /// Public `μ`-element kernel vector `d_pub = (d̃, 1 + f * g, f) ∈ R^μ` (`μ = module_rank + e_rest_len`).
        d_pub: Vec<SignedPolynomial>,
        /// Self-adjoint strictly positive Gram polynomial `g_d = ∑_j σ_{-1}(d_j) * d_j ∈ R`.
        self_adjoint_gd: SignedPolynomial,
    },
}

/// Typed constructor parameters for [`Lnp22VePublicHintRelation::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lnp22VePublicHintRelationConstructorParams {
    /// Governing validated `LNP22` parameter set establishing expected hint kind and `μ_0` / `μ` arity.
    pub parameter_set: Lnp22VeParameterSet,
    /// Candidate public hint relation polynomials to validate against `parameter_set`.
    pub relation: Lnp22VePublicHintRelation,
}

/// Two-arm return type for [`Lnp22VePublicHintRelation::try_new`].
pub type Lnp22VePublicHintRelationTryNewReturn =
    Result<Lnp22VePublicHintRelation, Lnp22VeProverError>;

/// Typed constructor parameters for [`Lnp22VePublicParameters::try_new`].
#[derive(Clone, Debug)]
pub struct Lnp22VePublicParametersConstructorParams {
    /// Governing validated `LNP22` parameter set.
    pub parameter_set: Lnp22VeParameterSet,
    /// Non-zero `64`-byte `C12-MP` parameter-set binding digest (`pp_binding_digest`).
    pub parameter_set_digest: [u8; CSHAKE256_512_DIGEST_BYTES],
    /// Non-zero `32`-byte `ABDLOP` public matrix expansion seed derived from `parameter_set_digest`.
    pub abdlop_matrix_seed: [u8; ABDLOP_MATRIX_SEED_BYTES],
    /// Deterministically expanded `ABDLOP` commitment matrix `(A_1, A'_2, B_1)`.
    pub abdlop_matrix: AbdlopPublicMatrix,
    /// Non-identity `C12-MP` parity rows `A_{rest} = [A'_bar | A_{gad} | A_1] ∈ R_p^{ν × e_rest_len}`.
    pub a_rest_rows: Vec<Vec<RingPolynomial>>,
    /// Target `C12-MP` syndrome vector `u ∈ R_p^ν`.
    pub target_syndrome_u: Vec<RingPolynomial>,
    /// Validated public `2`-column `∞`-hop hint relation (`ErasedRzLinear` or `PlantedBezoutOrthogonal`).
    pub public_hint_relation: Lnp22VePublicHintRelation,
}

/// Two-arm return type for [`Lnp22VePublicParameters::try_new`].
pub type Lnp22VePublicParametersTryNewReturn = Result<Lnp22VePublicParameters, Lnp22VeProverError>;

/// Validated `LNP22` public parameter bundle `(parameter_set, parameter_set_digest, abdlop_matrix, A_{rest}, u, public_hint_relation)`
/// shared by prover and sibling reference verifier.
#[derive(Clone, Debug)]
pub struct Lnp22VePublicParameters {
    pub(super) parameter_set: Lnp22VeParameterSet,
    pub(super) parameter_set_digest: [u8; CSHAKE256_512_DIGEST_BYTES],
    pub(super) abdlop_matrix_seed: [u8; ABDLOP_MATRIX_SEED_BYTES],
    pub(super) abdlop_matrix: AbdlopPublicMatrix,
    pub(super) a_rest_rows: Vec<Vec<RingPolynomial>>,
    pub(super) target_syndrome_u: Vec<RingPolynomial>,
    pub(super) public_hint_relation: Lnp22VePublicHintRelation,
    pub(super) a_rest_ntt_cache: Arc<OnceLock<Vec<Vec<NttPolynomial>>>>,
}

/// Typed constructor parameters for [`Lnp22VePreparedStatement::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lnp22VePreparedStatementConstructorParams {
    /// Governing validated `LNP22` parameter set.
    pub parameter_set: Lnp22VeParameterSet,
    /// Closed statement form descriptor (`UnchainedLnp22*` or `AlternativeDConjunctive*`).
    pub statement_form: DeliveryStatementFormDescriptor,
    /// Closed statement version (`UnchainedLnp22` or `AlternativeDConjunctive`).
    pub statement_version: DeliveryStatementVersion,
    /// Admitted lattice-using [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Admitted lattice-using [`CredentialForm`].
    pub credential_form: CredentialForm,
    /// Validated [`IdentityScope`] (`Asset` on pure-PQ; `Entitlement` on `Alternative D`, refusing `Grant`).
    pub identity_scope: IdentityScope,
    /// Admitted settlement [`DeliveryPurpose`].
    pub purpose: DeliveryPurpose,
    /// Non-zero `64`-byte `C12-MP` parameter-set binding digest.
    pub parameter_set_digest: [u8; CSHAKE256_512_DIGEST_BYTES],
    /// Optional non-zero `64`-byte `Alternative D` `shared_t3_context_digest` (`Some` iff `AlternativeDConjunctive`).
    pub shared_t3_context_digest: Option<[u8; CSHAKE256_512_DIGEST_BYTES]>,
    /// Non-zero `32`-byte recipient `Module-LWE` public matrix seed `seed_B`.
    pub matrix_seed_b: [u8; MLWE_MATRIX_SEED_B_BYTES],
    /// Expanded recipient `Module-LWE` public matrix `B_0 ∈ R_p^{ν_{env} × ν_{env}}`.
    pub matrix_b0_rows: Vec<Vec<RingPolynomial>>,
    /// Transpose `B_0^T ∈ R_p^{ν_{env} × ν_{env}}`.
    pub matrix_b0_transpose_rows: Vec<Vec<RingPolynomial>>,
    /// Unpacked recipient `Module-LWE` public vector `t_B ∈ R_p^{ν_{env}}`.
    pub public_vector_tb: Vec<RingPolynomial>,
    /// Expanded `E81` stream matrix `A_{str} ∈ R_p^{e_rest_len × ν_{env}}`.
    pub stream_matrix_rows: Vec<Vec<RingPolynomial>>,
    /// Unpacked `E_n` KEM first component `u_{kem} ∈ R_p^{ν_{env}}`.
    pub u_kem: Vec<RingPolynomial>,
    /// Unpacked `E_n` KEM second component `v_{kem} ∈ R_p`.
    pub v_kem: RingPolynomial,
    /// Unpacked `E_n` `E81` payload stream ciphertext `ct_{pay} ∈ R_p^{e_rest_len}`.
    pub ct_pay: Vec<RingPolynomial>,
    /// Canonical length-prefixed `LNP22_VE_STATEMENT_FRAME_TAG` transcript statement framing bytes.
    pub transcript_statement_bytes: Vec<u8>,
}

/// Two-arm return type for [`Lnp22VePreparedStatement::try_new`].
pub type Lnp22VePreparedStatementTryNewReturn =
    Result<Lnp22VePreparedStatement, Lnp22VeProverError>;

/// Validated `1`-step unchained `LNP22` delivery statement with expanded `(B_0, B_0^T, A_{str})`, unpacked `(t_B, E_n)`,
/// and injective `transcript_statement_bytes` (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Debug)]
pub struct Lnp22VePreparedStatement {
    pub(super) parameter_set: Lnp22VeParameterSet,
    pub(super) statement_form: DeliveryStatementFormDescriptor,
    pub(super) statement_version: DeliveryStatementVersion,
    pub(super) verifier_form: VerifierForm,
    pub(super) credential_form: CredentialForm,
    pub(super) identity_scope: IdentityScope,
    pub(super) purpose: DeliveryPurpose,
    pub(super) parameter_set_digest: [u8; CSHAKE256_512_DIGEST_BYTES],
    pub(super) shared_t3_context_digest: Option<[u8; CSHAKE256_512_DIGEST_BYTES]>,
    pub(super) matrix_seed_b: [u8; MLWE_MATRIX_SEED_B_BYTES],
    pub(super) matrix_b0_rows: Vec<Vec<RingPolynomial>>,
    pub(super) matrix_b0_transpose_rows: Vec<Vec<RingPolynomial>>,
    pub(super) public_vector_tb: Vec<RingPolynomial>,
    pub(super) stream_matrix_rows: Vec<Vec<RingPolynomial>>,
    pub(super) u_kem: Vec<RingPolynomial>,
    pub(super) v_kem: RingPolynomial,
    pub(super) ct_pay: Vec<RingPolynomial>,
    pub(super) transcript_statement_bytes: Vec<u8>,
    pub(super) rp_ntt_cache: Arc<OnceLock<CachedStatementRpNtt>>,
}

/// Typed constructor parameters moving secret credential and `Module-LWE` wrap-coin polynomials under
/// [`Lnp22VeDeliveryWitness`] custody.
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone)]
pub struct Lnp22VeDeliveryWitnessConstructorParams {
    /// Governing validated `LNP22` parameter set.
    pub parameter_set: Lnp22VeParameterSet,
    /// Closed [`WitnessOrigin`] (`MintIssuance` on `Mint`/`Replacement`, `TransferReissue` on `Resale`/`Grant`).
    pub witness_origin: WitnessOrigin,
    /// Reconstructed `I_ν` head polynomials `a_head = center_lift(u - A_{rest} · e_{rest} mod p) ∈ R^ν`.
    pub a_head: Vec<SignedPolynomial>,
    /// Compact `I_ν`-omitted credential tail polynomials `e_{rest} ∈ R^{e_rest_len}`.
    pub e_rest: Vec<SignedPolynomial>,
    /// Optional 1D coset perturbation `r ∈ R` (`None` on `MintIssuance`, non-zero `Some(r)` on `TransferReissue`).
    pub coset_perturbation_r: Option<SignedPolynomial>,
    /// Binary positive ternary decomposition `b^+_{eph} ∈ {0, 1}^{ν_{env} × 256}` of `s_{eph}`.
    pub b_eph_pos: Vec<SignedPolynomial>,
    /// Binary negative ternary decomposition `b^-_{eph} ∈ {0, 1}^{ν_{env} × 256}` of `s_{eph}`.
    pub b_eph_neg: Vec<SignedPolynomial>,
    /// Exact ternary ephemeral stream secret `s_{eph} = b^+_{eph} - b^-_{eph} ∈ {-1, 0, 1}^{ν_{env} × 256}`.
    pub s_eph: Vec<SignedPolynomial>,
    /// `CBD_2` KEM randomness `r_{kem, 0} ∈ [-2, 2]^{ν_{env} × 256}`.
    pub r_kem_0: Vec<SignedPolynomial>,
    /// `CBD_2` KEM vector noise `e_{kem, 0} ∈ [-2, 2]^{ν_{env} × 256}`.
    pub e_kem_0: Vec<SignedPolynomial>,
    /// `CBD_2` KEM scalar noise `e_{kem, 1} ∈ [-2, 2]^{256}`.
    pub e_kem_1: SignedPolynomial,
    /// `CBD_2` payload stream noise `e_{str} ∈ [-2, 2]^{e_rest_len × 256}`.
    pub e_str: Vec<SignedPolynomial>,
}

/// Two-arm return type for [`Lnp22VeDeliveryWitness::try_new`].
pub type Lnp22VeDeliveryWitnessTryNewReturn = Result<Lnp22VeDeliveryWitness, Lnp22VeProverError>;

/// Zeroize-on-drop secret `1`-step unchained `LNP22` delivery witness redacting all secret polynomial coefficients in
/// `Debug` and `Display`.
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-02, X29, BRANCH-VALUE-OBJECT-CONSTRUCTOR-VALID, BRANCH-SECRET-WITNESS-AND-RECOVERY-REDACTED-ZEROIZED-CT-EQ
/// // Contract: Lnp22VeDeliveryWitness::try_new admits valid bounded witness polynomials and redacts all secret coefficients in Debug and Display.
/// // Arrange: SubgaussianCat3RegimeB parameter set and non-zero secret witness polynomials carrying distinctive coefficient 765_432.
/// // Act: construct Lnp22VeDeliveryWitness via try_new and format with Debug and Display.
/// // Assert: Debug and Display report non-secret WitnessOrigin and dimensions while omitting "765432".
/// use lattice_capability::lnp22_ve_prover::{
///     Lnp22VeDeliveryWitness, Lnp22VeDeliveryWitnessConstructorParams, Lnp22VeParameterPreset,
///     Lnp22VeParameterSet, Lnp22VeProverError,
/// };
/// use lattice_capability::ntt_ring::{
///     CyclotomicDegree, SignedPolynomial, SignedPolynomialConstructorParams,
/// };
/// use protocol_products::credential_forms::WitnessOrigin;
///
/// // Arrange
/// let parameter_set = Lnp22VeParameterSet::from_preset(Lnp22VeParameterPreset::SubgaussianCat3RegimeB)?;
/// let make_poly = |c0: i64| -> Result<SignedPolynomial, Lnp22VeProverError> {
///     let mut coeffs = vec![0_i64; 256];
///     coeffs[0] = c0;
///     SignedPolynomial::try_new(SignedPolynomialConstructorParams {
///         degree: CyclotomicDegree::Primary256,
///         coefficients: coeffs,
///     })
///     .map_err(Lnp22VeProverError::LatticeRing)
/// };
/// let nu = parameter_set.module_rank();
/// let erest_len = parameter_set.e_rest_len();
/// let nu_env = parameter_set.nu_env();
/// let zero_poly = make_poly(0)?;
/// let one_poly = make_poly(1)?;
///
/// // Act
/// let witness = Lnp22VeDeliveryWitness::try_new(Lnp22VeDeliveryWitnessConstructorParams {
///     parameter_set,
///     witness_origin: WitnessOrigin::MintIssuance,
///     a_head: vec![make_poly(765_432)?; nu],
///     e_rest: vec![make_poly(-765_432)?; erest_len],
///     coset_perturbation_r: None,
///     b_eph_pos: vec![one_poly.clone(); nu_env],
///     b_eph_neg: vec![zero_poly; nu_env],
///     s_eph: vec![one_poly.clone(); nu_env],
///     r_kem_0: vec![one_poly.clone(); nu_env],
///     e_kem_0: vec![one_poly.clone(); nu_env],
///     e_kem_1: one_poly.clone(),
///     e_str: vec![one_poly; erest_len],
/// })?;
/// let debug_text = format!("{witness:?}");
/// let display_text = format!("{witness}");
///
/// // Assert
/// assert_eq!(witness.witness_origin(), WitnessOrigin::MintIssuance);
/// assert!(!debug_text.contains("765432"));
/// assert!(!display_text.contains("765432"));
/// # Ok::<(), Lnp22VeProverError>(())
/// ```
#[derive(Clone)]
pub struct Lnp22VeDeliveryWitness {
    pub(super) parameter_set: Lnp22VeParameterSet,
    pub(super) witness_origin: WitnessOrigin,
    pub(super) a_head: Vec<SignedPolynomial>,
    pub(super) e_rest: Vec<SignedPolynomial>,
    pub(super) coset_perturbation_r: Option<SignedPolynomial>,
    pub(super) b_eph_pos: Vec<SignedPolynomial>,
    pub(super) b_eph_neg: Vec<SignedPolynomial>,
    pub(super) s_eph: Vec<SignedPolynomial>,
    pub(super) r_kem_0: Vec<SignedPolynomial>,
    pub(super) e_kem_0: Vec<SignedPolynomial>,
    pub(super) e_kem_1: SignedPolynomial,
    pub(super) e_str: Vec<SignedPolynomial>,
}

/// Typed constructor parameters for [`Lnp22VeProofTranscript::try_new`].
#[derive(Clone, Debug)]
pub struct Lnp22VeProofTranscriptConstructorParams {
    /// Governing validated `LNP22` parameter set.
    pub parameter_set: Lnp22VeParameterSet,
    /// Admitted lattice-using [`VerifierForm`].
    pub verifier_form: VerifierForm,
    /// Admitted settlement [`DeliveryPurpose`].
    pub purpose: DeliveryPurpose,
    /// Ordered `4`-stage `E84` `cSHAKE256-512` QROM Fiat–Shamir chaining digests `(h_1, h_2, h_3, h_4)`.
    pub round_challenge_digests: [QromChainingDigest; E84_QROM_STAGE_COUNT],
    /// Stage-1 `ABDLOP` commitment `(t_{A, 1}, t_B)`.
    pub commitment: AbdlopCommitment,
    /// Stage-2 bimodal `Bin_1` approximate-range projected response `z^{(e)}`.
    pub projected_response: Vec<SignedPolynomial>,
    /// Stage-3 `2`-for-`1` `σ_{-1}`-trace-packed garbage evaluation polynomials `h_0..h_{λ/2-1}`.
    pub trace_garbage_evaluations: Vec<AbdlopRingElement>,
    /// Stage-4 linear quadratic-batching mask difference `d_1 = g_1 - q_1_mask`.
    pub quadratic_mask_difference: AbdlopRingElement,
    /// High-bits `w_1` masked round (`Some` of length `n` in `CompressingRegimeB`; `None` in `StatisticallyBindingRegimeA`).
    pub w_high_in_regime_b: Option<Vec<AbdlopRingElement>>,
    /// Final `ABDLOP` opening response `(z_1, z_2` or `z_{2, 1}`, `compression_hints)`.
    pub opening_response: AbdlopOpeningResponse,
    /// Validated `RO4` `σ_{-1}`-symmetric challenge `c ∈ S^{σ_{-1}}_{κ_c}`.
    pub challenge: AbdlopSymmetricChallenge,
    /// Fixed-width canonical serialized proof payload of length `parameter_set.encoded_proof_byte_length()`.
    pub commitment_and_opening_bytes: Vec<u8>,
}

/// Two-arm return type for [`Lnp22VeProofTranscript::try_new`].
pub type Lnp22VeProofTranscriptTryNewReturn = Result<Lnp22VeProofTranscript, Lnp22VeProverError>;

/// Validated fixed-width `LNP22` proof transcript ready for boundary [`protocol_products::delivery_statements::Lnp22VeProofView`]
/// projection or reference verification.
#[derive(Clone, Debug)]
pub struct Lnp22VeProofTranscript {
    pub(super) parameter_set: Lnp22VeParameterSet,
    pub(super) verifier_form: VerifierForm,
    pub(super) purpose: DeliveryPurpose,
    pub(super) round_challenge_digests: [QromChainingDigest; E84_QROM_STAGE_COUNT],
    pub(super) commitment: AbdlopCommitment,
    pub(super) projected_response: Vec<SignedPolynomial>,
    pub(super) trace_garbage_evaluations: Vec<AbdlopRingElement>,
    pub(super) quadratic_mask_difference: AbdlopRingElement,
    pub(super) w_high_in_regime_b: Option<Vec<AbdlopRingElement>>,
    pub(super) opening_response: AbdlopOpeningResponse,
    pub(super) challenge: AbdlopSymmetricChallenge,
    pub(super) commitment_and_opening_bytes: Vec<u8>,
}

/// Move-only (`!Clone`, `!Copy`) pre-effect recovery carrier returning all three unconsumed single-use proving
/// inputs intact on any pre-commit refusal (`CD-01`, `CD-02`).
pub struct RecoveredLnp22VeProvingInputs {
    /// Unconsumed move-only mint or transfer witness product.
    pub witness_product: ReissueWitnessProduct,
    /// Unconsumed move-only `Module-LWE` wrap-coins product.
    pub wrap_coins_product: WrapCoinsProduct,
    /// Unconsumed move-only proving entropy coin wrapper.
    pub proving_coin: SingleUseWrapper,
}

/// Dedicated typed constructor parameters for [`Lnp22VeSingleUseProvingError::new`].
pub struct Lnp22VeSingleUseProvingErrorConstructorParams {
    /// Secret-free typed refusal reason explaining why single-use delivery proving halted ahead of consumption.
    pub reason: Lnp22VeProverError,
    /// Unconsumed move-only `(witness_product, wrap_coins_product, proving_coin)` preserved intact for recovery.
    pub unconsumed: RecoveredLnp22VeProvingInputs,
}

pub(super) struct Lnp22VeSingleUseProvingErrorData {
    pub(super) reason: Lnp22VeProverError,
    pub(super) unconsumed: RecoveredLnp22VeProvingInputs,
}

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`) pre-effect recovery error returning
/// [`RecoveredLnp22VeProvingInputs`] by move on any pre-commit failure in `prove_single_use_delivery` (`CD-01`, `CD-02`).
pub struct Lnp22VeSingleUseProvingError {
    pub(super) inner: Box<Lnp22VeSingleUseProvingErrorData>,
}

/// Typed constructor parameters injecting ring, `ABDLOP` commitment, and `Module-LWE` envelope algebraic capabilities
/// into [`Lnp22VeProverEngine::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lnp22VeProverEngineConstructorParams<
    R = LatticeRingEngine,
    A = AbdlopCommitmentEngine<R, DiscreteGaussianEngine>,
    E = MlweEnvelopePopEngine<R, DiscreteGaussianEngine, A>,
> {
    /// Cyclotomic ring, incomplete NTT, CRT, norm, and bit-packing capability (`R: ILatticeRingCapability`).
    pub lattice_ring: R,
    /// `ABDLOP` exact binary-slack norm commitment and `E84` QROM Fiat–Shamir capability (`A: IAbdlopCommitmentCapability`).
    pub abdlop_commitment: A,
    /// `Module-LWE` recipient envelope and wrap-coin capability (`E: IMlweEnvelopePopCapability`).
    pub mlwe_envelope_pop: E,
}

/// Stateless deterministic implementation of [`super::ILnp22VeProverCapability`] generic over `R`, `A`, and `E`.
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-02, CR-09, X31, BRANCH-ENGINE-NEW, BRANCH-DECODE-TRANSCRIPT-REFUSAL
/// // Contract: Lnp22VeProverEngine::new constructs a stateless prover over ring, ABDLOP, and Module-LWE engines and refuses zero E84 round challenge digests on decode_proof_transcript.
/// // Arrange: default stateless Lnp22VeProverEngine, SubgaussianCat3RegimeB parameter set, and 4 all-zero QromChainingDigest entries.
/// // Act: call prover.decode_proof_transcript for Lnp22VeCat3RegimeB and DeliveryPurpose::Mint.
/// // Assert: returns Err(Lnp22VeProverError::RoundChallengeDigestZero { round_index: 0 }).
/// use lattice_capability::abdlop_commitment::{
///     AbdlopCommitmentEngine, AbdlopCommitmentEngineConstructorParams, CSHAKE256_512_DIGEST_BYTES,
///     FiatShamirStage, QromChainingDigest,
/// };
/// use lattice_capability::discrete_gaussian::{
///     DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams,
/// };
/// use lattice_capability::lnp22_ve_prover::{
///     DecodeProofTranscriptParams, DecodeProofTranscriptPayload, ILnp22VeProverCapability,
///     Lnp22VeParameterPreset, Lnp22VeParameterSet, Lnp22VeProverEngine,
///     Lnp22VeProverEngineConstructorParams, Lnp22VeProverError,
/// };
/// use lattice_capability::mlwe_envelope_pop::{
///     MlweEnvelopePopEngine, MlweEnvelopePopEngineConstructorParams,
/// };
/// use lattice_capability::ntt_ring::{LatticeRingEngine, LatticeRingEngineConstructorParams};
/// use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};
///
/// // Arrange
/// let ring = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
/// let gauss = DiscreteGaussianEngine::new(DiscreteGaussianEngineConstructorParams);
/// let abdlop = AbdlopCommitmentEngine::new(AbdlopCommitmentEngineConstructorParams {
///     ring_capability: ring,
///     gaussian_capability: gauss,
/// });
/// let mlwe = MlweEnvelopePopEngine::new(MlweEnvelopePopEngineConstructorParams {
///     lattice_ring: ring,
///     discrete_gaussian: gauss,
///     abdlop_commitment: abdlop,
/// });
/// let prover = Lnp22VeProverEngine::new(Lnp22VeProverEngineConstructorParams {
///     lattice_ring: ring,
///     abdlop_commitment: abdlop,
///     mlwe_envelope_pop: mlwe,
/// });
/// let parameters = Lnp22VeParameterSet::from_preset(Lnp22VeParameterPreset::SubgaussianCat3RegimeB)?;
/// let zero_digests = FiatShamirStage::ALL.map(|stage| QromChainingDigest {
///     stage,
///     bytes: [0_u8; CSHAKE256_512_DIGEST_BYTES],
/// });
/// let wire = vec![1_u8; parameters.encoded_proof_byte_length()];
///
/// // Act
/// let outcome = prover.decode_proof_transcript(
///     DecodeProofTranscriptParams {
///         parameters,
///         verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
///         purpose: DeliveryPurpose::Mint,
///     },
///     DecodeProofTranscriptPayload {
///         round_challenge_digests: zero_digests,
///         commitment_and_opening_bytes: &wire,
///     },
/// );
///
/// // Assert
/// assert_eq!(outcome, Err(Lnp22VeProverError::RoundChallengeDigestZero { round_index: 0 }));
/// # Ok::<(), Lnp22VeProverError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lnp22VeProverEngine<
    R = LatticeRingEngine,
    A = AbdlopCommitmentEngine<R, DiscreteGaussianEngine>,
    E = MlweEnvelopePopEngine<R, DiscreteGaussianEngine, A>,
> {
    pub(super) lattice_ring: R,
    pub(super) abdlop_commitment: A,
    pub(super) mlwe_envelope_pop: E,
}
