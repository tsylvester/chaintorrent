//! Public bounds, linear-equation arity constant, closed relation/stage identifiers, validated public
//! [`Lnp22VeVerifiedDeliveryReceipt`] value object, and stateless [`Lnp22VeVerifierEngine`] types for [`super`].

use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};

use crate::abdlop_commitment::{
    AbdlopBindingRegime, AbdlopCommitmentEngine, CSHAKE256_512_DIGEST_BYTES, E84_QROM_STAGE_COUNT,
    QromChainingDigest,
};
use crate::lnp22_ve_prover::Lnp22VeHintInvariantKind;
use crate::ntt_ring::LatticeRingEngine;

pub use super::interface_error::Lnp22VeVerifierError;

/// Inclusive upper bound on public `transcript_context` bytes absorbed into the `E84` `cSHAKE256-512` verifier transcript (`65_536`).
pub const MAX_VERIFIER_TRANSCRIPT_CONTEXT_BYTES: usize = 65_536;

/// Exact count of `1`-step unchained `R_p`-linear credential-syndrome and `E_n` verifiable-encryption equations verified modulo `p` (`4`).
pub const LNP22_VE_LINEAR_EQUATION_COUNT: usize = 4;

/// Closed identifier naming each `1`-step unchained `R_p`-linear relation verified modulo `p` (`CD-03`, `CR-09`).
///
/// # Examples
///
/// ```
/// // Covers: CD-03, CR-09, BRANCH-CLOSED-IDENTIFIER-METADATA, BRANCH-CLOSED-IDENTIFIER-NAME-KNOWN, BRANCH-CLOSED-SET-ORDER
/// // Contract: Lnp22VeLinearRelationKind maps all 4 linear relations to ascending tags 1..=4, canonical spellings, and boundary name parsing.
/// // Arrange: Lnp22VeLinearRelationKind::ALL.
/// // Act: inspect (name, tag) across ALL and call try_from_name("payload_stream_ciphertext").
/// // Assert: ALL ascends 1..=4 under Ord and tag, spellings are distinct, and try_from_name returns Ok(PayloadStreamCiphertext).
/// use lattice_capability::lnp22_ve_verifier::Lnp22VeLinearRelationKind;
///
/// // Arrange
/// let all = Lnp22VeLinearRelationKind::ALL;
///
/// // Act
/// let parsed = Lnp22VeLinearRelationKind::try_from_name("payload_stream_ciphertext");
///
/// // Assert
/// assert_eq!(
///     all.map(Lnp22VeLinearRelationKind::name),
///     [
///         "head_syndrome_reconstruction",
///         "kem_first_component_u",
///         "kem_second_component_v",
///         "payload_stream_ciphertext",
///     ]
/// );
/// assert_eq!(all.map(Lnp22VeLinearRelationKind::tag), [1_u8, 2_u8, 3_u8, 4_u8]);
/// assert!(all.windows(2).all(|w| w[0] < w[1] && w[0].tag() < w[1].tag()));
/// assert_eq!(parsed, Ok(Lnp22VeLinearRelationKind::PayloadStreamCiphertext));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lnp22VeLinearRelationKind {
    /// Credential head-syndrome equation `z_{a_head} + A_{rest} · z_{e_rest} - c · u mod p` (`"head_syndrome_reconstruction"`, tag `1`).
    HeadSyndromeReconstruction,
    /// `Module-LWE` KEM first-component equation `B_0 · z_{r_kem_0} + z_{e_kem_0} - c · u_{kem} mod p` (`"kem_first_component_u"`, tag `2`).
    KemFirstComponentU,
    /// `Module-LWE` KEM second-component equation `⟨t_B, z_{r_kem_0}⟩ + z_{e_kem_1} + Δ · pack_base3(z_{s_eph}) - c · v_{kem} mod p` (`"kem_second_component_v"`, tag `3`).
    KemSecondComponentV,
    /// `E81` payload-stream ciphertext equation `A_{str} · z_{s_eph} + z_{e_str} + 8 · z_{e_rest} - c · ct_{pay} mod p` (`"payload_stream_ciphertext"`, tag `4`).
    PayloadStreamCiphertext,
}

impl Lnp22VeLinearRelationKind {
    /// Complete ordered array of all `4` closed [`Lnp22VeLinearRelationKind`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 4] = [
        Self::HeadSyndromeReconstruction,
        Self::KemFirstComponentU,
        Self::KemSecondComponentV,
        Self::PayloadStreamCiphertext,
    ];
}

/// Two-arm return type for [`Lnp22VeLinearRelationKind::try_from_name`] and `TryFrom<&str> for Lnp22VeLinearRelationKind`.
pub type Lnp22VeLinearRelationKindTryFromNameReturn =
    Result<Lnp22VeLinearRelationKind, Lnp22VeVerifierError>;

/// Closed identifier naming each deterministic verification stage in receipts and diagnostics (`CD-03`, `CR-09`, `X29`, `X31`).
///
/// # Examples
///
/// ```
/// // Covers: CD-03, CR-09, BRANCH-CLOSED-IDENTIFIER-METADATA, BRANCH-CLOSED-IDENTIFIER-NAME-KNOWN, BRANCH-CLOSED-SET-ORDER
/// // Contract: Lnp22VeVerificationStage maps all 5 deterministic verification stages to ascending tags 1..=5 and round-trips boundary spellings.
/// // Arrange: Lnp22VeVerificationStage::ALL.
/// // Act: inspect (name, tag) across ALL and call try_from_name("qrom_round_chain_and_exact_norms").
/// // Assert: ALL ascends 1..=5 under Ord and tag and try_from_name returns Ok(QromRoundChainAndExactNorms).
/// use lattice_capability::lnp22_ve_verifier::Lnp22VeVerificationStage;
///
/// // Arrange
/// let all = Lnp22VeVerificationStage::ALL;
///
/// // Act
/// let parsed = Lnp22VeVerificationStage::try_from_name("qrom_round_chain_and_exact_norms");
///
/// // Assert
/// assert_eq!((all[0].name(), all[0].tag()), ("statement_and_receipt", 1_u8));
/// assert_eq!((all[4].name(), all[4].tag()), ("qrom_round_chain_and_exact_norms", 5_u8));
/// assert!(all.windows(2).all(|w| w[0] < w[1] && w[0].tag() < w[1].tag()));
/// assert_eq!(parsed, Ok(Lnp22VeVerificationStage::QromRoundChainAndExactNorms));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lnp22VeVerificationStage {
    /// Public statement receipt decoding, parameter-set alignment, and `CD-08` purpose gating (`"statement_and_receipt"`, tag `1`).
    StatementAndReceipt,
    /// Fixed-width transcript wire unpacking, non-malleability re-serialization, and symmetric challenge validation (`"transcript_wire_and_challenge"`, tag `2`).
    TranscriptWireAndChallenge,
    /// `ABDLOP` opening relation, half-open `(-m/2, m/2]` `UseGHint_q`, wrap-free projection `L2` bound, and trace-garbage vanishing (`"abdlop_opening_and_bounds"`, tag `3`).
    AbdlopOpeningAndBounds,
    /// Four-equation `1`-step unchained `R_p`-linear `C12-MP` and `E_n` mask reconstruction (`"unchained_linear_envelope"`, tag `4`).
    UnchainedLinearEnvelope,
    /// Ordered `4`-stage `E84` `cSHAKE256-512` QROM Fiat–Shamir digest replay and exact (`c_bar = 1, α_slack = 1`) quadratic norm verification (`"qrom_round_chain_and_exact_norms"`, tag `5`).
    QromRoundChainAndExactNorms,
}

impl Lnp22VeVerificationStage {
    /// Complete ordered array of all `5` closed [`Lnp22VeVerificationStage`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 5] = [
        Self::StatementAndReceipt,
        Self::TranscriptWireAndChallenge,
        Self::AbdlopOpeningAndBounds,
        Self::UnchainedLinearEnvelope,
        Self::QromRoundChainAndExactNorms,
    ];
}

/// Two-arm return type for [`Lnp22VeVerificationStage::try_from_name`] and `TryFrom<&str> for Lnp22VeVerificationStage`.
pub type Lnp22VeVerificationStageTryFromNameReturn =
    Result<Lnp22VeVerificationStage, Lnp22VeVerifierError>;

/// Typed constructor parameters for [`Lnp22VeVerifiedDeliveryReceipt::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lnp22VeVerifiedDeliveryReceiptConstructorParams {
    /// Closed statement form descriptor verified (`UnchainedLnp22*` or `AlternativeDConjunctive*`).
    pub statement_form: DeliveryStatementFormDescriptor,
    /// Admitted lattice-using [`VerifierForm`] matching `statement_form.verifier_form()`.
    pub verifier_form: VerifierForm,
    /// Verified [`AbdlopBindingRegime`] matching `verifier_form.is_statistically_binding_regime_a()`.
    pub binding_regime: AbdlopBindingRegime,
    /// Verified `C12-MP` `∞`-hop kernel-hint invariant family (`ErasedRzLinear` or `PlantedBezoutOrthogonal`).
    pub hint_invariant_kind: Lnp22VeHintInvariantKind,
    /// Verified settlement [`DeliveryPurpose`] (`Mint`, `Resale`, `Grant`, or `Replacement`).
    pub purpose: DeliveryPurpose,
    /// Non-zero `64`-byte `C12-MP` `parameter_set_digest`.
    pub parameter_set_digest: [u8; CSHAKE256_512_DIGEST_BYTES],
    /// Optional non-zero `64`-byte `Alternative D` `shared_t3_context_digest` (`Some` iff `statement_form.carries_shared_t3_context_digest()`).
    pub shared_t3_context_digest: Option<[u8; CSHAKE256_512_DIGEST_BYTES]>,
    /// Ordered `4`-stage `E84` `cSHAKE256-512` QROM Fiat–Shamir chaining digests `(h_1, h_2, h_3, h_4)`.
    pub round_challenge_digests: [QromChainingDigest; E84_QROM_STAGE_COUNT],
    /// Verified `1`-step unchained `R_p`-linear equation count (must equal [`LNP22_VE_LINEAR_EQUATION_COUNT`] = `4`).
    pub verified_linear_equations: usize,
    /// Verified exact (`c_bar = 1, α_slack = 1`) integer norm claim count (`7` or `5`).
    pub verified_exact_norm_claims: usize,
    /// Verified fixed-width proof byte length within regime shared-product bounds.
    pub verified_proof_byte_length: usize,
}

/// Two-arm return type for [`Lnp22VeVerifiedDeliveryReceipt::try_new`].
pub type Lnp22VeVerifiedDeliveryReceiptTryNewReturn =
    Result<Lnp22VeVerifiedDeliveryReceipt, Lnp22VeVerifierError>;

/// Validated public verification receipt emitted upon successful `1`-step unchained `E77`+`E84` `LNP22` delivery
/// verification (`CD-03`, `CR-09`, `X29`, `X31`).
///
/// # Examples
///
/// ```
/// // Covers: CD-03, CR-09, X29, X31, BRANCH-VERIFIED-RECEIPT-CONSTRUCTOR-VALID, BRANCH-VERIFIED-RECEIPT-CONSTRUCTOR-REFUSAL
/// // Contract: Lnp22VeVerifiedDeliveryReceipt::try_new admits consistent Regime B verification facts with final_stage QromRoundChainAndExactNorms and refuses all-zero parameter_set_digest.
/// // Arrange: valid UnchainedLnp22Cat3RegimeBAsset receipt parameters and a copy with all-zero parameter_set_digest.
/// // Act: invoke Lnp22VeVerifiedDeliveryReceipt::try_new on both parameter bundles.
/// // Assert: valid params return Ok(receipt) with final_stage == QromRoundChainAndExactNorms, 4 linear equations, and 7 exact norm claims, and zero digest fails with ZeroParameterSetDigest.
/// use lattice_capability::abdlop_commitment::{
///     AbdlopBindingRegime, CSHAKE256_512_DIGEST_BYTES, FiatShamirStage, QromChainingDigest,
/// };
/// use lattice_capability::lnp22_ve_prover::{
///     ERASED_RZ_EXACT_NORM_CLAIM_COUNT, Lnp22VeHintInvariantKind,
/// };
/// use lattice_capability::lnp22_ve_verifier::{
///     LNP22_VE_LINEAR_EQUATION_COUNT, Lnp22VeVerificationStage, Lnp22VeVerifiedDeliveryReceipt,
///     Lnp22VeVerifiedDeliveryReceiptConstructorParams, Lnp22VeVerifierError,
/// };
/// use protocol_products::delivery_statements::{
///     DeliveryPurpose, DeliveryStatementFormDescriptor, MIN_LNP22_REGIME_B_PROOF_BYTES,
///     VerifierForm,
/// };
///
/// // Arrange
/// let round_digests = [
///     QromChainingDigest { stage: FiatShamirStage::ProjectionStage, bytes: [0x11_u8; CSHAKE256_512_DIGEST_BYTES] },
///     QromChainingDigest { stage: FiatShamirStage::AggregationStage, bytes: [0x22_u8; CSHAKE256_512_DIGEST_BYTES] },
///     QromChainingDigest { stage: FiatShamirStage::BatchingStage, bytes: [0x33_u8; CSHAKE256_512_DIGEST_BYTES] },
///     QromChainingDigest { stage: FiatShamirStage::ChallengeStage, bytes: [0x44_u8; CSHAKE256_512_DIGEST_BYTES] },
/// ];
/// let valid = Lnp22VeVerifiedDeliveryReceiptConstructorParams {
///     statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset,
///     verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
///     binding_regime: AbdlopBindingRegime::CompressingRegimeB,
///     hint_invariant_kind: Lnp22VeHintInvariantKind::ErasedRzLinear,
///     purpose: DeliveryPurpose::Mint,
///     parameter_set_digest: [0x55_u8; CSHAKE256_512_DIGEST_BYTES],
///     shared_t3_context_digest: None,
///     round_challenge_digests: round_digests,
///     verified_linear_equations: LNP22_VE_LINEAR_EQUATION_COUNT,
///     verified_exact_norm_claims: ERASED_RZ_EXACT_NORM_CLAIM_COUNT,
///     verified_proof_byte_length: MIN_LNP22_REGIME_B_PROOF_BYTES,
/// };
/// let mut zero_digest = valid.clone();
/// zero_digest.parameter_set_digest = [0_u8; CSHAKE256_512_DIGEST_BYTES];
///
/// // Act
/// let receipt = Lnp22VeVerifiedDeliveryReceipt::try_new(valid)?;
/// let refused = Lnp22VeVerifiedDeliveryReceipt::try_new(zero_digest);
///
/// // Assert
/// assert_eq!(receipt.final_stage(), Lnp22VeVerificationStage::QromRoundChainAndExactNorms);
/// assert_eq!(receipt.verified_linear_equations(), 4);
/// assert_eq!(receipt.verified_exact_norm_claims(), 7);
/// assert_eq!(refused, Err(Lnp22VeVerifierError::ZeroParameterSetDigest));
/// # Ok::<(), Lnp22VeVerifierError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lnp22VeVerifiedDeliveryReceipt {
    pub(super) statement_form: DeliveryStatementFormDescriptor,
    pub(super) verifier_form: VerifierForm,
    pub(super) binding_regime: AbdlopBindingRegime,
    pub(super) hint_invariant_kind: Lnp22VeHintInvariantKind,
    pub(super) purpose: DeliveryPurpose,
    pub(super) parameter_set_digest: [u8; CSHAKE256_512_DIGEST_BYTES],
    pub(super) shared_t3_context_digest: Option<[u8; CSHAKE256_512_DIGEST_BYTES]>,
    pub(super) round_challenge_digests: [QromChainingDigest; E84_QROM_STAGE_COUNT],
    pub(super) verified_linear_equations: usize,
    pub(super) verified_exact_norm_claims: usize,
    pub(super) verified_proof_byte_length: usize,
    pub(super) final_stage: Lnp22VeVerificationStage,
}

/// Typed constructor parameters injecting cyclotomic ring and `ABDLOP` commitment capabilities into
/// [`Lnp22VeVerifierEngine::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lnp22VeVerifierEngineConstructorParams<R = LatticeRingEngine, A = AbdlopCommitmentEngine>
{
    /// Cyclotomic ring, incomplete NTT, CRT, norm, and bit-packing capability (`R: ILatticeRingCapability`).
    pub lattice_ring: R,
    /// `ABDLOP` opening/range/trace-garbage verification and `E84` QROM Fiat–Shamir capability (`A: IAbdlopCommitmentCapability`).
    pub abdlop_commitment: A,
}

/// Stateless deterministic reference implementation of [`super::ILnp22VeVerifierCapability`] generic over `R` and `A`
/// (`CD-03`, `CR-09`, `X29`, `X31`).
///
/// # Examples
///
/// ```
/// // Covers: CD-03, CR-09, X31, BRANCH-ENGINE-NEW, BRANCH-DECODE-TRANSCRIPT-REFUSAL
/// // Contract: Lnp22VeVerifierEngine::new constructs a stateless verifier over ring and ABDLOP engines and refuses all-zero E84 round challenge digests on decode_proof_transcript.
/// // Arrange: default stateless Lnp22VeVerifierEngine, SubgaussianCat3RegimeB parameter set, and 4 all-zero QromChainingDigest entries.
/// // Act: call verifier.decode_proof_transcript for Lnp22VeCat3RegimeB and DeliveryPurpose::Mint.
/// // Assert: returns Err(Lnp22VeVerifierError::RoundChallengeDigestZero { round_index: 0 }).
/// use lattice_capability::abdlop_commitment::{
///     AbdlopCommitmentEngine, AbdlopCommitmentEngineConstructorParams, CSHAKE256_512_DIGEST_BYTES,
///     FiatShamirStage, QromChainingDigest,
/// };
/// use lattice_capability::discrete_gaussian::{
///     DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams,
/// };
/// use lattice_capability::lnp22_ve_prover::{Lnp22VeParameterPreset, Lnp22VeParameterSet};
/// use lattice_capability::lnp22_ve_verifier::{
///     ILnp22VeVerifierCapability, Lnp22VeVerifierEngine, Lnp22VeVerifierEngineConstructorParams,
///     Lnp22VeVerifierError, VerifierDecodeTranscriptParams, VerifierDecodeTranscriptPayload,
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
/// let verifier = Lnp22VeVerifierEngine::new(Lnp22VeVerifierEngineConstructorParams {
///     lattice_ring: ring,
///     abdlop_commitment: abdlop,
/// });
/// let parameters = Lnp22VeParameterSet::from_preset(Lnp22VeParameterPreset::SubgaussianCat3RegimeB)
///     .map_err(Lnp22VeVerifierError::Lnp22VeProver)?;
/// let zero_digests = FiatShamirStage::ALL.map(|stage| QromChainingDigest {
///     stage,
///     bytes: [0_u8; CSHAKE256_512_DIGEST_BYTES],
/// });
/// let wire = vec![1_u8; parameters.encoded_proof_byte_length()];
///
/// // Act
/// let outcome = verifier.decode_proof_transcript(
///     VerifierDecodeTranscriptParams {
///         parameters,
///         verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
///         purpose: DeliveryPurpose::Mint,
///     },
///     VerifierDecodeTranscriptPayload {
///         round_challenge_digests: zero_digests,
///         commitment_and_opening_bytes: &wire,
///     },
/// );
///
/// // Assert
/// assert_eq!(outcome, Err(Lnp22VeVerifierError::RoundChallengeDigestZero { round_index: 0 }));
/// # Ok::<(), Lnp22VeVerifierError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lnp22VeVerifierEngine<R = LatticeRingEngine, A = AbdlopCommitmentEngine> {
    pub(super) lattice_ring: R,
    pub(super) abdlop_commitment: A,
}
