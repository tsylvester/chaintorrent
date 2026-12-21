//! Secret-free uniquely owned thread-safe [`Lnp22VeProverError`] surface for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseWrapperError};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, CredentialFormsError, IdentityScope, WitnessOrigin,
};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, DeliveryStatementsError, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::EnvelopeFormsError;

use crate::abdlop_commitment::{AbdlopBindingRegime, AbdlopCommitmentError};
use crate::c12_mp_kem::C12MpKemError;
use crate::discrete_gaussian::DiscreteGaussianError;
use crate::mlwe_envelope_pop::MlweEnvelopePopError;
use crate::ntt_ring::{CyclotomicDegree, LatticeRingError, ModulusSplittingKind};

use super::interface::{Lnp22VeExactNormClaimKind, Lnp22VeHintInvariantKind, Lnp22VeWireSection};

/// Secret-free uniquely owned thread-safe error surface for [`super`] closed identifiers, `LNP22` parameter sets,
/// public relations, prepared `1`-step unchained delivery statements, zeroize-on-drop delivery witnesses, `4`-round
/// `E84` `cSHAKE256-512` QROM Fiat–Shamir proving, fixed-width transcript wire codecs, and boundary proof assembly.
///
/// # Examples
///
/// ```
/// // Covers: CR-09, X31, BRANCH-ERROR-DISPLAY-AND-SOURCE
/// // Contract: Lnp22VeProverError renders secret-free diagnostics via Display and returns None from Error::source on local variants.
/// // Arrange: Lnp22VeProverError::ParallelRepetitionForbidden { requested_executions: 4 }.
/// // Act: format via std::fmt::Display and inspect std::error::Error::source.
/// // Assert: rendered text names requested execution count 4 without secret material, and source() is None.
/// use std::error::Error;
/// use lattice_capability::lnp22_ve_prover::Lnp22VeProverError;
///
/// // Arrange
/// let err = Lnp22VeProverError::ParallelRepetitionForbidden {
///     requested_executions: 4,
/// };
///
/// // Act
/// let message = err.to_string();
/// let has_source = err.source().is_some();
///
/// // Assert
/// assert!(message.contains('4'));
/// assert!(!has_source);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lnp22VeProverError {
    /// Boundary text matched no canonical spelling in [`super::Lnp22VeParameterPreset::ALL`].
    UnknownParameterPresetName {
        /// Unrecognized boundary spelling supplied to [`super::Lnp22VeParameterPreset::try_from_name`].
        unrecognized_name: String,
    },
    /// Boundary text matched no canonical spelling in [`Lnp22VeHintInvariantKind::ALL`].
    UnknownHintInvariantKindName {
        /// Unrecognized boundary spelling supplied to [`Lnp22VeHintInvariantKind::try_from_name`].
        unrecognized_name: String,
    },
    /// Boundary text matched no canonical spelling in [`Lnp22VeExactNormClaimKind::ALL`].
    UnknownExactNormClaimKindName {
        /// Unrecognized boundary spelling supplied to [`Lnp22VeExactNormClaimKind::try_from_name`].
        unrecognized_name: String,
    },
    /// Boundary text matched no canonical spelling in [`Lnp22VeWireSection::ALL`].
    UnknownWireSectionName {
        /// Unrecognized boundary spelling supplied to [`Lnp22VeWireSection::try_from_name`].
        unrecognized_name: String,
    },
    /// Payload ring cyclotomic degree was not [`CyclotomicDegree::Primary256`] (`d = 256`).
    PrimaryDegreeRequired {
        /// Rejected non-primary cyclotomic degree.
        actual_degree: CyclotomicDegree,
    },
    /// Payload ring prime modulus did not carry [`ModulusSplittingKind::FiveModEight`] (`p ≡ 5 mod 8`).
    ModulusSplittingNotFiveModEight {
        /// Rejected prime modulus.
        modulus: u64,
        /// Observed splitting classification of `modulus`.
        actual_kind: ModulusSplittingKind,
    },
    /// Supplied [`VerifierForm`] is not admitted for this pure-PQ or conjunctive `LNP22` operation.
    UnsupportedVerifierForm {
        /// Rejected [`VerifierForm`].
        verifier_form: VerifierForm,
    },
    /// Supplied [`CredentialForm`] is not a lattice-backed `C12-MP` or `Alternative D` credential suite.
    UnsupportedCredentialForm {
        /// Rejected [`CredentialForm`].
        credential_form: CredentialForm,
    },
    /// [`VerifierForm`] NIST security category disagreed with the parameter set's [`AlgebraicCapabilityChoice`].
    CategoryVerifierMismatch {
        /// Security capability choice configured on the parameter set.
        expected_capability: AlgebraicCapabilityChoice,
        /// Incompatible [`VerifierForm`] encountered.
        verifier_form: VerifierForm,
    },
    /// [`AbdlopBindingRegime`] disagreed between [`VerifierForm`], parameter set, or transcript.
    BindingRegimeMismatch {
        /// Expected [`AbdlopBindingRegime`].
        expected_regime: AbdlopBindingRegime,
        /// Actual [`AbdlopBindingRegime`] encountered.
        actual_regime: AbdlopBindingRegime,
    },
    /// [`Lnp22VeHintInvariantKind`] disagreed between parameter set and public hint relation or `C12-MP` parameters.
    HintInvariantKindMismatch {
        /// Expected [`Lnp22VeHintInvariantKind`].
        expected_kind: Lnp22VeHintInvariantKind,
        /// Actual [`Lnp22VeHintInvariantKind`] encountered.
        actual_kind: Lnp22VeHintInvariantKind,
    },
    /// `C12-MP` module rank `module_rank` fell outside `MIN_LNP22_VE_MODULE_RANK..=MAX_LNP22_VE_MODULE_RANK` (`3..=63`).
    ModuleRankOutOfBounds {
        /// Inclusive minimum module rank (`3`).
        min_rank: usize,
        /// Inclusive maximum module rank (`63`).
        max_rank: usize,
        /// Rejected module rank supplied.
        actual_rank: usize,
    },
    /// `I_ν`-omitted credential tail dimension `e_rest_len` fell outside `MIN_LNP22_VE_E_REST_LEN..=MAX_LNP22_VE_E_REST_LEN` (`3..=96`).
    CredentialTailDimensionOutOfBounds {
        /// Inclusive minimum credential tail polynomial count (`3`).
        min_len: usize,
        /// Inclusive maximum credential tail polynomial count (`96`).
        max_len: usize,
        /// Rejected credential tail polynomial count supplied.
        actual_len: usize,
    },
    /// Recipient `Module-LWE` rank `nu_env` fell outside `MIN_MLWE_NU_ENV..=MAX_MLWE_NU_ENV` (`3..=8`).
    RecipientRankOutOfBounds {
        /// Inclusive minimum recipient rank (`3`).
        min_nu_env: usize,
        /// Inclusive maximum recipient rank (`8`).
        max_nu_env: usize,
        /// Rejected recipient rank supplied.
        actual_nu_env: usize,
    },
    /// `ABDLOP` CRT source, zero-error base-`3` KEM scale, Ajtai/BDLOP arity, `RO2` relation count, or `Regime A` `B_bar` bound is invalid.
    AbdlopConfigurationInvalid,
    /// `Lnp22VeExactNormBounds` contained a zero, unordered, or wraparound-prone `a_head` / `8 * e_{rest}` norm threshold (`X29`).
    ExactNormThresholdInvalid,
    /// An active exact norm claim violated `3 * bound_squared + max_projection_l2_squared < q` (`E77` Theorem 5.3, `X29`).
    WrapFreeModulusTooSmall {
        /// Active exact norm claim whose integer-lifting inequality failed.
        claim_kind: Lnp22VeExactNormClaimKind,
        /// Claim's exact squared `L2` bound `β_i^2`.
        bound_squared: u128,
        /// Approximate-range projection squared `L2` bound `B_e^2`.
        projection_l2_bound_squared: u128,
        /// Composite CRT `ABDLOP` modulus `q = p * q_2`.
        modulus: u128,
    },
    /// Deterministic rejection-sampling trial budget fell outside `1..=MAX_LNP22_VE_REJECTION_TRIALS` (`1..=256`).
    RejectionBudgetOutOfBounds {
        /// Inclusive minimum trial budget (`1`).
        min_trials: usize,
        /// Inclusive maximum trial budget (`256`).
        max_trials: usize,
        /// Rejected trial budget supplied.
        actual_trials: usize,
    },
    /// Fixed-width `encoded_proof_byte_length` fell outside shared-product regime bounds (`16_384..=524_288` or `32_768..=1_048_576`).
    ProofWireWidthOutsideProductBounds {
        /// Active [`AbdlopBindingRegime`] governing the proof byte bounds.
        binding_regime: AbdlopBindingRegime,
        /// Inclusive minimum proof byte length for `binding_regime`.
        min_bytes: usize,
        /// Inclusive maximum proof byte length for `binding_regime`.
        max_bytes: usize,
        /// Computed or supplied fixed-width proof byte length.
        actual_bytes: usize,
    },
    /// Public `64`-byte `parameter_set_digest` was all-zero.
    ZeroParameterSetDigest,
    /// Value object, matrix, or boundary product disagreed with `params.parameters` or expected ring/form metadata.
    ParameterSetMismatch,
    /// Statement, witness, wrap-coins, or parameter-set product `parameter_set_digest` disagreed with `public_parameters`.
    ParameterSetDigestMismatch,
    /// Credential or witness [`IdentityScope`] disagreed with the statement's [`IdentityScope`].
    IdentityScopeMismatch {
        /// Expected [`IdentityScope`].
        expected_scope: IdentityScope,
        /// Actual [`IdentityScope`] encountered.
        actual_scope: IdentityScope,
    },
    /// `DeliveryPurpose::Grant` was requested under `IdentityScope::Entitlement` / `EntitlementScope` or conjunctive hybrid form (`CD-08`).
    HolderAssistedGrantRefusedForEntitlement {
        /// Rejected grant [`DeliveryPurpose`].
        purpose: DeliveryPurpose,
    },
    /// [`DeliveryPurpose`] is disallowed for the target [`DeliveryStatementFormDescriptor`] or disagreed between statement and transcript.
    PurposeDisallowedForStatement {
        /// Target [`DeliveryStatementFormDescriptor`].
        statement_form: DeliveryStatementFormDescriptor,
        /// Rejected or mismatched [`DeliveryPurpose`].
        purpose: DeliveryPurpose,
    },
    /// Witness [`WitnessOrigin`] disagreed with `prepared_statement.purpose().witness_origin()`.
    WitnessOriginMismatch {
        /// Expected [`WitnessOrigin`] required by `DeliveryPurpose`.
        expected_origin: WitnessOrigin,
        /// Actual [`WitnessOrigin`] observed on the witness or `coset_perturbation_r` presence.
        actual_origin: WitnessOrigin,
    },
    /// `Alternative D` conjunctive statement lacked its required non-zero `shared_t3_context_digest`.
    MissingSharedT3ContextDigest,
    /// Pure-PQ `UnchainedLnp22` statement carried an unexpected `shared_t3_context_digest`.
    UnexpectedSharedT3ContextDigest,
    /// `SecretWrapper` or `SingleUseWrapper` proving seed byte length fell outside `32..=1024`.
    SeedByteLengthOutOfBounds {
        /// Inclusive minimum proving seed byte length (`32`).
        min_byte_length: usize,
        /// Inclusive maximum proving seed byte length (`1024`).
        max_byte_length: usize,
        /// Rejected declared byte length observed on the seed wrapper.
        actual_byte_length: usize,
    },
    /// `SingleUseWrapper` proving coin carried [`SingleUsePayloadKind::Public`] instead of [`SingleUsePayloadKind::Secret`].
    SingleUseCoinNotSecret {
        /// Non-secret payload kind observed on the rejected single-use proving coin.
        actual_kind: SingleUsePayloadKind,
    },
    /// Public `transcript_context` byte length exceeded `MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH` (`65_536`).
    TranscriptContextExceedsMaximum {
        /// Inclusive maximum allowed transcript-context byte length (`65_536`).
        max_byte_length: usize,
        /// Rejected transcript-context byte length supplied.
        actual_byte_length: usize,
    },
    /// Polynomial or matrix vector length disagreed with the governing parameter set's declared dimension.
    VectorLengthMismatch {
        /// Expected vector or row length.
        expected_length: usize,
        /// Actual vector or row length supplied.
        actual_length: usize,
    },
    /// Polynomial cyclotomic degree disagreed with [`CyclotomicDegree::Primary256`].
    PolynomialDegreeMismatch {
        /// Expected cyclotomic degree (`Primary256`).
        expected_degree: CyclotomicDegree,
        /// Actual cyclotomic degree encountered.
        actual_degree: CyclotomicDegree,
    },
    /// Public matrix seed, `A_{rest}`, `u`, `t_B`, `ct_{kem}`, `ct_{pay}`, or public hint component was all-zero.
    DegenerateZeroPublicComponent,
    /// Secret witness `e_{rest}`, `coset_perturbation_r`, or `Module-LWE` wrap-coin component was all-zero or out of amplitude bounds.
    DegenerateZeroWitnessMaterial,
    /// Transfer coset perturbation `r` was missing on `TransferReissue`, present on `MintIssuance`, all-zero, or exceeded `max_coset_r_linf`.
    CosetPerturbationOutOfBounds {
        /// Inclusive maximum permitted `‖r‖_∞` magnitude.
        max_coset_r_linf: u64,
    },
    /// Reconstructed or supplied `a_head` exceeded `max_a_head_linf` (secret value omitted).
    AHeadInfinityBoundExceeded {
        /// Inclusive maximum permitted `‖a_head‖_∞` magnitude.
        max_a_head_linf: u64,
    },
    /// `a_head + A_{rest} · e_{rest} mod p` disagreed with `target_syndrome_u` at `row_index`.
    CredentialSyndromeMismatch {
        /// Lowest zero-based offending syndrome row index in `0..module_rank`.
        row_index: usize,
    },
    /// Full credential `e = (a_head, e_{rest})` exceeded `max_credential_linf` or `max_credential_l2_squared` (secret norm omitted).
    CredentialNormBoundExceeded {
        /// Inclusive maximum permitted `‖e‖_∞`.
        max_linf: u64,
        /// Inclusive maximum permitted `‖e‖_2^2`.
        max_l2_squared: u128,
    },
    /// Active exact norm claim (`a_head`, `b_1`, `Φ_1`, `Φ_2`, `w_⊥`, KEM coins, or stream noise) exceeded its squared `L2` bound (secret norm omitted).
    HintInvariantNormExceeded {
        /// Closed identifier of the violated exact norm claim.
        claim_kind: Lnp22VeExactNormClaimKind,
        /// Public squared `L2` ceiling `β_i^2` exceeded by the witness.
        max_l2_squared: u128,
    },
    /// Re-evaluated `(u_{kem}, v_{kem}, ct_{pay})` from `(e_{rest}, wrap_coins)` disagreed with `prepared_statement` in constant time.
    EnvelopeCiphertextWitnessMismatch,
    /// `execution_count != SINGLE_PROTOCOL_EXECUTION_COUNT` (`1`) requested forbidden outer parallel repetition `FS[Π^t]` (`X31`).
    ParallelRepetitionForbidden {
        /// Rejected execution count (`!= 1`).
        requested_executions: usize,
    },
    /// Every deterministic rejection-sampling trial in `0..max_trials` aborted during `BimodalRej0` or `StandardRej1`.
    ProvingRejectionBudgetExhausted {
        /// Deterministic trial budget exhausted.
        max_trials: usize,
    },
    /// One of the `4` `E84` `cSHAKE256-512` round challenge digests was all-zero or out of stage order.
    RoundChallengeDigestZero {
        /// Zero-based offending round index in `0..4`.
        round_index: usize,
    },
    /// Two of the `4` `E84` `cSHAKE256-512` round challenge digests carried identical `64`-byte digests.
    DuplicateRoundChallengeDigest {
        /// Earlier zero-based round index in `0..4`.
        first_index: usize,
        /// Later zero-based round index in `0..4` duplicating `first_index`.
        second_index: usize,
    },
    /// Fixed-width proof wire buffer failed header magic, metadata, byte-length, or section unpacking checks.
    InvalidProofTranscriptEncoding {
        /// Closed [`Lnp22VeWireSection`] where wire framing or unpacking failed.
        section: Lnp22VeWireSection,
    },
    /// Unpacked or supplied symmetric challenge disagreed with `ChallengeStage` or failed challenge invariants.
    ProofChallengeMismatch,
    /// Intact [`SecretWrapperError`] surfaced from [`boundary_wrappers::secret_wrapper`].
    SecretWrapper(SecretWrapperError),
    /// Intact [`SingleUseWrapperError`] surfaced from [`boundary_wrappers::single_use_wrapper`].
    SingleUseWrapper(SingleUseWrapperError),
    /// Intact [`CredentialFormsError`] surfaced from [`protocol_products::credential_forms`].
    CredentialForms(CredentialFormsError),
    /// Intact [`EnvelopeFormsError`] surfaced from [`protocol_products::envelope_and_pop_forms`].
    EnvelopeForms(EnvelopeFormsError),
    /// Intact [`DeliveryStatementsError`] surfaced from [`protocol_products::delivery_statements`].
    DeliveryStatements(DeliveryStatementsError),
    /// Intact [`LatticeRingError`] surfaced from [`crate::ntt_ring`].
    LatticeRing(LatticeRingError),
    /// Intact [`DiscreteGaussianError`] surfaced from [`crate::discrete_gaussian`].
    DiscreteGaussian(DiscreteGaussianError),
    /// Intact [`C12MpKemError`] surfaced from [`crate::c12_mp_kem`].
    C12MpKem(C12MpKemError),
    /// Intact [`AbdlopCommitmentError`] surfaced from [`crate::abdlop_commitment`].
    AbdlopCommitment(AbdlopCommitmentError),
    /// Intact [`MlweEnvelopePopError`] surfaced from [`crate::mlwe_envelope_pop`].
    MlweEnvelopePop(MlweEnvelopePopError),
}
