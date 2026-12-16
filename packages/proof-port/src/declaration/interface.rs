//! Public QROM soundness constants, closed declaration identifier sets, soundness profile types, and boundary admission return aliases for [`super`].

use super::interface_declarations::DeliveryProofDeclarationError;

/// Exact unit `LNP22` norm-lifting relaxation constant (`1_u8`, `CD-02`, `CR-09`).
pub const EXACT_LNP22_NORM_RELAXATION_C_BAR: u8 = 1_u8;

/// Exact unit `LNP22` binary-decomposition norm-slack constant (`1_u8`, `CR-09`).
pub const EXACT_LNP22_NORM_SLACK_ALPHA: u8 = 1_u8;

/// Canonical `4`-round QROM Fiat-Shamir challenge chain length (`4_u8`, matching [`protocol_products::delivery_statements::LNP22_FIAT_SHAMIR_ROUND_COUNT`]).
pub const LNP22_QROM_FIAT_SHAMIR_ROUNDS: u8 = 4_u8;

/// Canonical `512`-bit (`64`-byte) `cSHAKE256-512` round-chained QROM challenge digest width (`512_u16`, `CR-09`).
pub const LNP22_QROM_CHALLENGE_DIGEST_BITS: u16 = 512_u16;

/// Zero permitted outer `t`-fold `FS[Pi^t]` parallel repetitions on `(2*mu + 1)`-move lattice proofs (`0_u8`, `X31`).
pub const FORBIDDEN_OUTER_PARALLEL_REPETITIONS: u8 = 0_u8;

/// Canonical `LNP22` QROM soundness parameter record enforcing `(1_u8, 1_u8, 4_u8, 512_u16, 0_u8)`.
pub const CANONICAL_LNP22_QROM_SOUNDNESS_PROFILE_PARAMS: Lnp22QromSoundnessProfileParams =
    Lnp22QromSoundnessProfileParams {
        norm_relaxation_c_bar: EXACT_LNP22_NORM_RELAXATION_C_BAR,
        norm_slack_alpha: EXACT_LNP22_NORM_SLACK_ALPHA,
        fiat_shamir_rounds: LNP22_QROM_FIAT_SHAMIR_ROUNDS,
        challenge_digest_bits: LNP22_QROM_CHALLENGE_DIGEST_BITS,
        outer_parallel_repetitions: FORBIDDEN_OUTER_PARALLEL_REPETITIONS,
    };

pub(super) type InternalAdmissionReturn<T> = Result<T, DeliveryProofDeclarationError>;
pub(super) type InternalUnitReturn = Result<(), DeliveryProofDeclarationError>;

/// Constructor parameters for [`Lnp22QromSoundnessProfile::try_new`] (`CD-02`, `CR-09`, `X31`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lnp22QromSoundnessProfileParams {
    /// Norm-lifting relaxation factor `c_bar` over `Z` (must equal [`EXACT_LNP22_NORM_RELAXATION_C_BAR`]).
    pub norm_relaxation_c_bar: u8,
    /// Binary-decomposition norm-slack factor `alpha` (must equal [`EXACT_LNP22_NORM_SLACK_ALPHA`]).
    pub norm_slack_alpha: u8,
    /// Round-chained QROM Fiat-Shamir challenge count (must equal [`LNP22_QROM_FIAT_SHAMIR_ROUNDS`]).
    pub fiat_shamir_rounds: u8,
    /// Per-round `cSHAKE256-512` challenge digest bit width (must equal [`LNP22_QROM_CHALLENGE_DIGEST_BITS`]).
    pub challenge_digest_bits: u16,
    /// Outer `t`-fold parallel repetition count (must equal [`FORBIDDEN_OUTER_PARALLEL_REPETITIONS`]).
    pub outer_parallel_repetitions: u8,
}

/// Validated `LNP22` QROM soundness profile fixing unit `c_bar`, unit `alpha`, `4` rounds, `512`-bit digests, and `0` outer parallel repetitions.
///
/// # Examples
///
/// ```
/// // Covers: CD-02, CR-09, X31, BRANCH-LNP22-SOUNDNESS-VALID, BRANCH-LNP22-SOUNDNESS-OUTER-PARALLEL-REPETITION-REFUSED
/// // Contract: Lnp22QromSoundnessProfile::try_new admits canonical (1, 1, 4, 512, 0) parameters and refuses nonzero outer parallel repetitions.
/// // Arrange: CANONICAL_LNP22_QROM_SOUNDNESS_PROFILE_PARAMS and a copy with outer_parallel_repetitions set to 2.
/// // Act: call Lnp22QromSoundnessProfile::try_new on both parameter records.
/// // Assert: canonical parameters construct the profile with exact getter values while outer repetition 2 fails with OuterParallelRepetitionForbidden.
/// use proof_port::declaration::{
///     CANONICAL_LNP22_QROM_SOUNDNESS_PROFILE_PARAMS, DeliveryProofDeclarationError,
///     Lnp22QromSoundnessProfile, Lnp22QromSoundnessProfileParams,
/// };
///
/// // Arrange
/// let valid_params = CANONICAL_LNP22_QROM_SOUNDNESS_PROFILE_PARAMS;
/// let invalid_params = Lnp22QromSoundnessProfileParams {
///     outer_parallel_repetitions: 2,
///     ..CANONICAL_LNP22_QROM_SOUNDNESS_PROFILE_PARAMS
/// };
///
/// // Act
/// let profile = Lnp22QromSoundnessProfile::try_new(valid_params)?;
/// let refused = Lnp22QromSoundnessProfile::try_new(invalid_params);
///
/// // Assert
/// assert_eq!(profile.norm_relaxation_c_bar(), 1);
/// assert_eq!(profile.norm_slack_alpha(), 1);
/// assert_eq!(profile.fiat_shamir_rounds(), 4);
/// assert_eq!(profile.challenge_digest_bits(), 512);
/// assert_eq!(profile.outer_parallel_repetitions(), 0);
/// assert_eq!(
///     refused,
///     Err(DeliveryProofDeclarationError::OuterParallelRepetitionForbidden {
///         attempted_repetitions: 2,
///     })
/// );
/// # Ok::<(), DeliveryProofDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lnp22QromSoundnessProfile {
    pub(super) norm_relaxation_c_bar: u8,
    pub(super) norm_slack_alpha: u8,
    pub(super) fiat_shamir_rounds: u8,
    pub(super) challenge_digest_bits: u16,
    pub(super) outer_parallel_repetitions: u8,
}

/// Two-arm constructor return type for [`Lnp22QromSoundnessProfile::try_new`].
pub type Lnp22QromSoundnessProfileReturn =
    Result<Lnp22QromSoundnessProfile, DeliveryProofDeclarationError>;

/// Closed identifier naming every closed identifier set in [`super`] for typed boundary refusals (`1_u8..=11_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryProofDeclarationDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Selectable delivery-proof member identifier set (`"delivery_proof_member"`, wire code `2_u8`).
    MemberIdentifier,
    /// Delivery-proof port operation kind set (`"delivery_proof_operation"`, wire code `3_u8`).
    OperationKind,
    /// Previous-envelope / conjunctive chaining mode set (`"delivery_proof_chaining_mode"`, wire code `4_u8`).
    ChainingMode,
    /// QROM / ROM proof soundness mode set (`"delivery_proof_soundness_mode"`, wire code `5_u8`).
    SoundnessMode,
    /// Non-irreversible finality posture set (`"delivery_proof_finality_posture"`, wire code `6_u8`).
    FinalityPosture,
    /// Crash-repetition policy set (`"delivery_proof_crash_repetition_policy"`, wire code `7_u8`).
    CrashRepetitionPolicy,
    /// Named port input-slot identifier set (`"delivery_proof_input_slot"`, wire code `8_u8`).
    InputSlot,
    /// Cross-slot consistency relation identifier set (`"delivery_proof_cross_slot_relation"`, wire code `9_u8`).
    CrossSlotRelation,
    /// Output-inherited property identifier set (`"delivery_proof_inherited_property"`, wire code `10_u8`).
    InheritedProperty,
    /// Port collaborator role identifier set (`"delivery_proof_collaborator_role"`, wire code `11_u8`).
    CollaboratorRole,
}

/// Two-arm boundary admission return type for [`DeliveryProofDeclarationDomain`].
pub type DeliveryProofDeclarationDomainAdmissionReturn =
    Result<DeliveryProofDeclarationDomain, DeliveryProofDeclarationError>;

/// Closed selectable delivery-proof family member identifier (`1_u8..=7_u8`, `CD-01`, `CD-02`, `CR-09`, `S32`, `X31`).
///
/// # Examples
///
/// ```
/// // Covers: CD-02, CR-09, S32, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-MEMBER-ALGEBRA-AND-CONSTRUCTION-PROJECTIONS, BRANCH-MEMBER-AUTHOR-SECRET-KEY-OMITTED-ON-UNCHAINED-LNP22, BRANCH-MEMBER-AUTHOR-SECRET-KEY-REQUIRED-ON-CHAINED-TRANSFER
/// // Contract: DeliveryProofIdentifier round-trips canonical spellings and projects algebra, suite construction, chaining, and transfer author-secret requirements without vendor leakage.
/// // Arrange: DeliveryProofIdentifier::Lnp22VeCat5 and DeliveryProofIdentifier::DualLnp22SchnorrBls12_381.
/// // Act: admit both spellings via try_from_name and inspect capability_choice, chaining_mode, and requires_author_envelope_secret_on_transfer.
/// // Assert: Lnp22VeCat5 omits author secret on unchained transfer while DualLnp22SchnorrBls12_381 requires author secret on conjunctive transfer.
/// use proof_port::declaration::{
///     DeliveryProofChainingMode, DeliveryProofDeclarationError, DeliveryProofIdentifier,
/// };
/// use protocol_products::credential_forms::AlgebraicCapabilityChoice;
///
/// // Arrange
/// let lnp_cat5 = DeliveryProofIdentifier::Lnp22VeCat5;
/// let dual = DeliveryProofIdentifier::DualLnp22SchnorrBls12_381;
///
/// // Act
/// let admitted_lnp = DeliveryProofIdentifier::try_from_name(lnp_cat5.name())?;
/// let admitted_dual = DeliveryProofIdentifier::try_from_name(dual.name())?;
///
/// // Assert
/// assert_eq!(admitted_lnp, lnp_cat5);
/// assert_eq!(lnp_cat5.capability_choice(), AlgebraicCapabilityChoice::ModuleLweCat5);
/// assert_eq!(lnp_cat5.chaining_mode(), DeliveryProofChainingMode::OneStepUnchainedEn);
/// assert!(!lnp_cat5.requires_author_envelope_secret_on_transfer());
/// assert_eq!(admitted_dual, dual);
/// assert_eq!(dual.capability_choice(), AlgebraicCapabilityChoice::DualModuleLweBls12_381);
/// assert_eq!(dual.chaining_mode(), DeliveryProofChainingMode::ConjunctiveHybridSharedT3Context);
/// assert!(dual.requires_author_envelope_secret_on_transfer());
/// # Ok::<(), DeliveryProofDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryProofIdentifier {
    /// NIST Category 5 `1`-step unchained `LNP22` `ABDLOP` lattice verifiable-encryption proof member (`"lnp22_ve_cat5"`, wire code `1_u8`).
    Lnp22VeCat5,
    /// NIST Category 3 `1`-step unchained `LNP22` `ABDLOP` lattice verifiable-encryption proof member (`"lnp22_ve_cat3"`, wire code `2_u8`).
    Lnp22VeCat3,
    /// `Alternative D` conjunctive (`LNP22` + `BLS12-381` Schnorr) hybrid proof member (`"dual_lnp22_schnorr_bls12_381"`, wire code `3_u8`).
    DualLnp22SchnorrBls12_381,
    /// Classical `BLS12-381` `E_o`-chained Schnorr proof member over `arkworks` (`"schnorr_bls12_381_arkworks"`, wire code `4_u8`).
    SchnorrBls12_381Arkworks,
    /// Classical `BLS12-381` `E_o`-chained Schnorr proof member over `halo2curves` (`"schnorr_bls12_381_halo2curves"`, wire code `5_u8`).
    SchnorrBls12_381Halo2curves,
    /// Classical `BN254` `E_o`-chained Schnorr proof member over `arkworks` (`"schnorr_bn254_arkworks"`, wire code `6_u8`).
    SchnorrBn254Arkworks,
    /// Classical `BN254` `E_o`-chained Schnorr proof member over `halo2curves` (`"schnorr_bn254_halo2curves"`, wire code `7_u8`).
    SchnorrBn254Halo2curves,
}

/// Two-arm boundary admission return type for [`DeliveryProofIdentifier`].
pub type DeliveryProofIdentifierAdmissionReturn =
    Result<DeliveryProofIdentifier, DeliveryProofDeclarationError>;

/// Closed delivery-proof port operation kind (`1_u8..=3_u8`, `CD-01`, `CD-02`, `S32`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-02, S32, BRANCH-OPERATION-ADMITS-MINT-OR-REPLACEMENT, BRANCH-OPERATION-ADMITS-TRANSFER-OR-VERIFY-PURPOSE, BRANCH-OPERATION-REFUSES-DISALLOWED-PURPOSE
/// // Contract: DeliveryProofOperationKind::admits_purpose enforces operation-purpose alignment and refuses Grant under IdentityScope::Entitlement.
/// // Arrange: ProveMint, ProveTransfer, and Verify across Mint, Resale, and Grant under Asset and Entitlement scopes.
/// // Act: evaluate admits_purpose on each combination.
/// // Assert: ProveMint admits Mint, ProveTransfer admits Asset Grant and refuses Entitlement Grant, and Verify refuses Entitlement Grant.
/// use proof_port::declaration::DeliveryProofOperationKind;
/// use protocol_products::credential_forms::IdentityScope;
/// use protocol_products::delivery_statements::DeliveryPurpose;
///
/// // Arrange
/// let prove_mint = DeliveryProofOperationKind::ProveMint;
/// let prove_transfer = DeliveryProofOperationKind::ProveTransfer;
/// let verify = DeliveryProofOperationKind::Verify;
///
/// // Act
/// let mint_ok = prove_mint.admits_purpose(DeliveryPurpose::Mint, IdentityScope::Entitlement);
/// let asset_grant_ok = prove_transfer.admits_purpose(DeliveryPurpose::Grant, IdentityScope::Asset);
/// let entitlement_grant_refused =
///     prove_transfer.admits_purpose(DeliveryPurpose::Grant, IdentityScope::Entitlement);
/// let verify_entitlement_grant_refused =
///     verify.admits_purpose(DeliveryPurpose::Grant, IdentityScope::Entitlement);
///
/// // Assert
/// assert!(mint_ok);
/// assert!(asset_grant_ok);
/// assert!(!entitlement_grant_refused);
/// assert!(!verify_entitlement_grant_refused);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryProofOperationKind {
    /// Primary mint or faulted-delivery replacement proof emission (`"prove_mint"`, wire code `1_u8`).
    ProveMint,
    /// Secondary resale or asset-scoped holder-assisted grant proof emission (`"prove_transfer"`, wire code `2_u8`).
    ProveTransfer,
    /// Stateless public statement-and-proof verification (`"verify"`, wire code `3_u8`).
    Verify,
}

/// Two-arm boundary admission return type for [`DeliveryProofOperationKind`].
pub type DeliveryProofOperationKindAdmissionReturn =
    Result<DeliveryProofOperationKind, DeliveryProofDeclarationError>;

/// Closed transfer-chaining mode distinguishing `1`-step unchained `E_n` proofs, shared-`T3`-digest conjunctive proofs, and `E_o`-chained proofs (`1_u8..=3_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryProofChainingMode {
    /// `1`-step unchained verifiable-encryption proof over new envelope `E_n` (`"one_step_unchained_en"`, wire code `1_u8`).
    OneStepUnchainedEn,
    /// `Alternative D` conjunctive proof binding lattice and pairing legs under one shared `T3` context digest (`"conjunctive_hybrid_shared_t3_context"`, wire code `2_u8`).
    ConjunctiveHybridSharedT3Context,
    /// Classical Schnorr transfer proof chained to previous envelope `E_o` (`"previous_envelope_eo_chained_transfer"`, wire code `3_u8`).
    PreviousEnvelopeEoChainedTransfer,
}

/// Two-arm boundary admission return type for [`DeliveryProofChainingMode`].
pub type DeliveryProofChainingModeAdmissionReturn =
    Result<DeliveryProofChainingMode, DeliveryProofDeclarationError>;

/// Closed Fiat-Shamir / random-oracle soundness regime (`1_u8..=3_u8`, `CR-09`, `S32`, `X31`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryProofSoundnessMode {
    /// Pure post-quantum `4`-round `512`-bit QROM `LNP22` soundness with `c_bar = 1` and `0` outer repetitions (`"qrom_exact_lnp22_zero_outer_repetition"`, wire code `1_u8`).
    QromExactLnp22ZeroOuterRepetition,
    /// Conjunctive `Alternative D` combining QROM `LNP22` with ROM `BLS12-381` Schnorr (`"conjunctive_qrom_lnp22_and_rom_schnorr"`, wire code `2_u8`).
    ConjunctiveQromLnp22AndRomSchnorr,
    /// Classical ROM bilinear-pairing Schnorr soundness (`"classical_rom_pairing_schnorr"`, wire code `3_u8`).
    ClassicalRomPairingSchnorr,
}

/// Two-arm boundary admission return type for [`DeliveryProofSoundnessMode`].
pub type DeliveryProofSoundnessModeAdmissionReturn =
    Result<DeliveryProofSoundnessMode, DeliveryProofDeclarationError>;

/// Closed finality posture making irreversible side-effect modes unrepresentable on this pure cryptographic transform family (`1_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryProofFinalityPosture {
    /// Pure in-process transform performing zero irreversible side effects (`"no_irreversible_effect"`, wire code `1_u8`).
    NoIrreversibleEffect,
}

/// Two-arm boundary admission return type for [`DeliveryProofFinalityPosture`].
pub type DeliveryProofFinalityPostureAdmissionReturn =
    Result<DeliveryProofFinalityPosture, DeliveryProofDeclarationError>;

/// Closed crash-repetition policy separating repeatable stateless verification from single-use witness proving (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryProofCrashRepetitionPolicy {
    /// Deterministic replay over `Clone` public products (`"safe_stateless_replay"`, wire code `1_u8`).
    SafeStatelessReplay,
    /// Requires fresh move-only single-use witness and wrap-coins wrappers after a crash (`"fresh_single_use_inputs_after_crash"`, wire code `2_u8`).
    FreshSingleUseInputsAfterCrash,
}

/// Two-arm boundary admission return type for [`DeliveryProofCrashRepetitionPolicy`].
pub type DeliveryProofCrashRepetitionPolicyAdmissionReturn =
    Result<DeliveryProofCrashRepetitionPolicy, DeliveryProofDeclarationError>;

/// Closed named input-slot identifier across delivery-proof operations (`1_u8..=6_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryProofInputSlot {
    /// Public credential-KEM parameter-set slot (`"parameter_set"`, wire code `1_u8`).
    ParameterSet,
    /// Public delivery-statement slot (`"delivery_statement"`, wire code `2_u8`).
    DeliveryStatement,
    /// Move-only single-use reissue-witness slot (`"single_use_witness"`, wire code `3_u8`).
    SingleUseWitness,
    /// Move-only single-use wrap-coins slot (`"single_use_wrap_coins"`, wire code `4_u8`).
    SingleUseWrapCoins,
    /// Custody-protected author recipient-envelope secret-key slot (`"author_envelope_secret_key"`, wire code `5_u8`).
    AuthorEnvelopeSecretKey,
    /// Public delivery-proof verification input slot (`"delivery_proof"`, wire code `6_u8`).
    DeliveryProof,
}

/// Two-arm boundary admission return type for [`DeliveryProofInputSlot`].
pub type DeliveryProofInputSlotAdmissionReturn =
    Result<DeliveryProofInputSlot, DeliveryProofDeclarationError>;

/// Closed cross-slot consistency relation enforced across [`DeliveryProofInputSlot`] pairs (`1_u8..=5_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryProofCrossSlotRelation {
    /// Parameter-set digest equals `statement.parameter_set_digest` (`"parameter_set_digest_equality"`, wire code `1_u8`).
    ParameterSetDigestEquality,
    /// Single-use witness credential form and witness origin match the statement (`"witness_credential_and_origin_agreement"`, wire code `2_u8`).
    WitnessCredentialAndOriginAgreement,
    /// Single-use wrap-coins form matches the statement's new envelope `E_n` (`"wrap_coins_new_envelope_consistency"`, wire code `3_u8`).
    WrapCoinsNewEnvelopeConsistency,
    /// Author envelope secret-key form matches the statement's previous envelope `E_o` (`"author_secret_previous_envelope_consistency"`, wire code `4_u8`).
    AuthorSecretPreviousEnvelopeConsistency,
    /// Verification proof form and shared context digest match the statement (`"statement_and_proof_binding"`, wire code `5_u8`).
    StatementAndProofBinding,
}

/// Two-arm boundary admission return type for [`DeliveryProofCrossSlotRelation`].
pub type DeliveryProofCrossSlotRelationAdmissionReturn =
    Result<DeliveryProofCrossSlotRelation, DeliveryProofDeclarationError>;

/// Closed output-inherited property identifier tracing each output property back to its source [`DeliveryProofInputSlot`] (`1_u8..=7_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryProofInheritedProperty {
    /// Inherited [`protocol_products::delivery_statements::DeliveryStatementVersion`] (`"statement_version"`, wire code `1_u8`).
    StatementVersion,
    /// Inherited [`protocol_products::delivery_statements::VerifierForm`] (`"verifier_form"`, wire code `2_u8`).
    VerifierForm,
    /// Inherited [`protocol_products::delivery_statements::DeliveryPurpose`] (`"delivery_purpose"`, wire code `3_u8`).
    DeliveryPurpose,
    /// Inherited [`protocol_products::credential_forms::CredentialForm`] (`"credential_form"`, wire code `4_u8`).
    CredentialForm,
    /// Inherited [`protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier`] (`"envelope_algebra"`, wire code `5_u8`).
    EnvelopeAlgebra,
    /// Inherited principal and entitlement chain-addressing widths (`"chain_addressing_widths"`, wire code `6_u8`).
    ChainAddressingWidths,
    /// Inherited `Alternative D` shared `T3` context digest presence (`"shared_t3_context_presence"`, wire code `7_u8`).
    SharedT3ContextPresence,
}

/// Two-arm boundary admission return type for [`DeliveryProofInheritedProperty`].
pub type DeliveryProofInheritedPropertyAdmissionReturn =
    Result<DeliveryProofInheritedProperty, DeliveryProofDeclarationError>;

/// Closed collaborator role expected by a delivery-proof stage (`1_u8..=6_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryProofCollaboratorRole {
    /// Prover zero-knowledge masking entropy source (`"prover_masking_entropy"`, wire code `1_u8`).
    ProverMaskingEntropy,
    /// Transcript digest and `cSHAKE256` XOF collaborator (`"transcript_digest_and_xof"`, wire code `2_u8`).
    TranscriptDigestAndXof,
    /// Canonical principal and entitlement chain-forms profile (`"canonical_chain_forms"`, wire code `3_u8`).
    CanonicalChainForms,
    /// Credential-KEM family slot collaborator (`"credential_kem_slot"`, wire code `4_u8`).
    CredentialKemSlot,
    /// Recipient-envelope family slot collaborator (`"recipient_envelope_slot"`, wire code `5_u8`).
    RecipientEnvelopeSlot,
    /// Settlement-ledger verifier slot collaborator (`"ledger_verifier_slot"`, wire code `6_u8`).
    LedgerVerifierSlot,
}

/// Two-arm boundary admission return type for [`DeliveryProofCollaboratorRole`].
pub type DeliveryProofCollaboratorRoleAdmissionReturn =
    Result<DeliveryProofCollaboratorRole, DeliveryProofDeclarationError>;
