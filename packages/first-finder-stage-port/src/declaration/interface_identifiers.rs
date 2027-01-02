//! Bounded declaration constants, closed identifier enums, and boundary admission return aliases for [`super`].

use std::num::NonZeroU64;

use super::interface_error::FirstFinderStageDeclarationError;

/// Inclusive maximum per-slice verified chunk byte length admitted during streaming Content Object verification (`1_048_576`, `1 MiB`, `FF-01`, `FF-02`).
pub const MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES: usize = 1_048_576_usize;

/// Inclusive maximum per-encoded wire or IPC frame byte length admitted during First Finder bootstrap (`2_097_152`, `2 MiB`, `FF-01`, `FF-02`).
pub const MAX_FIRST_FINDER_FRAME_BYTES: usize = 2_097_152_usize;

/// Inclusive maximum ASCII byte length of an optional bounded opaque RFC 6838 `media_type` descriptor (`128`, `FF-01`, `FF-02`).
pub const MAX_FIRST_FINDER_MEDIA_TYPE_BYTES: usize = 128_usize;

/// Inclusive maximum cardinality of each static member declaration slot-form `BTreeSet` (`128`).
pub const MAX_DECLARED_SLOT_FORMS: usize = 128_usize;

/// Adapter-configured logical byte-length policy for opaque `u64` Content Objects (`0`-byte objects valid; zero arbitrary core logical-object cap beyond `u64` Merkle framing; `FF-01`, `FF-02`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, FF-02, BRANCH-CONTENT-BYTE-LIMIT-POLICY-ADMISSION
/// // Contract: ContentByteLimitPolicy::Unbounded admits every u64 length including 0 and u64::MAX, Bounded admits 0..=max_object_bytes, and is_within_policy enforces monotonic narrowing.
/// // Arrange: Unbounded and Bounded(4_096) / Bounded(8_192) policies.
/// // Act: evaluate admits_object_bytes and is_within_policy across policy pairs.
/// // Assert: 0-byte objects are admitted by every policy, Unbounded admits u64::MAX, and Bounded cannot widen to Unbounded or a larger bound.
/// use std::num::NonZeroU64;
/// use first_finder_stage_port::declaration::ContentByteLimitPolicy;
///
/// // Arrange
/// let unbounded = ContentByteLimitPolicy::Unbounded;
/// let small = ContentByteLimitPolicy::Bounded {
///     max_object_bytes: NonZeroU64::new(4_096).unwrap_or(NonZeroU64::MIN),
/// };
/// let large = ContentByteLimitPolicy::Bounded {
///     max_object_bytes: NonZeroU64::new(8_192).unwrap_or(NonZeroU64::MIN),
/// };
///
/// // Act & Assert
/// assert!(unbounded.admits_object_bytes(0));
/// assert!(unbounded.admits_object_bytes(u64::MAX));
/// assert!(small.admits_object_bytes(0));
/// assert!(small.admits_object_bytes(4_096));
/// assert!(!small.admits_object_bytes(4_097));
/// assert!(small.is_within_policy(unbounded));
/// assert!(small.is_within_policy(large));
/// assert!(!unbounded.is_within_policy(small));
/// assert!(!large.is_within_policy(small));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContentByteLimitPolicy {
    /// Unbounded logical `u64` Content Object framing (`0`-byte objects valid; zero arbitrary core cap).
    Unbounded,
    /// Adapter-configured inclusive upper bound on logical Content Object byte length (`0..=max_object_bytes.get()`).
    Bounded {
        /// Inclusive maximum logical Content Object byte length admitted by adapter policy.
        max_object_bytes: NonZeroU64,
    },
}

/// Boundary constructor parameters for [`OpaqueContentMediaType::try_new`] (`FF-01`, `FF-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpaqueContentMediaTypeConstructorParams {
    /// Bounded opaque RFC 6838 `type/subtype` media-type descriptor (`1..=MAX_FIRST_FINDER_MEDIA_TYPE_BYTES`, never branched on by `L1-CT`).
    pub media_type: String,
}

/// Two-arm boundary constructor return alias for [`OpaqueContentMediaType::try_new`].
pub type OpaqueContentMediaTypeReturn =
    Result<OpaqueContentMediaType, FirstFinderStageDeclarationError>;

/// Validated bounded opaque RFC 6838 `media_type` descriptor carried strictly as pass-through metadata and never parsed for semantic branching (`FF-01`, `FF-02`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, FF-02, BRANCH-OPAQUE-MEDIA-TYPE-VALID, BRANCH-OPAQUE-MEDIA-TYPE-INVALID
/// // Contract: OpaqueContentMediaType::try_new admits bounded RFC 6838 type/subtype strings without semantic branching and refuses empty, oversized, or malformed values.
/// // Arrange: a valid RFC 6838 string "application/octet-stream" and an invalid string lacking '/'.
/// // Act: construct both through OpaqueContentMediaType::try_new.
/// // Assert: valid input succeeds and preserves as_str(), while invalid input fails with InvalidOpaqueMediaType.
/// use first_finder_stage_port::declaration::{
///     FirstFinderStageDeclarationError, MAX_FIRST_FINDER_MEDIA_TYPE_BYTES,
///     OpaqueContentMediaType, OpaqueContentMediaTypeConstructorParams,
/// };
///
/// // Arrange & Act
/// let valid = OpaqueContentMediaType::try_new(OpaqueContentMediaTypeConstructorParams {
///     media_type: "application/octet-stream".to_owned(),
/// })?;
/// let invalid = OpaqueContentMediaType::try_new(OpaqueContentMediaTypeConstructorParams {
///     media_type: "not-a-media-type".to_owned(),
/// });
///
/// // Assert
/// assert_eq!(valid.as_str(), "application/octet-stream");
/// assert_eq!(
///     invalid,
///     Err(FirstFinderStageDeclarationError::InvalidOpaqueMediaType {
///         byte_length: 16,
///         max_bytes: MAX_FIRST_FINDER_MEDIA_TYPE_BYTES,
///     })
/// );
/// # Ok::<(), FirstFinderStageDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpaqueContentMediaType {
    pub(super) media_type: String,
}

/// Closed member identifier for the `first-finder-stage-port` family (`FF-01` to `FF-09`, `CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, FF-02, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: FirstFinderStageIdentifier::Bootstrap maps to spelling "bootstrap" and wire code 1_u8 and round-trips boundary admission.
/// // Arrange: FirstFinderStageIdentifier::Bootstrap.
/// // Act: inspect name(), wire_code(), try_from_name(), and try_from_wire_code().
/// // Assert: spelling equals "bootstrap", wire code equals 1_u8, and both boundary admissions return Ok(Bootstrap).
/// use first_finder_stage_port::declaration::{
///     FirstFinderStageDeclarationError, FirstFinderStageIdentifier,
/// };
///
/// // Arrange
/// let member = FirstFinderStageIdentifier::Bootstrap;
///
/// // Act
/// let spelling = member.name();
/// let code = member.wire_code();
/// let by_name = FirstFinderStageIdentifier::try_from_name(spelling)?;
/// let by_code = FirstFinderStageIdentifier::try_from_wire_code(code)?;
///
/// // Assert
/// assert_eq!(spelling, "bootstrap");
/// assert_eq!(code, 1_u8);
/// assert_eq!(by_name, FirstFinderStageIdentifier::Bootstrap);
/// assert_eq!(by_code, FirstFinderStageIdentifier::Bootstrap);
/// # Ok::<(), FirstFinderStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderStageIdentifier {
    /// Canonical First Finder foreground CAS serve and asynchronous escrow bootstrap member (`"bootstrap"`, wire code `1_u8`).
    Bootstrap,
}

/// Two-arm boundary admission return alias for [`FirstFinderStageIdentifier`].
pub type FirstFinderStageIdentifierAdmissionReturn =
    Result<FirstFinderStageIdentifier, FirstFinderStageDeclarationError>;

/// Closed identifier naming every closed-set domain in [`super`] for typed unknown-name and unknown-wire-code refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderStageDeclarationDomain {
    /// Domain of [`FirstFinderStageDeclarationDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`FirstFinderStageIdentifier`] (`"member"`, wire code `2_u8`).
    Member,
    /// Domain of [`FirstFinderStageFinalityMode`] (`"finality_mode"`, wire code `3_u8`).
    FinalityMode,
    /// Domain of [`FirstFinderStageCrashRepetitionPolicy`] (`"crash_repetition_policy"`, wire code `4_u8`).
    CrashRepetitionPolicy,
    /// Domain of [`FirstFinderBootstrapPhase`] (`"bootstrap_phase"`, wire code `5_u8`).
    BootstrapPhase,
    /// Domain of [`FirstFinderRandomnessPolicy`] (`"randomness_policy"`, wire code `6_u8`).
    RandomnessPolicy,
    /// Domain of [`FirstFinderEscrowRaceDisposition`] (`"escrow_race_disposition"`, wire code `7_u8`).
    EscrowRaceDisposition,
    /// Domain of [`FirstFinderEscrowHandoverState`] (`"escrow_handover_state"`, wire code `8_u8`).
    EscrowHandoverState,
    /// Domain of [`FirstFinderBootstrapOrigin`] (`"bootstrap_origin"`, wire code `9_u8`).
    BootstrapOrigin,
    /// Domain of [`FirstFinderCheckpointKind`] (`"checkpoint_kind"`, wire code `10_u8`).
    CheckpointKind,
    /// Domain of [`FirstFinderDeclaredSlotKind`] (`"declared_slot_kind"`, wire code `11_u8`).
    DeclaredSlotKind,
    /// Domain of [`FirstFinderCrossSlotRelation`] (`"cross_slot_relation"`, wire code `12_u8`).
    CrossSlotRelation,
    /// Domain of [`FirstFinderOutputInheritanceRule`] (`"output_inheritance_rule"`, wire code `13_u8`).
    OutputInheritanceRule,
    /// Domain of [`FirstFinderInnerFamilySelection`] (`"inner_family_selection"`, wire code `14_u8`).
    InnerFamilySelection,
}

/// Two-arm boundary admission return alias for [`FirstFinderStageDeclarationDomain`].
pub type FirstFinderStageDeclarationDomainAdmissionReturn =
    Result<FirstFinderStageDeclarationDomain, FirstFinderStageDeclarationError>;

/// Closed irreversible-stage finality mode classifying compensable, terminal, and resumable First Finder phases (`FF-03`, `FF-05`, `FF-06`, `FF-07`).
///
/// # Examples
///
/// ```
/// // Covers: FF-03, FF-05, FF-06, FF-07, BRANCH-FINALITY-COMPENSABLE, BRANCH-FINALITY-TERMINAL, BRANCH-FINALITY-RESUMABLE
/// // Contract: Compensable requires finalizer/compensation and permits post-admission refusal, Terminal returns false on all three predicates, and Resumable retries to completion under key.
/// // Arrange: all three closed FirstFinderStageFinalityMode variants.
/// // Act: evaluate requires_finalizer_and_compensation, is_retried_to_completion_under_key, and permits_post_admission_refusal on each variant.
/// // Assert: each variant matches its exact predicate triple.
/// use first_finder_stage_port::declaration::FirstFinderStageFinalityMode;
///
/// // Arrange
/// let modes = FirstFinderStageFinalityMode::ALL;
///
/// // Act
/// let triples = modes.map(|mode| {
///     (
///         mode.requires_finalizer_and_compensation(),
///         mode.is_retried_to_completion_under_key(),
///         mode.permits_post_admission_refusal(),
///     )
/// });
///
/// // Assert
/// assert_eq!(
///     triples,
///     [
///         (true, false, true),
///         (false, false, false),
///         (false, true, false),
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderStageFinalityMode {
    /// Provisional pre-registration phase requiring an idempotent finalizer and compensation (`"compensable"`, wire code `1_u8`).
    Compensable,
    /// Irreversible canonical on-chain race-registration commit point (`"terminal"`, wire code `2_u8`).
    Terminal,
    /// Post-registration completion phase retried idempotently under its durable key (`"resumable"`, wire code `3_u8`).
    Resumable,
}

/// Two-arm boundary admission return alias for [`FirstFinderStageFinalityMode`].
pub type FirstFinderStageFinalityModeAdmissionReturn =
    Result<FirstFinderStageFinalityMode, FirstFinderStageDeclarationError>;

/// Closed durable crash-repetition recovery policy (`FF-03`, `FF-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderStageCrashRepetitionPolicy {
    /// Lease-fenced reconciliation keyed by durable stage idempotency key (`"lease_fenced_reconcile_by_key"`, wire code `1_u8`).
    LeaseFencedReconcileByKey,
    /// Idempotent resumption from the latest committed checkpoint (`"idempotent_checkpoint_resume"`, wire code `2_u8`).
    IdempotentCheckpointResume,
    /// Single atomic state-locked commit step (`"atomic_single_commit"`, wire code `3_u8`).
    AtomicSingleCommit,
}

/// Two-arm boundary admission return alias for [`FirstFinderStageCrashRepetitionPolicy`].
pub type FirstFinderStageCrashRepetitionPolicyAdmissionReturn =
    Result<FirstFinderStageCrashRepetitionPolicy, FirstFinderStageDeclarationError>;

/// Closed six-phase First Finder lifecycle partitioning foreground CAS serve from durable background bootstrap (`FF-01` to `FF-08`, `CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: FF-02, FF-03, FF-04, FF-05, FF-06, FF-07, BRANCH-PHASE-FOREGROUND-CAS, BRANCH-PHASE-PRE-RACE-COMPENSABLE, BRANCH-PHASE-RACE-TERMINAL, BRANCH-PHASE-POST-RACE-RESUMABLE
/// // Contract: FirstFinderBootstrapPhase maps each phase to its exact finality_mode, runs_in_foreground, and requires_durable_idempotency_key projections.
/// // Arrange: all six phases in FirstFinderBootstrapPhase::ALL.
/// // Act: project (finality_mode, runs_in_foreground, requires_durable_idempotency_key) across all phases.
/// // Assert: ForegroundCasServe is foreground/non-durable/Compensable, pre-race phases are background/durable/Compensable, EscrowRaceRegistration is Terminal, and post-race phases are Resumable.
/// use first_finder_stage_port::declaration::{
///     FirstFinderBootstrapPhase, FirstFinderStageFinalityMode,
/// };
///
/// // Arrange
/// let phases = FirstFinderBootstrapPhase::ALL;
///
/// // Act
/// let projected = phases.map(|phase| {
///     (
///         phase.finality_mode(),
///         phase.runs_in_foreground(),
///         phase.requires_durable_idempotency_key(),
///     )
/// });
///
/// // Assert
/// assert_eq!(
///     projected,
///     [
///         (FirstFinderStageFinalityMode::Compensable, true, false),
///         (FirstFinderStageFinalityMode::Compensable, false, true),
///         (FirstFinderStageFinalityMode::Compensable, false, true),
///         (FirstFinderStageFinalityMode::Terminal, false, true),
///         (FirstFinderStageFinalityMode::Resumable, false, true),
///         (FirstFinderStageFinalityMode::Resumable, false, true),
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderBootstrapPhase {
    /// Synchronous foreground verified Content Object CAS commit and serve (`"foreground_cas_serve"`, wire code `1_u8`).
    ForegroundCasServe,
    /// Asynchronous state-locked registry `deployment_id` allocation (`"registry_deployment_allocation"`, wire code `2_u8`).
    RegistryDeploymentAllocation,
    /// Asynchronous KEM setup, `k_j`-zeroized encryption, and sidecar assembly (`"kem_setup_and_encryption"`, wire code `3_u8`).
    KemSetupAndEncryption,
    /// Irreversible state-locked canonical escrow winner registration (`"escrow_race_registration"`, wire code `4_u8`).
    EscrowRaceRegistration,
    /// Post-registration persistent ciphertext/sidecar seeding and self-grant mint (`"persistent_seed_and_self_grant"`, wire code `5_u8`).
    PersistentSeedAndSelfGrant,
    /// Post-claim acknowledged escrow issuance-secret handover and erasure (`"escrow_custody_handover"`, wire code `6_u8`).
    EscrowCustodyHandover,
}

/// Two-arm boundary admission return alias for [`FirstFinderBootstrapPhase`].
pub type FirstFinderBootstrapPhaseAdmissionReturn =
    Result<FirstFinderBootstrapPhase, FirstFinderStageDeclarationError>;

/// Closed randomness policy enforcing CSPRNG-only draws for First Finder bootstrap (`CR-05`, `FF-04`).
///
/// # Examples
///
/// ```
/// // Covers: FF-04, CR-05, BRANCH-RANDOMNESS-CSPRNG-ONLY
/// // Contract: FirstFinderRandomnessPolicy::CsprngOnly requires entropy-port draws and forbids public-material or publisher-seed derivation.
/// // Arrange: FirstFinderRandomnessPolicy::CsprngOnly.
/// // Act: evaluate requires_entropy_port_draw() and forbids_public_or_seed_derivation().
/// // Assert: both predicates return true.
/// use first_finder_stage_port::declaration::FirstFinderRandomnessPolicy;
///
/// // Arrange
/// let policy = FirstFinderRandomnessPolicy::CsprngOnly;
///
/// // Act
/// let entropy_required = policy.requires_entropy_port_draw();
/// let derivation_forbidden = policy.forbids_public_or_seed_derivation();
///
/// // Assert
/// assert!(entropy_required);
/// assert!(derivation_forbidden);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderRandomnessPolicy {
    /// Cryptographic random-source draws via entropy port exclusively (`"csprng_only"`, wire code `1_u8`).
    CsprngOnly,
}

/// Two-arm boundary admission return alias for [`FirstFinderRandomnessPolicy`].
pub type FirstFinderRandomnessPolicyAdmissionReturn =
    Result<FirstFinderRandomnessPolicy, FirstFinderStageDeclarationError>;

/// Closed state-locked escrow registration race outcome disposition (`FF-05`, `FF-06`).
///
/// # Examples
///
/// ```
/// // Covers: FF-05, FF-06, BRANCH-RACE-DISPOSITION-WINNER, BRANCH-RACE-DISPOSITION-LOSER-ZEROIZED
/// // Contract: CanonicalWinner retains the escrow issuance secret without loser zeroization while RaceLoserZeroizedAndResolved requires loser zeroization without retaining custody.
/// // Arrange: CanonicalWinner and RaceLoserZeroizedAndResolved.
/// // Act: inspect retains_escrow_issuance_secret() and requires_loser_material_zeroization() on both variants.
/// // Assert: CanonicalWinner returns (true, false) and RaceLoserZeroizedAndResolved returns (false, true).
/// use first_finder_stage_port::declaration::FirstFinderEscrowRaceDisposition;
///
/// // Arrange
/// let winner = FirstFinderEscrowRaceDisposition::CanonicalWinner;
/// let loser = FirstFinderEscrowRaceDisposition::RaceLoserZeroizedAndResolved;
///
/// // Act
/// let winner_flags = (
///     winner.retains_escrow_issuance_secret(),
///     winner.requires_loser_material_zeroization(),
/// );
/// let loser_flags = (
///     loser.retains_escrow_issuance_secret(),
///     loser.requires_loser_material_zeroization(),
/// );
///
/// // Assert
/// assert_eq!(winner_flags, (true, false));
/// assert_eq!(loser_flags, (false, true));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderEscrowRaceDisposition {
    /// Winning First Finder deployment that retains escrow issuance-secret custody (`"canonical_winner"`, wire code `1_u8`).
    CanonicalWinner,
    /// Losing concurrent bootstrap whose ciphertext, sidecar, issuance secret, and buffers are zeroized (`"race_loser_zeroized_and_resolved"`, wire code `2_u8`).
    RaceLoserZeroizedAndResolved,
}

/// Two-arm boundary admission return alias for [`FirstFinderEscrowRaceDisposition`].
pub type FirstFinderEscrowRaceDispositionAdmissionReturn =
    Result<FirstFinderEscrowRaceDisposition, FirstFinderStageDeclarationError>;

/// Closed escrow issuance-secret custody handover state (`FF-06`).
///
/// # Examples
///
/// ```
/// // Covers: FF-06, BRANCH-HANDOVER-RETAINED-AWAITING-CLAIM, BRANCH-HANDOVER-ACKNOWLEDGED-ERASED
/// // Contract: FirstFinderEscrowHandoverState forbids issuance-secret erasure while RetainedAwaitingClaim and admits it strictly when HandoverAcknowledgedErased.
/// // Arrange: RetainedAwaitingClaim and HandoverAcknowledgedErased.
/// // Act: evaluate permits_issuance_secret_erasure() on both variants.
/// // Assert: RetainedAwaitingClaim returns false and HandoverAcknowledgedErased returns true.
/// use first_finder_stage_port::declaration::FirstFinderEscrowHandoverState;
///
/// // Arrange
/// let retained = FirstFinderEscrowHandoverState::RetainedAwaitingClaim;
/// let acknowledged = FirstFinderEscrowHandoverState::HandoverAcknowledgedErased;
///
/// // Act
/// let retained_permits = retained.permits_issuance_secret_erasure();
/// let acknowledged_permits = acknowledged.permits_issuance_secret_erasure();
///
/// // Assert
/// assert!(!retained_permits);
/// assert!(acknowledged_permits);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderEscrowHandoverState {
    /// Escrow issuance secret retained under protected custody awaiting claimant handover (`"retained_awaiting_claim"`, wire code `1_u8`).
    RetainedAwaitingClaim,
    /// Claimant handover acknowledged, admitting issuance-secret erasure (`"handover_acknowledged_erased"`, wire code `2_u8`).
    HandoverAcknowledgedErased,
}

/// Two-arm boundary admission return alias for [`FirstFinderEscrowHandoverState`].
pub type FirstFinderEscrowHandoverStateAdmissionReturn =
    Result<FirstFinderEscrowHandoverState, FirstFinderStageDeclarationError>;

/// Closed bootstrap trigger origin distinguishing local/remote miss bootstrap from explicit-publisher dependency closure (`FF-01`, `FF-02`, `FF-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderBootstrapOrigin {
    /// Local CAS and remote registry miss triggering direct First Finder bootstrap (`"direct_on_miss"`, wire code `1_u8`).
    DirectOnMiss,
    /// Absent transitive dependency bootstrapped during explicit-publisher dependency closure (`"explicit_publisher_dependency_closure"`, wire code `2_u8`).
    ExplicitPublisherDependencyClosure,
}

/// Two-arm boundary admission return alias for [`FirstFinderBootstrapOrigin`].
pub type FirstFinderBootstrapOriginAdmissionReturn =
    Result<FirstFinderBootstrapOrigin, FirstFinderStageDeclarationError>;

/// Closed durable job checkpoint kind tagging recoverable First Finder bootstrap progress (`FF-03`, `FF-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderCheckpointKind {
    /// Verified plaintext Content Object committed to local CAS (`"foreground_plaintext_committed"`, wire code `1_u8`).
    ForegroundPlaintextCommitted,
    /// Registry-assigned `deployment_id` allocated for this bootstrap job (`"deployment_id_allocated"`, wire code `2_u8`).
    DeploymentIdAllocated,
    /// Ciphertext, sidecar, and wrapped piece-group keys constructed and `k_j` zeroized (`"artifacts_encrypted_and_wrapped"`, wire code `3_u8`).
    ArtifactsEncryptedAndWrapped,
    /// State-locked canonical deployment registered on chain (`"canonical_deployment_registered"`, wire code `4_u8`).
    CanonicalDeploymentRegistered,
    /// Persistent seeding started and finder self-grant settled (`"seed_and_self_grant_settled"`, wire code `5_u8`).
    SeedAndSelfGrantSettled,
    /// Claimant handover acknowledged and escrow issuance secret erased (`"escrow_handover_erased"`, wire code `6_u8`).
    EscrowHandoverErased,
}

/// Two-arm boundary admission return alias for [`FirstFinderCheckpointKind`].
pub type FirstFinderCheckpointKindAdmissionReturn =
    Result<FirstFinderCheckpointKind, FirstFinderStageDeclarationError>;

/// Closed declared-slot identifier typing empty-set and max-size refusals without raw slot strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderDeclaredSlotKind {
    /// Accepted [`super::ForegroundIngestInputForm`] slot set (`"foreground_ingest"`, wire code `1_u8`).
    ForegroundIngest,
    /// Accepted [`super::DeploymentBootstrapInputForm`] slot set (`"deployment_bootstrap"`, wire code `2_u8`).
    DeploymentBootstrap,
    /// Accepted [`super::EscrowKemAndDeliveryInputForm`] slot set (`"escrow_kem_and_delivery"`, wire code `3_u8`).
    EscrowKemAndDelivery,
    /// Accepted [`super::RegistrationAndSeedingInputForm`] slot set (`"registration_and_seeding"`, wire code `4_u8`).
    RegistrationAndSeeding,
    /// Emitted [`super::FirstFinderStageOutputForm`] slot set (`"emitted_output"`, wire code `5_u8`).
    EmittedOutput,
    /// Admitted [`FirstFinderBootstrapOrigin`] set (`"admitted_origins"`, wire code `6_u8`).
    AdmittedOrigins,
    /// Admitted [`protocol_products::intent_and_voucher_forms::IntentActionKind`] set (`"admitted_intent_actions"`, wire code `7_u8`).
    AdmittedIntentActions,
    /// Declared [`FirstFinderCrossSlotRelation`] set (`"cross_slot_relations"`, wire code `8_u8`).
    CrossSlotRelations,
    /// Declared [`FirstFinderOutputInheritanceRule`] set (`"output_inheritance"`, wire code `9_u8`).
    OutputInheritance,
    /// Declared [`FirstFinderInnerFamilySelection`] set (`"inner_family_selections"`, wire code `10_u8`).
    InnerFamilySelections,
}

/// Two-arm boundary admission return alias for [`FirstFinderDeclaredSlotKind`].
pub type FirstFinderDeclaredSlotKindAdmissionReturn =
    Result<FirstFinderDeclaredSlotKind, FirstFinderStageDeclarationError>;

/// Closed cross-slot invariant identifier verified by pre-run and receipt acceptance (`FF-01` to `FF-09`, `CR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderCrossSlotRelation {
    /// Plaintext root uses universal public `CT-MERKLE-512-4K-V1` (`"plaintext_root_is_universal_ct_merkle_512"`, wire code `1_u8`).
    PlaintextRootIsUniversalCtMerkle512,
    /// Registry `deployment_id` single-use wrapper form matches `DeploymentIdFormDescriptor` (`"deployment_id_single_use_matches_form"`, wire code `2_u8`).
    DeploymentIdSingleUseMatchesForm,
    /// Ciphertext and sidecar Merkle roots share one `CommitmentSchemeId` (`"ciphertext_and_sidecar_share_commitment_scheme"`, wire code `3_u8`).
    CiphertextAndSidecarShareCommitmentScheme,
    /// Piece-group key counter layout matches piece geometry counter layout (`"piece_group_key_matches_counter_layout"`, wire code `4_u8`).
    PieceGroupKeyMatchesCounterLayout,
    /// Escrow credential KEM suite is asset-scoped (`"escrow_credential_scope_is_asset"`, wire code `5_u8`).
    EscrowCredentialScopeIsAsset,
    /// Self-grant delivery statement, proof, and envelope match credential form and `Mint` (`"self_grant_delivery_matches_credential_and_mint"`, wire code `6_u8`).
    SelfGrantDeliveryMatchesCredentialAndMint,
    /// Escrow deployment hash card is `$0.00` public `FirstFinderEscrowPublic` (`"hash_card_is_first_finder_escrow_public"`, wire code `7_u8`).
    HashCardIsFirstFinderEscrowPublic,
    /// Signed intent form matches chain principal form (`"signed_intent_matches_chain_principal_form"`, wire code `8_u8`).
    SignedIntentMatchesChainPrincipalForm,
    /// Ciphertext and sidecar swarm locators match their respective scopes and shared scheme (`"sidecar_and_ciphertext_locators_match_scheme"`, wire code `9_u8`).
    SidecarAndCiphertextLocatorsMatchScheme,
    /// Randomness is CSPRNG-only with memory-only immediate `k_j` zeroization (`"randomness_is_csprng_only_with_immediate_key_zeroization"`, wire code `10_u8`).
    RandomnessIsCsprngOnlyWithImmediateKeyZeroization,
}

/// Two-arm boundary admission return alias for [`FirstFinderCrossSlotRelation`].
pub type FirstFinderCrossSlotRelationAdmissionReturn =
    Result<FirstFinderCrossSlotRelation, FirstFinderStageDeclarationError>;

/// Closed output-to-input form-inheritance rule identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderOutputInheritanceRule {
    /// Foreground output inherits `plaintext_root_form` from foreground ingest (`"foreground_plaintext_root_from_ingest"`, wire code `1_u8`).
    ForegroundPlaintextRootFromIngest,
    /// Foreground output inherits `upstream_attestation_presence` from foreground ingest (`"attestation_presence_from_ingest"`, wire code `2_u8`).
    AttestationPresenceFromIngest,
    /// Completed bootstrap output inherits `deployment_id_form` from bootstrap allocation (`"deployment_id_from_bootstrap_allocation"`, wire code `3_u8`).
    DeploymentIdFromBootstrapAllocation,
    /// Completed bootstrap output inherits ciphertext and sidecar root forms from bootstrap (`"ciphertext_and_sidecar_roots_from_bootstrap"`, wire code `4_u8`).
    CiphertextAndSidecarRootsFromBootstrap,
    /// Completed bootstrap output inherits hash card and locator forms from registration (`"hash_card_and_locators_from_registration"`, wire code `5_u8`).
    HashCardAndLocatorsFromRegistration,
    /// Completed bootstrap output inherits self-grant envelope and interval forms from escrow delivery (`"self_grant_envelope_and_interval_from_escrow_delivery"`, wire code `6_u8`).
    SelfGrantEnvelopeAndIntervalFromEscrowDelivery,
    /// Checkpoint output inherits outcome record version and idempotency settings from registration (`"checkpoint_record_version_from_registration"`, wire code `7_u8`).
    CheckpointRecordVersionFromRegistration,
}

/// Two-arm boundary admission return alias for [`FirstFinderOutputInheritanceRule`].
pub type FirstFinderOutputInheritanceRuleAdmissionReturn =
    Result<FirstFinderOutputInheritanceRule, FirstFinderStageDeclarationError>;

/// Closed fixed inner family port selection identifier invoked by [`FirstFinderStageIdentifier::Bootstrap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderInnerFamilySelection {
    /// Upstream package ingest port (`"ingest_port"`, wire code `1_u8`).
    Ingest,
    /// Local content-addressed storage port (`"cas_port"`, wire code `2_u8`).
    Cas,
    /// OS cryptographic entropy port (`"entropy_port"`, wire code `3_u8`).
    Entropy,
    /// At-rest authenticated encryption port (`"at_rest_cipher_port"`, wire code `4_u8`).
    AtRestCipher,
    /// Digital signature verification and signing port (`"signature_port"`, wire code `5_u8`).
    Signature,
    /// Settlement chain-forms encoding port (`"chain_forms_port"`, wire code `6_u8`).
    ChainForms,
    /// Credential KEM family port (`"kem_port"`, wire code `7_u8`).
    Kem,
    /// Payload stream cipher family port (`"cipher_port"`, wire code `8_u8`).
    Cipher,
    /// Verified-streaming Merkle hashing family port (`"hashing_port"`, wire code `9_u8`).
    Hashing,
    /// Verification sidecar assembly stage port (`"sidecar_stage_port"`, wire code `10_u8`).
    SidecarStage,
    /// Credential envelope family port (`"envelope_port"`, wire code `11_u8`).
    Envelope,
    /// Verifiable delivery proof family port (`"proof_port"`, wire code `12_u8`).
    Proof,
    /// On-chain settlement and registry port (`"chain_port"`, wire code `13_u8`).
    Chain,
    /// Swarm transport port (`"transport_port"`, wire code `14_u8`).
    Transport,
    /// Peer discovery port (`"discovery_port"`, wire code `15_u8`).
    Discovery,
    /// Transaction and intent submission port (`"submission_port"`, wire code `16_u8`).
    Submission,
    /// Protected key-custody port (`"custody_port"`, wire code `17_u8`).
    Custody,
    /// Persistent swarm seed-host port (`"seed_host_port"`, wire code `18_u8`).
    SeedHost,
    /// Durable lease-fenced idempotency-store port (`"idempotency_store_port"`, wire code `19_u8`).
    IdempotencyStore,
}

/// Two-arm boundary admission return alias for [`FirstFinderInnerFamilySelection`].
pub type FirstFinderInnerFamilySelectionAdmissionReturn =
    Result<FirstFinderInnerFamilySelection, FirstFinderStageDeclarationError>;
