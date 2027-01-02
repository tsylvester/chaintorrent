//! Bounded recovery constants, closed wire-coded identifiers, narrowed disposition subsets, and boundary admission return aliases for [`super`].

use super::interface_refusal::FirstFinderStageErrorValidationError;

/// Inclusive maximum count of recovered piece-group keys in one pre-effect error bundle (`1_024`, `FF-04`, `CR-05`).
pub const MAX_RECOVERED_PIECE_GROUP_KEYS: usize = 1_024_usize;

/// Inclusive maximum count of recovered encapsulated keys in one pre-effect error bundle (`1_024`, `FF-04`, `CR-05`).
pub const MAX_RECOVERED_ENCAPSULATED_KEYS: usize = 1_024_usize;

/// Inclusive maximum count of recovered signed intents in one pre-effect error bundle (`16`, `FF-05`, `FF-07`).
pub const MAX_RECOVERED_SIGNED_INTENTS: usize = 16_usize;

/// Exact checked maximum count of recovered single-use wrappers across all eight slots in one error bundle (`2_069`).
pub const MAX_RECOVERED_TOTAL_SINGLE_USE_INPUTS: usize = 2_069_usize;

/// Closed identifier naming every wire-coded identifier domain in [`super`] for typed unknown-name and unknown-wire-code refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderStageErrorDomain {
    /// Domain of [`FirstFinderStageErrorDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`FirstFinderStageDisposition`] (`"disposition"`, wire code `2_u8`).
    Disposition,
    /// Domain of [`FirstFinderStageCauseKind`] (`"cause_kind"`, wire code `3_u8`).
    CauseKind,
    /// Domain of [`FirstFinderRefusalDetailKind`] (`"refusal_detail_kind"`, wire code `4_u8`).
    RefusalDetailKind,
    /// Domain of [`FirstFinderFailedCapability`] (`"failed_capability"`, wire code `5_u8`).
    FailedCapability,
    /// Domain of [`FirstFinderRecoveryAction`] (`"recovery_action"`, wire code `6_u8`).
    RecoveryAction,
}

/// Two-arm boundary admission return alias for [`FirstFinderStageErrorDomain`].
pub type FirstFinderStageErrorDomainAdmissionReturn =
    Result<FirstFinderStageErrorDomain, FirstFinderStageErrorValidationError>;

/// Closed concrete-independent failure disposition for `first-finder-stage-port` (`FF-01` to `FF-09`, `CR-05`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: FF-03, FF-04, CR-05, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-DISPOSITION-PRE-EFFECT-RECOVERABLE, BRANCH-DISPOSITION-POST-EFFECT-OR-IN-FLIGHT, BRANCH-DISPOSITION-SUBSET-WIDENING-AND-SPELLING
/// // Contract: FirstFinderStageDisposition::ALL is strictly ascending with matching wire codes, round-trips name/wire_code admission, partitions pre-effect recovery eligibility, and narrows/widens losslessly.
/// // Arrange: FirstFinderStageDisposition::ALL across all four closed variants.
/// // Act: inspect names, wire codes, boundary admissions, recovery/effect predicates, and into_narrowing() round-trips.
/// // Assert: ALL is strictly ascending, spellings and wire codes round-trip, pre-effect dispositions permit recovery and widen back identically, and post-effect/in-flight dispositions forbid recovery and widen back identically.
/// use first_finder_stage_port::error::{
///     FirstFinderStageDisposition, FirstFinderStageDispositionNarrowing,
///     FirstFinderStageErrorValidationError,
/// };
///
/// // Arrange
/// let all = FirstFinderStageDisposition::ALL;
///
/// // Act
/// let names = all.map(FirstFinderStageDisposition::name);
/// let codes = all.map(FirstFinderStageDisposition::wire_code);
/// let admitted_names = names.map(FirstFinderStageDisposition::try_from_name);
/// let admitted_codes = codes.map(FirstFinderStageDisposition::try_from_wire_code);
/// let recovery_flags = all.map(FirstFinderStageDisposition::permits_unconsumed_input_recovery);
/// let effect_flags = all.map(FirstFinderStageDisposition::indicates_effect_in_flight_or_settled);
/// let widened = all.map(|disposition| match disposition.into_narrowing() {
///     FirstFinderStageDispositionNarrowing::PreEffectRecoverable(pre) => pre.into_disposition(),
///     FirstFinderStageDispositionNarrowing::InFlightOrSettled(post) => post.into_disposition(),
/// });
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(
///     names,
///     [
///         "value_refusal",
///         "pre_effect_failure",
///         "settled_post_effect_failure",
///         "ambiguous_in_flight_failure",
///     ]
/// );
/// assert_eq!(codes, [1_u8, 2_u8, 3_u8, 4_u8]);
/// assert_eq!(admitted_names, all.map(Ok));
/// assert_eq!(admitted_codes, all.map(Ok));
/// assert_eq!(recovery_flags, [true, true, false, false]);
/// assert_eq!(effect_flags, [false, false, true, true]);
/// assert_eq!(widened, all);
/// # Ok::<(), FirstFinderStageErrorValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderStageDisposition {
    /// Payload, receipt, or pre-effect validation refusal with zero irreversible effect performed (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Failure prior to any irreversible effect entering durable in-flight store custody (`"pre_effect_failure"`, wire code `2_u8`).
    PreEffectFailure,
    /// Observed failure after an irreversible effect settled (`"settled_post_effect_failure"`, wire code `3_u8`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`, wire code `4_u8`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return alias for [`FirstFinderStageDisposition`].
pub type FirstFinderStageDispositionAdmissionReturn =
    Result<FirstFinderStageDisposition, FirstFinderStageErrorValidationError>;

/// Narrowed pre-effect subset of [`FirstFinderStageDisposition`] admitting pre-effect single-use input recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderPreEffectDisposition {
    /// Payload, receipt, or pre-effect validation refusal (`"value_refusal"`).
    ValueRefusal,
    /// Failure prior to any irreversible effect entering durable in-flight store custody (`"pre_effect_failure"`).
    PreEffectFailure,
}

/// Narrowed post-effect or in-flight subset of [`FirstFinderStageDisposition`] forbidding single-use input recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderPostEffectDisposition {
    /// Observed failure after an irreversible effect settled (`"settled_post_effect_failure"`).
    SettledPostEffect,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlight,
}

/// Narrowed settled-refusal subset of [`FirstFinderStageDisposition`] admitting `ReplayedFailure` and `AlreadyClaimedSingleUseOutput` without single-use recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderSettledRefusalDisposition {
    /// Refusal of a replayed failure or already-claimed single-use output (`"value_refusal"`).
    ValueRefusal,
    /// Settled post-effect failure refusal without single-use recovery (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
}

/// Closed consuming narrowing sum returned by [`FirstFinderStageDisposition::into_narrowing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderStageDispositionNarrowing {
    /// Narrowed pre-effect disposition admitting move recovery of unconsumed single-use inputs.
    PreEffectRecoverable(FirstFinderPreEffectDisposition),
    /// Narrowed in-flight or settled disposition forbidding unconsumed single-use input recovery.
    InFlightOrSettled(FirstFinderPostEffectDisposition),
}

/// Closed discriminator classifying whether [`super::FirstFinderStageError`] carries an opaque member source or a closed family-level refusal detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderStageCauseKind {
    /// Error carries a uniquely owned opaque concrete or adapter member source (`"member_source"`, wire code `1_u8`).
    MemberSource,
    /// Error carries a closed [`super::FirstFinderStageRefusalDetail`] (`"refusal_detail"`, wire code `2_u8`).
    RefusalDetail,
}

/// Two-arm boundary admission return alias for [`FirstFinderStageCauseKind`].
pub type FirstFinderStageCauseKindAdmissionReturn =
    Result<FirstFinderStageCauseKind, FirstFinderStageErrorValidationError>;

/// Closed identifier typing [`super::FirstFinderStageRefusalDetail`] variants in validation errors without raw text names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderRefusalDetailKind {
    /// Pre-decode receipt form mismatch (`"receipt_form_refusal"`, wire code `1_u8`).
    ReceiptFormRefusal,
    /// Invocation targeting an unselected family member identifier (`"unselected_identifier"`, wire code `2_u8`).
    UnselectedIdentifier,
    /// Retry of an already-settled failure carrying a data-only outcome record (`"replayed_failure"`, wire code `3_u8`).
    ReplayedFailure,
    /// Pre-effect store conflict against a live fencing-token lease (`"live_lease_conflict"`, wire code `4_u8`).
    LiveLeaseConflict,
    /// Idempotency key reused with a differing secret-safe input fingerprint (`"key_payload_mismatch"`, wire code `5_u8`).
    KeyPayloadMismatch,
    /// Duplicate claim against an already-claimed settled single-use output slot (`"already_claimed_single_use_output"`, wire code `6_u8`).
    AlreadyClaimedSingleUseOutput,
}

/// Two-arm boundary admission return alias for [`FirstFinderRefusalDetailKind`].
pub type FirstFinderRefusalDetailKindAdmissionReturn =
    Result<FirstFinderRefusalDetailKind, FirstFinderStageErrorValidationError>;

/// Closed `XA-04` identifier naming the failed First Finder capability across `FF-01` through `FF-09` and `CR-05`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderFailedCapability {
    /// Family call admission, receipt form checking, or member selection (`"stage_admission"`, wire code `1_u8`).
    StageAdmission,
    /// Upstream streaming Content Object ingest and release-attestation verification (`"upstream_ingest"`, wire code `2_u8`, `FF-01`).
    UpstreamIngest,
    /// Synchronous foreground local CAS commit and serve (`"foreground_cas_commit"`, wire code `3_u8`, `FF-02`).
    ForegroundCasCommit,
    /// Durable lease-fenced job custody and idempotency store transitions (`"durable_job_custody"`, wire code `4_u8`, `FF-03`).
    DurableJobCustody,
    /// CSPRNG entropy draws and escrow KEM/key generation (`"entropy_and_key_generation"`, wire code `5_u8`, `FF-04`, `CR-05`).
    EntropyAndKeyGeneration,
    /// `k_j`-zeroized AES-256-CTR payload encryption and verification sidecar assembly (`"payload_encryption_and_sidecar"`, wire code `6_u8`, `FF-04`, `CR-05`).
    PayloadEncryptionAndSidecar,
    /// State-locked registry `deployment_id` allocation and canonical escrow race registration (`"escrow_race_registration"`, wire code `7_u8`, `FF-04`, `FF-05`).
    EscrowRaceRegistration,
    /// Protected escrow issuance-secret custody and claimant handover (`"escrow_key_custody"`, wire code `8_u8`, `FF-06`).
    EscrowKeyCustody,
    /// Persistent ciphertext/sidecar seeding and finder self-grant mint (`"seeding_and_self_grant"`, wire code `9_u8`, `FF-07`, `FF-08`).
    SeedingAndSelfGrant,
    /// Explicit-publisher dependency-closure bootstrap for absent dependencies (`"dependency_closure_bootstrap"`, wire code `10_u8`, `FF-09`).
    DependencyClosureBootstrap,
}

/// Two-arm boundary admission return alias for [`FirstFinderFailedCapability`].
pub type FirstFinderFailedCapabilityAdmissionReturn =
    Result<FirstFinderFailedCapability, FirstFinderStageErrorValidationError>;

/// Closed `XA-04` safe recovery action pairing every [`super::FirstFinderStageError`] with secret-free, bypass-free operator guidance.
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-RECOVERY-ACTION-SAFE-GUIDANCE
/// // Contract: Every FirstFinderRecoveryAction variant maps to a non-empty secret-free safe recovery guidance string naming zero insecure bypasses.
/// // Arrange: all nine closed FirstFinderRecoveryAction variants in FirstFinderRecoveryAction::ALL.
/// // Act: inspect guidance_message() on every variant.
/// // Assert: every guidance string is non-empty and omits insecure bypass phrases.
/// use first_finder_stage_port::error::FirstFinderRecoveryAction;
///
/// // Arrange
/// let actions = FirstFinderRecoveryAction::ALL;
///
/// // Act
/// let messages = actions.map(FirstFinderRecoveryAction::guidance_message);
///
/// // Assert
/// assert!(messages.iter().all(|message| !message.is_empty()));
/// assert!(messages.iter().all(|message| {
///     let lower = message.to_ascii_lowercase();
///     !lower.contains("bypass") && !lower.contains("disable verification")
/// }));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderRecoveryAction {
    /// Retry pre-effect execution with fresh single-use inputs (`"retry_with_fresh_inputs"`, wire code `1_u8`).
    RetryWithFreshInputs,
    /// Run lapsed-lease reconciliation under the existing durable idempotency key (`"reconcile_under_existing_key"`, wire code `2_u8`).
    ReconcileUnderExistingKey,
    /// Wait for the active lease holder or inspect durable idempotency store state (`"wait_for_active_lease_or_inspect_store"`, wire code `3_u8`).
    WaitForActiveLeaseOrInspectStore,
    /// Inspect the recorded data-only settlement outcome without replaying single-use inputs (`"inspect_settled_outcome_record"`, wire code `4_u8`).
    InspectSettledOutcomeRecord,
    /// Zeroize local race-loser material and resolve the canonical winning deployment (`"zeroize_loser_and_resolve_canonical_winner"`, wire code `5_u8`).
    ZeroizeLoserAndResolveCanonicalWinner,
    /// Restore protected custody availability or verify authorized claimant grant (`"restore_custody_or_verify_authorized_grant"`, wire code `6_u8`).
    RestoreCustodyOrVerifyAuthorizedGrant,
    /// Verify upstream Content Object integrity and retry streaming ingest (`"verify_upstream_and_retry_ingest"`, wire code `7_u8`).
    VerifyUpstreamAndRetryIngest,
    /// Correct plan parameters, wiring selection, or declared slot forms (`"correct_plan_or_form_declaration"`, wire code `8_u8`).
    CorrectPlanOrFormDeclaration,
    /// Do not reclaim an already-delivered single-use settled output (`"do_not_reclaim_consumed_output"`, wire code `9_u8`).
    DoNotReclaimConsumedOutput,
}

/// Two-arm boundary admission return alias for [`FirstFinderRecoveryAction`].
pub type FirstFinderRecoveryActionAdmissionReturn =
    Result<FirstFinderRecoveryAction, FirstFinderStageErrorValidationError>;
