//! Unconsumed-wrapper ceilings, opaque member-error alias, closed wire-coded identifiers, slot sum, and secret-free construction error for [`super`].

use crate::declaration::{CustodyInputSlot, CustodyOutputSlot};

/// Maximum unconsumed [`boundary_wrappers::secret_wrapper::SecretWrapper`] instances carried on a single pre-custody [`super::CustodyError`] (`16`).
pub const MAX_UNCONSUMED_SECRET_WRAPPERS: usize = 16;

/// Maximum unconsumed [`protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyProduct`] instances carried on a single pre-custody [`super::CustodyError`] (`7`, matching [`crate::declaration::MAX_CUSTODY_HELD_ENVELOPE_UPGRADE_SUITES`]).
pub const MAX_UNCONSUMED_RECIPIENT_ENVELOPE_SECRETS: usize = 7;

/// Maximum unconsumed [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] instances carried on a single pre-custody [`super::CustodyError`] (`16`).
pub const MAX_UNCONSUMED_SINGLE_USE_WRAPPERS: usize = 16;

/// Uniquely owned thread-safe opaque member error source carried unchanged without `Arc` or `Rc`.
pub type OpaqueMemberError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Closed identifier naming every wire-coded identifier domain in [`super`] for typed boundary refusals (`1_u8..=7_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyErrorDomain {
    /// Domain of [`CustodyErrorDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`CustodyDisposition`] (`"disposition"`, wire code `2_u8`).
    Disposition,
    /// Domain of [`PreCustodyDisposition`] (`"pre_custody_disposition"`, wire code `3_u8`).
    PreCustodyDisposition,
    /// Domain of [`PostCustodyDisposition`] (`"post_custody_disposition"`, wire code `4_u8`).
    PostCustodyDisposition,
    /// Domain of [`CustodyFailedCapability`] (`"failed_capability"`, wire code `5_u8`).
    FailedCapability,
    /// Domain of [`CustodyRecoveryAction`] (`"recovery_action"`, wire code `6_u8`).
    RecoveryAction,
    /// Domain of [`CustodyRefusalDetailKind`] (`"refusal_detail_kind"`, wire code `7_u8`).
    RefusalDetailKind,
}

/// Concrete-independent failure disposition classifying every [`super::CustodyError`] (`1_u8..=4_u8`).
///
/// # Examples
///
/// ```
/// // Covers: IW-02, CR-07, XA-04, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-DISPOSITION-PERMITS-RECOVERY-PRE-CUSTODY, BRANCH-DISPOSITION-FORBIDS-RECOVERY-POST-CUSTODY, BRANCH-DISPOSITION-NARROWING-AND-WIDENING
/// // Contract: CustodyDisposition exposes canonical snake-case names, admits known spellings, gates unconsumed-wrapper recovery to pre-custody variants, and round-trips through into_narrowing and into_disposition.
/// // Arrange: all four closed CustodyDisposition variants and canonical spelling "pre_effect_failure".
/// // Act: read name(), admit "pre_effect_failure", evaluate permits_unconsumed_input_recovery, and narrow then widen each variant.
/// // Assert: spellings, recovery flags [true, true, false, false], and narrowed-to-widened round-trips match every closed variant.
/// use custody_port::error::{
///     CustodyDisposition, CustodyDispositionNarrowing, CustodyErrorConstructionError,
///     PostCustodyDisposition, PreCustodyDisposition,
/// };
///
/// // Arrange
/// let variants = CustodyDisposition::ALL;
///
/// // Act
/// let admitted = CustodyDisposition::try_from_name("pre_effect_failure")?;
/// let recovery_flags = variants.map(CustodyDisposition::permits_unconsumed_input_recovery);
/// let round_tripped = variants.map(|disposition| match disposition.into_narrowing() {
///     CustodyDispositionNarrowing::BeforeInFlightCustody(pre) => pre.into_disposition(),
///     CustodyDispositionNarrowing::InFlightOrSettled(post) => post.into_disposition(),
/// });
///
/// // Assert
/// assert_eq!(CustodyDisposition::ValueRefusal.name(), "value_refusal");
/// assert_eq!(admitted, CustodyDisposition::PreEffectFailure);
/// assert_eq!(recovery_flags, [true, true, false, false]);
/// assert_eq!(round_tripped, variants);
/// assert_eq!(
///     PreCustodyDisposition::ValueRefusal.into_disposition(),
///     CustodyDisposition::ValueRefusal
/// );
/// assert_eq!(
///     PostCustodyDisposition::AmbiguousInFlight.into_disposition(),
///     CustodyDisposition::AmbiguousInFlightFailure
/// );
/// # Ok::<(), CustodyErrorConstructionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyDisposition {
    /// Payload, form, role, or verification refusal with zero irreversible effect performed (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Failure before an irreversible custody effect enters in-flight store custody (`"pre_effect_failure"`, wire code `2_u8`).
    PreEffectFailure,
    /// Observed failure after an irreversible custody effect settled (`"settled_post_effect_failure"`, wire code `3_u8`).
    SettledPostEffectFailure,
    /// Failure while an irreversible custody effect is in flight and unsettled (`"ambiguous_in_flight_failure"`, wire code `4_u8`).
    AmbiguousInFlightFailure,
}

/// Narrowed pre-custody subset of [`CustodyDisposition`] eligible to return unconsumed secret and single-use wrappers (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PreCustodyDisposition {
    /// Payload, form, role, or verification refusal prior to in-flight custody (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Pre-effect store or keystore failure prior to in-flight custody (`"pre_effect_failure"`, wire code `2_u8`).
    PreEffectFailure,
}

/// Narrowed post-custody subset of [`CustodyDisposition`] structurally excluding unconsumed wrappers (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PostCustodyDisposition {
    /// Observed failure after an irreversible effect settled (`"settled_post_effect"`, wire code `1_u8`).
    SettledPostEffect,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight"`, wire code `2_u8`).
    AmbiguousInFlight,
}

/// Closed consuming sum partitioning [`CustodyDisposition`] into pre-custody vs post-custody subsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyDispositionNarrowing {
    /// Failure occurred prior to in-flight custody and permits returning unconsumed inputs.
    BeforeInFlightCustody(PreCustodyDisposition),
    /// Failure occurred in flight or after settlement and forbids carrying unconsumed inputs.
    InFlightOrSettled(PostCustodyDisposition),
}

/// Closed identifier naming the failed custody capability for diagnostics and instrumentation (`IW-02`, `XA-04`, `1_u8..=12_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyFailedCapability {
    /// Selected custody adapter member lookup or routing (`"member_selection"`, wire code `1_u8`).
    MemberSelection,
    /// Receipt-form or declaration slot acceptance (`"slot_form_acceptance"`, wire code `2_u8`).
    SlotFormAcceptance,
    /// Device-role and `MemoryOnly`/pairwise secret confinement (`"role_and_secret_confinement"`, wire code `3_u8`).
    RoleAndSecretConfinement,
    /// Root or device signing and `ML-DSA-87` PQ anchor authority (`"signing_and_anchor_authority"`, wire code `4_u8`).
    SigningAndAnchorAuthority,
    /// Recipient envelope secret or entitlement-envelope storage (`"recipient_envelope_storage"`, wire code `5_u8`).
    RecipientEnvelopeStorage,
    /// Single-use `R_Z`-erased issuance-secret custody (`"single_use_issuance_storage"`, wire code `6_u8`).
    SingleUseIssuanceStorage,
    /// `Root`-confined deterministic publisher seed derivation (`"publisher_seed_derivation"`, wire code `7_u8`).
    PublisherSeedDerivation,
    /// OS keystore wrapping-key unlock and user-presence confirmation (`"wrapping_key_and_user_presence"`, wire code `8_u8`).
    WrappingKeyAndUserPresence,
    /// `IW-04` held-envelope decryption and identity re-derivation upgrade verification (`"in_place_upgrade_verification"`, wire code `9_u8`).
    InPlaceUpgradeVerification,
    /// `IW-05` fresh-profile `Root` seed and envelope recovery (`"root_seed_and_envelope_recovery"`, wire code `10_u8`).
    RootSeedAndEnvelopeRecovery,
    /// Revoked device custody blob purge (`"revoked_device_purge"`, wire code `11_u8`).
    RevokedDevicePurge,
    /// Durable idempotency lease, replay, and claim-once outcome tracking (`"idempotency_lease_and_outcome"`, wire code `12_u8`).
    IdempotencyLeaseAndOutcome,
}

/// Closed identifier naming safe, bypass-free operator or caller recovery actions (`IW-02`, `IW-04`, `IW-05`, `XA-04`, `1_u8..=6_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyRecoveryAction {
    /// Correct the input form, device role, or member selection before retrying (`"correct_input_form_or_selection"`, wire code `1_u8`).
    CorrectInputFormOrSelection,
    /// Unlock the OS keystore or confirm user presence before retrying (`"unlock_keystore_or_confirm_presence"`, wire code `2_u8`).
    UnlockKeystoreOrConfirmPresence,
    /// Retain previous custody blobs and roll back the staged upgrade (`"retain_previous_blob_and_rollback_upgrade"`, wire code `3_u8`).
    RetainPreviousBlobAndRollbackUpgrade,
    /// Recover from `holder_seed` or authoritative chain history (`"recover_from_holder_seed_or_chain_history"`, wire code `4_u8`).
    RecoverFromHolderSeedOrChainHistory,
    /// Await the active lease or reconcile by stage idempotency key (`"await_active_lease_or_reconcile_by_key"`, wire code `5_u8`).
    AwaitActiveLeaseOrReconcileByKey,
    /// Inspect the settled outcome record or issue a fresh stage idempotency key (`"inspect_settled_outcome_or_issue_fresh_key"`, wire code `6_u8`).
    InspectSettledOutcomeOrIssueFreshKey,
}

/// Closed `Copy` discriminant classifying every variant of [`super::CustodyRefusalDetail`] for structured instrumentation (`1_u8..=17_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyRefusalDetailKind {
    /// Receipt-form mismatch on an input or output slot (`"receipt_form_refusal"`, wire code `1_u8`).
    ReceiptFormRefusal,
    /// Requested custody member identifier was not selected (`"unselected_identifier"`, wire code `2_u8`).
    UnselectedIdentifier,
    /// Data-only settled failure outcome replayed from durable idempotency records (`"replayed_failure"`, wire code `3_u8`).
    ReplayedFailure,
    /// Concurrent active idempotency lease conflict (`"live_lease_conflict"`, wire code `4_u8`).
    LiveLeaseConflict,
    /// Retry payload fingerprint differed from the recorded idempotency key (`"key_payload_mismatch"`, wire code `5_u8`).
    KeyPayloadMismatch,
    /// Recorded single-use output under the idempotency key was already claimed (`"already_claimed_single_use_output"`, wire code `6_u8`).
    AlreadyClaimedSingleUseOutput,
    /// Presented idempotency key violated execution-scope admission (`"invalid_execution_idempotency_key"`, wire code `7_u8`).
    InvalidExecutionIdempotencyKey,
    /// Resume-by-key lookup found no matching in-flight record (`"missing_in_flight_resume_record"`, wire code `8_u8`).
    MissingInFlightResumeRecord,
    /// Carried [`crate::declaration::CustodyDeclarationError`] refusal (`"declaration"`, wire code `9_u8`).
    Declaration,
    /// `MemoryOnly` secret material refused from persistent custody (`"memory_only_secret_persistence_forbidden"`, wire code `10_u8`).
    MemoryOnlySecretPersistenceForbidden,
    /// Device role violated custody operation, record, or derivation-branch confinement (`"role_confinement_violation"`, wire code `11_u8`).
    RoleConfinementViolation,
    /// Ephemeral `Q17g` pairwise pairing algebra refused from persistent custody (`"pairwise_pairing_material_forbidden"`, wire code `12_u8`).
    PairwisePairingMaterialForbidden,
    /// Issuance secret parameter-set digest disagreed with the declared credential suite (`"issuance_parameter_set_digest_mismatch"`, wire code `13_u8`).
    IssuanceParameterSetDigestMismatch,
    /// In-place upgrade re-derived identity or key binding mismatched the expected value (`"upgrade_identity_binding_mismatch"`, wire code `14_u8`).
    UpgradeIdentityBindingMismatch,
    /// `IW-04` held-envelope transient decryption verification failed during upgrade (`"held_envelope_upgrade_verification_failed"`, wire code `15_u8`).
    HeldEnvelopeUpgradeVerificationFailed,
    /// `IW-05` fresh-profile `Root` recovery principal binding mismatched on-chain expectation (`"root_recovery_binding_mismatch"`, wire code `16_u8`).
    RootRecoveryBindingMismatch,
    /// Expected custodied entitlement envelope was absent (`"missing_custodied_entitlement_envelope"`, wire code `17_u8`).
    MissingCustodiedEntitlementEnvelope,
}

/// Closed slot sum making empty or dual-slot `ReceiptFormRefusal` states unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyRefusedSlot {
    /// Refused custody input slot from [`crate::declaration::CustodyInputSlot`].
    Input(CustodyInputSlot),
    /// Refused custody output slot from [`crate::declaration::CustodyOutputSlot`].
    Output(CustodyOutputSlot),
}

/// Uniquely owned secret-free thread-safe error returned when boundary identifier admission or error/unconsumed-input construction fails (`CR-07`, `XA-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CustodyErrorConstructionError {
    /// Boundary text did not match any closed variant in `domain`.
    UnknownIdentifierName {
        /// Target closed-set domain.
        domain: CustodyErrorDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code did not match any closed variant in `domain` (including reserved `0_u8`).
    UnknownWireCode {
        /// Target closed-set domain.
        domain: CustodyErrorDomain,
        /// Unrecognized boundary wire code.
        wire_code: u8,
    },
    /// Unconsumed [`boundary_wrappers::secret_wrapper::SecretWrapper`] count exceeded [`MAX_UNCONSUMED_SECRET_WRAPPERS`].
    TooManyUnconsumedSecrets {
        /// Presented secret-wrapper count.
        actual_count: usize,
        /// Maximum admitted count ([`MAX_UNCONSUMED_SECRET_WRAPPERS`]).
        max_count: usize,
    },
    /// Unconsumed [`protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyProduct`] count exceeded [`MAX_UNCONSUMED_RECIPIENT_ENVELOPE_SECRETS`].
    TooManyUnconsumedEnvelopeSecrets {
        /// Presented envelope-secret count.
        actual_count: usize,
        /// Maximum admitted count ([`MAX_UNCONSUMED_RECIPIENT_ENVELOPE_SECRETS`]).
        max_count: usize,
    },
    /// Unconsumed [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] count exceeded [`MAX_UNCONSUMED_SINGLE_USE_WRAPPERS`].
    TooManyUnconsumedSingleUseWrappers {
        /// Presented single-use wrapper count.
        actual_count: usize,
        /// Maximum admitted count ([`MAX_UNCONSUMED_SINGLE_USE_WRAPPERS`]).
        max_count: usize,
    },
    /// Non-empty unconsumed wrappers were attached to a post-custody disposition (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`).
    UnconsumedInputsForbiddenForPostCustodyDisposition {
        /// Post-custody disposition that forbids unconsumed inputs.
        disposition: CustodyDisposition,
    },
    /// Non-empty unconsumed wrappers were attached to `ReplayedFailure` or `AlreadyClaimedSingleUseOutput`.
    UnconsumedInputsForbiddenOnReplayOrClaimRefusal {
        /// Replay or claim-once refusal detail discriminant.
        detail_kind: CustodyRefusalDetailKind,
    },
    /// Post-custody disposition was paired with `ReplayedFailure` or `AlreadyClaimedSingleUseOutput`.
    InvalidDispositionForReplayOrClaimRefusal {
        /// Invalid post-custody disposition.
        disposition: CustodyDisposition,
        /// Replay or claim-once refusal detail discriminant.
        detail_kind: CustodyRefusalDetailKind,
    },
}
