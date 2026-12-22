//! Public constants, closed domain/member/operation/lifecycle/quorum/slot identifiers, and boundary admission return aliases for [`super`], re-exporting form descriptors, validated contexts, policies, plans, declarations, move-only carriers, and typed errors.

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

pub use super::interface_carriers_and_error::{
    AttemptAuthorizationOutput, AttemptAuthorizationResult, AuthorizeAttemptInput,
    ConsumptionDeclarationError, ConsumptionDecryptSingleUseInputs, ConsumptionStageInput,
    ConsumptionStageOutput, ConsumptionStagePayload, DecryptedPieceGroupOutput,
    DecryptedPlaintextOutput, EvaluateIntervalZeroizationInput, IntervalZeroizationOutput,
    MemoryOnlySingleUseDecryptSecret, MemoryOnlySingleUseDecryptSecretError,
    MemoryOnlySingleUseDecryptSecretParams, MemoryOnlySingleUseDecryptSecretReturn,
    UnwrapAndDecryptGroupInput,
};
pub use super::interface_context_and_plan::{
    AttemptContext, AttemptContextConstructorParams, AttemptContextFormSummary,
    AttemptContextReturn, ConsumptionStageExecutionContext, ConsumptionStageExecutionContextParams,
    ConsumptionStageMemberDeclaration, ConsumptionStageMemberDeclarationConstructorParams,
    ConsumptionStageMemberDeclarationReturn, ConsumptionStagePlanParams,
    ConsumptionStagePlanParamsConstructorParams, ConsumptionStagePlanParamsReturn,
    HardZeroizationPolicy, HardZeroizationPolicyConstructorParams, HardZeroizationPolicyReturn,
    IntervalTransitionParams, PendingSettlementBackoffBounds, PendingSettlementBackoffParams,
    PendingSettlementBackoffReturn, QuorumNodeTallyParams, QuorumTallyEvaluationReturn,
    QuorumViewPolicy, QuorumViewPolicyConstructorParams, QuorumViewPolicyReturn,
    RetryDelayCeilingReturn, SettlementReference, SettlementReferenceConstructorParams,
    SettlementReferenceReturn, UnverifiedAbsentPlaintextSlice,
    UnverifiedAbsentPlaintextSliceConstructorParams, UnverifiedAbsentPlaintextSliceReturn,
};
pub use super::interface_forms::{
    AttemptAuthorizationFormDescriptor, AttemptAuthorizationFormParams,
    AttemptAuthorizationFormReturn, ConsumptionOutputFormDescriptor, ConsumptionOutputInheritance,
    DecryptAndZeroizationFormDescriptor, DecryptAndZeroizationFormParams,
    DecryptAndZeroizationFormReturn, DecryptedPlaintextOutputForm,
    PieceAcquisitionReceiptFormDescriptor, PieceAcquisitionReceiptFormParams,
    PieceAcquisitionReceiptFormReturn, PreDecapsulationReceiptFormDescriptor,
    PreDecapsulationReceiptFormParams, PreDecapsulationReceiptFormReturn,
};

/// Inclusive minimum configured quorum nodes per attempt (`3_u8`, ensuring one unreachable or stale node never denies an attempt, `XA-06`).
pub const MIN_QUORUM_CONFIGURED_NODES: u8 = 3_u8;

/// Inclusive maximum configured quorum nodes per attempt (`64_u8`, bounding quorum fan-out and node-tally intake while supporting multi-region pools, `XA-06`).
pub const MAX_QUORUM_CONFIGURED_NODES: u8 = 64_u8;

/// Inclusive minimum agreeing nodes required to admit a quorum state view (`2_u8`, ensuring no single faulty node authorizes an attempt, `XA-06`).
pub const MIN_QUORUM_REQUIRED_AGREEMENTS: u8 = 2_u8;

/// Inclusive minimum attempt freshness window in seconds for `τ_soft` and `τ_wallet` (`1_u32`, refusing zero-second bounds; upper-bounded by [`protocol_products::compatibility_suite::MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS`], `EC-04`).
pub const MIN_ATTEMPT_FRESHNESS_WINDOW_SECONDS: u32 = 1_u32;

/// Inclusive minimum bounded `PENDING_SETTLEMENT` retry attempt count (`1_u16`, `EC-05`, `XA-10`).
pub const MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS: u16 = 1_u16;

/// Inclusive maximum bounded `PENDING_SETTLEMENT` retry attempt count (`64_u16`, preventing unbounded retry loops on stalled ledgers, `EC-05`, `XA-10`).
pub const MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS: u16 = 64_u16;

/// Inclusive minimum retry backoff delay in milliseconds (`1_u64`, `XA-10`).
pub const MIN_BACKOFF_DELAY_MILLIS: u64 = 1_u64;

/// Inclusive maximum initial retry backoff delay in milliseconds (`60_000_u64`, `XA-10`).
pub const MAX_BACKOFF_INITIAL_DELAY_MILLIS: u64 = 60_000_u64;

/// Inclusive maximum per-retry backoff ceiling delay in milliseconds (`300_000_u64`, `XA-10`).
pub const MAX_BACKOFF_CEILING_DELAY_MILLIS: u64 = 300_000_u64;

/// Inclusive maximum total `PENDING_SETTLEMENT` retry deadline in milliseconds (`900_000_u64`, accommodating `Base` and `Chain_PQ` confirmation windows, `EC-05`, `XA-10`).
pub const MAX_PENDING_SETTLEMENT_DEADLINE_MILLIS: u64 = 900_000_u64;

/// Inclusive minimum retry backoff jitter in basis points (`1_u16`, requiring non-zero jitter per `XA-10`).
pub const MIN_JITTER_BASIS_POINTS: u16 = 1_u16;

/// Inclusive maximum retry backoff jitter in basis points (`10_000_u16`, representing `100%` jitter, `XA-10`).
pub const MAX_JITTER_BASIS_POINTS: u16 = 10_000_u16;

/// Inclusive minimum per-call paginated authorization batch size (`1_u16`, `EC-05`).
pub const MIN_ATTEMPT_BATCH_SIZE: u16 = 1_u16;

/// Inclusive maximum per-call paginated authorization batch size (`256_u16`, bounding paginated `evaluateAuthorizationBatch` slices while covering multi-group and dependency-tree reads, `EC-05`).
pub const MAX_ATTEMPT_BATCH_SIZE: u16 = 256_u16;

/// Inclusive minimum orderable opaque settlement reference ordinal (`1_u64`, refusing zero uninitialized reference ordinals).
pub const MIN_SETTLEMENT_REFERENCE_ORDINAL: u64 = 1_u64;

/// Canonical fixed byte width of an opaque settlement reference digest (`64`, reusing [`BYTES64_IDENTIFIER_BYTES`]).
pub const SETTLEMENT_REFERENCE_DIGEST_BYTES: usize = BYTES64_IDENTIFIER_BYTES;

/// Inclusive minimum seekable piece-range count per decrypt invocation (`1_u32`, `EC-07`, `CR-01`).
pub const MIN_DECRYPT_PIECE_RANGE_COUNT: u32 = 1_u32;

/// Inclusive maximum seekable piece-range count per decrypt invocation (`1_024_u32`, bounding per-call seekable piece requests and live single-use input batches, `EC-07`, `CR-01`).
pub const MAX_DECRYPT_PIECE_RANGE_COUNT: u32 = 1_024_u32;

/// Closed identifier domain classifier typing unknown-spelling refusals in [`ConsumptionDeclarationError::UnknownIdentifierName`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumptionDeclarationDomain {
    /// Domain classifier itself ([`ConsumptionDeclarationDomain`]).
    Domain,
    /// Consumption-stage family member identifier ([`ConsumptionStageIdentifier`]).
    Member,
    /// Consumption-stage operation kind ([`ConsumptionOperationKind`]).
    Operation,
    /// Non-irreversible effect classification ([`ConsumptionEffectClassification`]).
    EffectClassification,
    /// Crash-repetition posture ([`ConsumptionCrashRepetition`]).
    CrashRepetition,
    /// Post-admission refusal classification ([`ConsumptionPostAdmissionRefusal`]).
    PostAdmissionRefusal,
    /// Fixed inner family collaborator kind ([`ConsumptionInnerFamilyKind`]).
    InnerFamily,
    /// Cross-slot security invariant ([`ConsumptionCrossSlotRelation`]).
    CrossSlotRelation,
    /// Per-attempt authorization decision ([`AuthorizationDecisionKind`]).
    AuthorizationDecision,
    /// Per-attempt 2-of-3 quorum evaluation outcome ([`QuorumAgreementOutcome`]).
    QuorumOutcome,
    /// Per-attempt device authorization status ([`DeviceAuthorizationStatus`]).
    DeviceStatus,
    /// Interval-end and revocation zeroization action ([`IntervalZeroizationAction`]).
    ZeroizationAction,
    /// Ciphertext/sidecar acquisition source classification ([`AcquisitionSourceKind`]).
    AcquisitionSource,
    /// Consumption-stage input slot identifier ([`ConsumptionInputSlot`]).
    InputSlot,
    /// Consumption-stage output slot identifier ([`ConsumptionOutputSlot`]).
    OutputSlot,
}

/// Two-arm boundary admission return type for [`ConsumptionDeclarationDomain`].
pub type ConsumptionDeclarationDomainAdmissionReturn =
    Result<ConsumptionDeclarationDomain, ConsumptionDeclarationError>;

/// Closed production member identifier for the separated non-irreversible read-path `consumption-stage-port` family.
///
/// # Examples
///
/// ```
/// // Covers: EC-03, EC-04, EC-05, EC-08, CR-07, XA-06, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-AUTH-DECISION-AUTHORIZED, BRANCH-AUTH-DECISION-PENDING-SETTLEMENT, BRANCH-AUTH-DECISION-DENIED, BRANCH-QUORUM-OUTCOME-AGREED, BRANCH-DEVICE-STATUS-REVOKED-PURGE, BRANCH-ZEROIZATION-REVOKED-DEVICE-PURGE, BRANCH-NON-IRREVERSIBLE-NO-EFFECT
/// // Contract: ConsumptionStageIdentifier admits "read_path", non-irreversible posture reports false for post-effect refusal, and closed decision/quorum/device/zeroization enums enforce EC-04/EC-05/EC-08/XA-06 transitions.
/// // Arrange: canonical spelling "read_path", post-admission refusal marker, authorization decisions, quorum outcome, and revoked device status.
/// // Act: admit ConsumptionStageIdentifier, evaluate decision/quorum/device predicates, and resolve transfer-tier zeroization.
/// // Assert: identifier maps to "read_path", refusal never follows an irreversible effect, decisions remain disjoint, and revoked device forces immediate purge.
/// use consumption_stage_port::declaration::{
///     AuthorizationDecisionKind, ConsumptionDeclarationError, ConsumptionPostAdmissionRefusal,
///     ConsumptionStageIdentifier, DeviceAuthorizationStatus, IntervalZeroizationAction,
///     QuorumAgreementOutcome,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
///
/// // Arrange
/// let spelling = "read_path";
///
/// // Act
/// let member = ConsumptionStageIdentifier::try_from_name(spelling)?;
/// let post_effect = ConsumptionPostAdmissionRefusal::CanRefuseWithoutIrreversibleEffect
///     .can_follow_own_irreversible_effect();
/// let revoked_action = IntervalZeroizationAction::resolve_for_transfer_tier(
///     None,
///     SettlementTierIdentifier::Soft,
///     DeviceAuthorizationStatus::RevokedPurgeRequired,
/// );
///
/// // Assert
/// assert_eq!(member, ConsumptionStageIdentifier::ReadPath);
/// assert_eq!(member.name(), "read_path");
/// assert!(!post_effect);
/// assert!(AuthorizationDecisionKind::Authorized.permits_decapsulation());
/// assert!(AuthorizationDecisionKind::PendingSettlement.requires_bounded_backoff_retry());
/// assert!(AuthorizationDecisionKind::Denied.is_terminal_refusal());
/// assert!(QuorumAgreementOutcome::QuorumAgreed.is_admitted_view());
/// assert!(DeviceAuthorizationStatus::RevokedPurgeRequired.requires_local_envelope_purge());
/// assert_eq!(
///     revoked_action,
///     IntervalZeroizationAction::PurgeEnvelopesAndDecryptMaterialForRevokedDevice
/// );
/// # Ok::<(), ConsumptionDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumptionStageIdentifier {
    /// Sole production read-path consumption stage member (`"read_path"`).
    ReadPath,
}

/// Two-arm boundary admission return type for [`ConsumptionStageIdentifier`].
pub type ConsumptionStageIdentifierAdmissionReturn =
    Result<ConsumptionStageIdentifier, ConsumptionDeclarationError>;

/// Closed read-path consumption-stage operation kind separating per-attempt authorization, credential unwrap + streaming decrypt, and interval-end zeroization (`EC-01`..`EC-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumptionOperationKind {
    /// Never-skipped per-attempt 2-of-3 quorum authorization (`"authorize_attempt"`).
    AuthorizeAttempt,
    /// Recipient envelope unwrap, `checkCredential`, `checkCapsule`, piece-group key unwrap, streaming `AES-256-CTR` decrypt, and Option C1 plaintext verification (`"unwrap_credential_and_decrypt_group"`).
    UnwrapCredentialAndDecryptGroup,
    /// Interval-end attempt stop, `HARD`-tier decrypt-material zeroization, and revoked-device local envelope purge (`"evaluate_interval_zeroization"`).
    EvaluateIntervalZeroization,
}

/// Two-arm boundary admission return type for [`ConsumptionOperationKind`].
pub type ConsumptionOperationKindAdmissionReturn =
    Result<ConsumptionOperationKind, ConsumptionDeclarationError>;

/// Closed side-effect classification structurally proving that `consumption-stage-port` performs zero irreversible effects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumptionEffectClassification {
    /// Read-only in-process evaluation with zero irreversible side effects (`"non_irreversible_read_only"`).
    NonIrreversibleReadOnly,
}

/// Two-arm boundary admission return type for [`ConsumptionEffectClassification`].
pub type ConsumptionEffectClassificationAdmissionReturn =
    Result<ConsumptionEffectClassification, ConsumptionDeclarationError>;

/// Closed crash-repetition posture for non-irreversible read-path consumption evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumptionCrashRepetition {
    /// Safe re-execution from a fresh 2-of-3 quorum state view with zero `reconcile` (`"reexecute_from_fresh_state_view"`).
    ReexecuteFromFreshStateView,
}

/// Two-arm boundary admission return type for [`ConsumptionCrashRepetition`].
pub type ConsumptionCrashRepetitionAdmissionReturn =
    Result<ConsumptionCrashRepetition, ConsumptionDeclarationError>;

/// Closed post-admission refusal classification structurally proving no refusal can follow an own irreversible effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumptionPostAdmissionRefusal {
    /// Any refusal occurs without an own irreversible side effect (`"can_refuse_without_irreversible_effect"`).
    CanRefuseWithoutIrreversibleEffect,
}

/// Two-arm boundary admission return type for [`ConsumptionPostAdmissionRefusal`].
pub type ConsumptionPostAdmissionRefusalAdmissionReturn =
    Result<ConsumptionPostAdmissionRefusal, ConsumptionDeclarationError>;

/// Closed fixed inner family collaborator kind declared on [`ConsumptionStageMemberDeclaration`] without importing sibling port or concrete crates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumptionInnerFamilyKind {
    /// Multi-node 2-of-3 quorum chain read family (`"chain_quorum_read"`).
    ChainQuorumRead,
    /// Monotonic/wall-clock freshness verification family (`"clock_freshness"`).
    ClockFreshness,
    /// Device-key wallet-control assertion production and verification family (`"device_signature"`, `EC-04`).
    DeviceSignature,
    /// Pre-decapsulation sidecar and hash-card verification family (`"sidecar_pre_decapsulation"`).
    SidecarPreDecapsulation,
    /// Recipient credential-envelope unwrap family (`"envelope_unwrap"`).
    EnvelopeUnwrap,
    /// Credential-KEM `checkCredential` / `checkCapsule` / `decapsulate` family (`"credential_kem"`).
    CredentialKem,
    /// Piece-group key unwrap and stream-key derivation family (`"key_derivation"`).
    KeyDerivation,
    /// Streaming `AES-256-CTR` payload decryption family (`"payload_cipher"`).
    PayloadCipher,
    /// Verified-streaming Merkle hashing and Bao slice verification family (`"merkle_hashing"`).
    MerkleHashing,
    /// Persistent custody read and revoked-device purge family (`"custody_read"`).
    CustodyRead,
    /// Atomic public-plaintext CAS commit family (`"plaintext_cas_commit"`).
    PlaintextCasCommit,
}

/// Two-arm boundary admission return type for [`ConsumptionInnerFamilyKind`].
pub type ConsumptionInnerFamilyKindAdmissionReturn =
    Result<ConsumptionInnerFamilyKind, ConsumptionDeclarationError>;

/// Closed cross-slot invariant identifier enforced across receipt and runtime validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumptionCrossSlotRelation {
    /// Hash card matches admitted compatibility statement and release compatibility set (`"hash_card_matches_suite_and_release_set"`).
    HashCardMatchesSuiteAndReleaseSet,
    /// Sidecar root matches hash-card binding and active parameter set (`"sidecar_root_matches_hash_card_and_parameter_set"`).
    SidecarRootMatchesHashCardAndParameterSet,
    /// Piece geometry aligns with cipher counter layout and addressable extent (`"piece_geometry_matches_counter_layout_and_extent"`).
    PieceGeometryMatchesCounterLayoutAndExtent,
    /// Swarm locators across storage and peers share one authenticated object root (`"swarm_locators_share_authenticated_object_root"`).
    SwarmLocatorsShareAuthenticatedObjectRoot,
    /// Attempt context aligns with credential interval and bound handshake key (`"attempt_context_matches_credential_interval_and_handshake_key"`).
    AttemptContextMatchesCredentialIntervalAndHandshakeKey,
    /// Quorum state view satisfies `τ_soft` and device-key assertion satisfies `τ_wallet` (`"quorum_view_fresh_within_tau_soft_and_device_within_tau_wallet"`).
    QuorumViewFreshWithinTauSoftAndDeviceWithinTauWallet,
    /// Envelope and recipient secret key align with credential form and principal (`"envelope_and_recipient_key_match_credential_form_and_principal"`).
    EnvelopeAndRecipientKeyMatchCredentialFormAndPrincipal,
    /// Capsule and sidecar entry align with credential form and group index (`"capsule_and_sidecar_entry_match_credential_form_and_group_index"`).
    CapsuleAndSidecarEntryMatchCredentialFormAndGroupIndex,
    /// Plaintext outboard matches plaintext root and Option C1 disclosure mode (`"plaintext_outboard_matches_root_and_disclosure_mode"`).
    PlaintextOutboardMatchesRootAndDisclosureMode,
    /// Decrypted plaintext matches Option C1 `asset_root` (`"plaintext_matches_option_c1_asset_root"`).
    PlaintextMatchesOptionC1AssetRoot,
    /// Decrypt material remains strictly `MemoryOnly` and is zeroized at `HARD` tier (`"decrypt_material_memory_only_and_zeroized_at_hard_tier"`).
    DecryptMaterialMemoryOnlyAndZeroizedAtHardTier,
}

/// Two-arm boundary admission return type for [`ConsumptionCrossSlotRelation`].
pub type ConsumptionCrossSlotRelationAdmissionReturn =
    Result<ConsumptionCrossSlotRelation, ConsumptionDeclarationError>;

/// Closed per-attempt authorization decision separating decapsulation admission, bounded `PENDING_SETTLEMENT` retry, and terminal denial (`EC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthorizationDecisionKind {
    /// Attempt authorized for credential unwrap and decapsulation (`"authorized"`).
    Authorized,
    /// Entitlement settlement pending declared minimum tier; requires bounded exponential backoff retry (`"pending_settlement"`).
    PendingSettlement,
    /// Terminal refusal prohibiting decapsulation and retry (`"denied"`).
    Denied,
}

/// Two-arm boundary admission return type for [`AuthorizationDecisionKind`].
pub type AuthorizationDecisionKindAdmissionReturn =
    Result<AuthorizationDecisionKind, ConsumptionDeclarationError>;

/// Closed 2-of-3 quorum evaluation outcome encoding the `XA-06` fail-closed decision table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuorumAgreementOutcome {
    /// Quorum threshold met with zero divergence, valid proofs where required, and age within `τ_soft` (`"quorum_agreed"`).
    QuorumAgreed,
    /// Divergent state reported at one common settlement reference; fail-closed (`"divergent_state_at_common_reference"`).
    DivergentStateAtCommonReference,
    /// Fewer than `required_agreement_count` fresh reachable nodes agreed; fail-closed (`"insufficient_fresh_reachable_nodes"`).
    InsufficientFreshReachableNodes,
    /// Quorum state view age exceeded `τ_soft`; fail-closed (`"stale_view_exceeds_tau_soft"`).
    StaleViewExceedsTauSoft,
    /// `Chain_PQ` `ct_getProof` state proof or `receipts_root_64B` event proof verification failed; fail-closed (`"invalid_chain_pq_proof"`).
    InvalidChainPqProof,
}

/// Two-arm boundary admission return type for [`QuorumAgreementOutcome`].
pub type QuorumAgreementOutcomeAdmissionReturn =
    Result<QuorumAgreementOutcome, ConsumptionDeclarationError>;

/// Closed device-key authorization status enforcing `τ_wallet` freshness and mandatory local envelope purge on revocation (`EC-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeviceAuthorizationStatus {
    /// Device-key wallet-control assertion verified within `τ_wallet` (`"admitted_within_freshness_window"`).
    AdmittedWithinFreshnessWindow,
    /// Device-key assertion exceeded `τ_wallet`; attempt denied without purging custody (`"assertion_exceeds_tau_wallet"`).
    AssertionExceedsTauWallet,
    /// Device-key assertion absent; attempt denied without purging custody (`"assertion_missing"`).
    AssertionMissing,
    /// Device key revoked in the quorum state view; attempt denied and local envelopes/secrets must be purged immediately (`"revoked_purge_required"`).
    RevokedPurgeRequired,
}

/// Two-arm boundary admission return type for [`DeviceAuthorizationStatus`].
pub type DeviceAuthorizationStatusAdmissionReturn =
    Result<DeviceAuthorizationStatus, ConsumptionDeclarationError>;

/// Closed interval-end and revocation zeroization action preserving seller decrypt capability until `HARD` while purging revoked devices immediately (`EC-04`, `EC-08`, `CR-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IntervalZeroizationAction {
    /// Keep decrypt attempts eligible without premature destruction (`"continue_attempts"`).
    ContinueAttempts,
    /// Stop new attempts at declared minimum tier while retaining decrypt state until `HARD` against reorgs (`"stop_new_attempts_retain_decrypt_state"`).
    StopNewAttemptsRetainDecryptState,
    /// Destroy all memory-only decrypt material at `HARD` while retaining persistent custody (`"destroy_decrypt_material_retain_persistent_custody"`).
    DestroyDecryptMaterialRetainPersistentCustody,
    /// Immediately purge local envelopes, envelope secrets, and decrypt state for a revoked device (`"purge_envelopes_and_decrypt_material_for_revoked_device"`).
    PurgeEnvelopesAndDecryptMaterialForRevokedDevice,
}

/// Two-arm boundary admission return type for [`IntervalZeroizationAction`].
pub type IntervalZeroizationActionAdmissionReturn =
    Result<IntervalZeroizationAction, ConsumptionDeclarationError>;

/// Closed ciphertext and sidecar acquisition source classification across compatible locators sharing one authenticated object (`EC-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AcquisitionSourceKind {
    /// Local storage retrieval (`"local_storage"`).
    LocalStorage,
    /// Remote swarm peer retrieval (`"remote_swarm_peer"`).
    RemoteSwarmPeer,
    /// Combined multi-homed local and remote retrieval over compatible locators (`"multi_homed_combined"`).
    MultiHomedCombined,
}

/// Two-arm boundary admission return type for [`AcquisitionSourceKind`].
pub type AcquisitionSourceKindAdmissionReturn =
    Result<AcquisitionSourceKind, ConsumptionDeclarationError>;

/// Closed consumption-stage input slot identifier used in output inheritance and declaration validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumptionInputSlot {
    /// Deployment hash-card product slot (`"hash_card"`).
    HashCard,
    /// Compatibility-statement product slot (`"compatibility_statement"`).
    CompatibilityStatement,
    /// Release compatibility-set product slot (`"release_compatibility_set"`).
    ReleaseCompatibilitySet,
    /// Piece-geometry product slot (`"piece_geometry"`).
    PieceGeometry,
    /// Group-index product slot (`"group_index"`).
    GroupIndex,
    /// Ciphertext Merkle verified-slice slot (`"ciphertext_slice"`).
    CiphertextSlice,
    /// Sidecar Merkle verified-slice slot (`"sidecar_slice"`).
    SidecarSlice,
    /// Merkle root commitment slot (`"merkle_root"`).
    MerkleRoot,
    /// Plaintext Bao outboard slot (`"plaintext_outboard"`).
    PlaintextOutboard,
    /// Keyed-disclosure Merkle verification-secret slot (`"verification_secret"`).
    VerificationSecret,
    /// Swarm locator product slot (`"swarm_locator"`).
    SwarmLocator,
    /// Per-attempt authorization context slot (`"attempt_context"`).
    AttemptContext,
    /// Credential-KEM parameter-set product slot (`"parameter_set"`).
    ParameterSet,
    /// Recipient credential-envelope product slot (`"envelope"`).
    Envelope,
    /// Recipient envelope secret-key product slot (`"envelope_secret_key"`).
    EnvelopeSecretKey,
    /// Decrypted credential product slot (`"credential"`).
    Credential,
    /// Header-sidecar entry product slot (`"sidecar_entry"`).
    SidecarEntry,
    /// Credential-KEM capsule product slot (`"capsule"`).
    Capsule,
    /// Move-only memory-only single-use decrypt input slot (`"single_use_decrypt_input"`).
    SingleUseDecryptInput,
}

/// Two-arm boundary admission return type for [`ConsumptionInputSlot`].
pub type ConsumptionInputSlotAdmissionReturn =
    Result<ConsumptionInputSlot, ConsumptionDeclarationError>;

/// Closed consumption-stage output slot identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumptionOutputSlot {
    /// Per-attempt authorization view output slot (`"attempt_authorization_view"`).
    AttemptAuthorizationView,
    /// Decrypted plaintext slice output slot (`"decrypted_plaintext_slice"`).
    DecryptedPlaintextSlice,
    /// Interval zeroization receipt output slot (`"interval_zeroization_receipt"`).
    IntervalZeroizationReceipt,
}

/// Two-arm boundary admission return type for [`ConsumptionOutputSlot`].
pub type ConsumptionOutputSlotAdmissionReturn =
    Result<ConsumptionOutputSlot, ConsumptionDeclarationError>;
