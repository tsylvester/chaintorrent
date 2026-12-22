//! Operational bound constants and closed identifier types for `resolution-stage-port::declaration`.

use super::interface_outputs_and_error::ResolutionStageDeclarationError;

/// Minimum per-source hedge delay in milliseconds (`PR-03`), refusing zero delay that collapses sequential preference.
pub const MIN_HEDGE_DELAY_MILLIS: u64 = 1_u64;

/// Maximum per-source hedge delay in milliseconds (`PR-03`), bounding interactive install hedge lag at 30 seconds.
pub const MAX_HEDGE_DELAY_MILLIS: u64 = 30_000_u64;

/// Minimum bounded wait budget in milliseconds during ingest-unavailable swarm grant acquisition (`PR-03`).
pub const MIN_GRANT_WAIT_BUDGET_MILLIS: u64 = 1_u64;

/// Maximum bounded wait budget in milliseconds during ingest-unavailable swarm grant acquisition (`PR-03`).
pub const MAX_GRANT_WAIT_BUDGET_MILLIS: u64 = 300_000_u64;

/// Minimum active end-to-end readiness probe deadline in milliseconds (`SI-13`).
pub const MIN_HEALTH_PROBE_DEADLINE_MILLIS: u64 = 1_u64;

/// Maximum active end-to-end readiness probe deadline in milliseconds (`SI-13`).
pub const MAX_HEALTH_PROBE_DEADLINE_MILLIS: u64 = 30_000_u64;

/// Minimum number of assets per sponsored grant-request batch (`LC-12`, `PR-10`).
pub const MIN_GRANT_REQUEST_BATCH_SIZE: u16 = 1_u16;

/// Maximum number of assets per sponsored grant-request batch across `Base` and `Chain_PQ` (`LC-12`, `PR-10`).
pub const MAX_GRANT_REQUEST_BATCH_SIZE: u16 = 256_u16;

/// Minimum concurrent background ciphertext and sidecar prefetch operations (`PR-11`).
pub const MIN_PREFETCH_CONCURRENCY: u16 = 1_u16;

/// Maximum concurrent low-priority background ciphertext and sidecar prefetch operations (`PR-11`).
pub const MAX_PREFETCH_CONCURRENCY: u16 = 16_u16;

/// Maximum number of versions expanded during zero-metadata-store outage packument synthesis (`PR-09`).
pub const MAX_OUTAGE_PACKUMENT_VERSIONS: u16 = 1_024_u16;

/// Maximum number of competing asset roots reported in fail-closed outage alias conflict diagnostics (`PR-09`).
pub const MAX_COMPETING_ROOTS_REPORTED: u16 = 32_u16;

/// Maximum number of project lockfile assets evaluated in a single independence health report (`PR-12`).
pub const MAX_PROJECT_INDEPENDENCE_ASSETS: u16 = 16_384_u16;

/// Closed domain identifier typing unknown-spelling, unknown-wire-code, and empty-set refusals without raw text names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionStageDeclarationDomain {
    /// Declaration domain identifier itself (`"domain"`, wire code `1`).
    Domain,
    /// Resolution stage member identifier (`"member"`, wire code `2`).
    Member,
    /// Resolution operating mode (`"operating_mode"`, wire code `3`).
    OperatingMode,
    /// Resolution stage operation kind (`"operation"`, wire code `4`).
    Operation,
    /// Strict five-stage resolution source stage (`"source_stage"`, wire code `5`).
    SourceStage,
    /// Typed resolution path reason (`"path_reason"`, wire code `6`).
    PathReason,
    /// Resolution stage finality mode (`"finality_mode"`, wire code `7`).
    FinalityMode,
    /// Resolution stage crash-repetition policy (`"crash_repetition"`, wire code `8`).
    CrashRepetition,
    /// Inner family dependency slot (`"inner_family_slot"`, wire code `9`).
    InnerFamilySlot,
    /// Cross-slot compatibility relation (`"cross_slot_relation"`, wire code `10`).
    CrossSlotRelation,
    /// Per-asset grant-request disposition (`"grant_disposition"`, wire code `11`).
    GrantDisposition,
    /// Durable grant-request lifecycle state (`"grant_request_state"`, wire code `12`).
    GrantRequestState,
    /// Background prefetch deferral constraint (`"prefetch_constraint"`, wire code `13`).
    PrefetchConstraint,
    /// `SET_MATCH` deployment/grant alignment status (`"set_match_status"`, wire code `14`).
    SetMatchStatus,
    /// Per-asset independence classification (`"independence_state"`, wire code `15`).
    IndependenceState,
    /// Per-asset independence pending reason (`"pending_reason"`, wire code `16`).
    PendingReason,
    /// Outage alias disambiguation evidence kind (`"outage_evidence"`, wire code `17`).
    OutageEvidence,
    /// Active readiness health probe component (`"health_component"`, wire code `18`).
    HealthComponent,
    /// Active readiness health probe outcome status (`"probe_status"`, wire code `19`).
    ProbeStatus,
    /// Form-inheritance input slot identifier (`"input_slot"`, wire code `20`).
    InputSlot,
    /// Accepted input form descriptor set (`"input_form"`, wire code `21`).
    InputForm,
    /// Emitted output form descriptor set (`"output_form"`, wire code `22`).
    OutputForm,
}

/// Two-arm boundary admission return type for [`ResolutionStageDeclarationDomain`].
pub type ResolutionStageDeclarationDomainAdmissionReturn =
    Result<ResolutionStageDeclarationDomain, ResolutionStageDeclarationError>;

/// Closed `resolution-stage-port` family member identifier carrying zero mock or substitute variants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionStageIdentifier {
    /// Strict five-stage hedged resolution and cache-only bypass stage member (`"hedged_resolution"`, wire code `1`).
    HedgedResolution,
}

/// Two-arm boundary admission return type for [`ResolutionStageIdentifier`].
pub type ResolutionStageIdentifierAdmissionReturn =
    Result<ResolutionStageIdentifier, ResolutionStageDeclarationError>;

/// Closed operating mode distinguishing default five-stage hedged resolution from `SI-20` `PCN-CACHE-ONLY-MODE`.
///
/// # Examples
///
/// ```
/// // Covers: PR-03, PR-06, PR-07, PR-08, SI-20, BRANCH-MODE-DEFAULT-HEDGED-PROJECTIONS, BRANCH-MODE-CACHE-ONLY-PROJECTIONS
/// // Contract: DefaultHedged exposes all five PR-03 sources and permits remote traffic; CacheOnly restricts sources to LocalPlaintextCas and IngestSource with zero chain/relayer/swarm traffic.
/// // Arrange: both ResolutionOperatingMode variants.
/// // Act: inspect canonical_source_sequence and traffic/request flags.
/// // Assert: DefaultHedged admits 5 stages and remote traffic; CacheOnly admits 2 stages and zero remote traffic.
/// use resolution_stage_port::declaration::{ResolutionOperatingMode, ResolutionSourceStage};
///
/// // Arrange
/// let hedged = ResolutionOperatingMode::DefaultHedged;
/// let cache_only = ResolutionOperatingMode::CacheOnly;
///
/// // Act
/// let hedged_sources = hedged.canonical_source_sequence();
/// let cache_only_sources = cache_only.canonical_source_sequence();
///
/// // Assert
/// assert!(hedged.permits_chain_relayer_or_swarm_traffic());
/// assert_eq!(hedged_sources, &ResolutionSourceStage::ALL);
/// assert!(!cache_only.permits_chain_relayer_or_swarm_traffic());
/// assert_eq!(
///     cache_only_sources,
///     &[
///         ResolutionSourceStage::LocalPlaintextCas,
///         ResolutionSourceStage::IngestSource,
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionOperatingMode {
    /// Default five-stage hedged resolution with full chain, relayer, and swarm participation (`"default_hedged"`, wire code `1`).
    DefaultHedged,
    /// `SI-20` `PCN-CACHE-ONLY-MODE` confining resolution to local plaintext CAS and ingest (`"cache_only"`, wire code `2`).
    CacheOnly,
}

/// Two-arm boundary admission return type for [`ResolutionOperatingMode`].
pub type ResolutionOperatingModeAdmissionReturn =
    Result<ResolutionOperatingMode, ResolutionStageDeclarationError>;

/// Closed operation kind admitted by the `resolution-stage-port` family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionStageOperationKind {
    /// Package tarball resolution across cache-only or five-stage hedged sources (`"resolve_package"`, wire code `1`).
    ResolvePackage,
    /// Zero-metadata-store outage packument synthesis from client evidence (`"synthesize_outage_packument"`, wire code `2`).
    SynthesizeOutagePackument,
    /// Batched `LC-12`/`PR-10` sponsored grant-request enqueue (`"enqueue_grant_request_batch"`, wire code `3`).
    EnqueueGrantRequestBatch,
    /// Low-priority `PR-11` `SET_MATCH` ciphertext and sidecar background prefetch (`"prefetch_set_match"`, wire code `4`).
    PrefetchSetMatch,
    /// Per-project `PR-12` independence and `SI-13` active end-to-end health evaluation (`"evaluate_independence_health"`, wire code `5`).
    EvaluateIndependenceHealth,
}

/// Two-arm boundary admission return type for [`ResolutionStageOperationKind`].
pub type ResolutionStageOperationKindAdmissionReturn =
    Result<ResolutionStageOperationKind, ResolutionStageDeclarationError>;

/// Closed strict five-stage `PR-03` resolution source precedence stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionSourceStage {
    /// Stage 1: local plaintext CAS hit verified without network, chain, or decryption (`"local_plaintext_cas"`, wire code `1`).
    LocalPlaintextCas,
    /// Stage 2: local ciphertext decrypted with a held credential (`"local_ciphertext_held_credential"`, wire code `2`).
    LocalCiphertextHeldCredential,
    /// Stage 3: swarm ciphertext fetched and decrypted with a held credential (`"swarm_ciphertext_held_credential"`, wire code `3`).
    SwarmCiphertextHeldCredential,
    /// Stage 4: upstream ingest source served non-blockingly (`"ingest_source"`, wire code `4`).
    IngestSource,
    /// Stage 5: bounded-wait swarm ciphertext decryption after grant settlement during ingest outage (`"swarm_ciphertext_bounded_wait_grant"`, wire code `5`).
    SwarmCiphertextBoundedWaitGrant,
}

/// Two-arm boundary admission return type for [`ResolutionSourceStage`].
pub type ResolutionSourceStageAdmissionReturn =
    Result<ResolutionSourceStage, ResolutionStageDeclarationError>;

/// Closed typed reason recording which resolution path fulfilled a package request (`PR-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionPathReason {
    /// Local plaintext CAS hit satisfied the asset directly (`"plaintext_cas_hit"`, wire code `1`).
    PlaintextCasHit,
    /// `SI-20` cache-only fallback served from upstream ingest (`"cache_only_upstream_fallback"`, wire code `2`).
    CacheOnlyUpstreamFallback,
    /// Local ciphertext decrypted with a held credential (`"local_ciphertext_authorized"`, wire code `3`).
    LocalCiphertextAuthorized,
    /// Swarm ciphertext fetched and decrypted with a held credential (`"swarm_ciphertext_authorized"`, wire code `4`).
    SwarmCiphertextAuthorized,
    /// Upstream ingest won the hedged race against local/swarm ciphertext (`"ingest_won_hedge_race"`, wire code `5`).
    IngestWonHedgeRace,
    /// Upstream ingest served an asset without a held local credential (`"ingest_served_unheld_asset"`, wire code `6`).
    IngestServedUnheldAsset,
    /// Upstream ingest served an asset absent from the ledger (`"ingest_served_absent_asset"`, wire code `7`).
    IngestServedAbsentAsset,
    /// Upstream ingest served an asset whose deployment root was marked dead (`"ingest_served_after_dead_deployment_root"`, wire code `8`).
    IngestServedAfterDeadDeploymentRoot,
    /// Bounded-wait swarm grant fulfilled during upstream ingest outage (`"bounded_wait_grant_fulfilled_during_outage"`, wire code `9`).
    BoundedWaitGrantFulfilledDuringOutage,
}

/// Two-arm boundary admission return type for [`ResolutionPathReason`].
pub type ResolutionPathReasonAdmissionReturn =
    Result<ResolutionPathReason, ResolutionStageDeclarationError>;

/// Closed finality mode for irreversible `resolution-stage-port` write-path operations (zero `Terminal` variant).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionStageFinalityMode {
    /// Compensable finality requiring finalizer and compensation wiring ahead of downstream refusal stages (`"compensable"`, wire code `1`).
    Compensable,
    /// Lease-fenced resumable finality reconciled on crash or lease lapse (`"resumable"`, wire code `2`).
    Resumable,
}

/// Two-arm boundary admission return type for [`ResolutionStageFinalityMode`].
pub type ResolutionStageFinalityModeAdmissionReturn =
    Result<ResolutionStageFinalityMode, ResolutionStageDeclarationError>;

/// Closed crash-repetition policy for `resolution-stage-port` operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionCrashRepetitionPolicy {
    /// Read-only probe safe to repeat directly without reconciliation (`"pure_retryable_probe"`, wire code `1`).
    PureRetryableProbe,
    /// Lease-fenced write path requiring reconciliation after lease lapse (`"lease_fenced_reconcile_on_lapse"`, wire code `2`).
    LeaseFencedReconcileOnLapse,
}

/// Two-arm boundary admission return type for [`ResolutionCrashRepetitionPolicy`].
pub type ResolutionCrashRepetitionPolicyAdmissionReturn =
    Result<ResolutionCrashRepetitionPolicy, ResolutionStageDeclarationError>;

/// Closed inner family slot identifier declaring concrete-independent dependencies for cycle checking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionInnerFamilySlot {
    /// Local plaintext and ciphertext content-addressed store family (`"cas"`, wire code `1`).
    Cas,
    /// Upstream registry/package ingest family (`"ingest"`, wire code `2`).
    Ingest,
    /// Authenticated ciphertext decryption and consumption stage family (`"consumption_stage"`, wire code `3`).
    ConsumptionStage,
    /// Blockchain read/ledger quorum family (`"chain"`, wire code `4`).
    Chain,
    /// Sponsored transaction submission/relayer family (`"submission"`, wire code `5`).
    Submission,
    /// Swarm ciphertext/sidecar transport family (`"transport"`, wire code `6`).
    Transport,
    /// Swarm peer/locator discovery family (`"discovery"`, wire code `7`).
    Discovery,
    /// Blind ciphertext seed-host family (`"seed_host"`, wire code `8`).
    SeedHost,
    /// Local secret and credential key custody family (`"custody"`, wire code `9`).
    Custody,
    /// Local persistent state storage family (`"storage"`, wire code `10`).
    Storage,
    /// Monotonic/wall clock family (`"clock"`, wire code `11`).
    Clock,
    /// Durable lease-fenced idempotency store family (`"idempotency_store"`, wire code `12`).
    IdempotencyStore,
}

/// Two-arm boundary admission return type for [`ResolutionInnerFamilySlot`].
pub type ResolutionInnerFamilySlotAdmissionReturn =
    Result<ResolutionInnerFamilySlot, ResolutionStageDeclarationError>;

/// Closed cross-slot compatibility relation declared by `resolution-stage-port` members.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionCrossSlotRelation {
    /// `SI-20` cache-only mode forbids all chain, relayer, and swarm network traffic (`"cache_only_zero_remote_traffic"`, wire code `1`).
    CacheOnlyZeroRemoteTraffic,
    /// `PR-03` strict five-stage source ordering without skipping or reordering (`"strict_five_stage_source_order"`, wire code `2`).
    StrictFiveStageSourceOrder,
    /// Plaintext CAS commits universally use `CtMerkle512Root` (`"universal_ct_merkle_512_asset_root"`, wire code `3`).
    UniversalCtMerkle512AssetRoot,
    /// `PR-07` ciphertext serve requires authenticated decryption authorization (`"ciphertext_requires_authenticated_decryption"`, wire code `4`).
    CiphertextRequiresAuthenticatedDecryption,
    /// `LC-12` open grant request confers zero decryption authorization on its own (`"open_grant_request_confers_zero_authorization"`, wire code `5`).
    OpenGrantRequestConfersZeroAuthorization,
    /// Principal form and signed-intent form align with the active `CAIP-2` namespace (`"principal_and_signed_intent_form_match"`, wire code `6`).
    PrincipalAndSignedIntentFormMatch,
    /// Compatibility statement form aligns with the admitted release suite (`"compatibility_statement_suite_alignment"`, wire code `7`).
    CompatibilityStatementSuiteAlignment,
    /// `PR-11` prefetched deployment parameter set aligns with the granted parameter set (`"set_match_granted_parameter_set_alignment"`, wire code `8`).
    SetMatchGrantedParameterSetAlignment,
    /// `SI-13` readiness requires active end-to-end health probe success (`"active_end_to_end_health_probe_required"`, wire code `9`).
    ActiveEndToEndHealthProbeRequired,
    /// Post-effect refusal capability requires `Compensable` finality wiring (`"compensable_finality_when_refusal_follows_effect"`, wire code `10`).
    CompensableFinalityWhenRefusalFollowsEffect,
}

/// Two-arm boundary admission return type for [`ResolutionCrossSlotRelation`].
pub type ResolutionCrossSlotRelationAdmissionReturn =
    Result<ResolutionCrossSlotRelation, ResolutionStageDeclarationError>;

/// Closed per-asset grant-request disposition classifying `PR-10` batching and exclusions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GrantRequestAssetDisposition {
    /// Eligible zero-price asset included in the sponsored chain grant-request batch (`"eligible_batched_free"`, wire code `1`).
    EligibleBatchedFree,
    /// Deferred locally behind identity key and envelope-key PoP registration (`"queued_behind_key_registration"`, wire code `2`).
    QueuedBehindKeyRegistration,
    /// Deferred locally while chain or relayer infrastructure is unavailable (`"queued_infrastructure_unavailable"`, wire code `3`).
    QueuedInfrastructureUnavailable,
    /// Skipped because an authorized credential is already held (`"skipped_already_held"`, wire code `4`).
    SkippedAlreadyHeld,
    /// Skipped because the asset is absent from the ledger (`"skipped_absent_from_ledger"`, wire code `5`).
    SkippedAbsentFromLedger,
    /// Withdrawn because the deployment root is marked `DEPLOYMENT_DEAD` (`"withdrawn_dead_deployment_root"`, wire code `6`).
    WithdrawnDeadDeploymentRoot,
    /// Routed to explicit publisher policy handling (`"routed_explicit_publisher_policy"`, wire code `7`).
    RoutedExplicitPublisherPolicy,
    /// Priced asset surfaced as notice only with zero automatic transaction (`"priced_notice_only_no_transaction"`, wire code `8`).
    PricedNoticeOnlyNoTransaction,
}

/// Two-arm boundary admission return type for [`GrantRequestAssetDisposition`].
pub type GrantRequestAssetDispositionAdmissionReturn =
    Result<GrantRequestAssetDisposition, ResolutionStageDeclarationError>;

/// Closed durable grant-request lifecycle state (`LC-12`, `PR-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DurableGrantRequestState {
    /// Persisted locally awaiting submission (`"queued"`, wire code `1`).
    Queued,
    /// Submitted on chain and open awaiting settlement; confers zero decryption authorization (`"open"`, wire code `2`).
    Open,
    /// Fulfilled and settled with a grant record (`"fulfilled_settled"`, wire code `3`).
    FulfilledSettled,
    /// Withdrawn by requester (`"withdrawn_by_requester"`, wire code `4`).
    WithdrawnByRequester,
    /// Refused by policy (`"policy_refused"`, wire code `5`).
    PolicyRefused,
}

/// Two-arm boundary admission return type for [`DurableGrantRequestState`].
pub type DurableGrantRequestStateAdmissionReturn =
    Result<DurableGrantRequestState, ResolutionStageDeclarationError>;

/// Closed background ciphertext/sidecar prefetch deferral constraint (`PR-11`, `SI-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrefetchDeferralConstraint {
    /// Deferred by configured bandwidth limit (`"bandwidth_limit"`, wire code `1`).
    BandwidthLimit,
    /// Deferred on metered network connection (`"metered_network"`, wire code `2`).
    MeteredNetwork,
    /// Deferred while running on battery power (`"battery_power"`, wire code `3`).
    BatteryPower,
    /// Deferred by local ciphertext store quota (`"ciphertext_store_quota"`, wire code `4`).
    CiphertextStoreQuota,
    /// Deferred because prefetch consent is disabled (`"consent_disabled"`, wire code `5`).
    ConsentDisabled,
    /// Deferred by `SI-20` `PCN-CACHE-ONLY-MODE` bypass (`"cache_only_bypass"`, wire code `6`).
    CacheOnlyBypass,
}

/// Two-arm boundary admission return type for [`PrefetchDeferralConstraint`].
pub type PrefetchDeferralConstraintAdmissionReturn =
    Result<PrefetchDeferralConstraint, ResolutionStageDeclarationError>;

/// Closed `PR-11` `SET_MATCH` alignment status between held deployment and granted parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SetMatchStatus {
    /// Ciphertext pinned while awaiting grant settlement (`"pending_grant"`, wire code `1`).
    PendingGrant,
    /// Held deployment already carries the granted parameter set (`"matched_held_deployment"`, wire code `2`).
    MatchedHeldDeployment,
    /// Granted parameter set differs from held deployment and requires refetch (`"mismatch_refetch_required"`, wire code `3`).
    MismatchRefetchRequired,
    /// Matching deployment has been refetched to satisfy `SET_MATCH` (`"refetched_matching_deployment"`, wire code `4`).
    RefetchedMatchingDeployment,
}

/// Two-arm boundary admission return type for [`SetMatchStatus`].
pub type SetMatchStatusAdmissionReturn = Result<SetMatchStatus, ResolutionStageDeclarationError>;

/// Closed per-asset independence state (`PR-12`, `SI-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AssetIndependenceState {
    /// Asset holds plaintext, ciphertext+sidecar, credential, and `SET_MATCH` (`"independent"`, wire code `1`).
    Independent,
    /// Asset is missing at least one independence prerequisite with typed pending reasons (`"pending"`, wire code `2`).
    Pending,
    /// Independence tracking is not applicable under `PCN-CACHE-ONLY-MODE` (`"cache_only_not_applicable"`, wire code `3`).
    CacheOnlyNotApplicable,
}

/// Two-arm boundary admission return type for [`AssetIndependenceState`].
pub type AssetIndependenceStateAdmissionReturn =
    Result<AssetIndependenceState, ResolutionStageDeclarationError>;

/// Closed typed pending reason explaining why a project asset is not yet independent (`PR-12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IndependencePendingReason {
    /// No active swarm holder available (`"no_holder"`, wire code `1`).
    NoHolder,
    /// Local ciphertext store quota reached (`"quota"`, wire code `2`).
    Quota,
    /// Metered network deferral active (`"metered"`, wire code `3`).
    Metered,
    /// Battery power deferral active (`"battery"`, wire code `4`).
    Battery,
    /// Sponsored request budget exhausted (`"budget"`, wire code `5`).
    Budget,
    /// Blocked by local or publisher policy (`"policy"`, wire code `6`).
    Policy,
    /// Chain RPC quorum unavailable (`"chain_unavailable"`, wire code `7`).
    ChainUnavailable,
    /// Sponsored relayer unavailable (`"relayer_unavailable"`, wire code `8`).
    RelayerUnavailable,
    /// Queued behind identity key and PoP registration (`"key_registration_pending"`, wire code `9`).
    KeyRegistrationPending,
    /// Priced asset surfaced as notice only (`"priced_notice_only"`, wire code `10`).
    PricedNoticeOnly,
    /// Deployment root marked dead (`"deployment_dead"`, wire code `11`).
    DeploymentDead,
    /// `SET_MATCH` refetch pending (`"set_match_refetch_pending"`, wire code `12`).
    SetMatchRefetchPending,
    /// Plaintext asset not yet cached in CAS (`"plaintext_not_cached"`, wire code `13`).
    PlaintextNotCached,
    /// Ciphertext and sidecar not yet prefetched (`"ciphertext_not_prefetched"`, wire code `14`).
    CiphertextNotPrefetched,
    /// Authorized credential not yet loaded (`"credential_not_loaded"`, wire code `15`).
    CredentialNotLoaded,
}

/// Two-arm boundary admission return type for [`IndependencePendingReason`].
pub type IndependencePendingReasonAdmissionReturn =
    Result<IndependencePendingReason, ResolutionStageDeclarationError>;

/// Closed client-side evidence classification for zero-metadata-store outage alias resolution (`PR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OutageAliasEvidenceKind {
    /// Signed statement matches expected tarball integrity (`"signed_statement_matching_integrity"`, wire code `1`).
    SignedStatementMatchingIntegrity,
    /// Decrypted tarball matches expected integrity (`"decrypted_tarball_integrity_match"`, wire code `2`).
    DecryptedTarballIntegrityMatch,
    /// Multiple competing roots with no disambiguating client evidence (`"competing_roots_no_client_evidence"`, wire code `3`).
    CompetingRootsNoClientEvidence,
}

/// Two-arm boundary admission return type for [`OutageAliasEvidenceKind`].
pub type OutageAliasEvidenceKindAdmissionReturn =
    Result<OutageAliasEvidenceKind, ResolutionStageDeclarationError>;

/// Closed active end-to-end readiness probe component (`SI-13`, `SI-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HealthProbeComponent {
    /// Local plaintext content-addressed store (`"plaintext_cas"`, wire code `1`).
    PlaintextCas,
    /// Upstream package ingest endpoint (`"ingest_endpoint"`, wire code `2`).
    IngestEndpoint,
    /// Blockchain ledger quorum endpoint (`"ledger_quorum"`, wire code `3`).
    LedgerQuorum,
    /// Swarm ciphertext transport endpoint (`"swarm_transport"`, wire code `4`).
    SwarmTransport,
    /// Local blind seed-host endpoint (`"seed_host"`, wire code `5`).
    SeedHost,
    /// Local secret and credential key custody (`"key_custody"`, wire code `6`).
    KeyCustody,
    /// Durable lease-fenced idempotency store (`"idempotency_store"`, wire code `7`).
    IdempotencyStore,
}

/// Two-arm boundary admission return type for [`HealthProbeComponent`].
pub type HealthProbeComponentAdmissionReturn =
    Result<HealthProbeComponent, ResolutionStageDeclarationError>;

/// Closed outcome status of an active end-to-end health probe (`SI-13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActiveHealthProbeStatus {
    /// Active end-to-end readiness probe succeeded within deadline (`"ready_active_probe_passed"`, wire code `1`).
    ReadyActiveProbePassed,
    /// Probed endpoint failed active functional check (`"not_ready_endpoint_nonfunctional"`, wire code `2`).
    NotReadyEndpointNonfunctional,
    /// Active probe exceeded configured deadline (`"not_ready_probe_deadline_exceeded"`, wire code `3`).
    NotReadyProbeDeadlineExceeded,
    /// Component probe intentionally skipped under `PCN-CACHE-ONLY-MODE` (`"skipped_cache_only_bypass"`, wire code `4`).
    SkippedCacheOnlyBypass,
}

/// Two-arm boundary admission return type for [`ActiveHealthProbeStatus`].
pub type ActiveHealthProbeStatusAdmissionReturn =
    Result<ActiveHealthProbeStatus, ResolutionStageDeclarationError>;

/// Closed input slot identifier naming the source slot from which output forms inherit properties.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionStageInputSlot {
    /// Package resolution input slot (`"package_request"`, wire code `1`).
    PackageRequest,
    /// Zero-metadata-store outage alias query slot (`"outage_alias_query"`, wire code `2`).
    OutageAliasQuery,
    /// Batched grant-request input slot (`"grant_request_batch"`, wire code `3`).
    GrantRequestBatch,
    /// `SET_MATCH` prefetch input slot (`"set_match_prefetch"`, wire code `4`).
    SetMatchPrefetch,
    /// Independence and active health probe query slot (`"health_probe_query"`, wire code `5`).
    HealthProbeQuery,
}

/// Two-arm boundary admission return type for [`ResolutionStageInputSlot`].
pub type ResolutionStageInputSlotAdmissionReturn =
    Result<ResolutionStageInputSlot, ResolutionStageDeclarationError>;
