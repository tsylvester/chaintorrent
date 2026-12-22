//! Public bound constant and concrete-independent closed domain, disposition, capability, recovery, refusal-kind, and narrowed domain-rejection identifiers for [`super`], re-exporting diagnostic reports, refusal detail, family error, validation error, and build error types from [`super::interface_error`].

pub(super) use super::interface_error::ResolutionStageErrorCause;
pub use super::interface_error::{
    CompetingRootsReport, CompetingRootsReportParams, CompetingRootsReportReturn,
    ResolutionStageError, ResolutionStageErrorBuildError, ResolutionStageErrorBuildErrorParts,
    ResolutionStageErrorBuildReturn, ResolutionStageErrorValidationError,
    ResolutionStageMemberErrorParams, ResolutionStageRefusalDetail,
    ResolutionStageRefusalErrorParams, SetMatchMismatchReport, SetMatchMismatchReportParams,
    SetMatchMismatchReportReturn, SourceExhaustionReport, SourceExhaustionReportParams,
    SourceExhaustionReportReturn,
};

/// Minimum number of distinct competing alias roots required in a fail-closed `PR-09` competing-roots diagnostic so a single root is unrepresentable as an ambiguity (`2`).
pub const MIN_COMPETING_ROOTS_REPORTED: usize = 2_usize;

/// Closed identifier domain classifier typing unknown-spelling and unknown-wire-code refusals in [`ResolutionStageErrorValidationError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionStageErrorDomain {
    /// Error domain identifier itself (`"domain"`, wire code `1`).
    Domain,
    /// Failure disposition classifier (`"disposition"`, wire code `2`).
    Disposition,
    /// Concrete-independent failed capability classifier (`"failed_capability"`, wire code `3`).
    FailedCapability,
    /// Concrete-independent safe recovery action (`"recovery_action"`, wire code `4`).
    RecoveryAction,
    /// Family refusal-detail discriminant (`"refusal_detail_kind"`, wire code `5`).
    RefusalDetailKind,
    /// Narrowed ciphertext source stage (`"ciphertext_source"`, wire code `6`).
    CiphertextSource,
    /// Narrowed default-hedged-only operation (`"default_hedged_operation"`, wire code `7`).
    DefaultHedgedOperation,
    /// Narrowed grant-request refusal reason (`"grant_request_refusal"`, wire code `8`).
    GrantRequestRefusal,
    /// Narrowed unready health probe status (`"unready_probe_status"`, wire code `9`).
    UnreadyProbeStatus,
}

/// Two-arm boundary admission return type for [`ResolutionStageErrorDomain`].
pub type ResolutionStageErrorDomainAdmissionReturn =
    Result<ResolutionStageErrorDomain, ResolutionStageErrorValidationError>;

/// Closed concrete-independent failure disposition gating move recovery of unconsumed single-use resolution inputs (`XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: PR-03, XA-04, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-DISPOSITION-PERMITS-SINGLE-USE-RECOVERY, BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY, BRANCH-RECOVERY-ACTION-SAFE-GUIDANCE
/// // Contract: ResolutionStageDisposition admits canonical spellings and nonzero wire codes, permits single-use move recovery solely on ValueRefusal and PreEffectFailure, and ResolutionRecoveryAction emits secret-free safe guidance.
/// // Arrange: canonical spelling "pre_effect_failure", wire code 2_u8, SettledPostEffectFailure, and ResolutionRecoveryAction::KeepRequestPendingAndAwaitAcquisition.
/// // Act: admit disposition from spelling and wire code, query permits_single_use_recovery, and query guidance_message.
/// // Assert: both admissions yield PreEffectFailure with canonical spelling "pre_effect_failure", pre-effect permits recovery while settled forbids recovery, and guidance is non-empty.
/// use resolution_stage_port::error::{
///     ResolutionRecoveryAction, ResolutionStageDisposition, ResolutionStageErrorValidationError,
/// };
///
/// // Arrange
/// let spelling = "pre_effect_failure";
///
/// // Act
/// let from_name = ResolutionStageDisposition::try_from_name(spelling)?;
/// let from_code = ResolutionStageDisposition::try_from_wire_code(from_name.wire_code())?;
/// let pre_effect_permits = from_name.permits_single_use_recovery();
/// let settled_permits =
///     ResolutionStageDisposition::SettledPostEffectFailure.permits_single_use_recovery();
/// let guidance = ResolutionRecoveryAction::KeepRequestPendingAndAwaitAcquisition.guidance_message();
///
/// // Assert
/// assert_eq!(from_name, ResolutionStageDisposition::PreEffectFailure);
/// assert_eq!(from_code, from_name);
/// assert_eq!(from_name.name(), "pre_effect_failure");
/// assert!(pre_effect_permits);
/// assert!(!settled_permits);
/// assert!(!guidance.is_empty());
/// Ok::<(), ResolutionStageErrorValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionStageDisposition {
    /// Payload or service refusal with no irreversible effect performed (`"value_refusal"`, wire code `1`).
    ValueRefusal,
    /// Failure before any irreversible effect enters in-flight custody (`"pre_effect_failure"`, wire code `2`).
    PreEffectFailure,
    /// Observed failure after an irreversible effect settled (`"settled_post_effect_failure"`, wire code `3`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`, wire code `4`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`ResolutionStageDisposition`].
pub type ResolutionStageDispositionAdmissionReturn =
    Result<ResolutionStageDisposition, ResolutionStageErrorValidationError>;

/// Closed concrete-independent resolution capability identifier diagnosing which write-path resolution capability failed without naming any concrete or adapter (`XA-04`, `PR-03`, `PR-06`..`PR-12`, `SI-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionFailedCapability {
    /// Family dispatch and member-selection verification (`"family_dispatch"`, wire code `1`).
    FamilyDispatch,
    /// Receipt and cross-slot form validation (`"receipt_validation"`, wire code `2`).
    ReceiptValidation,
    /// Local plaintext CAS lookup and isolation verification (`"plaintext_cas_lookup"`, wire code `3`).
    PlaintextCasLookup,
    /// Authenticated ciphertext decryption authorization check (`"ciphertext_authorization"`, wire code `4`).
    CiphertextAuthorization,
    /// Strict five-stage hedged source resolution (`"hedged_source_resolution"`, wire code `5`).
    HedgedSourceResolution,
    /// Non-blocking upstream ingest serve path (`"upstream_ingest_serve"`, wire code `6`).
    UpstreamIngestServe,
    /// Zero-metadata-store outage packument synthesis (`"outage_packument_synthesis"`, wire code `7`).
    OutagePackumentSynthesis,
    /// Batched sponsored grant-request classification and enqueue (`"grant_request_batching"`, wire code `8`).
    GrantRequestBatching,
    /// Background `SET_MATCH` ciphertext and sidecar prefetch (`"set_match_prefetch"`, wire code `9`).
    SetMatchPrefetch,
    /// Per-project independence and active readiness health probe (`"independence_health_probe"`, wire code `10`).
    IndependenceHealthProbe,
    /// `SI-20` `PCN-CACHE-ONLY-MODE` isolation enforcement (`"cache_only_isolation"`, wire code `11`).
    CacheOnlyIsolation,
}

/// Two-arm boundary admission return type for [`ResolutionFailedCapability`].
pub type ResolutionFailedCapabilityAdmissionReturn =
    Result<ResolutionFailedCapability, ResolutionStageErrorValidationError>;

/// Closed concrete-independent safe recovery action projecting secret-free actionable guidance (`XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionRecoveryAction {
    /// Align plan parameters and declarations with admitted compatibility forms, then retry (`"align_plan_declaration_and_retry"`, wire code `1`).
    AlignPlanDeclarationAndRetry,
    /// Keep the package request pending and await running grant acquisition (`"keep_request_pending_and_await_acquisition"`, wire code `2`).
    KeepRequestPendingAndAwaitAcquisition,
    /// Verify plaintext CAS contents locally against `CtMerkle512Root` without network access (`"verify_plaintext_cas_locally"`, wire code `3`).
    VerifyPlaintextCasLocally,
    /// Complete the authenticated decryption authorization workflow before serving ciphertext (`"complete_authenticated_decryption_workflow"`, wire code `4`).
    CompleteAuthenticatedDecryptionWorkflow,
    /// Serve verified upstream ingest bytes without blocking on background chain or prefetch work (`"serve_verified_upstream_without_blocking"`, wire code `5`).
    ServeVerifiedUpstreamWithoutBlocking,
    /// Supply client-side integrity evidence to disambiguate competing outage alias roots (`"supply_client_integrity_evidence_for_alias"`, wire code `6`).
    SupplyClientIntegrityEvidenceForAlias,
    /// Wait for identity/envelope key registration or chain/relayer availability before retrying (`"wait_for_key_registration_or_chain_availability"`, wire code `7`).
    WaitForKeyRegistrationOrChainAvailability,
    /// Confirm priced entitlement acquisition explicitly rather than emitting automatic transactions (`"confirm_priced_entitlement_explicitly"`, wire code `8`).
    ConfirmPricedEntitlementExplicitly,
    /// Refetch the deployment matching the granted parameter set to satisfy `SET_MATCH` (`"refetch_matching_parameter_set_deployment"`, wire code `9`).
    RefetchMatchingParameterSetDeployment,
    /// Respect configured bandwidth, metered, battery, quota, or consent limits and retry prefetch later (`"respect_prefetch_limits_and_retry_later"`, wire code `10`).
    RespectPrefetchLimitsAndRetryLater,
    /// Restore unready endpoint health or explicitly switch operating mode (`"restore_endpoint_health_or_switch_mode"`, wire code `11`).
    RestoreEndpointHealthOrSwitchMode,
    /// Reconcile the lease-fenced resolution effect status before retrying (`"reconcile_lease_fenced_resolution_effect"`, wire code `12`).
    ReconcileLeaseFencedResolutionEffect,
    /// Inspect structured concrete member diagnostics and escalate to operations (`"inspect_member_diagnostics_and_escalate"`, wire code `13`).
    InspectMemberDiagnosticsAndEscalate,
}

/// Two-arm boundary admission return type for [`ResolutionRecoveryAction`].
pub type ResolutionRecoveryActionAdmissionReturn =
    Result<ResolutionRecoveryAction, ResolutionStageErrorValidationError>;

/// Closed discriminant classifying every [`ResolutionStageRefusalDetail`] variant without carrying heap-owned refusal payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionStageRefusalDetailKind {
    /// Receipt form mismatch on an input slot (`"receipt_form_refusal"`, wire code `1`).
    ReceiptFormRefusal,
    /// Unselected family member identifier (`"unselected_identifier"`, wire code `2`).
    UnselectedIdentifier,
    /// Replayed settled-failure outcome record (`"replayed_failure"`, wire code `3`).
    ReplayedFailure,
    /// Live idempotency lease conflict (`"live_lease_conflict"`, wire code `4`).
    LiveLeaseConflict,
    /// Idempotency key payload mismatch (`"key_payload_mismatch"`, wire code `5`).
    KeyPayloadMismatch,
    /// Already-claimed single-use output (`"already_claimed_single_use_output"`, wire code `6`).
    AlreadyClaimedSingleUseOutput,
    /// Cross-slot security invariant violation (`"cross_slot_relation_violation"`, wire code `7`).
    CrossSlotRelationViolation,
    /// All mode-admitted resolution sources exhausted (`"all_sources_exhausted"`, wire code `8`).
    AllSourcesExhausted,
    /// Strict source-precedence order violation (`"source_order_violation"`, wire code `9`).
    SourceOrderViolation,
    /// Plaintext CAS isolation violation (`"plaintext_cas_isolation_violation"`, wire code `10`).
    PlaintextCasIsolationViolation,
    /// Plaintext `CtMerkle512Root` integrity mismatch (`"plaintext_integrity_mismatch"`, wire code `11`).
    PlaintextIntegrityMismatch,
    /// Ciphertext serve attempted without authenticated decryption authorization (`"ciphertext_authorization_required"`, wire code `12`).
    CiphertextAuthorizationRequired,
    /// Upstream ingest serve blocked by background work (`"upstream_serve_blocked_by_background_work"`, wire code `13`).
    UpstreamServeBlockedByBackgroundWork,
    /// Competing outage alias roots left unresolved without client integrity evidence (`"competing_alias_roots_unresolved"`, wire code `14`).
    CompetingAliasRootsUnresolved,
    /// Grant-request batch asset refused or excluded (`"grant_request_asset_refused"`, wire code `15`).
    GrantRequestAssetRefused,
    /// Dead deployment root detected (`"dead_deployment_root_detected"`, wire code `16`).
    DeadDeploymentRootDetected,
    /// Background prefetch deferred by an active constraint (`"prefetch_deferred_by_constraint"`, wire code `17`).
    PrefetchDeferredByConstraint,
    /// Held deployment parameter set mismatched granted parameter set (`"set_match_deployment_mismatch"`, wire code `18`).
    SetMatchDeploymentMismatch,
    /// Asset independence evaluation incomplete with typed pending reason (`"independence_evaluation_incomplete"`, wire code `19`).
    IndependenceEvaluationIncomplete,
    /// Active readiness health probe component unready (`"health_probe_component_unready"`, wire code `20`).
    HealthProbeComponentUnready,
    /// Default-hedged-only operation attempted under `SI-20` `CacheOnly` mode (`"cache_only_mode_violation"`, wire code `21`).
    CacheOnlyModeViolation,
}

/// Two-arm boundary admission return type for [`ResolutionStageRefusalDetailKind`].
pub type ResolutionStageRefusalDetailKindAdmissionReturn =
    Result<ResolutionStageRefusalDetailKind, ResolutionStageErrorValidationError>;

/// Closed narrowed ciphertext source stage making non-ciphertext stages unrepresentable in `PR-07` decryption-authorization refusals.
///
/// # Examples
///
/// ```
/// // Covers: PR-07, PR-10, PR-12, SI-20, BRANCH-CIPHERTEXT-SOURCE-WIDEN, BRANCH-CIPHERTEXT-SOURCE-NARROW-CIPHERTEXT, BRANCH-CIPHERTEXT-SOURCE-REFUSE-PLAINTEXT-OR-INGEST, BRANCH-DEFAULT-HEDGED-OP-NARROW-DISALLOWED, BRANCH-GRANT-REFUSAL-NARROW-NON-EMITTING, BRANCH-UNREADY-PROBE-NARROW-UNREADY
/// // Contract: CiphertextSourceStage, DefaultHedgedOnlyOperation, GrantRequestRefusalReason, and UnreadyHealthProbeStatus narrow failure/disallowed declaration outcomes and refuse non-failure or cache-only-admitted states.
/// // Arrange: ciphertext and plaintext source stages, a cache-only-disallowed operation, a non-emitting grant disposition, and an unready probe status.
/// // Act: narrow each value and widen the narrowed ciphertext source stage back to ResolutionSourceStage.
/// // Assert: valid failure/disallowed states narrow cleanly, ciphertext stage widens back identically, and LocalPlaintextCas is refused with NonCiphertextSourceStage.
/// use resolution_stage_port::declaration::{
///     ActiveHealthProbeStatus, GrantRequestAssetDisposition, ResolutionSourceStage,
///     ResolutionStageOperationKind,
/// };
/// use resolution_stage_port::error::{
///     CiphertextSourceStage, DefaultHedgedOnlyOperation, GrantRequestRefusalReason,
///     ResolutionStageErrorValidationError, UnreadyHealthProbeStatus,
/// };
///
/// // Arrange
/// let ct_stage = ResolutionSourceStage::SwarmCiphertextHeldCredential;
/// let pt_stage = ResolutionSourceStage::LocalPlaintextCas;
/// let op = ResolutionStageOperationKind::EnqueueGrantRequestBatch;
/// let grant_disp = GrantRequestAssetDisposition::PricedNoticeOnlyNoTransaction;
/// let probe = ActiveHealthProbeStatus::NotReadyProbeDeadlineExceeded;
///
/// // Act
/// let narrowed_ct = CiphertextSourceStage::try_from_source_stage(ct_stage)?;
/// let widened_ct = narrowed_ct.into_source_stage();
/// let refused_pt = CiphertextSourceStage::try_from_source_stage(pt_stage);
/// let narrowed_op = DefaultHedgedOnlyOperation::try_from_operation_kind(op)?;
/// let narrowed_grant = GrantRequestRefusalReason::try_from_asset_disposition(grant_disp)?;
/// let narrowed_probe = UnreadyHealthProbeStatus::try_from_probe_status(probe)?;
///
/// // Assert
/// assert_eq!(narrowed_ct, CiphertextSourceStage::SwarmCiphertextHeldCredential);
/// assert_eq!(widened_ct, ct_stage);
/// assert_eq!(
///     refused_pt,
///     Err(ResolutionStageErrorValidationError::NonCiphertextSourceStage { stage: pt_stage })
/// );
/// assert_eq!(narrowed_op, DefaultHedgedOnlyOperation::EnqueueGrantRequestBatch);
/// assert_eq!(narrowed_grant, GrantRequestRefusalReason::PricedNoticeOnlyNoTransaction);
/// assert_eq!(narrowed_probe, UnreadyHealthProbeStatus::ProbeDeadlineExceeded);
/// Ok::<(), ResolutionStageErrorValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CiphertextSourceStage {
    /// Local ciphertext decrypted with a held credential (`"local_ciphertext_held_credential"`, wire code `1`).
    LocalCiphertextHeldCredential,
    /// Swarm ciphertext fetched and decrypted with a held credential (`"swarm_ciphertext_held_credential"`, wire code `2`).
    SwarmCiphertextHeldCredential,
    /// Bounded-wait swarm ciphertext decryption after grant settlement during ingest outage (`"swarm_ciphertext_bounded_wait_grant"`, wire code `3`).
    SwarmCiphertextBoundedWaitGrant,
}

/// Two-arm boundary admission return type for [`CiphertextSourceStage`].
pub type CiphertextSourceStageAdmissionReturn =
    Result<CiphertextSourceStage, ResolutionStageErrorValidationError>;

/// Two-arm narrowing return type for [`CiphertextSourceStage::try_from_source_stage`].
pub type CiphertextSourceStageReturn =
    Result<CiphertextSourceStage, ResolutionStageErrorValidationError>;

/// Closed narrowed default-hedged-only operation making cache-only-admitted operations unrepresentable in `SI-20` forbidden-operation refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DefaultHedgedOnlyOperation {
    /// Zero-metadata-store outage packument synthesis (`"synthesize_outage_packument"`, wire code `1`).
    SynthesizeOutagePackument,
    /// Batched `LC-12`/`PR-10` sponsored grant-request enqueue (`"enqueue_grant_request_batch"`, wire code `2`).
    EnqueueGrantRequestBatch,
    /// Low-priority `PR-11` `SET_MATCH` ciphertext and sidecar background prefetch (`"prefetch_set_match"`, wire code `3`).
    PrefetchSetMatch,
}

/// Two-arm boundary admission return type for [`DefaultHedgedOnlyOperation`].
pub type DefaultHedgedOnlyOperationAdmissionReturn =
    Result<DefaultHedgedOnlyOperation, ResolutionStageErrorValidationError>;

/// Two-arm narrowing return type for [`DefaultHedgedOnlyOperation::try_from_operation_kind`].
pub type DefaultHedgedOnlyOperationReturn =
    Result<DefaultHedgedOnlyOperation, ResolutionStageErrorValidationError>;

/// Closed narrowed non-emitting grant-request refusal reason making `EligibleBatchedFree` unrepresentable in `PR-10` grant-request refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GrantRequestRefusalReason {
    /// Deferred locally behind identity key and envelope-key PoP registration (`"queued_behind_key_registration"`, wire code `1`).
    QueuedBehindKeyRegistration,
    /// Deferred locally while chain or relayer infrastructure is unavailable (`"queued_infrastructure_unavailable"`, wire code `2`).
    QueuedInfrastructureUnavailable,
    /// Skipped because an authorized credential is already held (`"skipped_already_held"`, wire code `3`).
    SkippedAlreadyHeld,
    /// Skipped because the asset is absent from the ledger (`"skipped_absent_from_ledger"`, wire code `4`).
    SkippedAbsentFromLedger,
    /// Withdrawn because the deployment root is marked `DEPLOYMENT_DEAD` (`"withdrawn_dead_deployment_root"`, wire code `5`).
    WithdrawnDeadDeploymentRoot,
    /// Routed to explicit publisher policy handling (`"routed_explicit_publisher_policy"`, wire code `6`).
    RoutedExplicitPublisherPolicy,
    /// Priced asset surfaced as notice only with zero automatic transaction (`"priced_notice_only_no_transaction"`, wire code `7`).
    PricedNoticeOnlyNoTransaction,
}

/// Two-arm boundary admission return type for [`GrantRequestRefusalReason`].
pub type GrantRequestRefusalReasonAdmissionReturn =
    Result<GrantRequestRefusalReason, ResolutionStageErrorValidationError>;

/// Two-arm narrowing return type for [`GrantRequestRefusalReason::try_from_asset_disposition`].
pub type GrantRequestRefusalReasonReturn =
    Result<GrantRequestRefusalReason, ResolutionStageErrorValidationError>;

/// Closed narrowed unready active health probe status making `ReadyActiveProbePassed` unrepresentable in component-unready refusals (`PR-12`, `SI-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnreadyHealthProbeStatus {
    /// Probed endpoint failed active functional check (`"endpoint_nonfunctional"`, wire code `1`).
    EndpointNonfunctional,
    /// Active probe exceeded configured deadline (`"probe_deadline_exceeded"`, wire code `2`).
    ProbeDeadlineExceeded,
    /// Component probe intentionally skipped under `PCN-CACHE-ONLY-MODE` (`"skipped_cache_only_bypass"`, wire code `3`).
    SkippedCacheOnlyBypass,
}

/// Two-arm boundary admission return type for [`UnreadyHealthProbeStatus`].
pub type UnreadyHealthProbeStatusAdmissionReturn =
    Result<UnreadyHealthProbeStatus, ResolutionStageErrorValidationError>;

/// Two-arm narrowing return type for [`UnreadyHealthProbeStatus::try_from_probe_status`].
pub type UnreadyHealthProbeStatusReturn =
    Result<UnreadyHealthProbeStatus, ResolutionStageErrorValidationError>;
