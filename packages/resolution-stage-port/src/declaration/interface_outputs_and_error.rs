//! Validated stage outputs, closed output sum, and uniquely owned declaration validation error.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest, PrincipalId};
use protocol_products::merkle_commitment::CtMerkle512Root;

use super::interface::{
    ActiveHealthProbeStatus, AssetIndependenceState, DurableGrantRequestState,
    HealthProbeComponent, IndependencePendingReason, OutageAliasEvidenceKind,
    PrefetchDeferralConstraint, ResolutionOperatingMode, ResolutionPathReason,
    ResolutionSourceStage, ResolutionStageDeclarationDomain, ResolutionStageOperationKind,
    SetMatchStatus,
};
use super::interface_forms_and_policies::ResolutionStageOutputForm;

/// Constructor parameters for [`ResolvedPackageOutput::try_new`] (`PR-03`, `PR-06`–`PR-08`, `SI-20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedPackageOutputConstructorParams {
    /// Declared output form descriptor (`ResolvedPackageCacheOnly` or `ResolvedPackageHedged`).
    pub output_form: ResolutionStageOutputForm,
    /// Universal plaintext `CtMerkle512Root` committed or served.
    pub asset_root: CtMerkle512Root,
    /// Resolution source stage that fulfilled the package.
    pub chosen_stage: ResolutionSourceStage,
    /// Typed reason explaining why `chosen_stage` fulfilled the request.
    pub path_reason: ResolutionPathReason,
    /// Whether verified bytes were served without blocking on background bootstrap, request, prefetch, or pickup.
    pub served_without_blocking_background: bool,
    /// Whether decryption authorization was required and verified (`false` on plaintext CAS, `true` on ciphertext stages).
    pub decryption_authorized: bool,
    /// Optional deployment identifier marked dead during resolution (`None` required in cache-only mode).
    pub marked_deployment_dead: Option<DeploymentId>,
    /// Whether a background grant request was queued (`false` required in cache-only mode).
    pub background_grant_request_queued: bool,
    /// Whether a background prefetch was queued (`false` required in cache-only mode).
    pub background_prefetch_queued: bool,
}

/// Two-arm return type for [`ResolvedPackageOutput::try_new`].
pub type ResolvedPackageOutputTryNewReturn =
    Result<ResolvedPackageOutput, ResolutionStageDeclarationError>;

/// Validated package resolution stage output (`PR-03`, `PR-06`–`PR-08`, `SI-20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedPackageOutput {
    pub(super) output_form: ResolutionStageOutputForm,
    pub(super) asset_root: CtMerkle512Root,
    pub(super) chosen_stage: ResolutionSourceStage,
    pub(super) path_reason: ResolutionPathReason,
    pub(super) served_without_blocking_background: bool,
    pub(super) decryption_authorized: bool,
    pub(super) marked_deployment_dead: Option<DeploymentId>,
    pub(super) background_grant_request_queued: bool,
    pub(super) background_prefetch_queued: bool,
}

/// Constructor parameters for [`SynthesizedOutagePackumentOutput::try_new`] (`PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SynthesizedOutagePackumentOutputConstructorParams {
    /// Declared output form descriptor (`SynthesizedOutagePackument`).
    pub output_form: ResolutionStageOutputForm,
    /// Ordered resolved asset roots synthesized into the outage packument.
    pub resolved_roots: Vec<CtMerkle512Root>,
    /// Client-side alias disambiguation evidence kind.
    pub evidence_kind: OutageAliasEvidenceKind,
    /// Mandatory `PR-09` marker confirming mutable `dist-tags` are best effort during outage.
    pub dist_tags_best_effort: bool,
    /// Ordered competing roots reported when `evidence_kind == CompetingRootsNoClientEvidence` (`<= MAX_COMPETING_ROOTS_REPORTED`).
    pub competing_roots: Vec<CtMerkle512Root>,
}

/// Two-arm return type for [`SynthesizedOutagePackumentOutput::try_new`].
pub type SynthesizedOutagePackumentOutputTryNewReturn =
    Result<SynthesizedOutagePackumentOutput, ResolutionStageDeclarationError>;

/// Validated zero-metadata-store outage packument synthesis output (`PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SynthesizedOutagePackumentOutput {
    pub(super) output_form: ResolutionStageOutputForm,
    pub(super) resolved_roots: Vec<CtMerkle512Root>,
    pub(super) evidence_kind: OutageAliasEvidenceKind,
    pub(super) dist_tags_best_effort: bool,
    pub(super) competing_roots: Vec<CtMerkle512Root>,
}

/// Constructor parameters for [`EnqueuedGrantRequestBatchOutput::try_new`] (`PR-10`, `LC-12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnqueuedGrantRequestBatchOutputConstructorParams {
    /// Declared output form descriptor (`EnqueuedGrantRequestBatch`).
    pub output_form: ResolutionStageOutputForm,
    /// Requester principal identifier.
    pub requester_principal: PrincipalId,
    /// Durable grant-request lifecycle state.
    pub request_state: DurableGrantRequestState,
    /// Ordered set of submitted asset roots (`<= MAX_GRANT_REQUEST_BATCH_SIZE`).
    pub submitted_asset_roots: BTreeSet<CtMerkle512Root>,
    /// Ordered set of asset roots withdrawn due to dead deployment roots.
    pub withdrawn_asset_roots: BTreeSet<CtMerkle512Root>,
    /// Ordered set of priced asset roots surfaced as notice only.
    pub priced_notice_asset_roots: BTreeSet<CtMerkle512Root>,
    /// Ordered set of asset roots routed to explicit publisher policy.
    pub explicit_publisher_routed_roots: BTreeSet<CtMerkle512Root>,
    /// Secret-free single-use commit receipts produced for consumed signed intents.
    pub commit_receipts: Vec<SingleUseCommitReceipt>,
}

/// Two-arm return type for [`EnqueuedGrantRequestBatchOutput::try_new`].
pub type EnqueuedGrantRequestBatchOutputTryNewReturn =
    Result<EnqueuedGrantRequestBatchOutput, ResolutionStageDeclarationError>;

/// Validated batched grant-request enqueue output (`PR-10`, `LC-12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnqueuedGrantRequestBatchOutput {
    pub(super) output_form: ResolutionStageOutputForm,
    pub(super) requester_principal: PrincipalId,
    pub(super) request_state: DurableGrantRequestState,
    pub(super) submitted_asset_roots: BTreeSet<CtMerkle512Root>,
    pub(super) withdrawn_asset_roots: BTreeSet<CtMerkle512Root>,
    pub(super) priced_notice_asset_roots: BTreeSet<CtMerkle512Root>,
    pub(super) explicit_publisher_routed_roots: BTreeSet<CtMerkle512Root>,
    pub(super) commit_receipts: Vec<SingleUseCommitReceipt>,
}

/// Constructor parameters for [`PrefetchedSetMatchOutput::try_new`] (`PR-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefetchedSetMatchOutputConstructorParams {
    /// Declared output form descriptor (`PrefetchedSetMatch`).
    pub output_form: ResolutionStageOutputForm,
    /// Universal plaintext asset root.
    pub asset_root: CtMerkle512Root,
    /// Prefetched deployment identifier.
    pub deployment_id: DeploymentId,
    /// Parameter set digest currently held locally.
    pub held_parameter_set_digest: ParameterSetDigest,
    /// Resulting `SET_MATCH` alignment status.
    pub set_match_status: SetMatchStatus,
    /// Whether ciphertext and sidecar are pinned and blind-seeded.
    pub pinned_and_seeding: bool,
    /// Deferral constraints active during prefetch.
    pub deferred_by: BTreeSet<PrefetchDeferralConstraint>,
}

/// Two-arm return type for [`PrefetchedSetMatchOutput::try_new`].
pub type PrefetchedSetMatchOutputTryNewReturn =
    Result<PrefetchedSetMatchOutput, ResolutionStageDeclarationError>;

/// Validated background `SET_MATCH` prefetch output (`PR-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefetchedSetMatchOutput {
    pub(super) output_form: ResolutionStageOutputForm,
    pub(super) asset_root: CtMerkle512Root,
    pub(super) deployment_id: DeploymentId,
    pub(super) held_parameter_set_digest: ParameterSetDigest,
    pub(super) set_match_status: SetMatchStatus,
    pub(super) pinned_and_seeding: bool,
    pub(super) deferred_by: BTreeSet<PrefetchDeferralConstraint>,
}

/// Constructor parameters for [`AssetIndependenceReport::try_new`] (`PR-12`, `SI-20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetIndependenceReportConstructorParams {
    /// Universal plaintext asset root.
    pub asset_root: CtMerkle512Root,
    /// Whether plaintext content is cached locally in CAS.
    pub plaintext_held: bool,
    /// Whether ciphertext and matching sidecar are held locally.
    pub ciphertext_and_sidecar_held: bool,
    /// Whether an authorized credential is held locally.
    pub credential_held: bool,
    /// Whether held deployment satisfies `SET_MATCH` with the granted parameter set.
    pub set_matched: bool,
    /// Classified independence state.
    pub state: AssetIndependenceState,
    /// Typed pending reasons (`empty` on `Independent` and `CacheOnlyNotApplicable`, non-empty on `Pending`).
    pub pending_reasons: BTreeSet<IndependencePendingReason>,
}

/// Two-arm return type for [`AssetIndependenceReport::try_new`].
pub type AssetIndependenceReportTryNewReturn =
    Result<AssetIndependenceReport, ResolutionStageDeclarationError>;

/// Validated per-asset independence report (`PR-12`, `SI-20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetIndependenceReport {
    pub(super) asset_root: CtMerkle512Root,
    pub(super) plaintext_held: bool,
    pub(super) ciphertext_and_sidecar_held: bool,
    pub(super) credential_held: bool,
    pub(super) set_matched: bool,
    pub(super) state: AssetIndependenceState,
    pub(super) pending_reasons: BTreeSet<IndependencePendingReason>,
}

/// Constructor parameters for [`EvaluatedIndependenceHealthOutput::try_new`] (`PR-12`, `SI-13`, `SI-20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluatedIndependenceHealthOutputConstructorParams {
    /// Declared output form descriptor (`EvaluatedIndependenceHealth`).
    pub output_form: ResolutionStageOutputForm,
    /// Active operating mode evaluated.
    pub operating_mode: ResolutionOperatingMode,
    /// Ordered per-asset independence reports (`<= MAX_PROJECT_INDEPENDENCE_ASSETS`).
    pub asset_reports: Vec<AssetIndependenceReport>,
    /// Project-level independence flag agreeing with `operating_mode` and `asset_reports`.
    pub project_independent: bool,
    /// Non-empty map from probed component to active end-to-end readiness probe status.
    pub component_probes: BTreeMap<HealthProbeComponent, ActiveHealthProbeStatus>,
    /// Overall readiness flag requiring every mode-admitted probed component to report `ReadyActiveProbePassed`.
    pub overall_ready: bool,
}

/// Two-arm return type for [`EvaluatedIndependenceHealthOutput::try_new`].
pub type EvaluatedIndependenceHealthOutputTryNewReturn =
    Result<EvaluatedIndependenceHealthOutput, ResolutionStageDeclarationError>;

/// Validated per-project independence and active readiness evaluation output (`PR-12`, `SI-13`, `SI-20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluatedIndependenceHealthOutput {
    pub(super) output_form: ResolutionStageOutputForm,
    pub(super) operating_mode: ResolutionOperatingMode,
    pub(super) asset_reports: Vec<AssetIndependenceReport>,
    pub(super) project_independent: bool,
    pub(super) component_probes: BTreeMap<HealthProbeComponent, ActiveHealthProbeStatus>,
    pub(super) overall_ready: bool,
}

/// Closed output sum emitted across all five `resolution-stage-port` operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolutionStageOutput {
    /// Package tarball resolution output.
    ResolvedPackage(ResolvedPackageOutput),
    /// Zero-metadata-store outage packument synthesis output.
    SynthesizedOutagePackument(SynthesizedOutagePackumentOutput),
    /// Batched sponsored grant-request enqueue output.
    EnqueuedGrantRequestBatch(EnqueuedGrantRequestBatchOutput),
    /// Background `SET_MATCH` prefetch output.
    PrefetchedSetMatch(PrefetchedSetMatchOutput),
    /// Per-project independence and active readiness evaluation output.
    EvaluatedIndependenceHealth(EvaluatedIndependenceHealthOutput),
}

/// Uniquely owned secret-free typed validation error for `resolution-stage-port::declaration`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolutionStageDeclarationError {
    /// Boundary text spelling matched no declared variant of `domain`.
    UnknownIdentifierName {
        /// Closed declaration domain queried.
        domain: ResolutionStageDeclarationDomain,
        /// Unrecognized boundary spelling text.
        unrecognized_name: String,
    },
    /// Boundary wire code (`0_u8` or out of range) matched no declared variant of `domain`.
    UnknownWireCode {
        /// Closed declaration domain queried.
        domain: ResolutionStageDeclarationDomain,
        /// Unrecognized wire code byte.
        wire_code: u8,
    },
    /// `SI-20` cache-only mode refused enabled grant-request or ciphertext-prefetch consent.
    CacheOnlyConsentViolation,
    /// `SI-20` default mode refused grant-request or prefetch consent without first-run doubling disclosure.
    FirstRunDoublingDisclosureRequired,
    /// Per-source hedge delay fell outside `MIN_HEDGE_DELAY_MILLIS..=MAX_HEDGE_DELAY_MILLIS` (`PR-03`).
    HedgeDelayOutOfBounds {
        /// Rejected hedge delay in milliseconds.
        actual_millis: u64,
        /// Inclusive lower bound in milliseconds.
        min_millis: u64,
        /// Inclusive upper bound in milliseconds.
        max_millis: u64,
    },
    /// Ingest-unavailable grant-wait budget fell outside `MIN_GRANT_WAIT_BUDGET_MILLIS..=MAX_GRANT_WAIT_BUDGET_MILLIS` (`PR-03`).
    GrantWaitBudgetOutOfBounds {
        /// Rejected wait budget in milliseconds.
        actual_millis: u64,
        /// Inclusive lower bound in milliseconds.
        min_millis: u64,
        /// Inclusive upper bound in milliseconds.
        max_millis: u64,
    },
    /// Resolution source sequence did not equal `operating_mode.canonical_source_sequence()` (`PR-03`, `SI-20`).
    InvalidResolutionSourceSequence {
        /// Operating mode whose canonical source sequence was violated.
        operating_mode: ResolutionOperatingMode,
    },
    /// `PR-08` refused blocking upstream serve behind asynchronous background work.
    BlockingUpstreamServeForbidden,
    /// Grant-request batch size fell outside `MIN_GRANT_REQUEST_BATCH_SIZE..=MAX_GRANT_REQUEST_BATCH_SIZE` (`PR-10`, `LC-12`).
    GrantRequestBatchSizeOutOfBounds {
        /// Rejected maximum batch size.
        actual_size: u16,
        /// Inclusive lower bound.
        min_size: u16,
        /// Inclusive upper bound.
        max_size: u16,
    },
    /// `Base` (`eip155`) grant-request batch policy lacked the mandatory `$0.00` guard.
    BaseZeroPriceGuardRequired,
    /// Mandatory `PR-10` grant-request exclusion, notice-only pricing, or key/PoP registration guard was disabled.
    MandatoryGrantExclusionPolicyDisabled,
    /// Background prefetch concurrency fell outside `MIN_PREFETCH_CONCURRENCY..=MAX_PREFETCH_CONCURRENCY` (`PR-11`).
    PrefetchConcurrencyOutOfBounds {
        /// Rejected concurrency limit.
        actual_concurrency: u16,
        /// Inclusive lower bound.
        min_concurrency: u16,
        /// Inclusive upper bound.
        max_concurrency: u16,
    },
    /// Mandatory `PR-11` bandwidth, quota, pin/seed, or `SET_MATCH` refetch safety flag was disabled.
    MandatoryPrefetchSafetyPolicyDisabled,
    /// Active health-probe deadline fell outside `MIN_HEALTH_PROBE_DEADLINE_MILLIS..=MAX_HEALTH_PROBE_DEADLINE_MILLIS` (`SI-13`).
    HealthProbeDeadlineOutOfBounds {
        /// Rejected probe deadline in milliseconds.
        actual_millis: u64,
        /// Inclusive lower bound in milliseconds.
        min_millis: u64,
        /// Inclusive upper bound in milliseconds.
        max_millis: u64,
    },
    /// Active readiness policy or evaluation contained zero probed components (`SI-13`).
    EmptyHealthProbeComponents,
    /// `SI-20` cache-only health probe policy included a remote/chain/swarm component.
    CacheOnlyDisallowsRemoteHealthComponent {
        /// Disallowed remote or chain health probe component.
        component: HealthProbeComponent,
    },
    /// Planned stage operation is not admitted in `operating_mode` (`SI-20`).
    OperationDisallowedInOperatingMode {
        /// Active operating mode.
        operating_mode: ResolutionOperatingMode,
        /// Disallowed stage operation kind.
        operation_kind: ResolutionStageOperationKind,
    },
    /// Plan-parameter sub-policies disagreed with `operating_mode` or lacked required mode-specific policies (`SI-20`).
    OperatingModePolicyPresenceMismatch {
        /// Operating mode whose policy presence invariant failed.
        operating_mode: ResolutionOperatingMode,
    },
    /// Outage packument expansion limit was zero or exceeded `MAX_OUTAGE_PACKUMENT_VERSIONS` (`PR-09`).
    OutagePackumentVersionLimitOutOfBounds {
        /// Rejected outage version limit.
        actual_limit: u16,
        /// Inclusive upper bound.
        max_limit: u16,
    },
    /// Static member declaration omitted all elements of a required closed set.
    EmptyMemberDeclarationSet {
        /// Domain whose set was empty.
        domain: ResolutionStageDeclarationDomain,
    },
    /// Irreversible member capable of post-effect refusal lacked `ResolutionStageFinalityMode::Compensable`.
    CompensableFinalityRequiredForPostEffectRefusal,
    /// Lease-fenced reconcilable operation omitted its required `FencingToken`.
    MissingFencingTokenForReconcilableOperation {
        /// Reconcilable operation missing a fencing token.
        operation_kind: ResolutionStageOperationKind,
    },
    /// Validated output struct received an output form belonging to a different operation kind.
    OutputFormOperationMismatch {
        /// Expected stage operation kind for the output struct.
        expected_operation: ResolutionStageOperationKind,
        /// Actual stage operation kind projected from `output_form`.
        actual_operation: ResolutionStageOperationKind,
    },
    /// `SI-20` cache-only resolved package output carried ciphertext/swarm stage, background queueing, or dead-deployment mark.
    CacheOnlyOutputViolation,
    /// `PR-06` local plaintext CAS hit cannot require decryption authorization.
    PlaintextCasHitCannotRequireDecryption,
    /// `PR-07` ciphertext stage serve requires authenticated decryption authorization.
    CiphertextServeRequiresDecryptionAuthorization {
        /// Ciphertext source stage lacking decryption authorization.
        stage: ResolutionSourceStage,
    },
    /// `PR-09` outage packument output must mark mutable `dist-tags` as best effort.
    DistTagsMustBeBestEffortOnOutage,
    /// `PR-09` competing roots count exceeded `MAX_COMPETING_ROOTS_REPORTED`.
    CompetingRootsCountExceedsMaximum {
        /// Actual reported competing roots count.
        actual_count: usize,
        /// Inclusive maximum competing roots count.
        max_count: usize,
    },
    /// `PR-09` competing roots presence disagreed with `evidence_kind.resolves_unambiguously()`.
    CompetingRootsEvidenceMismatch {
        /// Outage alias evidence kind disagreeing with competing roots emptiness.
        evidence_kind: OutageAliasEvidenceKind,
    },
    /// `PR-10`/`LC-12` submitted grant-request batch count exceeded `MAX_GRANT_REQUEST_BATCH_SIZE`.
    SubmittedGrantBatchCountExceedsMaximum {
        /// Actual submitted asset count.
        actual_count: usize,
        /// Inclusive maximum batch size.
        max_count: usize,
    },
    /// `PR-12` asset independence state disagreed with held artifact flags or pending reasons.
    AssetIndependenceStateMismatch {
        /// Mismatched independence state.
        state: AssetIndependenceState,
    },
    /// `PR-12` project independence report exceeded `MAX_PROJECT_INDEPENDENCE_ASSETS`.
    ProjectAssetCountExceedsMaximum {
        /// Actual project asset report count.
        actual_count: usize,
        /// Inclusive maximum asset report count.
        max_count: usize,
    },
    /// `PR-12` `project_independent` flag disagreed with mode and per-asset independence states.
    ProjectIndependenceFlagMismatch {
        /// Expected project independence flag derived from mode and asset reports.
        expected_independent: bool,
        /// Caller-supplied project independence flag.
        actual_independent: bool,
    },
    /// `SI-13` `overall_ready` flag disagreed with active end-to-end probe results over mode-admitted components.
    ActiveHealthReadinessFlagMismatch {
        /// Expected readiness flag derived from active probe results.
        expected_ready: bool,
        /// Caller-supplied readiness flag.
        actual_ready: bool,
    },
}
