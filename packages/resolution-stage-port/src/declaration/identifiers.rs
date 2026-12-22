//! Closed identifier `ALL` slices, boundary spelling/wire-code admissions, and policy projections.

use super::interface::{
    ActiveHealthProbeStatus, ActiveHealthProbeStatusAdmissionReturn, AssetIndependenceState,
    AssetIndependenceStateAdmissionReturn, DurableGrantRequestState,
    DurableGrantRequestStateAdmissionReturn, GrantRequestAssetDisposition,
    GrantRequestAssetDispositionAdmissionReturn, HealthProbeComponent,
    HealthProbeComponentAdmissionReturn, IndependencePendingReason,
    IndependencePendingReasonAdmissionReturn, OutageAliasEvidenceKind,
    OutageAliasEvidenceKindAdmissionReturn, PrefetchDeferralConstraint,
    PrefetchDeferralConstraintAdmissionReturn, ResolutionCrashRepetitionPolicy,
    ResolutionCrashRepetitionPolicyAdmissionReturn, ResolutionCrossSlotRelation,
    ResolutionCrossSlotRelationAdmissionReturn, ResolutionInnerFamilySlot,
    ResolutionInnerFamilySlotAdmissionReturn, ResolutionOperatingMode,
    ResolutionOperatingModeAdmissionReturn, ResolutionPathReason,
    ResolutionPathReasonAdmissionReturn, ResolutionSourceStage,
    ResolutionSourceStageAdmissionReturn, ResolutionStageDeclarationDomain,
    ResolutionStageDeclarationDomainAdmissionReturn, ResolutionStageFinalityMode,
    ResolutionStageFinalityModeAdmissionReturn, ResolutionStageIdentifier,
    ResolutionStageIdentifierAdmissionReturn, ResolutionStageInputSlot,
    ResolutionStageInputSlotAdmissionReturn, ResolutionStageOperationKind,
    ResolutionStageOperationKindAdmissionReturn, SetMatchStatus, SetMatchStatusAdmissionReturn,
};
use super::interface_outputs_and_error::ResolutionStageDeclarationError;

macro_rules! impl_closed_identifier {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $count:expr,
        [ $( ($variant:ident, $name:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// All closed variants in strictly ascending `Ord` and nonzero `wire_code` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Returns the canonical lowercase snake-case spelling for this closed variant.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Returns the distinct nonzero wire code for this closed variant (`0_u8` reserved).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Admits a boundary spelling into the closed identifier or fails closed with a typed domain error.
            pub fn try_from_name(name: &str) -> $ret {
                for variant in Self::ALL {
                    if variant.name() == name {
                        return Ok(variant);
                    }
                }
                Err(ResolutionStageDeclarationError::UnknownIdentifierName {
                    domain: $domain,
                    unrecognized_name: name.to_owned(),
                })
            }

            /// Admits a nonzero boundary wire code into the closed identifier or fails closed with a typed domain error.
            pub const fn try_from_wire_code(wire_code: u8) -> $ret {
                match wire_code {
                    $( $code => Ok(Self::$variant), )+
                    other => Err(ResolutionStageDeclarationError::UnknownWireCode {
                        domain: $domain,
                        wire_code: other,
                    }),
                }
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = ResolutionStageDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = ResolutionStageDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_closed_identifier!(
    ResolutionStageDeclarationDomain,
    ResolutionStageDeclarationDomainAdmissionReturn,
    ResolutionStageDeclarationDomain::Domain,
    22,
    [
        (Domain, "domain", 1_u8),
        (Member, "member", 2_u8),
        (OperatingMode, "operating_mode", 3_u8),
        (Operation, "operation", 4_u8),
        (SourceStage, "source_stage", 5_u8),
        (PathReason, "path_reason", 6_u8),
        (FinalityMode, "finality_mode", 7_u8),
        (CrashRepetition, "crash_repetition", 8_u8),
        (InnerFamilySlot, "inner_family_slot", 9_u8),
        (CrossSlotRelation, "cross_slot_relation", 10_u8),
        (GrantDisposition, "grant_disposition", 11_u8),
        (GrantRequestState, "grant_request_state", 12_u8),
        (PrefetchConstraint, "prefetch_constraint", 13_u8),
        (SetMatchStatus, "set_match_status", 14_u8),
        (IndependenceState, "independence_state", 15_u8),
        (PendingReason, "pending_reason", 16_u8),
        (OutageEvidence, "outage_evidence", 17_u8),
        (HealthComponent, "health_component", 18_u8),
        (ProbeStatus, "probe_status", 19_u8),
        (InputSlot, "input_slot", 20_u8),
        (InputForm, "input_form", 21_u8),
        (OutputForm, "output_form", 22_u8),
    ]
);

impl_closed_identifier!(
    ResolutionStageIdentifier,
    ResolutionStageIdentifierAdmissionReturn,
    ResolutionStageDeclarationDomain::Member,
    1,
    [(HedgedResolution, "hedged_resolution", 1_u8)]
);

impl_closed_identifier!(
    ResolutionOperatingMode,
    ResolutionOperatingModeAdmissionReturn,
    ResolutionStageDeclarationDomain::OperatingMode,
    2,
    [
        (DefaultHedged, "default_hedged", 1_u8),
        (CacheOnly, "cache_only", 2_u8),
    ]
);

impl_closed_identifier!(
    ResolutionStageOperationKind,
    ResolutionStageOperationKindAdmissionReturn,
    ResolutionStageDeclarationDomain::Operation,
    5,
    [
        (ResolvePackage, "resolve_package", 1_u8),
        (
            SynthesizeOutagePackument,
            "synthesize_outage_packument",
            2_u8
        ),
        (
            EnqueueGrantRequestBatch,
            "enqueue_grant_request_batch",
            3_u8
        ),
        (PrefetchSetMatch, "prefetch_set_match", 4_u8),
        (
            EvaluateIndependenceHealth,
            "evaluate_independence_health",
            5_u8
        ),
    ]
);

impl_closed_identifier!(
    ResolutionSourceStage,
    ResolutionSourceStageAdmissionReturn,
    ResolutionStageDeclarationDomain::SourceStage,
    5,
    [
        (LocalPlaintextCas, "local_plaintext_cas", 1_u8),
        (
            LocalCiphertextHeldCredential,
            "local_ciphertext_held_credential",
            2_u8
        ),
        (
            SwarmCiphertextHeldCredential,
            "swarm_ciphertext_held_credential",
            3_u8
        ),
        (IngestSource, "ingest_source", 4_u8),
        (
            SwarmCiphertextBoundedWaitGrant,
            "swarm_ciphertext_bounded_wait_grant",
            5_u8
        ),
    ]
);

impl_closed_identifier!(
    ResolutionPathReason,
    ResolutionPathReasonAdmissionReturn,
    ResolutionStageDeclarationDomain::PathReason,
    9,
    [
        (PlaintextCasHit, "plaintext_cas_hit", 1_u8),
        (
            CacheOnlyUpstreamFallback,
            "cache_only_upstream_fallback",
            2_u8
        ),
        (
            LocalCiphertextAuthorized,
            "local_ciphertext_authorized",
            3_u8
        ),
        (
            SwarmCiphertextAuthorized,
            "swarm_ciphertext_authorized",
            4_u8
        ),
        (IngestWonHedgeRace, "ingest_won_hedge_race", 5_u8),
        (IngestServedUnheldAsset, "ingest_served_unheld_asset", 6_u8),
        (IngestServedAbsentAsset, "ingest_served_absent_asset", 7_u8),
        (
            IngestServedAfterDeadDeploymentRoot,
            "ingest_served_after_dead_deployment_root",
            8_u8
        ),
        (
            BoundedWaitGrantFulfilledDuringOutage,
            "bounded_wait_grant_fulfilled_during_outage",
            9_u8
        ),
    ]
);

impl_closed_identifier!(
    ResolutionStageFinalityMode,
    ResolutionStageFinalityModeAdmissionReturn,
    ResolutionStageDeclarationDomain::FinalityMode,
    2,
    [
        (Compensable, "compensable", 1_u8),
        (Resumable, "resumable", 2_u8),
    ]
);

impl_closed_identifier!(
    ResolutionCrashRepetitionPolicy,
    ResolutionCrashRepetitionPolicyAdmissionReturn,
    ResolutionStageDeclarationDomain::CrashRepetition,
    2,
    [
        (PureRetryableProbe, "pure_retryable_probe", 1_u8),
        (
            LeaseFencedReconcileOnLapse,
            "lease_fenced_reconcile_on_lapse",
            2_u8
        ),
    ]
);

impl_closed_identifier!(
    ResolutionInnerFamilySlot,
    ResolutionInnerFamilySlotAdmissionReturn,
    ResolutionStageDeclarationDomain::InnerFamilySlot,
    12,
    [
        (Cas, "cas", 1_u8),
        (Ingest, "ingest", 2_u8),
        (ConsumptionStage, "consumption_stage", 3_u8),
        (Chain, "chain", 4_u8),
        (Submission, "submission", 5_u8),
        (Transport, "transport", 6_u8),
        (Discovery, "discovery", 7_u8),
        (SeedHost, "seed_host", 8_u8),
        (Custody, "custody", 9_u8),
        (Storage, "storage", 10_u8),
        (Clock, "clock", 11_u8),
        (IdempotencyStore, "idempotency_store", 12_u8),
    ]
);

impl_closed_identifier!(
    ResolutionCrossSlotRelation,
    ResolutionCrossSlotRelationAdmissionReturn,
    ResolutionStageDeclarationDomain::CrossSlotRelation,
    10,
    [
        (
            CacheOnlyZeroRemoteTraffic,
            "cache_only_zero_remote_traffic",
            1_u8
        ),
        (
            StrictFiveStageSourceOrder,
            "strict_five_stage_source_order",
            2_u8
        ),
        (
            UniversalCtMerkle512AssetRoot,
            "universal_ct_merkle_512_asset_root",
            3_u8
        ),
        (
            CiphertextRequiresAuthenticatedDecryption,
            "ciphertext_requires_authenticated_decryption",
            4_u8
        ),
        (
            OpenGrantRequestConfersZeroAuthorization,
            "open_grant_request_confers_zero_authorization",
            5_u8
        ),
        (
            PrincipalAndSignedIntentFormMatch,
            "principal_and_signed_intent_form_match",
            6_u8
        ),
        (
            CompatibilityStatementSuiteAlignment,
            "compatibility_statement_suite_alignment",
            7_u8
        ),
        (
            SetMatchGrantedParameterSetAlignment,
            "set_match_granted_parameter_set_alignment",
            8_u8
        ),
        (
            ActiveEndToEndHealthProbeRequired,
            "active_end_to_end_health_probe_required",
            9_u8
        ),
        (
            CompensableFinalityWhenRefusalFollowsEffect,
            "compensable_finality_when_refusal_follows_effect",
            10_u8
        ),
    ]
);

impl_closed_identifier!(
    GrantRequestAssetDisposition,
    GrantRequestAssetDispositionAdmissionReturn,
    ResolutionStageDeclarationDomain::GrantDisposition,
    8,
    [
        (EligibleBatchedFree, "eligible_batched_free", 1_u8),
        (
            QueuedBehindKeyRegistration,
            "queued_behind_key_registration",
            2_u8
        ),
        (
            QueuedInfrastructureUnavailable,
            "queued_infrastructure_unavailable",
            3_u8
        ),
        (SkippedAlreadyHeld, "skipped_already_held", 4_u8),
        (SkippedAbsentFromLedger, "skipped_absent_from_ledger", 5_u8),
        (
            WithdrawnDeadDeploymentRoot,
            "withdrawn_dead_deployment_root",
            6_u8
        ),
        (
            RoutedExplicitPublisherPolicy,
            "routed_explicit_publisher_policy",
            7_u8
        ),
        (
            PricedNoticeOnlyNoTransaction,
            "priced_notice_only_no_transaction",
            8_u8
        ),
    ]
);

impl_closed_identifier!(
    DurableGrantRequestState,
    DurableGrantRequestStateAdmissionReturn,
    ResolutionStageDeclarationDomain::GrantRequestState,
    5,
    [
        (Queued, "queued", 1_u8),
        (Open, "open", 2_u8),
        (FulfilledSettled, "fulfilled_settled", 3_u8),
        (WithdrawnByRequester, "withdrawn_by_requester", 4_u8),
        (PolicyRefused, "policy_refused", 5_u8),
    ]
);

impl_closed_identifier!(
    PrefetchDeferralConstraint,
    PrefetchDeferralConstraintAdmissionReturn,
    ResolutionStageDeclarationDomain::PrefetchConstraint,
    6,
    [
        (BandwidthLimit, "bandwidth_limit", 1_u8),
        (MeteredNetwork, "metered_network", 2_u8),
        (BatteryPower, "battery_power", 3_u8),
        (CiphertextStoreQuota, "ciphertext_store_quota", 4_u8),
        (ConsentDisabled, "consent_disabled", 5_u8),
        (CacheOnlyBypass, "cache_only_bypass", 6_u8),
    ]
);

impl_closed_identifier!(
    SetMatchStatus,
    SetMatchStatusAdmissionReturn,
    ResolutionStageDeclarationDomain::SetMatchStatus,
    4,
    [
        (PendingGrant, "pending_grant", 1_u8),
        (MatchedHeldDeployment, "matched_held_deployment", 2_u8),
        (MismatchRefetchRequired, "mismatch_refetch_required", 3_u8),
        (
            RefetchedMatchingDeployment,
            "refetched_matching_deployment",
            4_u8
        ),
    ]
);

impl_closed_identifier!(
    AssetIndependenceState,
    AssetIndependenceStateAdmissionReturn,
    ResolutionStageDeclarationDomain::IndependenceState,
    3,
    [
        (Independent, "independent", 1_u8),
        (Pending, "pending", 2_u8),
        (CacheOnlyNotApplicable, "cache_only_not_applicable", 3_u8),
    ]
);

impl_closed_identifier!(
    IndependencePendingReason,
    IndependencePendingReasonAdmissionReturn,
    ResolutionStageDeclarationDomain::PendingReason,
    15,
    [
        (NoHolder, "no_holder", 1_u8),
        (Quota, "quota", 2_u8),
        (Metered, "metered", 3_u8),
        (Battery, "battery", 4_u8),
        (Budget, "budget", 5_u8),
        (Policy, "policy", 6_u8),
        (ChainUnavailable, "chain_unavailable", 7_u8),
        (RelayerUnavailable, "relayer_unavailable", 8_u8),
        (KeyRegistrationPending, "key_registration_pending", 9_u8),
        (PricedNoticeOnly, "priced_notice_only", 10_u8),
        (DeploymentDead, "deployment_dead", 11_u8),
        (SetMatchRefetchPending, "set_match_refetch_pending", 12_u8),
        (PlaintextNotCached, "plaintext_not_cached", 13_u8),
        (CiphertextNotPrefetched, "ciphertext_not_prefetched", 14_u8),
        (CredentialNotLoaded, "credential_not_loaded", 15_u8),
    ]
);

impl_closed_identifier!(
    OutageAliasEvidenceKind,
    OutageAliasEvidenceKindAdmissionReturn,
    ResolutionStageDeclarationDomain::OutageEvidence,
    3,
    [
        (
            SignedStatementMatchingIntegrity,
            "signed_statement_matching_integrity",
            1_u8
        ),
        (
            DecryptedTarballIntegrityMatch,
            "decrypted_tarball_integrity_match",
            2_u8
        ),
        (
            CompetingRootsNoClientEvidence,
            "competing_roots_no_client_evidence",
            3_u8
        ),
    ]
);

impl_closed_identifier!(
    HealthProbeComponent,
    HealthProbeComponentAdmissionReturn,
    ResolutionStageDeclarationDomain::HealthComponent,
    7,
    [
        (PlaintextCas, "plaintext_cas", 1_u8),
        (IngestEndpoint, "ingest_endpoint", 2_u8),
        (LedgerQuorum, "ledger_quorum", 3_u8),
        (SwarmTransport, "swarm_transport", 4_u8),
        (SeedHost, "seed_host", 5_u8),
        (KeyCustody, "key_custody", 6_u8),
        (IdempotencyStore, "idempotency_store", 7_u8),
    ]
);

impl_closed_identifier!(
    ActiveHealthProbeStatus,
    ActiveHealthProbeStatusAdmissionReturn,
    ResolutionStageDeclarationDomain::ProbeStatus,
    4,
    [
        (ReadyActiveProbePassed, "ready_active_probe_passed", 1_u8),
        (
            NotReadyEndpointNonfunctional,
            "not_ready_endpoint_nonfunctional",
            2_u8
        ),
        (
            NotReadyProbeDeadlineExceeded,
            "not_ready_probe_deadline_exceeded",
            3_u8
        ),
        (SkippedCacheOnlyBypass, "skipped_cache_only_bypass", 4_u8),
    ]
);

impl_closed_identifier!(
    ResolutionStageInputSlot,
    ResolutionStageInputSlotAdmissionReturn,
    ResolutionStageDeclarationDomain::InputSlot,
    5,
    [
        (PackageRequest, "package_request", 1_u8),
        (OutageAliasQuery, "outage_alias_query", 2_u8),
        (GrantRequestBatch, "grant_request_batch", 3_u8),
        (SetMatchPrefetch, "set_match_prefetch", 4_u8),
        (HealthProbeQuery, "health_probe_query", 5_u8),
    ]
);
