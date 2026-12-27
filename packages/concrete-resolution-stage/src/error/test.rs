//! Unit tests for [`super::HedgedResolutionProtocolRefusal`] disposition, capability, recovery-action, family-detail conversion, and secret-free `Display` contracts.

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingToken,
    build_execution_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, build_deployment_id,
};
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};
use resolution_stage_port::declaration::{
    HealthProbeComponent, IndependencePendingReason, MAX_GRANT_REQUEST_BATCH_SIZE,
    PrefetchDeferralConstraint, ResolutionOperatingMode, ResolutionSourceStage,
};
use resolution_stage_port::error::{
    CiphertextSourceStage, CompetingRootsReportParamsOverrides, DefaultHedgedOnlyOperation,
    GrantRequestRefusalReason, ResolutionFailedCapability, ResolutionRecoveryAction,
    ResolutionStageDisposition, ResolutionStageRefusalDetail,
    SetMatchMismatchReportParamsOverrides, SourceExhaustionReportParamsOverrides,
    UnreadyHealthProbeStatus, build_competing_roots_report, build_set_match_mismatch_report,
    build_source_exhaustion_report,
};

use super::interface::{HedgedResolutionProtocolRefusal, MAX_SINGLE_USE_RECOVERY_BATCH_SIZE};

struct RefusalEvaluation {
    disposition: ResolutionStageDisposition,
    capability: ResolutionFailedCapability,
    recovery: ResolutionRecoveryAction,
    rendered: String,
    detail: ResolutionStageRefusalDetail,
    expected_capability: ResolutionFailedCapability,
    expected_recovery: ResolutionRecoveryAction,
    expected_detail: ResolutionStageRefusalDetail,
    expected_substring: &'static str,
}

fn evaluate_refusal(
    refusal: HedgedResolutionProtocolRefusal,
    expected_capability: ResolutionFailedCapability,
    expected_recovery: ResolutionRecoveryAction,
    expected_detail: ResolutionStageRefusalDetail,
    expected_substring: &'static str,
) -> RefusalEvaluation {
    let disposition = refusal.disposition();
    let capability = refusal.failed_capability();
    let recovery = refusal.recovery_action();
    let rendered = refusal.to_string();
    let detail = refusal.into_family_refusal_detail();
    RefusalEvaluation {
        disposition,
        capability,
        recovery,
        rendered,
        detail,
        expected_capability,
        expected_recovery,
        expected_detail,
        expected_substring,
    }
}

/// Covers: PR-03, PR-10, PR-11, LC-12, SI-13, SI-20, XA-04, BRANCH-PROTOCOL-REFUSAL-DISPOSITION-PRE-EFFECT, BRANCH-PROTOCOL-REFUSAL-CAPABILITY-AND-RECOVERY, BRANCH-PROTOCOL-REFUSAL-INTO-FAMILY-DETAIL, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// Contract: SourceExhausted, HealthProbeUnready, and LeaseFencingConflict classify as PreEffectFailure with exact capability, recovery action, secret-free Display, and ResolutionStageRefusalDetail admitting PreEffectFailure.
/// Arrange: DefaultHedged and CacheOnly SourceExhausted refusals, a HealthProbeUnready refusal, and a LeaseFencingConflict refusal with an active FencingToken.
/// Act: evaluate disposition, failed_capability, recovery_action, Display, and into_family_refusal_detail across all four cases, and inspect MAX_SINGLE_USE_RECOVERY_BATCH_SIZE.
/// Assert: MAX_SINGLE_USE_RECOVERY_BATCH_SIZE equals 256, every variant yields PreEffectFailure, capabilities and recoveries match mode/variant contracts, Display contains canonical names, and every converted detail admits PreEffectFailure.
#[test]
fn protocol_refusal_pre_effect_variants_classify_and_convert() {
    // Arrange
    let hedged_report =
        build_source_exhaustion_report(SourceExhaustionReportParamsOverrides::default());
    let cache_only_report = build_source_exhaustion_report(SourceExhaustionReportParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        last_attempted_stage: Some(ResolutionSourceStage::IngestSource),
        bounded_grant_wait_millis: Some(None),
        request_left_pending: Some(false),
        acquisition_running: Some(false),
        ..Default::default()
    });
    let key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
    );
    let cases = [
        (
            HedgedResolutionProtocolRefusal::SourceExhausted(Box::new(hedged_report)),
            ResolutionFailedCapability::HedgedSourceResolution,
            ResolutionRecoveryAction::KeepRequestPendingAndAwaitAcquisition,
            ResolutionStageRefusalDetail::AllSourcesExhausted {
                report: hedged_report,
            },
            "default_hedged",
        ),
        (
            HedgedResolutionProtocolRefusal::SourceExhausted(Box::new(cache_only_report)),
            ResolutionFailedCapability::HedgedSourceResolution,
            ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode,
            ResolutionStageRefusalDetail::AllSourcesExhausted {
                report: cache_only_report,
            },
            "cache_only",
        ),
        (
            HedgedResolutionProtocolRefusal::HealthProbeUnready {
                component: HealthProbeComponent::LedgerQuorum,
                status: UnreadyHealthProbeStatus::ProbeDeadlineExceeded,
            },
            ResolutionFailedCapability::IndependenceHealthProbe,
            ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode,
            ResolutionStageRefusalDetail::HealthProbeComponentUnready {
                component: HealthProbeComponent::LedgerQuorum,
                status: UnreadyHealthProbeStatus::ProbeDeadlineExceeded,
            },
            "ledger_quorum",
        ),
        (
            HedgedResolutionProtocolRefusal::LeaseFencingConflict {
                idempotency_key: key,
                active_fencing_token: Some(FencingToken::initial()),
            },
            ResolutionFailedCapability::FamilyDispatch,
            ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect,
            ResolutionStageRefusalDetail::LiveLeaseConflict,
            "lease fencing conflict",
        ),
    ];

    // Act
    let batch_ceiling = MAX_SINGLE_USE_RECOVERY_BATCH_SIZE;
    let results: Vec<RefusalEvaluation> = cases
        .into_iter()
        .map(|(refusal, cap, rec, detail, sub)| evaluate_refusal(refusal, cap, rec, detail, sub))
        .collect();

    // Assert
    assert_eq!(batch_ceiling, usize::from(MAX_GRANT_REQUEST_BATCH_SIZE));
    assert_eq!(batch_ceiling, 256_usize);
    for item in results {
        assert_eq!(
            item.disposition,
            ResolutionStageDisposition::PreEffectFailure
        );
        assert_eq!(item.capability, item.expected_capability);
        assert_eq!(item.recovery, item.expected_recovery);
        assert!(item.rendered.contains(item.disposition.name()));
        assert!(item.rendered.contains(item.capability.name()));
        assert!(item.rendered.contains(item.expected_substring));
        assert!(item.detail.admits_disposition(item.disposition));
        assert_eq!(item.detail, item.expected_detail);
    }
} // protocol_refusal_pre_effect_variants_classify_and_convert

/// Covers: PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, SI-20, XA-04, BRANCH-PROTOCOL-REFUSAL-DISPOSITION-VALUE-REFUSAL, BRANCH-PROTOCOL-REFUSAL-CAPABILITY-AND-RECOVERY, BRANCH-PROTOCOL-REFUSAL-INTO-FAMILY-DETAIL, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// Contract: ValueRefusal protocol variants classify as ValueRefusal, map to exact capability and safe recovery action, render secret-free Display text, and convert 1-to-1 into admitted ResolutionStageRefusalDetail variants.
/// Arrange: CompetingAliasRoots, SetMatchMismatch, CiphertextAuthorizationRequired, PlaintextCasIsolationViolation, DeadDeploymentRootDetected, and CacheOnlyModeViolation refusals built via upstream builders.
/// Act: evaluate disposition, failed_capability, recovery_action, Display, and into_family_refusal_detail across all six variants.
/// Assert: every variant yields ValueRefusal, exact capability and recovery action, secret-free Display containing canonical names, and exact ResolutionStageRefusalDetail admitting ValueRefusal.
#[test]
fn protocol_refusal_core_value_refusal_variants_classify_and_convert() {
    // Arrange
    let root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default());
    let deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let competing = build_competing_roots_report(CompetingRootsReportParamsOverrides::default());
    let mismatch =
        build_set_match_mismatch_report(SetMatchMismatchReportParamsOverrides::default());
    let cases = [
        (
            HedgedResolutionProtocolRefusal::CompetingAliasRoots(Box::new(competing.clone())),
            ResolutionFailedCapability::OutagePackumentSynthesis,
            ResolutionRecoveryAction::SupplyClientIntegrityEvidenceForAlias,
            ResolutionStageRefusalDetail::CompetingAliasRootsUnresolved { report: competing },
            "competing alias roots",
        ),
        (
            HedgedResolutionProtocolRefusal::SetMatchMismatch(Box::new(mismatch.clone())),
            ResolutionFailedCapability::SetMatchPrefetch,
            ResolutionRecoveryAction::RefetchMatchingParameterSetDeployment,
            ResolutionStageRefusalDetail::SetMatchDeploymentMismatch { report: mismatch },
            "parameter set mismatched",
        ),
        (
            HedgedResolutionProtocolRefusal::CiphertextAuthorizationRequired {
                asset_root: root,
                source_stage: CiphertextSourceStage::SwarmCiphertextHeldCredential,
            },
            ResolutionFailedCapability::CiphertextAuthorization,
            ResolutionRecoveryAction::CompleteAuthenticatedDecryptionWorkflow,
            ResolutionStageRefusalDetail::CiphertextAuthorizationRequired {
                asset_root: root,
                source_stage: CiphertextSourceStage::SwarmCiphertextHeldCredential,
            },
            "swarm_ciphertext_held_credential",
        ),
        (
            HedgedResolutionProtocolRefusal::PlaintextCasIsolationViolation { asset_root: root },
            ResolutionFailedCapability::PlaintextCasLookup,
            ResolutionRecoveryAction::VerifyPlaintextCasLocally,
            ResolutionStageRefusalDetail::PlaintextCasIsolationViolation { asset_root: root },
            "plaintext CAS isolation",
        ),
        (
            HedgedResolutionProtocolRefusal::DeadDeploymentRootDetected {
                asset_root: root,
                deployment_id: deployment_id.clone(),
            },
            ResolutionFailedCapability::HedgedSourceResolution,
            ResolutionRecoveryAction::ServeVerifiedUpstreamWithoutBlocking,
            ResolutionStageRefusalDetail::DeadDeploymentRootDetected {
                asset_root: root,
                deployment_id,
            },
            "dead deployment root",
        ),
        (
            HedgedResolutionProtocolRefusal::CacheOnlyModeViolation {
                forbidden_operation: DefaultHedgedOnlyOperation::EnqueueGrantRequestBatch,
            },
            ResolutionFailedCapability::CacheOnlyIsolation,
            ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode,
            ResolutionStageRefusalDetail::CacheOnlyModeViolation {
                forbidden_operation: DefaultHedgedOnlyOperation::EnqueueGrantRequestBatch,
            },
            "enqueue_grant_request_batch",
        ),
    ];

    // Act
    let outcomes: Vec<RefusalEvaluation> = cases
        .into_iter()
        .map(|(refusal, cap, rec, detail, sub)| evaluate_refusal(refusal, cap, rec, detail, sub))
        .collect();

    // Assert
    for item in outcomes {
        assert_eq!(item.disposition, ResolutionStageDisposition::ValueRefusal);
        assert_eq!(item.capability, item.expected_capability);
        assert_eq!(item.recovery, item.expected_recovery);
        assert!(item.rendered.contains(item.disposition.name()));
        assert!(item.rendered.contains(item.capability.name()));
        assert!(item.rendered.contains(item.expected_substring));
        assert!(item.detail.admits_disposition(item.disposition));
        assert_eq!(item.detail, item.expected_detail);
    }
} // protocol_refusal_core_value_refusal_variants_classify_and_convert

/// Covers: PR-06, PR-08, PR-10, PR-11, PR-12, LC-12, SI-20, XA-04, BRANCH-PROTOCOL-REFUSAL-DISPOSITION-VALUE-REFUSAL, BRANCH-PROTOCOL-REFUSAL-CAPABILITY-AND-RECOVERY, BRANCH-PROTOCOL-REFUSAL-INTO-FAMILY-DETAIL, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// Contract: PlaintextIntegrityMismatch, GrantRequestAssetRefused, PrefetchDeferred, and IndependenceIncomplete map every closed sub-reason to its exact capability, safe recovery action, Display text, and family refusal detail.
/// Arrange: exhaustive tables covering all ResolutionSourceStage, GrantRequestRefusalReason, PrefetchDeferralConstraint, and IndependencePendingReason variants.
/// Act: inspect disposition, failed_capability, recovery_action, Display, and into_family_refusal_detail for every entry across all four tables.
/// Assert: every entry yields ValueRefusal, exact capability and recovery action, secret-free Display, and matching ResolutionStageRefusalDetail admitting ValueRefusal.
#[test]
fn protocol_refusal_sub_reason_mappings_are_exhaustive_and_exact() {
    // Arrange
    let root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default());
    let integrity_cases = [
        (
            ResolutionSourceStage::LocalPlaintextCas,
            ResolutionFailedCapability::PlaintextCasLookup,
            ResolutionRecoveryAction::VerifyPlaintextCasLocally,
        ),
        (
            ResolutionSourceStage::IngestSource,
            ResolutionFailedCapability::UpstreamIngestServe,
            ResolutionRecoveryAction::ServeVerifiedUpstreamWithoutBlocking,
        ),
        (
            ResolutionSourceStage::LocalCiphertextHeldCredential,
            ResolutionFailedCapability::HedgedSourceResolution,
            ResolutionRecoveryAction::CompleteAuthenticatedDecryptionWorkflow,
        ),
        (
            ResolutionSourceStage::SwarmCiphertextHeldCredential,
            ResolutionFailedCapability::HedgedSourceResolution,
            ResolutionRecoveryAction::CompleteAuthenticatedDecryptionWorkflow,
        ),
        (
            ResolutionSourceStage::SwarmCiphertextBoundedWaitGrant,
            ResolutionFailedCapability::HedgedSourceResolution,
            ResolutionRecoveryAction::CompleteAuthenticatedDecryptionWorkflow,
        ),
    ];
    let grant_cases = [
        (
            GrantRequestRefusalReason::PricedNoticeOnlyNoTransaction,
            ResolutionRecoveryAction::ConfirmPricedEntitlementExplicitly,
        ),
        (
            GrantRequestRefusalReason::QueuedBehindKeyRegistration,
            ResolutionRecoveryAction::WaitForKeyRegistrationOrChainAvailability,
        ),
        (
            GrantRequestRefusalReason::QueuedInfrastructureUnavailable,
            ResolutionRecoveryAction::WaitForKeyRegistrationOrChainAvailability,
        ),
        (
            GrantRequestRefusalReason::SkippedAlreadyHeld,
            ResolutionRecoveryAction::InspectMemberDiagnosticsAndEscalate,
        ),
        (
            GrantRequestRefusalReason::SkippedAbsentFromLedger,
            ResolutionRecoveryAction::InspectMemberDiagnosticsAndEscalate,
        ),
        (
            GrantRequestRefusalReason::WithdrawnDeadDeploymentRoot,
            ResolutionRecoveryAction::InspectMemberDiagnosticsAndEscalate,
        ),
        (
            GrantRequestRefusalReason::RoutedExplicitPublisherPolicy,
            ResolutionRecoveryAction::InspectMemberDiagnosticsAndEscalate,
        ),
    ];
    let prefetch_cases = [
        (
            PrefetchDeferralConstraint::CacheOnlyBypass,
            ResolutionFailedCapability::CacheOnlyIsolation,
            ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode,
        ),
        (
            PrefetchDeferralConstraint::BandwidthLimit,
            ResolutionFailedCapability::SetMatchPrefetch,
            ResolutionRecoveryAction::RespectPrefetchLimitsAndRetryLater,
        ),
        (
            PrefetchDeferralConstraint::MeteredNetwork,
            ResolutionFailedCapability::SetMatchPrefetch,
            ResolutionRecoveryAction::RespectPrefetchLimitsAndRetryLater,
        ),
        (
            PrefetchDeferralConstraint::BatteryPower,
            ResolutionFailedCapability::SetMatchPrefetch,
            ResolutionRecoveryAction::RespectPrefetchLimitsAndRetryLater,
        ),
        (
            PrefetchDeferralConstraint::CiphertextStoreQuota,
            ResolutionFailedCapability::SetMatchPrefetch,
            ResolutionRecoveryAction::RespectPrefetchLimitsAndRetryLater,
        ),
        (
            PrefetchDeferralConstraint::ConsentDisabled,
            ResolutionFailedCapability::SetMatchPrefetch,
            ResolutionRecoveryAction::RespectPrefetchLimitsAndRetryLater,
        ),
    ];
    let independence_cases = [
        (
            IndependencePendingReason::PricedNoticeOnly,
            ResolutionRecoveryAction::ConfirmPricedEntitlementExplicitly,
        ),
        (
            IndependencePendingReason::SetMatchRefetchPending,
            ResolutionRecoveryAction::RefetchMatchingParameterSetDeployment,
        ),
        (
            IndependencePendingReason::ChainUnavailable,
            ResolutionRecoveryAction::WaitForKeyRegistrationOrChainAvailability,
        ),
        (
            IndependencePendingReason::RelayerUnavailable,
            ResolutionRecoveryAction::WaitForKeyRegistrationOrChainAvailability,
        ),
        (
            IndependencePendingReason::KeyRegistrationPending,
            ResolutionRecoveryAction::WaitForKeyRegistrationOrChainAvailability,
        ),
        (
            IndependencePendingReason::NoHolder,
            ResolutionRecoveryAction::RespectPrefetchLimitsAndRetryLater,
        ),
        (
            IndependencePendingReason::Quota,
            ResolutionRecoveryAction::RespectPrefetchLimitsAndRetryLater,
        ),
        (
            IndependencePendingReason::Metered,
            ResolutionRecoveryAction::RespectPrefetchLimitsAndRetryLater,
        ),
        (
            IndependencePendingReason::Battery,
            ResolutionRecoveryAction::RespectPrefetchLimitsAndRetryLater,
        ),
        (
            IndependencePendingReason::Budget,
            ResolutionRecoveryAction::RespectPrefetchLimitsAndRetryLater,
        ),
        (
            IndependencePendingReason::Policy,
            ResolutionRecoveryAction::RespectPrefetchLimitsAndRetryLater,
        ),
        (
            IndependencePendingReason::DeploymentDead,
            ResolutionRecoveryAction::RespectPrefetchLimitsAndRetryLater,
        ),
        (
            IndependencePendingReason::PlaintextNotCached,
            ResolutionRecoveryAction::RespectPrefetchLimitsAndRetryLater,
        ),
        (
            IndependencePendingReason::CiphertextNotPrefetched,
            ResolutionRecoveryAction::RespectPrefetchLimitsAndRetryLater,
        ),
        (
            IndependencePendingReason::CredentialNotLoaded,
            ResolutionRecoveryAction::RespectPrefetchLimitsAndRetryLater,
        ),
    ];

    // Act
    let mut outcomes = Vec::new();
    for (source_stage, cap, rec) in integrity_cases {
        outcomes.push(evaluate_refusal(
            HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                asset_root: root,
                source_stage,
            },
            cap,
            rec,
            ResolutionStageRefusalDetail::PlaintextIntegrityMismatch {
                asset_root: root,
                source_stage,
            },
            source_stage.name(),
        ));
    }
    for (reason, rec) in grant_cases {
        outcomes.push(evaluate_refusal(
            HedgedResolutionProtocolRefusal::GrantRequestAssetRefused {
                asset_root: root,
                reason,
            },
            ResolutionFailedCapability::GrantRequestBatching,
            rec,
            ResolutionStageRefusalDetail::GrantRequestAssetRefused {
                asset_root: root,
                reason,
            },
            reason.name(),
        ));
    }
    for (constraint, cap, rec) in prefetch_cases {
        outcomes.push(evaluate_refusal(
            HedgedResolutionProtocolRefusal::PrefetchDeferred {
                asset_root: root,
                constraint,
            },
            cap,
            rec,
            ResolutionStageRefusalDetail::PrefetchDeferredByConstraint {
                asset_root: root,
                constraint,
            },
            constraint.name(),
        ));
    }
    for (pending_reason, rec) in independence_cases {
        outcomes.push(evaluate_refusal(
            HedgedResolutionProtocolRefusal::IndependenceIncomplete {
                asset_root: root,
                pending_reason,
            },
            ResolutionFailedCapability::IndependenceHealthProbe,
            rec,
            ResolutionStageRefusalDetail::IndependenceEvaluationIncomplete {
                asset_root: root,
                pending_reason,
            },
            pending_reason.name(),
        ));
    }

    // Assert
    for item in outcomes {
        assert_eq!(item.disposition, ResolutionStageDisposition::ValueRefusal);
        assert_eq!(item.capability, item.expected_capability);
        assert_eq!(item.recovery, item.expected_recovery);
        assert!(item.rendered.contains(item.expected_substring));
        assert!(
            item.detail
                .admits_disposition(ResolutionStageDisposition::ValueRefusal)
        );
        assert_eq!(item.detail, item.expected_detail);
    }
} // protocol_refusal_sub_reason_mappings_are_exhaustive_and_exact
