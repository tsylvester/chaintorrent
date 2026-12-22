//! Unit tests proving `ResolutionStageRefusalDetail` kind projection and disposition admissibility across all twenty-one variants for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, build_deployment_id,
};
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH, build_ct_merkle_512_root,
};

use crate::declaration::{
    HealthProbeComponent, IndependencePendingReason, PrefetchDeferralConstraint,
    ResolutionCrossSlotRelation, ResolutionOperatingMode, ResolutionSourceStage,
    ResolutionStageIdentifier, ResolutionStageInputSlot,
};

use super::interface::{
    CiphertextSourceStage, DefaultHedgedOnlyOperation, GrantRequestRefusalReason,
    ResolutionStageDisposition, ResolutionStageRefusalDetail, ResolutionStageRefusalDetailKind,
    UnreadyHealthProbeStatus,
};
use super::mock::{
    CompetingRootsReportParamsOverrides, SetMatchMismatchReportParamsOverrides,
    SourceExhaustionReportParamsOverrides, build_competing_roots_report,
    build_set_match_mismatch_report, build_source_exhaustion_report,
};

/// Covers: PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, SI-20, XA-04, BRANCH-REFUSAL-DETAIL-KIND, BRANCH-REFUSAL-DETAIL-ADMITS-PRE-EFFECT-ONLY, BRANCH-REFUSAL-DETAIL-ADMITS-SETTLED-OR-VALUE-REFUSAL, BRANCH-REFUSAL-DETAIL-ADMITS-LIVE-LEASE-CONFLICT
/// Contract: every `ResolutionStageRefusalDetail` variant projects to its exact `ResolutionStageRefusalDetailKind` and enforces its exact disposition admissibility matrix across all four `ResolutionStageDisposition` variants.
/// Arrange: sample instances of all twenty-one `ResolutionStageRefusalDetail` variants paired with their expected `ResolutionStageRefusalDetailKind` and expected 4-disposition admissibility tuples.
/// Act: evaluate `detail.kind()` and `detail.admits_disposition(disposition)` across all four dispositions for every variant.
/// Assert: all twenty-one variants match their exact kind and exact admissibility matrix.
#[test]
fn refusal_detail_kind_and_disposition_admissibility_cover_all_twenty_one_variants() {
    // Arrange
    let root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x55_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let pre_effect_only = [true, true, false, false];
    let settled_or_value = [true, false, true, false];
    let live_lease = [true, true, false, true];

    let cases = [
        (
            ResolutionStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: ResolutionStageInputSlot::PackageRequest,
            },
            ResolutionStageRefusalDetailKind::ReceiptFormRefusal,
            pre_effect_only,
        ),
        (
            ResolutionStageRefusalDetail::UnselectedIdentifier {
                identifier: ResolutionStageIdentifier::HedgedResolution,
            },
            ResolutionStageRefusalDetailKind::UnselectedIdentifier,
            pre_effect_only,
        ),
        (
            ResolutionStageRefusalDetail::ReplayedFailure { outcome },
            ResolutionStageRefusalDetailKind::ReplayedFailure,
            settled_or_value,
        ),
        (
            ResolutionStageRefusalDetail::LiveLeaseConflict,
            ResolutionStageRefusalDetailKind::LiveLeaseConflict,
            live_lease,
        ),
        (
            ResolutionStageRefusalDetail::KeyPayloadMismatch,
            ResolutionStageRefusalDetailKind::KeyPayloadMismatch,
            pre_effect_only,
        ),
        (
            ResolutionStageRefusalDetail::AlreadyClaimedSingleUseOutput,
            ResolutionStageRefusalDetailKind::AlreadyClaimedSingleUseOutput,
            settled_or_value,
        ),
        (
            ResolutionStageRefusalDetail::CrossSlotRelationViolation {
                relation: ResolutionCrossSlotRelation::StrictFiveStageSourceOrder,
            },
            ResolutionStageRefusalDetailKind::CrossSlotRelationViolation,
            pre_effect_only,
        ),
        (
            ResolutionStageRefusalDetail::AllSourcesExhausted {
                report: build_source_exhaustion_report(
                    SourceExhaustionReportParamsOverrides::default(),
                ),
            },
            ResolutionStageRefusalDetailKind::AllSourcesExhausted,
            pre_effect_only,
        ),
        (
            ResolutionStageRefusalDetail::SourceOrderViolation {
                operating_mode: ResolutionOperatingMode::CacheOnly,
                offending_stage: ResolutionSourceStage::SwarmCiphertextHeldCredential,
            },
            ResolutionStageRefusalDetailKind::SourceOrderViolation,
            pre_effect_only,
        ),
        (
            ResolutionStageRefusalDetail::PlaintextCasIsolationViolation { asset_root: root },
            ResolutionStageRefusalDetailKind::PlaintextCasIsolationViolation,
            pre_effect_only,
        ),
        (
            ResolutionStageRefusalDetail::PlaintextIntegrityMismatch {
                asset_root: root,
                source_stage: ResolutionSourceStage::LocalPlaintextCas,
            },
            ResolutionStageRefusalDetailKind::PlaintextIntegrityMismatch,
            pre_effect_only,
        ),
        (
            ResolutionStageRefusalDetail::CiphertextAuthorizationRequired {
                asset_root: root,
                source_stage: CiphertextSourceStage::LocalCiphertextHeldCredential,
            },
            ResolutionStageRefusalDetailKind::CiphertextAuthorizationRequired,
            pre_effect_only,
        ),
        (
            ResolutionStageRefusalDetail::UpstreamServeBlockedByBackgroundWork { asset_root: root },
            ResolutionStageRefusalDetailKind::UpstreamServeBlockedByBackgroundWork,
            pre_effect_only,
        ),
        (
            ResolutionStageRefusalDetail::CompetingAliasRootsUnresolved {
                report: build_competing_roots_report(CompetingRootsReportParamsOverrides::default()),
            },
            ResolutionStageRefusalDetailKind::CompetingAliasRootsUnresolved,
            pre_effect_only,
        ),
        (
            ResolutionStageRefusalDetail::GrantRequestAssetRefused {
                asset_root: root,
                reason: GrantRequestRefusalReason::PricedNoticeOnlyNoTransaction,
            },
            ResolutionStageRefusalDetailKind::GrantRequestAssetRefused,
            pre_effect_only,
        ),
        (
            ResolutionStageRefusalDetail::DeadDeploymentRootDetected {
                asset_root: root,
                deployment_id,
            },
            ResolutionStageRefusalDetailKind::DeadDeploymentRootDetected,
            pre_effect_only,
        ),
        (
            ResolutionStageRefusalDetail::PrefetchDeferredByConstraint {
                asset_root: root,
                constraint: PrefetchDeferralConstraint::MeteredNetwork,
            },
            ResolutionStageRefusalDetailKind::PrefetchDeferredByConstraint,
            pre_effect_only,
        ),
        (
            ResolutionStageRefusalDetail::SetMatchDeploymentMismatch {
                report: build_set_match_mismatch_report(
                    SetMatchMismatchReportParamsOverrides::default(),
                ),
            },
            ResolutionStageRefusalDetailKind::SetMatchDeploymentMismatch,
            pre_effect_only,
        ),
        (
            ResolutionStageRefusalDetail::IndependenceEvaluationIncomplete {
                asset_root: root,
                pending_reason: IndependencePendingReason::NoHolder,
            },
            ResolutionStageRefusalDetailKind::IndependenceEvaluationIncomplete,
            pre_effect_only,
        ),
        (
            ResolutionStageRefusalDetail::HealthProbeComponentUnready {
                component: HealthProbeComponent::LedgerQuorum,
                status: UnreadyHealthProbeStatus::ProbeDeadlineExceeded,
            },
            ResolutionStageRefusalDetailKind::HealthProbeComponentUnready,
            pre_effect_only,
        ),
        (
            ResolutionStageRefusalDetail::CacheOnlyModeViolation {
                forbidden_operation: DefaultHedgedOnlyOperation::EnqueueGrantRequestBatch,
            },
            ResolutionStageRefusalDetailKind::CacheOnlyModeViolation,
            pre_effect_only,
        ),
    ];

    // Act
    let evaluated: Vec<_> = cases
        .into_iter()
        .map(|(detail, expected_kind, expected_matrix)| {
            let actual_kind = detail.kind();
            let actual_matrix = [
                detail.admits_disposition(ResolutionStageDisposition::ValueRefusal),
                detail.admits_disposition(ResolutionStageDisposition::PreEffectFailure),
                detail.admits_disposition(ResolutionStageDisposition::SettledPostEffectFailure),
                detail.admits_disposition(ResolutionStageDisposition::AmbiguousInFlightFailure),
            ];
            (expected_kind, actual_kind, expected_matrix, actual_matrix)
        })
        .collect();

    // Assert
    assert_eq!(evaluated.len(), ResolutionStageRefusalDetailKind::ALL.len());
    for (expected_kind, actual_kind, expected_matrix, actual_matrix) in evaluated {
        assert_eq!(actual_kind, expected_kind);
        assert_eq!(
            actual_matrix, expected_matrix,
            "admissibility mismatch for {:?}",
            expected_kind
        );
    }
} // refusal_detail_kind_and_disposition_admissibility_cover_all_twenty_one_variants
