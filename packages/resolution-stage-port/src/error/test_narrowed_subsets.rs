//! Unit tests proving narrowed domain-rejection widening and narrowing (`CiphertextSourceStage`, `DefaultHedgedOnlyOperation`, `GrantRequestRefusalReason`, `UnreadyHealthProbeStatus`) for [`super`].

#![allow(clippy::expect_used)]

use crate::declaration::{
    ActiveHealthProbeStatus, GrantRequestAssetDisposition, ResolutionOperatingMode,
    ResolutionSourceStage, ResolutionStageOperationKind,
};

use super::interface::{
    CiphertextSourceStage, DefaultHedgedOnlyOperation, GrantRequestRefusalReason,
    ResolutionStageErrorValidationError, UnreadyHealthProbeStatus,
};

/// Covers: PR-06, PR-07, PR-08, BRANCH-CIPHERTEXT-SOURCE-WIDEN, BRANCH-CIPHERTEXT-SOURCE-NARROW-CIPHERTEXT, BRANCH-CIPHERTEXT-SOURCE-REFUSE-PLAINTEXT-OR-INGEST
/// Contract: `CiphertextSourceStage` widens onto ciphertext `ResolutionSourceStage` variants (`requires_decryption_authorization() == true`), narrows those three stages identically, and refuses `LocalPlaintextCas` and `IngestSource` with `NonCiphertextSourceStage`.
/// Arrange: all three `CiphertextSourceStage` variants and all five `ResolutionSourceStage` variants.
/// Act: widen every `CiphertextSourceStage`, narrow every `ResolutionSourceStage`, and verify spellings match the widened stage.
/// Assert: ciphertext stages round-trip with `requires_decryption_authorization() == true` and identical `name()`, while `LocalPlaintextCas` and `IngestSource` fail with `NonCiphertextSourceStage { stage }`.
#[test]
fn ciphertext_source_stage_widens_and_narrows_and_refuses_plaintext_or_ingest() {
    // Arrange
    let ciphertext_stages = CiphertextSourceStage::ALL;
    let all_stages = ResolutionSourceStage::ALL;

    // Act
    let widened_round_trips: Vec<_> = ciphertext_stages
        .into_iter()
        .map(|ct| {
            let widened = ct.into_source_stage();
            (
                ct,
                widened,
                CiphertextSourceStage::try_from_source_stage(widened),
            )
        })
        .collect();
    let narrowed_all: Vec<_> = all_stages
        .into_iter()
        .map(|stage| (stage, CiphertextSourceStage::try_from_source_stage(stage)))
        .collect();

    // Assert
    for (ct, widened, round_trip) in widened_round_trips {
        assert!(widened.requires_decryption_authorization());
        assert_eq!(ct.name(), widened.name());
        assert_eq!(round_trip, Ok(ct));
    }
    for (stage, narrowed) in narrowed_all {
        if stage.requires_decryption_authorization() {
            let ct = narrowed.expect("ciphertext stage narrows cleanly");
            assert_eq!(ct.into_source_stage(), stage);
        } else {
            assert_eq!(
                narrowed,
                Err(ResolutionStageErrorValidationError::NonCiphertextSourceStage { stage })
            );
        }
    }
} // ciphertext_source_stage_widens_and_narrows_and_refuses_plaintext_or_ingest

/// Covers: SI-20, BRANCH-DEFAULT-HEDGED-OP-WIDEN, BRANCH-DEFAULT-HEDGED-OP-NARROW-DISALLOWED, BRANCH-DEFAULT-HEDGED-OP-REFUSE-CACHE-ONLY-ADMITTED
/// Contract: `DefaultHedgedOnlyOperation` widens onto cache-only-disallowed `ResolutionStageOperationKind` variants, narrows those three operations identically, and refuses `ResolvePackage` and `EvaluateIndependenceHealth` with `OperationAdmittedInCacheOnly`.
/// Arrange: all three `DefaultHedgedOnlyOperation` variants and all five `ResolutionStageOperationKind` variants.
/// Act: widen every `DefaultHedgedOnlyOperation` and narrow every `ResolutionStageOperationKind`.
/// Assert: disallowed operations round-trip with `!is_admitted_in_mode(CacheOnly)` and identical `name()`, while cache-only-admitted operations fail with `OperationAdmittedInCacheOnly { operation_kind }`.
#[test]
fn default_hedged_only_operation_widens_and_narrows_and_refuses_cache_only_admitted() {
    // Arrange
    let hedged_only = DefaultHedgedOnlyOperation::ALL;
    let all_ops = ResolutionStageOperationKind::ALL;

    // Act
    let widened_round_trips: Vec<_> = hedged_only
        .into_iter()
        .map(|op| {
            let widened = op.into_operation_kind();
            (
                op,
                widened,
                DefaultHedgedOnlyOperation::try_from_operation_kind(widened),
            )
        })
        .collect();
    let narrowed_all: Vec<_> = all_ops
        .into_iter()
        .map(|operation_kind| {
            (
                operation_kind,
                DefaultHedgedOnlyOperation::try_from_operation_kind(operation_kind),
            )
        })
        .collect();

    // Assert
    for (op, widened, round_trip) in widened_round_trips {
        assert!(!widened.is_admitted_in_mode(ResolutionOperatingMode::CacheOnly));
        assert_eq!(op.name(), widened.name());
        assert_eq!(round_trip, Ok(op));
    }
    for (operation_kind, narrowed) in narrowed_all {
        if operation_kind.is_admitted_in_mode(ResolutionOperatingMode::CacheOnly) {
            assert_eq!(
                narrowed,
                Err(
                    ResolutionStageErrorValidationError::OperationAdmittedInCacheOnly {
                        operation_kind
                    }
                )
            );
        } else {
            let op = narrowed.expect("cache-only-disallowed operation narrows cleanly");
            assert_eq!(op.into_operation_kind(), operation_kind);
        }
    }
} // default_hedged_only_operation_widens_and_narrows_and_refuses_cache_only_admitted

/// Covers: PR-10, BRANCH-GRANT-REFUSAL-WIDEN, BRANCH-GRANT-REFUSAL-NARROW-NON-EMITTING, BRANCH-GRANT-REFUSAL-REFUSE-ELIGIBLE-FREE
/// Contract: `GrantRequestRefusalReason` widens onto non-emitting `GrantRequestAssetDisposition` variants, narrows all seven non-emitting dispositions identically, and refuses `EligibleBatchedFree` with `EligibleGrantAssetNotRefused`.
/// Arrange: all seven `GrantRequestRefusalReason` variants and all eight `GrantRequestAssetDisposition` variants.
/// Act: widen every `GrantRequestRefusalReason` and narrow every `GrantRequestAssetDisposition`.
/// Assert: non-emitting dispositions round-trip with `!emits_chain_grant_request()` and identical `name()`, while `EligibleBatchedFree` fails with `EligibleGrantAssetNotRefused`.
#[test]
fn grant_request_refusal_reason_widens_and_narrows_and_refuses_eligible_free() {
    // Arrange
    let reasons = GrantRequestRefusalReason::ALL;
    let all_dispositions = GrantRequestAssetDisposition::ALL;

    // Act
    let widened_round_trips: Vec<_> = reasons
        .into_iter()
        .map(|reason| {
            let widened = reason.into_asset_disposition();
            (
                reason,
                widened,
                GrantRequestRefusalReason::try_from_asset_disposition(widened),
            )
        })
        .collect();
    let narrowed_all: Vec<_> = all_dispositions
        .into_iter()
        .map(|disposition| {
            (
                disposition,
                GrantRequestRefusalReason::try_from_asset_disposition(disposition),
            )
        })
        .collect();

    // Assert
    for (reason, widened, round_trip) in widened_round_trips {
        assert!(!widened.emits_chain_grant_request());
        assert_eq!(reason.name(), widened.name());
        assert_eq!(round_trip, Ok(reason));
    }
    for (disposition, narrowed) in narrowed_all {
        if disposition.emits_chain_grant_request() {
            assert_eq!(
                narrowed,
                Err(ResolutionStageErrorValidationError::EligibleGrantAssetNotRefused)
            );
        } else {
            let reason = narrowed.expect("non-emitting disposition narrows cleanly");
            assert_eq!(reason.into_asset_disposition(), disposition);
        }
    }
} // grant_request_refusal_reason_widens_and_narrows_and_refuses_eligible_free

/// Covers: PR-12, SI-20, BRANCH-UNREADY-PROBE-WIDEN, BRANCH-UNREADY-PROBE-NARROW-UNREADY, BRANCH-UNREADY-PROBE-REFUSE-READY
/// Contract: `UnreadyHealthProbeStatus` widens onto non-ready `ActiveHealthProbeStatus` variants, narrows all three unready statuses identically, and refuses `ReadyActiveProbePassed` with `ReadyProbeStatusNotAFailure`.
/// Arrange: all three `UnreadyHealthProbeStatus` variants and all four `ActiveHealthProbeStatus` variants.
/// Act: widen every `UnreadyHealthProbeStatus` and narrow every `ActiveHealthProbeStatus`.
/// Assert: unready statuses round-trip with `!is_ready()`, while `ReadyActiveProbePassed` fails with `ReadyProbeStatusNotAFailure`.
#[test]
fn unready_health_probe_status_widens_and_narrows_and_refuses_ready_probe() {
    // Arrange
    let unready = UnreadyHealthProbeStatus::ALL;
    let all_statuses = ActiveHealthProbeStatus::ALL;

    // Act
    let widened_round_trips: Vec<_> = unready
        .into_iter()
        .map(|status| {
            let widened = status.into_probe_status();
            (
                status,
                widened,
                UnreadyHealthProbeStatus::try_from_probe_status(widened),
            )
        })
        .collect();
    let narrowed_all: Vec<_> = all_statuses
        .into_iter()
        .map(|status| {
            (
                status,
                UnreadyHealthProbeStatus::try_from_probe_status(status),
            )
        })
        .collect();

    // Assert
    for (status, widened, round_trip) in widened_round_trips {
        assert!(!widened.is_ready());
        assert_eq!(round_trip, Ok(status));
    }
    for (status, narrowed) in narrowed_all {
        if status.is_ready() {
            assert_eq!(
                narrowed,
                Err(ResolutionStageErrorValidationError::ReadyProbeStatusNotAFailure)
            );
        } else {
            let u = narrowed.expect("non-ready probe status narrows cleanly");
            assert_eq!(u.into_probe_status(), status);
        }
    }
} // unready_health_probe_status_widens_and_narrows_and_refuses_ready_probe
