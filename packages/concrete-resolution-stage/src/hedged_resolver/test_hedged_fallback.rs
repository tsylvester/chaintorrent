//! Unit tests for `concrete-resolution-stage::hedged_resolver` covering `DefaultHedged` dead-root, bounded-wait grant, ciphertext-authorization, exhaustion, and inner-port error branches.

use resolution_stage_port::declaration::{
    ResolutionOperatingMode, ResolutionPathReason, ResolutionSourceStage,
};
use resolution_stage_port::error::{
    CiphertextSourceStage, SourceExhaustionReport, SourceExhaustionReportParams,
};

use crate::error::{HedgedResolutionError, HedgedResolutionProtocolRefusal};

use super::test_harness::{
    CasStubBehavior, ClockStubBehavior, HashingStubBehavior, IngestStubBehavior,
    StorageStubBehavior, deployment_id_with_byte, root_with_byte,
};
use super::test_harness_remote::{
    ConsumptionStubBehavior, CustodyStubBehavior, DiscoveryStubBehavior, TransportStubBehavior,
};
use super::test_hedged::{HedgedRunSpec, hedged_settings, run_hedged};

/// Covers: PR-03, PR-07, PR-08, BRANCH-RESOLVE-HEDGED-DEAD-ROOT-MARKED-AND-REFUSED
/// Contract: Decrypted plaintext root disagreeing with target_asset_root marks deployment_id dead via call_storage and refuses fail-closed when ingest is unavailable.
/// Arrange: CAS misses, local ciphertext present, custody held, consumption decrypts wrong root for dep_id, ingest_available == false.
/// Act: invoke resolve_package in DefaultHedged mode.
/// Assert: returns DeadDeploymentRootDetected { asset_root, deployment_id } and invokes call_storage to persist the dead-root marker.
#[test]
fn hedged_dead_root_marked_in_storage_and_refused_when_ingest_unavailable() -> Result<(), String> {
    // Arrange
    let target = root_with_byte(0x46_u8);
    let wrong = root_with_byte(0x96_u8);
    let dep_id = deployment_id_with_byte(0x15_u8);
    let spec = HedgedRunSpec {
        cas: CasStubBehavior::MissThenCommitOk(target),
        ingest: IngestStubBehavior::UnavailablePreEffect,
        hashing: HashingStubBehavior::CommitRoot(target),
        storage: StorageStubBehavior::OkTransaction,
        clock: ClockStubBehavior::ImmediateReady,
        discovery: DiscoveryStubBehavior::CandidatesReady,
        transport: TransportStubBehavior::PiecesReady,
        custody: CustodyStubBehavior::CredentialHeld,
        consumption: ConsumptionStubBehavior::AuthorizeAndDecryptPublic {
            plaintext_root: wrong,
            deployment_id: dep_id.clone(),
        },
        quorum_healthy: true,
        ingest_available: false,
        consent_grants: false,
        consent_prefetch: false,
    };

    // Act
    let (outcome, storage_calls) = run_hedged(target, spec)?;

    // Assert
    assert!(storage_calls >= 2);
    assert_eq!(
        outcome,
        Err(HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::DeadDeploymentRootDetected {
                asset_root: target,
                deployment_id: dep_id,
            },
        )))
    );
    Ok(())
} // hedged_dead_root_marked_in_storage_and_refused_when_ingest_unavailable

/// Covers: PR-03, PR-07, BRANCH-RESOLVE-HEDGED-BOUNDED-WAIT-GRANT-FULFILLED
/// Contract: During ingest outage, SwarmCiphertextBoundedWaitGrant fulfills within bounded_grant_wait_millis and decrypts via consumption-stage-port.
/// Arrange: CAS misses, local ciphertext absent, custody NotHeldThenFulfilled, ingest_available == false, quorum healthy.
/// Act: invoke resolve_package in DefaultHedged mode.
/// Assert: resolves Ok with SwarmCiphertextBoundedWaitGrant, BoundedWaitGrantFulfilledDuringOutage, and decryption_authorized == true.
#[test]
fn hedged_bounded_wait_grant_fulfilled_during_ingest_outage() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x47_u8);
    let dep_id = deployment_id_with_byte(0x16_u8);
    let spec = HedgedRunSpec {
        cas: CasStubBehavior::MissThenCommitOk(root),
        ingest: IngestStubBehavior::UnavailablePreEffect,
        hashing: HashingStubBehavior::CommitRoot(root),
        storage: StorageStubBehavior::LocalCiphertextAbsent,
        clock: ClockStubBehavior::ImmediateReady,
        discovery: DiscoveryStubBehavior::CandidatesReady,
        transport: TransportStubBehavior::PiecesReady,
        custody: CustodyStubBehavior::NotHeldThenFulfilled,
        consumption: ConsumptionStubBehavior::AuthorizeAndDecryptPublic {
            plaintext_root: root,
            deployment_id: dep_id,
        },
        quorum_healthy: true,
        ingest_available: false,
        consent_grants: false,
        consent_prefetch: false,
    };

    // Act
    let (outcome, _) = run_hedged(root, spec)?;

    // Assert
    let output = outcome.map_err(|err| format!("expected Ok, got Err({err})"))?;
    assert_eq!(
        output.chosen_stage(),
        ResolutionSourceStage::SwarmCiphertextBoundedWaitGrant
    );
    assert_eq!(
        output.path_reason(),
        ResolutionPathReason::BoundedWaitGrantFulfilledDuringOutage
    );
    assert!(output.decryption_authorized());
    assert!(output.served_without_blocking_background());
    Ok(())
} // hedged_bounded_wait_grant_fulfilled_during_ingest_outage

/// Covers: PR-07, BRANCH-RESOLVE-HEDGED-CIPHERTEXT-AUTHORIZATION-REQUIRED
/// Contract: When ingest is unavailable and consumption-stage-port denies authorization on ciphertext, resolve_package fails closed with CiphertextAuthorizationRequired.
/// Arrange: CAS misses, local ciphertext present, custody held, consumption returns AttemptDenied, ingest_available == false.
/// Act: invoke resolve_package in DefaultHedged mode.
/// Assert: returns CiphertextAuthorizationRequired { asset_root, source_stage: LocalCiphertextHeldCredential }.
#[test]
fn hedged_ciphertext_authorization_required_fails_closed() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x48_u8);
    let spec = HedgedRunSpec {
        cas: CasStubBehavior::MissThenCommitOk(root),
        ingest: IngestStubBehavior::UnavailablePreEffect,
        hashing: HashingStubBehavior::CommitRoot(root),
        storage: StorageStubBehavior::OkTransaction,
        clock: ClockStubBehavior::ImmediateReady,
        discovery: DiscoveryStubBehavior::CandidatesReady,
        transport: TransportStubBehavior::PiecesReady,
        custody: CustodyStubBehavior::CredentialHeld,
        consumption: ConsumptionStubBehavior::AuthorizationDenied,
        quorum_healthy: true,
        ingest_available: false,
        consent_grants: false,
        consent_prefetch: false,
    };

    // Act
    let (outcome, _) = run_hedged(root, spec)?;

    // Assert
    assert_eq!(
        outcome,
        Err(HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::CiphertextAuthorizationRequired {
                asset_root: root,
                source_stage: CiphertextSourceStage::LocalCiphertextHeldCredential,
            },
        )))
    );
    Ok(())
} // hedged_ciphertext_authorization_required_fails_closed

/// Covers: PR-03, BRANCH-RESOLVE-HEDGED-ALL-SOURCES-EXHAUSTED
/// Contract: When all five PR-03 stages fail without terminal integrity/dead-root/auth refusal, resolve_package returns SourceExhausted leaving the request pending.
/// Arrange: CAS misses, local ciphertext absent, custody NotHeld, transport unavailable, ingest_available == false.
/// Act: invoke resolve_package in DefaultHedged mode.
/// Assert: returns SourceExhausted with DefaultHedged, SwarmCiphertextBoundedWaitGrant, request_left_pending == true, acquisition_running == true.
#[test]
fn hedged_all_sources_exhausted_leaves_request_pending() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x49_u8);
    let dep_id = deployment_id_with_byte(0x17_u8);
    let settings = hedged_settings(false, false);
    let expected = SourceExhaustionReport::try_new(SourceExhaustionReportParams {
        operating_mode: ResolutionOperatingMode::DefaultHedged,
        last_attempted_stage: ResolutionSourceStage::SwarmCiphertextBoundedWaitGrant,
        hedge_delay_millis: settings.hedge_delay_millis(),
        bounded_grant_wait_millis: Some(settings.bounded_grant_wait_millis()),
        request_left_pending: true,
        acquisition_running: true,
    })
    .map_err(|err| format!("report build failed: {err}"))?;
    let spec = HedgedRunSpec {
        cas: CasStubBehavior::MissThenCommitOk(root),
        ingest: IngestStubBehavior::UnavailablePreEffect,
        hashing: HashingStubBehavior::CommitRoot(root),
        storage: StorageStubBehavior::LocalCiphertextAbsent,
        clock: ClockStubBehavior::ImmediateReady,
        discovery: DiscoveryStubBehavior::CandidatesReady,
        transport: TransportStubBehavior::UnavailableError,
        custody: CustodyStubBehavior::NotHeld,
        consumption: ConsumptionStubBehavior::AuthorizeAndDecryptPublic {
            plaintext_root: root,
            deployment_id: dep_id,
        },
        quorum_healthy: true,
        ingest_available: false,
        consent_grants: false,
        consent_prefetch: false,
    };

    // Act
    let (outcome, _) = run_hedged(root, spec)?;

    // Assert
    assert_eq!(
        outcome,
        Err(HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::SourceExhausted(Box::new(expected)),
        )))
    );
    Ok(())
} // hedged_all_sources_exhausted_leaves_request_pending

/// Covers: PR-03, PR-07, PR-08, BRANCH-RESOLVE-HEDGED-INNER-PORT-ERROR
/// Contract: Fatal inner port errors during DefaultHedged execution propagate unchanged inside HedgedResolutionError.
/// Arrange: CAS misses and clock wait_retry fails fatally with ClockError.
/// Act: invoke resolve_package in DefaultHedged mode.
/// Assert: returns Err(HedgedResolutionError::Clock(_)).
#[test]
fn hedged_fatal_inner_port_error_propagates_unchanged() -> Result<(), String> {
    // Arrange
    let root = root_with_byte(0x4a_u8);
    let dep_id = deployment_id_with_byte(0x18_u8);
    let spec = HedgedRunSpec {
        cas: CasStubBehavior::PendingServeHit,
        ingest: IngestStubBehavior::UnavailablePreEffect,
        hashing: HashingStubBehavior::CommitRoot(root),
        storage: StorageStubBehavior::OkTransaction,
        clock: ClockStubBehavior::WaitFatalError,
        discovery: DiscoveryStubBehavior::CandidatesReady,
        transport: TransportStubBehavior::PiecesReady,
        custody: CustodyStubBehavior::CredentialHeld,
        consumption: ConsumptionStubBehavior::AuthorizeAndDecryptPublic {
            plaintext_root: root,
            deployment_id: dep_id,
        },
        quorum_healthy: true,
        ingest_available: false,
        consent_grants: false,
        consent_prefetch: false,
    };

    // Act
    let (outcome, _) = run_hedged(root, spec)?;

    // Assert
    assert!(matches!(outcome, Err(HedgedResolutionError::Clock(_))));
    Ok(())
} // hedged_fatal_inner_port_error_propagates_unchanged
